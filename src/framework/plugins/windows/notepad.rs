//! Text held by running copies of Notepad.
//!
//! Notepad keeps its edit buffer in private read/write process memory, so the
//! portable path reads those ranges and decodes runs of plausible UTF-16LE
//! text. On 32-bit XP/2003 the heap can also be walked directly when the
//! kernel symbols describe it, which is the more exact route that release
//! allows; every other case falls back to the memory heuristic.
//!
//! Volatility 2's notepad plugin recovered text from the XP heap only;
//! Volatility 3 has no equivalent, so this extends that idea for this port
//! with a process-memory scan that also covers later releases.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{Configuration, Context, Module};
use crate::framework::plugins::windows::vadinfo;
use crate::framework::plugins::windows::{kernel_module, physical_layer};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::windows::{Process, list_processes, versions};

/// The image name a Notepad process carries, matched case-insensitively.
const NOTEPAD_IMAGE: &str = "notepad.exe";

/// Bytes read at a time from a memory range.
const CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Chunks overlap by a UTF-16 code unit so a pair split at a boundary is seen
/// whole; the extractor feeds each byte only once across the overlap.
const CHUNK_OVERLAP: usize = 2;

/// Largest private range worth treating as an edit buffer.
const MAX_VAD_BYTES: u64 = 64 * 1024 * 1024;

/// Total bytes scanned across a single process, bounding pathological trees.
const MAX_TOTAL_SCAN_BYTES: u64 = 256 * 1024 * 1024;

/// Shortest run of text reported as a candidate.
const MIN_TEXT_CHARS: usize = 8;

/// Longest candidate kept; longer runs are truncated rather than split.
const MAX_TEXT_CHARS: usize = 64 * 1024;

/// Candidates collected per process.
const MAX_CANDIDATES: usize = 128;

/// Largest heap chunk read for text extraction.
const MAX_HEAP_CHUNK_DATA: u64 = 64 * 1024;

/// A heap with more entries than this is corrupt rather than populated.
const MAX_HEAP_ENTRIES: usize = 262_144;

/// XP x86 heap constants.
const XP_HEAP_ENTRY_SIZE_X86: usize = 8;
const XP_HEAP_SIGNATURE: u32 = 0xEEFF_EEFF;
const XP_SEGMENT_SIGNATURE: u32 = 0xFFEE_FFEE;
const XP_HEAP_EXTRA_FLAG: u8 = 0x2;
const XP_HEAP_FLAGS_DEFAULT_OFFSET: usize = 0x5;

/// Extracts text from Notepad instances.
pub struct Notepad;

impl Plugin for Notepad {
    fn name(&self) -> &'static str {
        "windows.notepad.Notepad"
    }

    fn description(&self) -> &'static str {
        "Extract text from Notepad processes"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel()]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("Process"),
            Column::int("PID"),
            Column::string("Text"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = physical_layer(config);
        let mut grid = TreeGrid::new(self.columns());

        for process in list_processes(&context, &kernel)? {
            let image = process.image_file_name().unwrap_or_default();
            if !is_notepad_image(&image) {
                continue;
            }
            let Ok(pid) = process.pid() else {
                continue;
            };
            let texts = match xp_heap_texts(&context, &kernel, &process, &physical) {
                Some(found) if !found.is_empty() => found,
                _ => vad_texts(&context, &kernel, &process, &physical),
            };
            for text in texts.into_iter().take(MAX_CANDIDATES) {
                grid.push(
                    0,
                    vec![
                        Value::string(NOTEPAD_IMAGE),
                        Value::int(pid as i64),
                        Value::string(text),
                    ],
                )?;
            }
        }
        Ok(grid)
    }
}

/// Whether an image file name belongs to Notepad itself.
fn is_notepad_image(name: &str) -> bool {
    name.trim_end_matches('\0')
        .eq_ignore_ascii_case(NOTEPAD_IMAGE)
}

/// Whether a private VAD is the sort of memory an edit buffer lives in.
///
/// Only private (PrivateMemory set) read/write ranges are considered; the
/// brief asks for PAGE_READWRITE specifically, so executable writable ranges
/// and guard pages are left out.
fn accepts_vad(private_memory: Option<i64>, protection: &str) -> bool {
    let read_write = protection.split('|').any(|token| token == "PAGE_READWRITE");
    let excluded = protection
        .split('|')
        .any(|token| matches!(token, "PAGE_GUARD" | "PAGE_NOACCESS"));
    private_memory.unwrap_or(0) > 0 && read_write && !excluded
}

/// Clamp a VAD's inclusive range to the bytes this plugin is willing to scan.
fn vad_range(start: u64, end: u64) -> Option<(u64, u64)> {
    let size = end.checked_sub(start)?.checked_add(1)?;
    if size == 0 || size > MAX_VAD_BYTES {
        return None;
    }
    let end_exclusive = end.checked_add(1)?;
    Some((start, end_exclusive))
}

/// Collect text candidates from a process's private read/write ranges.
fn vad_texts(
    context: &Arc<Context>,
    kernel: &Module,
    process: &Process,
    physical: &str,
) -> Vec<String> {
    let Ok(layer) = process.address_space(physical) else {
        return Vec::new();
    };
    let Ok(vads) = vadinfo::walk_vad_tree(context, kernel, process) else {
        return Vec::new();
    };
    let protections = vadinfo::protect_values(context, kernel);
    let mut extractor = Utf16Extractor::new(MIN_TEXT_CHARS, MAX_TEXT_CHARS, MAX_CANDIDATES);
    let mut scanned: u64 = 0;

    for vad in vads {
        if extractor.is_full() {
            break;
        }
        let Some(tag) = vadinfo::tag(context, &vad) else {
            continue;
        };
        if !tag.starts_with("Vad") {
            continue;
        }
        let (Some(start), Some(end)) = (vadinfo::start_vpn(&vad), vadinfo::end_vpn(&vad)) else {
            continue;
        };
        let protection = vadinfo::protection_string(&vad, &protections);
        if !accepts_vad(vadinfo::private_memory(&vad), &protection) {
            continue;
        }
        let Some((start, end_exclusive)) = vad_range(start, end) else {
            continue;
        };
        let size = end_exclusive - start;
        if scanned.saturating_add(size) > MAX_TOTAL_SCAN_BYTES {
            break;
        }
        scanned += size;
        scan_range(context, &layer, start, end_exclusive, &mut extractor);
    }
    extractor.into_candidates()
}

/// Scan one range in bounded, overlapping chunks and feed them to the extractor.
fn scan_range(
    context: &Arc<Context>,
    layer: &str,
    start: u64,
    end_exclusive: u64,
    extractor: &mut Utf16Extractor,
) {
    scan_range_with(
        context,
        layer,
        start,
        end_exclusive,
        CHUNK_SIZE,
        CHUNK_OVERLAP,
        extractor,
    );
}

/// As scan_range with explicit chunk sizes, which the tests can shrink.
fn scan_range_with(
    context: &Arc<Context>,
    layer: &str,
    start: u64,
    end_exclusive: u64,
    chunk_size: usize,
    overlap: usize,
    extractor: &mut Utf16Extractor,
) {
    if end_exclusive <= start || chunk_size == 0 {
        return;
    }
    let chunk = chunk_size as u64;
    let overlap = (overlap as u64).min(chunk.saturating_sub(1));
    let step = (chunk - overlap).max(1);
    let mut offset = start;
    let mut fed_until = start;

    while offset < end_exclusive && !extractor.is_full() {
        let wanted = (end_exclusive - offset).min(chunk) as usize;
        match context.layers.read(layer, offset, wanted, false) {
            Ok(bytes) if !bytes.is_empty() => {
                // Skip the bytes the previous chunk already contributed.
                let skip = fed_until.saturating_sub(offset) as usize;
                if skip < bytes.len() {
                    extractor.feed(&bytes[skip..]);
                }
                let chunk_end = offset.saturating_add(bytes.len() as u64);
                if chunk_end > fed_until {
                    fed_until = chunk_end;
                }
                if chunk_end >= end_exclusive || bytes.len() < wanted {
                    break;
                }
                offset = offset.saturating_add(step);
            }
            _ => {
                // An unreadable chunk is skipped rather than padded with
                // zeroes, which would end runs that never really ended.
                extractor.break_run();
                let next = offset.saturating_add(chunk);
                if next <= offset {
                    break;
                }
                fed_until = fed_until.max(next);
                offset = next;
            }
        }
    }
    extractor.finish();
}

/// Streaming UTF-16LE text run extractor.
///
/// Feeds of contiguous bytes keep a run open across chunk boundaries, and a
/// surrogate pair split across two feeds is combined through pending_high.
struct Utf16Extractor {
    min_chars: usize,
    max_chars: usize,
    max_candidates: usize,
    run: String,
    run_chars: usize,
    pending_high: Option<u16>,
    candidates: Vec<String>,
    seen: HashSet<String>,
}

impl Utf16Extractor {
    fn new(min_chars: usize, max_chars: usize, max_candidates: usize) -> Self {
        Self {
            min_chars,
            max_chars,
            max_candidates,
            run: String::new(),
            run_chars: 0,
            pending_high: None,
            candidates: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn is_full(&self) -> bool {
        self.candidates.len() >= self.max_candidates
    }

    fn push_char(&mut self, c: char) {
        if self.run_chars < self.max_chars {
            self.run.push(c);
            self.run_chars += 1;
        }
    }

    /// End the current run, keeping it when it is long enough and new.
    fn flush_run(&mut self) {
        self.pending_high = None;
        if self.run_chars >= self.min_chars && self.candidates.len() < self.max_candidates {
            let text = std::mem::take(&mut self.run);
            if self.seen.insert(text.clone()) {
                self.candidates.push(text);
            }
        } else {
            self.run.clear();
        }
        self.run_chars = 0;
    }

    /// Break a run where the underlying bytes had a gap.
    fn break_run(&mut self) {
        self.flush_run();
    }

    /// Feed a slice of contiguous UTF-16LE bytes starting at an even offset.
    fn feed(&mut self, bytes: &[u8]) {
        let mut index = 0;
        while index + 1 < bytes.len() {
            if self.is_full() {
                break;
            }
            let unit = u16::from_le_bytes([bytes[index], bytes[index + 1]]);
            index += 2;
            self.feed_unit(unit);
        }
    }

    fn feed_unit(&mut self, unit: u16) {
        if let Some(high) = self.pending_high.take() {
            if (0xDC00..=0xDFFF).contains(&unit) {
                let code = 0x10000 + (((high as u32 - 0xD800) << 10) | (unit as u32 - 0xDC00));
                match char::from_u32(code) {
                    Some(c) if is_text_char(c) => {
                        self.push_char(c);
                        return;
                    }
                    _ => {
                        self.flush_run();
                        return;
                    }
                }
            }
            // The high surrogate was unpaired; it ends the run and the current
            // unit is then handled on its own.
            self.flush_run();
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            self.pending_high = Some(unit);
            return;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            self.flush_run();
            return;
        }
        if unit == 0 {
            self.flush_run();
            return;
        }
        match char::from_u32(unit as u32) {
            Some(c) if is_text_char(c) => self.push_char(c),
            _ => self.flush_run(),
        }
    }

    fn finish(&mut self) {
        self.flush_run();
    }

    fn into_candidates(mut self) -> Vec<String> {
        self.finish();
        self.candidates
    }
}

/// Extract every distinct UTF-16LE text run from one buffer.
#[cfg(test)]
fn extract_utf16_runs(
    data: &[u8],
    min_chars: usize,
    max_chars: usize,
    max_candidates: usize,
) -> Vec<String> {
    let mut extractor = Utf16Extractor::new(min_chars, max_chars, max_candidates);
    extractor.feed(data);
    extractor.into_candidates()
}

/// Whether a Unicode scalar can occur in ordinary printable text.
fn is_text_char(c: char) -> bool {
    if matches!(c, '\t' | '\n' | '\r') {
        return true;
    }
    if c.is_control() || c == '\u{FFFD}' {
        return false;
    }
    let code = c as u32;
    // Unicode noncharacters.
    if (0xFDD0..=0xFDEF).contains(&code) || (code & 0xFFFE) == 0xFFFE {
        return false;
    }
    // Private use areas carry no printable meaning.
    if (0xE000..=0xF8FF).contains(&code)
        || (0xF0000..=0xFFFFD).contains(&code)
        || (0x100000..=0x10FFFD).contains(&code)
    {
        return false;
    }
    // Letters, marks, numbers, punctuation and whitespace pass, as do
    // non-ASCII punctuation and symbols such as emoji.
    c.is_alphanumeric() || c.is_whitespace() || c.is_ascii_punctuation() || code >= 0x80
}

/// The _HEAP_ENTRY fields read from an XP x86 heap chunk header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct XpHeapEntry {
    size_units: u16,
    flags: u8,
    extra: bool,
}

/// Parse an XP x86 _HEAP_ENTRY.
///
/// flags_offset comes from the kernel's own _HEAP_ENTRY description and is
/// 0x5 on XP x86. Bit 0x2 marks an extra 8-byte header between the entry and
/// its user data.
fn parse_xp_heap_entry(data: &[u8], flags_offset: usize) -> Option<XpHeapEntry> {
    if data.len() < XP_HEAP_ENTRY_SIZE_X86 || flags_offset >= XP_HEAP_ENTRY_SIZE_X86 {
        return None;
    }
    let size_units = u16::from_le_bytes([data[0], data[1]]);
    let flags = data[flags_offset];
    Some(XpHeapEntry {
        size_units,
        flags,
        extra: flags & XP_HEAP_EXTRA_FLAG != 0,
    })
}

/// Where one XP heap chunk ends and where its user data begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct XpChunkLayout {
    next: u64,
    data: Option<(u64, u64)>,
}

/// Lay out an XP heap chunk, rejecting zero sizes and anything outside the
/// segment's valid range.
fn xp_chunk_layout(
    entry_address: u64,
    entry: XpHeapEntry,
    last_valid: u64,
) -> Option<XpChunkLayout> {
    if entry.size_units == 0 {
        return None;
    }
    let total = (entry.size_units as u64).checked_mul(8)?;
    let header = XP_HEAP_ENTRY_SIZE_X86 as u64;
    if total < header {
        return None;
    }
    let next = entry_address.checked_add(total)?;
    if next <= entry_address || next > last_valid {
        return None;
    }
    // The optional _HEAP_ENTRY_EXTRA record sits at the end of the chunk, so
    // user data always begins after the fixed header and loses its final
    // eight bytes when the extra record is present.
    let trailing = if entry.extra { 8 } else { 0 };
    let data_len = total.checked_sub(header)?.checked_sub(trailing)?;
    let data = if data_len > 0 {
        let start = entry_address.checked_add(header)?;
        Some((start, data_len))
    } else {
        None
    };
    Some(XpChunkLayout { next, data })
}

/// Walk the XP/2003 x86 process heap for Notepad text.
///
/// Returns None when the image is not XP/2003 x86, when its symbols do not
/// describe the heap structures, or when the heap yields no candidates, so the
/// caller falls back to the portable VAD heuristic.
fn xp_heap_texts(
    context: &Arc<Context>,
    kernel: &Module,
    process: &Process,
    physical: &str,
) -> Option<Vec<String>> {
    let pointer_size = context
        .symbol_space
        .table(&kernel.symbol_table_name)
        .ok()?
        .pointer_size();
    if pointer_size != 4 || !versions::matches(context, kernel, &versions::IS_XP_OR_2003) {
        return None;
    }
    let heap_type = kernel.qualified("_HEAP");
    let segment_type = kernel.qualified("_HEAP_SEGMENT");
    let entry_type = kernel.qualified("_HEAP_ENTRY");
    if !context.symbol_space.has_type(&heap_type)
        || !context.symbol_space.has_type(&segment_type)
        || !context.symbol_space.has_type(&entry_type)
    {
        return None;
    }

    let layer = process.address_space(physical).ok()?;
    let peb = process.peb(&layer).ok()?;
    let heap_address = peb.member("ProcessHeap").ok()?.pointer_value().ok()?;
    if heap_address == 0 {
        return None;
    }
    let heap = context.object(&heap_type, &layer, heap_address).ok()?;
    let signature = heap.member("Signature").and_then(|v| v.as_u64()).ok()? as u32;
    if signature != XP_HEAP_SIGNATURE {
        return None;
    }
    let segments = heap.member("Segments").ok()?;
    let segment_template = context.symbol_space.get_type(&segment_type).ok()?;
    let entry_template = context.symbol_space.get_type(&entry_type).ok()?;
    let flags_offset = context
        .symbol_space
        .find_member(&entry_template, "Flags")
        .ok()
        .flatten()
        .map(|(offset, _)| offset as usize)
        .filter(|offset| *offset < XP_HEAP_ENTRY_SIZE_X86)
        .unwrap_or(XP_HEAP_FLAGS_DEFAULT_OFFSET);

    let mut extractor = Utf16Extractor::new(MIN_TEXT_CHARS, MAX_TEXT_CHARS, MAX_CANDIDATES);
    let mut entries_seen = 0usize;
    for pointer in segments.iter_array().ok()? {
        if entries_seen >= MAX_HEAP_ENTRIES || extractor.is_full() {
            break;
        }
        let Ok(address) = pointer.pointer_value() else {
            continue;
        };
        if address == 0 {
            continue;
        }
        let segment = context.object_from_template(segment_template.clone(), &layer, address);
        let Some(segment_signature) = segment.member("Signature").and_then(|v| v.as_u64()).ok()
        else {
            continue;
        };
        if segment_signature as u32 != XP_SEGMENT_SIGNATURE {
            continue;
        }
        let Some(first_entry) = segment.member("Entry").ok().map(|entry| entry.offset()) else {
            continue;
        };
        let Some(last_valid) = segment
            .member("LastValidEntry")
            .ok()
            .and_then(|value| value.pointer_value().ok())
        else {
            continue;
        };
        if first_entry == 0 || last_valid == 0 || last_valid <= first_entry {
            continue;
        }
        let mut current = first_entry;
        while current >= first_entry
            && current < last_valid
            && entries_seen < MAX_HEAP_ENTRIES
            && !extractor.is_full()
        {
            entries_seen += 1;
            let Ok(entry_bytes) =
                context
                    .layers
                    .read(&layer, current, XP_HEAP_ENTRY_SIZE_X86, false)
            else {
                break;
            };
            let Some(entry) = parse_xp_heap_entry(&entry_bytes, flags_offset) else {
                break;
            };
            let Some(chunk) = xp_chunk_layout(current, entry, last_valid) else {
                break;
            };
            if let Some((start, length)) = chunk.data {
                let capped = length.min(MAX_HEAP_CHUNK_DATA) as usize;
                if capped > 0 {
                    if let Ok(data) = context.layers.read(&layer, start, capped, false) {
                        extractor.break_run();
                        extractor.feed(&data);
                        extractor.break_run();
                    }
                }
            }
            current = chunk.next;
        }
    }

    let found = extractor.into_candidates();
    if found.is_empty() { None } else { Some(found) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    #[test]
    fn matches_only_notepad_itself() {
        assert!(is_notepad_image("notepad.exe"));
        assert!(is_notepad_image("NOTEPAD.EXE"));
        assert!(is_notepad_image("notepad.exe\0\0"));
        assert!(!is_notepad_image("notepad++.exe"));
        assert!(!is_notepad_image("notepad"));
        assert!(!is_notepad_image(""));
    }

    #[test]
    fn extracts_ascii_text() {
        let data = utf16("Hello, world!\r\n");
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["Hello, world!\r\n"]
        );
    }

    #[test]
    fn nul_terminates_a_run() {
        let mut data = utf16("First sentence");
        data.extend([0, 0]);
        data.extend(utf16("Second sentence"));
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["First sentence", "Second sentence"]
        );
    }

    #[test]
    fn accepts_emoji_surrogate_pairs() {
        let text = "status: ok \u{1F600} done";
        let data = utf16(text);
        assert_eq!(extract_utf16_runs(&data, 8, 1024, 16), vec![text]);
    }

    #[test]
    fn rejects_unpaired_surrogates() {
        // A lone high surrogate followed by a normal run ends the first run.
        let mut data = utf16("before text");
        data.extend(0xD800u16.to_le_bytes());
        data.extend(utf16("after text"));
        let found = extract_utf16_runs(&data, 8, 1024, 16);
        assert_eq!(found, vec!["before text", "after text"]);

        // A lone low surrogate breaks the run as well.
        let mut data = utf16("before text");
        data.extend(0xDC00u16.to_le_bytes());
        data.extend(utf16("after text"));
        let found = extract_utf16_runs(&data, 8, 1024, 16);
        assert_eq!(found, vec!["before text", "after text"]);
    }

    #[test]
    fn rejects_controls_and_binary() {
        let mut data = utf16("Good text");
        data.extend(0x0007u16.to_le_bytes());
        data.extend(utf16("More good text"));
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["Good text", "More good text"]
        );
        // A replacement character and a DEL byte are not text either.
        let mut data = utf16("Good text");
        data.extend(0xFFFDu16.to_le_bytes());
        data.extend(utf16("More good text"));
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["Good text", "More good text"]
        );
        let mut data = utf16("Good text");
        data.extend(0x007Fu16.to_le_bytes());
        data.extend(utf16("More good text"));
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["Good text", "More good text"]
        );
        // Dense binary produces nothing.
        let binary: Vec<u8> = (0..2048u32)
            .flat_map(|i| ((i % 0x1F) as u16 + 1).to_le_bytes())
            .collect();
        assert!(extract_utf16_runs(&binary, 8, 1024, 16).is_empty());
    }

    #[test]
    fn enforces_the_minimum_length() {
        assert!(extract_utf16_runs(&utf16("short"), 8, 1024, 16).is_empty());
        assert_eq!(
            extract_utf16_runs(&utf16("12345678"), 8, 1024, 16),
            vec!["12345678"]
        );
    }

    #[test]
    fn truncates_long_runs_and_caps_candidates() {
        let long = "a".repeat(40);
        let found = extract_utf16_runs(&utf16(&long), 8, 10, 16);
        assert_eq!(found, vec!["a".repeat(10)]);

        let mut data = Vec::new();
        for index in 0..5 {
            data.extend(utf16(&format!("candidate {index}")));
            data.extend([0, 0]);
        }
        let found = extract_utf16_runs(&data, 8, 1024, 2);
        assert_eq!(found, vec!["candidate 0", "candidate 1"]);
    }

    #[test]
    fn deduplicates_identical_runs() {
        let mut data = utf16("repeated text");
        data.extend([0, 0]);
        data.extend(utf16("repeated text"));
        assert_eq!(
            extract_utf16_runs(&data, 8, 1024, 16),
            vec!["repeated text"]
        );
    }

    #[test]
    fn ignores_a_trailing_odd_byte() {
        let mut data = utf16("Hello text");
        data.push(0x41);
        assert_eq!(extract_utf16_runs(&data, 8, 1024, 16), vec!["Hello text"]);
        // A single byte is not a code unit and produces nothing.
        assert!(extract_utf16_runs(&[0x41], 1, 1024, 16).is_empty());
        // Odd leading noise is read at the buffer's alignment and rejected.
        let mut data = vec![0xFF];
        data.extend(utf16("Hello text"));
        let found = extract_utf16_runs(&data, 8, 1024, 16);
        assert!(!found.iter().any(|text| text.contains("Hello")));
    }

    #[test]
    fn keeps_runs_across_feeds_and_split_surrogates() {
        let text = "across the chunk boundary \u{1F680} still here";
        let data = utf16(text);
        // Split right through the middle of the surrogate pair.
        let pair_start = utf16("across the chunk boundary ").len();
        let split = pair_start + 2;
        let mut extractor = Utf16Extractor::new(8, 1024, 16);
        extractor.feed(&data[..split]);
        extractor.feed(&data[split..]);
        let found = extractor.into_candidates();
        assert_eq!(found, vec![text]);
    }

    #[test]
    fn accepts_only_private_read_write_vads() {
        assert!(accepts_vad(Some(1), "PAGE_READWRITE"));
        assert!(accepts_vad(Some(10), "PAGE_NOCACHE|PAGE_READWRITE"));
        assert!(!accepts_vad(Some(0), "PAGE_READWRITE"));
        assert!(!accepts_vad(None, "PAGE_READWRITE"));
        assert!(!accepts_vad(Some(1), "PAGE_READONLY"));
        assert!(!accepts_vad(Some(1), "PAGE_EXECUTE_READWRITE"));
        assert!(!accepts_vad(Some(1), "PAGE_GUARD"));
        assert!(!accepts_vad(Some(1), "PAGE_READWRITE|PAGE_GUARD"));
        assert!(!accepts_vad(Some(1), "PAGE_READWRITE|PAGE_NOACCESS"));
    }

    #[test]
    fn bounds_vad_ranges() {
        assert_eq!(vad_range(0x1000, 0x1FFF), Some((0x1000, 0x2000)));
        assert_eq!(vad_range(0x1000, 0x1000), Some((0x1000, 0x1001)));
        // End before start is not a range.
        assert_eq!(vad_range(0x2000, 0x1000), None);
        // Exactly the cap is allowed, one byte more is not.
        let start = 0x1000;
        let cap_end = start + MAX_VAD_BYTES - 1;
        assert_eq!(vad_range(start, cap_end), Some((start, cap_end + 1)));
        assert_eq!(vad_range(start, cap_end + 1), None);
        // A range ending at the very top of the address space cannot add one.
        assert_eq!(vad_range(u64::MAX - 1, u64::MAX), None);
    }

    #[test]
    fn parses_xp_heap_entries() {
        let mut bytes = [0u8; XP_HEAP_ENTRY_SIZE_X86];
        bytes[0..2].copy_from_slice(&0x0012u16.to_le_bytes());
        bytes[0x5] = 0x6;
        let entry = parse_xp_heap_entry(&bytes, 0x5).expect("entry");
        assert_eq!(entry.size_units, 0x12);
        assert_eq!(entry.flags, 0x6);
        assert!(entry.extra);

        bytes[0x5] = 0x4;
        let entry = parse_xp_heap_entry(&bytes, 0x5).expect("entry");
        assert!(!entry.extra);

        assert!(parse_xp_heap_entry(&bytes[..7], 0x5).is_none());
        assert!(parse_xp_heap_entry(&bytes, 8).is_none());
    }

    #[test]
    fn lays_out_xp_heap_chunks() {
        let base = 0x1000;
        let no_extra = XpHeapEntry {
            size_units: 4,
            flags: 0,
            extra: false,
        };
        // 4 * 8 = 0x20 bytes total, 8-byte header, 0x18 bytes of data.
        assert_eq!(
            xp_chunk_layout(base, no_extra, 0x2000),
            Some(XpChunkLayout {
                next: 0x1020,
                data: Some((0x1008, 0x18)),
            })
        );

        let extra = XpHeapEntry {
            size_units: 4,
            flags: XP_HEAP_EXTRA_FLAG,
            extra: true,
        };
        assert_eq!(
            xp_chunk_layout(base, extra, 0x2000),
            Some(XpChunkLayout {
                next: 0x1020,
                data: Some((0x1008, 0x10)),
            })
        );

        // A chunk with only its header still advances the walk.
        let header_only = XpHeapEntry {
            size_units: 1,
            flags: 0,
            extra: false,
        };
        assert_eq!(
            xp_chunk_layout(base, header_only, 0x2000),
            Some(XpChunkLayout {
                next: 0x1008,
                data: None,
            })
        );

        // Zero size is the terminator and is never followed.
        let zero = XpHeapEntry {
            size_units: 0,
            flags: 0,
            extra: false,
        };
        assert_eq!(xp_chunk_layout(base, zero, 0x2000), None);

        // A chunk that would run past the segment's last valid entry is bad.
        assert_eq!(xp_chunk_layout(0x1FF0, no_extra, 0x2000), None);
        // Address overflow is rejected.
        assert_eq!(xp_chunk_layout(u64::MAX - 8, no_extra, u64::MAX), None);
    }

    #[test]
    fn scans_ranges_across_chunk_boundaries_without_duplicates() {
        let text = "this text crosses the chunk boundary cleanly";
        let encoded = utf16(text);
        let start = 40;
        let mut data = vec![0u8; start + encoded.len() + 12];
        data[start..start + encoded.len()].copy_from_slice(&encoded);
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("test", data.clone())));
        let mut extractor = Utf16Extractor::new(8, 1024, 16);
        scan_range_with(
            &context,
            "test",
            0,
            data.len() as u64,
            64,
            2,
            &mut extractor,
        );
        let found = extractor.into_candidates();
        assert_eq!(found, vec![text]);
    }

    #[test]
    fn skips_unreadable_chunks_instead_of_failing() {
        let mut data = vec![0u8; 80];
        let first = utf16("text in readable memory");
        data[0..first.len()].copy_from_slice(&first);
        let context = Arc::new(Context::new());
        context.layers.add(Arc::new(BufferLayer::new("test", data)));
        let mut extractor = Utf16Extractor::new(8, 1024, 16);
        // Extend past the buffer so later chunks fail to read.
        scan_range_with(&context, "test", 0, 512, 64, 2, &mut extractor);
        let found = extractor.into_candidates();
        assert_eq!(found, vec!["text in readable memory"]);
    }
}
