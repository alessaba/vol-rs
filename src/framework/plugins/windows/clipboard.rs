//! Clipboard formats and their data, read from each interactive session's
//! window station and from the pool allocations that hold the copied bytes.
//!
//! The window station lives in the graphics subsystem's per-session address
//! space, so its structures are read through the session layers the window
//! station scan already builds. The clipboard data itself is a `tagCLIPDATA`
//! object allocated from the session pool under the `Uscb` tag, which is not
//! described by the bundled GUI symbol files and is therefore parsed from its
//! documented x64 layout.
//!
//! Volatility 2's clipboard plugin did this first; Volatility 3 has no
//! equivalent, so this implementation is written for this port from the Win32
//! window-station and clipboard layouts.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{Configuration, Context, Module};
use crate::framework::layers::scanners::{BytesScanner, scan_layer};
use crate::framework::objects::Object;
use crate::framework::plugins::windows::bigpools::list_big_pools;
use crate::framework::plugins::windows::windowstations::{gui_table, scan_window_stations};
use crate::framework::plugins::windows::{kernel_module, physical_layer};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::join_name;
use crate::framework::symbols::windows::poolscanner::{is_windows_10, physical_beneath};
use crate::framework::symbols::windows::versions;

/// The clipboard can hold at most this many formats (CNL_MAX_FORMATS upstream
/// and in the window manager).
const MAX_FORMATS: u32 = 104;

/// Refuse to read or copy more clipboard data than this in one row.
const MAX_DATA: usize = 16 * 1024 * 1024;

/// Ceiling on all copied clipboard bytes kept in one result grid.
const MAX_TOTAL_DATA: usize = 64 * 1024 * 1024;

/// Upper bound on the pool candidates kept for correlation.
const MAX_CANDIDATES: usize = 4096;

/// Upper bound on candidate tag hits examined during the raw pool scan.
const MAX_POOL_HITS: usize = 200_000;

/// `tagCLIP` on Win7 through Win10 x64 is 0x18 bytes: fmt, hData, flags.
const DEFAULT_CLIP_ENTRY_SIZE: u64 = 0x18;

/// The fields needed from a `tagCLIP` entry are both within this many bytes.
const CLIP_ENTRY_MIN_SIZE: u64 = 0x10;

/// No x64 GUI layout has an entry larger than this.
const MAX_ENTRY_SIZE: u64 = 0x40;

/// Offset of `fmt` in `tagCLIP` (u32) and of `hData` (pointer).
const CLIP_ENTRY_FMT_OFFSET: usize = 0;
const CLIP_ENTRY_HDATA_OFFSET: usize = 8;

/// `tagCLIPDATA` x64 layout: a `_HEAD` (h u64 @0, cLockObj u32 @8, pad @0x0C),
/// then cbData u32 @0x10 and abData @0x14.
const CLIP_DATA_HEADER_SIZE: usize = 0x14;

/// The x64 pool header is 16 bytes and the tag sits at header + 4.
const POOL_HEADER_SIZE_X64: u64 = 0x10;
const POOL_TAG_OFFSET_X64: u64 = 4;
const POOL_ALIGNMENT_X64: u64 = 16;
const POOL_TAG: &[u8; 4] = b"Uscb";

/// Smallest allowed handle value, and the largest a 32-bit handle can be.
const MAX_HANDLE: u64 = 0xFFFF_FFFF;

/// Win11 24H2/25H2 `tagWINDOWSTATION` layout, derived from a single public
/// reverse-engineering report rather than a symbol file: the clipboard fields
/// moved to 0x80/0x88/0x90 and each `tagCLIP` entry is 0x20 bytes.
const WIN11_24H2_LAYOUT: ClipboardLayout = ClipboardLayout {
    p_clip_base_offset: 0x80,
    count_offset: 0x88,
    sequence_offset: Some(0x90),
    entry_size: 0x20,
};

/// Offers clipboard format names and copied data for inspection.
pub struct Clipboard;

impl Plugin for Clipboard {
    fn name(&self) -> &'static str {
        "windows.clipboard.Clipboard"
    }

    fn description(&self) -> &'static str {
        "Extract clipboard formats and data from Windows window stations"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel()]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::int("Session"),
            Column::string("WindowStation"),
            Column::string("Format"),
            Column::new("Handle", ColumnType::UInt),
            Column::new("Object", ColumnType::UInt),
            Column::bytes("Data"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = physical_layer(config);
        let mut grid = TreeGrid::new(self.columns());

        // The GUI symbol tables only describe x64 releases, so unsupported
        // images stop here the same way the window station listing does.
        let stations = match scan_window_stations(&context, &kernel, &physical) {
            Ok(stations) => stations,
            Err(error) => {
                eprintln!("NotImplementedError: {error}");
                grid.mark_aborted();
                return Ok(grid);
            }
        };
        let table = match gui_table(&context, &kernel) {
            Ok(table) => table,
            Err(error) => {
                eprintln!("NotImplementedError: {error}");
                grid.mark_aborted();
                return Ok(grid);
            }
        };

        let recent = versions::matches(&context, &kernel, &versions::IS_WIN10_25398_OR_LATER);
        let layouts = layout_candidates(layout_from_symbols(&context, &table), recent);

        let mut resolved: Vec<StationClipboard> = Vec::new();
        let mut excluded: HashSet<u64> = HashSet::new();
        for (station, name, session) in stations {
            let Some((p_clip_base, entries)) = resolve_station(&context, &station, &layouts) else {
                continue;
            };
            excluded.insert(p_clip_base);
            resolved.push(StationClipboard {
                layer: station.layer_name().to_string(),
                name,
                session,
                entries,
            });
        }

        let candidates = collect_candidates(&context, &kernel, &excluded)?;
        let mut by_handle: HashMap<u64, Vec<ClipDataCandidate>> = HashMap::new();
        for candidate in &candidates {
            by_handle
                .entry(candidate.handle)
                .or_default()
                .push(candidate.clone());
        }

        // Handles are session-local, while the pool scan sees one layer for
        // every session. Record which sessions claim each handle so a handle
        // shared by several sessions is never matched to the wrong data.
        let mut handle_sessions: HashMap<u64, HashSet<u64>> = HashMap::new();
        for station in &resolved {
            for entry in &station.entries {
                if entry.h_data != 0 && entry.h_data != 1 && entry.h_data != 2 {
                    handle_sessions
                        .entry(entry.h_data)
                        .or_default()
                        .insert(station.session);
                }
            }
        }
        let mut copied_bytes = 0usize;

        for station in &resolved {
            for entry in &station.entries {
                let format = format_name(entry.fmt);
                let handle = entry.h_data;
                let mut object = Value::not_available();
                let mut data = Value::not_available();
                let ambiguous = handle_sessions
                    .get(&handle)
                    .is_some_and(|sessions| sessions.len() > 1);

                // Handles 0, 1 and 2 are sentinels the clipboard manager uses
                // instead of a real allocation, so there is nothing to look up.
                if handle != 0 && handle != 1 && handle != 2 && !ambiguous {
                    if let Some(found) = by_handle.get(&handle) {
                        for candidate in found {
                            // Read in the layer the candidate was found in:
                            // the scan layer's address is not a session-layer
                            // pointer and must not be interpreted as one.
                            let Some(header) =
                                read_clip_header(&context, &candidate.layer, candidate.address)
                            else {
                                continue;
                            };
                            if header.handle != handle || header.data_size != candidate.size {
                                continue;
                            }
                            let size = header.data_size as usize;
                            let within_budget = copied_bytes
                                .checked_add(size)
                                .is_some_and(|total| total <= MAX_TOTAL_DATA);
                            if !within_budget {
                                object = Value::hex(candidate.address);
                                data = Value::unreadable();
                                break;
                            }
                            let Some(bytes) = read_clip_data(
                                &context,
                                &candidate.layer,
                                candidate.address,
                                &header,
                            ) else {
                                continue;
                            };
                            copied_bytes += bytes.len();
                            object = Value::hex(candidate.address);
                            data = Value::Bytes(bytes);
                            break;
                        }
                    }
                }

                grid.push(
                    0,
                    vec![
                        Value::int(station.session as i64),
                        Value::string(station.name.clone()),
                        Value::string(format),
                        Value::hex(handle),
                        object,
                        data,
                    ],
                )?;
            }
        }
        Ok(grid)
    }
}

/// Where the clipboard fields sit inside `tagWINDOWSTATION`, and how large a
/// `tagCLIP` array entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClipboardLayout {
    p_clip_base_offset: u64,
    count_offset: u64,
    sequence_offset: Option<u64>,
    entry_size: u64,
}

impl ClipboardLayout {
    /// Bytes of the station that must be readable for this layout.
    fn span(&self) -> Option<u64> {
        let p_clip_base = self.p_clip_base_offset.checked_add(8)?;
        let count = self.count_offset.checked_add(4)?;
        let mut span = p_clip_base.max(count);
        if let Some(sequence) = self.sequence_offset {
            span = span.max(sequence.checked_add(4)?);
        }
        Some(span)
    }
}

/// One `tagCLIP` entry: the format identifier and the handle of its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClipEntry {
    fmt: u32,
    h_data: u64,
}

/// One `tagCLIPDATA` allocation found by the pool scan.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ClipDataCandidate {
    /// Address of the `tagCLIPDATA` body (after the pool header).
    address: u64,
    /// The layer the candidate was found in, which is not always the session
    /// layer its station lives in (physical memory on older releases, or the
    /// kernel layer on newer ones).
    layer: String,
    handle: u64,
    size: u32,
}

/// The fixed part of a `tagCLIPDATA` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClipDataHeader {
    handle: u64,
    lock_count: u32,
    data_size: u32,
}

/// A station whose clipboard formats were read successfully.
struct StationClipboard {
    layer: String,
    name: String,
    session: u64,
    entries: Vec<ClipEntry>,
}

/// Read the clipboard layout from the loaded GUI symbol table.
fn layout_from_symbols(context: &Arc<Context>, gui_table: &str) -> Option<ClipboardLayout> {
    let station_type = join_name(gui_table, "tagWINDOWSTATION");
    let template = context.symbol_space.get_type(&station_type).ok()?;
    let (p_clip_base_offset, _) = context
        .symbol_space
        .find_member(&template, "pClipBase")
        .ok()??;
    let (count_offset, _) = context
        .symbol_space
        .find_member(&template, "cNumClipFormats")
        .ok()??;
    // Some releases union the sequence number with the format count; when the
    // two share an offset the sequence field is not a separate field at all.
    let sequence_offset = context
        .symbol_space
        .find_member(&template, "iClipSequenceNumber")
        .ok()
        .flatten()
        .map(|(offset, _)| offset)
        .filter(|offset| *offset != count_offset);
    let entry_size = {
        let clip_type = join_name(gui_table, "tagCLIP");
        context
            .symbol_space
            .get_type(&clip_type)
            .ok()
            .and_then(|template| context.symbol_space.size_of(&template).ok())
            .filter(|size| (CLIP_ENTRY_MIN_SIZE..=MAX_ENTRY_SIZE).contains(size))
            .unwrap_or(DEFAULT_CLIP_ENTRY_SIZE)
    };
    Some(ClipboardLayout {
        p_clip_base_offset,
        count_offset,
        sequence_offset,
        entry_size,
    })
}

/// The layouts to try, in order.
///
/// The symbol layout always comes first. The Win11 24H2/25H2 fallback is only
/// appended on builds recent enough (25398+) to use that layout, and only
/// when it differs from the symbol-derived one.
fn layout_candidates(symbol: Option<ClipboardLayout>, recent_build: bool) -> Vec<ClipboardLayout> {
    let mut layouts = Vec::new();
    if let Some(layout) = symbol {
        layouts.push(layout);
    }
    if recent_build && !layouts.contains(&WIN11_24H2_LAYOUT) {
        layouts.push(WIN11_24H2_LAYOUT);
    }
    layouts
}

/// Pull `pClipBase` and `cNumClipFormats` out of a station's bytes.
fn station_clipboard_fields(
    station_bytes: &[u8],
    layout: &ClipboardLayout,
    mask: u64,
) -> Option<(u64, u32)> {
    let p_offset = usize::try_from(layout.p_clip_base_offset).ok()?;
    let count_offset = usize::try_from(layout.count_offset).ok()?;
    let p_bytes = station_bytes
        .get(p_offset..p_offset.checked_add(8)?)?
        .try_into()
        .ok()?;
    let count_bytes = station_bytes
        .get(count_offset..count_offset.checked_add(4)?)?
        .try_into()
        .ok()?;
    let p_clip_base = u64::from_le_bytes(p_bytes) & mask;
    let count = u32::from_le_bytes(count_bytes);
    Some((p_clip_base, count))
}

/// Parse and validate a `tagCLIP` array.
///
/// Every entry must be readable and carry a format identifier the clipboard
/// actually assigns; anything else is treated as a misread layout.
fn parse_clip_array(data: &[u8], count: u32, entry_size: u64, mask: u64) -> Option<Vec<ClipEntry>> {
    if count == 0 || count > MAX_FORMATS {
        return None;
    }
    if !(CLIP_ENTRY_MIN_SIZE..=MAX_ENTRY_SIZE).contains(&entry_size) {
        return None;
    }
    let entry_size = usize::try_from(entry_size).ok()?;
    let mut entries = Vec::with_capacity(count as usize);
    for index in 0..count as u64 {
        let start = usize::try_from(index.checked_mul(entry_size as u64)?).ok()?;
        let entry = data.get(start..start.checked_add(entry_size)?)?;
        let fmt = u32::from_le_bytes(
            entry
                .get(CLIP_ENTRY_FMT_OFFSET..CLIP_ENTRY_FMT_OFFSET + 4)?
                .try_into()
                .ok()?,
        );
        if !is_plausible_format(fmt) {
            return None;
        }
        let h_data = u64::from_le_bytes(
            entry
                .get(CLIP_ENTRY_HDATA_OFFSET..CLIP_ENTRY_HDATA_OFFSET + 8)?
                .try_into()
                .ok()?,
        ) & mask;
        entries.push(ClipEntry { fmt, h_data });
    }
    Some(entries)
}

/// Resolve one station's clipboard array using the first layout that validates.
fn resolve_station(
    context: &Arc<Context>,
    station: &Object,
    layouts: &[ClipboardLayout],
) -> Option<(u64, Vec<ClipEntry>)> {
    let layer = station.layer_name();
    let mask = context.layers.address_mask(layer);
    for layout in layouts {
        let Some(span) = layout.span() else {
            continue;
        };
        if span == 0 || span > 0x1000 {
            continue;
        }
        let Ok(station_bytes) = context
            .layers
            .read(layer, station.offset(), span as usize, false)
        else {
            continue;
        };
        let Some((p_clip_base, count)) = station_clipboard_fields(&station_bytes, layout, mask)
        else {
            continue;
        };
        if p_clip_base == 0 || count == 0 || count > MAX_FORMATS {
            continue;
        }
        let Some(bytes_len) = (count as u64)
            .checked_mul(layout.entry_size)
            .filter(|len| *len <= MAX_FORMATS as u64 * MAX_ENTRY_SIZE)
            .and_then(|len| usize::try_from(len).ok())
        else {
            continue;
        };
        let Ok(array_bytes) = context.layers.read(layer, p_clip_base, bytes_len, false) else {
            continue;
        };
        if let Some(entries) = parse_clip_array(&array_bytes, count, layout.entry_size, mask) {
            return Some((p_clip_base, entries));
        }
    }
    None
}

/// Parse a `tagCLIPDATA` body header from raw bytes.
fn parse_clip_data_header(bytes: &[u8]) -> Option<ClipDataHeader> {
    if bytes.len() < CLIP_DATA_HEADER_SIZE {
        return None;
    }
    let handle = u64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
    let lock_count = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?);
    let data_size = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?);
    Some(ClipDataHeader {
        handle,
        lock_count,
        data_size,
    })
}

/// Whether a parsed header could describe a real clipboard allocation.
///
/// Handles are 32-bit with a non-zero low word, and the data length is bounded
/// so that a chance pool-tag hit cannot ask for an enormous read.
fn valid_clip_data_header(header: &ClipDataHeader) -> bool {
    header.handle > 0
        && header.handle <= MAX_HANDLE
        && (header.handle & 0xFFFF) != 0
        && header.data_size > 0
        && (header.data_size as usize) <= MAX_DATA
}

/// Read and validate a `tagCLIPDATA` header in a given layer.
fn read_clip_header(context: &Arc<Context>, layer: &str, address: u64) -> Option<ClipDataHeader> {
    let bytes = context
        .layers
        .read(layer, address, CLIP_DATA_HEADER_SIZE, false)
        .ok()?;
    let header = parse_clip_data_header(&bytes)?;
    if valid_clip_data_header(&header) {
        Some(header)
    } else {
        None
    }
}

/// Read the bytes a validated header describes, capped to the allowed size.
fn read_clip_data(
    context: &Arc<Context>,
    layer: &str,
    address: u64,
    header: &ClipDataHeader,
) -> Option<Vec<u8>> {
    let size = header.data_size as usize;
    if size == 0 || size > MAX_DATA {
        return None;
    }
    let start = address.checked_add(CLIP_DATA_HEADER_SIZE as u64)?;
    let data = context.layers.read(layer, start, size, false).ok()?;
    if data.len() != size {
        return None;
    }
    Some(data)
}

/// Where a small-pool tag hit's allocation starts, provided the pool header is
/// properly aligned.
fn small_pool_header(hit: u64) -> Option<u64> {
    let header = hit.checked_sub(POOL_TAG_OFFSET_X64)?;
    if header % POOL_ALIGNMENT_X64 != 0 {
        return None;
    }
    Some(header)
}

/// The `tagCLIPDATA` body address for a small-pool allocation.
fn small_pool_body(hit: u64) -> Option<u64> {
    small_pool_header(hit)?;
    hit.checked_add(POOL_HEADER_SIZE_X64 - POOL_TAG_OFFSET_X64)
}

/// Whether the whole body fits inside an allocation of `pool_size` bytes.
fn pool_size_fits(pool_size: u64, data_size: u32) -> bool {
    let Some(body) = (CLIP_DATA_HEADER_SIZE as u64).checked_add(data_size as u64) else {
        return false;
    };
    match POOL_HEADER_SIZE_X64.checked_add(body) {
        Some(required) => required <= pool_size,
        None => false,
    }
}

/// The size of the small-pool allocation at `pool_header`, from its header.
///
/// Returns `None` when the pool header type or its block size cannot be read,
/// in which case the candidate is accepted without a size bound.
fn pool_allocation_size(
    context: &Arc<Context>,
    kernel: &Module,
    layer: &str,
    pool_header: u64,
) -> Option<u64> {
    let header_type = if context
        .symbol_space
        .has_type(&kernel.qualified("_POOL_HEADER"))
    {
        kernel.qualified("_POOL_HEADER")
    } else {
        let file = if versions::matches(context, kernel, &versions::IS_WINDOWS_7) {
            "poolheader-x64-win7"
        } else {
            "poolheader-x64"
        };
        context.ensure_table(file, "windows", file).ok()?;
        join_name(file, "_POOL_HEADER")
    };
    let template = context.symbol_space.get_type(&header_type).ok()?;
    let (offset, member_template) = context
        .symbol_space
        .find_member(&template, "BlockSize")
        .ok()??;
    let block_size = context
        .object_from_template(member_template, layer, pool_header.checked_add(offset)?)
        .as_u64()
        .ok()?;
    if block_size == 0 {
        return None;
    }
    block_size.checked_mul(POOL_ALIGNMENT_X64)
}

/// Find the pool allocations that may hold clipboard data.
fn collect_candidates(
    context: &Arc<Context>,
    kernel: &Module,
    excluded: &HashSet<u64>,
) -> Result<Vec<ClipDataCandidate>> {
    let mut candidates = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    collect_small_pool_candidates(context, kernel, excluded, &mut candidates, &mut seen)?;
    // The big pool table is absent or differently named on some builds, and
    // an image without it still has small-pool clipboard data to report.
    if let Err(error) =
        collect_big_pool_candidates(context, kernel, excluded, &mut candidates, &mut seen)
    {
        log::debug!("clipboard: big pool scan unavailable: {error}");
    }
    Ok(candidates)
}

/// Raw `Uscb` scan of the layer pools live in: the kernel layer on Windows 10
/// and later, physical memory beneath it on earlier releases.
fn collect_small_pool_candidates(
    context: &Arc<Context>,
    kernel: &Module,
    excluded: &HashSet<u64>,
    candidates: &mut Vec<ClipDataCandidate>,
    seen: &mut HashSet<u64>,
) -> Result<()> {
    let pool_layer = if is_windows_10(context, kernel) {
        kernel.layer_name.clone()
    } else {
        physical_beneath(context, &kernel.layer_name)
    };
    let layer = context.layers.get(&pool_layer)?;
    let scanner = BytesScanner::new(POOL_TAG.to_vec());
    let mut processed = 0usize;
    scan_layer(layer.as_ref(), &context.layers, &scanner, None, |hit| {
        if candidates.len() >= MAX_CANDIDATES || processed >= MAX_POOL_HITS {
            return;
        }
        processed += 1;
        let Some(pool_header) = small_pool_header(hit) else {
            return;
        };
        let Some(body) = small_pool_body(hit) else {
            return;
        };
        let Ok(tag) = context.layers.read(&pool_layer, hit, 4, false) else {
            return;
        };
        if tag.as_slice() != POOL_TAG {
            return;
        }
        let Ok(header_bytes) = context
            .layers
            .read(&pool_layer, body, CLIP_DATA_HEADER_SIZE, false)
        else {
            return;
        };
        let Some(header) = parse_clip_data_header(&header_bytes) else {
            return;
        };
        if !valid_clip_data_header(&header) {
            return;
        }
        if let Some(pool_size) = pool_allocation_size(context, kernel, &pool_layer, pool_header) {
            if !pool_size_fits(pool_size, header.data_size) {
                return;
            }
        }
        if excluded.contains(&body) || !seen.insert(body) {
            return;
        }
        candidates.push(ClipDataCandidate {
            address: body,
            layer: pool_layer.clone(),
            handle: header.handle,
            size: header.data_size,
        });
    })?;
    Ok(())
}

/// Clipboard allocations large enough for the big pool table, whose bodies
/// carry no pool header.
fn collect_big_pool_candidates(
    context: &Arc<Context>,
    kernel: &Module,
    excluded: &HashSet<u64>,
    candidates: &mut Vec<ClipDataCandidate>,
    seen: &mut HashSet<u64>,
) -> Result<()> {
    let wanted = ["Uscb".to_string()];
    for allocation in list_big_pools(context, kernel, Some(&wanted), false)? {
        if candidates.len() >= MAX_CANDIDATES {
            break;
        }
        if allocation.tag != "Uscb" {
            continue;
        }
        // A low bit set in the table's address marks a free slot.
        if allocation.address == 0 || allocation.address & 1 != 0 {
            continue;
        }
        let Ok(allocation_size) = allocation
            .entry
            .member("NumberOfBytes")
            .and_then(|bytes| bytes.as_u64())
        else {
            continue;
        };
        let Ok(header_bytes) = context.layers.read(
            &kernel.layer_name,
            allocation.address,
            CLIP_DATA_HEADER_SIZE,
            false,
        ) else {
            continue;
        };
        let Some(header) = parse_clip_data_header(&header_bytes) else {
            continue;
        };
        if !valid_clip_data_header(&header) {
            continue;
        }
        let Some(required) = (CLIP_DATA_HEADER_SIZE as u64).checked_add(header.data_size as u64)
        else {
            continue;
        };
        if allocation_size < required || (header.data_size as usize) > MAX_DATA {
            continue;
        }
        if excluded.contains(&allocation.address) || !seen.insert(allocation.address) {
            continue;
        }
        candidates.push(ClipDataCandidate {
            address: allocation.address,
            layer: kernel.layer_name.clone(),
            handle: header.handle,
            size: header.data_size,
        });
    }
    Ok(())
}

/// Whether a value is one the clipboard format registry assigns.
fn is_plausible_format(fmt: u32) -> bool {
    matches!(
        fmt,
        1..=17 | 0x80..=0x8E | 0x200..=0x3FF | 0xC000..=0xFFFF
    )
}

/// The name Windows gives a clipboard format, or its value in hex.
fn format_name(fmt: u32) -> String {
    let name = match fmt {
        1 => "CF_TEXT",
        2 => "CF_BITMAP",
        3 => "CF_METAFILEPICT",
        4 => "CF_SYLK",
        5 => "CF_DIF",
        6 => "CF_TIFF",
        7 => "CF_OEMTEXT",
        8 => "CF_DIB",
        9 => "CF_PALETTE",
        10 => "CF_PENDATA",
        11 => "CF_RIFF",
        12 => "CF_WAVE",
        13 => "CF_UNICODETEXT",
        14 => "CF_ENHMETAFILE",
        15 => "CF_HDROP",
        16 => "CF_LOCALE",
        17 => "CF_DIBV5",
        0x80 => "CF_OWNERDISPLAY",
        0x81 => "CF_DSPTEXT",
        0x82 => "CF_DSPBITMAP",
        0x83 => "CF_DSPMETAFILEPICT",
        0x8E => "CF_DSPENHMETAFILE",
        0x200 => "CF_PRIVATEFIRST",
        0x2FF => "CF_PRIVATELAST",
        0x300 => "CF_GDIOBJFIRST",
        0x3FF => "CF_GDIOBJLAST",
        _ => return format!("{fmt:#x}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn clip_entry(fmt: u32, h_data: u64, entry_size: usize) -> Vec<u8> {
        let mut entry = vec![0u8; entry_size];
        put_u32(&mut entry, 0, fmt);
        put_u64(&mut entry, 8, h_data);
        entry
    }

    #[test]
    fn names_the_registered_formats() {
        assert_eq!(format_name(1), "CF_TEXT");
        assert_eq!(format_name(13), "CF_UNICODETEXT");
        assert_eq!(format_name(17), "CF_DIBV5");
        assert_eq!(format_name(0x80), "CF_OWNERDISPLAY");
        assert_eq!(format_name(0x8E), "CF_DSPENHMETAFILE");
        assert_eq!(format_name(0x200), "CF_PRIVATEFIRST");
        assert_eq!(format_name(0x300), "CF_GDIOBJFIRST");
        // A registered format has no name without the application's own table.
        assert_eq!(format_name(0xC123), "0xc123");
        assert_eq!(format_name(0x12345), "0x12345");
    }

    #[test]
    fn accepts_only_plausible_format_ids() {
        for fmt in [1, 17, 0x80, 0x8E, 0x200, 0x3FF, 0xC000, 0xFFFF] {
            assert!(is_plausible_format(fmt), "{fmt:#x} should be plausible");
        }
        for fmt in [0, 18, 0x7F, 0x8F, 0x1FF, 0x400, 0xBFFF, 0x1_0000] {
            assert!(!is_plausible_format(fmt), "{fmt:#x} should be rejected");
        }
    }

    #[test]
    fn parses_clip_entries_and_masks_pointers() {
        let mut array = clip_entry(13, 0xFFFF_8000_1234_5678, 0x18);
        array.extend(clip_entry(0xC012, 0x42, 0x18));
        let mask = 0x0000_FFFF_FFFF_FFFF;
        let entries = parse_clip_array(&array, 2, 0x18, mask).expect("valid array");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].fmt, 13);
        assert_eq!(entries[0].h_data, 0x8000_1234_5678);
        assert_eq!(entries[1].fmt, 0xC012);
        assert_eq!(entries[1].h_data, 0x42);
    }

    #[test]
    fn parses_win11_stride_entries() {
        let array = clip_entry(1, 0x1234, 0x20);
        let entries = parse_clip_array(&array, 1, 0x20, u64::MAX).expect("valid array");
        assert_eq!(entries[0].fmt, 1);
        assert_eq!(entries[0].h_data, 0x1234);
    }

    #[test]
    fn rejects_malformed_clip_arrays() {
        let valid = clip_entry(1, 0x1234, 0x18);
        // Count bounds.
        assert!(parse_clip_array(&valid, 0, 0x18, u64::MAX).is_none());
        assert!(parse_clip_array(&valid, MAX_FORMATS + 1, 0x18, u64::MAX).is_none());
        // Truncated data.
        assert!(parse_clip_array(&valid[..0x10], 1, 0x18, u64::MAX).is_none());
        assert!(parse_clip_array(&valid, 2, 0x18, u64::MAX).is_none());
        // Entry size bounds.
        assert!(parse_clip_array(&valid, 1, 0x8, u64::MAX).is_none());
        assert!(parse_clip_array(&valid, 1, 0x80, u64::MAX).is_none());
        // Implausible format.
        let bad = clip_entry(0x18, 0x1234, 0x18);
        assert!(parse_clip_array(&bad, 1, 0x18, u64::MAX).is_none());
    }

    #[test]
    fn extracts_station_clipboard_fields() {
        let mut station = vec![0u8; 0xA0];
        put_u64(&mut station, 0x60, 0xFFFF_8000_0000_2000);
        put_u32(&mut station, 0x68, 3);
        let layout = ClipboardLayout {
            p_clip_base_offset: 0x60,
            count_offset: 0x68,
            sequence_offset: None,
            entry_size: 0x18,
        };
        let (p_base, count) =
            station_clipboard_fields(&station, &layout, 0x0000_FFFF_FFFF_FFFF).expect("fields");
        assert_eq!(p_base, 0x8000_0000_2000);
        assert_eq!(count, 3);
        // Bytes shorter than the declared fields are not trusted.
        assert!(station_clipboard_fields(&station[..0x6A], &layout, u64::MAX).is_none());
    }

    #[test]
    fn extracts_win11_station_clipboard_fields() {
        let mut station = vec![0u8; 0x98];
        put_u64(&mut station, 0x80, 0x2000);
        put_u32(&mut station, 0x88, 7);
        let (p_base, count) =
            station_clipboard_fields(&station, &WIN11_24H2_LAYOUT, u64::MAX).expect("fields");
        assert_eq!(p_base, 0x2000);
        assert_eq!(count, 7);
        assert_eq!(WIN11_24H2_LAYOUT.span(), Some(0x94));
    }

    #[test]
    fn layout_candidates_try_symbols_then_win11_on_recent_builds() {
        let symbol = ClipboardLayout {
            p_clip_base_offset: 0x60,
            count_offset: 0x68,
            sequence_offset: None,
            entry_size: 0x18,
        };
        assert_eq!(layout_candidates(Some(symbol), false), vec![symbol]);
        assert_eq!(
            layout_candidates(Some(symbol), true),
            vec![symbol, WIN11_24H2_LAYOUT]
        );
        assert_eq!(layout_candidates(None, false), Vec::new());
        assert_eq!(layout_candidates(None, true), vec![WIN11_24H2_LAYOUT]);
        // The fallback is never added twice.
        assert_eq!(
            layout_candidates(Some(WIN11_24H2_LAYOUT), true),
            vec![WIN11_24H2_LAYOUT]
        );
    }

    #[test]
    fn parses_clip_data_headers() {
        let mut bytes = vec![0u8; CLIP_DATA_HEADER_SIZE];
        put_u64(&mut bytes, 0, 0x1234_5678);
        put_u32(&mut bytes, 8, 2);
        put_u32(&mut bytes, 16, 64);
        let header = parse_clip_data_header(&bytes).expect("header");
        assert_eq!(
            header,
            ClipDataHeader {
                handle: 0x1234_5678,
                lock_count: 2,
                data_size: 64,
            }
        );
        assert!(valid_clip_data_header(&header));
        assert!(parse_clip_data_header(&bytes[..0x13]).is_none());
    }

    #[test]
    fn validates_clip_data_headers() {
        let valid = ClipDataHeader {
            handle: 0x1234_5678,
            lock_count: 0,
            data_size: 32,
        };
        assert!(valid_clip_data_header(&valid));
        let bad_handle = |handle| ClipDataHeader { handle, ..valid };
        assert!(!valid_clip_data_header(&bad_handle(0)));
        assert!(!valid_clip_data_header(&bad_handle(0x1_0000_0000)));
        assert!(!valid_clip_data_header(&bad_handle(0x1234_0000)));
        let bad_size = |data_size| ClipDataHeader { data_size, ..valid };
        assert!(!valid_clip_data_header(&bad_size(0)));
        assert!(!valid_clip_data_header(&bad_size(MAX_DATA as u32 + 1)));
        assert!(valid_clip_data_header(&bad_size(MAX_DATA as u32)));
    }

    #[test]
    fn aligns_small_pool_hits() {
        // A properly aligned x64 pool header has its tag at +4.
        assert_eq!(small_pool_header(0x1004), Some(0x1000));
        assert_eq!(small_pool_body(0x1004), Some(0x1010));
        // A header that would not be 16-byte aligned is not an allocation.
        assert_eq!(small_pool_header(0x1000), None);
        assert_eq!(small_pool_body(0x1008), None);
        assert_eq!(small_pool_body(0x2), None);
        assert_eq!(small_pool_body(0), None);
    }

    #[test]
    fn bounds_small_pool_bodies_by_allocation_size() {
        // One 16-byte header, a 0x14-byte body header, and 0x1C bytes of data.
        assert!(pool_size_fits(0x40, 0x1C));
        assert!(!pool_size_fits(0x3F, 0x1C));
        // A size that does not even hold the headers leaves no room.
        assert!(!pool_size_fits(0x10, 1));
        // The largest possible data size needs the whole 32-bit address
        // range's worth of allocation, and one byte less is not enough.
        let required = POOL_HEADER_SIZE_X64 + CLIP_DATA_HEADER_SIZE as u64 + u32::MAX as u64;
        assert!(pool_size_fits(required, u32::MAX));
        assert!(!pool_size_fits(required - 1, u32::MAX));
    }
}
