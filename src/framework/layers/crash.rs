//! Windows crash dump layer.
//!
//! A crash dump opens with a header giving the page directory base and a
//! description of which physical pages the file contains. Two body formats are
//! supported: a full dump, whose header lists runs of contiguous pages, and a
//! bitmap dump, which carries a bitmap with one bit per present page.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::HashMap;
use std::io::Write;

use crate::error::{Result, VolatilityError};
use crate::framework::layers::LayerContainer;
use crate::framework::layers::segmented::{Segment, SegmentedLayer};

const PAGE_SIZE: u64 = 0x1000;

/// `PAGE`, opening every crash dump.
const SIGNATURE: u32 = 0x4547_4150;
/// `DUMP`, marking a 32-bit dump.
const VALID_DUMP_32: u32 = 0x504D_5544;
/// `DU64`, marking a 64-bit dump.
const VALID_DUMP_64: u32 = 0x3436_5544;

/// Dump body formats this layer can read.
///
/// 0x5 is needed for 32-bit bitmaps too, and the `_SUMMARY_DUMP` that describes
/// a bitmap dump is shared between 32- and 64-bit.
const DUMP_TYPE_FULL: u32 = 0x1;
const DUMP_TYPE_BITMAP: u32 = 0x5;

/// Field offsets within the dump header. These are fixed by the on-disk format
/// and differ between the 32- and 64-bit variants.
struct HeaderLayout {
    /// Offset of `DirectoryTableBase`.
    directory_table_base: u64,
    /// Width of `DirectoryTableBase` and of the run fields.
    word: usize,
    /// Offset of the physical memory descriptor.
    physical_memory_block: u64,
    /// Offset of `DumpType`.
    dump_type: u64,
    /// Bytes of header before the dump body begins.
    header_size: u64,
    /// Offset of the run array within the physical memory descriptor.
    runs_offset: u64,
    /// Offset of `MajorVersion`.
    major_version: u64,
    /// Offset of `MinorVersion`.
    minor_version: u64,
    /// Offset of `PfnDataBase`.
    pfn_data_base: u64,
    /// Offset of `PsLoadedModuleList`.
    ps_loaded_module_list: u64,
    /// Offset of `PsActiveProcessHead`.
    ps_active_process_head: u64,
    /// Offset of `MachineImageType`.
    machine_image_type: u64,
    /// Offset of `NumberProcessors`.
    number_processors: u64,
    /// Offset of `KdDebuggerDataBlock`.
    kd_debugger_data_block: u64,
    /// Offset of `PaeEnabled`, which only the 32-bit header carries.
    pae_enabled: Option<u64>,
    /// Offset of `NumberOfPages` in the physical memory descriptor.
    number_of_pages: u64,
    /// Offset of the 64-bit `NumberOfPages` (the 32-bit one is at
    /// `number_of_pages`).
    number_of_pages_64: Option<u64>,
    /// Offset of `Comment`.
    comment: u64,
    /// Offset of `RequiredDumpSpace`.
    required_dump_space: u64,
    /// Offset of `SystemTime`.
    system_time: u64,
    /// How many runs fit in the physical memory descriptor.
    run_capacity: usize,
}

const LAYOUT_32: HeaderLayout = HeaderLayout {
    directory_table_base: 0x10,
    word: 4,
    physical_memory_block: 0x64,
    dump_type: 0xF88,
    header_size: 0x1000,
    runs_offset: 8,
    major_version: 0x08,
    minor_version: 0x0C,
    pfn_data_base: 0x14,
    ps_loaded_module_list: 0x18,
    ps_active_process_head: 0x1C,
    machine_image_type: 0x20,
    number_processors: 0x24,
    kd_debugger_data_block: 0x60,
    pae_enabled: Some(0x5C),
    number_of_pages: 0x68,
    number_of_pages_64: None,
    comment: 0x820,
    required_dump_space: 0xFA0,
    system_time: 0xFC0,
    run_capacity: 86,
};

const LAYOUT_64: HeaderLayout = HeaderLayout {
    directory_table_base: 0x10,
    word: 8,
    physical_memory_block: 0x88,
    dump_type: 0xF98,
    header_size: 0x2000,
    runs_offset: 0x10,
    major_version: 0x08,
    minor_version: 0x0C,
    pfn_data_base: 0x18,
    ps_loaded_module_list: 0x20,
    ps_active_process_head: 0x28,
    machine_image_type: 0x30,
    number_processors: 0x34,
    kd_debugger_data_block: 0x80,
    pae_enabled: None,
    number_of_pages: 0x8C,
    number_of_pages_64: Some(0x90),
    comment: 0xFB0,
    required_dump_space: 0xFA0,
    system_time: 0xFA8,
    run_capacity: 43,
};

/// Largest comment the header can hold, with the terminating NUL written into
/// the byte after it.
const MAX_COMMENT_BYTES: usize = 127;

/// Default chunk size for streaming a dump body out.
pub const DEFAULT_DUMP_BLOCK_SIZE: usize = 5 * 1024 * 1024;

/// Largest chunk a writer allocates at a time, bounding memory use when a
/// caller names an enormous block size.
pub const MAX_DUMP_BLOCK_SIZE: usize = 64 * 1024 * 1024;

/// How far beyond four times the mapped bytes a merged spanning run may reach
/// before it is treated as an absurd span rather than a sparse address space.
const SPAN_SLACK_BYTES: u64 = 16 * 1024 * 1024;

fn layout_for(is_64bit: bool) -> &'static HeaderLayout {
    if is_64bit { &LAYOUT_64 } else { &LAYOUT_32 }
}

/// What the header told us about a dump.
#[derive(Debug, Clone)]
pub struct CrashHeader {
    pub is_64bit: bool,
    /// The page directory base, which the Intel layer needs.
    pub directory_table_base: u64,
    pub dump_type: u32,
}

fn read_u32(layers: &LayerContainer, layer: &str, offset: u64) -> Result<u32> {
    let data = layers.read(layer, offset, 4, false)?;
    Ok(u32::from_le_bytes(data.try_into().unwrap()))
}

fn read_word(layers: &LayerContainer, layer: &str, offset: u64, width: usize) -> Result<u64> {
    let data = layers.read(layer, offset, width, false)?;
    let mut buffer = [0u8; 8];
    buffer[..width].copy_from_slice(&data);
    Ok(u64::from_le_bytes(buffer))
}

/// Read and validate a crash dump header.
pub fn check_header(layers: &LayerContainer, layer: &str) -> Result<CrashHeader> {
    let signature = read_u32(layers, layer, 0)
        .map_err(|_| VolatilityError::layer(layer, "Could not read crash dump header"))?;
    if signature != SIGNATURE {
        return Err(VolatilityError::layer(
            layer,
            format!("Bad crash dump signature {signature:#x}"),
        ));
    }

    let valid_dump = read_u32(layers, layer, 4)?;
    let is_64bit = match valid_dump {
        VALID_DUMP_64 => true,
        VALID_DUMP_32 => false,
        other => {
            return Err(VolatilityError::layer(
                layer,
                format!("Invalid crash dump marker {other:#x}"),
            ));
        }
    };

    let layout = if is_64bit { &LAYOUT_64 } else { &LAYOUT_32 };
    let directory_table_base = read_word(layers, layer, layout.directory_table_base, layout.word)?;
    let dump_type = read_u32(layers, layer, layout.dump_type)?;

    Ok(CrashHeader {
        is_64bit,
        directory_table_base,
        dump_type,
    })
}

/// A Windows crash format TranslationLayer.
///
/// This TranslationLayer supports Microsoft complete memory dump files. It
/// currently does not support kernel or small memory dump files.
/// Read the header, extract the DTB, verify the format is supported, and then
/// load the segments, which needs the base layer before it will work.
pub fn build(
    layers: &LayerContainer,
    name: impl Into<String>,
    base_layer: impl Into<String>,
) -> Result<(SegmentedLayer, CrashHeader)> {
    let name = name.into();
    let base_layer = base_layer.into();
    let header = check_header(layers, &base_layer)?;
    let layout = if header.is_64bit {
        &LAYOUT_64
    } else {
        &LAYOUT_32
    };

    let segments = match header.dump_type {
        DUMP_TYPE_FULL => full_dump_segments(layers, &base_layer, layout)?,
        DUMP_TYPE_BITMAP => bitmap_dump_segments(layers, &base_layer, layout)?,
        other => {
            return Err(VolatilityError::layer(
                &name,
                format!("Unsupported crash dump format {other:#x}"),
            ));
        }
    };

    let mut metadata = HashMap::new();
    metadata.insert("os".to_string(), "Windows".to_string());
    metadata.insert(
        "architecture".to_string(),
        if header.is_64bit {
            "Intel64"
        } else {
            "Intel32"
        }
        .to_string(),
    );

    let kind = if header.is_64bit {
        "WindowsCrashDump64Layer"
    } else {
        "WindowsCrashDump32Layer"
    };
    let layer = SegmentedLayer::new(name, base_layer, segments, metadata).map(|layer| {
        layer
            .of_kind(kind)
            .in_module("volatility3.framework.layers.crash")
    })?;
    Ok((layer, header))
}

/// A full dump lists runs of contiguous physical pages, laid out in the file in
/// the order the runs are declared.
fn full_dump_segments(
    layers: &LayerContainer,
    layer: &str,
    layout: &HeaderLayout,
) -> Result<Vec<Segment>> {
    let block = layout.physical_memory_block;
    let number_of_runs = read_u32(layers, layer, block)? as u64;

    if number_of_runs == 0 || number_of_runs > 0x10000 {
        return Err(VolatilityError::layer(
            layer,
            format!("Implausible run count {number_of_runs} in crash dump header"),
        ));
    }

    let mut segments = Vec::new();
    // The body starts immediately after the header. Each run's pages follow the
    // previous run's in file order.
    let mut file_offset = layout.header_size;

    for index in 0..number_of_runs {
        let run = block + layout.runs_offset + index * (layout.word as u64 * 2);
        let base_page = read_word(layers, layer, run, layout.word)?;
        let page_count = read_word(layers, layer, run + layout.word as u64, layout.word)?;
        if page_count == 0 {
            continue;
        }

        let length = page_count * PAGE_SIZE;
        segments.push(Segment::linear(base_page * PAGE_SIZE, file_offset, length));
        file_offset += length;
    }

    if segments.is_empty() {
        return Err(VolatilityError::layer(
            layer,
            "Crash dump has no memory runs",
        ));
    }
    Ok(segments)
}

/// A bitmap dump carries one bit per physical page, set when the page is
/// present in the file. Present pages are stored back-to-back, so a run of set
/// bits becomes one segment.
fn bitmap_dump_segments(
    layers: &LayerContainer,
    layer: &str,
    layout: &HeaderLayout,
) -> Result<Vec<Segment>> {
    // The bitmap header sits at the start of the dump body. It records where
    // the pages themselves begin, how many of them are present, and how many
    // pages the bitmap covers, which is the one that says how long it is.
    let summary = layout.header_size;
    let header_size = read_word(layers, layer, summary + 0x20, 8)?;
    let bitmap_size = read_word(layers, layer, summary + 0x30, 8)?;

    if bitmap_size == 0 || bitmap_size > 1 << 32 {
        return Err(VolatilityError::layer(
            layer,
            format!("Implausible bitmap size {bitmap_size} in crash dump"),
        ));
    }

    // The bitmap is read as a run of thirty two bit words, and the last word
    // is read whole even where the page count does not fill it. That is how
    // the reference implementation reads it, and it means a run reaching the
    // end of the bitmap is closed at the end of that word.
    let words = bitmap_size.div_ceil(32);
    let bitmap = layers.read(layer, summary + 0x38, (words * 4) as usize, true)?;
    let covered = words * 32;

    let mut segments = Vec::new();
    // Present pages are packed in the file starting at header_size, in bitmap
    // order, so the file offset advances once per present page regardless of
    // where the gaps fall.
    let mut file_offset = header_size;
    let mut run_start: Option<u64> = None;
    let mut run_file_offset = 0u64;

    for page in 0..covered {
        let byte = bitmap[(page / 8) as usize];
        let present = byte & (1 << (page % 8)) != 0;

        match (present, run_start) {
            (true, None) => {
                run_start = Some(page);
                run_file_offset = file_offset;
                file_offset += PAGE_SIZE;
            }
            (true, Some(_)) => file_offset += PAGE_SIZE,
            (false, Some(start)) => {
                segments.push(Segment::linear(
                    start * PAGE_SIZE,
                    run_file_offset,
                    (page - start) * PAGE_SIZE,
                ));
                run_start = None;
            }
            (false, None) => {}
        }
    }

    // A run reaching the end of the bitmap is closed off here.
    if let Some(start) = run_start {
        segments.push(Segment::linear(
            start * PAGE_SIZE,
            run_file_offset,
            (covered - start) * PAGE_SIZE,
        ));
    }

    if segments.is_empty() {
        return Err(VolatilityError::layer(
            layer,
            "Crash dump bitmap marks no pages present",
        ));
    }
    Ok(segments)
}

/// One contiguous run of physical pages in a full crash dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalRun {
    /// First physical page number (the address is this times 4096).
    pub base_page: u64,
    /// How many consecutive pages the run contains.
    pub page_count: u64,
}

/// Everything the writer needs to build a full crash dump header.
///
/// The reader's own header is [`CrashHeader`]; this describes the header to
/// write, including the physical runs whose pages follow it in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashDumpHeader {
    pub is_64bit: bool,
    pub major_version: u16,
    pub minor_version: u16,
    pub directory_table_base: u64,
    pub pfn_data_base: u64,
    pub ps_loaded_module_list: u64,
    pub ps_active_process_head: u64,
    pub machine_image_type: u16,
    pub number_processors: u32,
    pub kd_debugger_data_block: u64,
    pub pae_enabled: bool,
    pub system_time: u64,
    pub comment: String,
    pub runs: Vec<PhysicalRun>,
}

fn write_u32(data: &mut [u8], offset: u64, value: u32) {
    let at = offset as usize;
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(data: &mut [u8], offset: u64, value: u64) {
    let at = offset as usize;
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_word(data: &mut [u8], offset: u64, value: u64, width: usize) {
    if width == 4 {
        write_u32(data, offset, value as u32);
    } else {
        write_u64(data, offset, value);
    }
}

impl CrashDumpHeader {
    /// The size of the header the dump opens with.
    pub fn header_size(&self) -> u64 {
        layout_for(self.is_64bit).header_size
    }

    /// Validate the runs and add up how many pages they describe.
    fn validate_runs(&self, layout: &HeaderLayout) -> Result<(u64, u64)> {
        if self.runs.is_empty() {
            return Err(VolatilityError::Other(
                "A crash dump must contain at least one physical memory run".to_string(),
            ));
        }
        if self.runs.len() > layout.run_capacity {
            return Err(VolatilityError::Other(format!(
                "Too many physical memory runs ({}) for a {}-bit crash dump header, which holds at most {}",
                self.runs.len(),
                if self.is_64bit { 64 } else { 32 },
                layout.run_capacity
            )));
        }

        let mut total_pages = 0u64;
        for (index, run) in self.runs.iter().enumerate() {
            if run.page_count == 0 {
                return Err(VolatilityError::Other(format!(
                    "Physical memory run {index} has no pages"
                )));
            }
            if !self.is_64bit {
                if run.base_page > u32::MAX as u64 {
                    return Err(VolatilityError::Other(format!(
                        "Physical memory run {index} base page {:#x} does not fit in a 32-bit header",
                        run.base_page
                    )));
                }
                if run.page_count > u32::MAX as u64 {
                    return Err(VolatilityError::Other(format!(
                        "Physical memory run {index} page count {:#x} does not fit in a 32-bit header",
                        run.page_count
                    )));
                }
            }
            run.base_page.checked_mul(PAGE_SIZE).ok_or_else(|| {
                VolatilityError::Other(format!(
                    "Physical memory run {index} base page overflows the address space"
                ))
            })?;
            run.page_count.checked_mul(PAGE_SIZE).ok_or_else(|| {
                VolatilityError::Other(format!(
                    "Physical memory run {index} size overflows the address space"
                ))
            })?;
            run.base_page.checked_add(run.page_count).ok_or_else(|| {
                VolatilityError::Other(format!(
                    "Physical memory run {index} ends past the end of the address space"
                ))
            })?;
            total_pages = total_pages.checked_add(run.page_count).ok_or_else(|| {
                VolatilityError::Other("The total page count overflows".to_string())
            })?;
        }
        if !self.is_64bit && total_pages > u32::MAX as u64 {
            return Err(VolatilityError::Other(format!(
                "The total page count {total_pages:#x} does not fit in a 32-bit header"
            )));
        }

        let total_bytes = total_pages
            .checked_mul(PAGE_SIZE)
            .ok_or_else(|| VolatilityError::Other("The total dump size overflows".to_string()))?;
        layout.header_size.checked_add(total_bytes).ok_or_else(|| {
            VolatilityError::Other("The required dump space overflows".to_string())
        })?;
        Ok((total_pages, total_bytes))
    }

    /// Encode the header as a zero-filled buffer of the format's header size.
    ///
    /// Every field is little-endian. Fields the writer has no value for, such
    /// as the bug check parameters, the context record and the exception
    /// record, are left zero.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let layout = layout_for(self.is_64bit);
        if self.comment.len() > MAX_COMMENT_BYTES {
            return Err(VolatilityError::Other(format!(
                "The crash dump comment is {} bytes long, which is more than the {MAX_COMMENT_BYTES} bytes the header can hold",
                self.comment.len()
            )));
        }
        let (total_pages, _total_bytes) = self.validate_runs(layout)?;
        let required_dump_space = layout
            .header_size
            .checked_add(total_pages.checked_mul(PAGE_SIZE).ok_or_else(|| {
                VolatilityError::Other("The total dump size overflows".to_string())
            })?)
            .ok_or_else(|| {
                VolatilityError::Other("The required dump space overflows".to_string())
            })?;

        let mut data = vec![0u8; layout.header_size as usize];
        data[0..4].copy_from_slice(&SIGNATURE.to_le_bytes());
        let valid_dump = if self.is_64bit {
            VALID_DUMP_64
        } else {
            VALID_DUMP_32
        };
        data[4..8].copy_from_slice(&valid_dump.to_le_bytes());
        write_u32(&mut data, layout.major_version, self.major_version as u32);
        write_u32(&mut data, layout.minor_version, self.minor_version as u32);
        write_word(
            &mut data,
            layout.directory_table_base,
            self.directory_table_base,
            layout.word,
        );
        write_word(
            &mut data,
            layout.pfn_data_base,
            self.pfn_data_base,
            layout.word,
        );
        write_word(
            &mut data,
            layout.ps_loaded_module_list,
            self.ps_loaded_module_list,
            layout.word,
        );
        write_word(
            &mut data,
            layout.ps_active_process_head,
            self.ps_active_process_head,
            layout.word,
        );
        write_u32(
            &mut data,
            layout.machine_image_type,
            self.machine_image_type as u32,
        );
        write_u32(&mut data, layout.number_processors, self.number_processors);
        write_word(
            &mut data,
            layout.kd_debugger_data_block,
            self.kd_debugger_data_block,
            layout.word,
        );
        if let Some(offset) = layout.pae_enabled {
            data[offset as usize] = u8::from(self.pae_enabled);
        }

        let block = layout.physical_memory_block;
        write_u32(&mut data, block, self.runs.len() as u32);
        // The 64-bit descriptor stores NumberOfPages as a u32 at 0x8C and as a
        // u64 at 0x90; the u32 sits where the real structure has padding, so
        // writing both is safe and satisfies either reading of the layout.
        write_u32(
            &mut data,
            layout.number_of_pages,
            (total_pages & u32::MAX as u64) as u32,
        );
        if let Some(offset) = layout.number_of_pages_64 {
            write_u64(&mut data, offset, total_pages);
        }
        let runs_at = block + layout.runs_offset;
        let run_size = (layout.word * 2) as u64;
        for (index, run) in self.runs.iter().enumerate() {
            let at = runs_at + index as u64 * run_size;
            write_word(&mut data, at, run.base_page, layout.word);
            write_word(
                &mut data,
                at + layout.word as u64,
                run.page_count,
                layout.word,
            );
        }

        write_u32(&mut data, layout.dump_type, DUMP_TYPE_FULL);
        write_u64(&mut data, layout.required_dump_space, required_dump_space);
        write_u64(&mut data, layout.system_time, self.system_time);

        let comment_at = layout.comment as usize;
        data[comment_at..comment_at + self.comment.len()].copy_from_slice(self.comment.as_bytes());
        data[comment_at + self.comment.len()] = 0;

        Ok(data)
    }
}

/// Turn a physical layer's mapped byte regions into page-aligned runs.
///
/// Start addresses are rounded down, ends up, empty regions dropped, and
/// overlapping or adjacent page ranges merged. If there are more runs than the
/// header can list, one run spanning from the first start page to the last end
/// page is returned instead; the pages inside it that were not mapped are
/// written as zeroes by [`write_dump`]. A span that would overflow or is
/// absurdly larger than the bytes actually mapped is refused rather than
/// producing a mostly-empty file.
pub fn runs_from_regions(regions: &[(u64, u64)], is_64bit: bool) -> Result<Vec<PhysicalRun>> {
    let layout = layout_for(is_64bit);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut mapped_bytes: u64 = 0;

    for &(offset, length) in regions {
        if length == 0 {
            continue;
        }
        let end = offset.checked_add(length).ok_or_else(|| {
            VolatilityError::Other(format!(
                "Mapped region at {offset:#x} with length {length:#x} overflows the physical address space"
            ))
        })?;
        let start_page = offset / PAGE_SIZE;
        let end_page = end.div_ceil(PAGE_SIZE);
        if end_page > start_page {
            ranges.push((start_page, end_page));
            mapped_bytes = mapped_bytes
                .checked_add(length)
                .ok_or_else(|| VolatilityError::Other("Mapped byte count overflows".to_string()))?;
        }
    }

    if ranges.is_empty() {
        return Err(VolatilityError::Other(
            "The physical memory layer has no mapped regions to convert".to_string(),
        ));
    }

    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }

    if merged.len() <= layout.run_capacity {
        return Ok(merged
            .into_iter()
            .map(|(start, end)| PhysicalRun {
                base_page: start,
                page_count: end - start,
            })
            .collect());
    }

    let too_many = |detail: String| {
        VolatilityError::Other(format!(
            "Too many mapped regions ({}) to fit in a crash dump header ({} runs maximum): {detail}",
            merged.len(),
            layout.run_capacity
        ))
    };
    let first_page = merged.first().map(|range| range.0).unwrap_or(0);
    let last_page = merged.last().map(|range| range.1).unwrap_or(0);
    let span_pages = last_page
        .checked_sub(first_page)
        .ok_or_else(|| too_many("the span underflows".to_string()))?;
    let span_bytes = span_pages
        .checked_mul(PAGE_SIZE)
        .ok_or_else(|| too_many("the span overflows the physical address space".to_string()))?;
    let allowed = mapped_bytes
        .saturating_mul(4)
        .saturating_add(SPAN_SLACK_BYTES);
    if span_bytes > allowed {
        return Err(too_many(format!(
            "the {span_bytes:#x}-byte span between the first and last region is too large to merge (mapped bytes {mapped_bytes:#x})"
        )));
    }
    if !is_64bit && (first_page > u32::MAX as u64 || span_pages > u32::MAX as u64) {
        return Err(too_many(
            "the merged run does not fit in a 32-bit header".to_string(),
        ));
    }
    Ok(vec![PhysicalRun {
        base_page: first_page,
        page_count: span_pages,
    }])
}

/// Merge mapped byte intervals into sorted, non-overlapping ranges.
fn merged_intervals(regions: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    for (start, length) in regions {
        if length == 0 {
            continue;
        }
        let end = start.saturating_add(length);
        if end > start {
            intervals.push((start, end));
        }
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

/// Fill one output chunk from the physical layer, leaving unbacked bytes zero.
///
/// `start` is the physical address the chunk begins at. Mapped ranges are read
/// whole; if a read fails, the range is retried a page at a time so a partial
/// final page keeps the bytes that do exist and anything unreadable stays zero.
fn fill_chunk(
    layer: &dyn crate::framework::layers::DataLayer,
    layers: &LayerContainer,
    regions: &[(u64, u64)],
    start: u64,
    chunk: &mut [u8],
) {
    if chunk.is_empty() {
        return;
    }
    let end = start.saturating_add(chunk.len() as u64);
    let mut index = regions.partition_point(|&(_, region_end)| region_end <= start);
    while index < regions.len() {
        let (region_start, region_end) = regions[index];
        if region_start >= end {
            break;
        }
        let from = region_start.max(start);
        let to = region_end.min(end);
        if to > from {
            let length = (to - from) as usize;
            match layer.read(layers, from, length, false) {
                Ok(bytes) => {
                    let count = bytes.len().min(length);
                    let dest = (from - start) as usize;
                    chunk[dest..dest + count].copy_from_slice(&bytes[..count]);
                }
                Err(_) => {
                    let mut page = from & !(PAGE_SIZE - 1);
                    while page < to {
                        let page_end = page.saturating_add(PAGE_SIZE).min(to);
                        let page_from = page.max(from);
                        if page_end > page_from {
                            let page_length = (page_end - page_from) as usize;
                            fill_readable_prefix(
                                layer,
                                layers,
                                page_from,
                                page_length,
                                start,
                                chunk,
                            );
                        }
                        match page.checked_add(PAGE_SIZE) {
                            Some(next) => page = next,
                            None => break,
                        }
                    }
                }
            }
        }
        index += 1;
    }
}

/// Copy whatever leading bytes of a failed page read can still be read.
///
/// A file cut off partway through its final page rejects a full-page read even
/// though the earlier bytes are there. The longest readable prefix is found by
/// bisection, and whatever is left stays zero.
fn fill_readable_prefix(
    layer: &dyn crate::framework::layers::DataLayer,
    layers: &LayerContainer,
    from: u64,
    length: usize,
    chunk_start: u64,
    chunk: &mut [u8],
) {
    let mut copy = |data: &[u8]| {
        let count = data
            .len()
            .min(chunk.len().saturating_sub((from - chunk_start) as usize));
        let dest = (from - chunk_start) as usize;
        chunk[dest..dest + count].copy_from_slice(&data[..count]);
    };
    if let Ok(bytes) = layer.read(layers, from, length, false) {
        copy(&bytes);
        return;
    }
    if length <= 1 {
        return;
    }
    let mut low = 0usize;
    let mut high = length;
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if layer.read(layers, from, middle, false).is_ok() {
            low = middle;
        } else {
            high = middle;
        }
    }
    if low > 0 {
        if let Ok(bytes) = layer.read(layers, from, low, false) {
            copy(&bytes);
        }
    }
}

/// Write a complete full crash dump: the encoded header followed by the body.
///
/// The body is the header's runs in declared order, each `page_count * 4096`
/// bytes, read from `physical_layer`. Pages the layer does not have mapped,
/// bytes a read fails to return, and the tail of a final partial page are
/// written as zeroes rather than aborting the dump. The body is streamed in
/// chunks no larger than `blocksize` (a zero block size uses
/// [`DEFAULT_DUMP_BLOCK_SIZE`]). Returns the total bytes written.
pub fn write_dump(
    layers: &LayerContainer,
    physical_layer: &str,
    header: &CrashDumpHeader,
    out: &mut impl Write,
    blocksize: usize,
) -> Result<u64> {
    let encoded = header.encode()?;
    let header_size = encoded.len() as u64;
    out.write_all(&encoded)?;

    let blocksize = if blocksize == 0 {
        DEFAULT_DUMP_BLOCK_SIZE
    } else {
        blocksize.min(MAX_DUMP_BLOCK_SIZE)
    };
    let layer = layers.get(physical_layer)?;
    let regions = merged_intervals(layer.mapped_regions(layers));

    let mut written = header_size;
    for run in &header.runs {
        let run_start = run.base_page.checked_mul(PAGE_SIZE).ok_or_else(|| {
            VolatilityError::Other("A physical memory run overflows the address space".to_string())
        })?;
        let run_bytes = run.page_count.checked_mul(PAGE_SIZE).ok_or_else(|| {
            VolatilityError::Other("A physical memory run overflows the address space".to_string())
        })?;
        let run_end = run_start.checked_add(run_bytes).ok_or_else(|| {
            VolatilityError::Other("A physical memory run overflows the address space".to_string())
        })?;
        let mut cursor = run_start;
        while cursor < run_end {
            let chunk_len = (run_end - cursor).min(blocksize as u64) as usize;
            let mut chunk = vec![0u8; chunk_len];
            fill_chunk(layer.as_ref(), layers, &regions, cursor, &mut chunk);
            out.write_all(&chunk)?;
            written = written.checked_add(chunk_len as u64).ok_or_else(|| {
                VolatilityError::Other("The crash dump size overflows".to_string())
            })?;
            cursor += chunk_len as u64;
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::DataLayer;
    use crate::framework::layers::physical::BufferLayer;
    use std::sync::Arc;

    /// Build a synthetic 64-bit full crash dump with two runs.
    fn build_full_dump() -> Vec<u8> {
        let mut data = vec![0u8; LAYOUT_64.header_size as usize + 3 * PAGE_SIZE as usize];
        data[0..4].copy_from_slice(&SIGNATURE.to_le_bytes());
        data[4..8].copy_from_slice(&VALID_DUMP_64.to_le_bytes());
        data[0x10..0x18].copy_from_slice(&0x1AB000u64.to_le_bytes());
        data[LAYOUT_64.dump_type as usize..LAYOUT_64.dump_type as usize + 4]
            .copy_from_slice(&DUMP_TYPE_FULL.to_le_bytes());

        let block = LAYOUT_64.physical_memory_block as usize;
        data[block..block + 4].copy_from_slice(&2u32.to_le_bytes());

        let runs = block + LAYOUT_64.runs_offset as usize;
        // Run 0: one page at physical page 0.
        data[runs..runs + 8].copy_from_slice(&0u64.to_le_bytes());
        data[runs + 8..runs + 16].copy_from_slice(&1u64.to_le_bytes());
        // Run 1: two pages at physical page 0x10, leaving a hole between them.
        data[runs + 16..runs + 24].copy_from_slice(&0x10u64.to_le_bytes());
        data[runs + 24..runs + 32].copy_from_slice(&2u64.to_le_bytes());

        // Body: page for run 0, then two pages for run 1.
        let body = LAYOUT_64.header_size as usize;
        data[body] = 0xAA;
        data[body + PAGE_SIZE as usize] = 0xBB;
        data[body + 2 * PAGE_SIZE as usize] = 0xCC;
        data
    }

    #[test]
    fn reads_a_full_dump_through_its_runs() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", build_full_dump())));

        let (layer, header) = build(&layers, "crash", "base").unwrap();
        assert!(header.is_64bit);
        assert_eq!(header.directory_table_base, 0x1AB000);
        assert_eq!(header.dump_type, DUMP_TYPE_FULL);

        // Run 0 maps physical 0. Run 1 maps physical 0x10000 onwards.
        assert_eq!(layer.read(&layers, 0, 1, false).unwrap(), vec![0xAA]);
        assert_eq!(layer.read(&layers, 0x10000, 1, false).unwrap(), vec![0xBB]);
        assert_eq!(layer.read(&layers, 0x11000, 1, false).unwrap(), vec![0xCC]);

        // The gap between the runs is genuinely absent, not silently zero.
        assert!(layer.read(&layers, 0x1000, 1, false).is_err());
    }

    /// Build a synthetic bitmap dump: pages 0, 1 and 3 present.
    fn build_bitmap_dump() -> Vec<u8> {
        let body_start = LAYOUT_64.header_size;
        let bitmap_header = body_start + 0x38;
        let data_start = bitmap_header + 0x1000;
        let mut data = vec![0u8; (data_start + 3 * PAGE_SIZE) as usize];

        data[0..4].copy_from_slice(&SIGNATURE.to_le_bytes());
        data[4..8].copy_from_slice(&VALID_DUMP_64.to_le_bytes());
        data[LAYOUT_64.dump_type as usize..LAYOUT_64.dump_type as usize + 4]
            .copy_from_slice(&DUMP_TYPE_BITMAP.to_le_bytes());

        let summary = body_start as usize;
        // HeaderSize says where the pages start, Pages how many are present,
        // and BitmapSize how many pages the bitmap covers.
        data[summary + 0x20..summary + 0x28].copy_from_slice(&data_start.to_le_bytes());
        data[summary + 0x28..summary + 0x30].copy_from_slice(&3u64.to_le_bytes());
        data[summary + 0x30..summary + 0x38].copy_from_slice(&4u64.to_le_bytes());
        // Bits 0, 1 and 3 set: pages 0, 1 and 3 are present.
        data[summary + 0x38] = 0b1011;

        data[data_start as usize] = 0x11;
        data[(data_start + PAGE_SIZE) as usize] = 0x22;
        data[(data_start + 2 * PAGE_SIZE) as usize] = 0x33;
        data
    }

    #[test]
    fn reads_a_bitmap_dump_and_skips_absent_pages() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", build_bitmap_dump())));

        let (layer, header) = build(&layers, "crash", "base").unwrap();
        assert_eq!(header.dump_type, DUMP_TYPE_BITMAP);

        // Pages 0 and 1 form one run. Page 3 is a separate run whose bytes
        // follow immediately in the file despite the gap in address space.
        assert_eq!(layer.read(&layers, 0, 1, false).unwrap(), vec![0x11]);
        assert_eq!(
            layer.read(&layers, PAGE_SIZE, 1, false).unwrap(),
            vec![0x22]
        );
        assert_eq!(
            layer.read(&layers, 3 * PAGE_SIZE, 1, false).unwrap(),
            vec![0x33]
        );

        // Page 2 was not dumped.
        assert!(layer.read(&layers, 2 * PAGE_SIZE, 1, false).is_err());
    }

    #[test]
    fn rejects_files_that_are_not_crash_dumps() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", vec![0u8; 0x3000])));
        assert!(check_header(&layers, "base").is_err());
    }

    fn u32_at(data: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
    }

    fn u64_at(data: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
    }

    fn sample_header64() -> CrashDumpHeader {
        CrashDumpHeader {
            is_64bit: true,
            major_version: 0x1234,
            minor_version: 0x5678,
            directory_table_base: 0x1AB000,
            pfn_data_base: 0x2233_4455_6670_00,
            ps_loaded_module_list: 0x3344_5566_7780_00,
            ps_active_process_head: 0x4455_6677_8890_00,
            machine_image_type: 0x8664,
            number_processors: 7,
            kd_debugger_data_block: 0xFFFF_8000_1234_5000,
            pae_enabled: true,
            system_time: 0x0102_0304_0506_0708,
            comment: "File was converted with Volatility".to_string(),
            runs: vec![
                PhysicalRun {
                    base_page: 0,
                    page_count: 1,
                },
                PhysicalRun {
                    base_page: 0x100,
                    page_count: 2,
                },
            ],
        }
    }

    fn sample_header32() -> CrashDumpHeader {
        CrashDumpHeader {
            is_64bit: false,
            major_version: 0x0F01,
            minor_version: 0x0002,
            directory_table_base: 0x1AB000,
            pfn_data_base: 0x2234_4000,
            ps_loaded_module_list: 0x3344_5000,
            ps_active_process_head: 0x4455_6000,
            machine_image_type: 0x014C,
            number_processors: 2,
            kd_debugger_data_block: 0x8070_0000,
            pae_enabled: true,
            system_time: 0x1112_1314_1516_1718,
            comment: "converted".to_string(),
            runs: vec![
                PhysicalRun {
                    base_page: 0x20,
                    page_count: 1,
                },
                PhysicalRun {
                    base_page: 0x100,
                    page_count: 3,
                },
            ],
        }
    }

    #[test]
    fn x64_header_writes_every_field_at_its_documented_offset() {
        let header = sample_header64();
        let data = header.encode().unwrap();
        assert_eq!(data.len(), 0x2000);
        assert_eq!(&data[0..4], b"PAGE");
        assert_eq!(&data[4..8], b"DU64");
        assert_eq!(u32_at(&data, 0x08), 0x1234);
        assert_eq!(u32_at(&data, 0x0C), 0x5678);
        assert_eq!(u64_at(&data, 0x10), header.directory_table_base);
        assert_eq!(u64_at(&data, 0x18), header.pfn_data_base);
        assert_eq!(u64_at(&data, 0x20), header.ps_loaded_module_list);
        assert_eq!(u64_at(&data, 0x28), header.ps_active_process_head);
        assert_eq!(u32_at(&data, 0x30), 0x8664);
        assert_eq!(u32_at(&data, 0x34), 7);
        // Bug check fields and the version user area are left zero.
        assert!(data[0x38..0x80].iter().all(|byte| *byte == 0));
        assert_eq!(u64_at(&data, 0x80), header.kd_debugger_data_block);
        assert_eq!(u32_at(&data, 0x88), 2);
        assert_eq!(u32_at(&data, 0x8C), 3);
        assert_eq!(u64_at(&data, 0x90), 3);
        assert_eq!(u64_at(&data, 0x98), 0);
        assert_eq!(u64_at(&data, 0xA0), 1);
        assert_eq!(u64_at(&data, 0xA8), 0x100);
        assert_eq!(u64_at(&data, 0xB0), 2);
        // Context and exception records and unused space stay zero.
        assert!(data[0xB8..0xF98].iter().all(|byte| *byte == 0));
        assert_eq!(u32_at(&data, 0xF98), DUMP_TYPE_FULL);
        assert_eq!(u64_at(&data, 0xFA0), 0x2000 + 3 * PAGE_SIZE);
        assert_eq!(u64_at(&data, 0xFA8), header.system_time);
        let comment = header.comment.as_bytes();
        assert_eq!(&data[0xFB0..0xFB0 + comment.len()], comment);
        assert_eq!(data[0xFB0 + comment.len()], 0);
        assert!(
            data[0xFB0 + comment.len() + 1..0x2000]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn x86_header_writes_every_field_at_its_documented_offset_with_pae() {
        let header = sample_header32();
        let data = header.encode().unwrap();
        assert_eq!(data.len(), 0x1000);
        assert_eq!(&data[0..4], b"PAGE");
        assert_eq!(&data[4..8], b"DUMP");
        assert_eq!(u32_at(&data, 0x08), 0x0F01);
        assert_eq!(u32_at(&data, 0x0C), 0x0002);
        assert_eq!(u32_at(&data, 0x10), 0x1AB000);
        assert_eq!(u32_at(&data, 0x14), 0x2234_4000);
        assert_eq!(u32_at(&data, 0x18), 0x3344_5000);
        assert_eq!(u32_at(&data, 0x1C), 0x4455_6000);
        assert_eq!(u32_at(&data, 0x20), 0x014C);
        assert_eq!(u32_at(&data, 0x24), 2);
        assert!(data[0x28..0x5C].iter().all(|byte| *byte == 0));
        assert_eq!(data[0x5C], 1);
        assert_eq!(u32_at(&data, 0x60), 0x8070_0000);
        assert_eq!(u32_at(&data, 0x64), 2);
        assert_eq!(u32_at(&data, 0x68), 4);
        assert_eq!(u32_at(&data, 0x6C), 0x20);
        assert_eq!(u32_at(&data, 0x70), 1);
        assert_eq!(u32_at(&data, 0x74), 0x100);
        assert_eq!(u32_at(&data, 0x78), 3);
        assert!(data[0x7C..0x820].iter().all(|byte| *byte == 0));
        let comment = header.comment.as_bytes();
        assert_eq!(&data[0x820..0x820 + comment.len()], comment);
        assert_eq!(data[0x820 + comment.len()], 0);
        assert!(
            data[0x820 + comment.len() + 1..0xF88]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(u32_at(&data, 0xF88), DUMP_TYPE_FULL);
        assert!(data[0xF8C..0xFA0].iter().all(|byte| *byte == 0));
        assert_eq!(u64_at(&data, 0xFA0), 0x1000 + 4 * PAGE_SIZE);
        assert!(data[0xFA8..0xFC0].iter().all(|byte| *byte == 0));
        assert_eq!(u64_at(&data, 0xFC0), header.system_time);
        assert!(data[0xFC8..0x1000].iter().all(|byte| *byte == 0));

        let mut no_pae = sample_header32();
        no_pae.pae_enabled = false;
        assert_eq!(no_pae.encode().unwrap()[0x5C], 0);
    }

    #[test]
    fn header_rejects_invalid_runs_comments_and_widths() {
        let mut header = sample_header64();
        header.runs.clear();
        assert!(header.encode().is_err());

        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: 0,
        }];
        assert!(header.encode().is_err());

        let mut header = sample_header64();
        header.runs = (0..44u64)
            .map(|index| PhysicalRun {
                base_page: index * 2,
                page_count: 1,
            })
            .collect();
        assert!(header.encode().is_err());

        let mut header = sample_header64();
        header.runs = (0..43u64)
            .map(|index| PhysicalRun {
                base_page: index * 2,
                page_count: 1,
            })
            .collect();
        assert_eq!(header.encode().unwrap().len(), 0x2000);

        header.comment = "a".repeat(128);
        assert!(header.encode().is_err());
        header.comment = "a".repeat(127);
        let data = header.encode().unwrap();
        assert_eq!(u64_at(&data, 0xFA0), 0x2000 + 43 * PAGE_SIZE);
        assert_eq!(data[0xFB0 + 127], 0);

        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: u64::MAX,
            page_count: 1,
        }];
        assert!(header.encode().is_err());

        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: u64::MAX,
        }];
        assert!(header.encode().is_err());

        let mut header = sample_header64();
        header.runs = (0..43)
            .map(|_| PhysicalRun {
                base_page: 0,
                page_count: u64::MAX / PAGE_SIZE,
            })
            .collect();
        assert!(header.encode().is_err());

        let mut header = sample_header32();
        header.runs = (0..87u64)
            .map(|index| PhysicalRun {
                base_page: index * 2,
                page_count: 1,
            })
            .collect();
        assert!(header.encode().is_err());

        header.runs = (0..86u64)
            .map(|index| PhysicalRun {
                base_page: index * 2,
                page_count: 1,
            })
            .collect();
        assert!(header.encode().is_ok());

        let mut header = sample_header32();
        header.runs = vec![PhysicalRun {
            base_page: u32::MAX as u64 + 1,
            page_count: 1,
        }];
        assert!(header.encode().is_err());

        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: u32::MAX as u64 + 1,
        }];
        assert!(header.encode().is_err());

        header.runs = vec![
            PhysicalRun {
                base_page: 0,
                page_count: u32::MAX as u64,
            },
            PhysicalRun {
                base_page: 0x20000,
                page_count: 1,
            },
        ];
        assert!(header.encode().is_err());

        let mut header = sample_header32();
        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: 1,
        }];
        header.comment = "a".repeat(128);
        assert!(header.encode().is_err());
    }

    #[test]
    fn encoded_headers_round_trip_through_the_reader() {
        let header = sample_header64();
        let mut data = header.encode().unwrap();
        data.extend_from_slice(&vec![0xAA; PAGE_SIZE as usize]);
        data.extend_from_slice(&vec![0xBB; PAGE_SIZE as usize]);
        data.extend_from_slice(&vec![0xCC; PAGE_SIZE as usize]);
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", data)));
        let (layer, parsed) = build(&layers, "crash", "base").unwrap();
        assert!(parsed.is_64bit);
        assert_eq!(parsed.directory_table_base, header.directory_table_base);
        assert_eq!(parsed.dump_type, DUMP_TYPE_FULL);
        assert_eq!(layer.segments().len(), 2);
        assert_eq!(layer.read(&layers, 0, 1, false).unwrap(), vec![0xAA]);
        assert_eq!(
            layer.read(&layers, 0x100 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xBB]
        );
        assert_eq!(
            layer.read(&layers, 0x101 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xCC]
        );
        assert!(layer.read(&layers, PAGE_SIZE, 1, false).is_err());
        assert!(layer.read(&layers, 0x102 * PAGE_SIZE, 1, false).is_err());

        let header = sample_header32();
        let mut data = header.encode().unwrap();
        data.extend_from_slice(&vec![0xDD; PAGE_SIZE as usize]);
        data.extend_from_slice(&vec![0xEE; PAGE_SIZE as usize]);
        data.extend_from_slice(&vec![0xFA; PAGE_SIZE as usize]);
        data.extend_from_slice(&vec![0xFB; PAGE_SIZE as usize]);
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", data)));
        let (layer, parsed) = build(&layers, "crash", "base").unwrap();
        assert!(!parsed.is_64bit);
        assert_eq!(parsed.directory_table_base, header.directory_table_base);
        assert_eq!(parsed.dump_type, DUMP_TYPE_FULL);
        assert_eq!(
            layer.read(&layers, 0x20 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xDD]
        );
        assert_eq!(
            layer.read(&layers, 0x100 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xEE]
        );
        assert_eq!(
            layer.read(&layers, 0x102 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xFB]
        );
        assert!(layer.read(&layers, 0, 1, false).is_err());
        assert!(layer.read(&layers, 0x103 * PAGE_SIZE, 1, false).is_err());
    }

    #[test]
    fn runs_from_regions_aligns_sorts_and_merges() {
        let runs = runs_from_regions(
            &[(0x1100, 0x200), (0x0, 0x80), (0x1000, 0x100), (0x5000, 0)],
            true,
        )
        .unwrap();
        assert_eq!(
            runs,
            vec![PhysicalRun {
                base_page: 0,
                page_count: 2
            }]
        );

        let runs = runs_from_regions(&[(0x5000, 0x10), (0x100, 0x100)], true).unwrap();
        assert_eq!(
            runs,
            vec![
                PhysicalRun {
                    base_page: 0,
                    page_count: 1
                },
                PhysicalRun {
                    base_page: 5,
                    page_count: 1
                },
            ]
        );

        assert!(runs_from_regions(&[], true).is_err());
        assert!(runs_from_regions(&[(0, 0)], false).is_err());
    }

    #[test]
    fn runs_from_regions_falls_back_to_a_spanning_run_over_capacity() {
        let mut regions = Vec::new();
        for index in 0..44u64 {
            regions.push((index * 2 * PAGE_SIZE, PAGE_SIZE));
        }
        assert_eq!(
            runs_from_regions(&regions, true).unwrap(),
            vec![PhysicalRun {
                base_page: 0,
                page_count: 87
            }]
        );
        // Eighty-six runs still fit a 32-bit header; forty-four certainly do.
        assert_eq!(runs_from_regions(&regions, false).unwrap().len(), 44);

        for index in 44..86u64 {
            regions.push((index * 2 * PAGE_SIZE, PAGE_SIZE));
        }
        assert_eq!(runs_from_regions(&regions, false).unwrap().len(), 86);
        regions.push((86 * 2 * PAGE_SIZE, PAGE_SIZE));
        assert_eq!(
            runs_from_regions(&regions, false).unwrap(),
            vec![PhysicalRun {
                base_page: 0,
                page_count: 173
            }]
        );

        // A span absurdly larger than the mapped bytes is refused instead of
        // producing an almost-empty multi-gigabyte file.
        let mut regions = Vec::new();
        for index in 0..43u64 {
            regions.push((index * 2 * PAGE_SIZE, PAGE_SIZE));
        }
        regions.push((1u64 << 32, PAGE_SIZE));
        let error = runs_from_regions(&regions, true).unwrap_err().to_string();
        assert!(error.contains("Too many mapped regions"), "{error}");

        // A span whose size overflows is refused with the same complaint.
        let mut regions = Vec::new();
        for index in 0..43u64 {
            regions.push((index * 2 * PAGE_SIZE, PAGE_SIZE));
        }
        regions.push((u64::MAX - PAGE_SIZE, PAGE_SIZE));
        let error = runs_from_regions(&regions, true).unwrap_err().to_string();
        assert!(error.contains("Too many mapped regions"), "{error}");
    }

    fn segmented_layers() -> (LayerContainer, CrashDumpHeader) {
        let mut base_data = vec![0u8; 3 * PAGE_SIZE as usize];
        base_data[..PAGE_SIZE as usize].fill(0xAA);
        base_data[PAGE_SIZE as usize..2 * PAGE_SIZE as usize].fill(0xBB);
        base_data[2 * PAGE_SIZE as usize..3 * PAGE_SIZE as usize].fill(0xCC);
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", base_data)));
        let physical = SegmentedLayer::new(
            "phys",
            "base",
            vec![
                Segment::linear(0, 0, PAGE_SIZE),
                Segment::linear(0x20 * PAGE_SIZE, PAGE_SIZE, 2 * PAGE_SIZE),
            ],
            std::collections::HashMap::new(),
        )
        .unwrap();
        layers.add(Arc::new(physical));
        let phys = layers.get("phys").unwrap();
        let runs = runs_from_regions(&phys.mapped_regions(&layers), true).unwrap();
        let mut header = sample_header64();
        header.runs = runs;
        (layers, header)
    }

    #[test]
    fn write_dump_streams_segmented_physical_memory_into_a_readable_dump() {
        let (layers, header) = segmented_layers();
        assert_eq!(
            header.runs,
            vec![
                PhysicalRun {
                    base_page: 0,
                    page_count: 1
                },
                PhysicalRun {
                    base_page: 0x20,
                    page_count: 2
                },
            ]
        );
        let mut out = Vec::new();
        let written = write_dump(&layers, "phys", &header, &mut out, 0x500).unwrap();
        assert_eq!(written as usize, out.len());
        assert_eq!(written, 0x2000 + 3 * PAGE_SIZE);
        assert_eq!(&out[0..4], b"PAGE");

        let body = 0x2000usize;
        assert_eq!(out[body], 0xAA);
        assert_eq!(out[body + PAGE_SIZE as usize], 0xBB);
        assert_eq!(out[body + 2 * PAGE_SIZE as usize], 0xCC);

        let out_layers = LayerContainer::new();
        out_layers.add(Arc::new(BufferLayer::new("dump", out)));
        let (layer, parsed) = build(&out_layers, "crash", "dump").unwrap();
        assert_eq!(parsed.directory_table_base, header.directory_table_base);
        assert_eq!(parsed.dump_type, DUMP_TYPE_FULL);
        assert!(parsed.is_64bit);
        assert_eq!(layer.read(&out_layers, 0, 1, false).unwrap(), vec![0xAA]);
        assert_eq!(
            layer.read(&out_layers, 0x20 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xBB]
        );
        assert_eq!(
            layer.read(&out_layers, 0x21 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xCC]
        );
        assert!(layer.read(&out_layers, PAGE_SIZE, 1, false).is_err());
        assert!(layer.read(&out_layers, 0x22 * PAGE_SIZE, 1, false).is_err());
    }

    #[test]
    fn write_dump_writes_runs_in_declared_order() {
        let (layers, mut header) = segmented_layers();
        header.runs = vec![
            PhysicalRun {
                base_page: 0x20,
                page_count: 1,
            },
            PhysicalRun {
                base_page: 0,
                page_count: 1,
            },
        ];
        let mut out = Vec::new();
        write_dump(&layers, "phys", &header, &mut out, 0x300).unwrap();
        let body = header.header_size() as usize;
        assert_eq!(out[body], 0xBB);
        assert_eq!(out[body + PAGE_SIZE as usize], 0xAA);

        let out_layers = LayerContainer::new();
        out_layers.add(Arc::new(BufferLayer::new("dump", out)));
        let (layer, _) = build(&out_layers, "crash", "dump").unwrap();
        assert_eq!(
            layer.read(&out_layers, 0x20 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xBB]
        );
        assert_eq!(layer.read(&out_layers, 0, 1, false).unwrap(), vec![0xAA]);
    }

    #[test]
    fn write_dump_zero_fills_unbacked_pages_and_partial_final_pages() {
        let mut base_data = vec![0u8; 2 * PAGE_SIZE as usize];
        base_data[..PAGE_SIZE as usize].fill(0xAB);
        base_data[PAGE_SIZE as usize..].fill(0xCD);
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", base_data)));
        let physical = SegmentedLayer::new(
            "phys",
            "base",
            vec![
                Segment::linear(0, 0, PAGE_SIZE),
                Segment::linear(2 * PAGE_SIZE, PAGE_SIZE, PAGE_SIZE),
            ],
            std::collections::HashMap::new(),
        )
        .unwrap();
        layers.add(Arc::new(physical));
        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: 4,
        }];
        header.comment = String::new();
        let mut out = Vec::new();
        let written = write_dump(&layers, "phys", &header, &mut out, 0x700).unwrap();
        assert_eq!(written, 0x2000 + 4 * PAGE_SIZE);
        let body = 0x2000usize;
        assert_eq!(out[body], 0xAB);
        assert!(
            out[body + PAGE_SIZE as usize..body + 2 * PAGE_SIZE as usize]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(out[body + 2 * PAGE_SIZE as usize], 0xCD);
        assert!(
            out[body + 3 * PAGE_SIZE as usize..body + 4 * PAGE_SIZE as usize]
                .iter()
                .all(|byte| *byte == 0)
        );

        let out_layers = LayerContainer::new();
        out_layers.add(Arc::new(BufferLayer::new("dump", out)));
        let (layer, _) = build(&out_layers, "crash", "dump").unwrap();
        assert_eq!(layer.read(&out_layers, 0, 1, false).unwrap(), vec![0xAB]);
        assert_eq!(
            layer.read(&out_layers, PAGE_SIZE, 1, false).unwrap(),
            vec![0]
        );
        assert_eq!(
            layer.read(&out_layers, 2 * PAGE_SIZE, 1, false).unwrap(),
            vec![0xCD]
        );
        assert_eq!(
            layer.read(&out_layers, 3 * PAGE_SIZE, 1, false).unwrap(),
            vec![0]
        );

        // A final page of which only part exists in the layer is zero-padded.
        let layers = LayerContainer::new();
        let mut data = vec![0u8; 0x1800];
        data.fill(0x5A);
        layers.add(Arc::new(BufferLayer::new("phys", data)));
        let regions = layers.get("phys").unwrap().mapped_regions(&layers);
        let runs = runs_from_regions(&regions, true).unwrap();
        assert_eq!(
            runs,
            vec![PhysicalRun {
                base_page: 0,
                page_count: 2
            }]
        );
        let mut header = sample_header64();
        header.runs = runs;
        header.comment = String::new();
        let mut out = Vec::new();
        let written = write_dump(&layers, "phys", &header, &mut out, 0x300).unwrap();
        assert_eq!(written, 0x2000 + 2 * PAGE_SIZE);
        let body = 0x2000usize;
        assert!(out[body..body + 0x1800].iter().all(|byte| *byte == 0x5A));
        assert!(
            out[body + 0x1800..body + 0x2000]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    /// A layer that says a whole page is mapped but can only read a prefix of
    /// it, the shape of a file cut off inside its final page.
    struct ClippedLayer {
        name: String,
        data: Vec<u8>,
    }

    impl DataLayer for ClippedLayer {
        fn name(&self) -> &str {
            &self.name
        }

        fn minimum_address(&self) -> u64 {
            0
        }

        fn maximum_address(&self) -> u64 {
            (self.data.len() as u64).saturating_sub(1)
        }

        fn mapped_regions(&self, _layers: &LayerContainer) -> Vec<(u64, u64)> {
            vec![(0, PAGE_SIZE)]
        }

        fn is_valid(&self, _layers: &LayerContainer, offset: u64, length: u64) -> bool {
            self.read(_layers, offset, length as usize, false).is_ok()
        }

        fn read(
            &self,
            _layers: &LayerContainer,
            offset: u64,
            length: usize,
            _pad: bool,
        ) -> Result<Vec<u8>> {
            let end = offset.checked_add(length as u64).ok_or_else(|| {
                VolatilityError::invalid_address(&self.name, offset, "Offset overflows")
            })?;
            if end > self.data.len() as u64 {
                return Err(VolatilityError::invalid_address(
                    &self.name,
                    offset,
                    "Offset outside of the layer boundaries",
                ));
            }
            Ok(self.data[offset as usize..end as usize].to_vec())
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[test]
    fn write_dump_salvages_the_readable_prefix_of_a_cut_off_final_page() {
        let layers = LayerContainer::new();
        let mut data = vec![0u8; 0x800];
        data.fill(0x77);
        layers.add(Arc::new(ClippedLayer {
            name: "phys".to_string(),
            data,
        }));
        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: 0,
            page_count: 1,
        }];
        header.comment = String::new();
        let mut out = Vec::new();
        let written = write_dump(&layers, "phys", &header, &mut out, 0x100).unwrap();
        assert_eq!(written, 0x2000 + PAGE_SIZE);
        let body = 0x2000usize;
        assert!(out[body..body + 0x800].iter().all(|byte| *byte == 0x77));
        assert!(
            out[body + 0x800..body + PAGE_SIZE as usize]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn write_dump_output_is_independent_of_block_size() {
        let (layers, header) = segmented_layers();
        let mut reference = Vec::new();
        write_dump(
            &layers,
            "phys",
            &header,
            &mut reference,
            DEFAULT_DUMP_BLOCK_SIZE,
        )
        .unwrap();
        for blocksize in [1usize, 7, 0x333, 0x1000, 0] {
            let mut out = Vec::new();
            let written = write_dump(&layers, "phys", &header, &mut out, blocksize).unwrap();
            assert_eq!(written as usize, out.len());
            assert_eq!(out, reference, "blocksize {blocksize}");
        }
    }

    #[test]
    fn over_capacity_regions_fall_back_to_a_zero_filled_span_for_both_architectures() {
        for (is_64bit, count) in [(true, 44usize), (false, 87usize)] {
            let mut base_data = vec![0u8; count * PAGE_SIZE as usize];
            for index in 0..count {
                base_data[index * PAGE_SIZE as usize..(index + 1) * PAGE_SIZE as usize]
                    .fill((index + 1) as u8);
            }
            let layers = LayerContainer::new();
            layers.add(Arc::new(BufferLayer::new("base", base_data)));
            let segments: Vec<Segment> = (0..count as u64)
                .map(|index| Segment::linear(index * 2 * PAGE_SIZE, index * PAGE_SIZE, PAGE_SIZE))
                .collect();
            let physical =
                SegmentedLayer::new("phys", "base", segments, std::collections::HashMap::new())
                    .unwrap();
            layers.add(Arc::new(physical));
            let phys = layers.get("phys").unwrap();
            let regions = phys.mapped_regions(&layers);
            let runs = runs_from_regions(&regions, is_64bit).unwrap();
            assert_eq!(
                runs,
                vec![PhysicalRun {
                    base_page: 0,
                    page_count: (2 * count - 1) as u64
                }],
                "64-bit={is_64bit}"
            );

            let mut header = if is_64bit {
                sample_header64()
            } else {
                sample_header32()
            };
            header.runs = runs;
            header.comment = String::new();
            let mut out = Vec::new();
            let written = write_dump(&layers, "phys", &header, &mut out, 0x10000).unwrap();
            let header_size = header.header_size();
            assert_eq!(written, header_size + (2 * count as u64 - 1) * PAGE_SIZE);

            let out_layers = LayerContainer::new();
            out_layers.add(Arc::new(BufferLayer::new("dump", out)));
            let (layer, parsed) = build(&out_layers, "crash", "dump").unwrap();
            assert_eq!(parsed.is_64bit, is_64bit);
            assert_eq!(parsed.dump_type, DUMP_TYPE_FULL);
            for index in 0..count as u64 {
                let mapped = layer
                    .read(&out_layers, index * 2 * PAGE_SIZE, 1, false)
                    .unwrap();
                assert_eq!(
                    mapped,
                    vec![(index + 1) as u8],
                    "64-bit={is_64bit} mapped page {index}"
                );
                if index + 1 < count as u64 {
                    let hole = layer
                        .read(&out_layers, (index * 2 + 1) * PAGE_SIZE, 1, false)
                        .unwrap();
                    assert_eq!(hole, vec![0], "64-bit={is_64bit} hole after page {index}");
                }
            }
        }
    }

    #[test]
    fn write_dump_streams_large_page_counts_without_buffering_the_dump() {
        struct CountingSink {
            bytes: u64,
        }
        impl std::io::Write for CountingSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.bytes += buf.len() as u64;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("phys", Vec::new())));
        let pages = 1_100_000u64;
        let mut header = sample_header64();
        header.runs = vec![PhysicalRun {
            base_page: 65536,
            page_count: pages,
        }];
        header.comment = String::new();
        let mut sink = CountingSink { bytes: 0 };
        let written =
            write_dump(&layers, "phys", &header, &mut sink, DEFAULT_DUMP_BLOCK_SIZE).unwrap();
        let expected = header.header_size() + pages * PAGE_SIZE;
        assert_eq!(written, expected);
        assert_eq!(sink.bytes, expected);
        assert!(written > u32::MAX as u64);
    }
}
