//! Windows hibernation file (hiberfil.sys) layer.
//!
//! A hibernation file holds the contents of physical memory, written out when
//! Windows hibernates or shuts down with Fast Startup enabled. It is stored as
//! a boot section and a kernel section, each a chain of compression sets: a
//! set holds a handful of runs of pages, either as they were or compressed
//! with one of Microsoft's Xpress schemes (plain LZ77, or LZ77 plus Huffman
//! coding). A set's runs name the physical pages their bytes belong at, so the
//! reader here turns them back into an ordinary physical memory space.
//!
//! Where Windows releases record the kernel section differs, and the two
//! header formats differ in how they pack each set's length and codec. The
//! layout is worked out by following each candidate's section chains and
//! keeping the one whose page counts agree with the header.
//!
//! Decompressed sets are cached, so a page of memory is decompressed once and
//! shared by every read that touches it, and the raw file is never held in
//! memory as a whole.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0. The file format and layout offsets
//! follow the hibernation layer contributed upstream (volatility3#1036).

use std::any::Any;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use lru::LruCache;

use crate::error::{Result, VolatilityError};
use crate::framework::layers::{DataLayer, LayerContainer, MappingEntry};

/// The page size every supported hibernation file uses. The format also
/// allows 2048-byte pages on 32-bit systems, which this layer does not map.
const PAGE_SIZE: u64 = 0x1000;

/// A compression set opens with one word: the number of runs in it, the length
/// of its stored data, and which codec the data uses.
const SET_HEADER_SIZE: u64 = 4;

/// Each run inside a set is described by one word.
const RUN_DESCRIPTOR_SIZE: u64 = 8;

/// The most runs one compression set may describe.
const MAX_RUNS: u64 = 16;

/// How many decompressed sets are kept for later reads. A set holds at most
/// 256 pages (one megabyte), so this bounds the cache at sixteen megabytes.
const CACHED_SETS: usize = 16;

/// Header offsets, common to every layout.
const PAGE_SIZE_OFFSET: usize = 0x18;
const SYSTEM_TIME_OFFSET: usize = 0x20;
const BOOT_PAGES_OFFSET: usize = 0x58;
const FIRST_BOOT_PAGE_OFFSET: usize = 0x68;

/// How much of the header is read up front: enough for the furthest field any
/// layout uses.
const HEADER_BYTES: usize = 0x260;

/// The hibernation file layout a Windows release wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Windows 8 and 8.1.
    Windows8,
    /// Windows 10 1507 and 1511.
    Windows10_1507,
    /// Windows 10 1607.
    Windows10_1607,
    /// Windows 10 1703 through Windows 11 23H2.
    Windows10_1703,
    /// Windows 11 24H2 (build 26100), which packs set lengths and codecs
    /// differently and moved the kernel page counter between builds.
    Windows11_24H2,
}

impl Layout {
    /// A name for the layout a person can read.
    pub fn label(self) -> &'static str {
        match self {
            Layout::Windows8 => "Windows 8 / 8.1",
            Layout::Windows10_1507 => "Windows 10 1507-1511",
            Layout::Windows10_1607 => "Windows 10 1607",
            Layout::Windows10_1703 => "Windows 10 1703 - Windows 11 23H2",
            Layout::Windows11_24H2 => "Windows 11 24H2",
        }
    }

    /// Where the header records the first kernel restore page.
    fn first_kernel_page_offset(self) -> usize {
        match self {
            Layout::Windows8 => 0x68,
            _ => 0x70,
        }
    }

    /// Where the header records the number of kernel pages, at each offset
    /// some build of this layout puts it.
    fn kernel_page_count_offsets(self) -> &'static [usize] {
        match self {
            Layout::Windows8 => &[0x1C8],
            Layout::Windows10_1507 => &[0x218],
            Layout::Windows10_1607 => &[0x220],
            Layout::Windows10_1703 => &[0x230],
            Layout::Windows11_24H2 => &[0x238, 0x250],
        }
    }
}

/// What the header at the start of a hibernation file records.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub layout: Layout,
    pub page_size: u32,
    /// The time the image was saved, as a Windows FILETIME: the LowPart and
    /// High1Time of the header's _KSYSTEM_TIME joined.
    pub system_time: u64,
    /// How many pages the boot section holds, and where its first set sits in
    /// the file, in pages.
    pub boot_pages: u64,
    pub first_boot_page: u64,
    /// The same for the kernel section.
    pub kernel_pages: u64,
    pub first_kernel_page: u64,
}

/// How a compression set's stored bytes are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    /// The pages are stored as they were.
    Raw,
    /// Plain LZ77, Microsoft's Xpress without the Huffman pass.
    PlainLz77,
    /// LZ77 with Huffman coding.
    Lz77Huffman,
}

struct CompressionSet {
    /// Where its stored bytes begin in the base layer.
    stored: u64,
    stored_len: u64,
    decoded_len: u64,
    codec: Codec,
}

/// One run of pages inside a compression set.
struct Run {
    /// The physical address the run starts at.
    offset: u64,
    length: u64,
    /// Which compression set holds it, and where in that set's decompressed
    /// bytes the run begins.
    set: usize,
    position: u64,
}

impl Run {
    fn end(&self) -> u64 {
        self.offset.saturating_add(self.length)
    }

    fn contains(&self, address: u64) -> bool {
        address >= self.offset && address < self.end()
    }
}

/// Whether the layer holds a hibernation file this port can read.
pub fn check(layers: &LayerContainer, layer: &str) -> Result<()> {
    let magic = layers.read(layer, 0, 4, false)?;
    match magic.as_slice() {
        b"HIBR" => Ok(()),
        b"RSTR" => Err(VolatilityError::layer(
            layer,
            "The hibernation file is in a resuming state and is not readable",
        )),
        b"hibr" | b"wake" => Err(VolatilityError::layer(
            layer,
            "Hibernation files from Windows 7 and earlier are not supported",
        )),
        _ => Err(VolatilityError::layer(
            layer,
            "No hibernation file signature",
        )),
    }
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|raw| u32::from_le_bytes(raw.try_into().unwrap()))
}

fn read_u64(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 8)
        .map(|raw| u64::from_le_bytes(raw.try_into().unwrap()))
}

/// Read the boot and kernel sections of one candidate layout.
///
/// Returns None when the chains do not agree with the header, which is how a
/// layout that is not the file's own is ruled out.
fn parse_layout(
    layers: &LayerContainer,
    base: &str,
    header: &[u8],
    layout: Layout,
) -> Option<(Header, Vec<CompressionSet>, Vec<Run>)> {
    let page_size = read_u32(header, PAGE_SIZE_OFFSET)?;
    let system_time = {
        let low = read_u32(header, SYSTEM_TIME_OFFSET)? as u64;
        let high = read_u32(header, SYSTEM_TIME_OFFSET + 4)? as u64;
        (high << 32) | low
    };
    let boot_pages = read_u64(header, BOOT_PAGES_OFFSET)?;
    let first_boot_page = read_u64(header, FIRST_BOOT_PAGE_OFFSET)?;
    let first_kernel_page = read_u64(header, layout.first_kernel_page_offset())?;
    if boot_pages == 0 || first_boot_page == 0 {
        return None;
    }

    for &count_offset in layout.kernel_page_count_offsets() {
        let kernel_pages = read_u64(header, count_offset)?;
        if kernel_pages == 0 || first_kernel_page == 0 {
            continue;
        }
        let mut sets = Vec::new();
        let mut runs = Vec::new();
        if read_section(
            layers,
            base,
            first_boot_page,
            boot_pages,
            layout,
            &mut sets,
            &mut runs,
        )
        .is_err()
        {
            // The boot chain is shared by every kernel counter of a layout, so
            // one failure rules out the layout itself.
            break;
        }
        if read_section(
            layers,
            base,
            first_kernel_page,
            kernel_pages,
            layout,
            &mut sets,
            &mut runs,
        )
        .is_err()
        {
            continue;
        }
        runs.sort_unstable_by_key(|run| run.offset);
        let header = Header {
            layout,
            page_size,
            system_time,
            boot_pages,
            first_boot_page,
            kernel_pages,
            first_kernel_page,
        };
        return Some((header, sets, runs));
    }
    None
}

/// Walk one section's chain of compression sets, recording each run of pages.
fn read_section(
    layers: &LayerContainer,
    base: &str,
    first_page: u64,
    pages: u64,
    layout: Layout,
    sets: &mut Vec<CompressionSet>,
    runs: &mut Vec<Run>,
) -> Result<()> {
    let malformed = |message: &str| VolatilityError::layer(base, message.to_string());
    let mut offset = first_page
        .checked_mul(PAGE_SIZE)
        .ok_or_else(|| malformed("A restore page number is out of range"))?;
    let mut counted = 0u64;

    while counted < pages {
        let word = layers
            .read(base, offset, SET_HEADER_SIZE as usize, false)
            .map_err(|_| malformed("A compression set lies outside the file"))?;
        let data = u32::from_le_bytes(word.try_into().unwrap());
        let run_count = (data & 0xFF) as u64;
        if run_count == 0 || run_count > MAX_RUNS {
            return Err(malformed(
                "A compression set describes an invalid number of runs",
            ));
        }
        // Windows 11 24H2 packs a 21-bit length and one codec bit; earlier
        // layouts use 22 bits and two, of which the upper bit says Huffman.
        let (stored_len, huffman) = match layout {
            Layout::Windows11_24H2 => (((data >> 8) as u64) & 0x1F_FFFF, (data >> 30) & 1 == 1),
            _ => (((data >> 8) as u64) & 0x3F_FFFF, (data >> 31) & 1 == 1),
        };
        if stored_len == 0 {
            return Err(malformed("A compression set stores no data"));
        }

        let descriptors_at = offset + SET_HEADER_SIZE;
        let stored_at = descriptors_at + run_count * RUN_DESCRIPTOR_SIZE;
        let descriptors = layers
            .read(
                base,
                descriptors_at,
                (run_count * RUN_DESCRIPTOR_SIZE) as usize,
                false,
            )
            .map_err(|_| malformed("A compression set's descriptions lie outside the file"))?;

        let set_index = sets.len();
        let mut set_pages = 0u64;
        let mut position = 0u64;
        for index in 0..run_count as usize {
            let descriptor = read_u64(&descriptors, index * RUN_DESCRIPTOR_SIZE as usize)
                .ok_or_else(|| malformed("A run description is incomplete"))?;
            let page_count = 1 + (descriptor & 0xF);
            let page_number = descriptor >> 4;
            let length = page_count * PAGE_SIZE;
            let address = page_number
                .checked_mul(PAGE_SIZE)
                .ok_or_else(|| malformed("A run's first page is out of range"))?;
            runs.push(Run {
                offset: address,
                length,
                set: set_index,
                position,
            });
            position += length;
            set_pages += page_count;
        }
        if counted.saturating_add(set_pages) > pages {
            return Err(malformed(
                "A hibernation section holds more pages than the header records",
            ));
        }

        // A set whose stored length already equals the pages it describes was
        // not compressed; anything else is decoded with the codec its word
        // names.
        let decoded_len = set_pages * PAGE_SIZE;
        let codec = if stored_len == decoded_len {
            Codec::Raw
        } else if huffman {
            Codec::Lz77Huffman
        } else {
            Codec::PlainLz77
        };
        sets.push(CompressionSet {
            stored: stored_at,
            stored_len,
            decoded_len,
            codec,
        });

        counted += set_pages;
        offset = stored_at
            .checked_add(stored_len)
            .ok_or_else(|| malformed("A compression set's end is out of range"))?;
        let end_of_file = layers
            .get(base)
            .map(|layer| layer.maximum_address().saturating_add(1))
            .unwrap_or(0);
        if offset > end_of_file {
            return Err(malformed("A compression set runs past the end of the file"));
        }
    }
    if counted != pages {
        return Err(malformed(
            "A hibernation section holds fewer pages than the header records",
        ));
    }
    Ok(())
}

/// A layer mapping physical memory through a modern Windows hibernation file.
pub struct HiberLayer {
    name: String,
    base_layer: String,
    header: Header,
    sets: Vec<CompressionSet>,
    runs: Vec<Run>,
    minimum_address: u64,
    maximum_address: u64,
    cache: Mutex<LruCache<usize, Arc<Vec<u8>>>>,
}

impl HiberLayer {
    /// Build a layer over the hibernation file in the base layer.
    pub fn build(
        layers: &LayerContainer,
        name: impl Into<String>,
        base_layer: impl Into<String>,
    ) -> Result<Self> {
        let name = name.into();
        let base_layer = base_layer.into();
        check(layers, &base_layer)?;

        let data = layers
            .read(&base_layer, 0, HEADER_BYTES, false)
            .map_err(|_| {
                VolatilityError::layer(
                    &base_layer,
                    "The file is too small to hold a hibernation header",
                )
            })?;
        let page_size = read_u32(&data, PAGE_SIZE_OFFSET).unwrap_or(0);
        if page_size as u64 != PAGE_SIZE {
            return Err(VolatilityError::layer(
                &base_layer,
                format!(
                    "A {page_size}-byte hibernation page size is not supported; \
                     only 4096-byte pages (64-bit Windows) are mapped"
                ),
            ));
        }

        // The candidates are told apart by their kernel page counters: a
        // layout is accepted only when its boot and kernel chains agree with
        // the header.
        let layouts = [
            Layout::Windows10_1703,
            Layout::Windows8,
            Layout::Windows10_1507,
            Layout::Windows10_1607,
            Layout::Windows11_24H2,
        ];
        let parsed = layouts
            .into_iter()
            .find_map(|layout| parse_layout(layers, &base_layer, &data, layout));
        let (header, sets, runs) = parsed.ok_or_else(|| {
            VolatilityError::layer(
                &base_layer,
                "No known hibernation layout matched the file's sections",
            )
        })?;

        let minimum_address = runs.iter().map(|run| run.offset).min().unwrap_or(0);
        let maximum_address = runs
            .iter()
            .map(Run::end)
            .max()
            .unwrap_or(0)
            .saturating_sub(1);
        Ok(Self {
            name,
            base_layer,
            header,
            sets,
            runs,
            minimum_address,
            maximum_address,
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(CACHED_SETS).expect("the cache holds at least one set"),
            )),
        })
    }

    /// What the file's header records, including the layout it was read with.
    pub fn header(&self) -> Header {
        self.header
    }

    /// How many compression sets the file holds.
    pub fn set_count(&self) -> usize {
        self.sets.len()
    }

    /// How many physical pages the file maps.
    pub fn page_count(&self) -> u64 {
        self.runs.iter().map(|run| run.length / PAGE_SIZE).sum()
    }

    fn find_run(&self, address: u64) -> Option<&Run> {
        let index = self.runs.partition_point(|run| run.offset <= address);
        let run = self.runs.get(index.checked_sub(1)?)?;
        run.contains(address).then_some(run)
    }

    /// Where a byte of a run sits in the file when its set is stored raw.
    fn base_offset(&self, run: &Run, address: u64) -> u64 {
        let set = &self.sets[run.set];
        set.stored + run.position + (address - run.offset)
    }

    /// The decompressed bytes of one compression set, read and decoded at most
    /// once while the set stays in the cache.
    fn decoded_set(&self, layers: &LayerContainer, index: usize) -> Result<Arc<Vec<u8>>> {
        let cached = self.cache.lock().unwrap().get(&index).cloned();
        if let Some(cached) = cached {
            return Ok(cached);
        }

        let set = &self.sets[index];
        let stored = layers.read(&self.base_layer, set.stored, set.stored_len as usize, false)?;
        let failed = |error: String| {
            VolatilityError::layer(
                &self.name,
                format!("A compression set could not be decompressed: {error}"),
            )
        };
        let decoded = match set.codec {
            Codec::Raw => stored,
            Codec::PlainLz77 => {
                lzxpress::data::decompress(&stored).map_err(|error| failed(format!("{error:?}")))?
            }
            Codec::Lz77Huffman => xpress_huffman::decompress(&stored, set.decoded_len as usize)
                .map_err(|error| failed(error.to_string()))?,
        };
        if (decoded.len() as u64) < set.decoded_len {
            return Err(VolatilityError::layer(
                &self.name,
                "A compression set decompressed to fewer bytes than its runs describe",
            ));
        }
        let decoded = if (decoded.len() as u64) > set.decoded_len {
            decoded[..set.decoded_len as usize].to_vec()
        } else {
            decoded
        };
        let decoded = Arc::new(decoded);
        self.cache.lock().unwrap().put(index, decoded.clone());
        Ok(decoded)
    }
}

impl DataLayer for HiberLayer {
    fn kind(&self) -> &'static str {
        "HibernationLayer"
    }

    fn class_module(&self) -> &'static str {
        "volatility3.framework.layers.hib"
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn minimum_address(&self) -> u64 {
        self.minimum_address
    }

    fn maximum_address(&self) -> u64 {
        self.maximum_address
    }

    fn mapped_regions(&self, _layers: &LayerContainer) -> Vec<(u64, u64)> {
        let mut regions: Vec<(u64, u64)> = Vec::new();
        for run in &self.runs {
            let end = run.end();
            match regions.last_mut() {
                Some((start, length)) if run.offset <= start.saturating_add(*length) => {
                    let covered = start.saturating_add(*length).max(end);
                    *length = covered - *start;
                }
                _ => regions.push((run.offset, end - run.offset)),
            }
        }
        regions
    }

    fn is_valid(&self, _layers: &LayerContainer, offset: u64, length: u64) -> bool {
        if length == 0 {
            return self.find_run(offset).is_some();
        }
        let end = offset.saturating_add(length);
        let mut current = offset;
        while current < end {
            let Some(run) = self.find_run(current) else {
                return false;
            };
            current = run.end().min(end);
        }
        true
    }

    fn dependencies(&self) -> Vec<String> {
        vec![self.base_layer.clone()]
    }

    fn is_linear(&self) -> bool {
        false
    }

    fn page_size(&self) -> Option<u64> {
        Some(PAGE_SIZE)
    }

    fn mapping(
        &self,
        _layers: &LayerContainer,
        offset: u64,
        length: u64,
        ignore_errors: bool,
    ) -> Result<Vec<MappingEntry>> {
        let mut entries = Vec::new();
        if length == 0 {
            return match self.find_run(offset) {
                Some(run) => {
                    let set = &self.sets[run.set];
                    let mapped_offset = match set.codec {
                        Codec::Raw => self.base_offset(run, offset),
                        _ => set.stored,
                    };
                    entries.push(MappingEntry {
                        offset,
                        size: 0,
                        mapped_offset,
                        mapped_size: 0,
                        layer: self.base_layer.clone(),
                    });
                    Ok(entries)
                }
                None if ignore_errors => Ok(entries),
                None => Err(VolatilityError::invalid_address(
                    &self.name,
                    offset,
                    "Offset is not within a hibernated page",
                )),
            };
        }

        let end = offset.saturating_add(length);
        let mut current = offset;
        while current < end {
            match self.find_run(current) {
                Some(run) => {
                    let chunk = run.end().min(end) - current;
                    let set = &self.sets[run.set];
                    // A raw set is stored as it is, so a run maps straight
                    // into the file. A compressed run has no byte-for-byte
                    // place in the file: it lives inside the decompressed set,
                    // which is named by where its stored bytes begin and how
                    // long they are.
                    let (mapped_offset, mapped_size) = match set.codec {
                        Codec::Raw => (self.base_offset(run, current), chunk),
                        _ => (set.stored, set.stored_len),
                    };
                    entries.push(MappingEntry {
                        offset: current,
                        size: chunk,
                        mapped_offset,
                        mapped_size,
                        layer: self.base_layer.clone(),
                    });
                    current += chunk;
                }
                None => {
                    if !ignore_errors {
                        return Err(VolatilityError::invalid_address(
                            &self.name,
                            current,
                            "Offset is not within a hibernated page",
                        ));
                    }
                    match self.runs.iter().find(|run| run.offset > current) {
                        Some(next) if next.offset < end => current = next.offset,
                        _ => break,
                    }
                }
            }
        }
        Ok(entries)
    }

    fn read(
        &self,
        layers: &LayerContainer,
        offset: u64,
        length: usize,
        pad: bool,
    ) -> Result<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(length as u64);
        let mut output = vec![0u8; length];
        let mut current = offset;
        let mut index = self.runs.partition_point(|run| run.end() <= offset);
        while current < end {
            let Some(run) = self.runs.get(index) else {
                if !pad {
                    return Err(VolatilityError::invalid_address(
                        &self.name,
                        current,
                        "Offset is not within a hibernated page",
                    ));
                }
                break;
            };
            if run.end() <= current {
                index += 1;
                continue;
            }
            if run.offset > current {
                if !pad {
                    return Err(VolatilityError::invalid_address(
                        &self.name,
                        current,
                        "Offset is not within a hibernated page",
                    ));
                }
                // The bytes already in the output stay zero; pick up at the
                // first page of the run.
                current = run.offset;
                if current >= end {
                    break;
                }
            }
            let chunk = (run.end().min(end) - current) as usize;
            let decoded = self.decoded_set(layers, run.set)?;
            let source = (run.position + (current - run.offset)) as usize;
            let source_end = source.checked_add(chunk).ok_or_else(|| {
                VolatilityError::layer(&self.name, "A run's bytes lie out of range")
            })?;
            let bytes = decoded.get(source..source_end).ok_or_else(|| {
                VolatilityError::layer(
                    &self.name,
                    "A run reaches past the bytes its compression set holds",
                )
            })?;
            let destination = (current - offset) as usize;
            output[destination..destination + chunk].copy_from_slice(bytes);
            current += chunk as u64;
            index += 1;
        }
        Ok(output)
    }

    fn metadata(&self) -> HashMap<String, String> {
        HashMap::new()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;

    const PAGE: usize = PAGE_SIZE as usize;

    /// A header for the Windows 10 1703 layout.
    fn header(boot_pages: u64, kernel_pages: u64, first_kernel_page: u64) -> Vec<u8> {
        let mut data = vec![0u8; HEADER_BYTES];
        data[0..4].copy_from_slice(b"HIBR");
        data[PAGE_SIZE_OFFSET..PAGE_SIZE_OFFSET + 4].copy_from_slice(&(PAGE as u32).to_le_bytes());
        data[SYSTEM_TIME_OFFSET..SYSTEM_TIME_OFFSET + 4].copy_from_slice(&0x1234u32.to_le_bytes());
        data[SYSTEM_TIME_OFFSET + 4..SYSTEM_TIME_OFFSET + 8]
            .copy_from_slice(&0x01DCu32.to_le_bytes());
        data[BOOT_PAGES_OFFSET..BOOT_PAGES_OFFSET + 8].copy_from_slice(&boot_pages.to_le_bytes());
        data[FIRST_BOOT_PAGE_OFFSET..FIRST_BOOT_PAGE_OFFSET + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        data[0x70..0x78].copy_from_slice(&first_kernel_page.to_le_bytes());
        data[0x230..0x238].copy_from_slice(&kernel_pages.to_le_bytes());
        data
    }

    /// One compression set: its word, the run it describes, and the stored bytes.
    fn set(page_number: u64, page_count: u64, stored: &[u8], huffman: bool) -> Vec<u8> {
        let mut word: u32 = 1 | ((stored.len() as u32) << 8);
        if huffman {
            word |= 0x8000_0000;
        }
        let mut out = Vec::with_capacity(12 + stored.len());
        out.extend_from_slice(&word.to_le_bytes());
        let descriptor = (page_number << 4) | (page_count - 1);
        out.extend_from_slice(&descriptor.to_le_bytes());
        out.extend_from_slice(stored);
        out
    }

    /// Lay the sections out behind a header, with the kernel section at the
    /// page the header names.
    fn image(header: &[u8], boot: &[u8], kernel: &[u8], first_kernel_page: usize) -> Vec<u8> {
        let boot_at = PAGE;
        let kernel_at = first_kernel_page * PAGE;
        let size = (kernel_at + kernel.len()).max(boot_at + boot.len());
        let mut file = vec![0u8; size];
        file[..header.len()].copy_from_slice(header);
        file[boot_at..boot_at + boot.len()].copy_from_slice(boot);
        file[kernel_at..kernel_at + kernel.len()].copy_from_slice(kernel);
        file
    }

    fn layers_with(data: Vec<u8>) -> LayerContainer {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", data)));
        layers
    }

    #[test]
    fn maps_both_sections_of_a_hibernation_file() {
        let boot_bytes: Vec<u8> = (0..(2 * PAGE)).map(|i| (i % 251) as u8).collect();
        let kernel_bytes: Vec<u8> = (0..PAGE).map(|i| (0xA5 ^ (i % 13) as u8) as u8).collect();
        let boot = set(0x10, 2, &boot_bytes, false);
        let kernel = set(0x20, 1, &kernel_bytes, false);
        let data = image(&header(2, 1, 4), &boot, &kernel, 4);
        let layers = layers_with(data);
        let layer = HiberLayer::build(&layers, "hiber", "base").unwrap();

        let header = layer.header();
        assert_eq!(header.layout, Layout::Windows10_1703);
        assert_eq!(header.boot_pages, 2);
        assert_eq!(header.kernel_pages, 1);
        assert_eq!(header.system_time, 0x01DC_0000_1234);
        assert_eq!(layer.page_count(), 3);
        assert_eq!(layer.set_count(), 2);
        assert_eq!(layer.minimum_address(), 0x10 * PAGE_SIZE);
        assert_eq!(layer.maximum_address(), 0x21 * PAGE_SIZE - 1);

        // A whole run, a part of one, and a read that crosses a page inside one.
        assert_eq!(
            layer
                .read(&layers, 0x10 * PAGE_SIZE, 2 * PAGE, false)
                .unwrap(),
            boot_bytes
        );
        assert_eq!(
            layer.read(&layers, 0x11 * PAGE_SIZE, 16, false).unwrap(),
            &boot_bytes[PAGE..PAGE + 16]
        );
        assert_eq!(
            layer.read(&layers, 0x20 * PAGE_SIZE, 8, false).unwrap(),
            &kernel_bytes[..8]
        );
        assert_eq!(
            layer
                .read(&layers, 0x10 * PAGE_SIZE + PAGE as u64 - 4, 8, false)
                .unwrap(),
            &boot_bytes[PAGE - 4..PAGE + 4]
        );

        // A gap reads as an error, or as zeroes when padding was asked for.
        assert!(layer.read(&layers, 0x15 * PAGE_SIZE, 8, false).is_err());
        assert_eq!(
            layer.read(&layers, 0x15 * PAGE_SIZE, 8, true).unwrap(),
            vec![0u8; 8]
        );
        assert!(!layer.is_valid(&layers, 0x15 * PAGE_SIZE, 1));
        assert!(layer.is_valid(&layers, 0x10 * PAGE_SIZE, 2 * PAGE_SIZE));
    }

    #[test]
    fn decompresses_a_plain_lz77_set() {
        // A plain LZ77 stream for two pages: four literals, then one match of
        // offset four and length 8188 ("ABCD" repeated to the end).
        let original: Vec<u8> = (0..(2 * PAGE)).map(|i| b"ABCD"[i % 4]).collect();
        let mut stream = Vec::new();
        // Flag word: the first four tokens are literals, the fifth is a match.
        let flags: u32 = 1 << 27;
        stream.extend_from_slice(&flags.to_le_bytes());
        stream.extend_from_slice(b"ABCD");
        // A match's word carries its offset minus one and the length class 7.
        stream.extend_from_slice(&0x001Fu16.to_le_bytes());
        // Length class 7 asks for a nibble: 15, then a byte: 255, then a word.
        stream.push(0x0F);
        stream.push(255);
        stream.extend_from_slice(&((2 * PAGE - 4 - 3) as u16).to_le_bytes());

        let boot = set(0x40, 2, &stream, false);
        let kernel = set(0x50, 1, &vec![0x5Au8; PAGE], false);
        let layers = layers_with(image(&header(2, 1, 8), &boot, &kernel, 8));
        let layer = HiberLayer::build(&layers, "hiber", "base").unwrap();

        assert_eq!(layer.page_count(), 3);
        assert_eq!(
            layer
                .read(&layers, 0x40 * PAGE_SIZE, 2 * PAGE, false)
                .unwrap(),
            original
        );
        // A read that falls across the two pages of the run.
        assert_eq!(
            layer
                .read(&layers, 0x40 * PAGE_SIZE + PAGE as u64 - 4, 8, false)
                .unwrap(),
            &original[PAGE - 4..PAGE + 4]
        );

        // A compressed run's mapping names the whole stored set, since the
        // run's bytes only exist once that set has been decompressed.
        let entries = layer
            .mapping(&layers, 0x40 * PAGE_SIZE + 4, 8, false)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].offset, 0x40 * PAGE_SIZE + 4);
        assert_eq!(entries[0].size, 8);
        assert_eq!(entries[0].mapped_offset, PAGE as u64 + 12);
        assert_eq!(entries[0].mapped_size, stream.len() as u64);
    }

    #[test]
    fn decompresses_a_huffman_coded_set() {
        // A one-symbol Huffman table: the literal 'A' has code length one and
        // therefore the code 0, so a run of zero bits decodes to that literal.
        let mut stream = vec![0u8; 256];
        stream[0x41 / 2] = 0x10;
        stream.extend_from_slice(&[0u8; 4 + 2048]);

        let boot = set(0x60, 2, &stream, true);
        let kernel = set(0x70, 1, &vec![0x33u8; PAGE], false);
        let layers = layers_with(image(&header(2, 1, 8), &boot, &kernel, 8));
        let layer = HiberLayer::build(&layers, "hiber", "base").unwrap();

        assert_eq!(
            layer
                .read(&layers, 0x60 * PAGE_SIZE, 2 * PAGE, false)
                .unwrap(),
            vec![b'A'; 2 * PAGE]
        );
    }

    #[test]
    fn maps_runs_through_gaps_and_reports_them() {
        let boot_bytes = vec![0xAAu8; 2 * PAGE];
        let kernel_bytes = vec![0xBBu8; PAGE];
        let boot = set(0x10, 2, &boot_bytes, false);
        let kernel = set(0x20, 1, &kernel_bytes, false);
        let layers = layers_with(image(&header(2, 1, 0x20), &boot, &kernel, 0x20));
        let layer = HiberLayer::build(&layers, "hiber", "base").unwrap();

        // The two sections are separate regions with the gap between them
        // left out.
        assert_eq!(
            layer.mapped_regions(&layers),
            vec![
                (0x10 * PAGE_SIZE, 2 * PAGE_SIZE),
                (0x20 * PAGE_SIZE, PAGE_SIZE),
            ]
        );

        // A mapping entry covers just the range asked for, even when it starts
        // and ends inside one run, and names where those bytes sit in the raw
        // (uncompressed) set.
        let entries = layer
            .mapping(&layers, 0x10 * PAGE_SIZE + 4, 8, false)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].offset, 0x10 * PAGE_SIZE + 4);
        assert_eq!(entries[0].size, 8);
        assert_eq!(entries[0].mapped_offset, PAGE as u64 + 12 + 4);
        assert_eq!(entries[0].mapped_size, 8);

        // A zero-length mapping asks where a single address lives.
        let point = layer
            .mapping(&layers, 0x10 * PAGE_SIZE + 5, 0, false)
            .unwrap();
        assert_eq!(point.len(), 1);
        assert_eq!(point[0].size, 0);
        assert_eq!(point[0].mapped_offset, entries[0].mapped_offset + 1);

        // A read across the gap faults without padding, and fills the hole
        // with zeroes with it while still delivering the pages either side.
        let across = 0x11 * PAGE_SIZE + PAGE as u64 - 2;
        assert!(layer.read(&layers, across, 8, false).is_err());
        let span = (0x20 * PAGE_SIZE - across) as usize + 2;
        let padded = layer.read(&layers, across, span, true).unwrap();
        assert_eq!(&padded[..2], &[0xAAu8, 0xAA]);
        assert!(padded[2..span - 2].iter().all(|&byte| byte == 0));
        assert_eq!(&padded[span - 2..], &[0xBBu8, 0xBB]);

        // Validity needs every byte of the range to be backed by pages.
        assert!(layer.is_valid(&layers, across, 2));
        assert!(!layer.is_valid(&layers, across, 3));
        assert!(!layer.is_valid(&layers, 0x11 * PAGE_SIZE, 2 * PAGE_SIZE));
        assert!(!layer.is_valid(&layers, 0x12 * PAGE_SIZE, 1));
    }

    #[test]
    fn refuses_a_file_whose_sections_do_not_match_its_header() {
        // The boot section is cut short, so no layout can follow its chain.
        let boot = set(0x10, 2, &vec![0u8; 2 * PAGE], false);
        let kernel = set(0x20, 1, &vec![0u8; PAGE], false);
        let mut data = image(&header(2, 1, 4), &boot, &kernel, 4);
        data.truncate(PAGE + 8);
        let layers = layers_with(data);
        assert!(HiberLayer::build(&layers, "hiber", "base").is_err());

        // A header whose page size is not one this layer maps.
        let mut header = header(2, 1, 4);
        header[PAGE_SIZE_OFFSET..PAGE_SIZE_OFFSET + 4]
            .copy_from_slice(&(PAGE_SIZE as u32 / 2).to_le_bytes());
        let layers = layers_with(image(&header, &boot, &kernel, 4));
        assert!(HiberLayer::build(&layers, "hiber", "base").is_err());
    }

    #[test]
    fn rejects_a_resuming_hibernation_file_with_a_clear_message() {
        let mut data = vec![0u8; PAGE];
        data[0..4].copy_from_slice(b"RSTR");
        let layers = layers_with(data);
        let error = match HiberLayer::build(&layers, "hiber", "base") {
            Err(error) => error,
            Ok(_) => panic!("a resuming hibernation file must not be read"),
        };
        assert!(error.to_string().contains("resuming state"));
    }
}
