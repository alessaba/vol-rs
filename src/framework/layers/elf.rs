//! ELF core dump layer.
//!
//! Linux acquisition tools frequently write physical memory as an ELF core
//! file, with each `PT_LOAD` program header describing one run of memory.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::HashMap;

use crate::error::{Result, VolatilityError};
use crate::framework::layers::segmented::{Segment, SegmentedLayer};
use crate::framework::layers::LayerContainer;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_CORE: u16 = 4;
pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;

/// One program header from an ELF core file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub offset: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

/// The program headers of an ELF core file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfCore {
    pub is_64: bool,
    pub program_headers: Vec<ProgramHeader>,
}

/// One note from an ELF `PT_NOTE` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfNote {
    pub name: String,
    pub kind: u32,
    pub desc: Vec<u8>,
}

/// Read a little-endian unsigned integer of `width` bytes from `data` at `at`.
///
/// A read that runs past the end of the data gives nothing, since the sizes
/// come from the file being read and cannot be trusted to fit.
fn read_uint(data: &[u8], at: usize, width: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(width)?)?;
    let mut value = [0u8; 8];
    value[..width].copy_from_slice(bytes);
    Some(u64::from_le_bytes(value))
}

/// Verify that `layer` starts with a little-endian ELF core header and report
/// its class (32- or 64-bit).
///
/// We read the MAGIC at 0x0 to 0x4 (`0x7f 0x45 0x4c 0x46`, e.g. ELF), check its
/// validity, and then read the EI_CLASS at the 0x4 offset before constructing
/// the full header.
pub fn check_header(layers: &LayerContainer, layer: &str) -> Result<u8> {
    let header = layers
        .read(layer, 0, 0x40, false)
        .map_err(|_| VolatilityError::layer(layer, "Could not read ELF header"))?;

    if &header[0..4] != ELF_MAGIC {
        return Err(VolatilityError::layer(layer, "Not an ELF file"));
    }
    let class = header[4];
    if class != ELFCLASS32 && class != ELFCLASS64 {
        return Err(VolatilityError::layer(layer, "Unknown ELF class"));
    }
    if header[5] != ELFDATA2LSB {
        return Err(VolatilityError::layer(
            layer,
            "Only little-endian ELF files are supported",
        ));
    }
    let e_type = u16::from_le_bytes([header[16], header[17]]);
    if e_type != ET_CORE {
        return Err(VolatilityError::layer(layer, "ELF file is not a core dump"));
    }
    Ok(class)
}

/// Parse the class and program headers of an ELF core file.
pub fn parse_core(layers: &LayerContainer, layer: &str) -> Result<ElfCore> {
    let class = check_header(layers, layer)?;
    let is_64 = class == ELFCLASS64;

    // Field offsets differ between the two ELF classes.
    let (phoff_at, phentsize_at, phnum_at, word) = if is_64 {
        (0x20usize, 0x36usize, 0x38usize, 8usize)
    } else {
        (0x1C, 0x2A, 0x2C, 4)
    };

    let header = layers.read(layer, 0, 0x40, false)?;
    let short = || VolatilityError::layer(layer, "ELF header is truncated");
    let phoff = read_uint(&header, phoff_at, word).ok_or_else(short)?;
    let phentsize = usize::try_from(read_uint(&header, phentsize_at, 2).ok_or_else(short)?)
        .map_err(|_| short())?;
    let phnum = usize::try_from(read_uint(&header, phnum_at, 2).ok_or_else(short)?)
        .map_err(|_| short())?;

    if phentsize == 0 || phnum == 0 {
        return Err(VolatilityError::layer(layer, "ELF file has no program headers"));
    }
    // A program header holds a fixed set of fields, so one smaller than those
    // fields describes nothing that can be read.
    let smallest = if is_64 { 56 } else { 32 };
    if phentsize < smallest {
        return Err(VolatilityError::layer(
            layer,
            format!(
                "ELF program headers are {phentsize} bytes, less than the {smallest} a header takes"
            ),
        ));
    }
    let Some(table_size) = phentsize.checked_mul(phnum) else {
        return Err(VolatilityError::layer(
            layer,
            "ELF program header table is larger than can be addressed",
        ));
    };

    let table = layers.read(layer, phoff, table_size, false)?;
    let mut program_headers = Vec::with_capacity(phnum);
    for index in 0..phnum {
        let Some(entry) = table.get(index * phentsize..(index + 1) * phentsize) else {
            return Err(VolatilityError::layer(layer, "ELF program header table is truncated"));
        };
        let malformed = || VolatilityError::layer(layer, "ELF program header is truncated");
        let kind = u32::try_from(read_uint(entry, 0, 4).ok_or_else(malformed)?).map_err(|_| malformed())?;

        // 64-bit headers insert p_flags before p_offset. 32-bit places it last.
        let (offset_at, paddr_at, filesz_at, memsz_at) = if is_64 {
            (0x08usize, 0x18usize, 0x20usize, 0x28usize)
        } else {
            (0x04, 0x0C, 0x10, 0x14)
        };

        program_headers.push(ProgramHeader {
            kind,
            offset: read_uint(entry, offset_at, word).ok_or_else(malformed)?,
            paddr: read_uint(entry, paddr_at, word).ok_or_else(malformed)?,
            filesz: read_uint(entry, filesz_at, word).ok_or_else(malformed)?,
            memsz: read_uint(entry, memsz_at, word).ok_or_else(malformed)?,
        });
    }

    Ok(ElfCore {
        is_64,
        program_headers,
    })
}

/// Round a note field length up to the next four-byte boundary.
fn note_align(length: u64) -> Option<u64> {
    Some(length.checked_add(3)? & !3)
}

/// Read every ELF note in the segment at `offset` of `size` bytes.
pub fn read_notes(
    layers: &LayerContainer,
    layer: &str,
    offset: u64,
    size: u64,
) -> Result<Vec<ElfNote>> {
    let malformed = |message: &str| VolatilityError::layer(layer, message.to_string());
    let end = offset
        .checked_add(size)
        .ok_or_else(|| malformed("ELF note segment overflows"))?;
    let mut notes = Vec::new();
    let mut position = offset;
    while position < end {
        // A note header is three 32-bit words; trailing alignment padding is
        // ignored rather than treated as an incomplete note.
        if end - position < 12 {
            break;
        }
        let header = layers.read(layer, position, 12, false)?;
        let namesz = u64::from(u32::from_le_bytes(header[0..4].try_into().unwrap()));
        let descsz = u64::from(u32::from_le_bytes(header[4..8].try_into().unwrap()));
        let kind = u32::from_le_bytes(header[8..12].try_into().unwrap());

        let name_at = position
            .checked_add(12)
            .ok_or_else(|| malformed("ELF note offset overflows"))?;
        let name_padded = note_align(namesz).ok_or_else(|| malformed("ELF note name overflows"))?;
        let desc_at = name_at
            .checked_add(name_padded)
            .ok_or_else(|| malformed("ELF note offset overflows"))?;
        let desc_padded =
            note_align(descsz).ok_or_else(|| malformed("ELF note description overflows"))?;
        let next = desc_at
            .checked_add(desc_padded)
            .ok_or_else(|| malformed("ELF note offset overflows"))?;
        if next > end {
            return Err(malformed("ELF note runs past its segment"));
        }

        let namesz = usize::try_from(namesz).map_err(|_| malformed("ELF note name is too large"))?;
        let descsz =
            usize::try_from(descsz).map_err(|_| malformed("ELF note description is too large"))?;
        let name_bytes = if namesz == 0 {
            Vec::new()
        } else {
            layers.read(layer, name_at, namesz, false)?
        };
        let name = String::from_utf8_lossy(&name_bytes)
            .trim_end_matches('\0')
            .to_string();
        let desc = if descsz == 0 {
            Vec::new()
        } else {
            layers.read(layer, desc_at, descsz, false)?
        };
        notes.push(ElfNote { name, kind, desc });
        position = next;
    }
    Ok(notes)
}

/// A layer that supports the Elf64 format as documented at:
/// <http://ftp.openwatcom.org/devel/docs/elf-64-gen.pdf>
///
/// The layer covers the `PT_LOAD` segments the file declares.
pub fn build(
    layers: &LayerContainer,
    name: impl Into<String>,
    base_layer: impl Into<String>,
) -> Result<SegmentedLayer> {
    let name = name.into();
    let base_layer = base_layer.into();
    let core = parse_core(layers, &base_layer)?;

    let mut segments = Vec::new();
    for header in &core.program_headers {
        if header.kind != PT_LOAD || header.filesz == 0 {
            continue;
        }
        // Only the bytes actually present in the file can be mapped. Any
        // trailing zero-fill described by p_memsz is left as a hole.
        segments.push(Segment::linear(
            header.paddr,
            header.offset,
            header.filesz.min(header.memsz.max(header.filesz)),
        ));
    }

    if segments.is_empty() {
        return Err(VolatilityError::layer(&name, "No PT_LOAD segments found"));
    }

    let mut metadata = HashMap::new();
    metadata.insert("os".to_string(), "Unknown".to_string());
    metadata.insert(
        "architecture".to_string(),
        if core.is_64 { "Intel64" } else { "Intel32" }.to_string(),
    );

    SegmentedLayer::new(name, base_layer, segments, metadata)
        .map(|layer| layer.of_kind("Elf64Layer").in_module("volatility3.framework.layers.elf"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;
    use std::sync::Arc;

    /// An ELF core file whose program headers are far too small to hold the
    /// fields a program header has.
    fn short_program_header() -> Vec<u8> {
        let mut data = vec![0u8; 128];
        data[0..4].copy_from_slice(ELF_MAGIC);
        data[4] = ELFCLASS64;
        data[5] = ELFDATA2LSB;
        data[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        data[54..56].copy_from_slice(&1u16.to_le_bytes());
        data[56..58].copy_from_slice(&1u16.to_le_bytes());
        data[64] = 1;
        data
    }

    #[test]
    fn a_program_header_too_small_to_read_is_refused_rather_than_panicking() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", short_program_header())));

        let result = build(&layers, "elf", "base");
        assert!(result.is_err(), "a malformed program header must not be accepted");
    }

    #[test]
    fn reading_past_the_end_of_an_entry_gives_nothing() {
        assert_eq!(read_uint(&[1, 2, 3, 4], 0, 4), Some(0x04030201));
        assert_eq!(read_uint(&[1], 0, 4), None);
        assert_eq!(read_uint(&[1, 2, 3, 4], 2, 4), None);
        assert_eq!(read_uint(&[1, 2, 3, 4], usize::MAX, 4), None);
    }

    #[test]
    fn reads_notes_and_skips_alignment_padding() {
        let mut notes = Vec::new();
        notes.extend_from_slice(&5u32.to_le_bytes());
        notes.extend_from_slice(&3u32.to_le_bytes());
        notes.extend_from_slice(&0x1234u32.to_le_bytes());
        notes.extend_from_slice(b"CORE\0\0\0\0");
        notes.extend_from_slice(&[1, 2, 3, 0]);

        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", notes.clone())));
        let parsed = read_notes(&layers, "base", 0, notes.len() as u64).unwrap();
        assert_eq!(
            parsed,
            vec![ElfNote {
                name: "CORE".to_string(),
                kind: 0x1234,
                desc: vec![1, 2, 3],
            }]
        );
    }
}
