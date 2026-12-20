//! VMware suspended-VM layer.
//!
//! VMware splits a snapshot in two: a `.vmem` file holding guest RAM and a
//! `.vmss`/`.vmsn` file holding metadata. The metadata is a tagged key/value
//! store. The `memory` group's `region*` tags say which parts of the `.vmem`
//! correspond to which guest physical addresses.
//!
//! The header is read first, and then the segments are loaded, which needs the
//! base layer before it will work. Special data sizes indicate a longer data
//! stream, where the disk and memory sizes are read, a padding length follows,
//! and the actual data starts after that padding.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::HashMap;

use crate::error::{Result, VolatilityError};
use crate::framework::layers::segmented::{Segment, SegmentedLayer};
use crate::framework::layers::LayerContainer;

const PAGE_SIZE: u64 = 0x1000;
const HEADER_SIZE: u64 = 12;
/// name[64], tag_location, unknown
const GROUP_SIZE: u64 = 80;
/// Guard against malformed headers naming an absurd number of groups.
const MAX_GROUPS: u32 = 65_536;
/// Guard against a tag stream that never reaches its terminating pair.
const MAX_TAGS: usize = 1_000_000;
/// Bound on the region count read from metadata.
const MAX_REGIONS: u64 = 1_000_000;

/// The four snapshot magics VMware has used. The low nibble of the first byte
/// gives the format version.
const MAGICS: [[u8; 4]; 4] = [
    [0xD0, 0xBE, 0xD2, 0xBE],
    [0xD1, 0xBA, 0xD1, 0xBA],
    [0xD2, 0xBE, 0xD2, 0xBE],
    [0xD3, 0xBE, 0xD3, 0xBE],
];

/// The header of a VMware VMSS/VMSN metadata file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmwareHeader {
    pub magic: u32,
    /// Storage format version, the low nibble of the magic.
    pub version: u8,
    pub group_count: u32,
}

/// One tag in a VMware metadata group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmwareTag {
    pub name: String,
    pub indices: Vec<u32>,
    pub flags: u8,
    /// Where the tag's value begins in the metadata layer.
    pub data_offset: u64,
    /// How many bytes the value takes on disk.
    pub data_disk_size: u64,
    /// How many bytes the value occupies in memory.
    pub data_mem_size: u64,
}

/// A named group of tags in VMware metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmwareGroup {
    pub name: String,
    pub tags_offset: u64,
    pub tags: Vec<VmwareTag>,
}

/// The parsed header, groups and tags of VMware metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmwareMetadata {
    pub header: VmwareHeader,
    pub groups: Vec<VmwareGroup>,
}

impl VmwareMetadata {
    /// The group with the given name, if present.
    pub fn group(&self, name: &str) -> Option<&VmwareGroup> {
        self.groups.iter().find(|group| group.name == name)
    }
}

impl VmwareGroup {
    /// The tag with the given name and exact indices, if present.
    pub fn tag(&self, name: &str, indices: &[u32]) -> Option<&VmwareTag> {
        self.tags
            .iter()
            .find(|tag| tag.name == name && tag.indices.as_slice() == indices)
    }

    /// The first tag with the given name, regardless of its indices.
    pub fn tag_named(&self, name: &str) -> Option<&VmwareTag> {
        self.tags.iter().find(|tag| tag.name == name)
    }
}

impl VmwareTag {
    /// The tag's indices written the way Volatility 2 prints them, as
    /// `[0][1]` with nothing between the brackets.
    pub fn indices_text(&self) -> String {
        self.indices.iter().map(|index| format!("[{index}]")).collect()
    }
}

/// Confirm the metadata layer carries a VMware snapshot header and report its
/// header.
pub fn read_header(layers: &LayerContainer, meta_layer: &str) -> Result<VmwareHeader> {
    let data = layers.read(meta_layer, 0, HEADER_SIZE as usize, false)?;
    let magic_bytes: [u8; 4] = data[0..4].try_into().unwrap();
    if !MAGICS.contains(&magic_bytes) {
        return Err(VolatilityError::layer(
            meta_layer,
            format!("Wrong magic bytes for VMware layer: {magic_bytes:02x?}"),
        ));
    }
    let magic = u32::from_le_bytes(magic_bytes);
    let version = magic_bytes[0] & 0xF;
    let group_count = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if group_count > MAX_GROUPS {
        return Err(VolatilityError::layer(
            meta_layer,
            format!("VMware metadata names an implausible {group_count} groups"),
        ));
    }
    Ok(VmwareHeader {
        magic,
        version,
        group_count,
    })
}

/// Confirm the metadata layer carries a VMware snapshot header.
pub fn check(layers: &LayerContainer, meta_layer: &str) -> Result<u8> {
    Ok(read_header(layers, meta_layer)?.version)
}

fn read_uint(data: &[u8], width: usize) -> u64 {
    let mut value = [0u8; 8];
    let width = width.min(8);
    value[..width].copy_from_slice(&data[..width]);
    u64::from_le_bytes(value)
}

/// Parse the tag stream that starts at a group's tags offset.
fn read_tags(
    layers: &LayerContainer,
    meta_layer: &str,
    start: u64,
    version: u8,
) -> Result<Vec<VmwareTag>> {
    let mut tags = Vec::new();
    let mut offset = start;
    let size_width = if version == 0 { 4u64 } else { 8 };
    let malformed = |message: &str| VolatilityError::layer(meta_layer, message.to_string());

    loop {
        if tags.len() >= MAX_TAGS {
            return Err(malformed("VMware metadata has too many tags"));
        }
        let prefix = layers.read(meta_layer, offset, 2, false)?;
        let flags = prefix[0];
        let name_len = prefix[1] as u64;
        // A zero flags/length pair terminates the group.
        if flags == 0 && name_len == 0 {
            break;
        }

        let name_at = offset
            .checked_add(2)
            .ok_or_else(|| malformed("VMware tag offset overflows"))?;
        let name_bytes = layers.read(meta_layer, name_at, name_len as usize, false)?;
        let name = String::from_utf8_lossy(&name_bytes)
            .trim_end_matches('\0')
            .to_string();

        // The top two flag bits count how many indices follow the name.
        let indices_len = (flags >> 6) & 3;
        let indices_at = name_at
            .checked_add(name_len)
            .ok_or_else(|| malformed("VMware tag offset overflows"))?;
        let mut indices = Vec::with_capacity(indices_len as usize);
        for index in 0..indices_len as u64 {
            let at = indices_at
                .checked_add(index * 4)
                .ok_or_else(|| malformed("VMware tag index overflows"))?;
            let raw = layers.read(meta_layer, at, 4, false)?;
            indices.push(read_uint(&raw, 4) as u32);
        }

        let value_at = indices_at
            .checked_add(u64::from(indices_len) * 4)
            .ok_or_else(|| malformed("VMware tag offset overflows"))?;
        // The low six flag bits give the data length, with 62 and 63 reserved
        // to signal the explicit size words and padding that follow.
        let original_size = u64::from(flags & 0x3F);
        let (data_disk_size, data_mem_size, data_offset, next_offset) =
            if original_size == 62 || original_size == 63 {
                let disk_raw = layers.read(meta_layer, value_at, size_width as usize, false)?;
                let disk_size = read_uint(&disk_raw, size_width as usize);
                let mem_at = value_at
                    .checked_add(size_width)
                    .ok_or_else(|| malformed("VMware tag offset overflows"))?;
                let mem_raw = layers.read(meta_layer, mem_at, size_width as usize, false)?;
                let mem_size = read_uint(&mem_raw, size_width as usize);
                let pad_at = mem_at
                    .checked_add(size_width)
                    .ok_or_else(|| malformed("VMware tag offset overflows"))?;
                let pad_raw = layers.read(meta_layer, pad_at, 2, false)?;
                let pad_len = u64::from(u16::from_le_bytes([pad_raw[0], pad_raw[1]]));
                let data_offset = pad_at
                    .checked_add(2)
                    .and_then(|at| at.checked_add(pad_len))
                    .ok_or_else(|| malformed("VMware tag data offset overflows"))?;
                let next_offset = data_offset
                    .checked_add(disk_size)
                    .ok_or_else(|| malformed("VMware tag next offset overflows"))?;
                (disk_size, mem_size, data_offset, next_offset)
            } else {
                let next_offset = value_at
                    .checked_add(original_size)
                    .ok_or_else(|| malformed("VMware tag next offset overflows"))?;
                (original_size, original_size, value_at, next_offset)
            };

        tags.push(VmwareTag {
            name,
            indices,
            flags,
            data_offset,
            data_disk_size,
            data_mem_size,
        });
        if next_offset <= offset {
            return Err(malformed("VMware tag stream does not advance"));
        }
        offset = next_offset;
    }
    Ok(tags)
}

/// Parse the complete VMware metadata file: its header, groups and tags.
pub fn parse_metadata(layers: &LayerContainer, meta_layer: &str) -> Result<VmwareMetadata> {
    let header = read_header(layers, meta_layer)?;
    let mut groups = Vec::with_capacity(header.group_count as usize);
    for group_index in 0..u64::from(header.group_count) {
        let at = HEADER_SIZE
            .checked_add(group_index * GROUP_SIZE)
            .ok_or_else(|| VolatilityError::layer(meta_layer, "VMware group offset overflows"))?;
        let entry = layers.read(meta_layer, at, GROUP_SIZE as usize, false)?;
        let name = String::from_utf8_lossy(&entry[0..64])
            .trim_end_matches('\0')
            .to_string();
        let tags_offset = u64::from_le_bytes(entry[64..72].try_into().unwrap());
        let tags = read_tags(layers, meta_layer, tags_offset, header.version)?;
        groups.push(VmwareGroup {
            name,
            tags_offset,
            tags,
        });
    }
    Ok(VmwareMetadata { header, groups })
}

/// Read a tag's value as an unsigned little-endian integer (up to 8 bytes).
pub fn read_tag_value(
    layers: &LayerContainer,
    meta_layer: &str,
    tag: &VmwareTag,
) -> Result<u64> {
    let width = tag.data_mem_size.min(8) as usize;
    if width == 0 {
        return Ok(0);
    }
    let raw = layers.read(meta_layer, tag.data_offset, width, false)?;
    Ok(read_uint(&raw, width))
}

/// Read a tag's payload, in the size the in-memory representation occupies.
pub fn read_tag_data(
    layers: &LayerContainer,
    meta_layer: &str,
    tag: &VmwareTag,
) -> Result<Vec<u8>> {
    let length = usize::try_from(tag.data_mem_size)
        .map_err(|_| VolatilityError::layer(meta_layer, "VMware tag data is too large to read"))?;
    if length == 0 {
        return Ok(Vec::new());
    }
    layers.read(meta_layer, tag.data_offset, length, false)
}

/// Build a layer mapping the `.vmem` base layer using the `.vmss` metadata.
pub fn build(
    layers: &LayerContainer,
    name: impl Into<String>,
    base_layer: impl Into<String>,
    meta_layer: &str,
) -> Result<SegmentedLayer> {
    let name = name.into();
    let base_layer = base_layer.into();
    let metadata = parse_metadata(layers, meta_layer)?;

    let memory = metadata
        .groups
        .iter()
        .find(|group| group.name == "memory")
        .ok_or_else(|| VolatilityError::layer(&name, "VMware snapshot has no memory group"))?;

    let lookup = |tag_name: &str, indices: &[u32]| -> Option<&VmwareTag> {
        memory
            .tags
            .iter()
            .find(|tag| tag.name == tag_name && tag.indices.as_slice() == indices)
    };
    let regions_count = lookup("regionsCount", &[])
        .map(|tag| read_tag_value(layers, meta_layer, tag))
        .transpose()?
        .unwrap_or(0);
    if regions_count == 0 {
        return Err(VolatilityError::layer(
            &name,
            "VMware VMEM is not split into regions",
        ));
    }
    if regions_count > MAX_REGIONS {
        return Err(VolatilityError::layer(
            &name,
            format!("VMware metadata names an implausible {regions_count} regions"),
        ));
    }

    let mut segments = Vec::new();
    for region in 0..regions_count as u32 {
        let value = |tag_name: &str| -> Result<Option<u64>> {
            lookup(tag_name, &[region])
                .map(|tag| read_tag_value(layers, meta_layer, tag))
                .transpose()
        };
        let (Some(ppn), Some(page_num), Some(size)) =
            (value("regionPPN")?, value("regionPageNum")?, value("regionSize")?)
        else {
            continue;
        };
        segments.push(Segment::linear(
            ppn * PAGE_SIZE,
            page_num * PAGE_SIZE,
            size * PAGE_SIZE,
        ));
    }

    if segments.is_empty() {
        return Err(VolatilityError::layer(&name, "No VMware regions found"));
    }

    SegmentedLayer::new(name, base_layer, segments, HashMap::new()).map(|layer| {
        layer
            .of_kind("VmwareLayer")
            .in_module("volatility3.framework.layers.vmware")
            .alongside(meta_layer)
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;
    use crate::framework::layers::DataLayer;
    use std::sync::Arc;

    enum TagSpec<'a> {
        Regular {
            name: &'a str,
            indices: &'a [u32],
            data: &'a [u8],
        },
        Special {
            name: &'a str,
            indices: &'a [u32],
            disk_size: usize,
            mem_size: usize,
            pad: &'a [u8],
            data: &'a [u8],
        },
    }

    /// Build a synthetic metadata file with the header, group entries and tag
    /// streams laid out the way VMware writes them.
    fn build_metadata(magic: [u8; 4], groups: &[(&str, Vec<TagSpec<'_>>)]) -> Vec<u8> {
        let header_size = 12usize;
        let group_size = 80usize;
        let mut buf = vec![0u8; header_size + groups.len() * group_size];
        buf[0..4].copy_from_slice(&magic);
        buf[8..12].copy_from_slice(&(groups.len() as u32).to_le_bytes());
        let version = magic[0] & 0xF;
        let size_width = if version == 0 { 4 } else { 8 };

        for (group_index, (group_name, tags)) in groups.iter().enumerate() {
            let entry_at = header_size + group_index * group_size;
            let name_bytes = group_name.as_bytes();
            buf[entry_at..entry_at + name_bytes.len()].copy_from_slice(name_bytes);
            let tags_offset = buf.len() as u64;
            buf[entry_at + 64..entry_at + 72].copy_from_slice(&tags_offset.to_le_bytes());

            for tag in tags {
                match tag {
                    TagSpec::Regular { name, indices, data } => {
                        assert!(data.len() < 62);
                        let flags = ((indices.len() as u8) << 6) | data.len() as u8;
                        buf.push(flags);
                        buf.push(name.len() as u8);
                        buf.extend_from_slice(name.as_bytes());
                        for index in *indices {
                            buf.extend_from_slice(&index.to_le_bytes());
                        }
                        buf.extend_from_slice(data);
                    }
                    TagSpec::Special {
                        name,
                        indices,
                        disk_size,
                        mem_size,
                        pad,
                        data,
                    } => {
                        let flags = ((indices.len() as u8) << 6) | 62;
                        buf.push(flags);
                        buf.push(name.len() as u8);
                        buf.extend_from_slice(name.as_bytes());
                        for index in *indices {
                            buf.extend_from_slice(&index.to_le_bytes());
                        }
                        if size_width == 4 {
                            buf.extend_from_slice(&(*disk_size as u32).to_le_bytes());
                            buf.extend_from_slice(&(*mem_size as u32).to_le_bytes());
                        } else {
                            buf.extend_from_slice(&(*disk_size as u64).to_le_bytes());
                            buf.extend_from_slice(&(*mem_size as u64).to_le_bytes());
                        }
                        buf.extend_from_slice(&(pad.len() as u16).to_le_bytes());
                        buf.extend_from_slice(pad);
                        buf.extend_from_slice(data);
                    }
                }
            }
            buf.extend_from_slice(&[0, 0]);
        }
        buf
    }

    fn subslice<'a>(data: &'a [u8], offset: u64, length: usize) -> &'a [u8] {
        &data[offset as usize..offset as usize + length]
    }

    #[test]
    fn parses_the_header_groups_and_regular_tags() {
        let meta = build_metadata(
            [0xD1, 0xBA, 0xD1, 0xBA],
            &[
                (
                    "memory",
                    vec![
                        TagSpec::Regular {
                            name: "regionsCount",
                            indices: &[],
                            data: &1u32.to_le_bytes(),
                        },
                        TagSpec::Regular {
                            name: "regionPPN",
                            indices: &[0],
                            data: &0x1234u32.to_le_bytes(),
                        },
                    ],
                ),
                (
                    "other",
                    vec![TagSpec::Regular {
                        name: "value",
                        indices: &[1, 2],
                        data: &7u64.to_le_bytes(),
                    }],
                ),
            ],
        );
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("meta", meta.clone())));
        let parsed = parse_metadata(&layers, "meta").unwrap();

        // 0xbad1bad1 read little-endian from the magic bytes above.
        assert_eq!(parsed.header.magic, 0xBAD1_BAD1);
        assert_eq!(parsed.header.version, 1);
        assert_eq!(parsed.header.group_count, 2);
        assert_eq!(parsed.groups.len(), 2);

        let memory = parsed.group("memory").unwrap();
        assert_eq!(memory.tags.len(), 2);
        let count = memory.tag("regionsCount", &[]).unwrap();
        assert_eq!(count.data_disk_size, 4);
        assert_eq!(count.data_mem_size, 4);
        assert_eq!(&subslice(&meta, count.data_offset, 4), &1u32.to_le_bytes());
        let ppn = memory.tag("regionPPN", &[0]).unwrap();
        assert_eq!(ppn.data_offset, count.data_offset + 4 + 2 + "regionPPN".len() as u64 + 4);
        assert_eq!(&subslice(&meta, ppn.data_offset, 4), &0x1234u32.to_le_bytes());

        let other = parsed.group("other").unwrap();
        let tag = other.tag("value", &[1, 2]).unwrap();
        assert_eq!(tag.indices, vec![1, 2]);
        assert_eq!(tag.indices_text(), "[1][2]");
        assert_eq!(tag.data_disk_size, 8);
        assert_eq!(tag.data_mem_size, 8);
        assert_eq!(&subslice(&meta, tag.data_offset, 8), &7u64.to_le_bytes());
    }

    #[test]
    fn parses_special_length_tags_and_padding_for_both_size_widths() {
        // Version 0 uses four-byte disk and memory sizes for large tags.
        let meta0 = build_metadata(
            [0xD0, 0xBE, 0xD2, 0xBE],
            &[(
                "memory",
                vec![
                    TagSpec::Special {
                        name: "Memory",
                        indices: &[0, 0],
                        disk_size: 4,
                        mem_size: 9,
                        pad: &[0xAA, 0xBB],
                        data: &[9, 8, 7, 6],
                    },
                    TagSpec::Regular {
                        name: "after",
                        indices: &[],
                        data: &5u16.to_le_bytes(),
                    },
                ],
            )],
        );
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("meta0", meta0.clone())));
        let parsed0 = parse_metadata(&layers, "meta0").unwrap();
        assert_eq!(parsed0.header.version, 0);
        let memory0 = parsed0.group("memory").unwrap();
        let large = memory0.tag("Memory", &[0, 0]).unwrap();
        assert_eq!(large.data_disk_size, 4);
        assert_eq!(large.data_mem_size, 9);
        assert_eq!(subslice(&meta0, large.data_offset, 4), &[9, 8, 7, 6]);
        let after = memory0.tag("after", &[]).unwrap();
        assert_eq!(after.data_offset, large.data_offset + 4 + 2 + "after".len() as u64);

        // Versions without a zero in the low nibble use eight-byte sizes and
        // may carry an arbitrary padding length before the payload.
        let meta1 = build_metadata(
            [0xD2, 0xBE, 0xD2, 0xBE],
            &[(
                "memory",
                vec![TagSpec::Special {
                    name: "Memory",
                    indices: &[0, 0],
                    disk_size: 3,
                    mem_size: 12,
                    pad: &[1, 2, 3, 4, 5],
                    data: &[0xDE, 0xAD, 0xBE],
                }],
            )],
        );
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("meta1", meta1.clone())));
        let parsed1 = parse_metadata(&layers, "meta1").unwrap();
        assert_eq!(parsed1.header.version, 2);
        let tag = parsed1.group("memory").unwrap().tag("Memory", &[0, 0]).unwrap();
        assert_eq!(tag.data_disk_size, 3);
        assert_eq!(tag.data_mem_size, 12);
        assert_eq!(subslice(&meta1, tag.data_offset, 3), &[0xDE, 0xAD, 0xBE]);
    }

    #[test]
    fn reads_tag_values_and_data_in_each_integer_width() {
        let meta = build_metadata(
            [0xD1, 0xBA, 0xD1, 0xBA],
            &[(
                "values",
                vec![
                    TagSpec::Regular { name: "u8", indices: &[], data: &[0x12] },
                    TagSpec::Regular { name: "u16", indices: &[], data: &0x1234u16.to_le_bytes() },
                    TagSpec::Regular { name: "u32", indices: &[], data: &0x1234_5678u32.to_le_bytes() },
                    TagSpec::Regular { name: "u64", indices: &[], data: &0x1234_5678_9ABC_DEF0u64.to_le_bytes() },
                ],
            )],
        );
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("meta", meta)));
        let parsed = parse_metadata(&layers, "meta").unwrap();
        let values = parsed.group("values").unwrap();
        assert_eq!(read_tag_value(&layers, "meta", values.tag("u8", &[]).unwrap()).unwrap(), 0x12);
        assert_eq!(read_tag_value(&layers, "meta", values.tag("u16", &[]).unwrap()).unwrap(), 0x1234);
        assert_eq!(read_tag_value(&layers, "meta", values.tag("u32", &[]).unwrap()).unwrap(), 0x1234_5678);
        assert_eq!(
            read_tag_value(&layers, "meta", values.tag("u64", &[]).unwrap()).unwrap(),
            0x1234_5678_9ABC_DEF0
        );
        assert_eq!(
            read_tag_data(&layers, "meta", values.tag("u16", &[]).unwrap()).unwrap(),
            0x1234u16.to_le_bytes()
        );
    }

    #[test]
    fn build_maps_memory_regions_into_the_base_layer() {
        let meta = build_metadata(
            [0xD1, 0xBA, 0xD1, 0xBA],
            &[(
                "memory",
                vec![
                    TagSpec::Regular { name: "regionsCount", indices: &[], data: &2u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPPN", indices: &[0], data: &1u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPageNum", indices: &[0], data: &3u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionSize", indices: &[0], data: &2u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPPN", indices: &[1], data: &5u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPageNum", indices: &[1], data: &7u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionSize", indices: &[1], data: &1u32.to_le_bytes() },
                ],
            )],
        );
        let mut base = vec![0u8; 0x9000];
        base[0x3000] = 0xAA;
        base[0x7000] = 0xBB;
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", base)));
        layers.add(Arc::new(BufferLayer::new("meta", meta)));

        let layer = build(&layers, "vmem", "base", "meta").unwrap();
        assert_eq!(layer.kind(), "VmwareLayer");
        assert_eq!(layer.base_layer(), "base");
        assert_eq!(layer.dependencies(), vec!["base".to_string(), "meta".to_string()]);
        assert_eq!(layer.segments().len(), 2);
        assert_eq!(layer.segments()[0], Segment::linear(0x1000, 0x3000, 0x2000));
        assert_eq!(layer.segments()[1], Segment::linear(0x5000, 0x7000, 0x1000));

        layers.add(Arc::new(layer));
        assert_eq!(&layers.read("vmem", 0x1000, 1, false).unwrap(), &[0xAA]);
        assert_eq!(&layers.read("vmem", 0x5000, 1, false).unwrap(), &[0xBB]);
    }

    #[test]
    fn rejects_bad_magic_and_implausible_metadata() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("empty", vec![0u8; 32])));
        assert!(parse_metadata(&layers, "empty").is_err());

        let mut bad_count = vec![0u8; 12];
        bad_count[0..4].copy_from_slice(&[0xD1, 0xBA, 0xD1, 0xBA]);
        bad_count[8..12].copy_from_slice(&1_000_000u32.to_le_bytes());
        layers.add(Arc::new(BufferLayer::new("bad", bad_count)));
        assert!(parse_metadata(&layers, "bad").is_err());
    }
}
