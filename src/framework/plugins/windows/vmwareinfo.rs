//! Information from VMware VMSS/VMSN snapshot metadata.
//!
//! VMware stores a suspended VM's memory in a `.vmem` file and its metadata in
//! a tagged key/value file with a `.vmss` or `.vmsn` extension. The metadata
//! has a header, groups of tags and the memory-region map. Volatility 2's
//! `vmwareinfo` reported the header, the memory runs and every tag; Volatility 3
//! has no equivalent. This reads the public VMware metadata layout and reuses
//! the port's VMware layer.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::path::Path;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::segmented::SegmentedLayer;
use crate::framework::layers::{vmware, LayerContainer};
use crate::framework::plugins::windows::physical_layer;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};

const PAGE_SIZE: u64 = 0x1000;
/// Bound on the region count read from metadata, so a corrupt value cannot
/// make the metadata walk unbounded.
const MAX_REGIONS: u64 = 1_000_000;

/// One memory run, with the offsets the way Volatility 2 emits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VmwareRun {
    file_offset: u64,
    memory_offset: u64,
    length: u64,
}

/// Describes a VMware snapshot's metadata and memory runs.
pub struct VMwareInfo;

impl Plugin for VMwareInfo {
    fn name(&self) -> &'static str {
        "windows.vmwareinfo.VMwareInfo"
    }

    fn description(&self) -> &'static str {
        "Dump VMware VMSS/VMSN information"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::new(
                "primary",
                "VMware metadata layer to describe",
                RequirementKind::TranslationLayer,
            ),
            Requirement::new(
                "dump-dir",
                "Directory in which to dump the screenshot (if available)",
                RequirementKind::String,
            ),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Any
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::new("Magic", ColumnType::UInt),
            Column::uint("Version"),
            Column::new("GroupCount", ColumnType::UInt),
            Column::new("File Offset", ColumnType::UInt),
            Column::new("PhysMem Offset", ColumnType::UInt),
            Column::new("Size", ColumnType::UInt),
            Column::new("DataOffset", ColumnType::UInt),
            Column::new("DataSize", ColumnType::UInt),
            Column::string("Name"),
            Column::string("Value"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let layer_name = physical_layer(config);
        let layer = context.layers.get(&layer_name)?;

        let (meta_layer, runs) = if layer.kind() == "VmwareLayer" {
            let segmented = layer
                .as_any()
                .downcast_ref::<SegmentedLayer>()
                .ok_or_else(|| {
                    VolatilityError::Other(
                        "VMware layer cannot expose its memory segments".to_string(),
                    )
                })?;
            let meta_layer = layer
                .dependencies()
                .get(1)
                .cloned()
                .ok_or_else(|| {
                    VolatilityError::Other("VMware layer has no metadata layer".to_string())
                })?;
            let runs = segmented
                .segments()
                .iter()
                .map(|segment| VmwareRun {
                    file_offset: segment.mapped_offset,
                    memory_offset: segment.offset,
                    length: segment.length,
                })
                .collect();
            (meta_layer, runs)
        } else {
            // A metadata file opened directly describes memory inside itself,
            // which is Volatility 2's VMWareAddressSpace layout.
            let metadata = vmware::parse_metadata(&context.layers, &layer_name)?;
            let runs = runs_from_metadata(&context.layers, &layer_name, &metadata)?;
            (layer_name, runs)
        };

        let metadata = vmware::parse_metadata(&context.layers, &meta_layer)?;
        let dump_dir = screenshot_directory(config)?;

        let mut grid = TreeGrid::new(self.columns());
        grid.push(
            0,
            vec![
                Value::hex(u64::from(metadata.header.magic)),
                Value::uint(u64::from(metadata.header.version)),
                Value::hex(u64::from(metadata.header.group_count)),
                blank(),
                blank(),
                blank(),
                blank(),
                blank(),
                blank(),
                blank(),
            ],
        )?;

        for run in runs {
            grid.push(
                0,
                vec![
                    blank(),
                    blank(),
                    blank(),
                    Value::hex(run.file_offset),
                    Value::hex(run.memory_offset),
                    Value::hex(run.length),
                    blank(),
                    blank(),
                    blank(),
                    blank(),
                ],
            )?;
        }

        let mut screenshots: Vec<&vmware::VmwareTag> = Vec::new();
        for group in &metadata.groups {
            for tag in &group.tags {
                grid.push(
                    0,
                    vec![
                        blank(),
                        blank(),
                        blank(),
                        blank(),
                        blank(),
                        blank(),
                        Value::hex(tag.data_offset),
                        Value::hex(tag.data_mem_size),
                        Value::string(format!(
                            "{}/{}{}",
                            group.name,
                            tag.name,
                            tag.indices_text()
                        )),
                        tag_value(&context.layers, &meta_layer, tag),
                    ],
                )?;
                if group.name == "MKSVMX" && tag.name == "imageData" && tag.data_mem_size > 0 {
                    screenshots.push(tag);
                }
            }
        }

        if let Some(directory) = dump_dir {
            let path = directory.join("screenshot.png");
            for tag in screenshots {
                let data = vmware::read_tag_data(&context.layers, &meta_layer, tag)?;
                std::fs::write(&path, data).map_err(|error| {
                    VolatilityError::Other(format!(
                        "Could not write {}: {error}",
                        path.display()
                    ))
                })?;
            }
        }

        Ok(grid)
    }
}

/// An empty cell for a row that belongs to another section of the output.
fn blank() -> Value {
    Value::string("")
}

fn screenshot_directory(config: &Configuration) -> Result<Option<std::path::PathBuf>> {
    let Some(directory) = config.get_string("dump-dir").filter(|dir| !dir.is_empty()) else {
        return Ok(None);
    };
    if !Path::new(&directory).is_dir() {
        return Err(VolatilityError::Other(format!(
            "{directory} is not a directory"
        )));
    }
    Ok(Some(std::path::PathBuf::from(directory)))
}

/// Render a tag's value the way Volatility 2's `cast_as` branches do: one and
/// two byte values in decimal, four and eight byte values in hexadecimal, and
/// anything else blank.
fn tag_value(layers: &LayerContainer, meta_layer: &str, tag: &vmware::VmwareTag) -> Value {
    let formatted = match tag.data_mem_size {
        0 => Ok(String::new()),
        1 | 2 => vmware::read_tag_value(layers, meta_layer, tag)
            .map(|value| value.to_string()),
        4 => vmware::read_tag_value(layers, meta_layer, tag)
            .map(|value| format!("{:#x}", value as u32)),
        8 => vmware::read_tag_value(layers, meta_layer, tag)
            .map(|value| format!("{value:#x}")),
        _ => Ok(String::new()),
    };
    match formatted {
        Ok(text) => Value::string(text),
        Err(_) => Value::unreadable(),
    }
}

/// Compute the runs of a metadata file that holds its own memory, following
/// Volatility 2's VMWareAddressSpace layout.
fn runs_from_metadata(
    layers: &LayerContainer,
    meta_layer: &str,
    metadata: &vmware::VmwareMetadata,
) -> Result<Vec<VmwareRun>> {
    let memory = metadata
        .group("memory")
        .ok_or_else(|| VolatilityError::Other("VMware snapshot has no memory group".to_string()))?;
    let regions_count = memory
        .tag("regionsCount", &[])
        .map(|tag| vmware::read_tag_value(layers, meta_layer, tag))
        .transpose()?
        .unwrap_or(0);

    let mut runs = Vec::new();
    if regions_count != 0 {
        if regions_count > MAX_REGIONS {
            return Err(VolatilityError::Other(format!(
                "VMware metadata names an implausible {regions_count} regions"
            )));
        }
        let memory_tag = memory
            .tag("Memory", &[0, 0])
            .ok_or_else(|| VolatilityError::Other("Cannot find the Memory tag".to_string()))?;
        let base = memory_tag.data_offset;
        for region in 0..regions_count {
            let region = region as u32;
            let value = |name: &str| -> Result<Option<u64>> {
                memory
                    .tag(name, &[region])
                    .map(|tag| vmware::read_tag_value(layers, meta_layer, tag))
                    .transpose()
            };
            let (Some(ppn), Some(page_num), Some(size)) = (
                value("regionPPN")?,
                value("regionPageNum")?,
                value("regionSize")?,
            ) else {
                continue;
            };
            let Some(memory_offset) = ppn.checked_mul(PAGE_SIZE) else {
                continue;
            };
            let Some(file_offset) = page_num
                .checked_mul(PAGE_SIZE)
                .and_then(|offset| offset.checked_add(base))
            else {
                continue;
            };
            let Some(length) = size.checked_mul(PAGE_SIZE) else {
                continue;
            };
            runs.push(VmwareRun {
                file_offset,
                memory_offset,
                length,
            });
        }
    } else {
        let memory_tag = memory
            .tag_named("Memory")
            .ok_or_else(|| {
                VolatilityError::Other("Cannot find the single-region Memory tag".to_string())
            })?;
        runs.push(VmwareRun {
            file_offset: memory_tag.data_offset,
            memory_offset: 0,
            length: memory_tag.data_disk_size,
        });
    }

    if runs.is_empty() {
        return Err(VolatilityError::Other(
            "Cannot find any memory run information".to_string(),
        ));
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::context::ConfigValue;
    use crate::framework::layers::physical::BufferLayer;
    use crate::framework::plugins::PluginRegistry;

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
            buf[entry_at..entry_at + group_name.len()].copy_from_slice(group_name.as_bytes());
            let tags_offset = buf.len() as u64;
            buf[entry_at + 64..entry_at + 72].copy_from_slice(&tags_offset.to_le_bytes());
            for tag in tags {
                match tag {
                    TagSpec::Regular { name, indices, data } => {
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

    fn sample_metadata() -> Vec<u8> {
        build_metadata(
            [0xD1, 0xBA, 0xD1, 0xBA],
            &[
                (
                    "memory",
                    vec![
                        TagSpec::Regular { name: "regionsCount", indices: &[], data: &1u32.to_le_bytes() },
                        TagSpec::Regular { name: "regionPPN", indices: &[0], data: &1u32.to_le_bytes() },
                        TagSpec::Regular { name: "regionPageNum", indices: &[0], data: &2u32.to_le_bytes() },
                        TagSpec::Regular { name: "regionSize", indices: &[0], data: &3u32.to_le_bytes() },
                    ],
                ),
                (
                    "config",
                    vec![TagSpec::Regular { name: "flag", indices: &[], data: &42u16.to_le_bytes() }],
                ),
                (
                    "MKSVMX",
                    vec![TagSpec::Regular { name: "imageData", indices: &[], data: &[1, 2, 3, 4, 5] }],
                ),
            ],
        )
    }

    fn setup_layer(metadata: Vec<u8>) -> (Arc<Context>, Configuration) {
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("base", vec![0u8; 0x8000])));
        context
            .layers
            .add(Arc::new(BufferLayer::new("meta", metadata)));
        let layer = vmware::build(&context.layers, "memory_layer", "base", "meta").unwrap();
        context.layers.add(Arc::new(layer));
        let config = Configuration::new();
        config.set("physical_layer", ConfigValue::Str("memory_layer".to_string()));
        (context, config)
    }

    fn text(value: &Value) -> String {
        value.to_string()
    }

    #[test]
    fn declares_its_columns_and_registers_itself() {
        let plugin = VMwareInfo;
        assert_eq!(plugin.name(), "windows.vmwareinfo.VMwareInfo");
        assert_eq!(plugin.description(), "Dump VMware VMSS/VMSN information");
        assert_eq!(plugin.operating_system(), OperatingSystem::Any);
        let columns: Vec<String> = plugin
            .columns()
            .into_iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(
            columns,
            vec![
                "Magic",
                "Version",
                "GroupCount",
                "File Offset",
                "PhysMem Offset",
                "Size",
                "DataOffset",
                "DataSize",
                "Name",
                "Value",
            ]
        );
        let requirements = plugin.requirements();
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[1].name, "dump-dir");
        assert_eq!(requirements[1].kind, RequirementKind::String);
        assert!(requirements[1].optional);
        assert!(PluginRegistry::new().get("windows.vmwareinfo.VMwareInfo").is_some());
    }

    #[test]
    fn run_reports_the_header_runs_and_tags() {
        let (context, config) = setup_layer(sample_metadata());
        let grid = VMwareInfo.run(context, &config).unwrap();
        assert_eq!(grid.columns().len(), 10);
        // Header + one run + six tags.
        assert_eq!(grid.rows().len(), 8);

        let header = &grid.rows()[0].values;
        assert_eq!(text(&header[0]), "0xbad1bad1");
        assert_eq!(text(&header[1]), "1");
        assert_eq!(text(&header[2]), "0x3");
        assert!(header[3..].iter().all(|value| text(value).is_empty()));

        let run = &grid.rows()[1].values;
        assert_eq!(text(&run[3]), "0x2000");
        assert_eq!(text(&run[4]), "0x1000");
        assert_eq!(text(&run[5]), "0x3000");
        assert!(run[..3].iter().all(|value| text(value).is_empty()));
        assert!(run[6..].iter().all(|value| text(value).is_empty()));

        let first_tag = &grid.rows()[2].values;
        assert_eq!(text(&first_tag[7]), "0x4");
        assert_eq!(text(&first_tag[8]), "memory/regionsCount");
        assert_eq!(text(&first_tag[9]), "0x1");
        assert_eq!(text(&grid.rows()[3].values[8]), "memory/regionPPN[0]");
        assert_eq!(text(&grid.rows()[3].values[9]), "0x1");
        assert_eq!(text(&grid.rows()[4].values[8]), "memory/regionPageNum[0]");
        assert_eq!(text(&grid.rows()[4].values[9]), "0x2");
        assert_eq!(text(&grid.rows()[5].values[8]), "memory/regionSize[0]");
        assert_eq!(text(&grid.rows()[5].values[9]), "0x3");
        assert_eq!(text(&grid.rows()[6].values[8]), "config/flag");
        assert_eq!(text(&grid.rows()[6].values[9]), "42");
        assert_eq!(text(&grid.rows()[7].values[8]), "MKSVMX/imageData");
        assert_eq!(text(&grid.rows()[7].values[9]), "");
    }

    #[test]
    fn dump_dir_receives_the_snapshot_screenshot() {
        let unique = format!(
            "vol-rs-vmwareinfo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let directory = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&directory).unwrap();

        let (context, config) = setup_layer(sample_metadata());
        config.set(
            "dump-dir",
            ConfigValue::Str(directory.to_string_lossy().into_owned()),
        );
        VMwareInfo.run(context, &config).unwrap();
        assert_eq!(
            std::fs::read(directory.join("screenshot.png")).unwrap(),
            vec![1, 2, 3, 4, 5]
        );

        let (context, bad_config) = setup_layer(sample_metadata());
        bad_config.set(
            "dump-dir",
            ConfigValue::Str(directory.join("missing").to_string_lossy().into_owned()),
        );
        let error = VMwareInfo
            .run(context, &bad_config)
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a directory"), "{error}");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn direct_metadata_file_uses_the_single_region_memory_tag() {
        let metadata = build_metadata(
            [0xD0, 0xBE, 0xD2, 0xBE],
            &[(
                "memory",
                vec![TagSpec::Special {
                    name: "Memory",
                    indices: &[0, 0],
                    disk_size: 4,
                    mem_size: 4,
                    pad: &[0xAA, 0xBB],
                    data: &[9, 8, 7, 6],
                }],
            )],
        );
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("raw_meta", metadata)));
        let expected_offset = vmware::parse_metadata(&context.layers, "raw_meta")
            .unwrap()
            .group("memory")
            .unwrap()
            .tag("Memory", &[0, 0])
            .unwrap()
            .data_offset;
        let config = Configuration::new();
        config.set("physical_layer", ConfigValue::Str("raw_meta".to_string()));

        let grid = VMwareInfo.run(context, &config).unwrap();
        // Header + one run + one tag.
        assert_eq!(grid.rows().len(), 3);
        let run = &grid.rows()[1].values;
        assert_eq!(text(&run[3]), format!("{expected_offset:#x}"));
        assert_eq!(text(&run[4]), "0x0");
        assert_eq!(text(&run[5]), "0x4");
    }

    #[test]
    fn direct_metadata_file_with_regions_offsets_from_the_memory_tag() {
        let metadata = build_metadata(
            [0xD1, 0xBA, 0xD1, 0xBA],
            &[(
                "memory",
                vec![
                    TagSpec::Regular { name: "Memory", indices: &[0, 0], data: &[] },
                    TagSpec::Regular { name: "regionsCount", indices: &[], data: &1u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPPN", indices: &[0], data: &3u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionPageNum", indices: &[0], data: &4u32.to_le_bytes() },
                    TagSpec::Regular { name: "regionSize", indices: &[0], data: &5u32.to_le_bytes() },
                ],
            )],
        );
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("raw_meta", metadata)));
        let base = vmware::parse_metadata(&context.layers, "raw_meta")
            .unwrap()
            .group("memory")
            .unwrap()
            .tag("Memory", &[0, 0])
            .unwrap()
            .data_offset;
        let config = Configuration::new();
        config.set("physical_layer", ConfigValue::Str("raw_meta".to_string()));

        let grid = VMwareInfo.run(context, &config).unwrap();
        let run = &grid.rows()[1].values;
        assert_eq!(text(&run[3]), format!("{:#x}", base + 4 * PAGE_SIZE));
        assert_eq!(text(&run[4]), format!("{:#x}", 3 * PAGE_SIZE));
        assert_eq!(text(&run[5]), format!("{:#x}", 5 * PAGE_SIZE));
    }

    #[test]
    fn a_raw_non_vmware_layer_is_rejected() {
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("raw", vec![0u8; 0x1000])));
        let config = Configuration::new();
        config.set("physical_layer", ConfigValue::Str("raw".to_string()));
        assert!(VMwareInfo.run(context, &config).is_err());
    }
}
