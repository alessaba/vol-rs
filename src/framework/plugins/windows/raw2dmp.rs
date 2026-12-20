//! Convert a physical memory sample into a WinDbg kernel crash dump.
//!
//! The output is a full crash dump (`DumpType` 1): a 4 KiB or 8 KiB header
//! describing the kernel's key structures and listing the physical page runs
//! that follow it. The layout is written for this port from the public Windows
//! crash dump format and the offsets Microsoft and QEMU use; no Volatility 2
//! source was consulted.
//!
//! The header's context record and exception record are left zero and no KPCR
//! or context segment is patched in: vol-rs and Volatility 3 read memory
//! through their own layers and do not need them. On 64-bit Windows 8+ kernels
//! the kernel keeps its debugger data block encoded by default; this port has
//! no decoder, so the block cannot be read and conversion is refused rather
//! than writing a header with unknown pointers. On 32-bit PAE kernels
//! `DirectoryTableBase` records the layer's page map offset as it is.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::layers::crash::{
    CrashDumpHeader, DEFAULT_DUMP_BLOCK_SIZE, MAX_DUMP_BLOCK_SIZE, PhysicalRun, runs_from_regions,
    write_dump,
};
use crate::framework::layers::intel::IntelLayer;
use crate::framework::plugins::windows::{info, kernel_module, kpcrs, physical_layer};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, TreeGrid, Value};

/// The comment stamped into converted dumps, matching the one Volatility 2
/// writes so other tools see the same marker.
const CONVERSION_COMMENT: &str = "File was converted with Volatility";

/// Chunk size used when the caller does not ask for another.
const DEFAULT_BLOCK_SIZE: usize = DEFAULT_DUMP_BLOCK_SIZE;

/// Converts a physical memory sample to a WinDbg crash dump.
pub struct Raw2Dmp;

impl Plugin for Raw2Dmp {
    fn name(&self) -> &'static str {
        "windows.raw2dmp.Raw2Dmp"
    }

    fn description(&self) -> &'static str {
        "Converts a physical memory sample to a WinDbg crash dump"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new(
                "output_image",
                "Name of the output crash dump file",
                RequirementKind::String,
            )
            .required(),
            Requirement::new(
                "blocksize",
                "Size of blocks to write at a time",
                RequirementKind::Int,
            )
            .with_default(ConfigValue::Int(DEFAULT_BLOCK_SIZE as i64)),
            // Accepted for command-line parity with Volatility 2's raw2dmp;
            // the conversion itself is unchanged.
            Requirement::new(
                "count",
                "Accepted for compatibility with Volatility 2's progress option",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![Column::string("Status")]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;

        let output_image = config
            .get_string("output_image")
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                VolatilityError::Other(
                    "No output image was specified; pass --output-image".to_string(),
                )
            })?;
        let blocksize = match config.get_int("blocksize") {
            Some(value) if value > 0 => {
                let value = usize::try_from(value).map_err(|_| {
                    VolatilityError::Other(format!(
                        "blocksize {value} is too large for this platform"
                    ))
                })?;
                if value > MAX_DUMP_BLOCK_SIZE {
                    return Err(VolatilityError::Other(format!(
                        "blocksize must be at most {MAX_DUMP_BLOCK_SIZE} bytes, got {value}"
                    )));
                }
                value
            }
            Some(value) => {
                return Err(VolatilityError::Other(format!(
                    "blocksize must be positive, got {value}"
                )));
            }
            None => DEFAULT_BLOCK_SIZE,
        };

        // A relative name is placed in the run's output directory (the current
        // directory by default); an absolute name is used as given.
        let output_path = crate::framework::plugins::output_path(&output_image);
        check_output_path(&output_path)?;

        let layer = context.layers.get(&kernel.layer_name)?;
        let intel = layer.as_any().downcast_ref::<IntelLayer>().ok_or_else(|| {
            VolatilityError::Other(format!(
                "The kernel layer '{}' is not an Intel paging layer",
                kernel.layer_name
            ))
        })?;
        let is_64bit = intel.config().bits_per_register == 64;
        let pae_enabled = intel.config().pae;
        let directory_table_base = intel.page_map_offset();

        let kdbg = info::debugger_data_block(&context, &kernel).ok_or_else(|| {
            VolatilityError::Other(
                "Couldn't find a readable KDBG block (the debugger data block may be encoded on this kernel)"
                    .to_string(),
            )
        })?;
        let kdbg_field = |name: &str| -> Result<u64> {
            kdbg.member(name)
                .and_then(|member| member.as_u64())
                .map_err(|error| {
                    VolatilityError::Other(format!(
                        "Couldn't read {name} from the debugger data block: {error}"
                    ))
                })
        };
        let pfn_data_base = kdbg_field("MmPfnDatabase")?;
        let ps_loaded_module_list = kdbg_field("PsLoadedModuleList")?;
        let ps_active_process_head = kdbg_field("PsActiveProcessHead")?;
        let kd_debugger_data_block = canonicalize_kdbg_pointer(kdbg.offset(), is_64bit);

        let version = context
            .object_from_symbol(&kernel, "KdVersionBlock", Some("_DBGKD_GET_VERSION64"))
            .map_err(|error| {
                VolatilityError::Other(format!("Couldn't find _DBGKD_GET_VERSION64: {error}"))
            })?;
        let version_field = |name: &str| -> Result<u64> {
            version
                .member(name)
                .and_then(|member| member.as_u64())
                .map_err(|error| {
                    VolatilityError::Other(format!(
                        "Couldn't find _DBGKD_GET_VERSION64 field {name}: {error}"
                    ))
                })
        };
        let major_version = version_field("MajorVersion")? as u16;
        let minor_version = version_field("MinorVersion")? as u16;
        let machine_image_type = version_field("MachineType")? as u16;

        // The number of processors is however many control blocks the image
        // actually holds; a kernel with none still converts, recording zero.
        let number_processors = kpcrs::list_kpcrs(&context, &kernel)
            .map(|list| list.len())
            .unwrap_or_else(|error| {
                log::debug!("raw2dmp: could not enumerate processors: {error}");
                0
            });
        let number_processors = u32::try_from(number_processors).unwrap_or(u32::MAX);
        // Shared user data is fixed at a known address and may be absent from
        // a minimal capture; a missing timestamp is recorded as zero.
        let system_time = info::shared_user_data(&context, &kernel)
            .ok()
            .and_then(|shared| info::shared_system_time_raw(&shared))
            .unwrap_or(0);

        let physical_name = physical_layer(config);
        let physical = context.layers.get(&physical_name)?;
        let regions = physical.mapped_regions(&context.layers);
        let runs = runs_from_regions(&regions, is_64bit)?;

        let header = build_header(HeaderParts {
            is_64bit,
            pae_enabled,
            directory_table_base,
            pfn_data_base,
            ps_loaded_module_list,
            ps_active_process_head,
            major_version,
            minor_version,
            machine_image_type,
            number_processors,
            kd_debugger_data_block,
            system_time,
            runs,
        });

        // Validate the header before creating the output file, so a refused
        // header leaves nothing behind.
        header.encode()?;
        let mut file = open_output_file(&output_path)?;
        let result = (|| -> Result<u64> {
            let written = write_dump(
                &context.layers,
                &physical_name,
                &header,
                &mut file,
                blocksize,
            )?;
            file.flush().map_err(|error| {
                VolatilityError::Io(format!(
                    "Could not flush {}: {error}",
                    output_path.display()
                ))
            })?;
            Ok(written)
        })();
        let written = match result {
            Ok(written) => written,
            Err(error) => {
                drop(file);
                let _ = std::fs::remove_file(&output_path);
                return Err(error);
            }
        };
        log::debug!(
            "Wrote {written} bytes of crash dump to {}",
            output_path.display()
        );

        let mut grid = TreeGrid::new(self.columns());
        grid.push(
            0,
            vec![Value::string(format!(
                "The memory image was converted to {}",
                output_path.display()
            ))],
        )?;
        Ok(grid)
    }
}

/// The fields the plugin reads from the kernel, kept separate from the header
/// builder so the header can be checked without a full image.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeaderParts {
    is_64bit: bool,
    pae_enabled: bool,
    directory_table_base: u64,
    pfn_data_base: u64,
    ps_loaded_module_list: u64,
    ps_active_process_head: u64,
    major_version: u16,
    minor_version: u16,
    machine_image_type: u16,
    number_processors: u32,
    kd_debugger_data_block: u64,
    system_time: u64,
    runs: Vec<PhysicalRun>,
}

fn build_header(parts: HeaderParts) -> CrashDumpHeader {
    CrashDumpHeader {
        is_64bit: parts.is_64bit,
        major_version: parts.major_version,
        minor_version: parts.minor_version,
        directory_table_base: parts.directory_table_base,
        pfn_data_base: parts.pfn_data_base,
        ps_loaded_module_list: parts.ps_loaded_module_list,
        ps_active_process_head: parts.ps_active_process_head,
        machine_image_type: parts.machine_image_type,
        number_processors: parts.number_processors,
        kd_debugger_data_block: parts.kd_debugger_data_block,
        pae_enabled: parts.pae_enabled,
        system_time: parts.system_time,
        comment: CONVERSION_COMMENT.to_string(),
        runs: parts.runs,
    }
}

/// The KDBG address as the dump header stores it.
///
/// A 64-bit header carries a canonical kernel address, so the upper sixteen
/// bits are set; a 32-bit one carries the low thirty-two bits.
fn canonicalize_kdbg_pointer(address: u64, is_64bit: bool) -> u64 {
    if is_64bit {
        address | 0xFFFF_0000_0000_0000
    } else {
        address & 0xFFFF_FFFF
    }
}

/// Refuse an output path that exists as an ordinary file of more than one
/// byte, the rule Volatility 2's raw2dmp applies, or that is a directory.
fn check_output_path(path: &Path) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Err(VolatilityError::Other(format!(
                    "The output path {} is a directory",
                    path.display()
                )));
            }
            if metadata.len() > 1 {
                return Err(VolatilityError::Other(
                    "Refusing to overwrite an existing file, please remove it before continuing"
                        .to_string(),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(VolatilityError::Io(format!(
                "Could not inspect {}: {error}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Create the output file after checking it is safe to write to, making its
/// parent directory when one was named and was not there yet.
fn open_output_file(path: &Path) -> Result<File> {
    check_output_path(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                VolatilityError::Io(format!(
                    "Could not create output directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A crash dump holds raw memory, so keep it private like the files
        // other plugins extract.
        options.mode(0o600);
    }
    options.open(path).map_err(|error| {
        VolatilityError::Io(format!("Could not create {}: {error}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::plugins::PluginRegistry;

    #[test]
    fn declares_its_name_description_columns_and_requirements() {
        let plugin = Raw2Dmp;
        assert_eq!(plugin.name(), "windows.raw2dmp.Raw2Dmp");
        assert_eq!(
            plugin.description(),
            "Converts a physical memory sample to a WinDbg crash dump"
        );
        assert_eq!(plugin.operating_system(), OperatingSystem::Windows);
        let columns: Vec<String> = plugin
            .columns()
            .into_iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(columns, vec!["Status"]);

        let requirements = plugin.requirements();
        let kernel = requirements
            .iter()
            .find(|requirement| requirement.name == "kernel")
            .expect("kernel requirement");
        assert_eq!(kernel.kind, RequirementKind::Kernel);
        assert!(!kernel.optional);

        let output = requirements
            .iter()
            .find(|requirement| requirement.name == "output_image")
            .expect("output_image requirement");
        assert_eq!(output.kind, RequirementKind::String);
        assert!(!output.optional);

        let blocksize = requirements
            .iter()
            .find(|requirement| requirement.name == "blocksize")
            .expect("blocksize requirement");
        assert_eq!(blocksize.kind, RequirementKind::Int);
        assert_eq!(blocksize.default, Some(ConfigValue::Int(5_242_880)));

        let registry = PluginRegistry::new();
        let registered = registry
            .get("windows.raw2dmp.Raw2Dmp")
            .expect("raw2dmp registered");
        assert_eq!(
            registry.get("windows.raw2dmp.Raw2Dmp").unwrap().name(),
            "windows.raw2dmp.Raw2Dmp"
        );
        assert_eq!(registered.name(), "windows.raw2dmp.Raw2Dmp");
        let registered_columns: Vec<String> = registered
            .columns()
            .into_iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(registered_columns, vec!["Status"]);
    }

    #[test]
    fn builds_a_header_from_injected_fields() {
        let parts = HeaderParts {
            is_64bit: true,
            pae_enabled: false,
            directory_table_base: 0x1AB000,
            pfn_data_base: 0x1234_5000,
            ps_loaded_module_list: 0x2345_6000,
            ps_active_process_head: 0x3456_7000,
            major_version: 15,
            minor_version: 2600,
            machine_image_type: 0x8664,
            number_processors: 3,
            kd_debugger_data_block: 0xFFFF_8000_1000_0000,
            system_time: 0x0102_0304_0506_0708,
            runs: vec![PhysicalRun {
                base_page: 0,
                page_count: 1,
            }],
        };
        let header = build_header(parts.clone());
        assert_eq!(header.is_64bit, true);
        assert_eq!(header.pae_enabled, false);
        assert_eq!(header.major_version, 15);
        assert_eq!(header.minor_version, 2600);
        assert_eq!(header.machine_image_type, 0x8664);
        assert_eq!(header.number_processors, 3);
        assert_eq!(header.directory_table_base, 0x1AB000);
        assert_eq!(header.pfn_data_base, 0x1234_5000);
        assert_eq!(header.ps_loaded_module_list, 0x2345_6000);
        assert_eq!(header.ps_active_process_head, 0x3456_7000);
        assert_eq!(header.kd_debugger_data_block, 0xFFFF_8000_1000_0000);
        assert_eq!(header.system_time, 0x0102_0304_0506_0708);
        assert_eq!(header.comment, CONVERSION_COMMENT);
        assert_eq!(header.runs, parts.runs);

        let encoded = header.encode().unwrap();
        assert_eq!(&encoded[0..4], b"PAGE");
        assert_eq!(&encoded[4..8], b"DU64");
        assert_eq!(
            u64::from_le_bytes(encoded[0x10..0x18].try_into().unwrap()),
            0x1AB000
        );
        assert_eq!(
            u64::from_le_bytes(encoded[0x80..0x88].try_into().unwrap()),
            0xFFFF_8000_1000_0000
        );
        assert_eq!(
            &encoded[0xFB0..0xFB0 + CONVERSION_COMMENT.len()],
            CONVERSION_COMMENT.as_bytes()
        );
        assert_eq!(encoded[0xFB0 + CONVERSION_COMMENT.len()], 0);

        let mut parts32 = parts;
        parts32.is_64bit = false;
        parts32.pae_enabled = true;
        parts32.major_version = 6;
        parts32.minor_version = 1;
        parts32.machine_image_type = 0x14C;
        parts32.directory_table_base = 0x123000;
        let header = build_header(parts32);
        let encoded = header.encode().unwrap();
        assert_eq!(&encoded[0..4], b"PAGE");
        assert_eq!(&encoded[4..8], b"DUMP");
        assert_eq!(encoded[0x5C], 1);
        assert_eq!(
            u32::from_le_bytes(encoded[0x10..0x14].try_into().unwrap()),
            0x123000
        );
        assert_eq!(
            &encoded[0x820..0x820 + CONVERSION_COMMENT.len()],
            CONVERSION_COMMENT.as_bytes()
        );
    }

    #[test]
    fn canonicalizes_the_debugger_data_block_pointer_for_each_width() {
        let full = 0xFFFF_F800_1234_5000u64;
        assert_eq!(canonicalize_kdbg_pointer(full, true), full);
        assert_eq!(canonicalize_kdbg_pointer(0xF800_1234_5000, true), full);
        assert_eq!(canonicalize_kdbg_pointer(0x8000_1234, false), 0x8000_1234);
        assert_eq!(canonicalize_kdbg_pointer(0x1_8000_1234, false), 0x8000_1234);
    }

    #[test]
    fn output_file_refuses_to_overwrite_an_existing_file_larger_than_one_byte() {
        let unique = format!(
            "vol-rs-raw2dmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.dmp");

        // A new file is created, and a nested parent directory is made too.
        let file = open_output_file(&path).unwrap();
        drop(file);
        assert!(path.exists());
        let nested = dir.join("nested").join("out.dmp");
        drop(open_output_file(&nested).unwrap());
        assert!(nested.exists());

        // Existing files of at most one byte may be reused and are truncated.
        drop(open_output_file(&path).unwrap());
        std::fs::write(&path, b"x").unwrap();
        drop(open_output_file(&path).unwrap());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);

        // Anything longer is left untouched and reported in Volatility 2's
        // words.
        std::fs::write(&path, b"xy").unwrap();
        let error = open_output_file(&path).unwrap_err().to_string();
        assert_eq!(
            error,
            "Refusing to overwrite an existing file, please remove it before continuing"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"xy");

        // A directory is not opened as a file.
        assert!(open_output_file(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_without_an_image_or_symbols_reports_an_error_without_panicking() {
        let context = Arc::new(Context::new());
        let config = Configuration::new();
        config.set(
            "output_image",
            ConfigValue::Str("never-created.dmp".to_string()),
        );
        assert!(Raw2Dmp.run(context, &config).is_err());

        let context = Arc::new(Context::new());
        let config = Configuration::new();
        assert!(Raw2Dmp.run(context, &config).is_err());
    }
}
