//! Information from VirtualBox ELF core dumps.
//!
//! VirtualBox can save a running VM as an ELF core file. A `PT_NOTE` segment
//! carries a `VBCORE` note whose descriptor records the format magic and
//! version, the VirtualBox release and CPU count, while the `PT_LOAD` segments
//! map guest physical memory runs into the file. Volatility 2's `vboxinfo`
//! reported the descriptor and the runs; Volatility 3 has no equivalent.
//! This implementation reads the public VirtualBox ELF core format
//! (`dbgfcorefmt.h`).
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::elf::{self, PT_LOAD, PT_NOTE};
use crate::framework::layers::segmented::SegmentedLayer;
use crate::framework::layers::LayerContainer;
use crate::framework::plugins::windows::physical_layer;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};

/// Note type identifying the VirtualBox core descriptor.
const NT_VBOXCORE: u32 = 0xB00;
/// Magic at the start of `DBGFCOREDESCRIPTOR`.
const DBGFCORE_MAGIC: u32 = 0xC01A_C0DE;
/// Base format version; the low nibble is masked off when checking it.
const DBGFCORE_FMT_VERSION: u32 = 0x0001_0000;
/// Size in bytes of the VirtualBox core descriptor.
const DESCRIPTOR_SIZE: usize = 24;

/// The `DBGFCOREDESCRIPTOR` carried in a VirtualBox ELF note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VBoxHeader {
    pub magic: u32,
    pub format_version: u32,
    pub cb_self: u32,
    pub vbox_version: u32,
    pub revision: u32,
    pub cpu_count: u32,
}

impl VBoxHeader {
    /// VirtualBox major version packed into `u32VBoxVersion`.
    pub fn major(self) -> u32 {
        (self.vbox_version >> 24) & 0xFF
    }

    pub fn minor(self) -> u32 {
        (self.vbox_version >> 16) & 0xFF
    }

    pub fn build(self) -> u32 {
        self.vbox_version & 0xFFFF
    }
}

/// One memory run described by a `PT_LOAD` program header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VBoxRun {
    pub file_offset: u64,
    pub memory_offset: u64,
    pub length: u64,
}

/// The VirtualBox descriptor and memory runs of an ELF core dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VBoxCore {
    pub header: VBoxHeader,
    pub runs: Vec<VBoxRun>,
}

fn parse_descriptor(descriptor: &[u8]) -> Result<VBoxHeader> {
    if descriptor.len() < DESCRIPTOR_SIZE {
        return Err(VolatilityError::Other(
            "VBox core descriptor is truncated".to_string(),
        ));
    }
    let field = |offset: usize| -> u32 {
        u32::from_le_bytes(descriptor[offset..offset + 4].try_into().unwrap())
    };
    Ok(VBoxHeader {
        magic: field(0),
        format_version: field(4),
        cb_self: field(8),
        vbox_version: field(12),
        revision: field(16),
        cpu_count: field(20),
    })
}

/// Parse the VirtualBox descriptor and memory runs from an ELF core layer.
pub fn parse_core(layers: &LayerContainer, layer: &str) -> Result<VBoxCore> {
    let core = elf::parse_core(layers, layer)?;

    let mut descriptor = None;
    'segments: for header in core
        .program_headers
        .iter()
        .filter(|header| header.kind == PT_NOTE && header.filesz != 0)
    {
        for note in elf::read_notes(layers, layer, header.offset, header.filesz)? {
            if note.name == "VBCORE" && note.kind == NT_VBOXCORE {
                descriptor = Some(note.desc);
                break 'segments;
            }
        }
    }
    let descriptor = descriptor.ok_or_else(|| {
        VolatilityError::Other(
            "ELF error: did not find any PT_NOTE segment with VBCORE".to_string(),
        )
    })?;
    let header = parse_descriptor(&descriptor)?;
    if header.magic != DBGFCORE_MAGIC {
        return Err(VolatilityError::Other(
            "Could not find VBox core magic signature".to_string(),
        ));
    }
    if header.format_version & 0xFFFF_FFF0 != DBGFCORE_FMT_VERSION {
        return Err(VolatilityError::Other(
            "Unknown VBox core format version".to_string(),
        ));
    }

    let mut runs = Vec::new();
    for program in core.program_headers.iter().filter(|program| {
        program.kind == PT_LOAD && program.filesz != 0 && program.filesz == program.memsz
    }) {
        runs.push(VBoxRun {
            file_offset: program.offset,
            memory_offset: program.paddr,
            length: program.memsz,
        });
    }
    if runs.is_empty() {
        return Err(VolatilityError::Other(
            "ELF error: did not find any LOAD segment with main RAM".to_string(),
        ));
    }

    Ok(VBoxCore { header, runs })
}

/// Dumps VirtualBox core dump header information and memory runs.
pub struct VBoxInfo;

impl Plugin for VBoxInfo {
    fn name(&self) -> &'static str {
        "windows.vboxinfo.VBoxInfo"
    }

    fn description(&self) -> &'static str {
        "Dump virtualbox information"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::new(
            "primary",
            "ELF core layer to describe",
            RequirementKind::TranslationLayer,
        )]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Any
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::new("Magic", ColumnType::UInt),
            Column::new("Format", ColumnType::UInt),
            Column::uint("Major"),
            Column::uint("Minor"),
            Column::uint("Build"),
            Column::uint("Revision"),
            Column::uint("CPUs"),
            Column::new("FileOffset", ColumnType::UInt),
            Column::new("Memory Offset", ColumnType::UInt),
            Column::new("Size", ColumnType::UInt),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let layer_name = physical_layer(config);
        let layer = context.layers.get(&layer_name)?;
        let base_layer = if layer.kind() == "Elf64Layer" {
            layer
                .as_any()
                .downcast_ref::<SegmentedLayer>()
                .map(|segmented| segmented.base_layer().to_string())
        } else {
            None
        }
        .ok_or_else(|| {
            VolatilityError::Other(
                "Memory Image could not be identified as VirtualBoxCoreDumpElf64".to_string(),
            )
        })?;

        let core = parse_core(&context.layers, &base_layer)?;
        let header = core.header;
        let mut grid = TreeGrid::new(self.columns());
        for run in core.runs {
            grid.push(
                0,
                vec![
                    Value::hex(u64::from(header.magic)),
                    Value::hex(u64::from(header.format_version)),
                    Value::uint(u64::from(header.major())),
                    Value::uint(u64::from(header.minor())),
                    Value::uint(u64::from(header.build())),
                    Value::uint(u64::from(header.revision)),
                    Value::uint(u64::from(header.cpu_count)),
                    Value::hex(run.file_offset),
                    Value::hex(run.memory_offset),
                    Value::hex(run.length),
                ],
            )?;
        }
        Ok(grid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::layers::physical::BufferLayer;
    use crate::framework::plugins::PluginRegistry;
    use crate::framework::renderers::NumberFormat;

    fn put_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(data: &mut [u8], offset: usize, value: u64) {
        data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    struct CoreParts {
        magic: u32,
        format_version: u32,
        vbox_version: u32,
        revision: u32,
        cpu_count: u32,
    }

    impl Default for CoreParts {
        fn default() -> Self {
            Self {
                magic: DBGFCORE_MAGIC,
                format_version: DBGFCORE_FMT_VERSION,
                vbox_version: (7 << 24) | (0 << 16) | 12,
                revision: 0x0012_3456,
                cpu_count: 4,
            }
        }
    }

    fn note_bytes(parts: &CoreParts) -> Vec<u8> {
        let mut note = Vec::new();
        note.extend_from_slice(&7u32.to_le_bytes());
        note.extend_from_slice(&24u32.to_le_bytes());
        note.extend_from_slice(&NT_VBOXCORE.to_le_bytes());
        note.extend_from_slice(b"VBCORE\0");
        note.push(0); // pad the seven-byte name to eight
        for value in [
            parts.magic,
            parts.format_version,
            24,
            parts.vbox_version,
            parts.revision,
            parts.cpu_count,
        ] {
            note.extend_from_slice(&value.to_le_bytes());
        }
        note
    }

    fn program_header64(
        kind: u32,
        offset: u64,
        paddr: u64,
        filesz: u64,
        memsz: u64,
    ) -> [u8; 56] {
        let mut header = [0u8; 56];
        put_u32(&mut header, 0, kind);
        put_u64(&mut header, 8, offset);
        put_u64(&mut header, 24, paddr);
        put_u64(&mut header, 32, filesz);
        put_u64(&mut header, 40, memsz);
        header
    }

    fn vbox_elf64(parts: &CoreParts, loads: &[(u64, u64, u64, u64)]) -> Vec<u8> {
        let note = note_bytes(parts);
        let note_offset = 0x200usize;
        let mut data = vec![0u8; note_offset + note.len() + 0x400];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // ELFCLASS64
        data[5] = 1; // little-endian
        data[6] = 1;
        put_u16(&mut data, 16, 4); // ET_CORE
        put_u16(&mut data, 18, 0x3e);
        put_u32(&mut data, 20, 1);
        put_u64(&mut data, 32, 64);
        put_u16(&mut data, 52, 64);
        put_u16(&mut data, 54, 56);
        put_u16(&mut data, 56, (1 + loads.len()) as u16);

        let mut table = vec![program_header64(PT_NOTE, note_offset as u64, 0, note.len() as u64, note.len() as u64)];
        for (offset, paddr, filesz, memsz) in loads {
            table.push(program_header64(PT_LOAD, *offset, *paddr, *filesz, *memsz));
        }
        for (index, header) in table.iter().enumerate() {
            let at = 64 + index * 56;
            data[at..at + 56].copy_from_slice(header);
        }
        data[note_offset..note_offset + note.len()].copy_from_slice(&note);
        for (offset, _, filesz, _) in loads {
            let start = *offset as usize;
            if start + *filesz as usize <= data.len() {
                for (i, byte) in data[start..start + *filesz as usize].iter_mut().enumerate() {
                    *byte = (i as u8).wrapping_add(0x40);
                }
            }
        }
        data
    }

    fn vbox_elf32(parts: &CoreParts) -> Vec<u8> {
        let note = note_bytes(parts);
        let note_offset = 0x80usize;
        let load_offset = 0x200usize;
        let mut data = vec![0u8; load_offset + 0x40];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 1; // ELFCLASS32
        data[5] = 1;
        data[6] = 1;
        put_u16(&mut data, 16, 4);
        put_u16(&mut data, 18, 3);
        put_u32(&mut data, 20, 1);
        put_u32(&mut data, 28, 52);
        put_u16(&mut data, 40, 52);
        put_u16(&mut data, 42, 32);
        put_u16(&mut data, 44, 2);

        // 32-bit program headers place p_flags after p_memsz.
        let mut note_header = [0u8; 32];
        put_u32(&mut note_header, 0, PT_NOTE);
        put_u32(&mut note_header, 4, note_offset as u32);
        put_u32(&mut note_header, 16, note.len() as u32);
        put_u32(&mut note_header, 20, note.len() as u32);
        let mut load_header = [0u8; 32];
        put_u32(&mut load_header, 0, PT_LOAD);
        put_u32(&mut load_header, 4, load_offset as u32);
        put_u32(&mut load_header, 12, 0x4000_0000);
        put_u32(&mut load_header, 16, 0x40);
        put_u32(&mut load_header, 20, 0x40);
        data[52..84].copy_from_slice(&note_header);
        data[84..116].copy_from_slice(&load_header);
        data[note_offset..note_offset + note.len()].copy_from_slice(&note);
        data
    }

    #[test]
    fn parses_the_virtualbox_descriptor_and_load_runs() {
        let parts = CoreParts::default();
        let image = vbox_elf64(&parts, &[(0x400, 0x1000, 0x100, 0x100), (0x600, 0x200000, 0x40, 0x40)]);
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", image)));
        let core = parse_core(&layers, "base").unwrap();
        assert_eq!(
            core.header,
            VBoxHeader {
                magic: DBGFCORE_MAGIC,
                format_version: DBGFCORE_FMT_VERSION,
                cb_self: 24,
                vbox_version: (7 << 24) | 12,
                revision: 0x0012_3456,
                cpu_count: 4,
            }
        );
        assert_eq!(core.header.major(), 7);
        assert_eq!(core.header.minor(), 0);
        assert_eq!(core.header.build(), 12);
        assert_eq!(
            core.runs,
            vec![
                VBoxRun { file_offset: 0x400, memory_offset: 0x1000, length: 0x100 },
                VBoxRun { file_offset: 0x600, memory_offset: 0x200000, length: 0x40 },
            ]
        );
    }

    #[test]
    fn skips_load_segments_without_matching_file_and_memory_sizes() {
        let image = vbox_elf64(
            &CoreParts::default(),
            &[
                (0x400, 0x1000, 0x0, 0x100),
                (0x400, 0x2000, 0x80, 0x100),
                (0x600, 0x3000, 0x40, 0x40),
            ],
        );
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", image)));
        let core = parse_core(&layers, "base").unwrap();
        assert_eq!(core.runs.len(), 1);
        assert_eq!(core.runs[0].memory_offset, 0x3000);
    }

    #[test]
    fn parses_a_32_bit_virtualbox_core() {
        let image = vbox_elf32(&CoreParts::default());
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("base", image)));
        let core = parse_core(&layers, "base").unwrap();
        assert_eq!(core.runs.len(), 1);
        assert_eq!(core.runs[0].file_offset, 0x200);
        assert_eq!(core.runs[0].memory_offset, 0x4000_0000);
    }

    #[test]
    fn rejects_non_virtualbox_cores_with_the_volatility_two_messages() {
        let layers = LayerContainer::new();
        layers.add(Arc::new(BufferLayer::new("not_elf", vec![0u8; 64])));
        assert!(parse_core(&layers, "not_elf").is_err());

        let mut bad_magic = CoreParts::default();
        bad_magic.magic = 0xDEAD_BEEF;
        layers.add(Arc::new(BufferLayer::new("bad_magic", vbox_elf64(&bad_magic, &[(0x400, 0x1000, 0x40, 0x40)]))));
        let error = parse_core(&layers, "bad_magic").unwrap_err().to_string();
        assert!(error.contains("Could not find VBox core magic signature"), "{error}");

        let mut bad_version = CoreParts::default();
        bad_version.format_version = 0x0002_0000;
        layers.add(Arc::new(BufferLayer::new("bad_version", vbox_elf64(&bad_version, &[(0x400, 0x1000, 0x40, 0x40)]))));
        let error = parse_core(&layers, "bad_version").unwrap_err().to_string();
        assert!(error.contains("Unknown VBox core format version"), "{error}");

        // No PT_LOAD segment with equal file and memory sizes.
        layers.add(Arc::new(BufferLayer::new("no_runs", vbox_elf64(&CoreParts::default(), &[(0x400, 0x1000, 0x40, 0x80)]))));
        let error = parse_core(&layers, "no_runs").unwrap_err().to_string();
        assert!(error.contains("did not find any LOAD segment with main RAM"), "{error}");

        // PT_NOTE whose name is not VBCORE.
        let mut no_note = vbox_elf64(&CoreParts::default(), &[(0x400, 0x1000, 0x40, 0x40)]);
        let note_offset = 0x200usize;
        no_note[note_offset + 12..note_offset + 18].copy_from_slice(b"NOTBOX");
        layers.add(Arc::new(BufferLayer::new("no_note", no_note)));
        let error = parse_core(&layers, "no_note").unwrap_err().to_string();
        assert!(error.contains("did not find any PT_NOTE segment with VBCORE"), "{error}");
    }

    #[test]
    fn declares_its_columns_and_registers_itself() {
        let plugin = VBoxInfo;
        assert_eq!(plugin.name(), "windows.vboxinfo.VBoxInfo");
        assert_eq!(plugin.description(), "Dump virtualbox information");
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
                "Format",
                "Major",
                "Minor",
                "Build",
                "Revision",
                "CPUs",
                "FileOffset",
                "Memory Offset",
                "Size",
            ]
        );
        let requirements = plugin.requirements();
        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].kind, RequirementKind::TranslationLayer);
        assert!(requirements[0].optional);
        assert!(PluginRegistry::new().get("windows.vboxinfo.VBoxInfo").is_some());
    }

    #[test]
    fn run_reports_each_memory_run_with_the_header_fields() {
        let image = vbox_elf64(
            &CoreParts::default(),
            &[(0x400, 0x1000, 0x100, 0x100), (0x600, 0x200000, 0x40, 0x40)],
        );
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("base", image)));
        let elf_layer = elf::build(&context.layers, "memory_layer", "base").unwrap();
        context.layers.add(Arc::new(elf_layer));
        let config = Configuration::new();
        config.set("physical_layer", crate::framework::context::ConfigValue::Str("memory_layer".to_string()));

        let grid = VBoxInfo.run(context, &config).unwrap();
        assert_eq!(grid.columns().len(), 10);
        assert_eq!(grid.rows().len(), 2);
        let row = &grid.rows()[0].values;
        assert_eq!(row[0], Value::UInt(0xC01A_C0DE, NumberFormat::Hex));
        assert_eq!(row[1], Value::UInt(0x0001_0000, NumberFormat::Hex));
        assert_eq!(row[2], Value::uint(7));
        assert_eq!(row[3], Value::uint(0));
        assert_eq!(row[4], Value::uint(12));
        assert_eq!(row[5], Value::uint(0x0012_3456));
        assert_eq!(row[6], Value::uint(4));
        assert_eq!(row[7], Value::hex(0x400));
        assert_eq!(row[8], Value::hex(0x1000));
        assert_eq!(row[9], Value::hex(0x100));
    }

    #[test]
    fn run_rejects_a_layer_that_is_not_an_elf_core() {
        let context = Arc::new(Context::new());
        context
            .layers
            .add(Arc::new(BufferLayer::new("raw", vec![0u8; 0x1000])));
        let config = Configuration::new();
        config.set("physical_layer", crate::framework::context::ConfigValue::Str("raw".to_string()));
        let error = VBoxInfo.run(context, &config).unwrap_err().to_string();
        assert!(error.contains("VirtualBoxCoreDumpElf64"), "{error}");
    }
}
