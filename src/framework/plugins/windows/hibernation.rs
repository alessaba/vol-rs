//! Describing and converting Windows hibernation files (hiberfil.sys).
//!
//! The layer itself maps the file's pages like physical memory, so every other
//! plugin reads a hibernated image directly. These two report what the file's
//! header says and copy the mapped memory out as a raw image, in the places
//! Volatility 2's hibinfo and imagecopy stood.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::io::Write;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::hiber::HiberLayer;
use crate::framework::plugins::windows::physical_layer;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::conversion::wintime_value;
use crate::framework::renderers::{Column, TreeGrid, Value};

/// How much is copied to the raw image at a time.
const DUMP_BLOCK_SIZE: usize = 0x500000;

/// Describes a Windows hibernation file.
pub struct Info;

impl Plugin for Info {
    fn name(&self) -> &'static str {
        "windows.hibernation.Info"
    }

    fn description(&self) -> &'static str {
        "Describes a Windows hibernation file and the memory it holds"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::new(
            "primary",
            "Hibernation layer to describe",
            RequirementKind::TranslationLayer,
        )]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Any
    }

    fn columns(&self) -> Vec<Column> {
        vec![Column::string("Variable"), Column::string("Value")]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let layer_name = physical_layer(config);
        let layer = context.layers.get(&layer_name)?;
        let hiber = layer
            .as_any()
            .downcast_ref::<HiberLayer>()
            .ok_or_else(not_hibernation)?;
        let header = hiber.header();

        let mut grid = TreeGrid::new(self.columns());
        let mut row = |name: &str, value: Value| -> Result<()> {
            grid.push(0, vec![Value::string(name), value])
        };
        row("Signature", Value::string(header.signature))?;
        row("Layout", Value::string(header.layout.label()))?;
        row("PageSize", Value::int(header.page_size as i64))?;
        row("SystemTime", wintime_value(header.system_time))?;
        if let Some(legacy) = header.legacy {
            row("FirstTablePage", Value::uint(legacy.first_table_page))?;
            row("RangeTables", Value::uint(legacy.range_tables as u64))?;
        } else {
            row("NumPagesForLoader", Value::uint(header.boot_pages))?;
            row("FirstBootRestorePage", Value::uint(header.first_boot_page))?;
            row("KernelPagesProcessed", Value::uint(header.kernel_pages))?;
            row(
                "FirstKernelRestorePage",
                Value::uint(header.first_kernel_page),
            )?;
        }
        row("CompressionSets", Value::int(hiber.set_count() as i64))?;
        row("MappedPages", Value::uint(hiber.page_count()))?;
        Ok(grid)
    }
}

/// Writes the memory a hibernation file holds out as a raw image.
pub struct Dump;

impl Plugin for Dump {
    fn name(&self) -> &'static str {
        "windows.hibernation.Dump"
    }

    fn description(&self) -> &'static str {
        "Converts a Windows hibernation file to a raw physical memory image"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::new(
            "primary",
            "Hibernation layer to write out",
            RequirementKind::TranslationLayer,
        )]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Any
    }

    fn columns(&self) -> Vec<Column> {
        vec![Column::string("Status")]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let layer_name = physical_layer(config);
        let layer = context.layers.get(&layer_name)?;
        if layer.as_any().downcast_ref::<HiberLayer>().is_none() {
            return Err(not_hibernation());
        }

        let name = crate::framework::plugins::free_extracted_name("hibernation.raw");
        let mut file = crate::framework::plugins::create_output_file(&name)
            .map_err(|error| VolatilityError::Io(error.to_string()))?;
        let mut offset = 0u64;
        let end = layer.maximum_address().saturating_add(1);
        while offset < end {
            let length = (DUMP_BLOCK_SIZE as u64).min(end - offset) as usize;
            // Gaps in the address space are written as zeroes, as the
            // reference implementation's layer writer does.
            let data = layer.read(&context.layers, offset, length, true)?;
            file.write_all(&data)
                .map_err(|error| VolatilityError::Io(error.to_string()))?;
            offset += length as u64;
        }

        let mut grid = TreeGrid::new(self.columns());
        grid.push(
            0,
            vec![Value::string(format!(
                "The hibernation file was converted to {name}"
            ))],
        )?;
        Ok(grid)
    }
}

fn not_hibernation() -> VolatilityError {
    VolatilityError::Other(
        "The image is not a supported Windows 7-11 hibernation file (or its layout is not supported)"
            .to_string(),
    )
}
