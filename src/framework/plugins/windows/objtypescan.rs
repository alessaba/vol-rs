//! Lists the object types the kernel knows by index.
//!
//! Every kernel object header names its type by an index into the type table
//! the kernel keeps, and each entry there is an _OBJECT_TYPE naming the type
//! and counting how many objects and handles of it are alive. Volatility 2's
//! objtypescan recovered these by scanning pools for them; reading the table
//! gives the same types without false positives, and Volatility 3 has no
//! equivalent. This is written for this port from the kernel structure layout.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{Configuration, Context};
use crate::framework::objects::utility::unicode_string;
use crate::framework::plugins::windows::kernel_module;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};

/// Scans for Windows object type objects.
pub struct ObjTypeScan;

/// The most entries the kernel's type table ever holds.
const MAX_TYPES: u64 = 100;

impl Plugin for ObjTypeScan {
    fn name(&self) -> &'static str {
        "windows.objtypescan.ObjTypeScan"
    }

    fn description(&self) -> &'static str {
        "Scan for Windows object type objects"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel()]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::new("Offset", ColumnType::UInt),
            Column::new("nObjects", ColumnType::UInt),
            Column::new("nHandles", ColumnType::UInt),
            Column::string("Key"),
            Column::string("Name"),
            Column::string("PoolType"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        // The type table is ObTypeIndexTable on current kernels and
        // ObpObjectTypes on the oldest ones. Either is an array of pointers to
        // _OBJECT_TYPE objects, indexed by the TypeIndex in an object header.
        let table = context
            .symbol_offset(&kernel, "ObTypeIndexTable")
            .or_else(|_| context.symbol_offset(&kernel, "ObpObjectTypes"))?;
        let template = context
            .symbol_space
            .get_type(&kernel.qualified("_OBJECT_TYPE"))?;
        let width = context
            .symbol_space
            .table(&kernel.symbol_table_name)
            .map(|table| table.pointer_size())
            .unwrap_or(8);
        let mask = context.layers.address_mask(&kernel.layer_name);
        let layer = context.layers.get(&kernel.layer_name)?;

        let mut grid = TreeGrid::new(self.columns());
        for index in 0..MAX_TYPES {
            let Ok(raw) = layer.read(&context.layers, table + index * width as u64, width, false)
            else {
                break;
            };
            let mut bytes = [0u8; 8];
            bytes[..width.min(8)].copy_from_slice(&raw[..width.min(8)]);
            let pointer = u64::from_le_bytes(bytes) & mask;
            // The first entry is always null, and the next null after it ends
            // the table.
            if pointer == 0 {
                if index > 0 {
                    break;
                }
                continue;
            }

            let object_type =
                context.object_from_template(template.clone(), &kernel.layer_name, pointer);
            let name = object_type
                .member("Name")
                .and_then(|name| unicode_string(&name))
                .unwrap_or_default();
            let objects = object_type
                .member("TotalNumberOfObjects")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let handles = object_type
                .member("TotalNumberOfHandles")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            // The key is a four-character pool tag, kept as a number.
            let key = object_type
                .member("Key")
                .and_then(|value| value.as_u64())
                .map(|key| {
                    (key as u32)
                        .to_le_bytes()
                        .iter()
                        .map(|byte| {
                            if byte.is_ascii_graphic() || *byte == b' ' {
                                *byte as char
                            } else {
                                '.'
                            }
                        })
                        .collect::<String>()
                })
                .unwrap_or_default();
            let pool_type = object_type
                .member("TypeInfo")
                .and_then(|info| info.member("PoolType"))
                .map(|field| {
                    field.enum_name().unwrap_or_else(|_| {
                        field.as_u64().map(|v| v.to_string()).unwrap_or_default()
                    })
                })
                .unwrap_or_default();

            grid.push(
                0,
                vec![
                    Value::hex(pointer),
                    Value::hex(objects),
                    Value::hex(handles),
                    Value::string(key),
                    Value::string(name),
                    Value::string(pool_type),
                ],
            )?;
        }
        Ok(grid)
    }
}
