//! The network driver keeps its socket address objects in a table of
//! pointers, each linked to the next through its `Next` field. Walking that
//! table lists the sockets the machine had open.
//!
//! This is the active-list counterpart of `sockscan`, for Windows XP and
//! Server 2003, restoring Volatility 2's plugin for this port. Volatility 3
//! has no equivalent.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{ConfigValue, Configuration, Context, Module};
use crate::framework::objects::Object;
use crate::framework::plugins::windows::connections::{
    MAX_SOCKET_TABLE_EXCLUSIVE, active_offsets, create_time_is_valid, ensure_net_table, find_tcpip,
    member_ipv4, member_port_be, member_u64, net_release, protocol_name, translated_offset,
    walk_active_table,
};
use crate::framework::plugins::windows::{kernel_module, offset_column_name};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::conversion::wintime_value;
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::join_name;

/// Prints the active socket table.
pub struct Sockets;

impl Plugin for Sockets {
    fn name(&self) -> &'static str {
        "windows.sockets.Sockets"
    }

    fn description(&self) -> &'static str {
        "Print list of open sockets"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new(
                "physical-offset",
                "Display the physical offset of each socket instead of its virtual offset",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        socket_columns(false)
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = config.get_bool("physical-offset").unwrap_or(false);
        let mut grid = TreeGrid::new(socket_columns(physical));

        for socket in list_sockets(&context, &kernel)? {
            let offset = translated_offset(&context, &kernel, socket.offset, physical);
            grid.push(
                0,
                vec![
                    Value::hex(offset),
                    Value::int(socket.pid as i64),
                    Value::int(socket.port as i64),
                    Value::int(socket.proto as i64),
                    Value::string(protocol_name(socket.proto)),
                    Value::string(socket.address),
                    wintime_value(socket.create_time),
                ],
            )?;
        }
        Ok(grid)
    }
}

/// The columns a socket listing has, named for the address space its offsets
/// refer to.
fn socket_columns(physical: bool) -> Vec<Column> {
    vec![
        Column::new(offset_column_name(physical), ColumnType::UInt),
        Column::int("PID"),
        Column::int("Port"),
        Column::int("Proto"),
        Column::string("Protocol"),
        Column::string("Address"),
        Column::datetime("Create Time"),
    ]
}

/// One active socket.
struct SocketRow {
    offset: u64,
    pid: u64,
    port: u64,
    proto: u64,
    address: String,
    create_time: u64,
}

/// The rows the active address-object table yields.
fn list_sockets(context: &Arc<Context>, kernel: &Module) -> Result<Vec<SocketRow>> {
    let release = net_release(context, kernel)?;
    let table = ensure_net_table(context, release)?;
    let module = find_tcpip(context, kernel).ok_or_else(|| {
        VolatilityError::Other("Unable to locate the network driver in this image".to_string())
    })?;
    let type_name = join_name(table, "_ADDRESS_OBJECT");

    for offsets in active_offsets(release) {
        let Some(rows) = walk_active_table(
            context,
            kernel,
            module,
            &type_name,
            offsets.addr_table,
            offsets.addr_size,
            |size| size > 0 && size < MAX_SOCKET_TABLE_EXCLUSIVE,
            |object| socket_row(object),
        ) else {
            continue;
        };
        if !rows.is_empty() {
            return Ok(rows);
        }
    }
    Ok(Vec::new())
}

/// Turn one address object into a socket row, when its timestamp and fields
/// hold together.
fn socket_row(object: &Object) -> Option<SocketRow> {
    let create_time = member_u64(object, "CreateTime")?;
    if !create_time_is_valid(create_time) {
        return None;
    }
    let address = member_ipv4(object, "LocalIpAddress")?;
    let port = member_port_be(object, "LocalPort")?;
    let proto = member_u64(object, "Protocol")?;
    let pid = member_u64(object, "Pid")?;
    Some(SocketRow {
        offset: object.offset(),
        pid,
        port: port as u64,
        proto,
        address,
        create_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_name_the_offset_for_the_requested_space() {
        let names = |physical| -> Vec<String> {
            socket_columns(physical)
                .into_iter()
                .map(|column| column.name)
                .collect()
        };
        assert_eq!(
            names(false),
            vec![
                "Offset(V)",
                "PID",
                "Port",
                "Proto",
                "Protocol",
                "Address",
                "Create Time"
            ]
        );
        assert_eq!(names(true)[0], "Offset(P)");
    }
}
