//! The network stack allocates each socket's address object from the pool
//! under the tag `TCPA`, so scanning for that tag finds sockets that are no
//! longer on any list as well as live ones.
//!
//! This is the pool-scanning counterpart of `sockets`, for Windows XP and
//! Server 2003, restoring Volatility 2's plugin for this port. Volatility 3
//! has no equivalent.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::objects::Object;
use crate::framework::plugins::windows::connections::{
    address_object_is_valid, create_time_is_valid, ensure_net_table, member_ipv4, member_port_be,
    member_u64, net_release, pool_scan_scope, protocol_name,
};
use crate::framework::plugins::windows::{kernel_module, offset_column_name};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::conversion::wintime_value;
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::windows::poolscanner::{
    FREE, NONPAGED, PoolConstraint, generate_pool_scan_with_scope,
};

/// Pool scanner for TCP socket objects.
pub struct SockScan;

impl Plugin for SockScan {
    fn name(&self) -> &'static str {
        "windows.sockscan.SockScan"
    }

    fn description(&self) -> &'static str {
        "Pool scanner for tcp socket objects"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new(
                "virtual",
                "Scan the kernel's virtual address space instead of physical memory",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
            Requirement::new(
                "start",
                "The starting offset within the scanned layer",
                RequirementKind::Int,
            ),
            Requirement::new(
                "length",
                "The number of bytes to scan",
                RequirementKind::Int,
            ),
            Requirement::new(
                "show-unallocated",
                "Include sockets in unallocated pool blocks",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        columns(false)
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let virtual_scan = config.get_bool("virtual").unwrap_or(false);
        let release = net_release(&context, &kernel)?;
        let table = ensure_net_table(&context, release)?;
        let scope = pool_scan_scope(&kernel, config);
        let constraints = [socket_constraint(table)];

        let mut grid = TreeGrid::new(columns(virtual_scan));
        for hit in generate_pool_scan_with_scope(&context, &kernel, &constraints, &scope)? {
            let Some(row) = row(&hit.object) else {
                continue;
            };
            grid.push(0, row)?;
        }
        Ok(grid)
    }
}

/// The columns a socket scan reports. The offset names the scanned address
/// space, so a virtual scan labels it differently from the default scan.
fn columns(virtual_scan: bool) -> Vec<Column> {
    vec![
        Column::new(offset_column_name(!virtual_scan), ColumnType::UInt),
        Column::int("PID"),
        Column::int("Port"),
        Column::int("Proto"),
        Column::string("Protocol"),
        Column::string("Address"),
        Column::datetime("Create Time"),
    ]
}

/// The pool constraint that finds a TCP address object.
fn socket_constraint(table: &str) -> PoolConstraint {
    PoolConstraint::new(b"TCPA", "_ADDRESS_OBJECT", NONPAGED | FREE)
        .in_table(table)
        .with_size(0x15c, None)
        .with_index(0, 4)
        .validated_by(address_object_is_valid)
}

/// Build a row from a carved `_ADDRESS_OBJECT`.
fn row(object: &Object) -> Option<Vec<Value>> {
    let create_time = member_u64(object, "CreateTime")?;
    if !create_time_is_valid(create_time) {
        return None;
    }
    let address = member_ipv4(object, "LocalIpAddress")?;
    let port = member_port_be(object, "LocalPort")?;
    let protocol = member_u64(object, "Protocol")?;
    let pid = member_u64(object, "Pid")?;
    Some(vec![
        Value::hex(object.offset()),
        Value::int(pid as i64),
        Value::int(port as i64),
        Value::int(protocol as i64),
        Value::string(protocol_name(protocol)),
        Value::string(address),
        wintime_value(create_time),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_matches_the_address_object_pool() {
        let constraint = socket_constraint("xpnet-2003-x86");
        assert_eq!(constraint.tag, b"TCPA");
        assert_eq!(constraint.type_name, "_ADDRESS_OBJECT");
        assert_eq!(constraint.table.as_deref(), Some("xpnet-2003-x86"));
        assert_eq!(constraint.page_type, NONPAGED | FREE);
        assert_eq!(constraint.size, (Some(0x15c), None));
        assert_eq!(constraint.index, (Some(0), Some(4)));
        assert!(constraint.object_type.is_none());
        assert!(constraint.validator.is_some());
    }

    #[test]
    fn offset_column_follows_the_scanned_address_space() {
        let names = |virtual_scan| -> Vec<String> {
            columns(virtual_scan)
                .into_iter()
                .map(|column| column.name)
                .collect()
        };
        assert_eq!(
            names(false),
            vec![
                "Offset(P)",
                "PID",
                "Port",
                "Proto",
                "Protocol",
                "Address",
                "Create Time"
            ]
        );
        assert_eq!(names(true)[0], "Offset(V)");
    }
}
