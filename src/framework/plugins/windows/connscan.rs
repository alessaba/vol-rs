//! The network stack allocates each TCP connection's control block from the
//! pool under the tag `TCPT`, so scanning for that tag finds connections the
//! active table no longer mentions as well as live ones.
//!
//! This is the pool-scanning counterpart of `connections`, for Windows XP
//! and Server 2003, restoring Volatility 2's plugin for this port. Volatility
//! 3 has no equivalent.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::objects::Object;
use crate::framework::plugins::windows::connections::{
    ensure_net_table, member_ipv4, member_port_be, member_u64, net_release, pool_scan_scope,
};
use crate::framework::plugins::windows::{kernel_module, offset_column_name};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::windows::poolscanner::{
    FREE, NONPAGED, PoolConstraint, generate_pool_scan_with_scope,
};

/// Pool scanner for TCP connection objects.
pub struct ConnScan;

impl Plugin for ConnScan {
    fn name(&self) -> &'static str {
        "windows.connscan.ConnScan"
    }

    fn description(&self) -> &'static str {
        "Pool scanner for tcp connections"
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
                "Include connections in unallocated pool blocks",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        columns()
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let release = net_release(&context, &kernel)?;
        let table = ensure_net_table(&context, release)?;
        let virtual_scan = config.get_bool("virtual").unwrap_or(false);
        let scope = pool_scan_scope(&kernel, config);
        let constraints = [connection_constraint(table)];

        let mut grid = TreeGrid::new(columns_for(virtual_scan));
        for hit in generate_pool_scan_with_scope(&context, &kernel, &constraints, &scope)? {
            let Some(row) = row(&hit.object) else {
                continue;
            };
            grid.push(0, row)?;
        }
        Ok(grid)
    }
}

/// The columns a connection scan reports.
fn columns() -> Vec<Column> {
    columns_for(false)
}

/// The columns for a scan of the named address space.
fn columns_for(virtual_scan: bool) -> Vec<Column> {
    vec![
        Column::new(offset_column_name(!virtual_scan), ColumnType::UInt),
        Column::string("LocalAddress"),
        Column::string("RemoteAddress"),
        Column::int("PID"),
    ]
}

/// The pool constraint that finds a TCP control block.
fn connection_constraint(table: &str) -> PoolConstraint {
    PoolConstraint::new(b"TCPT", "_TCPT_OBJECT", NONPAGED | FREE)
        .in_table(table)
        .with_size(0x198, None)
        .with_index(0, 4)
}

/// Build a row from a carved `_TCPT_OBJECT`.
fn row(object: &Object) -> Option<Vec<Value>> {
    let local = member_ipv4(object, "LocalIpAddress")?;
    let remote = member_ipv4(object, "RemoteIpAddress")?;
    let local_port = member_port_be(object, "LocalPort")?;
    let remote_port = member_port_be(object, "RemotePort")?;
    let pid = member_u64(object, "Pid")?;
    Some(vec![
        Value::hex(object.offset()),
        Value::string(format!("{local}:{local_port}")),
        Value::string(format!("{remote}:{remote_port}")),
        Value::int(pid as i64),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_matches_the_tcp_control_block_pool() {
        let constraint = connection_constraint("xpnet-xp-x86");
        assert_eq!(constraint.tag, b"TCPT");
        assert_eq!(constraint.type_name, "_TCPT_OBJECT");
        assert_eq!(constraint.table.as_deref(), Some("xpnet-xp-x86"));
        assert_eq!(constraint.page_type, NONPAGED | FREE);
        assert_eq!(constraint.size, (Some(0x198), None));
        assert_eq!(constraint.index, (Some(0), Some(4)));
        assert!(constraint.object_type.is_none());
    }

    #[test]
    fn columns_keep_the_reference_offset_name() {
        let names: Vec<String> = columns().into_iter().map(|column| column.name).collect();
        assert_eq!(
            names,
            vec!["Offset(P)", "LocalAddress", "RemoteAddress", "PID"]
        );
        let virtual_names: Vec<String> = columns_for(true).into_iter().map(|c| c.name).collect();
        assert_eq!(
            virtual_names,
            vec!["Offset(V)", "LocalAddress", "RemoteAddress", "PID"]
        );
    }
}
