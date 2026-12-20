//! The network driver keeps its open connections in a table of pointers to
//! TCP control blocks, each linked to the next through its `Next` field.
//! Walking that table lists what the machine itself believed was connected.
//!
//! These structures belong to `tcpip.sys`, whose layout changed across the
//! Windows XP and Server 2003 releases, so the layout is chosen from the
//! kernel version, the architecture and (for 32-bit 2003) the driver's own
//! file version.
//!
//! Volatility 2's connections plugin walked this table on Windows XP and
//! Server 2003; Volatility 3 has no equivalent, so this is written for this
//! port from the documented tcpip.sys layouts.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{ConfigValue, Configuration, Context, Module};
use crate::framework::objects::Object;
use crate::framework::objects::utility::unicode_string;
use crate::framework::plugins::windows::modules::list_modules;
use crate::framework::plugins::windows::verinfo::image_version;
use crate::framework::plugins::windows::{kernel_module, offset_column_name};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::join_name;
use crate::framework::symbols::windows::poolscanner::PoolScanScope;

/// Prints the active connection table.
pub struct Connections;

/// The Windows releases whose network layouts these plugins describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetRelease {
    /// Windows XP, 32-bit (NT 5.1).
    XpX86,
    /// Windows Server 2003 before SP1 (NT 5.2, tcpip.sys before build 1830).
    Win2003X86Base,
    /// Windows Server 2003 SP1 and SP2, 32-bit (NT 5.2).
    Win2003X86Sp1OrLater,
    /// Windows XP Professional x64 Edition and Server 2003 x64 (NT 5.2, 64-bit).
    Win2003X64,
}

impl NetRelease {
    /// The bundled ISF file describing this release's network structures.
    pub(crate) fn table(self) -> &'static str {
        match self {
            NetRelease::XpX86 | NetRelease::Win2003X86Base => "xpnet-xp-x86",
            NetRelease::Win2003X86Sp1OrLater => "xpnet-2003-x86",
            NetRelease::Win2003X64 => "xpnet-x64",
        }
    }
}

/// The network driver, as the kernel's module list records it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TcpipModule {
    pub base: u64,
    pub size: usize,
}

/// Where one active-list layout keeps its four globals, as offsets from the
/// driver's image base.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ActiveOffsets {
    /// The global holding the pointer to the connection table.
    pub tcp_table: u64,
    /// The global holding the table's entry count.
    pub tcp_size: u64,
    /// The global holding the pointer to the address-object table.
    pub addr_table: u64,
    /// The global holding the address-object table's entry count.
    pub addr_size: u64,
}

/// 32-bit Windows XP layouts.
const XP_X86_OFFSETS: &[ActiveOffsets] = &[
    // MP
    ActiveOffsets {
        tcp_table: 0x497e8,
        tcp_size: 0x3f7c8,
        addr_table: 0x48760,
        addr_size: 0x48764,
    },
    // UP
    ActiveOffsets {
        tcp_table: 0x495e8,
        tcp_size: 0x3f5bc,
        addr_table: 0x48560,
        addr_size: 0x48564,
    },
    // 2180
    ActiveOffsets {
        tcp_table: 0x493e8,
        tcp_size: 0x3f3b0,
        addr_table: 0x48360,
        addr_size: 0x48364,
    },
    // 3244
    ActiveOffsets {
        tcp_table: 0x496e8,
        tcp_size: 0x3f6bc,
        addr_table: 0x48660,
        addr_size: 0x48664,
    },
    // 3394
    ActiveOffsets {
        tcp_table: 0x49768,
        tcp_size: 0x3f73c,
        addr_table: 0x486e0,
        addr_size: 0x486e4,
    },
    // 5625
    ActiveOffsets {
        tcp_table: 0x49ae8,
        tcp_size: 0x3fac8,
        addr_table: 0x48a60,
        addr_size: 0x48a64,
    },
    // 2111
    ActiveOffsets {
        tcp_table: 0x49a68,
        tcp_size: 0x3fa48,
        addr_table: 0x489e0,
        addr_size: 0x489e4,
    },
];

/// 32-bit Windows Server 2003 layouts.
const WIN2003_X86_OFFSETS: &[ActiveOffsets] = &[
    // 3790 / SP0
    ActiveOffsets {
        tcp_table: 0x4c6c8,
        tcp_size: 0x4312c,
        addr_table: 0x4bba0,
        addr_size: 0x4bba4,
    },
    // 1830 / SP1
    ActiveOffsets {
        tcp_table: 0x4e428,
        tcp_size: 0x44140,
        addr_table: 0x4d4e4,
        addr_size: 0x4d4e8,
    },
    // 3959 / SP2
    ActiveOffsets {
        tcp_table: 0x7c548,
        tcp_size: 0x50308,
        addr_table: 0x5ada4,
        addr_size: 0x5ada8,
    },
    // 4573 / SP2
    ActiveOffsets {
        tcp_table: 0x7f0ac,
        tcp_size: 0x52328,
        addr_table: 0x5cf04,
        addr_size: 0x5cf08,
    },
];

/// 64-bit Windows XP / Server 2003 layouts.
const WIN2003_X64_OFFSETS: &[ActiveOffsets] = &[
    // 3959_x64
    ActiveOffsets {
        tcp_table: 0xc8d30,
        tcp_size: 0x9b4a0,
        addr_table: 0xa4880,
        addr_size: 0xa4888,
    },
    // 1830_x64
    ActiveOffsets {
        tcp_table: 0x8f2d0,
        tcp_size: 0x861cc,
        addr_table: 0x8c4c0,
        addr_size: 0x8c4c8,
    },
    // unk_1_x64
    ActiveOffsets {
        tcp_table: 0xcd2d8,
        tcp_size: 0x9e4a0,
        addr_table: 0xa78e0,
        addr_size: 0xa78e8,
    },
];

/// The largest connection table a sane image records.
pub(crate) const MAX_CONNECTION_TABLE: u32 = 1_000_000;
/// A socket table is valid only when its size is strictly below this bound.
pub(crate) const MAX_SOCKET_TABLE_EXCLUSIVE: u32 = 2_000_000;

/// The FILETIME of 1970-01-01, before which a recorded network timestamp is
/// treated as unset or smeared rather than a real creation time.
pub(crate) const FILETIME_1970: u64 = 116_444_736_000_000_000;

impl Plugin for Connections {
    fn name(&self) -> &'static str {
        "windows.connections.Connections"
    }

    fn description(&self) -> &'static str {
        "Print list of open connections [Windows XP and 2003 Only]"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new(
                "physical-offset",
                "Display the physical offset of each connection instead of its virtual offset",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        connection_columns(false)
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = config.get_bool("physical-offset").unwrap_or(false);
        let mut grid = TreeGrid::new(connection_columns(physical));

        for connection in list_connections(&context, &kernel)? {
            let offset = translated_offset(&context, &kernel, connection.offset, physical);
            grid.push(
                0,
                vec![
                    Value::hex(offset),
                    Value::string(connection.local),
                    Value::string(connection.remote),
                    Value::int(connection.pid as i64),
                ],
            )?;
        }
        Ok(grid)
    }
}

/// The columns a connections listing has, named for the address space its
/// offsets refer to.
pub(crate) fn connection_columns(physical: bool) -> Vec<Column> {
    vec![
        Column::new(offset_column_name(physical), ColumnType::UInt),
        Column::string("LocalAddress"),
        Column::string("RemoteAddress"),
        Column::int("PID"),
    ]
}

/// One active connection.
struct ConnectionRow {
    offset: u64,
    local: String,
    remote: String,
    pid: u64,
}

/// The architectural pointer width the kernel's symbols describe.
pub(crate) fn pointer_width(context: &Arc<Context>, kernel: &Module) -> usize {
    context
        .symbol_space
        .table(&kernel.symbol_table_name)
        .map(|table| table.pointer_size())
        .unwrap_or(8)
}

/// The unsupported-Windows complaint these plugins share.
fn unsupported() -> VolatilityError {
    VolatilityError::Other("This version of Windows is not supported".to_string())
}

/// The network-structure release the image's kernel belongs to.
pub(crate) fn net_release(context: &Arc<Context>, kernel: &Module) -> Result<NetRelease> {
    let (major, minor) = crate::framework::plugins::windows::info::windows_version(context, kernel)
        .ok_or_else(unsupported)?;
    let wide = pointer_width(context, kernel) == 8;
    match (major, minor) {
        (5, 1) if !wide => Ok(NetRelease::XpX86),
        (5, 2) if wide => Ok(NetRelease::Win2003X64),
        (5, 2) => {
            // Server 2003 SP1 moved several fields of the address object and
            // changed its table offsets. The driver's file version says which
            // layout describes the image; when it cannot be read the later
            // layout is assumed, which covers SP1 and SP2.
            let later = find_tcpip(context, kernel)
                .and_then(|module| {
                    image_version(context, &kernel.layer_name, module.base, module.size)
                })
                .map(|version| version.build >= 1830)
                .unwrap_or(true);
            Ok(if later {
                NetRelease::Win2003X86Sp1OrLater
            } else {
                NetRelease::Win2003X86Base
            })
        }
        _ => Err(unsupported()),
    }
}

/// Load the bundled ISF table for a release and return its name.
pub(crate) fn ensure_net_table(
    context: &Arc<Context>,
    release: NetRelease,
) -> Result<&'static str> {
    let table = release.table();
    context.ensure_table(table, "windows/xpnet", table)?;
    Ok(table)
}

/// Find `tcpip.sys` in the kernel's module list.
pub(crate) fn find_tcpip(context: &Arc<Context>, kernel: &Module) -> Option<TcpipModule> {
    let entries = list_modules(context, kernel).ok()?;
    for entry in entries {
        let Some(name) = entry
            .member("BaseDllName")
            .and_then(|name| unicode_string(&name))
            .ok()
        else {
            continue;
        };
        if !name.eq_ignore_ascii_case("tcpip.sys") {
            continue;
        }
        let Ok(base) = entry
            .member("DllBase")
            .and_then(|base| base.pointer_value())
        else {
            continue;
        };
        let Ok(size) = entry.member("SizeOfImage").and_then(|size| size.as_u64()) else {
            continue;
        };
        return Some(TcpipModule {
            base,
            size: usize::try_from(size).unwrap_or(usize::MAX),
        });
    }
    None
}

/// The candidate active-list layouts for a release.
///
/// Volatility 2 chooses the XP offsets for `connections` when the kernel
/// version is at most 5.1, and for `sockets` only when it is exactly 5.1,
/// otherwise the 2003 offsets. Both conditions agree on every release these
/// plugins support (NT 5.1 and NT 5.2).
pub(crate) fn active_offsets(release: NetRelease) -> &'static [ActiveOffsets] {
    match release {
        NetRelease::XpX86 => XP_X86_OFFSETS,
        NetRelease::Win2003X86Base | NetRelease::Win2003X86Sp1OrLater => WIN2003_X86_OFFSETS,
        NetRelease::Win2003X64 => WIN2003_X64_OFFSETS,
    }
}

/// Decode four network-order IPv4 bytes as a dotted address.
pub(crate) fn ipv4_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    Some(format!(
        "{}.{}.{}.{}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}

/// Decode a two-byte network-order port.
pub(crate) fn decode_port_be(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]))
}

/// The printable name of an IPv4 protocol number.
///
/// Only the protocols a socket listing is likely to meet are named; anything
/// else is shown as `-`, which is what the reference listing prints.
pub(crate) fn protocol_name(protocol: u64) -> &'static str {
    match protocol {
        0 => "HOPOPT",
        1 => "ICMP",
        2 => "IGMP",
        3 => "GGP",
        4 => "IPv4",
        5 => "ST",
        6 => "TCP",
        7 => "CBT",
        8 => "EGP",
        9 => "IGP",
        10 => "BBN-RCC-MON",
        11 => "NVP-II",
        12 => "PUP",
        13 => "ARGUS",
        14 => "EMCON",
        15 => "XNET",
        16 => "CHAOS",
        17 => "UDP",
        18 => "MUX",
        19 => "DCN-MEAS",
        20 => "HMP",
        21 => "PRM",
        22 => "XNS-IDP",
        23 => "TRUNK-1",
        24 => "TRUNK-2",
        25 => "LEAF-1",
        26 => "LEAF-2",
        27 => "RDP",
        28 => "IRTP",
        29 => "ISO-TP4",
        30 => "NETBLT",
        31 => "MFE-NSP",
        32 => "MERIT-INP",
        33 => "DCCP",
        34 => "3PC",
        35 => "IDPR",
        36 => "XTP",
        37 => "DDP",
        38 => "IDPR-CMTP",
        39 => "TP++",
        40 => "IL",
        41 => "IPv6",
        42 => "SDRP",
        43 => "IPv6-Route",
        44 => "IPv6-Frag",
        45 => "IDRP",
        46 => "RSVP",
        47 => "GRE",
        48 => "DSR",
        49 => "BNA",
        50 => "ESP",
        51 => "AH",
        52 => "I-NLSP",
        53 => "SWIPE",
        54 => "NARP",
        55 => "MOBILE",
        56 => "TLSP",
        57 => "SKIP",
        58 => "IPv6-ICMP",
        59 => "IPv6-NoNxt",
        60 => "IPv6-Opts",
        61 => "Host-interal",
        62 => "CFTP",
        63 => "Local Network",
        64 => "SAT-EXPAK",
        65 => "KRYPTOLAN",
        66 => "RVD",
        67 => "IPPC",
        68 => "Dist-FS",
        69 => "SAT-MON",
        70 => "VISA",
        71 => "IPCV",
        72 => "CPNX",
        73 => "CPHB",
        74 => "WSN",
        75 => "PVP",
        76 => "BR-SAT-MON",
        77 => "SUN-ND",
        78 => "WB-MON",
        79 => "WB-EXPAK",
        80 => "ISO-IP",
        81 => "VMTP",
        82 => "SECURE-VMTP",
        83 => "VINES",
        84 => "IPTM",
        85 => "NSFNET-IGP",
        86 => "DGP",
        87 => "TCF",
        88 => "EIGRP",
        89 => "OSPFIGP",
        90 => "Sprite-RPC",
        91 => "LARP",
        92 => "MTP",
        93 => "AX.25",
        94 => "IPIP",
        95 => "MICP",
        96 => "SCC-SP",
        97 => "ETHERIP",
        98 => "ENCAP",
        99 => "Encryption",
        100 => "GMTP",
        101 => "IFMP",
        102 => "PNNI",
        103 => "PIM",
        104 => "ARIS",
        105 => "SCPS",
        106 => "QNX",
        107 => "A/N",
        108 => "IPComp",
        109 => "SNP",
        110 => "Compaq-Peer",
        111 => "IPX-in-IP",
        112 => "VRRP",
        113 => "PGM",
        114 => "0-hop",
        115 => "L2TP",
        116 => "DDX",
        117 => "IATP",
        118 => "STP",
        119 => "SRP",
        120 => "UTI",
        121 => "SMP",
        122 => "SM",
        123 => "PTP",
        124 => "ISIS over IPv4",
        125 => "FIRE",
        126 => "CRTP",
        127 => "CRUDP",
        128 => "SSCOPMCE",
        129 => "IPLT",
        130 => "SPS",
        131 => "PIPE",
        132 => "SCTP",
        133 => "FC",
        134 => "RSVP-E2E-IGNORE",
        135 => "Mobility Header",
        136 => "UDPLite",
        137 => "MPLS-in-IP",
        138 => "manet",
        139 => "HIP",
        140 => "Shim6",
        141 => "WESP",
        142 => "ROHC",
        143..=252 => "Unassigned",
        253 | 254 => "Experimental",
        255 => "Reserved",
        _ => "-",
    }
}

/// Whether a recorded FILETIME lies after 1970 and so names a real creation
/// time rather than an unset or smeared field.
pub(crate) fn create_time_is_valid(raw: u64) -> bool {
    raw > FILETIME_1970
}

/// What a carved `_ADDRESS_OBJECT` has to look like to be reported.
pub(crate) fn address_object_is_valid(object: &Object) -> bool {
    member_u64(object, "CreateTime").is_some_and(create_time_is_valid)
}

/// A member read as an unsigned integer.
pub(crate) fn member_u64(object: &Object, member: &str) -> Option<u64> {
    object.member(member).ok()?.as_u64().ok()
}

/// A member's raw bytes.
pub(crate) fn member_bytes(object: &Object, member: &str) -> Option<Vec<u8>> {
    object.member(member).ok()?.bytes().ok()
}

/// A member read as a big-endian port, whatever integer type describes it.
pub(crate) fn member_port_be(object: &Object, member: &str) -> Option<u16> {
    decode_port_be(&member_bytes(object, member)?)
}

/// A member read as a network-order IPv4 address.
pub(crate) fn member_ipv4(object: &Object, member: &str) -> Option<String> {
    ipv4_string(&member_bytes(object, member)?)
}

/// Read a little-endian 32-bit word from a layer.
fn read_u32_le(context: &Arc<Context>, layer: &str, address: u64) -> Option<u32> {
    let data = context.layers.read(layer, address, 4, false).ok()?;
    Some(u32::from_le_bytes(data.try_into().ok()?))
}

/// Read a pointer-sized little-endian word from a layer, masked the way the
/// layer addresses memory.
fn read_pointer(context: &Arc<Context>, layer: &str, address: u64, width: usize) -> Option<u64> {
    let data = context.layers.read(layer, address, width, false).ok()?;
    let mut raw = [0u8; 8];
    let take = width.min(8);
    raw[..take].copy_from_slice(&data[..take]);
    Some(u64::from_le_bytes(raw) & context.layers.address_mask(layer))
}

/// Walk one pointer table the driver keeps, following every bucket's `Next`
/// chain and turning each accepted object into a result.
///
/// `None` means the candidate's size or table pointer was not usable, so the
/// caller may try another layout; `Some` holds whatever objects were
/// believable, which can be empty for a table with no entries.
pub(crate) fn walk_active_table<T>(
    context: &Arc<Context>,
    kernel: &Module,
    module: TcpipModule,
    table_type: &str,
    table_offset: u64,
    size_offset: u64,
    size_ok: impl Fn(u32) -> bool,
    accept: impl Fn(&Object) -> Option<T>,
) -> Option<Vec<T>> {
    let layer = &kernel.layer_name;
    let width = pointer_width(context, kernel);
    let size_address = module.base.checked_add(size_offset)?;
    let size = read_u32_le(context, layer, size_address)?;
    if !size_ok(size) {
        return None;
    }
    let table_address = module.base.checked_add(table_offset)?;
    if !context.layers.is_valid(layer, table_address, width as u64) {
        return None;
    }
    let table = read_pointer(context, layer, table_address, width)?;
    if table == 0 {
        return None;
    }
    let template = context.symbol_space.get_type(table_type).ok()?;

    let mut seen_objects = HashSet::new();
    let mut found = Vec::new();
    for bucket in 0..u64::from(size) {
        let Some(slot) = bucket
            .checked_mul(width as u64)
            .and_then(|offset| table.checked_add(offset))
        else {
            continue;
        };
        let Some(mut address) = read_pointer(context, layer, slot, width) else {
            continue;
        };
        // Each bucket is its own chain, so a cycle in one ends only that
        // chain and objects another bucket also points at are reported once.
        let mut chain = HashSet::new();
        while address != 0 {
            if !chain.insert(address) {
                break;
            }
            if !context.layers.is_valid(layer, address, width as u64) {
                break;
            }
            let object = context.object_from_template(template.clone(), layer, address);
            let next = object
                .member("Next")
                .and_then(|next| next.pointer_value())
                .unwrap_or(0);
            if seen_objects.insert(address) {
                if let Some(item) = accept(&object) {
                    found.push(item);
                }
            }
            address = next;
        }
    }
    Some(found)
}

/// Report a connection's offset in the address space the caller asked for.
///
/// Translating to a physical offset can fail when the page is not resident;
/// the virtual offset is then reported instead of losing the row.
pub(crate) fn translated_offset(
    context: &Arc<Context>,
    kernel: &Module,
    virtual_offset: u64,
    physical: bool,
) -> u64 {
    if !physical {
        return virtual_offset;
    }
    context
        .layers
        .get(&kernel.layer_name)
        .ok()
        .and_then(|layer| {
            layer
                .mapping(&context.layers, virtual_offset, 0, false)
                .ok()
                .and_then(|entries| entries.first().map(|entry| entry.mapped_offset))
        })
        .unwrap_or(virtual_offset)
}

/// The pool-scan scope the older scanners ask for through their options.
///
/// `virtual` scans the kernel's own layer rather than physical memory, and
/// `start` / `length` narrow the scanned range. Negative starts and
/// non-positive lengths are ignored, which leaves that end of the range at
/// its default.
pub(crate) fn pool_scan_scope(kernel: &Module, config: &Configuration) -> PoolScanScope {
    let virtual_scan = config.get_bool("virtual").unwrap_or(false);
    PoolScanScope {
        layer_name: virtual_scan.then(|| kernel.layer_name.clone()),
        start: config
            .get_int("start")
            .filter(|value| *value >= 0)
            .map(|value| value as u64),
        length: config
            .get_int("length")
            .filter(|value| *value > 0)
            .map(|value| value as u64),
    }
}

/// The rows the active connection table yields.
fn list_connections(context: &Arc<Context>, kernel: &Module) -> Result<Vec<ConnectionRow>> {
    let release = net_release(context, kernel)?;
    let table = ensure_net_table(context, release)?;
    let module = find_tcpip(context, kernel).ok_or_else(|| {
        VolatilityError::Other("Unable to locate the network driver in this image".to_string())
    })?;
    let type_name = join_name(table, "_TCPT_OBJECT");

    for offsets in active_offsets(release) {
        let Some(rows) = walk_active_table(
            context,
            kernel,
            module,
            &type_name,
            offsets.tcp_table,
            offsets.tcp_size,
            |size| size > 0 && size <= MAX_CONNECTION_TABLE,
            |object| {
                let local = member_ipv4(object, "LocalIpAddress")?;
                let remote = member_ipv4(object, "RemoteIpAddress")?;
                let local_port = member_port_be(object, "LocalPort")?;
                let remote_port = member_port_be(object, "RemotePort")?;
                let pid = member_u64(object, "Pid")?;
                Some(ConnectionRow {
                    offset: object.offset(),
                    local: format!("{local}:{local_port}"),
                    remote: format!("{remote}:{remote_port}"),
                    pid,
                })
            },
        ) else {
            continue;
        };
        if !rows.is_empty() {
            return Ok(rows);
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::symbols::isf::IsfFile;

    #[test]
    fn decodes_network_order_addresses_and_ports() {
        assert_eq!(
            ipv4_string(&[0xc0, 0xa8, 0x01, 0x05]).as_deref(),
            Some("192.168.1.5")
        );
        assert_eq!(ipv4_string(&[10, 0, 0, 1]), Some("10.0.0.1".to_string()));
        assert_eq!(ipv4_string(&[127, 0, 0]), None);
        assert_eq!(decode_port_be(&[0x00, 0x50]), Some(80));
        assert_eq!(decode_port_be(&[0x1f, 0x90]), Some(8080));
        assert_eq!(decode_port_be(&[0x00]), None);
    }

    #[test]
    fn names_known_protocols_and_leaves_the_rest_unknown() {
        assert_eq!(protocol_name(0), "HOPOPT");
        assert_eq!(protocol_name(1), "ICMP");
        assert_eq!(protocol_name(6), "TCP");
        assert_eq!(protocol_name(17), "UDP");
        assert_eq!(protocol_name(58), "IPv6-ICMP");
        assert_eq!(protocol_name(132), "SCTP");
        assert_eq!(protocol_name(255), "Reserved");
        assert_eq!(protocol_name(3), "GGP");
        assert_eq!(protocol_name(89), "OSPFIGP");
        assert_eq!(protocol_name(143), "Unassigned");
        assert_eq!(protocol_name(253), "Experimental");
        assert_eq!(protocol_name(999), "-");
    }

    #[test]
    fn rejects_unset_or_pre_epoch_creation_times() {
        assert!(!create_time_is_valid(0));
        assert!(!create_time_is_valid(FILETIME_1970));
        assert!(create_time_is_valid(FILETIME_1970 + 1));
        // 2020-01-01 in FILETIME units.
        assert!(create_time_is_valid(132_223_104_000_000_000));
    }

    #[test]
    fn bundled_tables_parse_with_the_expected_layouts() {
        let xp = IsfFile::from_slice(include_bytes!(
            "../../../../symbols/windows/xpnet/xpnet-xp-x86.json"
        ))
        .expect("xp table parses");
        assert_eq!(xp.base_types["pointer"].size, 4);
        let tcp = &xp.user_types["_TCPT_OBJECT"];
        assert_eq!(tcp.size, 0x20);
        assert_eq!(tcp.fields["RemoteIpAddress"].offset, 0x0c);
        assert_eq!(tcp.fields["LocalIpAddress"].offset, 0x10);
        assert_eq!(tcp.fields["RemotePort"].offset, 0x14);
        assert_eq!(tcp.fields["LocalPort"].offset, 0x16);
        assert_eq!(tcp.fields["Pid"].offset, 0x18);
        let addr = &xp.user_types["_ADDRESS_OBJECT"];
        assert_eq!(addr.fields["LocalIpAddress"].offset, 0x2c);
        assert_eq!(addr.fields["LocalPort"].offset, 0x30);
        assert_eq!(addr.fields["Protocol"].offset, 0x32);
        assert_eq!(addr.fields["Pid"].offset, 0x148);
        assert_eq!(addr.fields["CreateTime"].offset, 0x158);

        let win2003 = IsfFile::from_slice(include_bytes!(
            "../../../../symbols/windows/xpnet/xpnet-2003-x86.json"
        ))
        .expect("2003 table parses");
        assert_eq!(win2003.base_types["pointer"].size, 4);
        let addr = &win2003.user_types["_ADDRESS_OBJECT"];
        assert_eq!(addr.fields["LocalIpAddress"].offset, 0x30);
        assert_eq!(addr.fields["LocalPort"].offset, 0x34);
        assert_eq!(addr.fields["Protocol"].offset, 0x36);
        assert_eq!(addr.fields["Pid"].offset, 0x14c);
        assert_eq!(addr.fields["CreateTime"].offset, 0x158);

        let x64 = IsfFile::from_slice(include_bytes!(
            "../../../../symbols/windows/xpnet/xpnet-x64.json"
        ))
        .expect("x64 table parses");
        assert_eq!(x64.base_types["pointer"].size, 8);
        let tcp = &x64.user_types["_TCPT_OBJECT"];
        assert_eq!(tcp.size, 0x28);
        assert_eq!(tcp.fields["RemoteIpAddress"].offset, 0x14);
        assert_eq!(tcp.fields["LocalIpAddress"].offset, 0x18);
        assert_eq!(tcp.fields["RemotePort"].offset, 0x1c);
        assert_eq!(tcp.fields["LocalPort"].offset, 0x1e);
        assert_eq!(tcp.fields["Pid"].offset, 0x20);
        let addr = &x64.user_types["_ADDRESS_OBJECT"];
        assert_eq!(addr.fields["LocalIpAddress"].offset, 0x58);
        assert_eq!(addr.fields["LocalPort"].offset, 0x5c);
        assert_eq!(addr.fields["Protocol"].offset, 0x5e);
        assert_eq!(addr.fields["Pid"].offset, 0x238);
        assert_eq!(addr.fields["CreateTime"].offset, 0x248);
    }
}
