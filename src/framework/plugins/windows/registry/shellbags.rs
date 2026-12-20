//! Windows Explorer records the folders and files a user browses in per-user
//! ShellBag keys. Each record is a shell item (ITEMIDLIST or a single shell
//! item) holding the short name, timestamps, attributes and often the long
//! Unicode name of one path component. Rebuilding the ancestor chain from the
//! BagMRU subkeys gives the full path the user opened.
//!
//! The shell item parser here is written from the published Shell Item format
//! specification (<https://github.com/libyal/libfwsi/blob/main/documentation/Windows%20Shell%20Item%20format.asciidoc>).
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};

use crate::error::Result;
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::registry::RegistryHive;
use crate::framework::plugins::windows::kernel_module;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::conversion::{windows_bytes_to_guid, wintime_value};
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::windows::registry::{
    RegistryKey, RegistryValue, ValueType, read_key, subkeys, values,
};

/// Guard against a corrupt hive whose keys link back on themselves.
const MAX_DEPTH: usize = 64;
const MAX_VISITED_KEYS: usize = 100_000;

/// Guard against absurd counts in a malformed key or value.
const MAX_VALUES_PER_KEY: usize = 4096;
const MAX_SHELL_ITEMS: usize = 1024;
const MAX_SHELL_ITERATIONS: usize = 4096;
const MAX_MRU_ENTRIES: usize = 4096;

/// Extension block carrying the long Unicode name and MAC timestamps.
const EXTENSION_SIGNATURE_FILE_ENTRY: u32 = 0xBEEF_0004;
/// MRUListEx ends with an all-ones little-endian 32-bit value.
const MRU_TERMINATOR: u32 = 0xFFFF_FFFF;

/// Where Explorer keeps ShellBag records in a user's `NTUSER.DAT` hive.
const NTUSER_ROOTS: &[&[&str]] = &[
    &["Software", "Microsoft", "Windows", "Shell"],
    &["Software", "Microsoft", "Windows", "ShellNoRoam"],
];

/// Where Explorer keeps ShellBag records in a user's `UsrClass.dat` hive.
const USRCLASS_ROOTS: &[&[&str]] = &[
    &[
        "Local Settings",
        "Software",
        "Microsoft",
        "Windows",
        "Shell",
    ],
    &[
        "Local Settings",
        "Software",
        "Microsoft",
        "Windows",
        "ShellNoRoam",
    ],
    &[
        "Wow6432Node",
        "Local Settings",
        "Software",
        "Microsoft",
        "Windows",
        "Shell",
    ],
    &[
        "Wow6432Node",
        "Local Settings",
        "Software",
        "Microsoft",
        "Windows",
        "ShellNoRoam",
    ],
];

/// The display names of the shell folder identifiers seen most often.
const KNOWN_FOLDER_NAMES: &[(&str, &str)] = &[
    ("20D04FE0-3AEA-1069-A2D8-08002B30309D", "My Computer"),
    ("450D8FBA-AD25-11D0-98A8-0800361B1103", "My Documents"),
    ("208D2C60-3AEA-1069-A2D7-08002B30309D", "My Network Places"),
    ("645FF040-5081-101B-9F08-00AA002F954E", "Recycle Bin"),
    ("871C5380-42A0-1069-A2EA-08002B30309D", "Internet Explorer"),
    ("FDD39AD0-238F-46AF-ADB4-6C85480369C7", "Documents"),
    ("374DE290-123F-4565-9164-39C4925E467B", "Downloads"),
    ("B4BFCC3A-DB2C-424C-B029-7FE99A87C641", "Desktop"),
    ("031E4825-7B94-4DC3-B131-E946B44C8DD5", "Libraries"),
    ("59031A47-3F72-44A7-89C5-5595FE6B30EE", "Users Files"),
    ("F02C1A0D-BE21-4350-88B0-7367FC96EF3C", "Network"),
    ("5E6C858F-0E22-4760-9AFE-EA3317B67173", "Profile"),
    ("33E28130-4E1E-4676-835A-98395C3BC3BB", "Pictures"),
    ("4BD8D571-6D19-48D3-BE97-422220080E43", "Music"),
    ("26EE0668-A00A-44D7-9371-BEB064C98683", "Control Panel"),
    ("21EC2020-3AEA-1069-A2DD-08002B30309D", "Control Panel"),
    (
        "D20EA4E1-3957-11D2-A40B-0C5020524153",
        "Administrative Tools",
    ),
    ("2227A280-3AEA-1069-A2DE-08002B30309D", "Printers"),
];

/// What kind of shell item a record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellItemKind {
    RootFolder,
    Volume,
    FileEntry,
    Network,
    Uri,
    ControlPanel,
    Other,
}

/// One parsed shell item.
///
/// Only a file entry produces an output row; every item can contribute a path
/// component through [`path_component`](Self::path_component).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellItem {
    pub kind: ShellItemKind,
    /// The component this item adds to a path, when it has one.
    pub name: Option<String>,
    /// The file entry primary (short) name.
    pub short_name: Option<String>,
    /// The file entry long Unicode name from extension block 0xbeef0004.
    pub long_name: Option<String>,
    /// A parsed shell folder or control panel identifier.
    pub guid: Option<String>,
    pub file_size: Option<u32>,
    /// Raw FAT date and time from the file entry header, offset 8.
    pub modified_raw: Option<u32>,
    /// Raw FAT date and time from extension block 0xbeef0004, offset 8.
    pub created_raw: Option<u32>,
    /// Raw FAT date and time from extension block 0xbeef0004, offset 12.
    pub accessed_raw: Option<u32>,
    /// The 16-bit file attribute flags.
    pub attributes: u16,
    /// Class indicator bit 0x01.
    pub is_directory: bool,
    /// Class indicator bit 0x02.
    pub is_file: bool,
    /// Class indicator bit 0x04: primary name is UTF-16.
    pub unicode: bool,
}

impl ShellItem {
    fn new(kind: ShellItemKind) -> Self {
        Self {
            kind,
            name: None,
            short_name: None,
            long_name: None,
            guid: None,
            file_size: None,
            modified_raw: None,
            created_raw: None,
            accessed_raw: None,
            attributes: 0,
            is_directory: false,
            is_file: false,
            unicode: false,
        }
    }

    /// The name this item contributes to a path, if any.
    ///
    /// Volatility 2 records no name for root folders, control panel items or
    /// URIs, so they never feed a reconstructed path; volumes, network
    /// locations and file entries do.
    pub fn path_component(&self) -> Option<&str> {
        match self.kind {
            ShellItemKind::Volume | ShellItemKind::FileEntry | ShellItemKind::Network => {
                self.name.as_deref().filter(|name| !name.is_empty())
            }
            _ => None,
        }
    }

    /// The FAT modification timestamp in the item header.
    pub fn modified(&self) -> Option<DateTime<Utc>> {
        self.modified_raw.and_then(dos_datetime_to_utc)
    }

    /// The creation timestamp from the extension block.
    pub fn created(&self) -> Option<DateTime<Utc>> {
        self.created_raw.and_then(dos_datetime_to_utc)
    }

    /// The access timestamp from the extension block.
    pub fn accessed(&self) -> Option<DateTime<Utc>> {
        self.accessed_raw.and_then(dos_datetime_to_utc)
    }
}

/// Decode a FAT date and time stored as a 32-bit value: the low 16 bits are
/// the date and the high 16 bits the time, both in UTC.
///
/// Invalid calendar values and a zero timestamp return `None`.
pub fn dos_datetime_to_utc(dos: u32) -> Option<DateTime<Utc>> {
    if dos == 0 {
        return None;
    }
    let date = (dos & 0xFFFF) as u16;
    let time = (dos >> 16) as u16;
    let day = (date & 0x1F) as u32;
    let month = ((date >> 5) & 0x0F) as u32;
    let year = 1980 + ((date >> 9) & 0x7F) as i32;
    let second = ((time & 0x1F) as u32) * 2;
    let minute = ((time >> 5) & 0x3F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;

    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        date.and_time(time),
        Utc,
    ))
}

/// Turn a raw FAT timestamp into a cell, distinguishing absent from invalid.
fn dos_value(raw: Option<u32>) -> Value {
    match raw {
        None | Some(0) => Value::not_applicable(),
        Some(raw) => match dos_datetime_to_utc(raw) {
            Some(when) => Value::DateTime(when),
            None => Value::unparsable(),
        },
    }
}

/// Render file attribute flags the way Volatility 2 reports them.
///
/// The abbreviations are joined with ", " in bit order; an unset or unknown
/// flag set leaves an empty string.
pub fn format_attributes(attributes: u32) -> String {
    const FLAGS: &[(u32, &str)] = &[
        (0x0000_0001, "RO"),
        (0x0000_0002, "HID"),
        (0x0000_0004, "SYS"),
        (0x0000_0008, "VOL"),
        (0x0000_0010, "DIR"),
        (0x0000_0020, "ARC"),
        (0x0000_0040, "DEV"),
        (0x0000_0080, "NORM"),
        (0x0000_0100, "TEMP"),
        (0x0000_0200, "SPARSE"),
        (0x0000_0400, "RP"),
        (0x0000_0800, "COM"),
        (0x0000_1000, "OFFLINE"),
        (0x0000_2000, "NI"),
        (0x0000_4000, "ENC"),
        (0x0001_0000, "VIR"),
    ];
    let mut parts = Vec::new();
    for &(bit, label) in FLAGS {
        if attributes & bit != 0 {
            parts.push(label);
        }
    }
    parts.join(", ")
}

/// Decode an `MRUListEx` value into its ordered indices.
///
/// Entries run until the all-ones terminator; a missing terminator uses every
/// complete four-byte entry, a partial trailing entry is ignored, and repeated
/// indices keep their first position.
pub fn parse_mru_list_ex(data: &[u8]) -> Vec<u32> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for chunk in data.chunks_exact(4) {
        let value = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if value == MRU_TERMINATOR {
            break;
        }
        if result.len() >= MAX_MRU_ENTRIES {
            break;
        }
        if seen.insert(value) {
            result.push(value);
        }
    }
    result
}

/// Order available numeric values by `MRUListEx`, then by ascending index.
///
/// Indices in the MRU list that have no value are ignored, and any numeric
/// value the list omits follows in ascending numeric order.
pub fn order_mru_indices(mru: &[u32], available: &[u32]) -> Vec<u32> {
    let available_set: HashSet<u32> = available.iter().copied().collect();
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for &index in mru {
        if available_set.contains(&index) && seen.insert(index) {
            result.push(index);
        }
    }
    let mut remaining: Vec<u32> = available_set
        .into_iter()
        .filter(|index| !seen.contains(index))
        .collect();
    remaining.sort_unstable();
    result.extend(remaining);
    result
}

/// Parse a decimal value or subkey name into a BagMRU index.
fn parse_index_name(name: &str) -> Option<u32> {
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    name.parse::<u32>().ok()
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a NUL-terminated single-byte string, returning it and the offset after
/// its terminator. Bytes outside ASCII are mapped as Latin-1.
fn read_byte_string(data: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    let limit = limit.min(data.len());
    if start >= limit {
        return None;
    }
    let mut text = String::new();
    let mut index = start;
    while index < limit {
        let byte = data[index];
        index += 1;
        if byte == 0 {
            return Some((text, index));
        }
        text.push(byte as char);
    }
    Some((text, index))
}

/// Read a NUL-terminated UTF-16LE string, returning it and the offset after its
/// terminator. An odd trailing byte is ignored.
fn read_utf16_string(data: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    let limit = limit.min(data.len());
    if start.checked_add(2)? > limit {
        return None;
    }
    let mut units = Vec::new();
    let mut index = start;
    while index + 2 <= limit {
        let unit = u16::from_le_bytes([data[index], data[index + 1]]);
        index += 2;
        if unit == 0 {
            return Some((String::from_utf16_lossy(&units), index));
        }
        units.push(unit);
    }
    Some((String::from_utf16_lossy(&units), index))
}

fn known_folder_name(guid: &str) -> Option<&'static str> {
    KNOWN_FOLDER_NAMES
        .iter()
        .find(|(known, _)| guid.eq_ignore_ascii_case(known))
        .map(|(_, name)| *name)
}

fn parse_root_folder(item: &[u8]) -> ShellItem {
    let mut shell = ShellItem::new(ShellItemKind::RootFolder);
    if let Some(guid) = item.get(4..20).and_then(windows_bytes_to_guid) {
        if let Some(name) = known_folder_name(&guid) {
            shell.name = Some(name.to_string());
        }
        shell.guid = Some(guid);
    }
    shell
}

fn parse_volume(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 4 {
        return None;
    }
    let class = item[2];
    let mut shell = ShellItem::new(ShellItemKind::Volume);
    if class & 0x01 != 0 {
        // Has name: a 20-byte ASCII field starting at offset 3.
        if let Some((name, _)) = read_byte_string(item, 3, 3 + 20) {
            if !name.is_empty() {
                shell.name = Some(name);
            }
        }
    } else if let Some(guid) = item.get(4..20).and_then(windows_bytes_to_guid) {
        shell.guid = Some(guid);
    }
    Some(shell)
}

fn parse_file_entry(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 14 {
        return None;
    }
    let class = item[2];
    let mut shell = ShellItem::new(ShellItemKind::FileEntry);
    shell.is_directory = class & 0x01 != 0;
    shell.is_file = class & 0x02 != 0;
    shell.unicode = class & 0x04 != 0;
    shell.file_size = read_u32(item, 4);
    shell.modified_raw = read_u32(item, 8);
    shell.attributes = read_u16(item, 12)?;

    let (primary, primary_end) = if shell.unicode {
        read_utf16_string(item, 14, item.len())?
    } else {
        read_byte_string(item, 14, item.len())?
    };
    if !primary.is_empty() {
        shell.short_name = Some(primary);
    }

    // The extension block starts on a 16-bit boundary after the primary name.
    let ext_start = primary_end + (primary_end & 1);
    if let Some(ext_size) = read_u16(item, ext_start) {
        if ext_size >= 18 {
            let ext_end = ext_start
                .saturating_add(usize::from(ext_size))
                .min(item.len());
            if ext_end >= ext_start + 18
                && read_u32(item, ext_start + 4) == Some(EXTENSION_SIGNATURE_FILE_ENTRY)
            {
                shell.created_raw = read_u32(item, ext_start + 8);
                shell.accessed_raw = read_u32(item, ext_start + 12);
                if let Some(offset) = read_u16(item, ext_start + 16) {
                    let offset = usize::from(offset);
                    if offset >= 18 {
                        let start = ext_start.saturating_add(offset);
                        if start < ext_end {
                            if let Some((long, _)) = read_utf16_string(item, start, ext_end) {
                                if !long.is_empty() {
                                    shell.long_name = Some(long);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(long) = &shell.long_name {
        shell.name = Some(long.clone());
    } else if let Some(short) = &shell.short_name {
        shell.name = Some(short.clone());
    }
    if shell.short_name.is_none() && shell.long_name.is_none() {
        return None;
    }
    Some(shell)
}

fn parse_network(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 5 {
        return None;
    }
    let flags = item[4];
    let mut shell = ShellItem::new(ShellItemKind::Network);
    let mut next = 5;
    if let Some((location, end)) = read_byte_string(item, 5, item.len()) {
        if !location.is_empty() {
            shell.name = Some(location);
        }
        next = end;
    }
    if flags & 0x80 != 0 && shell.name.is_none() {
        if let Some((description, _)) = read_byte_string(item, next, item.len()) {
            if !description.is_empty() {
                shell.name = Some(description);
            }
        }
    }
    Some(shell)
}

/// Try to locate a NUL-terminated URI string holding "://". The URI item
/// layout varies between Windows versions, so this stays deliberately
/// conservative and returns `None` when no such string can be bounded.
fn find_uri_string(item: &[u8], unicode: bool) -> Option<String> {
    if unicode {
        let mut index = 6usize;
        while index + 2 <= item.len() {
            let mut units = Vec::new();
            let mut walk = index;
            let mut terminated = false;
            while walk + 2 <= item.len() {
                let unit = u16::from_le_bytes([item[walk], item[walk + 1]]);
                if unit == 0 {
                    terminated = true;
                    break;
                }
                if !(0x20..=0x7E).contains(&unit) {
                    break;
                }
                units.push(unit as u8);
                walk += 2;
            }
            if terminated {
                let text = String::from_utf8_lossy(&units).into_owned();
                if text.contains("://") {
                    return Some(text);
                }
            }
            // Continue past the terminator or the non-printable unit so a long
            // run is not rescanned from every even offset.
            index = walk.saturating_add(2);
        }
    } else {
        let mut index = 6usize;
        while index < item.len() {
            let mut bytes = Vec::new();
            let mut walk = index;
            let mut terminated = false;
            while walk < item.len() {
                let byte = item[walk];
                if byte == 0 {
                    terminated = true;
                    break;
                }
                if !(0x20..=0x7E).contains(&byte) {
                    break;
                }
                bytes.push(byte);
                walk += 1;
            }
            if terminated {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if text.contains("://") {
                    return Some(text);
                }
                index = walk + 1;
            } else {
                index = walk.max(index + 1);
            }
        }
    }
    None
}

fn parse_uri(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 6 {
        return None;
    }
    let unicode = item[3] & 0x80 != 0;
    let mut shell = ShellItem::new(ShellItemKind::Uri);
    shell.name = find_uri_string(item, unicode);
    Some(shell)
}

fn parse_control_panel(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 30 {
        return None;
    }
    let mut shell = ShellItem::new(ShellItemKind::ControlPanel);
    shell.guid = windows_bytes_to_guid(&item[14..30]);
    shell.name = shell
        .guid
        .as_deref()
        .and_then(known_folder_name)
        .map(str::to_string);
    Some(shell)
}

fn parse_item(item: &[u8]) -> Option<ShellItem> {
    if item.len() < 3 {
        return None;
    }
    let size = usize::from(read_u16(item, 0)?);
    if size < 3 || size > item.len() {
        return None;
    }
    let item = &item[..size];
    let class = item[2];
    if class == 0x1F {
        return Some(parse_root_folder(item));
    }
    match class & 0x70 {
        0x20 => parse_volume(item),
        0x30 => parse_file_entry(item),
        0x40 => parse_network(item),
        _ => match class {
            0x61 => parse_uri(item),
            0x71 => parse_control_panel(item),
            _ => Some(ShellItem::new(ShellItemKind::Other)),
        },
    }
}

/// Parse the first shell item in a buffer, rejecting a size that does not fit.
pub fn parse_shell_item(data: &[u8]) -> Option<ShellItem> {
    if data.len() < 3 {
        return None;
    }
    let size = usize::from(read_u16(data, 0)?);
    if size < 3 || size > data.len() {
        return None;
    }
    parse_item(&data[..size])
}

/// Parse a sequence of shell items, stopping at the zero terminal identifier,
/// an invalid size, or an absurd item count. Malformed items are skipped.
pub fn parse_shell_items(data: &[u8]) -> Vec<ShellItem> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    let mut iterations = 0usize;
    while offset + 2 <= data.len()
        && items.len() < MAX_SHELL_ITEMS
        && iterations < MAX_SHELL_ITERATIONS
    {
        iterations += 1;
        let Some(size) = read_u16(data, offset).map(usize::from) else {
            break;
        };
        if size == 0 {
            break;
        }
        let Some(end) = offset.checked_add(size) else {
            break;
        };
        if size < 3 || end > data.len() {
            break;
        }
        if let Some(item) = parse_item(&data[offset..end]) {
            items.push(item);
        }
        offset = end;
    }
    items
}

/// Join path components, collapsing repeated backslashes so a volume's
/// trailing separator and the next component meet as one.
fn join_components(components: &[String]) -> String {
    let joined = components.join("\\");
    let mut result = String::with_capacity(joined.len());
    let mut previous_separator = false;
    for ch in joined.chars() {
        if ch == '\\' {
            if previous_separator {
                continue;
            }
            previous_separator = true;
        } else {
            previous_separator = false;
        }
        result.push(ch);
    }
    result
}

/// Extend a path with the items of one BagMRU value and build one row for each
/// file-entry item. Non-file items only contribute path components.
fn rows_from_items(
    registry: &str,
    key: &str,
    last_write: &Value,
    base_components: &[String],
    items: &[ShellItem],
) -> (Vec<String>, Vec<Vec<Value>>) {
    let mut components = base_components.to_vec();
    let mut rows = Vec::new();
    for item in items {
        if let Some(name) = item.path_component() {
            components.push(name.to_string());
        }
        if item.kind == ShellItemKind::FileEntry {
            rows.push(vec![
                Value::string(registry),
                Value::string(key),
                last_write.clone(),
                Value::string(item.short_name.clone().unwrap_or_default()),
                dos_value(item.created_raw),
                dos_value(item.accessed_raw),
                Value::string(format_attributes(u32::from(item.attributes))),
                Value::string(item.long_name.clone().unwrap_or_default()),
                Value::string(join_components(&components)),
            ]);
        }
    }
    (components, rows)
}

/// Tracks visited key cells and depth so a corrupt or cyclic hive cannot make
/// the traversal unbounded.
struct WalkGuard {
    visited: HashSet<u64>,
    max_depth: usize,
    max_keys: usize,
}

impl WalkGuard {
    fn new() -> Self {
        Self {
            visited: HashSet::new(),
            max_depth: MAX_DEPTH,
            max_keys: MAX_VISITED_KEYS,
        }
    }

    fn enter(&mut self, cell_index: u64, depth: usize) -> bool {
        if depth > self.max_depth || self.visited.len() >= self.max_keys {
            return false;
        }
        self.visited.insert(cell_index)
    }
}

fn find_subkey_ci(
    context: &Arc<Context>,
    hive: &RegistryHive,
    table: &str,
    parent: &RegistryKey,
    name: &str,
) -> Option<RegistryKey> {
    subkeys(context, hive, table, parent)
        .ok()?
        .into_iter()
        .find(|child| {
            child
                .name()
                .map(|child_name| child_name.eq_ignore_ascii_case(name))
                .unwrap_or(false)
        })
}

fn lookup_path(
    context: &Arc<Context>,
    hive: &RegistryHive,
    table: &str,
    root: &RegistryKey,
    components: &[&str],
) -> Option<RegistryKey> {
    let mut current = root.clone();
    for component in components {
        current = find_subkey_ci(context, hive, table, &current, component)?;
    }
    Some(current)
}

struct Walker<'a> {
    context: &'a Arc<Context>,
    hive: &'a RegistryHive,
    table: &'a str,
    registry: &'a str,
    grid: &'a mut TreeGrid,
    guard: WalkGuard,
}

impl Walker<'_> {
    fn walk(
        &mut self,
        key: &RegistryKey,
        depth: usize,
        components: &mut Vec<String>,
    ) -> Result<()> {
        if !self.guard.enter(key.cell_index, depth) {
            return Ok(());
        }
        let last_write = key
            .last_write_time()
            .map(wintime_value)
            .unwrap_or_else(|_| Value::not_applicable());

        let mut subkey_by_index: HashMap<u32, RegistryKey> = HashMap::new();
        for child in subkeys(self.context, self.hive, self.table, key).unwrap_or_default() {
            let Ok(name) = child.name() else {
                continue;
            };
            if let Some(index) = parse_index_name(&name) {
                subkey_by_index.entry(index).or_insert(child);
            }
        }

        let mut binary_values: BTreeMap<u32, RegistryValue> = BTreeMap::new();
        let mut mru_order: Vec<u32> = Vec::new();
        for value in values(self.context, self.hive, self.table, key).unwrap_or_default() {
            let Ok(name) = value.name() else {
                continue;
            };
            if name.eq_ignore_ascii_case("MRUListEx") {
                if value.value_type() == ValueType::Binary {
                    if let Ok(data) = value.data(self.hive) {
                        mru_order = parse_mru_list_ex(&data);
                    }
                }
                continue;
            }
            let Some(index) = parse_index_name(&name) else {
                continue;
            };
            if value.value_type() != ValueType::Binary {
                continue;
            }
            if binary_values.len() >= MAX_VALUES_PER_KEY {
                continue;
            }
            binary_values.entry(index).or_insert(value);
        }

        // A subkey is still walked when the value supplying its path
        // component is missing or unreadable, so a partly deleted key does not
        // hide the entries below it.
        let available: Vec<u32> = binary_values
            .keys()
            .chain(subkey_by_index.keys())
            .copied()
            .collect();
        for index in order_mru_indices(&mru_order, &available) {
            let saved = components.len();
            if let Some(value) = binary_values.get(&index) {
                if let Ok(data) = value.data(self.hive) {
                    let items = parse_shell_items(&data);
                    if !items.is_empty() {
                        let (updated, rows) = rows_from_items(
                            self.registry,
                            &key.path,
                            &last_write,
                            components,
                            &items,
                        );
                        *components = updated;
                        for row in rows {
                            self.grid.push(0, row)?;
                        }
                    }
                }
            }
            if let Some(child) = subkey_by_index.get(&index) {
                self.walk(child, depth + 1, components)?;
            }
            components.truncate(saved);
        }
        Ok(())
    }
}

/// Recover Windows ShellBags registry entries.
pub struct ShellBags;

impl Plugin for ShellBags {
    fn name(&self) -> &'static str {
        "windows.registry.shellbags.ShellBags"
    }

    fn description(&self) -> &'static str {
        "Recover Windows ShellBags registry entries."
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel()]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("Registry"),
            Column::string("Key"),
            Column::datetime("LastWrite"),
            Column::string("FileName"),
            Column::datetime("Create"),
            Column::datetime("Access"),
            Column::string("Attributes"),
            Column::string("Unicode"),
            Column::string("Path"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let table = kernel.symbol_table_name.clone();
        let mut grid = TreeGrid::new(self.columns());

        for hive_object in super::list_hives(&context, &kernel)? {
            let Ok(hive) = super::open_hive(&context, &kernel, hive_object) else {
                continue;
            };
            let hive_name = hive.hive_name().unwrap_or_default().to_string();
            let lower_name = hive_name.to_ascii_lowercase();
            let mut roots: Vec<&[&str]> = Vec::new();
            if lower_name.contains("ntuser.dat") {
                roots.extend(NTUSER_ROOTS.iter().copied());
            }
            if lower_name.contains("usrclass.dat") {
                roots.extend(USRCLASS_ROOTS.iter().copied());
            }
            if roots.is_empty() {
                continue;
            }

            let Ok(root) = read_key(
                &context,
                &hive,
                &table,
                hive.root_cell_offset(),
                String::new(),
            ) else {
                continue;
            };
            for root_path in roots {
                let Some(shell_key) = lookup_path(&context, &hive, &table, &root, root_path) else {
                    continue;
                };
                let Some(bagmru) = find_subkey_ci(&context, &hive, &table, &shell_key, "BagMRU")
                else {
                    continue;
                };
                let mut walker = Walker {
                    context: &context,
                    hive: &hive,
                    table: table.as_str(),
                    registry: hive_name.as_str(),
                    grid: &mut grid,
                    guard: WalkGuard::new(),
                };
                let mut components = Vec::new();
                walker.walk(&bagmru, 0, &mut components)?;
            }
        }
        Ok(grid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid_bytes(text: &str) -> [u8; 16] {
        let clean: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        assert_eq!(clean.len(), 32);
        let mut bytes = [0u8; 16];
        let data1 = u32::from_str_radix(&clean[0..8], 16).unwrap();
        let data2 = u16::from_str_radix(&clean[8..12], 16).unwrap();
        let data3 = u16::from_str_radix(&clean[12..16], 16).unwrap();
        bytes[0..4].copy_from_slice(&data1.to_le_bytes());
        bytes[4..6].copy_from_slice(&data2.to_le_bytes());
        bytes[6..8].copy_from_slice(&data3.to_le_bytes());
        for (index, pair) in clean[16..32].as_bytes().chunks(2).enumerate() {
            bytes[8 + index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        bytes
    }

    fn dos_raw(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u32 {
        let date = (((year - 1980) as u32) << 9) | (month << 5) | day;
        let time = (hour << 11) | (minute << 5) | (second / 2);
        (time << 16) | date
    }

    fn build_root_item(guid: &str) -> Vec<u8> {
        let mut item = vec![20, 0, 0x1F, 0x50];
        item.extend_from_slice(&guid_bytes(guid));
        item
    }

    fn build_volume_name_item(name: &str) -> Vec<u8> {
        let mut item = vec![0, 0, 0x2F];
        let mut field = [0u8; 20];
        for (index, byte) in name.as_bytes().iter().take(19).enumerate() {
            field[index] = *byte;
        }
        item.extend_from_slice(&field);
        item.extend_from_slice(&[0, 0]);
        let size = item.len() as u16;
        item[0..2].copy_from_slice(&size.to_le_bytes());
        item
    }

    fn build_network_item(flags: u8, name: &str, description: Option<&str>) -> Vec<u8> {
        let mut item = vec![0, 0, 0x43, 0, flags];
        item.extend_from_slice(name.as_bytes());
        item.push(0);
        if let Some(description) = description {
            item.extend_from_slice(description.as_bytes());
            item.push(0);
        }
        let size = item.len() as u16;
        item[0..2].copy_from_slice(&size.to_le_bytes());
        item
    }

    #[allow(clippy::too_many_arguments)]
    fn build_file_entry(
        class: u8,
        short: &str,
        long: Option<&str>,
        version: u16,
        created: u32,
        accessed: u32,
        modified: u32,
        attributes: u16,
        file_size: u32,
    ) -> Vec<u8> {
        let unicode = class & 0x04 != 0;
        let mut body = vec![0u8, 0, class, 0];
        body.extend_from_slice(&file_size.to_le_bytes());
        body.extend_from_slice(&modified.to_le_bytes());
        body.extend_from_slice(&attributes.to_le_bytes());
        if unicode {
            for unit in short.encode_utf16() {
                body.extend_from_slice(&unit.to_le_bytes());
            }
            body.extend_from_slice(&[0, 0]);
        } else {
            body.extend_from_slice(short.as_bytes());
            body.push(0);
        }
        let primary_end = body.len();
        let ext_start = primary_end + (primary_end & 1);
        if body.len() < ext_start {
            body.push(0);
        }
        if let Some(long) = long {
            let mut header = 18usize;
            if version >= 7 {
                header += 18;
            }
            if version >= 3 {
                header += 2;
            }
            if version >= 9 {
                header += 4;
            }
            if version >= 8 {
                header += 4;
            }
            let long_start = header;
            let mut ext = vec![0u8; long_start];
            let mut long_bytes = Vec::new();
            for unit in long.encode_utf16() {
                long_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            long_bytes.extend_from_slice(&[0, 0]);
            let ext_size = long_start + long_bytes.len();
            ext[0..2].copy_from_slice(&(ext_size as u16).to_le_bytes());
            ext[2..4].copy_from_slice(&version.to_le_bytes());
            ext[4..8].copy_from_slice(&0xBEEF0004u32.to_le_bytes());
            ext[8..12].copy_from_slice(&created.to_le_bytes());
            ext[12..16].copy_from_slice(&accessed.to_le_bytes());
            ext[16..18].copy_from_slice(&(long_start as u16).to_le_bytes());
            ext.extend_from_slice(&long_bytes);
            body.extend_from_slice(&ext);
        }
        let size = body.len() as u16;
        body[0..2].copy_from_slice(&size.to_le_bytes());
        body
    }

    #[test]
    fn dos_timestamps_convert_and_reject_invalid_values() {
        let raw = dos_raw(2011, 10, 20, 15, 20, 4);
        assert_eq!(raw, 0x7A82_3F54);
        let when = dos_datetime_to_utc(raw).unwrap();
        assert_eq!(when.to_rfc3339(), "2011-10-20T15:20:04+00:00");
        assert!(dos_datetime_to_utc(dos_raw(1980, 1, 1, 0, 0, 0)).is_some());

        assert!(dos_datetime_to_utc(0).is_none());
        assert!(dos_datetime_to_utc(0xFFFF_FFFF).is_none());
        assert!(dos_datetime_to_utc(dos_raw(2011, 13, 1, 0, 0, 0)).is_none());
        assert!(dos_datetime_to_utc(dos_raw(2011, 0, 1, 0, 0, 0)).is_none());
        assert!(dos_datetime_to_utc(dos_raw(2011, 2, 30, 0, 0, 0)).is_none());
        assert!(dos_datetime_to_utc((24u32 << 27) | 0x0021).is_none());
        assert!(dos_datetime_to_utc((60u32 << 21) | 0x0021).is_none());
        // Seconds field 30 would mean 60 seconds, which is out of range.
        assert!(dos_datetime_to_utc((30u32 << 16) | 0x0021).is_none());
    }

    #[test]
    fn attributes_are_reported_in_volatility_abbreviations() {
        assert_eq!(format_attributes(0), "");
        assert_eq!(format_attributes(0x8000), "");
        assert_eq!(format_attributes(0x1 | 0x4 | 0x10), "RO, SYS, DIR");
        assert_eq!(format_attributes(0x20 | 0x400), "ARC, RP");
        assert_eq!(format_attributes(0x1_0000), "VIR");
        assert_eq!(format_attributes(0x1_0000 | 0x1), "RO, VIR");
    }

    #[test]
    fn mru_list_ex_is_ordered_bounded_and_deduplicated() {
        let encoded = |values: &[u32]| -> Vec<u8> {
            values
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect()
        };
        assert_eq!(
            parse_mru_list_ex(&encoded(&[2, 0, 1, MRU_TERMINATOR, 5])),
            vec![2, 0, 1]
        );
        // Truncated trailing entry is ignored.
        assert_eq!(parse_mru_list_ex(&[1, 0, 0, 0, 2, 0]), vec![1]);
        // No terminator still uses complete entries, duplicates keep the first.
        assert_eq!(parse_mru_list_ex(&encoded(&[1, 1, 2, 1])), vec![1, 2]);
        assert_eq!(parse_mru_list_ex(&[]), Vec::<u32>::new());
        assert_eq!(parse_mru_list_ex(&[0xFF, 0xFF, 0xFF]), Vec::<u32>::new());
        // A huge repeated list is capped.
        let repeated = encoded(&vec![7u32; MAX_MRU_ENTRIES + 100]);
        assert_eq!(parse_mru_list_ex(&repeated), vec![7]);
    }

    #[test]
    fn mru_order_prefers_list_then_ascending_indices() {
        assert_eq!(order_mru_indices(&[2, 0, 9, 0], &[0, 1, 2]), vec![2, 0, 1]);
        assert_eq!(order_mru_indices(&[], &[3, 1, 2]), vec![1, 2, 3]);
        assert_eq!(order_mru_indices(&[5], &[5]), vec![5]);
        assert_eq!(order_mru_indices(&[1, 1], &[1, 1]), vec![1]);
        assert_eq!(parse_index_name("00"), Some(0));
        assert_eq!(parse_index_name("12"), Some(12));
        assert_eq!(parse_index_name(""), None);
        assert_eq!(parse_index_name("-1"), None);
        assert_eq!(parse_index_name("1a"), None);
        assert_eq!(parse_index_name(" 1"), None);
    }

    #[test]
    fn root_folder_and_volume_items_parse() {
        let root = build_root_item("20D04FE0-3AEA-1069-A2D8-08002B30309D");
        let parsed = parse_shell_item(&root).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::RootFolder);
        assert_eq!(parsed.name.as_deref(), Some("My Computer"));
        assert_eq!(
            parsed.guid.as_deref(),
            Some("20D04FE0-3AEA-1069-A2D8-08002B30309D")
        );
        assert_eq!(parsed.path_component(), None);

        let unknown = build_root_item("12345678-1234-5678-9ABC-DEF011223344");
        let parsed = parse_shell_item(&unknown).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::RootFolder);
        assert_eq!(parsed.name, None);
        assert_eq!(parsed.path_component(), None);

        let volume = build_volume_name_item("C:\\");
        let parsed = parse_shell_item(&volume).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::Volume);
        assert_eq!(parsed.name.as_deref(), Some("C:\\"));

        let mut no_name = vec![20, 0, 0x2E, 0];
        no_name.extend_from_slice(&guid_bytes("208D2C60-3AEA-1069-A2D7-08002B30309D"));
        let parsed = parse_shell_item(&no_name).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::Volume);
        assert_eq!(parsed.name, None);
        assert_eq!(
            parsed.guid.as_deref(),
            Some("208D2C60-3AEA-1069-A2D7-08002B30309D")
        );
    }

    #[test]
    fn network_uri_and_control_panel_items_parse() {
        let network = build_network_item(0x02, "\\\\server\\share", None);
        let parsed = parse_shell_item(&network).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::Network);
        assert_eq!(parsed.name.as_deref(), Some("\\\\server\\share"));
        assert_eq!(parsed.path_component(), Some("\\\\server\\share"));

        let network = build_network_item(0x80, "", Some("Description"));
        let parsed = parse_shell_item(&network).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("Description"));

        let mut uri = vec![0, 0, 0x61, 0x00, 0, 0];
        uri.extend_from_slice(b"http://example.com/path\0");
        let size = uri.len() as u16;
        uri[0..2].copy_from_slice(&size.to_le_bytes());
        let parsed = parse_shell_item(&uri).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::Uri);
        assert_eq!(parsed.name.as_deref(), Some("http://example.com/path"));

        let mut control = vec![0u8; 30];
        control[0..2].copy_from_slice(&30u16.to_le_bytes());
        control[2] = 0x71;
        control[3] = 0x80;
        control[14..30].copy_from_slice(&guid_bytes("12345678-1234-5678-9ABC-DEF011223344"));
        let parsed = parse_shell_item(&control).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::ControlPanel);
        assert_eq!(
            parsed.guid.as_deref(),
            Some("12345678-1234-5678-9ABC-DEF011223344")
        );
    }

    #[test]
    fn file_entry_versions_parse_primary_long_names_and_timestamps() {
        let created = dos_raw(2011, 10, 20, 15, 20, 4);
        let accessed = dos_raw(2012, 1, 2, 3, 4, 6);
        let modified = dos_raw(2010, 5, 6, 7, 8, 10);
        for version in [3u16, 7, 8, 9] {
            let item = build_file_entry(
                0x32,
                "LONGFI~1.TXT",
                Some("Long File Name.txt"),
                version,
                created,
                accessed,
                modified,
                0x20,
                1234,
            );
            let parsed = parse_shell_item(&item).unwrap();
            assert_eq!(parsed.kind, ShellItemKind::FileEntry);
            assert!(parsed.is_file);
            assert!(!parsed.is_directory);
            assert!(!parsed.unicode);
            assert_eq!(parsed.file_size, Some(1234));
            assert_eq!(parsed.modified_raw, Some(modified));
            assert_eq!(parsed.created_raw, Some(created));
            assert_eq!(parsed.accessed_raw, Some(accessed));
            assert_eq!(parsed.short_name.as_deref(), Some("LONGFI~1.TXT"));
            assert_eq!(parsed.long_name.as_deref(), Some("Long File Name.txt"));
            assert_eq!(parsed.name.as_deref(), Some("Long File Name.txt"));
            assert_eq!(parsed.attributes, 0x20);
            assert_eq!(
                parsed.created().unwrap().to_rfc3339(),
                "2011-10-20T15:20:04+00:00"
            );
            assert_eq!(
                parsed.accessed().unwrap().to_rfc3339(),
                "2012-01-02T03:04:06+00:00"
            );
            assert_eq!(
                parsed.modified().unwrap().to_rfc3339(),
                "2010-05-06T07:08:10+00:00"
            );
        }

        // Unicode primary name without an extension block still parses.
        let unicode_item = build_file_entry(0x35, "Caf\u{00e9}", None, 3, 0, 0, 0, 0x10, 0);
        let parsed = parse_shell_item(&unicode_item).unwrap();
        assert!(parsed.unicode);
        assert!(parsed.is_directory);
        assert_eq!(parsed.short_name.as_deref(), Some("Caf\u{00e9}"));
        assert_eq!(parsed.long_name, None);
        assert_eq!(parsed.name.as_deref(), Some("Caf\u{00e9}"));
        assert_eq!(parsed.created_raw, None);
        assert_eq!(parsed.accessed_raw, None);

        // Class 0xB1 is a file entry with the class-identifier flag set.
        let b1 = build_file_entry(
            0xB1,
            "DIR",
            Some("Directory"),
            3,
            created,
            accessed,
            modified,
            0x10,
            0,
        );
        let parsed = parse_shell_item(&b1).unwrap();
        assert_eq!(parsed.kind, ShellItemKind::FileEntry);
        assert!(parsed.is_directory);
        assert_eq!(parsed.name.as_deref(), Some("Directory"));
    }

    #[test]
    fn file_entry_rows_and_path_reconstruction() {
        let created = dos_raw(2011, 10, 20, 15, 20, 4);
        let accessed = dos_raw(2012, 1, 2, 3, 4, 6);
        let item = build_file_entry(
            0x36,
            "SECRET~1.TXT",
            Some("Secret File.txt"),
            3,
            created,
            accessed,
            0,
            0x21,
            0,
        );
        let file = parse_shell_item(&item).unwrap();
        let items = vec![
            parse_shell_item(&build_root_item("20D04FE0-3AEA-1069-A2D8-08002B30309D")).unwrap(),
            parse_shell_item(&build_volume_name_item("C:\\")).unwrap(),
            parse_shell_item(&build_network_item(0x02, "\\\\server\\share", None)).unwrap(),
            file,
        ];
        let base = Vec::new();
        let (components, rows) = rows_from_items(
            "\\??\\C:\\Users\\u\\NTUSER.DAT",
            "Software\\Microsoft\\Windows\\Shell\\BagMRU\\0\\1",
            &Value::not_applicable(),
            &base,
            &items,
        );
        assert_eq!(components.len(), 3);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.len(), 9);
        assert_eq!(row[0], Value::string("\\??\\C:\\Users\\u\\NTUSER.DAT"));
        assert_eq!(row[3], Value::string("SECRET~1.TXT"));
        assert_eq!(
            row[4],
            Value::DateTime(dos_datetime_to_utc(created).unwrap())
        );
        assert_eq!(
            row[5],
            Value::DateTime(dos_datetime_to_utc(accessed).unwrap())
        );
        assert_eq!(row[6], Value::string("RO, ARC"));
        assert_eq!(row[7], Value::string("Secret File.txt"));
        assert_eq!(row[8], Value::string("C:\\server\\share\\Secret File.txt"));

        // Non-file items contribute components but never a row.
        let (components, rows) =
            rows_from_items("hive", "key", &Value::not_applicable(), &base, &items[..3]);
        assert!(rows.is_empty());
        assert_eq!(join_components(&components), "C:\\server\\share");
    }

    #[test]
    fn join_components_normalizes_repeated_separators() {
        let parts = vec![
            "My Computer".to_string(),
            "C:\\".to_string(),
            "Users".to_string(),
            "file.txt".to_string(),
        ];
        assert_eq!(join_components(&parts), "My Computer\\C:\\Users\\file.txt");
        let messy = vec!["a\\\\b".to_string(), "\\c".to_string(), "d".to_string()];
        assert_eq!(join_components(&messy), "a\\b\\c\\d");
        assert_eq!(join_components(&[]), "");
    }

    #[test]
    fn malformed_and_truncated_shell_items_do_not_panic() {
        assert!(parse_shell_items(&[]).is_empty());
        assert!(parse_shell_items(&[0, 0]).is_empty());
        assert!(parse_shell_items(&[2, 0, 0x31]).is_empty());
        assert!(parse_shell_items(&[10, 0, 0x31, 0, 0]).is_empty());
        assert!(parse_shell_item(&[0x31, 2, 0]).is_none());

        let valid_file = build_file_entry(0x32, "A.TXT", Some("A file.txt"), 3, 0, 0, 0, 0x20, 0);
        let root = build_root_item("20D04FE0-3AEA-1069-A2D8-08002B30309D");
        let mut combined = root.clone();
        combined.extend_from_slice(&valid_file);
        combined.extend_from_slice(&[0, 0]);

        // Every prefix parses without panicking and never invents items from
        // an incomplete header.
        for cut in 0..combined.len() {
            let items = parse_shell_items(&combined[..cut]);
            assert!(
                items.len() <= 2,
                "prefix {cut} produced {} items",
                items.len()
            );
        }
        let items = parse_shell_items(&combined);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].kind, ShellItemKind::RootFolder);
        assert_eq!(items[1].kind, ShellItemKind::FileEntry);

        // A truncated extension leaves the primary name and header values.
        let mut truncated = valid_file.clone();
        truncated.truncate(valid_file.len() - 4);
        let size = truncated.len() as u16;
        truncated[0..2].copy_from_slice(&size.to_le_bytes());
        let parsed = parse_shell_item(&truncated).unwrap();
        assert_eq!(parsed.short_name.as_deref(), Some("A.TXT"));

        // Odd-sized and malformed header fields stay safe.
        let mut odd = vec![0u8; 15];
        odd[0] = 15;
        odd[2] = 0x30;
        let _ = parse_shell_item(&odd);
        let mut huge_ext = valid_file.clone();
        let huge_size = huge_ext.len() as u16;
        huge_ext[0..2].copy_from_slice(&huge_size.to_le_bytes());
        let _ = parse_shell_item(&huge_ext);

        // Surrogate pairs and unpaired surrogates are decoded without panic.
        let mut surrogate = vec![0u8, 0, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        surrogate.extend_from_slice(&[0x00, 0xD8, 0x41, 0x00, 0x00, 0x00]);
        let size = surrogate.len() as u16;
        surrogate[0..2].copy_from_slice(&size.to_le_bytes());
        let parsed = parse_shell_item(&surrogate).unwrap();
        assert!(parsed.short_name.as_deref().unwrap().contains('A'));

        // A file entry with no name at all is rejected.
        let mut empty = vec![0u8, 0, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let size = empty.len() as u16;
        empty[0..2].copy_from_slice(&size.to_le_bytes());
        assert!(parse_shell_item(&empty).is_none());

        // Unknown classes advance the list without failing it.
        let mut unknown = vec![3, 0, 0x7F];
        unknown.extend_from_slice(&valid_file);
        let items = parse_shell_items(&unknown);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].kind, ShellItemKind::Other);
        assert_eq!(items[1].kind, ShellItemKind::FileEntry);

        // An absurd number of tiny items is bounded.
        let many: Vec<u8> = [3u8, 0, 0x7F].repeat(MAX_SHELL_ITEMS + 100);
        assert!(parse_shell_items(&many).len() <= MAX_SHELL_ITEMS);
    }

    #[test]
    fn walk_guard_stops_cycles_depth_and_key_counts() {
        let mut guard = WalkGuard::new();
        assert!(guard.enter(1, 0));
        assert!(!guard.enter(1, 1));
        assert!(guard.enter(2, 0));

        guard.max_depth = 2;
        guard.max_keys = 5;
        assert!(guard.enter(3, 2));
        assert!(!guard.enter(4, 3));
        assert!(guard.enter(5, 1));
        assert!(guard.enter(6, 1));
        assert_eq!(guard.visited.len(), 5);
        assert!(!guard.enter(7, 1));
        assert!(!guard.enter(8, 1));
    }

    #[test]
    fn plugin_metadata_declares_the_expected_columns() {
        let plugin = ShellBags;
        assert_eq!(plugin.name(), "windows.registry.shellbags.ShellBags");
        assert!(!plugin.description().is_empty());
        assert_eq!(plugin.operating_system(), OperatingSystem::Windows);
        let names: Vec<String> = plugin
            .columns()
            .into_iter()
            .map(|column| column.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "Registry",
                "Key",
                "LastWrite",
                "FileName",
                "Create",
                "Access",
                "Attributes",
                "Unicode",
                "Path",
            ]
        );
        assert!(!plugin.requirements().is_empty());
    }
}
