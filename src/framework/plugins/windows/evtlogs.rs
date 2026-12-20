//! Windows event log records held in mapped `.evt` files inside the
//! `services.exe` address space.
//!
//! Volatility 2's `evtlogs` plugin walks the VADs of `services.exe`
//! looking for mapped `.evt` files and parses the `EVENTLOGRECORD`
//! structures directly out of the mapped data. This is a clean-room
//! implementation from the public `EVENTLOGRECORD` layout (libevt and the
//! Microsoft event log format) and observed behaviour; licensed under the
//! Volatility Software License 1.0.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{ConfigValue, Configuration, Context};
use crate::framework::objects::Object;
use crate::framework::plugins::windows::{kernel_module, physical_layer, vadinfo};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::windows::sid_data;
use crate::framework::symbols::windows::{list_processes, versions};

/// Signature that follows the RecordLength field of every record.
const SIGNATURE: &[u8] = b"LfLe";

/// The fixed part of an `EVENTLOGRECORD`: the 0x38 byte header.
const EVENT_RECORD_HEADER: usize = 0x38;

/// A SID longer than this cannot fit in an event record; Volatility 2 skips
/// the candidate outright.
const MAX_SID_LENGTH: u32 = 68;

/// Largest RecordLength treated as a real record rather than corruption.
const MAX_RECORD_LENGTH: usize = 1024 * 1024;

/// Largest mapped range read from a single `.evt` VAD (256 MiB).
const MAX_VAD_BYTES: u64 = 256 * 1024 * 1024;

/// Upper bound on records reported from one VAD.
const MAX_RECORDS: usize = 1_000_000;

/// Upper bound on candidate signatures examined in one VAD buffer.
const MAX_CANDIDATES: usize = 250_000;

/// Extracts Windows Event Logs (XP/2003 only).
pub struct EvtLogs;

impl Plugin for EvtLogs {
    fn name(&self) -> &'static str {
        "windows.evtlogs.EvtLogs"
    }

    fn description(&self) -> &'static str {
        "Extract Windows Event Logs (XP/2003 only)"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new(
                "save-evt",
                "Save the raw .evt files also",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
            Requirement::new(
                "dump-dir",
                "Directory in which to dump executable files",
                RequirementKind::String,
            ),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("TimeWritten"),
            Column::string("LogFile"),
            Column::string("ComputerName"),
            Column::string("SID"),
            Column::string("Source"),
            Column::string("EventID"),
            Column::string("EventType"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        if !versions::matches(&context, &kernel, &versions::IS_XP_OR_2003) {
            return Err(VolatilityError::Other(
                "This plugin only works on XP and 2003".to_string(),
            ));
        }
        let dump_dir = dump_directory(config)?;
        let physical = physical_layer(config);
        let users = crate::framework::plugins::windows::getsids::user_names(&context, &kernel)
            .unwrap_or_default();
        let mut grid = TreeGrid::new(self.columns());

        for process in list_processes(&context, &kernel)? {
            let image = process.image_file_name().unwrap_or_default();
            if !is_services_process(&image) {
                continue;
            }
            let Ok(layer) = process.address_space(&physical) else {
                continue;
            };
            for vad in vadinfo::walk_vad_tree(&context, &kernel, &process).unwrap_or_default() {
                let Some(log_file) = evt_log_file(&vad) else {
                    continue;
                };
                let Some(data) = read_vad_range(&context, &layer, &vad) else {
                    continue;
                };
                let records = parse_evt_buffer_mode(&data, &users, dump_dir.is_some());
                if let Some(directory) = &dump_dir {
                    write_dump(directory, &log_file, &data, &records)?;
                }
                for record in records {
                    grid.push(
                        0,
                        vec![
                            Value::string(format_time_written(record.time_written as i64)),
                            Value::string(log_file.clone()),
                            Value::string(record.computer_name),
                            Value::string(record.sid),
                            Value::string(record.source),
                            Value::string(record.event_id.to_string()),
                            Value::string(event_type_name(record.event_type)),
                        ],
                    )?;
                }
            }
        }
        Ok(grid)
    }
}

/// Whether an image file name belongs to the Services Control Manager, which
/// keeps the event log files mapped.
fn is_services_process(image: &str) -> bool {
    image
        .trim_matches('\0')
        .trim()
        .eq_ignore_ascii_case("services.exe")
}

/// The lowercased basename of a mapped file whose name ends in `.evt`.
fn log_file_name(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    if !lower.ends_with(".evt") {
        return None;
    }
    let base = lower.rsplit(['\\', '/']).next().unwrap_or(lower.as_str());
    Some(base.to_string())
}

/// The log file name if this VAD maps an `.evt` file.
///
/// Volatility 2's mapped-file filter keeps ranges that are not private and
/// have a control area, then keeps the ones whose file name ends in `.evt`.
fn evt_log_file(vad: &Object) -> Option<String> {
    if vadinfo::private_memory_of(vad) != Some(0) {
        return None;
    }
    vadinfo::control_area(vad)?;
    let name = vadinfo::file_name_of(vad)?;
    log_file_name(&name)
}

/// Read the whole mapped range of one VAD.
///
/// `start_vpn` and `end_vpn` already return byte addresses with the page
/// numbers shifted into place, and the end is inclusive, as the other VAD
/// readers in this port use them.
fn read_vad_range(context: &Arc<Context>, layer: &str, vad: &Object) -> Option<Vec<u8>> {
    let start = vadinfo::start_vpn(vad)?;
    let end = vadinfo::end_vpn(vad)?;
    let length = end.checked_sub(start)?.checked_add(1)?;
    if length == 0 || length > MAX_VAD_BYTES {
        log::debug!("evtlogs: skipping VAD {start:#x}-{end:#x} with length {length:#x}");
        return None;
    }
    let length = usize::try_from(length).ok()?;
    context.layers.read(layer, start, length, true).ok()
}

/// One parsed event record, ready to be emitted or written out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRecord {
    time_written: u32,
    event_id: u16,
    event_type: u16,
    source: String,
    computer_name: String,
    sid: String,
    message: String,
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

/// Index of the first `LfLe` signature at or after `from`.
fn find_signature(buffer: &[u8], from: usize) -> Option<usize> {
    if from >= buffer.len() || buffer.len() - from < SIGNATURE.len() {
        return None;
    }
    buffer[from..]
        .windows(SIGNATURE.len())
        .position(|window| window == SIGNATURE)
        .map(|offset| from + offset)
}

/// Parse every event record candidate in a mapped `.evt` file buffer.
///
/// A signature at offset four belongs to the event log file header and is
/// skipped. Every later signature is a candidate whose record starts four
/// bytes earlier, in the RecordLength field; candidates the record layout
/// rejects are ignored and the search continues one byte past the signature.
#[cfg(test)]
fn parse_evt_buffer(buffer: &[u8], users: &HashMap<String, String>) -> Vec<ParsedRecord> {
    parse_evt_buffer_mode(buffer, users, true)
}

/// Parse every candidate in a buffer, materializing message strings only when
/// a dump will be written.
fn parse_evt_buffer_mode(
    buffer: &[u8],
    users: &HashMap<String, String>,
    messages: bool,
) -> Vec<ParsedRecord> {
    let mut records = Vec::new();
    let mut location = match find_signature(buffer, 0) {
        Some(4) => find_signature(buffer, 5),
        other => other,
    };
    let mut candidates = 0usize;
    while let Some(signature) = location {
        if records.len() >= MAX_RECORDS {
            log::debug!("evtlogs: stopping at {MAX_RECORDS} records in one VAD");
            break;
        }
        if candidates >= MAX_CANDIDATES {
            log::debug!("evtlogs: stopping after {MAX_CANDIDATES} candidates in one VAD");
            break;
        }
        candidates += 1;
        if signature >= 4 {
            if let Some(record) = parse_record(&buffer[signature - 4..], users, messages) {
                records.push(record);
            }
        }
        location = find_signature(buffer, signature + 1);
    }
    records
}

/// Parse one candidate `EVENTLOGRECORD`, whose RecordLength starts at the
/// beginning of `raw`.
fn parse_record(
    raw: &[u8],
    users: &HashMap<String, String>,
    messages: bool,
) -> Option<ParsedRecord> {
    if raw.len() < EVENT_RECORD_HEADER || &raw[4..8] != SIGNATURE {
        return None;
    }
    let record_length = read_u32(raw, 0x00) as usize;
    if record_length < EVENT_RECORD_HEADER || record_length > MAX_RECORD_LENGTH {
        return None;
    }
    // A record cut short by the end of the mapped range is parsed as far as
    // the bytes present allow, matching a fixed-length slice in Python.
    let record = &raw[..record_length.min(raw.len())];

    let time_written = read_u32(record, 0x10);
    let event_id = read_u16(record, 0x14);
    let event_type = read_u16(record, 0x18);
    let num_strings = read_u16(record, 0x1a);
    let string_offset = read_u32(record, 0x24);
    let sid_length = read_u32(record, 0x28);
    let sid_offset = read_u32(record, 0x2c);

    if sid_length > MAX_SID_LENGTH {
        return None;
    }

    let names_end = if sid_length == 0 {
        string_offset
    } else {
        sid_offset
    };
    let names_end = usize::try_from(names_end)
        .unwrap_or(usize::MAX)
        .clamp(EVENT_RECORD_HEADER, record.len());
    let names = split_double_nul_limited(&record[EVENT_RECORD_HEADER..names_end], 2);
    let source = names
        .first()
        .map(|part| remove_unprintable(*part))
        .unwrap_or_default();
    let computer_name = names
        .get(1)
        .map(|part| remove_unprintable(*part))
        .unwrap_or_default();

    let sid = sid_field(record, sid_length, sid_offset, users);
    let message = if messages {
        message_field(record, string_offset, num_strings)
    } else {
        String::new()
    };
    Some(ParsedRecord {
        time_written,
        event_id,
        event_type,
        source,
        computer_name,
        sid,
        message,
    })
}

/// Split raw bytes on `\x00\x00` the way Python's `bytes.split` does.
#[cfg(test)]
fn split_double_nul(data: &[u8]) -> Vec<&[u8]> {
    split_double_nul_limited(data, usize::MAX)
}

/// Take at most `limit` pieces from splitting on `\x00\x00`, without
/// scanning or collecting the rest of the buffer.
fn split_double_nul_limited(data: &[u8], limit: usize) -> Vec<&[u8]> {
    if limit == 0 {
        return Vec::new();
    }
    let mut parts = Vec::with_capacity(limit.min(64));
    let mut start = 0;
    let mut index = 0;
    while index + 1 < data.len() {
        if data[index] == 0 && data[index + 1] == 0 {
            parts.push(&data[start..index]);
            index += 2;
            start = index;
            if parts.len() == limit {
                return parts;
            }
        } else {
            index += 1;
        }
    }
    parts.push(&data[start..]);
    parts
}

/// Keep only the bytes Volatility 2 treats as printable.
fn remove_unprintable(data: &[u8]) -> String {
    data.iter()
        .filter(|&&byte| (byte > 31 || byte == 9) && byte <= 126)
        .map(|&byte| byte as char)
        .collect()
}

/// A bounded slice of the record starting at `offset`.
fn slice_field(record: &[u8], offset: u32, length: u32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let length = usize::try_from(length).ok()?;
    let end = start.checked_add(length)?;
    record.get(start..end)
}

fn sid_field(
    record: &[u8],
    sid_length: u32,
    sid_offset: u32,
    users: &HashMap<String, String>,
) -> String {
    if sid_length == 0 {
        return "N/A".to_string();
    }
    let Some(bytes) = slice_field(record, sid_offset, sid_length) else {
        return "N/A".to_string();
    };
    match parse_sid(bytes) {
        Some(sid) => resolve_sid(&sid, users),
        None => "N/A".to_string(),
    }
}

/// Turn the binary form of a SID into its string form.
fn parse_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    if revision != 1 || count > 15 {
        return None;
    }
    let needed = 8 + count * 4;
    if bytes.len() < needed {
        return None;
    }
    // Volatility 2 reads the authority from the last byte of the six byte
    // big-endian authority field.
    let authority = bytes[7];
    let mut sid = format!("S-{revision}-{authority}");
    for index in 0..count {
        let start = 8 + index * 4;
        let subauthority = u32::from_le_bytes([
            bytes[start],
            bytes[start + 1],
            bytes[start + 2],
            bytes[start + 3],
        ]);
        sid.push_str(&format!("-{subauthority}"));
    }
    Some(sid)
}

/// Append the name of a SID, trying the fixed sources in Volatility 2's order.
fn resolve_sid(sid: &str, users: &HashMap<String, String>) -> String {
    let suffix = if let Some(name) = sid_data::well_known(sid) {
        format!(" ({name})")
    } else if let Some(name) = sid_data::by_pattern(sid) {
        format!(" ({name})")
    } else if let Some(name) = sid_data::service(sid) {
        format!(" (Service: {name})")
    } else if let Some(name) = users.get(sid) {
        format!(" (User: {name})")
    } else {
        String::new()
    };
    format!("{sid}{suffix}")
}

/// The printable message strings of a record, for the text dump.
fn message_field(record: &[u8], string_offset: u32, num_strings: u16) -> String {
    if num_strings == 0 {
        return "N/A".to_string();
    }
    let start = usize::try_from(string_offset)
        .unwrap_or(usize::MAX)
        .min(record.len());
    let pieces = split_double_nul_limited(&record[start..], num_strings as usize);
    if pieces.is_empty() {
        return "N/A".to_string();
    }
    let strings: Vec<String> = pieces.into_iter().map(remove_unprintable).collect();
    strings.join(";").replace('|', "%7c")
}

/// A Unix time in the UTC form Volatility 2 prints.
fn format_time_written(seconds: i64) -> String {
    match chrono::DateTime::from_timestamp(seconds, 0) {
        Some(when) => when.format("%Y-%m-%d %H:%M:%S UTC+0000").to_string(),
        None => "-".to_string(),
    }
}

/// The name of an event type value.
fn event_type_name(value: u16) -> String {
    match value {
        1 => "Error".to_string(),
        2 => "Warning".to_string(),
        4 => "Info".to_string(),
        8 => "Success".to_string(),
        16 => "Failure".to_string(),
        other => format!("Unknown choice {other}"),
    }
}

/// Where to write dumped `.evt` files, if dumping was asked for.
fn dump_directory(config: &Configuration) -> Result<Option<PathBuf>> {
    let save_evt = config.get_bool("save-evt").unwrap_or(false);
    let dump_dir = config.get_string("dump-dir").filter(|dir| !dir.is_empty());
    match (save_evt, dump_dir) {
        (true, None) => Err(VolatilityError::Other(
            "Please specify a dump directory (--dump-dir)".to_string(),
        )),
        (false, Some(_)) => Err(VolatilityError::Other(
            "Please add --save-evt flag to dump EVT files".to_string(),
        )),
        (true, Some(dir)) => {
            if !Path::new(&dir).is_dir() {
                return Err(VolatilityError::Other(format!("{dir} is not a directory")));
            }
            Ok(Some(PathBuf::from(dir)))
        }
        (false, None) => Ok(None),
    }
}

/// Write the raw mapped `.evt` file and a text listing of its records.
fn write_dump(
    directory: &Path,
    log_file: &str,
    data: &[u8],
    records: &[ParsedRecord],
) -> Result<()> {
    let evt_path = directory.join(log_file);
    std::fs::write(&evt_path, data).map_err(|error| {
        VolatilityError::Other(format!("Could not write {}: {error}", evt_path.display()))
    })?;

    let stem = log_file.strip_suffix(".evt").unwrap_or(log_file);
    let txt_path = directory.join(format!("{stem}.txt"));
    let mut text = String::new();
    for record in records {
        let fields = [
            format_time_written(record.time_written as i64),
            log_file.to_string(),
            record.computer_name.clone(),
            record.sid.clone(),
            record.source.clone(),
            record.event_id.to_string(),
            event_type_name(record.event_type),
            record.message.clone(),
        ];
        text.push_str(&fields.join("|"));
        text.push('\n');
    }
    std::fs::write(&txt_path, text).map_err(|error| {
        VolatilityError::Other(format!("Could not write {}: {error}", txt_path.display()))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    /// Revision 1 SID with the authority in the last byte of the six byte
    /// big-endian field, as Windows stores it.
    fn sid_bytes(authority: u64, subauthorities: &[u32]) -> Vec<u8> {
        let mut bytes = vec![1, subauthorities.len() as u8];
        bytes.extend_from_slice(&authority.to_be_bytes()[2..8]);
        for subauthority in subauthorities {
            bytes.extend_from_slice(&subauthority.to_le_bytes());
        }
        bytes
    }

    fn set_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    struct RecordParts<'a> {
        time_written: u32,
        event_id: u32,
        event_type: u16,
        sid: Option<&'a [u8]>,
        source: &'a str,
        computer: &'a str,
        strings: Vec<&'a str>,
    }

    impl<'a> RecordParts<'a> {
        fn build(&self) -> Vec<u8> {
            let mut names = Vec::new();
            names.extend_from_slice(&utf16(self.source));
            names.extend_from_slice(&[0, 0]);
            names.extend_from_slice(&utf16(self.computer));
            names.extend_from_slice(&[0, 0]);

            let sid = self.sid.unwrap_or(&[]);
            let sid_offset = EVENT_RECORD_HEADER + names.len();
            let string_offset = sid_offset + sid.len();

            let mut strings = Vec::new();
            for string in &self.strings {
                strings.extend_from_slice(&utf16(string));
                strings.extend_from_slice(&[0, 0]);
            }

            let total = EVENT_RECORD_HEADER + names.len() + sid.len() + strings.len();
            let mut record = Vec::with_capacity(total);
            record.resize(EVENT_RECORD_HEADER, 0);
            record.extend_from_slice(&names);
            record.extend_from_slice(sid);
            record.extend_from_slice(&strings);

            record[0x00..0x04].copy_from_slice(&(total as u32).to_le_bytes());
            record[0x04..0x08].copy_from_slice(SIGNATURE);
            record[0x08..0x0c].copy_from_slice(&1u32.to_le_bytes());
            record[0x0c..0x10].copy_from_slice(&self.time_written.to_le_bytes());
            record[0x10..0x14].copy_from_slice(&self.time_written.to_le_bytes());
            record[0x14..0x18].copy_from_slice(&self.event_id.to_le_bytes());
            record[0x18..0x1a].copy_from_slice(&self.event_type.to_le_bytes());
            record[0x1a..0x1c].copy_from_slice(&(self.strings.len() as u16).to_le_bytes());
            record[0x24..0x28].copy_from_slice(&(string_offset as u32).to_le_bytes());
            record[0x28..0x2c].copy_from_slice(&(sid.len() as u32).to_le_bytes());
            record[0x2c..0x30].copy_from_slice(&(sid_offset as u32).to_le_bytes());
            record
        }
    }

    /// A normal record preceded by four bytes so its signature is not at the
    /// offset reserved for the event log file header.
    fn buffer_with(records: &[&[u8]]) -> Vec<u8> {
        let mut buffer = vec![0u8; 4];
        for record in records {
            buffer.extend_from_slice(record);
        }
        buffer
    }

    fn standard_record(sid: Option<&[u8]>) -> Vec<u8> {
        RecordParts {
            time_written: 1_700_000_000,
            event_id: 0x1B58,
            event_type: 4,
            sid,
            source: "Service Control Manager",
            computer: "WORKSTATION",
            strings: vec!["The service started.", "ok"],
        }
        .build()
    }

    #[test]
    fn declares_unified_columns_and_options() {
        let plugin = EvtLogs;
        assert_eq!(plugin.name(), "windows.evtlogs.EvtLogs");
        assert_eq!(
            plugin.description(),
            "Extract Windows Event Logs (XP/2003 only)"
        );
        assert_eq!(plugin.operating_system(), OperatingSystem::Windows);
        let columns: Vec<String> = plugin.columns().into_iter().map(|c| c.name).collect();
        assert_eq!(
            columns,
            vec![
                "TimeWritten",
                "LogFile",
                "ComputerName",
                "SID",
                "Source",
                "EventID",
                "EventType",
            ]
        );
        let requirements = plugin.requirements();
        assert!(requirements.iter().any(|r| r.name == "kernel"));
        let save = requirements.iter().find(|r| r.name == "save-evt").unwrap();
        assert_eq!(save.kind, RequirementKind::Bool);
        assert_eq!(save.default, Some(ConfigValue::Bool(false)));
        assert_eq!(save.description, "Save the raw .evt files also");
        let directory = requirements.iter().find(|r| r.name == "dump-dir").unwrap();
        assert_eq!(directory.kind, RequirementKind::String);
        assert_eq!(
            directory.description,
            "Directory in which to dump executable files"
        );
    }

    #[test]
    fn parses_a_valid_record_into_all_fields() {
        let sid = sid_bytes(5, &[18]);
        let record = standard_record(Some(&sid));
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        let parsed = &records[0];
        assert_eq!(parsed.time_written, 1_700_000_000);
        assert_eq!(
            format_time_written(parsed.time_written as i64),
            "2023-11-14 22:13:20 UTC+0000"
        );
        assert_eq!(parsed.event_id, 0x1B58);
        assert_eq!(parsed.event_id.to_string(), "7000");
        assert_eq!(parsed.event_type, 4);
        assert_eq!(event_type_name(parsed.event_type), "Info");
        assert_eq!(parsed.source, "Service Control Manager");
        assert_eq!(parsed.computer_name, "WORKSTATION");
        assert_eq!(parsed.sid, "S-1-5-18 (Local System)");
        assert_eq!(parsed.message, "The service started.;ok");
    }

    #[test]
    fn no_sid_is_reported_as_not_available() {
        let record = standard_record(None);
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sid, "N/A");
    }

    #[test]
    fn maps_event_types_and_unknown_values() {
        assert_eq!(event_type_name(1), "Error");
        assert_eq!(event_type_name(2), "Warning");
        assert_eq!(event_type_name(4), "Info");
        assert_eq!(event_type_name(8), "Success");
        assert_eq!(event_type_name(16), "Failure");
        assert_eq!(event_type_name(0), "Unknown choice 0");
        assert_eq!(event_type_name(3), "Unknown choice 3");
        assert_eq!(event_type_name(0x8000), "Unknown choice 32768");
    }

    #[test]
    fn event_id_keeps_only_the_low_sixteen_bits() {
        let record = RecordParts {
            time_written: 0,
            event_id: 0x4000_1B58,
            event_type: 4,
            sid: None,
            source: "",
            computer: "",
            strings: Vec::new(),
        }
        .build();
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event_id, 7000);
        assert_eq!(records[0].event_id.to_string(), "7000");
    }

    #[test]
    fn parses_sid_authority_and_subauthorities() {
        let sid = sid_bytes(5, &[21, 1, 2, 3, 500]);
        assert_eq!(parse_sid(&sid).as_deref(), Some("S-1-5-21-1-2-3-500"));
        // Volatility 2 reads only the last byte of the authority field.
        let sid = sid_bytes(0x0102_0304_0506, &[18]);
        assert_eq!(parse_sid(&sid).as_deref(), Some("S-1-6-18"));
    }

    #[test]
    fn resolves_sid_suffixes_in_volatility_order() {
        let empty = HashMap::new();
        assert_eq!(resolve_sid("S-1-5-18", &empty), "S-1-5-18 (Local System)");
        assert_eq!(resolve_sid("S-1-0-0", &empty), "S-1-0-0 (Nobody)");
        assert_eq!(
            resolve_sid("S-1-5-21-1-2-3-500", &empty),
            "S-1-5-21-1-2-3-500 (Administrator)"
        );
        let service = "S-1-5-80-3476726845-1218940557-3240126423-1396283824-3706223860";
        assert_eq!(
            resolve_sid(service, &empty),
            format!("{service} (Service: .NET CLR Data)")
        );
        let user = "S-1-5-21-9-9-9-1000";
        let map = user_map(&[(user, "alice")]);
        assert_eq!(resolve_sid(user, &map), format!("{user} (User: alice)"));
        let unknown = "S-1-5-21-9-9-9-1001";
        assert_eq!(resolve_sid(unknown, &map), unknown);

        // Earlier sources win over the user map.
        let all = user_map(&[
            ("S-1-5-18", "bob"),
            ("S-1-5-21-1-2-3-500", "bob"),
            (service, "bob"),
            (user, "bob"),
        ]);
        assert_eq!(resolve_sid("S-1-5-18", &all), "S-1-5-18 (Local System)");
        assert_eq!(
            resolve_sid("S-1-5-21-1-2-3-500", &all),
            "S-1-5-21-1-2-3-500 (Administrator)"
        );
        assert_eq!(
            resolve_sid(service, &all),
            format!("{service} (Service: .NET CLR Data)")
        );
        assert_eq!(resolve_sid(user, &all), format!("{user} (User: bob)"));
    }

    #[test]
    fn rejects_invalid_sid_blocks() {
        let mut bad_revision = sid_bytes(5, &[18]);
        bad_revision[0] = 2;
        assert_eq!(parse_sid(&bad_revision), None);

        let too_many = sid_bytes(5, &[0; 16]);
        assert_eq!(parse_sid(&too_many), None);

        let mut truncated = sid_bytes(5, &[21, 1, 2]);
        truncated.pop();
        assert_eq!(parse_sid(&truncated), None);

        assert_eq!(parse_sid(&[1, 0, 0, 0]), None);
    }

    #[test]
    fn skips_records_whose_sid_length_is_too_long() {
        let sid = sid_bytes(5, &[18]);
        let mut record = standard_record(Some(&sid));
        set_u32(&mut record, 0x28, 69);
        assert!(parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new()).is_empty());
    }

    #[test]
    fn invalid_sid_bytes_become_not_available() {
        let mut sid = sid_bytes(5, &[18]);
        sid[0] = 9;
        let record = standard_record(Some(&sid));
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sid, "N/A");
    }

    #[test]
    fn keeps_only_volatility_printable_bytes() {
        assert_eq!(remove_unprintable(b"A\x00\x1f\t\x7f\x80\xffZ"), "A\tZ");
        assert_eq!(remove_unprintable(b"hello world~"), "hello world~");
        assert_eq!(remove_unprintable(b"\n\r"), "");
        assert_eq!(remove_unprintable(&[31u8, 32, 126, 127, 128]), " ~");
    }

    #[test]
    fn splits_names_and_allows_missing_ones() {
        let sid = sid_bytes(5, &[18]);
        let record = RecordParts {
            time_written: 1,
            event_id: 1,
            event_type: 4,
            sid: Some(&sid),
            source: "Source A",
            computer: "Host B",
            strings: Vec::new(),
        }
        .build();
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records[0].source, "Source A");
        assert_eq!(records[0].computer_name, "Host B");

        // Source only: the computer name is absent.
        let record = RecordParts {
            time_written: 1,
            event_id: 1,
            event_type: 4,
            sid: Some(&sid),
            source: "OnlySource",
            computer: "",
            strings: Vec::new(),
        }
        .build();
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records[0].source, "OnlySource");
        assert_eq!(records[0].computer_name, "");

        // Neither name present.
        let record = RecordParts {
            time_written: 1,
            event_id: 1,
            event_type: 4,
            sid: None,
            source: "",
            computer: "",
            strings: Vec::new(),
        }
        .build();
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records[0].source, "");
        assert_eq!(records[0].computer_name, "");

        assert_eq!(
            split_double_nul(b"one\x00\x00two\x00\x00three"),
            vec![&b"one"[..], &b"two"[..], &b"three"[..]]
        );
        assert_eq!(
            split_double_nul(b"a\x00\x00\x00\x00b"),
            vec![&b"a"[..], &b""[..], &b"b"[..]]
        );
    }

    #[test]
    fn clamps_names_end_to_the_record_bounds() {
        let sid = sid_bytes(5, &[18]);
        // A SidOffset inside the fixed header leaves no names.
        let mut record = standard_record(Some(&sid));
        set_u32(&mut record, 0x2c, 0x10);
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "");
        assert_eq!(records[0].computer_name, "");
        assert_eq!(records[0].sid, "N/A");

        // A SidOffset past the record clamps to the record end.
        let mut record = standard_record(Some(&sid));
        set_u32(&mut record, 0x2c, 0xFFFF_FFFF);
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "Service Control Manager");
        assert_eq!(records[0].computer_name, "WORKSTATION");
        assert_eq!(records[0].sid, "N/A");
    }

    #[test]
    fn malformed_offsets_do_not_panic() {
        let sid = sid_bytes(5, &[18]);
        let mut record = standard_record(Some(&sid));
        set_u32(&mut record, 0x24, 0xFFFF_FFFF);
        set_u32(&mut record, 0x2c, 0xFFFF_FFFF);
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "Service Control Manager");
        assert_eq!(records[0].computer_name, "WORKSTATION");
        assert_eq!(records[0].sid, "N/A");
        assert_eq!(records[0].message, "");

        // With no SID the string offset sets where the names end.
        let mut record = standard_record(None);
        set_u32(&mut record, 0x24, 0xFFFF_FFFF);
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "Service Control Manager");
        assert_eq!(records[0].computer_name, "WORKSTATION");
        assert_eq!(records[0].message, "");
    }

    #[test]
    fn skips_the_file_header_signature_at_offset_four() {
        let record = standard_record(None);
        let mut buffer = vec![0u8; 0x30];
        buffer[0..4].copy_from_slice(&0x30u32.to_le_bytes());
        buffer[4..8].copy_from_slice(SIGNATURE);
        buffer.extend_from_slice(&record);
        let records = parse_evt_buffer(&buffer, &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "Service Control Manager");

        // A record sitting at offset zero is treated as the file header.
        assert!(parse_evt_buffer(&standard_record(None), &HashMap::new()).is_empty());
    }

    #[test]
    fn finds_overlapping_and_later_candidates() {
        let first = standard_record(Some(&sid_bytes(5, &[18])));
        let second = RecordParts {
            time_written: 1_700_000_100,
            event_id: 0x1B59,
            event_type: 2,
            sid: None,
            source: "Second",
            computer: "Host",
            strings: Vec::new(),
        }
        .build();

        let mut buffer = buffer_with(&[&first]);
        // A false signature with a nonsense length between records.
        buffer.extend_from_slice(&[0x20, 0, 0, 0]);
        buffer.extend_from_slice(SIGNATURE);
        buffer.extend_from_slice(&[0u8; 8]);
        buffer.extend_from_slice(&second);
        let records = parse_evt_buffer(&buffer, &HashMap::new());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].source, "Service Control Manager");
        assert_eq!(records[1].source, "Second");
        assert_eq!(records[1].event_id, 0x1B59);

        // A signature embedded in the first record's data is examined as its
        // own candidate and does not hide the following real record.
        let mut extended = first.clone();
        extended.extend_from_slice(&[0x11, 0, 0, 0]);
        extended.extend_from_slice(SIGNATURE);
        let extended_len = extended.len() as u32;
        set_u32(&mut extended, 0, extended_len);
        let buffer = buffer_with(&[&extended, &second]);
        let records = parse_evt_buffer(&buffer, &HashMap::new());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].time_written, 1_700_000_000);
        assert_eq!(records[1].time_written, 1_700_000_100);
    }

    #[test]
    fn formats_time_written_in_utc() {
        assert_eq!(format_time_written(0), "1970-01-01 00:00:00 UTC+0000");
        assert_eq!(
            format_time_written(1_700_000_000),
            "2023-11-14 22:13:20 UTC+0000"
        );
        assert_eq!(format_time_written(i64::MAX), "-");
        assert_eq!(format_time_written(i64::MIN), "-");
    }

    #[test]
    fn handles_truncated_and_absurd_record_lengths() {
        let record = standard_record(Some(&sid_bytes(5, &[18])));

        // Less than a fixed header after the signature.
        let buffer = buffer_with(&[&record[..20]]);
        assert!(parse_evt_buffer(&buffer, &HashMap::new()).is_empty());

        // RecordLength below the fixed header.
        let mut short = record.clone();
        set_u32(&mut short, 0, 0x37);
        assert!(parse_evt_buffer(&buffer_with(&[&short]), &HashMap::new()).is_empty());

        // RecordLength beyond sane bounds.
        let mut absurd = record.clone();
        set_u32(&mut absurd, 0, 0x4000_0000);
        assert!(parse_evt_buffer(&buffer_with(&[&absurd]), &HashMap::new()).is_empty());

        // RecordLength past the bytes actually captured: parse what is there.
        let mut cut = record.clone();
        cut.truncate(record.len() - 4);
        let records = parse_evt_buffer(&buffer_with(&[&cut]), &HashMap::new());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].source, "Service Control Manager");
    }

    #[test]
    fn parses_records_across_a_page_boundary_and_ignores_trailing_truncation() {
        let first = standard_record(Some(&sid_bytes(5, &[18])));
        let second = RecordParts {
            time_written: 1_700_000_100,
            event_id: 1,
            event_type: 2,
            sid: None,
            source: "Second",
            computer: "Host",
            strings: Vec::new(),
        }
        .build();

        // Start the first record eight bytes before a 4 KiB boundary so it
        // straddles the page.
        let mut buffer = vec![0u8; 4096 - 8];
        buffer.extend_from_slice(&first);
        buffer.extend_from_slice(&second);
        buffer.extend_from_slice(&second[..20]);
        let records = parse_evt_buffer(&buffer, &HashMap::new());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].source, "Service Control Manager");
        assert_eq!(records[1].source, "Second");
    }

    #[test]
    fn formats_dump_messages() {
        let record = RecordParts {
            time_written: 1,
            event_id: 1,
            event_type: 4,
            sid: None,
            source: "Src",
            computer: "Host",
            strings: vec!["first", "second|pipe"],
        }
        .build();
        let records = parse_evt_buffer(&buffer_with(&[&record]), &HashMap::new());
        assert_eq!(records[0].message, "first;second%7cpipe");

        // NumStrings limits how many strings are joined.
        let mut one = record.clone();
        set_u16(&mut one, 0x1a, 1);
        let records = parse_evt_buffer(&buffer_with(&[&one]), &HashMap::new());
        assert_eq!(records[0].message, "first");

        // No strings at all.
        let mut none = record.clone();
        set_u16(&mut none, 0x1a, 0);
        let records = parse_evt_buffer(&buffer_with(&[&none]), &HashMap::new());
        assert_eq!(records[0].message, "N/A");

        // A string offset outside the record leaves nothing to report.
        let mut outside = record.clone();
        set_u32(&mut outside, 0x24, 0xFFFF_FFFF);
        let records = parse_evt_buffer(&buffer_with(&[&outside]), &HashMap::new());
        assert_eq!(records[0].message, "");
    }

    #[test]
    fn lowercases_and_takes_the_basename_of_evt_files() {
        assert_eq!(
            log_file_name("C:\\WINDOWS\\system32\\config\\AppEvent.Evt").as_deref(),
            Some("appevent.evt")
        );
        assert_eq!(
            log_file_name("/var/log/SysEvent.EVT").as_deref(),
            Some("sysevent.evt")
        );
        assert_eq!(log_file_name("System.evt").as_deref(), Some("system.evt"));
        assert_eq!(log_file_name("C:\\Windows\\notepad.exe"), None);
        assert_eq!(log_file_name("evt"), None);
    }

    #[test]
    fn matches_only_services_exe() {
        assert!(is_services_process("services.exe"));
        assert!(is_services_process("SERVICES.EXE\0\0"));
        assert!(!is_services_process("services.exe.bak"));
        assert!(!is_services_process("svchost.exe"));
    }

    #[test]
    fn validates_dump_options() {
        let config = Configuration::new();
        assert!(dump_directory(&config).unwrap().is_none());

        config.set("save-evt", ConfigValue::Bool(true));
        let error = dump_directory(&config).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Please specify a dump directory (--dump-dir)"
        );

        let config = Configuration::new();
        config.set("dump-dir", ConfigValue::Str("/tmp".to_string()));
        let error = dump_directory(&config).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Please add --save-evt flag to dump EVT files"
        );

        let config = Configuration::new();
        config.set("save-evt", ConfigValue::Bool(true));
        config.set(
            "dump-dir",
            ConfigValue::Str("/definitely/not/a/directory".to_string()),
        );
        let error = dump_directory(&config).unwrap_err();
        assert_eq!(
            error.to_string(),
            "/definitely/not/a/directory is not a directory"
        );

        let directory = std::env::temp_dir();
        let config = Configuration::new();
        config.set("save-evt", ConfigValue::Bool(true));
        config.set(
            "dump-dir",
            ConfigValue::Str(directory.to_string_lossy().to_string()),
        );
        assert_eq!(dump_directory(&config).unwrap(), Some(directory));
    }

    #[test]
    fn writes_raw_and_text_dumps() {
        let directory =
            std::env::temp_dir().join(format!("vol-rs-evtlogs-test-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let data = b"raw evt bytes".to_vec();
        let record = ParsedRecord {
            time_written: 0,
            event_id: 7000,
            event_type: 4,
            source: "Src".to_string(),
            computer_name: "Host".to_string(),
            sid: "N/A".to_string(),
            message: "hello;world".to_string(),
        };
        write_dump(&directory, "appevent.evt", &data, &[record]).unwrap();
        assert_eq!(std::fs::read(directory.join("appevent.evt")).unwrap(), data);
        let text = std::fs::read_to_string(directory.join("appevent.txt")).unwrap();
        assert_eq!(
            text,
            "1970-01-01 00:00:00 UTC+0000|appevent.evt|Host|N/A|Src|7000|Info|hello;world\n"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
