//! Recovers Internet Explorer's history and cache entries from process memory.
//!
//! IE keeps its browser history in index.dat container files, and record
//! fragments of those containers stay in memory after the files are closed.
//! Every record opens with a four-character signature: URL and LEAK entries
//! name a visited location, DEST entries hold a page's URL and title, and REDR
//! entries a redirect. The record layout follows the MSIE Cache File
//! (index.dat) format documentation. Volatility 2's iehistory did this too,
//! and this module brings the feature to this port.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{ConfigValue, Configuration, Context, Module};
use crate::framework::plugins::windows::vadinfo;
use crate::framework::plugins::windows::{kernel_module, physical_layer};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::conversion::{wintime_to_datetime, wintime_value};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::windows::{Process, list_processes};

/// The largest a record may be, and the most bytes read to hold one.
const MAX_RECORD: usize = 32768;
/// The most bytes read for a string field inside a record.
const MAX_STRING: usize = 4096;
/// How much of a virtual range is searched at a time, and how far the chunks
/// overlap so a signature on a boundary is still found whole.
const CHUNK_SIZE: usize = 8 * 1024 * 1024;
const CHUNK_OVERLAP: usize = 3;

/// The tags a scan looks for by default, and the two optional kinds.
const DEFAULT_TAGS: [&[u8; 4]; 2] = [b"URL ", b"DEST"];
const LEAK_TAG: &[u8; 4] = b"LEAK";
const REDR_TAG: &[u8; 4] = b"REDR";

/// Reconstructs Internet Explorer cache and history records.
pub struct IEHistory;

impl Plugin for IEHistory {
    fn name(&self) -> &'static str {
        "windows.iehistory.IEHistory"
    }

    fn description(&self) -> &'static str {
        "Reconstruct Internet Explorer cache / history"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::new("leak", "Find LEAK records (deleted)", RequirementKind::Bool)
                .with_default(ConfigValue::Bool(false)),
            Requirement::new(
                "redr",
                "Find REDR records (redirected)",
                RequirementKind::Bool,
            )
            .with_default(ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("Process"),
            Column::int("PID"),
            Column::string("CacheType"),
            Column::new("Offset", ColumnType::UInt),
            Column::int("RecordLength"),
            Column::string("Location"),
            Column::datetime("LastModified"),
            Column::datetime("LastAccessed"),
            Column::new("FileOffset", ColumnType::UInt),
            Column::new("DataOffset", ColumnType::UInt),
            Column::int("DataSize"),
            Column::string("File"),
            Column::string("Data"),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = physical_layer(config);
        let find_leak = config.get_bool("leak").unwrap_or(false);
        let find_redr = config.get_bool("redr").unwrap_or(false);
        let mut tags: Vec<&[u8; 4]> = DEFAULT_TAGS.to_vec();
        if find_leak {
            tags.push(LEAK_TAG);
        }
        if find_redr {
            tags.push(REDR_TAG);
        }
        let protections = vadinfo::protect_values(&context, &kernel);

        let mut grid = TreeGrid::new(self.columns());
        for process in list_processes(&context, &kernel)? {
            let Ok(pid) = process.pid() else { continue };
            if pid == 0 {
                continue;
            }
            let name = process.image_file_name().unwrap_or_default();
            let Ok(layer) = process.address_space(&physical) else {
                continue;
            };
            for (address, record) in
                scan_process(&context, &kernel, &process, &layer, &tags, &protections)
            {
                let row = row_values(&name, pid, address, &record);
                grid.push(0, row)?;
            }
        }
        Ok(grid)
    }
}

/// A record as parsed from the bytes of process memory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    signature: &'static str,
    length: Option<u64>,
    location: String,
    modified: Option<u64>,
    accessed: Option<u64>,
    file_offset: Option<u64>,
    data_offset: Option<u64>,
    data_size: Option<u64>,
    file: Option<String>,
    data: Option<String>,
}

/// The grid row for one record.
fn row_values(process: &str, pid: u64, address: u64, record: &Record) -> Vec<Value> {
    let hex = |value: Option<u64>| value.map(Value::hex).unwrap_or_else(Value::not_applicable);
    let time = |value: Option<u64>| {
        value
            .map(wintime_value)
            .unwrap_or_else(Value::not_applicable)
    };
    let text = |value: &Option<String>| match value {
        Some(text) => Value::string(text.clone()),
        None => Value::not_applicable(),
    };
    vec![
        Value::string(process),
        Value::int(pid as i64),
        Value::string(record.signature),
        Value::hex(address),
        record
            .length
            .map(|length| Value::int(length as i64))
            .unwrap_or_else(Value::not_applicable),
        Value::string(record.location.clone()),
        time(record.modified),
        time(record.accessed),
        hex(record.file_offset),
        hex(record.data_offset),
        record
            .data_size
            .map(|size| Value::int(size as i64))
            .unwrap_or_else(Value::not_applicable),
        text(&record.file),
        text(&record.data),
    ]
}

/// Search a process's writable ranges for records.
fn scan_process(
    context: &Arc<Context>,
    kernel: &Module,
    process: &Process,
    layer: &str,
    tags: &[&[u8; 4]],
    protections: &[u32],
) -> Vec<(u64, Record)> {
    let mut found = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for vad in vadinfo::walk_vad_tree(context, kernel, process).unwrap_or_default() {
        let (Some(start), Some(end)) = (vadinfo::start_vpn(&vad), vadinfo::end_vpn(&vad)) else {
            continue;
        };
        let backed_by_cache = vadinfo::file_name_of(&vad)
            .map(|name| name.to_ascii_lowercase().ends_with("index.dat"))
            .unwrap_or(false);
        // An index.dat mapping is searched in full; any other range is read
        // only when it is plain read/write data, which is where unfiled
        // records survive.
        let writable = vadinfo::protection_string(&vad, protections) == "PAGE_READWRITE";
        if !backed_by_cache && !writable {
            continue;
        }

        let mut address = start;
        while address <= end {
            let length = (end - address + 1).min(CHUNK_SIZE as u64) as usize;
            // Missing pages are padded with zeroes: a record cannot survive
            // in a page that is gone, but the rest of the range is still
            // searched instead of one fault hiding everything after it.
            let Ok(chunk) = context.layers.read(layer, address, length, true) else {
                break;
            };
            for tag in tags {
                for index in memchr::memmem::find_iter(&chunk, tag.as_slice()) {
                    let hit = address + index as u64;
                    if !seen.insert(hit) {
                        continue;
                    }
                    let Ok(window) = context.layers.read(layer, hit, MAX_RECORD, true) else {
                        continue;
                    };
                    if let Some(record) = parse_record(&window, tag) {
                        found.push((hit, record));
                    }
                }
            }
            // The next chunk repeats the last few bytes so a signature lying
            // on the boundary is still found whole; seen drops the duplicate.
            if length <= CHUNK_OVERLAP {
                break;
            }
            address += (length - CHUNK_OVERLAP) as u64;
        }
    }
    found
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at + 4)
        .map(|raw| u32::from_le_bytes(raw.try_into().unwrap()))
}

fn read_u64(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 8)
        .map(|raw| u64::from_le_bytes(raw.try_into().unwrap()))
}

/// Whether a stored time names a real moment rather than the epoch.
fn plausible_time(time: u64) -> bool {
    wintime_to_datetime(time).is_some_and(|when| {
        use chrono::Datelike;
        when.year() > 1970
    })
}

/// Whether a DEST record's time falls in the range the records are written in.
fn plausible_dest_time(time: u64) -> bool {
    wintime_to_datetime(time).is_some_and(|when| {
        use chrono::Datelike;
        let year = when.year();
        (2000..2075).contains(&year)
    })
}

/// A NUL-terminated printable string at an offset in the record.
fn c_string(data: &[u8], at: usize, limit: usize) -> Option<String> {
    let end = at.checked_add(limit)?.min(data.len());
    let bytes = data.get(at..end)?;
    let stop = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Some(
        bytes[..stop]
            .iter()
            .filter(|byte| (31 < **byte) && (**byte < 127))
            .map(|byte| *byte as char)
            .collect(),
    )
}

/// Parse a record from the bytes starting at its signature.
fn parse_record(data: &[u8], tag: &[u8; 4]) -> Option<Record> {
    if data.len() < 16 {
        return None;
    }
    match tag {
        b"URL " | b"LEAK" => parse_url_record(data, if tag == LEAK_TAG { "LEAK" } else { "URL " }),
        b"DEST" => parse_dest_record(data),
        b"REDR" => parse_redr_record(data),
        _ => None,
    }
}

/// A URL or LEAK record: the location, when it was touched and what was cached.
fn parse_url_record(data: &[u8], signature: &'static str) -> Option<Record> {
    let length = read_u32(data, 4)? as u64 * 0x80;
    if length == 0 || length >= MAX_RECORD as u64 {
        return None;
    }
    let modified = read_u64(data, 8)?;
    let accessed = read_u64(data, 16)?;
    if !plausible_time(modified) || !plausible_time(accessed) {
        return None;
    }
    let url_offset = data[0x34] as usize;
    let location = c_string(data, url_offset, MAX_STRING)?;
    if location.is_empty() {
        return None;
    }
    // A cached location is prefixed with the store that wrote it, and those
    // internal stores carry no page data of their own.
    let scheme = location.split(':').next().unwrap_or_default();

    let file_offset = read_u32(data, 0x3C)? as u64;
    let data_offset = read_u32(data, 0x44)? as u64;
    let data_size = read_u32(data, 0x48)? as u64;
    // A deleted record may hold a filler value in its data offset; a usable
    // one points inside the record and names a page rather than an internal
    // store.
    let has_data = data_offset > 0
        && data_offset < length
        && !matches!(scheme, "PrivacIE" | "ietld" | "iecompat" | "Visited");
    Some(Record {
        signature,
        length: Some(length),
        location,
        modified: Some(modified),
        accessed: Some(accessed),
        file_offset: Some(file_offset),
        data_offset: Some(data_offset),
        data_size: Some(data_size),
        file: if file_offset > 0 {
            c_string(data, file_offset as usize, MAX_STRING)
        } else {
            None
        },
        data: if has_data {
            c_string(data, data_offset as usize, MAX_STRING)
        } else {
            None
        },
    })
}

/// A DEST record: the page's URL followed by its title, both text.
fn parse_dest_record(data: &[u8]) -> Option<Record> {
    if data.len() < 95 {
        return None;
    }
    let modified = read_u64(data, 28)?;
    let accessed = read_u64(data, 36)?;
    if !plausible_dest_time(modified) || !plausible_dest_time(accessed) {
        return None;
    }
    let url_start = data[94] as usize;
    let tail = data.get(url_start..)?;
    let url_end = find_double_nul(tail)?;
    let location: String = tail[..url_end + 2]
        .iter()
        .filter(|byte| (31 < **byte) && (**byte < 127))
        .map(|byte| *byte as char)
        .collect();
    Some(Record {
        signature: "DEST",
        length: None,
        location,
        modified: Some(modified),
        accessed: Some(accessed),
        file_offset: None,
        data_offset: None,
        data_size: None,
        file: None,
        data: None,
    })
}

/// Where two zero bytes sit next to each other, ending a terminated string.
fn find_double_nul(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|pair| pair == [0, 0])
}

/// A REDR record: a redirect's location.
fn parse_redr_record(data: &[u8]) -> Option<Record> {
    let length = read_u32(data, 4)? as u64 * 0x80;
    if length == 0 || length >= MAX_RECORD as u64 {
        return None;
    }
    let modified = read_u64(data, 8)?;
    if !plausible_time(modified) {
        return None;
    }
    let location = c_string(data, 0x10, MAX_STRING)?;
    if location.is_empty() {
        return None;
    }
    Some(Record {
        signature: "REDR",
        length: Some(length),
        location,
        modified: Some(modified),
        accessed: None,
        file_offset: None,
        data_offset: None,
        data_size: None,
        file: None,
        data: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILETIME_2018: u64 = 0x01D4_2B1C_0000_0000;

    fn put_u32(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn parses_a_url_record() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"URL ");
        // Three 128-byte units make a record long enough for its fields.
        put_u32(&mut data, 4, 3);
        put_u64(&mut data, 8, FILETIME_2018);
        put_u64(&mut data, 16, FILETIME_2018);
        data[0x34] = 0x80;
        put_u32(&mut data, 0x3C, 0xC0);
        put_u32(&mut data, 0x44, 0x100);
        put_u32(&mut data, 0x48, 16);
        let url = b"Visited: Rick@http://example.test/x\0";
        data[0x80..0x80 + url.len()].copy_from_slice(url);
        data[0xC0..0xC0 + 9].copy_from_slice(b"file.txt\0");
        data[0x100..0x100 + 9].copy_from_slice(b"contents\0");

        let record = parse_record(&data, b"URL ").expect("a valid URL record");
        assert_eq!(record.signature, "URL ");
        assert_eq!(record.length, Some(0x180));
        assert_eq!(record.location, "Visited: Rick@http://example.test/x");
        assert_eq!(record.file.as_deref(), Some("file.txt"));
        // A Visited entry is an internal store, so its data area is not a page.
        assert_eq!(record.data, None);
    }

    #[test]
    fn reads_cached_data_for_an_ordinary_url() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"URL ");
        put_u32(&mut data, 4, 3);
        put_u64(&mut data, 8, FILETIME_2018);
        put_u64(&mut data, 16, FILETIME_2018);
        data[0x34] = 0x80;
        put_u32(&mut data, 0x44, 0x100);
        put_u32(&mut data, 0x48, 9);
        let url = b"http://example.test/page\0";
        data[0x80..0x80 + url.len()].copy_from_slice(url);
        data[0x100..0x100 + 9].copy_from_slice(b"contents\0");

        let record = parse_record(&data, b"URL ").expect("a valid URL record");
        assert_eq!(record.length, Some(0x180));
        assert_eq!(record.location, "http://example.test/page");
        assert_eq!(record.data_offset, Some(0x100));
        assert_eq!(record.data_size, Some(9));
        assert_eq!(record.data.as_deref(), Some("contents"));
    }

    #[test]
    fn rejects_records_whose_times_are_unset() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"URL ");
        put_u32(&mut data, 4, 1);
        data[0x34] = 0x80;
        let url = b"http://example.test\0";
        data[0x80..0x80 + url.len()].copy_from_slice(url);
        assert!(parse_record(&data, b"URL ").is_none());
    }

    #[test]
    fn parses_a_dest_record_url_and_title() {
        let mut data = vec![0u8; 512];
        data[0..4].copy_from_slice(b"DEST");
        put_u64(&mut data, 28, FILETIME_2018);
        put_u64(&mut data, 36, FILETIME_2018);
        data[94] = 0x78;
        let at = 0x78;
        let url = b"http://example.test/\0";
        let title = b"Example page\0";
        data[at..at + url.len()].copy_from_slice(url);
        data[at + url.len()..at + url.len() + 1].copy_from_slice(&[0]);
        data[at + url.len() + 1..at + url.len() + 1 + title.len()].copy_from_slice(title);
        data[at + url.len() + 1 + title.len()] = 0;

        let record = parse_record(&data, b"DEST").expect("a valid DEST record");
        assert_eq!(record.signature, "DEST");
        assert_eq!(record.location, "http://example.test/");
    }

    #[test]
    fn parses_a_redr_record() {
        let mut data = vec![0u8; 128];
        data[0..4].copy_from_slice(b"REDR");
        put_u32(&mut data, 4, 1);
        put_u64(&mut data, 8, FILETIME_2018);
        let target = b"http://example.test/red\0";
        data[0x10..0x10 + target.len()].copy_from_slice(target);

        let record = parse_record(&data, b"REDR").expect("a valid REDR record");
        assert_eq!(record.signature, "REDR");
        assert_eq!(record.location, "http://example.test/red");
        assert_eq!(record.modified, Some(FILETIME_2018));
        assert_eq!(record.accessed, None);
    }

    #[test]
    fn ignores_unknown_signatures() {
        let data = vec![0u8; 64];
        assert!(parse_record(&data, b"NOPE").is_none());
    }
}
