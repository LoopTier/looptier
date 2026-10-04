//! The `file` commands: browse the files of a Point.
//!
//! A remote argument takes the colon rule of
//! [`lptr::defaults::split_remote`]. The Service opens one `files`
//! stream per command. `file ls` reads the listing in parts and sorts it
//! here, with the folders first. `file stat` reads one answer.

use std::cmp::Ordering;
use std::path::Path;

use lptr_cap_files::fs::parse_time;
use lptr_ipc::{
    CMD_FILE_LS, CMD_FILE_STAT, FileEntry, FileLsParams, FileLsResult, FileLsUpdate,
    FileStatParams, FileStatResult,
};

use lptr::client::{self, ClientError, StreamEnd};
use lptr::i18n::Catalog;
use lptr::output::{print_line, print_lines};
use lptr::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};

/// The sort keys of `file ls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum SortKey {
    /// The name, without regard to case.
    #[default]
    Name,
    /// The modification time, oldest first.
    Modified,
    /// The size, smallest first.
    Size,
    /// The kind: folder, file, link, other.
    Kind,
}

/// The options of one `file ls` command.
#[derive(Debug, Clone)]
pub struct LsArgs {
    /// The Point: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The path on the Point.
    pub path: String,
    /// The sort key.
    pub sort: SortKey,
    /// Whether the order inside each group is reversed.
    pub reverse: bool,
    /// Whether the hidden entries show.
    pub all: bool,
    /// Whether the output is one JSON document.
    pub json: bool,
}

/// Run `file ls` and print the listing.
pub async fn run_ls(cat: &Catalog, data_dir: &Path, args: LsArgs) -> Result<(), ClientError> {
    let params = lptr_ipc::encode_body(&FileLsParams {
        point: args.point.clone(),
        path: args.path.clone(),
        all: args.all,
        network: args.network.clone(),
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let mut entries = Vec::new();
    let end = client::call_stream(
        data_dir,
        CMD_FILE_LS,
        &params,
        |body| {
            let update: FileLsUpdate = lptr_ipc::decode_body(body)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            entries.extend(update.entries);
            Ok(())
        },
        None,
    )
    .await?;
    let StreamEnd::Final(Some(body)) = end else {
        return Err(ClientError::Protocol(
            "the listing has no final".to_string(),
        ));
    };
    let result: FileLsResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    sort_entries(&mut entries, args.sort, args.reverse);
    if args.json {
        print_line(ls_json(&result, &entries));
    } else {
        // The table goes out line by line. A reader that leaves early
        // ends the output quietly.
        print_lines(ls_table(cat, &entries, args.all));
    }
    Ok(())
}

/// Run `file stat` and print the answer.
pub async fn run_stat(
    cat: &Catalog,
    data_dir: &Path,
    point: String,
    network: Option<String>,
    path: String,
    json: bool,
) -> Result<(), ClientError> {
    let params = lptr_ipc::encode_body(&FileStatParams {
        point,
        path,
        network,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let body = client::call_with_params(data_dir, CMD_FILE_STAT, &params)
        .await?
        .ok_or_else(|| ClientError::Protocol("the stat has no result".to_string()))?;
    let result: FileStatResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    if json {
        print_line(stat_json(&result));
    } else {
        print_lines(stat_lines(cat, &result));
    }
    Ok(())
}

/// The group of an entry: the folders come before every other kind.
fn group(entry: &FileEntry) -> u8 {
    u8::from(entry.kind != "folder")
}

/// The place of a kind in the `kind` order.
fn kind_rank(kind: &str) -> u8 {
    match kind {
        "folder" => 0,
        "file" => 1,
        "link" => 2,
        _ => 3,
    }
}

/// The modification time of an entry as seconds and nanoseconds.
///
/// A time that does not parse sorts first.
fn modified(entry: &FileEntry) -> (i64, u32) {
    parse_time(&entry.mtime).unwrap_or((i64::MIN, 0))
}

/// Compare two names without regard to case, then by their bytes.
fn compare_names(a: &[u8], b: &[u8]) -> Ordering {
    let fold = |name: &[u8]| String::from_utf8_lossy(name).to_lowercase();
    fold(a).cmp(&fold(b)).then_with(|| a.cmp(b))
}

/// Sort the entries of a listing.
///
/// The folders come first in every order. Inside each group the key
/// orders the entries, and `reverse` flips that order. Two entries with
/// the same key order by name, in the same direction.
pub fn sort_entries(entries: &mut [FileEntry], key: SortKey, reverse: bool) {
    entries.sort_by(|a, b| {
        let by_key = match key {
            SortKey::Name => Ordering::Equal,
            SortKey::Modified => modified(a).cmp(&modified(b)),
            SortKey::Size => a.size.cmp(&b.size),
            SortKey::Kind => kind_rank(&a.kind).cmp(&kind_rank(&b.kind)),
        };
        let inside = by_key.then_with(|| compare_names(&a.name, &b.name));
        let inside = if reverse { inside.reverse() } else { inside };
        group(a).cmp(&group(b)).then(inside)
    });
}

/// The visible form of a name.
///
/// A byte that is no UTF-8 takes an escape. The rest takes the escapes
/// of [`visible_one_line`].
pub fn visible_bytes(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(&visible_one_line(chunk.valid()));
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

/// The word of a kind in the catalog.
fn kind_word(cat: &Catalog, kind: &str) -> String {
    match kind {
        "folder" => cat.get("kind-folder"),
        "file" => cat.get("kind-file"),
        "link" => cat.get("kind-link"),
        "other" => cat.get("kind-other"),
        unknown => visible_one_line(unknown),
    }
}

/// The name cell of an entry. A link adds an arrow and its target.
fn name_cell(entry: &FileEntry) -> String {
    match &entry.target {
        Some(target) => format!(
            "{} -> {}",
            visible_bytes(&entry.name),
            visible_bytes(target)
        ),
        None => visible_bytes(&entry.name),
    }
}

/// The modification time of an entry in the local time of this Point.
fn local_time_cell(mtime: &str) -> String {
    match parse_time(mtime) {
        Some((secs, _)) => local_time_text(secs),
        None => visible_one_line(mtime),
    }
}

/// Format seconds since 1970 as `YYYY-MM-DD HH:MM` in the local time.
///
/// The zone is the zone of this process: `TZ`, else the zone of the
/// system. A time that the system cannot convert prints in UTC.
pub fn local_time_text(secs: i64) -> String {
    let Some(time) = libc::time_t::try_from(secs).ok() else {
        return lptr_cap_files::fs::format_time(secs, 0);
    };
    // SAFETY: `tm` is plain data, and all zeros is a valid value of it.
    let mut fields: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers point to live values of this frame for the
    // whole call. `localtime_r` writes only to `fields`, and it keeps
    // no pointer after it returns. It is the thread-safe form.
    let converted = unsafe { libc::localtime_r(&time, &mut fields) };
    if converted.is_null() {
        return lptr_cap_files::fs::format_time(secs, 0);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        i64::from(fields.tm_year) + 1900,
        fields.tm_mon + 1,
        fields.tm_mday,
        fields.tm_hour,
        fields.tm_min
    )
}

/// The number of columns of the listing table.
const LS_COLUMNS: usize = 4;

/// Build the lines of the table of a listing.
///
/// The columns are NAME, KIND, SIZE, and MODIFIED. Without `all` an
/// entry whose name starts with `.` stays out. An empty listing gives
/// no line.
fn ls_table(cat: &Catalog, entries: &[FileEntry], all: bool) -> Vec<String> {
    let rows: Vec<[String; LS_COLUMNS]> = entries
        .iter()
        .filter(|entry| all || !entry.hidden)
        .map(|entry| {
            [
                name_cell(entry),
                kind_word(cat, &entry.kind),
                entry.size.to_string(),
                local_time_cell(&entry.mtime),
            ]
        })
        .collect();
    if rows.is_empty() {
        return Vec::new();
    }
    let header: [String; LS_COLUMNS] = [
        cat.get("header-peer-name"),
        cat.get("header-kind"),
        cat.get("header-size"),
        cat.get("header-modified"),
    ];
    let mut widths = header.each_ref().map(|cell| width_of(cell));
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(width_of(cell));
        }
    }
    let mut table = Vec::with_capacity(rows.len() + 1);
    for row in std::iter::once(&header).chain(rows.iter()) {
        let mut line = String::new();
        for (index, (cell, width)) in row.iter().zip(widths).enumerate() {
            if index + 1 == LS_COLUMNS {
                line.push_str(cell);
            } else {
                line.push_str(&pad_to(cell, width + COLUMN_GAP));
            }
        }
        table.push(line.trim_end().to_string());
    }
    table
}

/// Add a byte string to a JSON object under a key.
///
/// A UTF-8 value is a JSON string. Every other value is the visible
/// form under the key and the bytes under `<key>_bytes`.
fn put_bytes(object: &mut serde_json::Map<String, serde_json::Value>, key: &str, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            object.insert(key.to_string(), serde_json::Value::from(text));
        }
        Err(_) => {
            object.insert(
                key.to_string(),
                serde_json::Value::from(visible_bytes(bytes)),
            );
            object.insert(
                format!("{key}_bytes"),
                serde_json::Value::from(bytes.to_vec()),
            );
        }
    }
}

/// The JSON value of one entry.
fn entry_json(entry: &FileEntry) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "name", &entry.name);
    object.insert("kind".into(), entry.kind.clone().into());
    object.insert("size".into(), entry.size.into());
    object.insert("mtime".into(), entry.mtime.clone().into());
    object.insert("mode".into(), entry.mode.into());
    object.insert("hidden".into(), entry.hidden.into());
    if let Some(target) = &entry.target {
        put_bytes(&mut object, "target", target);
    }
    serde_json::Value::Object(object)
}

/// The JSON document of a listing.
///
/// The document holds every entry with its `hidden` flag, in the order
/// of the table. The time is RFC 3339 in UTC.
fn ls_json(result: &FileLsResult, entries: &[FileEntry]) -> String {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "path", &result.path);
    object.insert(
        "entries".into(),
        serde_json::Value::Array(entries.iter().map(entry_json).collect()),
    );
    serde_json::to_string_pretty(&serde_json::Value::Object(object)).unwrap_or_default()
}

/// The lines of a stat answer.
fn stat_lines(cat: &Catalog, result: &FileStatResult) -> Vec<String> {
    let field = |key: &str, value: String| format!("{}:  {value}", cat.get(key));
    let mut lines = vec![
        field("label-path", visible_bytes(&result.path)),
        field("label-kind", kind_word(cat, &result.kind)),
        field("label-size", result.size.to_string()),
        field("label-mode", format!("{:04o}", result.mode)),
        field("label-modified", local_time_cell(&result.mtime)),
    ];
    if let Some(target) = &result.target {
        lines.push(field("label-target", visible_bytes(target)));
    }
    if let Some(children) = result.children {
        lines.push(field("label-children", children.to_string()));
    }
    lines
}

/// The JSON document of a stat answer.
fn stat_json(result: &FileStatResult) -> String {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "path", &result.path);
    object.insert("kind".into(), result.kind.clone().into());
    object.insert("size".into(), result.size.into());
    object.insert("mtime".into(), result.mtime.clone().into());
    object.insert("mode".into(), result.mode.into());
    object.insert("hidden".into(), result.hidden.into());
    if let Some(target) = &result.target {
        put_bytes(&mut object, "target", target);
    }
    if let Some(children) = result.children {
        object.insert("children".into(), children.into());
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(object)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry for the cases.
    fn entry(name: &str, kind: &str, size: u64, mtime: &str) -> FileEntry {
        FileEntry {
            name: name.as_bytes().to_vec(),
            kind: kind.to_string(),
            size,
            mtime: mtime.to_string(),
            mode: 0o644,
            hidden: name.starts_with('.'),
            target: None,
        }
    }

    /// The names of a sorted list.
    fn names(entries: &[FileEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| String::from_utf8_lossy(&entry.name).into_owned())
            .collect()
    }

    /// The folders come first in every order. The key orders each group,
    /// and the reverse flips the order inside each group.
    ///
    /// Falsification: sort by the key alone, without the group. A file
    /// then comes before a folder, and the test goes RED.
    #[test]
    fn sort_keeps_folders_first() {
        let list = vec![
            entry("b.txt", "file", 30, "2026-01-02T00:00:00Z"),
            entry("Zdir", "folder", 4096, "2026-01-01T00:00:00Z"),
            entry("a.txt", "file", 10, "2026-01-03T00:00:00Z"),
            entry("l", "link", 5, "2026-01-01T00:00:00.5Z"),
            entry("adir", "folder", 4096, "2026-01-05T00:00:00Z"),
            entry("C.txt", "file", 10, "2026-01-01T00:00:00Z"),
        ];
        let sorted = |key, reverse| {
            let mut copy = list.clone();
            sort_entries(&mut copy, key, reverse);
            names(&copy)
        };
        assert_eq!(
            sorted(SortKey::Name, false),
            ["adir", "Zdir", "a.txt", "b.txt", "C.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Name, true),
            ["Zdir", "adir", "l", "C.txt", "b.txt", "a.txt"]
        );
        assert_eq!(
            sorted(SortKey::Size, false),
            ["adir", "Zdir", "l", "a.txt", "C.txt", "b.txt"]
        );
        assert_eq!(
            sorted(SortKey::Size, true),
            ["Zdir", "adir", "b.txt", "C.txt", "a.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Modified, false),
            ["Zdir", "adir", "C.txt", "l", "b.txt", "a.txt"]
        );
        assert_eq!(
            sorted(SortKey::Kind, false),
            ["adir", "Zdir", "a.txt", "b.txt", "C.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Kind, true),
            ["Zdir", "adir", "l", "C.txt", "b.txt", "a.txt"]
        );
    }

    /// A table larger than the pipe buffer goes to a closed pipe line by
    /// line. The write fails with a broken pipe, and nothing panics.
    ///
    /// Falsification: let `write_lines` panic at a failed write, as
    /// `print!` does. The write to the closed pipe then panics, and the
    /// test goes RED.
    #[test]
    fn a_large_table_ends_quietly_on_a_closed_pipe() {
        let cat = Catalog::load(&["en".parse().expect("a locale tag")]);
        let list: Vec<FileEntry> = (0..20_000)
            .map(|index| {
                entry(
                    &format!("{index:05}-{}", "n".repeat(120)),
                    "file",
                    1,
                    "2026-01-02T00:00:00Z",
                )
            })
            .collect();
        let table = ls_table(&cat, &list, false);
        let bytes: usize = table.iter().map(|line| line.len() + 1).sum();
        assert!(bytes > 1_000_000, "the table passes the pipe buffer");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let written = lptr::output::write_lines(&mut writer, table);
        assert_eq!(
            written.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::BrokenPipe)
        );
    }

    /// A byte that is no UTF-8 prints as an escape. A backslash of the
    /// name takes the escape of the visible form.
    ///
    /// Falsification: print the name with a lossy conversion. The byte
    /// 0xff then prints as U+FFFD, and the test goes RED.
    #[test]
    fn names_print_with_escapes() {
        assert_eq!(visible_bytes(b"plain"), "plain");
        assert_eq!(visible_bytes(b"bad\xffname"), "bad\\xffname");
        assert!(visible_bytes(b"a\x1bb").contains('\\'));
    }
}
