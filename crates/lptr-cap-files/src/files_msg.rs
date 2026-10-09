//! The messages of the files stream.
//!
//! A files stream of a linked Session carries these messages. Every
//! message is one CBOR map in one body, and its `type` field names the
//! message. The first message of the Controller is one request. The
//! Target answers it and closes the stream.
//!
//! Every field of a message comes from the peer. The decode checks the
//! size of the body first, and it checks every field bound after it
//! reads the map. The encode runs the same checks, so no message leaves
//! this end over a bound. The order of the messages is the work of the
//! two ends, not of this codec.

use lptr_proto::MAX_FRAME_PAYLOAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The largest body of one message, in bytes.
///
/// One body fills at most one DATA frame of the wire.
pub const MAX_BODY_BYTES: usize = MAX_FRAME_PAYLOAD;

/// The largest path of a request or an answer, in bytes.
///
/// The bound is the `PATH_MAX` of Linux and macOS.
pub const MAX_PATH_BYTES: usize = 4_096;

/// The length of the start of `path` that fits [`MAX_PATH_BYTES`].
///
/// A longer path loses its end. The cut never splits a UTF-8 character:
/// it moves back over the continuation bytes at the cut. A report of a
/// path that passes the bound thus keeps its start and still encodes.
pub(crate) fn path_cut(path: &[u8]) -> usize {
    if path.len() <= MAX_PATH_BYTES {
        return path.len();
    }
    let mut cut = MAX_PATH_BYTES;
    // A UTF-8 character takes at most four bytes, so three steps reach
    // its first byte. A path of other bytes moves back three bytes at most.
    for _ in 0..3 {
        if path[cut] & 0xC0 != 0x80 {
            break;
        }
        cut -= 1;
    }
    cut
}

/// The largest name of one entry, in bytes.
///
/// Linux allows 255 bytes. macOS allows 255 UTF-16 units, which take at
/// most 765 bytes in UTF-8. The bound holds both.
pub const MAX_NAME_BYTES: usize = 1_024;

/// The largest time text, error code, or other label, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;

/// The largest display name of a Controller, in bytes.
///
/// A name holds at most 64 characters, and one character takes at most
/// four bytes in UTF-8.
pub const MAX_CONTROLLER_NAME_BYTES: usize = 256;

/// The largest data of one chunk, in bytes.
///
/// One body of [`MAX_BODY_BYTES`] holds the chunk and the map around it.
pub const MAX_CHUNK_BYTES: usize = 65_000;

/// The length of a SHA-256 hash, in bytes.
pub const SHA256_BYTES: usize = 32;

/// The CBOR recursion limit of one message.
///
/// The deepest message holds a map in a list in a map. The limit leaves
/// room for that and bounds the work of a malformed body.
const CBOR_RECURSION_LIMIT: usize = 8;

/// A path or a name as the file system holds it.
///
/// A file system name is a byte string. A name that is valid UTF-8
/// travels as a CBOR text string. Every other name travels as a CBOR
/// byte string, so no byte changes on the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireBytes(pub Vec<u8>);

impl WireBytes {
    /// The bytes of the value.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The length of the value in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the value holds no byte.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for WireBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&str> for WireBytes {
    fn from(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }
}

impl Serialize for WireBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(text) => serializer.serialize_str(text),
            Err(_) => serializer.serialize_bytes(&self.0),
        }
    }
}

impl<'de> Deserialize<'de> for WireBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(WireBytesVisitor)
    }
}

/// The visitor of [`WireBytes`]: a text string or a byte string.
struct WireBytesVisitor;

impl serde::de::Visitor<'_> for WireBytesVisitor {
    type Value = WireBytes;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a text string or a byte string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<WireBytes, E> {
        Ok(WireBytes(value.as_bytes().to_vec()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<WireBytes, E> {
        Ok(WireBytes(value.into_bytes()))
    }

    fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<WireBytes, E> {
        Ok(WireBytes(value.to_vec()))
    }

    fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<WireBytes, E> {
        Ok(WireBytes(value))
    }
}

/// The kind of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A folder.
    Folder,
    /// A regular file.
    File,
    /// A symbolic link. The Target never follows it.
    Link,
    /// A FIFO, a device node, or a socket.
    Other,
}

impl EntryKind {
    /// The wire word of the kind.
    pub fn as_word(self) -> &'static str {
        match self {
            EntryKind::Folder => "folder",
            EntryKind::File => "file",
            EntryKind::Link => "link",
            EntryKind::Other => "other",
        }
    }
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The name of the entry in its folder.
    pub name: WireBytes,
    /// The kind of the entry.
    pub kind: EntryKind,
    /// The size in bytes. A link gives the length of its target text.
    pub size: u64,
    /// The modification time: RFC 3339, UTC, nanoseconds when known.
    pub mtime: String,
    /// The Unix mode bits: the permissions and the three special bits.
    pub mode: u32,
    /// Whether the name starts with `.`.
    pub hidden: bool,
    /// The target text of a link. Absent for every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WireBytes>,
}

impl Entry {
    /// Check every bound of the entry.
    fn check(&self) -> Result<(), FilesMsgError> {
        bound("name", self.name.len(), MAX_NAME_BYTES)?;
        bound("mtime", self.mtime.len(), MAX_LABEL_BYTES)?;
        if let Some(target) = &self.target {
            bound("target", target.len(), MAX_PATH_BYTES)?;
        }
        Ok(())
    }
}

/// The identity of the Controller of one request.
///
/// The Target Service fills it from the authenticated peer of the
/// Session, as for a terminal request. A value that the Controller sent
/// never reaches the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerInfo {
    /// The full Device ID.
    pub id: String,
    /// The short Device ID.
    pub short_id: String,
    /// The display name that the record of the Controller holds.
    pub name: String,
}

impl ControllerInfo {
    /// Check every bound of the identity.
    fn check(&self) -> Result<(), FilesMsgError> {
        bound("controller.id", self.id.len(), MAX_LABEL_BYTES)?;
        bound("controller.short_id", self.short_id.len(), MAX_LABEL_BYTES)?;
        bound(
            "controller.name",
            self.name.len(),
            MAX_CONTROLLER_NAME_BYTES,
        )
    }
}

/// Check the identity of a request, when it holds one.
fn check_controller(controller: &Option<ControllerInfo>) -> Result<(), FilesMsgError> {
    controller.as_ref().map_or(Ok(()), ControllerInfo::check)
}

/// One message of the files stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FilesMsg {
    /// The request to list one folder.
    ///
    /// The Target sends every entry with its `hidden` flag. The
    /// Controller filters the hidden entries.
    DirList {
        /// The path of the folder, as the person wrote it.
        path: String,
        /// Whether the person asked for the hidden entries.
        all: bool,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The request to describe one path.
    Stat {
        /// The path, as the person wrote it.
        path: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The request to read one file.
    Read {
        /// The path of the file, as the person wrote it.
        path: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The first answer to a read: the file as the Target opened it.
    ///
    /// The receiver trusts the end of the stream, not this size.
    ReadBegin {
        /// The size of the file at the open, in bytes.
        size: u64,
        /// The modification time: RFC 3339, UTC, nanoseconds when known.
        mtime: String,
        /// The Unix mode bits.
        mode: u32,
    },
    /// One part of the bytes of a file.
    Chunk {
        /// The bytes, at most [`MAX_CHUNK_BYTES`].
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The end of a read.
    ReadEnd {
        /// The number of bytes that the Target sent.
        size: u64,
        /// The SHA-256 of the bytes that the Target read.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The request to write one file.
    ///
    /// The Controller sends the chunks and the end after `write_ready`.
    Write {
        /// The path of the file, or of its folder, as the person wrote it.
        path: String,
        /// The base name of the source. An existing folder at `path`
        /// takes the file under this name.
        #[serde(default)]
        name: WireBytes,
        /// Whether an existing file is replaced.
        overwrite: bool,
        /// The size of the source, when the Controller knows it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        /// The Unix mode bits of the source.
        mode: u32,
        /// The modification time of the source: RFC 3339, UTC.
        mtime: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The Target holds its temporary file and waits for the chunks.
    WriteReady {},
    /// The end of the chunks of a write.
    WriteEnd {
        /// The SHA-256 of every byte that the Controller sent.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The last answer to a write: the file has its final name.
    Written {
        /// The absolute path of the file on the Target.
        path: WireBytes,
        /// The number of bytes that the Target wrote.
        size: u64,
        /// The SHA-256 of the bytes that the Target wrote.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// The first part of a listing.
    DirEntries {
        /// The absolute path of the folder on the Target.
        path: WireBytes,
        /// The entries of this part.
        entries: Vec<Entry>,
        /// Whether a [`FilesMsg::DirEntriesMore`] follows.
        more: bool,
    },
    /// A later part of a listing.
    DirEntriesMore {
        /// The entries of this part.
        entries: Vec<Entry>,
        /// Whether another part follows.
        more: bool,
    },
    /// The answer to a stat request.
    StatInfo {
        /// The absolute path on the Target.
        path: WireBytes,
        /// The kind of the path.
        kind: EntryKind,
        /// The size in bytes.
        size: u64,
        /// The modification time: RFC 3339, UTC, nanoseconds when known.
        mtime: String,
        /// The Unix mode bits.
        mode: u32,
        /// Whether the last name of the path starts with `.`.
        hidden: bool,
        /// The target text of a link.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WireBytes>,
        /// The number of direct children of a folder.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        children: Option<u64>,
    },
    /// The request to read a folder tree.
    ///
    /// The Target walks the tree and sends the entries, folders before
    /// their content. It never follows a link.
    TreeRead {
        /// The path of the folder, as the person wrote it.
        path: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// One entry of a tree.
    ///
    /// The first entry of a tree is the root folder, with an empty
    /// `rel`. The entries then follow a depth-first walk: the content of
    /// a folder follows its entry. The chunks of a file and its
    /// [`FilesMsg::FileEnd`] follow the entry of the file.
    #[serde(rename = "entry")]
    TreeEntry {
        /// The path of the entry, relative to the root, with `/` between
        /// the names.
        rel: WireBytes,
        /// The kind of the entry.
        kind: EntryKind,
        /// The size in bytes at the walk.
        size: u64,
        /// The Unix mode bits.
        mode: u32,
        /// The modification time: RFC 3339, UTC, nanoseconds when known.
        mtime: String,
        /// The target text of a link. Absent for every other kind.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WireBytes>,
    },
    /// The end of the bytes of one file of a tree.
    FileEnd {
        /// The path of the file, relative to the root.
        rel: WireBytes,
        /// The SHA-256 of the bytes of the file.
        #[serde(with = "serde_bytes")]
        sha256: Vec<u8>,
    },
    /// One entry that a tree walk skipped, with the reason.
    ///
    /// The walk sends each skipped entry when it meets it, so no list
    /// grows with the tree.
    Skipped {
        /// The path of the entry, relative to the root of the tree.
        rel: WireBytes,
        /// The error code that names the reason.
        reason: String,
    },
    /// The end of a tree read.
    TreeEnd {
        /// The number of files that the Target sent.
        files: u64,
        /// The number of entries that the Target skipped.
        skipped: u64,
    },
    /// The request to write a folder tree.
    ///
    /// The Controller then sends the entries, the chunks, the file ends,
    /// and [`FilesMsg::TreeDone`]. The Target answers each entry.
    TreeWrite {
        /// The path of the destination, as the person wrote it.
        path: String,
        /// The base name of the source folder. An existing folder at
        /// `path` takes the tree under this name.
        #[serde(default)]
        name: WireBytes,
        /// Whether an existing file or link is replaced.
        overwrite: bool,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The end of the entries of a tree write.
    TreeDone {},
    /// The answer of the Target to one entry of a tree write.
    EntryResult {
        /// The path of the entry, relative to the root.
        rel: WireBytes,
        /// `written`, `skipped`, or `rejected`.
        status: String,
        /// The error code of a skipped or rejected entry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The last answer to a tree write.
    TreeWritten {
        /// The number of written files.
        files: u64,
        /// The number of skipped entries.
        skipped: u64,
        /// The number of rejected entries.
        rejected: u64,
    },
    /// The request to make one folder.
    Mkdir {
        /// The path of the folder, as the person wrote it.
        path: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The request to create an empty file, or to set the time of a
    /// file to now.
    Touch {
        /// The path of the file, as the person wrote it.
        path: String,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The request to rename or move one path.
    Rename {
        /// The path that moves, as the person wrote it.
        from: String,
        /// The new path, as the person wrote it.
        to: String,
        /// Whether an existing `to` is replaced.
        overwrite: bool,
        /// Whether the answer is the plan only.
        dry_run: bool,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The request to remove one path.
    Remove {
        /// The path, as the person wrote it.
        path: String,
        /// Whether a folder goes with its content.
        recursive: bool,
        /// Whether the answer is the plan only.
        dry_run: bool,
        /// The Controller of the request. The Target Service fills it
        /// from the authenticated peer and replaces a received value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller: Option<ControllerInfo>,
    },
    /// The answer to a done `mkdir`, `touch`, or `rename`.
    Done {
        /// The absolute path of a `mkdir` or a `touch`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<WireBytes>,
        /// The absolute old path of a `rename`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<WireBytes>,
        /// The absolute new path of a `rename`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<WireBytes>,
    },
    /// The first answer to a `remove` that is no dry run: the removal
    /// runs.
    ///
    /// The Controller then waits with no fixed limit for
    /// [`FilesMsg::Removed`] or an error. It may send [`FilesMsg::Stop`].
    Removing {},
    /// The request of the Controller to stop a running removal.
    ///
    /// The Target stops before its next entry. A closed stream stops it
    /// the same way.
    Stop {},
    /// The answer to a done `remove`.
    Removed {
        /// The absolute path that went, or the path of a stopped removal.
        path: WireBytes,
        /// The number of paths that went: the folder and its content.
        count: u64,
        /// Whether the removal stopped before its end. The rest of the
        /// tree then stays.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stopped: bool,
    },
    /// The answer to a dry run: the absolute paths that would change.
    Plan {
        /// The paths that fit one body.
        entries: Vec<WireBytes>,
        /// The number of paths that did not fit.
        more: u64,
    },
    /// The error that ends an exchange.
    Error {
        /// The error code.
        code: String,
        /// The absolute path that the error names.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<WireBytes>,
        /// The error number of the system, for `io_error`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
    },
}

impl FilesMsg {
    /// Whether the message is a request of the Controller.
    pub fn is_request(&self) -> bool {
        matches!(
            self,
            FilesMsg::DirList { .. }
                | FilesMsg::Stat { .. }
                | FilesMsg::Read { .. }
                | FilesMsg::Write { .. }
                | FilesMsg::TreeRead { .. }
                | FilesMsg::TreeWrite { .. }
                | FilesMsg::Mkdir { .. }
                | FilesMsg::Touch { .. }
                | FilesMsg::Rename { .. }
                | FilesMsg::Remove { .. }
        )
    }

    /// Set the Controller of a request.
    ///
    /// The Target Service calls this with the authenticated peer of the
    /// Session, before the request runs. A value that the Controller
    /// sent is replaced, also by nothing. The answer is false for a
    /// message that is no request, and the message then stays as it was.
    pub fn set_controller(&mut self, value: Option<ControllerInfo>) -> bool {
        match self {
            FilesMsg::DirList { controller, .. }
            | FilesMsg::Stat { controller, .. }
            | FilesMsg::Read { controller, .. }
            | FilesMsg::Write { controller, .. }
            | FilesMsg::TreeRead { controller, .. }
            | FilesMsg::TreeWrite { controller, .. }
            | FilesMsg::Mkdir { controller, .. }
            | FilesMsg::Touch { controller, .. }
            | FilesMsg::Rename { controller, .. }
            | FilesMsg::Remove { controller, .. } => {
                *controller = value;
                true
            }
            _ => false,
        }
    }

    /// The Controller of a request, when the message holds one.
    pub fn controller(&self) -> Option<&ControllerInfo> {
        match self {
            FilesMsg::DirList { controller, .. }
            | FilesMsg::Stat { controller, .. }
            | FilesMsg::Read { controller, .. }
            | FilesMsg::Write { controller, .. }
            | FilesMsg::TreeRead { controller, .. }
            | FilesMsg::TreeWrite { controller, .. }
            | FilesMsg::Mkdir { controller, .. }
            | FilesMsg::Touch { controller, .. }
            | FilesMsg::Rename { controller, .. }
            | FilesMsg::Remove { controller, .. } => controller.as_ref(),
            _ => None,
        }
    }

    /// The wire word of the message type.
    pub fn kind(&self) -> &'static str {
        match self {
            FilesMsg::DirList { .. } => "dir_list",
            FilesMsg::Stat { .. } => "stat",
            FilesMsg::Read { .. } => "read",
            FilesMsg::ReadBegin { .. } => "read_begin",
            FilesMsg::Chunk { .. } => "chunk",
            FilesMsg::ReadEnd { .. } => "read_end",
            FilesMsg::Write { .. } => "write",
            FilesMsg::WriteReady {} => "write_ready",
            FilesMsg::WriteEnd { .. } => "write_end",
            FilesMsg::Written { .. } => "written",
            FilesMsg::DirEntries { .. } => "dir_entries",
            FilesMsg::DirEntriesMore { .. } => "dir_entries_more",
            FilesMsg::StatInfo { .. } => "stat_info",
            FilesMsg::TreeRead { .. } => "tree_read",
            FilesMsg::TreeEntry { .. } => "entry",
            FilesMsg::FileEnd { .. } => "file_end",
            FilesMsg::Skipped { .. } => "skipped",
            FilesMsg::TreeEnd { .. } => "tree_end",
            FilesMsg::TreeWrite { .. } => "tree_write",
            FilesMsg::TreeDone {} => "tree_done",
            FilesMsg::EntryResult { .. } => "entry_result",
            FilesMsg::TreeWritten { .. } => "tree_written",
            FilesMsg::Mkdir { .. } => "mkdir",
            FilesMsg::Touch { .. } => "touch",
            FilesMsg::Rename { .. } => "rename",
            FilesMsg::Remove { .. } => "remove",
            FilesMsg::Done { .. } => "done",
            FilesMsg::Removing {} => "removing",
            FilesMsg::Stop {} => "stop",
            FilesMsg::Removed { .. } => "removed",
            FilesMsg::Plan { .. } => "plan",
            FilesMsg::Error { .. } => "error",
        }
    }

    /// Check every bound of the message.
    fn check(&self) -> Result<(), FilesMsgError> {
        match self {
            FilesMsg::DirList {
                path, controller, ..
            }
            | FilesMsg::Stat { path, controller }
            | FilesMsg::Read { path, controller }
            | FilesMsg::TreeRead { path, controller }
            | FilesMsg::Mkdir { path, controller }
            | FilesMsg::Touch { path, controller }
            | FilesMsg::Remove {
                path, controller, ..
            } => {
                check_controller(controller)?;
                bound("path", path.len(), MAX_PATH_BYTES)
            }
            FilesMsg::Rename {
                from,
                to,
                controller,
                ..
            } => {
                check_controller(controller)?;
                bound("from", from.len(), MAX_PATH_BYTES)?;
                bound("to", to.len(), MAX_PATH_BYTES)
            }
            FilesMsg::Done { path, from, to } => [path, from, to]
                .into_iter()
                .flatten()
                .try_for_each(|path| bound("path", path.len(), MAX_PATH_BYTES)),
            FilesMsg::Removed { path, .. } => bound("path", path.len(), MAX_PATH_BYTES),
            FilesMsg::Plan { entries, .. } => entries
                .iter()
                .try_for_each(|path| bound("path", path.len(), MAX_PATH_BYTES)),
            FilesMsg::TreeEntry {
                rel, mtime, target, ..
            } => {
                bound("rel", rel.len(), MAX_PATH_BYTES)?;
                bound("mtime", mtime.len(), MAX_LABEL_BYTES)?;
                if let Some(target) = target {
                    bound("target", target.len(), MAX_PATH_BYTES)?;
                }
                Ok(())
            }
            FilesMsg::FileEnd { rel, sha256 } => {
                bound("rel", rel.len(), MAX_PATH_BYTES)?;
                hash_len(sha256)
            }
            FilesMsg::TreeWrite {
                path,
                name,
                controller,
                ..
            } => {
                check_controller(controller)?;
                bound("path", path.len(), MAX_PATH_BYTES)?;
                bound("name", name.len(), MAX_NAME_BYTES)
            }
            FilesMsg::TreeDone {}
            | FilesMsg::TreeWritten { .. }
            | FilesMsg::Removing {}
            | FilesMsg::Stop {} => Ok(()),
            FilesMsg::EntryResult {
                rel,
                status,
                reason,
            } => {
                bound("rel", rel.len(), MAX_PATH_BYTES)?;
                bound("status", status.len(), MAX_LABEL_BYTES)?;
                if let Some(reason) = reason {
                    bound("reason", reason.len(), MAX_LABEL_BYTES)?;
                }
                Ok(())
            }
            FilesMsg::Skipped { rel, reason } => {
                bound("rel", rel.len(), MAX_PATH_BYTES)?;
                bound("reason", reason.len(), MAX_LABEL_BYTES)
            }
            FilesMsg::TreeEnd { .. } => Ok(()),
            FilesMsg::ReadBegin { mtime, .. } => bound("mtime", mtime.len(), MAX_LABEL_BYTES),
            FilesMsg::Chunk { data } => bound("data", data.len(), MAX_CHUNK_BYTES),
            FilesMsg::ReadEnd { sha256, .. } | FilesMsg::WriteEnd { sha256 } => hash_len(sha256),
            FilesMsg::Write {
                path,
                name,
                mtime,
                controller,
                ..
            } => {
                check_controller(controller)?;
                bound("path", path.len(), MAX_PATH_BYTES)?;
                bound("name", name.len(), MAX_NAME_BYTES)?;
                bound("mtime", mtime.len(), MAX_LABEL_BYTES)
            }
            FilesMsg::WriteReady {} => Ok(()),
            FilesMsg::Written { path, sha256, .. } => {
                bound("path", path.len(), MAX_PATH_BYTES)?;
                hash_len(sha256)
            }
            FilesMsg::DirEntries { path, entries, .. } => {
                bound("path", path.len(), MAX_PATH_BYTES)?;
                entries.iter().try_for_each(Entry::check)
            }
            FilesMsg::DirEntriesMore { entries, .. } => entries.iter().try_for_each(Entry::check),
            FilesMsg::StatInfo {
                path,
                mtime,
                target,
                ..
            } => {
                bound("path", path.len(), MAX_PATH_BYTES)?;
                bound("mtime", mtime.len(), MAX_LABEL_BYTES)?;
                if let Some(target) = target {
                    bound("target", target.len(), MAX_PATH_BYTES)?;
                }
                Ok(())
            }
            FilesMsg::Error { code, path, .. } => {
                bound("code", code.len(), MAX_LABEL_BYTES)?;
                if let Some(path) = path {
                    bound("path", path.len(), MAX_PATH_BYTES)?;
                }
                Ok(())
            }
        }
    }
}

/// Why a message did not encode or decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilesMsgError {
    /// The body passes the frame bound.
    #[error("the body holds {len} bytes, the limit is {MAX_BODY_BYTES}")]
    BodyTooLong {
        /// The length of the body.
        len: usize,
    },
    /// A field passes its bound.
    #[error("the field {field} holds {len} bytes, the limit is {max}")]
    FieldTooLong {
        /// The name of the field.
        field: &'static str,
        /// The length of the field.
        len: usize,
        /// The bound of the field.
        max: usize,
    },
    /// A hash has another length than [`SHA256_BYTES`].
    #[error("the hash holds {len} bytes, a SHA-256 holds {SHA256_BYTES}")]
    HashLength {
        /// The length of the hash.
        len: usize,
    },
    /// The body is no message of this protocol.
    #[error("the body does not decode: {detail}")]
    Decode {
        /// What the decoder reported.
        detail: String,
    },
    /// The message did not encode.
    #[error("the message does not encode: {detail}")]
    Encode {
        /// What the encoder reported.
        detail: String,
    },
}

/// Check one field length against its bound.
fn bound(field: &'static str, len: usize, max: usize) -> Result<(), FilesMsgError> {
    if len > max {
        return Err(FilesMsgError::FieldTooLong { field, len, max });
    }
    Ok(())
}

/// Check that a hash has the length of a SHA-256.
fn hash_len(sha256: &[u8]) -> Result<(), FilesMsgError> {
    if sha256.len() != SHA256_BYTES {
        return Err(FilesMsgError::HashLength { len: sha256.len() });
    }
    Ok(())
}

/// Encode one message as a CBOR body.
///
/// The call refuses a message over a bound, so no oversize body reaches
/// the wire.
pub fn encode(msg: &FilesMsg) -> Result<Vec<u8>, FilesMsgError> {
    msg.check()?;
    let mut body = Vec::new();
    ciborium::into_writer(msg, &mut body).map_err(|error| FilesMsgError::Encode {
        detail: error.to_string(),
    })?;
    if body.len() > MAX_BODY_BYTES {
        return Err(FilesMsgError::BodyTooLong { len: body.len() });
    }
    Ok(body)
}

/// The length of one entry in a CBOR body, in bytes.
///
/// The split rule of a listing adds these lengths to fill one body.
pub fn entry_len(entry: &Entry) -> Result<usize, FilesMsgError> {
    let mut body = Vec::new();
    ciborium::into_writer(entry, &mut body).map_err(|error| FilesMsgError::Encode {
        detail: error.to_string(),
    })?;
    Ok(body.len())
}

/// Decode one message from a CBOR body.
///
/// The body comes from the peer. The call checks the length of the body
/// before it reads, and it checks every field bound after it reads. The
/// body holds exactly one CBOR value: a byte after it fails the decode.
pub fn decode(body: &[u8]) -> Result<FilesMsg, FilesMsgError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(FilesMsgError::BodyTooLong { len: body.len() });
    }
    let mut reader = std::io::Cursor::new(body);
    let msg: FilesMsg =
        ciborium::de::from_reader_with_recursion_limit(&mut reader, CBOR_RECURSION_LIMIT).map_err(
            |error| FilesMsgError::Decode {
                detail: error.to_string(),
            },
        )?;
    let read = usize::try_from(reader.position()).unwrap_or(usize::MAX);
    if read != body.len() {
        return Err(FilesMsgError::Decode {
            detail: format!(
                "{} bytes follow the message",
                body.len().saturating_sub(read)
            ),
        });
    }
    msg.check()?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry of each kind for the cases.
    fn entry(name: &[u8], kind: EntryKind) -> Entry {
        Entry {
            name: WireBytes(name.to_vec()),
            kind,
            size: 42,
            mtime: "2026-10-03T10:00:00.123456789Z".to_string(),
            mode: 0o644,
            hidden: name.first() == Some(&b'.'),
            target: (kind == EntryKind::Link).then(|| WireBytes::from("../elsewhere")),
        }
    }

    /// Every message of this round survives the encode and the decode.
    ///
    /// Falsification: drop the `children` field from the encode of
    /// `stat_info`. The stat answer then decodes without the count, and
    /// the test goes RED.
    #[test]
    fn every_message_round_trips() {
        let messages = [
            FilesMsg::DirList {
                controller: None,
                path: "~/docs".to_string(),
                all: true,
            },
            FilesMsg::Stat {
                controller: None,
                path: String::new(),
            },
            FilesMsg::DirEntries {
                path: WireBytes::from("/home/user"),
                entries: vec![
                    entry(b"docs", EntryKind::Folder),
                    entry(b".hidden", EntryKind::File),
                    entry(b"l", EntryKind::Link),
                    entry(b"fifo", EntryKind::Other),
                ],
                more: true,
            },
            FilesMsg::DirEntriesMore {
                entries: vec![entry(b"a", EntryKind::File)],
                more: false,
            },
            FilesMsg::StatInfo {
                path: WireBytes::from("/home/user/docs"),
                kind: EntryKind::Folder,
                size: 4096,
                mtime: "2026-10-03T10:00:00Z".to_string(),
                mode: 0o755,
                hidden: false,
                target: None,
                children: Some(7),
            },
            FilesMsg::Error {
                code: "io_error".to_string(),
                path: Some(WireBytes::from("/x")),
                errno: Some(5),
            },
            FilesMsg::Read {
                controller: None,
                path: "~/big.bin".to_string(),
            },
            FilesMsg::ReadBegin {
                size: 1 << 40,
                mtime: "2026-10-03T10:00:00Z".to_string(),
                mode: 0o644,
            },
            FilesMsg::Chunk {
                data: vec![0xff; MAX_CHUNK_BYTES],
            },
            FilesMsg::ReadEnd {
                size: 5,
                sha256: vec![7; SHA256_BYTES],
            },
            FilesMsg::Write {
                controller: None,
                path: "~/in".to_string(),
                name: WireBytes::from("big.bin"),
                overwrite: true,
                size: Some(1 << 33),
                mode: 0o755,
                mtime: "1969-12-31T23:59:59.5Z".to_string(),
            },
            FilesMsg::WriteReady {},
            FilesMsg::WriteEnd {
                sha256: vec![9; SHA256_BYTES],
            },
            FilesMsg::Written {
                path: WireBytes::from("/home/user/in/big.bin"),
                size: 1 << 33,
                sha256: vec![9; SHA256_BYTES],
            },
            FilesMsg::Removing {},
            FilesMsg::Stop {},
            FilesMsg::Removed {
                path: WireBytes::from("/home/user/tree"),
                count: 3,
                stopped: true,
            },
            FilesMsg::Removed {
                path: WireBytes::from("/home/user/tree"),
                count: 12,
                stopped: false,
            },
        ];
        for message in messages {
            let body = encode(&message).expect("the message encodes");
            assert_eq!(decode(&body), Ok(message.clone()), "{message:?}");
        }
    }

    /// A name that is no UTF-8 keeps every byte. A name that is UTF-8
    /// travels as text.
    ///
    /// Falsification: serialize every value as text with a lossy
    /// conversion. The byte 0xff then turns into U+FFFD, and the test
    /// goes RED.
    #[test]
    fn a_name_keeps_its_bytes() {
        let message = FilesMsg::DirEntriesMore {
            entries: vec![entry(b"bad\xffname", EntryKind::File)],
            more: false,
        };
        let body = encode(&message).expect("the message encodes");
        assert_eq!(decode(&body), Ok(message));

        let mut text = Vec::new();
        ciborium::into_writer(&WireBytes::from("plain"), &mut text).expect("encodes");
        // 0x65 is the CBOR head of a text string of five bytes.
        assert_eq!(text.first(), Some(&0x65));
    }

    /// Every bound refuses a field over it, on the encode and on the
    /// decode.
    ///
    /// Falsification: drop the name check from `Entry::check`. The long
    /// name then passes both ways, and the test goes RED.
    #[test]
    fn bounds_refuse_long_fields() {
        let long_name = FilesMsg::DirEntriesMore {
            entries: vec![entry(&vec![b'a'; MAX_NAME_BYTES + 1], EntryKind::File)],
            more: false,
        };
        assert!(matches!(
            encode(&long_name),
            Err(FilesMsgError::FieldTooLong { field: "name", .. })
        ));
        let mut body = Vec::new();
        ciborium::into_writer(&long_name, &mut body).expect("the raw body encodes");
        assert!(matches!(
            decode(&body),
            Err(FilesMsgError::FieldTooLong { field: "name", .. })
        ));

        let long_path = FilesMsg::Stat {
            controller: None,
            path: "a".repeat(MAX_PATH_BYTES + 1),
        };
        assert!(matches!(
            encode(&long_path),
            Err(FilesMsgError::FieldTooLong { field: "path", .. })
        ));

        let long_chunk = FilesMsg::Chunk {
            data: vec![0; MAX_CHUNK_BYTES + 1],
        };
        assert!(matches!(
            encode(&long_chunk),
            Err(FilesMsgError::FieldTooLong { field: "data", .. })
        ));
        let short_hash = FilesMsg::ReadEnd {
            size: 0,
            sha256: vec![0; SHA256_BYTES - 1],
        };
        assert_eq!(
            encode(&short_hash),
            Err(FilesMsgError::HashLength {
                len: SHA256_BYTES - 1
            })
        );

        let too_long = vec![0u8; MAX_BODY_BYTES + 1];
        assert_eq!(
            decode(&too_long),
            Err(FilesMsgError::BodyTooLong {
                len: MAX_BODY_BYTES + 1
            })
        );
    }

    /// A body with bytes after the message, and a body of an unknown
    /// type, both fail the decode.
    ///
    /// Falsification: drop the trailing-byte check in `decode`. The
    /// first body then decodes, and the test goes RED.
    #[test]
    fn malformed_bodies_fail() {
        let mut body = encode(&FilesMsg::Stat {
            controller: None,
            path: "x".to_string(),
        })
        .expect("encodes");
        body.push(0);
        assert!(matches!(decode(&body), Err(FilesMsgError::Decode { .. })));

        let mut unknown = Vec::new();
        let mut map = std::collections::BTreeMap::new();
        map.insert("type", "unknown_request");
        ciborium::into_writer(&map, &mut unknown).expect("encodes");
        assert!(matches!(
            decode(&unknown),
            Err(FilesMsgError::Decode { .. })
        ));
    }

    /// The `controller` field of a request round-trips, passes its
    /// bounds, and may be absent. A request without it decodes as one
    /// without a Controller. An answer takes no Controller.
    ///
    /// Falsification: drop the controller check of a request. The long
    /// name then encodes, and the test goes RED.
    #[test]
    fn a_request_carries_a_bounded_controller() {
        let controller = ControllerInfo {
            id: "id".to_string(),
            short_id: "short".to_string(),
            name: "name".to_string(),
        };
        let mut request = FilesMsg::Remove {
            path: "x".to_string(),
            recursive: true,
            dry_run: false,
            controller: None,
        };
        let plain = encode(&request).expect("encodes");
        assert_eq!(decode(&plain).expect("decodes").controller(), None);
        assert!(request.set_controller(Some(controller.clone())));
        let body = encode(&request).expect("encodes");
        assert_eq!(decode(&body).expect("decodes"), request);
        assert_eq!(request.controller(), Some(&controller));

        let mut long = controller.clone();
        long.name = "n".repeat(MAX_CONTROLLER_NAME_BYTES + 1);
        assert!(request.set_controller(Some(long)));
        assert!(matches!(
            encode(&request),
            Err(FilesMsgError::FieldTooLong {
                field: "controller.name",
                ..
            })
        ));
        let mut answer = FilesMsg::TreeDone {};
        assert!(!answer.set_controller(Some(controller)));
        assert_eq!(answer, FilesMsg::TreeDone {});
    }

    /// A path over the bound keeps its start up to the bound. The cut
    /// moves back to the first byte of a split character. For a path of
    /// other bytes it moves back three bytes at most.
    ///
    /// Falsification: let the cut take the bound alone. The split
    /// character then stays half, and the test goes RED.
    #[test]
    fn a_long_skip_path_keeps_its_start() {
        let short = vec![b'a'; MAX_PATH_BYTES];
        assert_eq!(path_cut(&short), MAX_PATH_BYTES);
        let ascii = vec![b'a'; MAX_PATH_BYTES + 9];
        assert_eq!(path_cut(&ascii), MAX_PATH_BYTES);
        // A character of four bytes stands across the bound.
        let mut wide = vec![b'a'; MAX_PATH_BYTES - 2];
        wide.extend_from_slice("\u{1F600}".as_bytes());
        wide.extend_from_slice(b"tail");
        let cut = path_cut(&wide);
        assert_eq!(cut, MAX_PATH_BYTES - 2);
        assert!(std::str::from_utf8(&wide[..cut]).is_ok());
        let other = vec![0x80; MAX_PATH_BYTES + 9];
        assert_eq!(path_cut(&other), MAX_PATH_BYTES - 3);
    }
}
