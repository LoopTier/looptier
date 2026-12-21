//! The line catalog: the template of every Service line with its level.
//!
//! A line at `info`, `warn`, or `error` names a Point by its short ID
//! and a file by its path relative to the data directory. A display name
//! or an absolute path under the home appears at `debug` and `trace`
//! only. The test `info_lines_carry_no_name_or_home` reads [`LINES`] and
//! refuses a `name`, `home`, or absolute path placeholder at `info` or
//! above. A site emits a line with the [`emit!`](crate::emit) macro, so
//! the level of the event is the level of the catalog.
//!
//! A placeholder is `{name}` in the template. The argument types
//! [`ShortId`] and [`RelPath`] carry the two private values in their
//! public form.

use std::fmt;
use std::path::{Path, PathBuf};
use tracing::Level;

/// One line of the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    /// The level of the event.
    pub level: Level,
    /// The text with `{name}` placeholders.
    pub template: &'static str,
}

impl Line {
    /// A line at `level` with `template`.
    pub const fn new(level: Level, template: &'static str) -> Self {
        Self { level, template }
    }

    /// The placeholder names of the template, in order.
    pub fn placeholders(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        let mut rest = self.template;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else { break };
            names.push(&after[..end]);
            rest = &after[end + 1..];
        }
        names
    }

    /// The template with each placeholder replaced by its argument.
    ///
    /// A placeholder without an argument stays as it is in the text.
    pub fn render(&self, args: &[(&str, &dyn fmt::Display)]) -> String {
        let mut out = String::with_capacity(self.template.len() + 32);
        let mut rest = self.template;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else { break };
            let name = &after[..end];
            out.push_str(&rest[..start]);
            match args.iter().find(|(key, _)| *key == name) {
                Some((_, value)) => out.push_str(&value.to_string()),
                None => {
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                }
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }
}

/// The short ID of a Point: the public name of a Point in a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortId(String);

impl ShortId {
    /// Wrap one short ID.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl fmt::Display for ShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A path relative to the data directory: the public form of a file in a
/// line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelPath(PathBuf);

impl RelPath {
    /// The path of `path` under `base`.
    ///
    /// A path outside `base` keeps its file name only, so no line shows
    /// a folder above the data directory.
    pub fn new(base: &Path, path: &Path) -> Self {
        match path.strip_prefix(base) {
            Ok(relative) => Self(relative.to_path_buf()),
            Err(_) => Self::file_name(path),
        }
    }

    /// The file name of `path` alone.
    pub fn file_name(path: &Path) -> Self {
        Self(path.file_name().map(PathBuf::from).unwrap_or_default())
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

/// A text with each path under the data directory written relative to it.
///
/// The text of an error can carry an absolute path. Each copy of the data
/// directory drops with its slash: `<data-dir>/lptr.sock` reads
/// `lptr.sock`, and the data directory alone reads `.`. A path under the
/// home that stays reads `~/...`. A line at `info` or above thus shows
/// no folder above the data directory and no home path. The full text
/// belongs in a `debug` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelText(String);

impl RelText {
    /// The text of `text` with the paths under `base` relative to it.
    pub fn new(base: &Path, text: impl fmt::Display) -> Self {
        let text = replace_folder(&text.to_string(), base, "", ".");
        match std::env::var_os("HOME") {
            Some(home) => Self(replace_folder(&text, Path::new(&home), "~/", "~")),
            None => Self(text),
        }
    }
}

impl fmt::Display for RelText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Replace each copy of `folder` in `text`.
///
/// A path under the folder keeps its rest after `under`. The folder
/// alone becomes `alone`. A copy inside a longer path, or a copy that a
/// longer folder name continues, stays as it is. A folder of one
/// character or none changes nothing.
fn replace_folder(text: &str, folder: &Path, under: &str, alone: &str) -> String {
    let folder = folder.to_string_lossy();
    let folder = folder.trim_end_matches('/');
    if folder.len() < 2 {
        return text.to_string();
    }
    let is_path_char = |c: char| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(folder) {
        let before = rest[..at].chars().last().or_else(|| out.chars().last());
        let after = &rest[at + folder.len()..];
        let next = after.chars().next();
        if before.is_some_and(is_path_char) || next.is_some_and(|c| c != '/' && is_path_char(c)) {
            out.push_str(&rest[..at + folder.len()]);
        } else if next == Some('/') {
            out.push_str(&rest[..at]);
            out.push_str(under);
            rest = &after[1..];
            continue;
        } else {
            out.push_str(&rest[..at]);
            out.push_str(alone);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

// -- The lines of `service run` and the log sink --

/// The Service started and holds the lock. The short ID names the Point.
pub const SERVICE_STARTED: Line = Line::new(Level::INFO, "service started: {short_id}");
/// The display name of the Point, for the reader of a `debug` log.
pub const SERVICE_DISPLAY_NAME: Line = Line::new(Level::DEBUG, "display name: {name}");
/// The Service listens on the Local port.
pub const SERVICE_READY: Line = Line::new(Level::INFO, "service ready: {short_id} port {port}");
/// The Service stopped on an error after the sink started. The error
/// names each path relative to the data directory.
pub const SERVICE_STOPPED: Line = Line::new(Level::ERROR, "service stopped: {error}");
/// The full text of the error of [`SERVICE_STOPPED`], with its paths.
pub const SERVICE_STOPPED_DETAIL: Line =
    Line::new(Level::DEBUG, "service stopped, full error: {detail}");
/// The English message catalog of the Service did not load.
pub const CATALOG_LOAD_FAILED: Line = Line::new(
    Level::WARN,
    "the English message catalog did not load: {error}",
);
/// The sink is installed: the level, its source, and the journal check.
pub const LOG_SINK_INSTALLED: Line = Line::new(
    Level::TRACE,
    "log sink installed: level {level} from {source}, journal stream {journal}",
);
/// The `log_level` key holds an unknown value.
pub const LOG_LEVEL_UNKNOWN: Line = Line::new(
    Level::WARN,
    "service.toml: log_level \"{value}\" is unknown; the level is info (use info, debug, or trace)",
);
/// The configuration file cannot be read.
pub const LOG_CONFIG_UNREADABLE: Line = Line::new(
    Level::WARN,
    "service.toml: cannot read log_level: {reason}; the key is ignored",
);
/// `RUST_LOG` holds no filter.
pub const ENV_FILTER_INVALID: Line = Line::new(
    Level::WARN,
    "RUST_LOG \"{value}\" is no filter: {error}; the variable is ignored",
);
/// The DNS-SD registration failed at the start and retries.
pub const DISCOVERY_REGISTER_RETRY: Line = Line::new(
    Level::WARN,
    "{detail}; the service will retry in the background",
);
/// The DNS-SD registration failed for the run.
pub const DISCOVERY_UNAVAILABLE: Line = Line::new(
    Level::WARN,
    "{detail}; discovery is unavailable for this run",
);
/// The background browse failed to start.
pub const DISCOVERY_BROWSE_UNAVAILABLE: Line = Line::new(
    Level::WARN,
    "{detail}; discovery is unavailable for this run, the service continues without it",
);
/// An accept call of a listener failed.
pub const ACCEPT_ERROR: Line = Line::new(Level::WARN, "accept error: {detail}");
/// The link responder of an inbound link flow failed.
pub const LINK_RESPONDER_FAILED: Line = Line::new(Level::WARN, "link responder: {error}");
/// The link responder of an inbound link flow timed out.
pub const LINK_RESPONDER_TIMED_OUT: Line = Line::new(Level::WARN, "link responder: timed out");
/// The count of refused handshakes of the last second.
pub const HANDSHAKE_REJECTIONS: Line = Line::new(
    Level::WARN,
    "{count} handshakes rejected in the last second",
);

// -- The lines of the daemon --

/// A terminal flow of a revoked peer ran past the end bound.
pub const TERMINAL_FLOW_PAST_REVOKE_BOUND: Line = Line::new(
    Level::WARN,
    "a terminal flow of the peer stayed past the end bound of the revoke (peer {peer})",
);
/// The Service stop cancelled the Session tasks that ran past its bound.
pub const SESSION_TASKS_CANCELLED: Line = Line::new(
    Level::WARN,
    "the stop cancelled {count} session tasks at the end of its bound",
);
/// Cancelled Session tasks did not end within the cancel wait. The stop
/// goes on, so their streams can outlive the discovery teardown.
pub const SESSION_TASKS_NOT_ENDED: Line = Line::new(
    Level::WARN,
    "{count} cancelled session tasks did not end within the cancel wait; the stop goes on",
);
/// A dial over another network closed an idle session.
pub const SESSION_CLOSED_FOR_OTHER_NETWORK: Line = Line::new(
    Level::INFO,
    "closed a session with no open stream for a dial over another network (network {network}, wanted {wanted})",
);
/// The rollback of a failed network add could not remove the registry entry.
pub const ROLLBACK_REGISTRY_REMOVE_FAILED: Line =
    Line::new(Level::WARN, "rollback registry remove: {error}");
/// The rollback of a failed network add could not remove the folder.
pub const ROLLBACK_DIRECTORY_REMOVE_FAILED: Line =
    Line::new(Level::WARN, "rollback directory remove: {error}");
/// An abandoned join left no node to close.
pub const ABANDONED_JOIN_NO_NODE: Line = Line::new(
    Level::WARN,
    "the abandoned join of profile {profile} found no node to close; the join call closes it",
);
/// The close of an abandoned join stopped with an error.
pub const ABANDONED_JOIN_CLOSE_STOPPED: Line = Line::new(
    Level::WARN,
    "the close of the abandoned join of profile {profile} stopped: {error}",
);
/// The close of an abandoned join ran past its deadline.
pub const ABANDONED_JOIN_PAST_DEADLINE: Line = Line::new(
    Level::WARN,
    "the abandoned join of profile {profile} did not close within the deadline",
);
/// The reverse link record could not be written.
pub const REVERSE_LINK_WRITE_FAILED: Line = Line::new(
    Level::WARN,
    "the reverse link write failed: {error} (peer {peer})",
);
/// An overlay accept loop failed and listens again after a pause. A
/// retry line is `debug`: a start before the network is up is normal
/// under a manager.
pub const OVERLAY_ACCEPT_ERROR: Line = Line::new(
    Level::DEBUG,
    "overlay accept error on profile {profile}: {error}; the next listen follows in {seconds} s",
);
/// A saved profile needs a network type that this build left out.
pub const PROFILE_SKIPPED_NOT_COMPILED: Line = Line::new(
    Level::WARN,
    "profile {profile} skipped: {network_type} support is not compiled in",
);
/// The secret of a saved profile could not be read.
pub const PROFILE_SECRET_READ_FAILED: Line =
    Line::new(Level::WARN, "profile {profile} secret read failed: {error}");
/// The display name of a saved profile, for the reader of a `debug`
/// log. Every other line names the profile by its ID.
pub const PROFILE_DISPLAY_NAME: Line = Line::new(
    Level::DEBUG,
    "profile {profile} has the display name {name}",
);
/// A saved profile rejoined its network.
pub const PROFILE_REJOINED: Line = Line::new(Level::INFO, "rejoined profile: {profile}");
/// A saved profile failed to rejoin.
pub const PROFILE_REJOIN_FAILED: Line =
    Line::new(Level::WARN, "profile {profile} failed to rejoin: {error}");
/// A saved profile is stopped, so the start skipped it.
pub const PROFILE_SKIPPED_STOPPED: Line =
    Line::new(Level::INFO, "profile {profile} skipped: stopped");
/// A profile stopped on request, with the count of its closed Sessions.
pub const PROFILE_STOPPED: Line = Line::new(
    Level::INFO,
    "stopped profile: {profile} ({sessions} sessions closed)",
);
/// A profile started on request.
pub const PROFILE_STARTED: Line = Line::new(Level::INFO, "started profile: {profile}");
/// A profile failed to start on request.
pub const PROFILE_START_FAILED: Line =
    Line::new(Level::WARN, "profile {profile} failed to start: {error}");
/// The node of a profile logged out on request, with the count of its
/// closed Sessions.
pub const PROFILE_LOGGED_OUT: Line = Line::new(
    Level::INFO,
    "logged out profile: {profile} ({sessions} sessions closed)",
);
/// The logout of a profile failed. The node key stays valid.
pub const PROFILE_LOGOUT_FAILED: Line =
    Line::new(Level::WARN, "profile {profile} failed to log out: {error}");
/// The prefs restore after a failed logout of a profile failed.
pub const PROFILE_LOGOUT_RESTORE_FAILED: Line = Line::new(
    Level::WARN,
    "profile {profile} kept the prefs of a failed logout: {error}",
);
/// The end of a login with an auth key failed. The node of the
/// profile closes, so the key goes with its control client.
pub const PROFILE_LOGIN_KEY_RESET_FAILED: Line = Line::new(
    Level::WARN,
    "profile {profile} closed its node: the key login did not end: {error}",
);
/// The prefs edit of the node of a profile failed.
pub const PROFILE_PREFS_EDIT_FAILED: Line =
    Line::new(Level::WARN, "profile {profile} kept its prefs: {error}");
/// A profile changed on request, with the names of the changed fields.
pub const PROFILE_CHANGED: Line = Line::new(Level::INFO, "changed profile: {profile} ({fields})");
/// A profile left the registry on request, with the count of its
/// closed Sessions.
pub const PROFILE_REMOVED: Line = Line::new(
    Level::INFO,
    "removed profile: {profile} ({sessions} sessions closed)",
);
/// The removal of a profile could not delete the folder of the
/// profile. The folder can still hold the secret.
pub const PROFILE_FOLDER_REMOVE_FAILED: Line = Line::new(
    Level::WARN,
    "the removal of the folder {folder} of profile {profile} failed: {error}",
);
/// The hint removal of a profile or a Device failed.
pub const HINT_REMOVE_FAILED: Line = Line::new(Level::WARN, "the hint removal failed: {error}");
/// The close of an overlay stack ran past its deadline.
pub const OVERLAY_STACK_PAST_DEADLINE: Line = Line::new(
    Level::WARN,
    "the overlay stack of profile {profile} did not close within the deadline",
);
/// A lifecycle command held the lock of a profile past the bound of
/// the Service stop. The stop then skips that profile: it leaves its
/// stack open, and the process exit ends it.
pub const PROFILE_LOCK_PAST_STOP_DEADLINE: Line = Line::new(
    Level::WARN,
    "a command on profile {profile} ran past the stop deadline, so the stop skips that profile",
);
/// The close of an overlay stack stopped with an error.
pub const OVERLAY_STACK_CLOSE_STOPPED: Line = Line::new(
    Level::WARN,
    "the close of an overlay stack stopped: {error}",
);
/// A key update of a Session failed.
pub const KEY_UPDATE_FAILED: Line = Line::new(Level::WARN, "key update failed: {error}");
/// The listener refused an inbound connection for this reason.
pub const INBOUND_CONNECTION_CLOSED: Line =
    Line::new(Level::WARN, "inbound connection closed: {reason}");
/// The link gate refused an inbound link.
pub const INBOUND_LINK_CLOSED: Line = Line::new(Level::WARN, "inbound link closed: {reason}");
/// The link manager lock is poisoned.
pub const LINK_MANAGER_LOCK_POISONED: Line = Line::new(
    Level::WARN,
    "the link manager lock is poisoned; a closed flow keeps its request",
);
/// The cancel of a closed link flow failed.
pub const LINK_FLOW_CANCEL_FAILED: Line = Line::new(
    Level::WARN,
    "the cancel of a closed link flow failed: {error}",
);
/// A stream carried a body that no frame holds.
pub const STREAM_BODY_WITHOUT_FRAME: Line = Line::new(
    Level::WARN,
    "the stream carries a body that no frame holds: {error} (peer {peer}, stream {stream})",
);
/// The overlay address hint of a peer could not be saved.
pub const OVERLAY_HINT_SAVE_FAILED: Line = Line::new(Level::WARN, "overlay hint save: {error}");
/// A Session to a peer is open.
pub const SESSION_DIALED: Line = Line::new(
    Level::INFO,
    "session dialed (peer {peer}, network {network})",
);
/// The dial walk tries one candidate of a peer: its source and its
/// network. The line names no address.
pub const DIAL_CANDIDATE: Line = Line::new(
    Level::DEBUG,
    "dial candidate (peer {peer}, source {source}, network {network})",
);
/// An IPC connection ended with an error.
pub const IPC_CONNECTION_ERROR: Line = Line::new(Level::WARN, "IPC connection error: {error}");
/// The IPC client left during an overlay link request.
pub const IPC_CLIENT_LEFT_OVERLAY_LINK: Line = Line::new(
    Level::WARN,
    "IPC client disconnected during overlay link request",
);
/// The IPC client sent data during an overlay link request.
pub const IPC_CLIENT_DATA_IN_OVERLAY_LINK: Line = Line::new(
    Level::WARN,
    "unexpected data from IPC client during overlay link request",
);
/// The IPC client left during a link request.
pub const IPC_CLIENT_LEFT_LINK: Line =
    Line::new(Level::WARN, "IPC client disconnected during link request");
/// The IPC client sent data during a link request.
pub const IPC_CLIENT_DATA_IN_LINK: Line = Line::new(
    Level::WARN,
    "unexpected data from IPC client during link request",
);
/// The IPC client ended an outbound link flow at the card prompt.
pub const IPC_CLIENT_ENDED_LINK_AT_CARD: Line = Line::new(
    Level::WARN,
    "the IPC client ended the outbound link flow at the card prompt",
);
/// The IPC client ended an outbound link flow.
pub const IPC_CLIENT_ENDED_LINK: Line =
    Line::new(Level::WARN, "the IPC client ended the outbound link flow");
/// The session holder could not be reached.
pub const HOLDER_UNAVAILABLE: Line = Line::new(Level::WARN, "session holder unavailable: {error}");
/// The new image of the session holder loaded the state of a restart in
/// place. The line names the two builds, the session count, and the time
/// from the end of the quiesce. It names no content of a session.
pub const HOLDER_RESTARTED: Line = Line::new(
    Level::INFO,
    "session holder restarted from build {before} to build {after}: {sessions} sessions in {millis} ms",
);
/// A restart in place of the session holder failed, and the old image
/// serves on. The line names the step, the error code, and the count of
/// the open attach and watch connections. A connection that does not end
/// fails the quiesce, so the count tells that cause.
pub const HOLDER_RESTART_FAILED: Line = Line::new(
    Level::WARN,
    "session holder restart failed at the step {step}: {code} (open connections: {connections})",
);
/// The Service read a failure in the answer of a restart in place of the
/// session holder. The line names the error code alone, because the
/// answer names no step.
pub const HOLDER_RESTART_ANSWER_FAILED: Line =
    Line::new(Level::WARN, "session holder restart failed: {code}");
/// The number source of the path exchange stopped for the rest of the
/// Service run. The cause names the failed step and holds no number.
pub const PATH_EXCHANGE_STOPPED: Line = Line::new(
    Level::WARN,
    "the path exchange of the Service stops: {cause}",
);

// -- The lines of the client --

/// A command found a service socket and failed to connect to it. The
/// command prints the busy line of its catalog (`error-service-busy`).
/// This line keeps the cause of the operating system. A client process
/// installs a stderr sink only under `RUST_LOG`. A filter that turns on
/// `debug` for the target `lptr` then shows this line on stderr.
pub const CLIENT_CONNECT_FAILED: Line = Line::new(
    Level::DEBUG,
    "connect to the service socket failed: {error}",
);

// -- The lines of the transport --

/// The close of an overlay node stopped with an error.
pub const NODE_CLOSE_STOPPED: Line =
    Line::new(Level::WARN, "the close of the node stopped: {error}");
/// A Tailscale node started its server, with or without the tailnet
/// wait.
pub const NODE_SERVER_STARTED: Line = Line::new(Level::DEBUG, "a tsnet server started");
/// The close of a Tailscale node returned, with the count of the server
/// closes of the process.
pub const NODE_SERVER_CLOSED: Line = Line::new(
    Level::DEBUG,
    "a tsnet node closed (server closes: {closes})",
);
/// A management call of the EasyTier node failed.
pub const EASYTIER_RPC_FAILED: Line = Line::new(
    Level::DEBUG,
    "the {method} call of the node failed: {error}",
);
/// The background browse lost its daemon and retries. A retry line is
/// `debug`: a start before the daemon is up is normal under a manager.
pub const DISCOVERY_LOST: Line = Line::new(
    Level::DEBUG,
    "discovery lost: {error}; retrying in {seconds}s",
);
/// The background browse reached its daemon again.
pub const DISCOVERY_RESTORED: Line = Line::new(Level::INFO, "discovery restored");
/// The DNS-SD registration was lost and retries. A retry line is
/// `debug`, as the browse line above.
pub const REGISTRATION_LOST: Line = Line::new(
    Level::DEBUG,
    "DNS-SD registration lost ({cause}); retrying in {seconds}s",
);
/// The DNS-SD registration is up.
pub const REGISTRATION_ESTABLISHED: Line =
    Line::new(Level::INFO, "DNS-SD registration established");
/// The DNS-SD name collided and the registration renames.
pub const REGISTRATION_NAME_COLLISION: Line =
    Line::new(Level::WARN, "DNS-SD registration: name collision; renaming");
/// A step of the rename failed and the registration rebuilds, as a
/// retry.
pub const REGISTRATION_REBUILD: Line = Line::new(
    Level::DEBUG,
    "DNS-SD registration: {step} failed: {error}; rebuilding",
);
/// The background browse reports one Point once.
pub const BROWSE_REPORT: Line = Line::new(Level::WARN, "background browse: [{short_id}] {detail}");
/// A browse found a Point.
pub const POINT_DISCOVERED: Line = Line::new(Level::INFO, "discovered: {short_id}");

// -- The lines of the trust store --

/// No link state entry is readable; the store fails closed.
pub const LINK_STATE_UNREADABLE: Line =
    Line::new(Level::WARN, "no readable link state entry, failing closed");
/// The link state file is corrupt; the store fails closed.
pub const LINK_STATE_CORRUPT: Line = Line::new(
    Level::WARN,
    "corrupt link state file, failing closed: {error}",
);
/// The link state file could not be written.
pub const LINK_STATE_WRITE_FAILED: Line =
    Line::new(Level::WARN, "failed to write the link state file: {error}");
/// The retired state file could not be moved.
pub const RETIRED_STATE_MOVE_FAILED: Line = Line::new(
    Level::WARN,
    "failed to move the retired state file: {error}",
);
/// The retired state file could not be removed.
pub const RETIRED_STATE_REMOVE_FAILED: Line = Line::new(
    Level::WARN,
    "failed to remove the retired state file: {error}",
);
/// The metadata of a state file could not be read.
pub const STATE_METADATA_READ_FAILED: Line = Line::new(
    Level::WARN,
    "failed to read the metadata of {rel_path}: {error}",
);
/// A state file could not be read.
pub const STATE_READ_FAILED: Line = Line::new(Level::WARN, "failed to read {rel_path}: {error}");
/// One link flow ended.
pub const LINK_FLOW_ENDED: Line = Line::new(
    Level::INFO,
    "link flow ended (role {role}, request {request}, end {end})",
);
/// The failure counter could not be reset after a link.
pub const FAILURE_COUNTER_RESET_FAILED: Line =
    Line::new(Level::WARN, "failure counter reset after the link: {error}");
/// The failure counter could not be saved.
pub const FAILURE_COUNTER_SAVE_FAILED: Line = Line::new(
    Level::WARN,
    "failed to save the link failure counter: {error} (file {rel_path})",
);

// -- The lines of the secure channel --

/// The verifier refused an inbound connection of a known peer.
pub const INBOUND_CONNECTION_CLOSED_PEER: Line = Line::new(
    Level::WARN,
    "inbound connection closed: {reason} (peer {peer})",
);
/// A dialer of another wire version got the version answer. The line
/// names the address of the dialer: no key of the peer is known before
/// the handshake.
pub const INBOUND_OTHER_WIRE_VERSION: Line = Line::new(
    Level::WARN,
    "inbound dial of another wire version: ours {ours}, theirs {theirs} (address {address})",
);

// -- The lines of the capabilities --

/// A files request arrived.
pub const FILES_REQUEST: Line = Line::new(Level::INFO, "files request {request} (peer {peer})");
/// A Controller added an Agent on this Point. The line names the ID of
/// the Agent and the short ID of the Controller, never a value of it.
pub const AGENT_ADDED: Line = Line::new(Level::INFO, "agent added: {id} (controller {controller})");
/// A Controller changed an Agent on this Point.
pub const AGENT_CHANGED: Line =
    Line::new(Level::INFO, "agent changed: {id} (controller {controller})");
/// A Controller removed an Agent on this Point.
pub const AGENT_REMOVED: Line =
    Line::new(Level::INFO, "agent removed: {id} (controller {controller})");
/// A files write ended.
pub const FILES_WRITE_ENDED: Line =
    Line::new(Level::INFO, "files write ended: {chunks} chunks, {outcome}");
/// The clipboard reached its display.
pub const CLIPBOARD_DISPLAY_CONNECTED: Line =
    Line::new(Level::INFO, "clipboard display connected: {display}");
/// The pasteboard raised an Objective-C exception. The call ends as busy.
pub const CLIPBOARD_PASTEBOARD_EXCEPTION: Line =
    Line::new(Level::WARN, "the pasteboard raised an exception: {reason}");

// -- The lines of the watches --

/// The kernel gave no interface event source.
pub const KERNEL_EVENTS_UNAVAILABLE: Line =
    Line::new(Level::WARN, "no kernel interface events: {error}");
/// The open of the kernel interface event source stopped at its bound.
pub const KERNEL_EVENTS_OPEN_STOPPED: Line = Line::new(
    Level::WARN,
    "the open of the kernel interface events stopped: {error}",
);
/// The follower of the host interface events failed.
pub const HOST_INTERFACE_EVENTS_STOPPED: Line =
    Line::new(Level::WARN, "the host interface events stopped: {error}");
/// A field change of a watch did not encode.
pub const WATCH_FIELD_UNENCODABLE: Line = Line::new(
    Level::WARN,
    "a watch field does not encode: {field}: {error}",
);
/// A row change of a watch did not encode.
pub const WATCH_ROW_UNENCODABLE: Line =
    Line::new(Level::WARN, "a watch row does not encode: {error}");

/// Every line of the catalog. The privacy test reads this table.
pub const LINES: &[&Line] = &[
    &SERVICE_STARTED,
    &SERVICE_DISPLAY_NAME,
    &SERVICE_READY,
    &SERVICE_STOPPED,
    &SERVICE_STOPPED_DETAIL,
    &CATALOG_LOAD_FAILED,
    &LOG_SINK_INSTALLED,
    &LOG_LEVEL_UNKNOWN,
    &LOG_CONFIG_UNREADABLE,
    &ENV_FILTER_INVALID,
    &DISCOVERY_REGISTER_RETRY,
    &DISCOVERY_UNAVAILABLE,
    &DISCOVERY_BROWSE_UNAVAILABLE,
    &ACCEPT_ERROR,
    &LINK_RESPONDER_FAILED,
    &LINK_RESPONDER_TIMED_OUT,
    &HANDSHAKE_REJECTIONS,
    &TERMINAL_FLOW_PAST_REVOKE_BOUND,
    &SESSION_CLOSED_FOR_OTHER_NETWORK,
    &SESSION_TASKS_CANCELLED,
    &SESSION_TASKS_NOT_ENDED,
    &ROLLBACK_REGISTRY_REMOVE_FAILED,
    &ROLLBACK_DIRECTORY_REMOVE_FAILED,
    &ABANDONED_JOIN_NO_NODE,
    &ABANDONED_JOIN_CLOSE_STOPPED,
    &ABANDONED_JOIN_PAST_DEADLINE,
    &REVERSE_LINK_WRITE_FAILED,
    &OVERLAY_ACCEPT_ERROR,
    &PROFILE_SKIPPED_NOT_COMPILED,
    &PROFILE_SECRET_READ_FAILED,
    &PROFILE_DISPLAY_NAME,
    &PROFILE_REJOINED,
    &PROFILE_REJOIN_FAILED,
    &PROFILE_SKIPPED_STOPPED,
    &PROFILE_STOPPED,
    &PROFILE_LOGGED_OUT,
    &PROFILE_PREFS_EDIT_FAILED,
    &PROFILE_LOGOUT_FAILED,
    &PROFILE_LOGOUT_RESTORE_FAILED,
    &PROFILE_LOGIN_KEY_RESET_FAILED,
    &PROFILE_STARTED,
    &PROFILE_START_FAILED,
    &PROFILE_CHANGED,
    &PROFILE_REMOVED,
    &PROFILE_FOLDER_REMOVE_FAILED,
    &HINT_REMOVE_FAILED,
    &OVERLAY_STACK_PAST_DEADLINE,
    &PROFILE_LOCK_PAST_STOP_DEADLINE,
    &OVERLAY_STACK_CLOSE_STOPPED,
    &KEY_UPDATE_FAILED,
    &INBOUND_CONNECTION_CLOSED,
    &INBOUND_LINK_CLOSED,
    &LINK_MANAGER_LOCK_POISONED,
    &LINK_FLOW_CANCEL_FAILED,
    &STREAM_BODY_WITHOUT_FRAME,
    &OVERLAY_HINT_SAVE_FAILED,
    &SESSION_DIALED,
    &DIAL_CANDIDATE,
    &IPC_CONNECTION_ERROR,
    &IPC_CLIENT_LEFT_OVERLAY_LINK,
    &IPC_CLIENT_DATA_IN_OVERLAY_LINK,
    &IPC_CLIENT_LEFT_LINK,
    &IPC_CLIENT_DATA_IN_LINK,
    &IPC_CLIENT_ENDED_LINK_AT_CARD,
    &IPC_CLIENT_ENDED_LINK,
    &HOLDER_UNAVAILABLE,
    &HOLDER_RESTARTED,
    &HOLDER_RESTART_FAILED,
    &HOLDER_RESTART_ANSWER_FAILED,
    &PATH_EXCHANGE_STOPPED,
    &NODE_CLOSE_STOPPED,
    &NODE_SERVER_STARTED,
    &NODE_SERVER_CLOSED,
    &EASYTIER_RPC_FAILED,
    &DISCOVERY_LOST,
    &DISCOVERY_RESTORED,
    &REGISTRATION_LOST,
    &REGISTRATION_ESTABLISHED,
    &REGISTRATION_NAME_COLLISION,
    &REGISTRATION_REBUILD,
    &BROWSE_REPORT,
    &POINT_DISCOVERED,
    &LINK_STATE_UNREADABLE,
    &LINK_STATE_CORRUPT,
    &LINK_STATE_WRITE_FAILED,
    &RETIRED_STATE_MOVE_FAILED,
    &RETIRED_STATE_REMOVE_FAILED,
    &STATE_METADATA_READ_FAILED,
    &STATE_READ_FAILED,
    &LINK_FLOW_ENDED,
    &FAILURE_COUNTER_RESET_FAILED,
    &FAILURE_COUNTER_SAVE_FAILED,
    &INBOUND_CONNECTION_CLOSED_PEER,
    &INBOUND_OTHER_WIRE_VERSION,
    &FILES_REQUEST,
    &AGENT_ADDED,
    &AGENT_CHANGED,
    &AGENT_REMOVED,
    &FILES_WRITE_ENDED,
    &CLIPBOARD_DISPLAY_CONNECTED,
    &CLIPBOARD_PASTEBOARD_EXCEPTION,
    &KERNEL_EVENTS_UNAVAILABLE,
    &KERNEL_EVENTS_OPEN_STOPPED,
    &HOST_INTERFACE_EVENTS_STOPPED,
    &WATCH_FIELD_UNENCODABLE,
    &WATCH_ROW_UNENCODABLE,
    &CLIENT_CONNECT_FAILED,
];

/// The placeholder names that carry a display name or an absolute path.
/// None of them may appear at `info` or above.
pub const PRIVATE_PLACEHOLDERS: &[&str] = &[
    "name",
    "display_name",
    "home",
    "path",
    "abs_path",
    "absolute_path",
    "dir",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// No line at `info`, `warn`, or `error` carries a display name, a
    /// home path, or an absolute path placeholder. A Point is its short
    /// ID and a file is its relative path at those levels.
    ///
    /// Falsification: add `{name}` to `SERVICE_STARTED`. The test goes
    /// RED and names that template.
    #[test]
    fn info_lines_carry_no_name_or_home() {
        assert!(!LINES.is_empty());
        let mut offenders = Vec::new();
        for line in LINES {
            if line.level > Level::INFO {
                continue;
            }
            for placeholder in line.placeholders() {
                if PRIVATE_PLACEHOLDERS.contains(&placeholder) {
                    offenders.push(format!("{{{placeholder}}} in {:?}", line.template));
                }
            }
            if line.template.contains("/home") || line.template.contains('~') {
                offenders.push(format!("a home path in {:?}", line.template));
            }
        }
        assert!(
            offenders.is_empty(),
            "private placeholders at info or above: {offenders:?}"
        );
    }

    /// Every `pub const` line of this file is in [`LINES`] once, so the
    /// privacy test above reads every line.
    ///
    /// Falsification: remove `&CLIPBOARD_DISPLAY_CONNECTED` from `LINES`.
    /// The test goes RED and names that line.
    #[test]
    fn every_catalog_line_is_in_the_table() {
        let source = include_str!("catalog.rs");
        let table_start = source.find("pub const LINES").expect("the table");
        let table_end = table_start + source[table_start..].find("];").expect("the table end");
        let table = &source[table_start..table_end];
        let mut names = Vec::new();
        for line in source[..table_start].lines() {
            let Some(rest) = line.strip_prefix("pub const ") else {
                continue;
            };
            let Some((name, kind)) = rest.split_once(':') else {
                continue;
            };
            if kind.trim_start().starts_with("Line =") {
                names.push(name.trim().to_string());
            }
        }
        let missing: Vec<&String> = names
            .iter()
            .filter(|name| !table.contains(&format!("&{name},")))
            .collect();
        assert!(missing.is_empty(), "lines outside LINES: {missing:?}");
        assert_eq!(names.len(), LINES.len(), "{names:?}");
    }

    /// The table lists a `debug` line with a name, so the level check of
    /// the test above is real.
    #[test]
    fn debug_lines_may_carry_a_name() {
        assert_eq!(SERVICE_DISPLAY_NAME.level, Level::DEBUG);
        assert_eq!(SERVICE_DISPLAY_NAME.placeholders(), vec!["name"]);
        assert!(LINES.contains(&&SERVICE_DISPLAY_NAME));
    }

    /// Every placeholder of every template has a name, and every
    /// template of the table appears once.
    #[test]
    fn templates_are_well_formed_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for line in LINES {
            assert!(seen.insert(line.template), "twice: {:?}", line.template);
            let opens = line.template.matches('{').count();
            let closes = line.template.matches('}').count();
            assert_eq!(opens, closes, "{:?}", line.template);
            assert_eq!(line.placeholders().len(), opens, "{:?}", line.template);
            for placeholder in line.placeholders() {
                assert!(
                    !placeholder.is_empty()
                        && placeholder
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c == '_'),
                    "{placeholder:?} in {:?}",
                    line.template
                );
            }
        }
    }

    /// The render replaces each placeholder by its argument and leaves
    /// an argument without a placeholder out.
    #[test]
    fn render_substitutes_placeholders() {
        let text = SERVICE_READY.render(&[
            ("short_id", &ShortId::new("abcdefghijkl")),
            ("port", &11010),
            ("extra", &"unused"),
        ]);
        assert_eq!(text, "service ready: abcdefghijkl port 11010");
        let text = SERVICE_READY.render(&[("port", &1)]);
        assert_eq!(text, "service ready: {short_id} port 1");
        assert_eq!(DISCOVERY_RESTORED.render(&[]), "discovery restored");
    }

    /// A relative path strips the data directory; a path outside it
    /// keeps the file name only.
    #[test]
    fn rel_path_hides_the_folder_above_the_data_dir() {
        let base = Path::new("/home/someone/.local/share/looptier");
        let inside = base.join("link-state.json");
        assert_eq!(RelPath::new(base, &inside).to_string(), "link-state.json");
        let nested = base.join("networks").join("abc").join("secret");
        assert_eq!(
            RelPath::new(base, &nested).to_string(),
            "networks/abc/secret"
        );
        let outside = Path::new("/home/someone/Documents/notes.txt");
        assert_eq!(RelPath::new(base, outside).to_string(), "notes.txt");
        assert_eq!(RelPath::file_name(Path::new("/")).to_string(), "");
    }

    /// A relative text drops the data directory from each path under it.
    /// It writes the folder alone as `.` and keeps a longer folder name.
    ///
    /// Falsification: let `replace_folder` return the text unchanged. The
    /// first assertion goes RED.
    #[test]
    fn rel_text_hides_the_folder_above_the_data_dir() {
        let base = Path::new("/srv/someone/.local/share/looptier");
        let text = "bind IPC socket /srv/someone/.local/share/looptier/lptr.sock: too long";
        assert_eq!(
            RelText::new(base, text).to_string(),
            "bind IPC socket lptr.sock: too long"
        );
        assert_eq!(
            RelText::new(
                base,
                "create data directory /srv/someone/.local/share/looptier: denied"
            )
            .to_string(),
            "create data directory .: denied"
        );
        let longer =
            "open /srv/someone/.local/share/looptier2/x and /x/srv/someone/.local/share/looptier/y";
        assert_eq!(RelText::new(base, longer).to_string(), longer);
        assert_eq!(
            replace_folder(
                "read /home/kim/notes: denied",
                Path::new("/home/kim"),
                "~/",
                "~"
            ),
            "read ~/notes: denied"
        );
        assert_eq!(replace_folder("a / b", Path::new("/"), "", "."), "a / b");
    }

    /// The emit macro renders the line at the level of the catalog.
    #[test]
    fn emit_uses_the_level_of_the_line() {
        let ((), events) = crate::capture::lines(|| {
            crate::emit!(SERVICE_READY, short_id = ShortId::new("abc"), port = 7);
            crate::emit!(SERVICE_DISPLAY_NAME, name = "Kimi's Laptop");
            crate::emit!(target: "lptr::tsnet", DISCOVERY_RESTORED);
        });
        assert_eq!(
            events,
            vec![
                (Level::INFO, "service ready: abc port 7".to_string()),
                (Level::DEBUG, "display name: Kimi's Laptop".to_string()),
                (Level::INFO, "discovery restored".to_string()),
            ]
        );
    }
}
