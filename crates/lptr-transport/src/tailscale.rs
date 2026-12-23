//! Embedded Tailscale stack via the libtailscale c-archive FFI.
//!
//! Each `TailscaleNode` owns one tsnet instance. Blocking FFI calls
//! (dial, listen, accept) run on a dedicated thread via
//! `spawn_blocking`. The node runs entirely in userspace: no TUN
//! device, no root, no external daemon.
//!
//! Six overlay Go files carry the calls that the vendored FFI does
//! not offer. The build script of this crate stages them next to the
//! submodule source.
//!
//! * `go/looptier_dial.go` gives the dial a deadline. The upstream
//!   `tailscale_dial` dials with `context.Background()`. A peer that
//!   never answers therefore holds the FFI call and its blocking
//!   thread forever. The file also puts the dialed connection under
//!   the connection record of the overlay. It holds the dial under
//!   the lifecycle gate of the node as well.
//! * `go/looptier_listener.go` owns the accept path and the
//!   connections of a node. The upstream accept path borrows the
//!   descriptor number of this side. The upstream connection record
//!   carries that number as its key.
//! * `go/looptier_logs.go` turns the log upload of every node off, and
//!   routes both node loggers to one file descriptor.
//! * `go/looptier_node.go` gives the join a cancel point, and closes a
//!   node whatever its join did.
//! * `go/looptier_peers.go` follows the peers, the state, and the
//!   health of a node, with the path of each peer.
//! * `go/looptier_login.go` starts a node without the tailnet wait. It
//!   also holds the login, the logout, and the prefs edit of a node.
//!
//! Each node writes its own log into a [`NodeLog`]. The record keeps
//! the last lines in memory and names the cause of a failed join.
//! LoopTier writes no node log to a file. The node itself keeps a
//! small log ring in its state directory, and it uploads nothing.

#![cfg(feature = "net-tailscale")]

use crate::stack::{NetworkStack, OverlayPeer, PathKind, StackState};
use crate::{Connection, TransportError};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// FFI declarations from tailscale.h
// ---------------------------------------------------------------------------

type TailscaleHandle = c_int;
type TailscaleConn = c_int;
type TailscaleListener = c_int;

// SAFETY: these are the stable C functions exported by the libtailscale
// c-archive. The Go runtime serializes access to the global handle
// table. Each function's preconditions are documented at the call site.
unsafe extern "C" {
    fn tailscale_new() -> TailscaleHandle;
    fn tailscale_set_dir(sd: TailscaleHandle, dir: *const c_char) -> c_int;
    fn tailscale_set_hostname(sd: TailscaleHandle, hostname: *const c_char) -> c_int;
    fn tailscale_set_authkey(sd: TailscaleHandle, authkey: *const c_char) -> c_int;
    fn tailscale_set_control_url(sd: TailscaleHandle, control_url: *const c_char) -> c_int;
    fn tailscale_set_ephemeral(sd: TailscaleHandle, ephemeral: c_int) -> c_int;
    fn tailscale_getips(sd: TailscaleHandle, buf: *mut c_char, buflen: usize) -> c_int;
    /// The tracked log route from the overlay file `go/looptier_logs.go`.
    ///
    /// The upstream `tailscale_set_logfd` covers the backend logger
    /// only. The node writes its state lines and its authentication
    /// URL through a second logger, which falls back to the process
    /// error output. This form sets both loggers, and it keeps the
    /// file for `TsnetCloseAlways`.
    #[link_name = "TsnetSetLogFDTracked"]
    fn tailscale_set_logfd_tracked(sd: TailscaleHandle, fd: c_int) -> c_int;
    /// The tracked join from the overlay file `go/looptier_node.go`.
    ///
    /// The upstream `tailscale_up` waits on a context that never ends,
    /// and it marks the node as started on success only. This form
    /// starts the node first and waits on a context that
    /// `TsnetCloseAlways` cancels.
    #[link_name = "TsnetUpTracked"]
    fn tailscale_up_tracked(sd: TailscaleHandle) -> c_int;
    /// The unconditional close from the overlay file
    /// `go/looptier_node.go`.
    ///
    /// The upstream `tailscale_close` skips the close of a node whose
    /// join never returned. This form cancels the join, closes the
    /// node, and closes the log route.
    #[link_name = "TsnetCloseAlways"]
    fn tailscale_close_always(sd: TailscaleHandle) -> c_int;
    /// The log upload state from the overlay file
    /// `go/looptier_logs.go`.
    ///
    /// It returns 1 when no embedded node uploads its log.
    #[link_name = "TsnetLogUploadDisabled"]
    fn tailscale_log_upload_disabled() -> c_int;
    /// The node count from the overlay file `go/looptier_node.go`.
    ///
    /// The node table of the Go package is otherwise invisible from
    /// this side. The count names a node that a failed setup left
    /// behind.
    #[link_name = "TsnetTrackedCount"]
    fn tailscale_tracked_count() -> c_int;
    /// The server close count from the overlay file
    /// `go/looptier_node.go`.
    ///
    /// The close of the tsnet server itself leaves no other mark on
    /// this side: the node table, the cancel of the join, and the
    /// close of the log route all happen without it. The count names
    /// the calls that returned.
    #[link_name = "TsnetServerCloseCount"]
    fn tailscale_server_close_count() -> c_int;
    /// The bounded dial from the overlay file `go/looptier_dial.go`.
    ///
    /// The upstream `tailscale_dial` dials with `context.Background()`,
    /// so the call never returns while the node retries a peer. This
    /// function takes a deadline. The upstream `tailscale.c` has no
    /// wrapper for it, so the binding uses the name of the Go export.
    /// The archive exports the symbol with C linkage, the same way as
    /// every other `//export` function of the package.
    ///
    /// The connection of the call also takes the connection record of
    /// the overlay. The upstream record carries the descriptor number
    /// of this side as its key. This side closes that number at the
    /// end of the connection. A second dial can then take the number
    /// before the upstream cleanup runs.
    #[link_name = "TsnetDialTimeout"]
    fn tailscale_dial_timeout(
        sd: TailscaleHandle,
        network: *const c_char,
        addr: *const c_char,
        timeout_ms: c_int,
        conn_out: *mut TailscaleConn,
    ) -> c_int;
    /// The tracked listen from the overlay file
    /// `go/looptier_listener.go`.
    ///
    /// The upstream `tailscale_listen` gives this side one end of a
    /// socket set. The upstream `tailscale_accept` then receives on
    /// that same number. This side owns the number, so a close here
    /// can free it under the accept call of the Go side. This form
    /// keeps the accept path on descriptors of the Go side.
    #[link_name = "TsnetListenTracked"]
    fn tailscale_listen_tracked(
        sd: TailscaleHandle,
        network: *const c_char,
        addr: *const c_char,
        listener_out: *mut TailscaleListener,
    ) -> c_int;
    /// The tracked accept from the overlay file
    /// `go/looptier_listener.go`.
    ///
    /// The call receives on a duplicate that the Go side owns. It
    /// never reads the descriptor number of this side.
    #[link_name = "TsnetAcceptTracked"]
    fn tailscale_accept_tracked(listener: TailscaleListener, conn_out: *mut TailscaleConn)
    -> c_int;
    /// The peer of a tracked accept from the overlay file
    /// `go/looptier_listener.go`.
    ///
    /// The call takes the descriptor of one accept of this side. It
    /// writes the tailnet address of the peer, without a port, as a
    /// NUL-terminated text.
    ///
    /// The upstream `tailscale_get_remote_addr` reads the upstream
    /// listener table. A tracked listener stands outside that table,
    /// so the upstream call reports `EBADF` for every connection of
    /// the overlay file.
    #[link_name = "TsnetRemoteAddrTracked"]
    fn tailscale_remote_addr_tracked(conn: TailscaleConn, buf: *mut c_char, buflen: usize)
    -> c_int;
    /// The tracked listener close from the overlay file
    /// `go/looptier_listener.go`.
    ///
    /// The call ends every accept of the listener, stops its accept
    /// loop, and closes the descriptors of the Go side. This side
    /// closes its own descriptor after the call returns.
    #[link_name = "TsnetListenerCloseTracked"]
    fn tailscale_listener_close_tracked(listener: TailscaleListener) -> c_int;
    fn tailscale_status_json(sd: TailscaleHandle, json_out: *mut *mut c_char) -> c_int;
    /// The peer subscription from the overlay file
    /// `go/looptier_peers.go`.
    ///
    /// The call takes the write end of a pipe in every case. On success
    /// a goroutine writes one frame per report of the node and closes the
    /// descriptor at its end. An error closes the descriptor at once.
    #[link_name = "TsnetWatchPeers"]
    fn tailscale_watch_peers(sd: TailscaleHandle, fd: c_int) -> c_int;
    /// The start without the tailnet wait from the overlay file
    /// `go/looptier_login.go`.
    ///
    /// A node without a key then asks the control server for a login
    /// URL. The call keeps the lifecycle rules of the tracked join.
    #[link_name = "TsnetStartTracked"]
    fn tailscale_start_tracked(sd: TailscaleHandle) -> c_int;
    /// The login through the browser from the overlay file
    /// `go/looptier_login.go`.
    #[link_name = "TsnetLoginInteractive"]
    fn tailscale_login_interactive(
        sd: TailscaleHandle,
        control_url: *const c_char,
        hostname: *const c_char,
        timeout_ms: c_int,
    ) -> c_int;
    /// The login with an auth key from the overlay file
    /// `go/looptier_login.go`.
    #[link_name = "TsnetLoginWithKey"]
    fn tailscale_login_with_key(
        sd: TailscaleHandle,
        key: *const c_char,
        control_url: *const c_char,
        hostname: *const c_char,
        timeout_ms: c_int,
    ) -> c_int;
    /// The end of a login with an auth key from the overlay file
    /// `go/looptier_login.go`.
    ///
    /// The node builds its control client again, without the key.
    #[link_name = "TsnetEndKeyLogin"]
    fn tailscale_end_key_login(sd: TailscaleHandle, timeout_ms: c_int) -> c_int;
    /// The logout from the overlay file `go/looptier_login.go`.
    #[link_name = "TsnetLogout"]
    fn tailscale_logout(sd: TailscaleHandle, timeout_ms: c_int) -> c_int;
    /// The prefs edit from the overlay file `go/looptier_login.go`.
    ///
    /// The text holds an `ipn.MaskedPrefs` in its JSON form.
    #[link_name = "TsnetEditPrefs"]
    fn tailscale_edit_prefs(
        sd: TailscaleHandle,
        masked_json: *const c_char,
        timeout_ms: c_int,
    ) -> c_int;
    fn tailscale_errmsg(sd: TailscaleHandle, buf: *mut c_char, buflen: usize) -> c_int;
}

// The knobs and the observers of the overlay file
// `go/looptier_testhooks.go`.
//
// The Go build tag `looptier_testhooks` holds these exports. The
// build script passes that tag. It also sets the cfg flag
// `looptier_test_hooks` for this crate. One condition drives both:
// the cargo feature `tsnet-test-hooks`. An archive of any other build
// carries none of these symbols, and the flag then hides every
// declaration below. One decision therefore covers the two sides.
//
// SAFETY: each function reads one counter or one table of the Go
// package under the lock of that package. The listener hooks work on
// the listener record of the same package.
#[cfg(looptier_test_hooks)]
unsafe extern "C" {
    /// The lifecycle phase of one node in the overlay.
    #[link_name = "TsnetTrackedPhase"]
    fn tailscale_tracked_phase(sd: TailscaleHandle) -> c_int;
    /// The count of log files that the overlay made.
    #[link_name = "TsnetLogFilesCreated"]
    fn tailscale_log_files_created() -> c_int;
    /// The return code of the last join call of the overlay.
    #[link_name = "TsnetLastUpCode"]
    fn tailscale_last_up_code() -> c_int;
    /// Hold the next accept call in its window.
    #[link_name = "TsnetAcceptHoldArm"]
    fn tailscale_accept_hold_arm() -> c_int;
    /// Wait for an accept call to enter the window.
    #[link_name = "TsnetAcceptHoldWait"]
    fn tailscale_accept_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held accept call go on.
    #[link_name = "TsnetAcceptHoldRelease"]
    fn tailscale_accept_hold_release() -> c_int;
    /// Build one listener record without a tailnet listener.
    #[link_name = "TsnetListenTestRecord"]
    fn tailscale_listen_test_record(listener_out: *mut TailscaleListener) -> c_int;
    /// Send one descriptor through a listener record.
    #[link_name = "TsnetSendTestConn"]
    fn tailscale_send_test_conn(listener: TailscaleListener, fd: c_int) -> c_int;
    /// Send one descriptor with a part of a record.
    #[link_name = "TsnetSendShortTestConn"]
    fn tailscale_send_short_test_conn(listener: TailscaleListener, fd: c_int) -> c_int;
    /// Send one whole record with a count of descriptors.
    #[link_name = "TsnetSendRightsTestConn"]
    fn tailscale_send_rights_test_conn(
        listener: TailscaleListener,
        fds: *const c_int,
        count: c_int,
    ) -> c_int;
    /// The count of listener records of the overlay.
    #[link_name = "TsnetTrackedListenerCount"]
    fn tailscale_tracked_listener_count() -> c_int;
    /// Build one listener record for a probe of its retirement.
    #[link_name = "TsnetListenProbeRecord"]
    fn tailscale_listen_probe_record(listener_out: *mut TailscaleListener) -> c_int;
    /// The parts of the probe record that stay open.
    #[link_name = "TsnetListenProbeOpenParts"]
    fn tailscale_listen_probe_open_parts() -> c_int;
    /// Build one connection of the accept path and forward it.
    #[link_name = "TsnetTestTrackedConn"]
    fn tailscale_test_tracked_conn(
        listener: TailscaleListener,
        peer_out: *mut c_int,
        id_out: *mut libc::c_ulonglong,
    ) -> c_int;
    /// Give the number of the last forwarded connection to a second
    /// forwarded connection.
    #[link_name = "TsnetTestReuseConnNumber"]
    fn tailscale_test_reuse_conn_number(
        listener: TailscaleListener,
        peer_out: *mut c_int,
        id_out: *mut libc::c_ulonglong,
    ) -> c_int;
    /// Build one connection of the dial path.
    #[link_name = "TsnetTestDialConn"]
    fn tailscale_test_dial_conn(
        peer_out: *mut c_int,
        conn_out: *mut TailscaleConn,
        id_out: *mut libc::c_ulonglong,
    ) -> c_int;
    /// Give the number of one dialed connection to a second dialed
    /// connection.
    #[link_name = "TsnetTestReuseDialConn"]
    fn tailscale_test_reuse_dial_conn(
        number: TailscaleConn,
        peer_out: *mut c_int,
        conn_out: *mut TailscaleConn,
        id_out: *mut libc::c_ulonglong,
    ) -> c_int;
    /// The cleanup count of one connection record.
    #[link_name = "TsnetTestConnCleanups"]
    fn tailscale_test_conn_cleanups(id: libc::c_ulonglong) -> c_int;
    /// The count of copy goroutines of one connection record that
    /// reached their end.
    #[link_name = "TsnetTestConnCopyExits"]
    fn tailscale_test_conn_copy_exits(id: libc::c_ulonglong) -> c_int;
    /// The count of connection records of the overlay.
    #[link_name = "TsnetTrackedConnCount"]
    fn tailscale_tracked_conn_count() -> c_int;
    /// Hold the next cleanup of one connection record.
    #[link_name = "TsnetConnCleanupHoldArm"]
    fn tailscale_conn_cleanup_hold_arm(id: libc::c_ulonglong) -> c_int;
    /// Wait for the cleanup to enter the hold.
    #[link_name = "TsnetConnCleanupHoldWait"]
    fn tailscale_conn_cleanup_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held cleanup go on.
    #[link_name = "TsnetConnCleanupHoldRelease"]
    fn tailscale_conn_cleanup_hold_release() -> c_int;
    /// Hold the next dial inside its lifecycle gate.
    #[link_name = "TsnetDialHoldArm"]
    fn tailscale_dial_hold_arm() -> c_int;
    /// Wait for a dial to enter the hold.
    #[link_name = "TsnetDialHoldWait"]
    fn tailscale_dial_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held dial go on.
    #[link_name = "TsnetDialHoldRelease"]
    fn tailscale_dial_hold_release() -> c_int;
    /// The count of tsnet server closes of the overlay that began.
    #[link_name = "TsnetServerCloseStarts"]
    fn tailscale_server_close_starts() -> c_int;
    /// Hold the next node close at the recheck of the dial count.
    #[link_name = "TsnetDrainRecheckHoldArm"]
    fn tailscale_drain_recheck_hold_arm() -> c_int;
    /// Wait for a node close to enter the hold.
    #[link_name = "TsnetDrainRecheckHoldWait"]
    fn tailscale_drain_recheck_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held node close go on.
    #[link_name = "TsnetDrainRecheckHoldRelease"]
    fn tailscale_drain_recheck_hold_release() -> c_int;
    /// The count of server closes that the overlay gave to the last
    /// dial of a node.
    #[link_name = "TsnetDeferredServerCloses"]
    fn tailscale_deferred_server_closes() -> c_int;
    /// Hold the next deferred close before the close of its server.
    #[link_name = "TsnetDeferredCloseHoldArm"]
    fn tailscale_deferred_close_hold_arm() -> c_int;
    /// Wait for a deferred close to enter the hold.
    #[link_name = "TsnetDeferredCloseHoldWait"]
    fn tailscale_deferred_close_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held deferred close go on.
    #[link_name = "TsnetDeferredCloseHoldRelease"]
    fn tailscale_deferred_close_hold_release() -> c_int;
    /// Hold the next deferred close before its log file close.
    #[link_name = "TsnetDeferredLogCloseHoldArm"]
    fn tailscale_deferred_log_close_hold_arm() -> c_int;
    /// Wait for a deferred close to enter the log file hold.
    #[link_name = "TsnetDeferredLogCloseHoldWait"]
    fn tailscale_deferred_log_close_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held deferred close go on to its log file close.
    #[link_name = "TsnetDeferredLogCloseHoldRelease"]
    fn tailscale_deferred_log_close_hold_release() -> c_int;
    /// Make the next deferred close report a failure.
    #[link_name = "TsnetFailNextDeferredClose"]
    fn tailscale_fail_next_deferred_close() -> c_int;
    /// The count of pending server closes that a last dial took.
    #[link_name = "TsnetPendingCloseTransfers"]
    fn tailscale_pending_close_transfers() -> c_int;
    /// The count of node log files that the overlay closed.
    #[link_name = "TsnetLogFileCloses"]
    fn tailscale_log_file_closes() -> c_int;
    /// Hold the next forwarding step before its send.
    #[link_name = "TsnetForwardHoldArm"]
    fn tailscale_forward_hold_arm() -> c_int;
    /// Wait for a forwarding step to enter the hold.
    #[link_name = "TsnetForwardHoldWait"]
    fn tailscale_forward_hold_wait(bound_ms: c_int) -> c_int;
    /// Let the held forwarding step go on.
    #[link_name = "TsnetForwardHoldRelease"]
    fn tailscale_forward_hold_release() -> c_int;
    /// The cleanup count of every connection record of the process.
    #[link_name = "TsnetTestConnCleanupTotal"]
    fn tailscale_test_conn_cleanup_total() -> c_int;
    /// The count of copy goroutines of the process that ended.
    #[link_name = "TsnetTestConnCopyExitTotal"]
    fn tailscale_test_conn_copy_exit_total() -> c_int;
}

/// The return code of an abandoned join from the overlay.
///
/// `TsnetUpTracked` gives this code when the caller closed the node
/// before the join or during it. The node is then closed or closing,
/// and it holds no failure of its own. Every other failure code names
/// a node error, and the caller reads that text with
/// `tailscale_errmsg`.
const JOIN_ABANDONED_CODE: c_int = libc::ECANCELED;

/// The return code of a log route that came too late.
///
/// The overlay takes a log route in the created phase of the node
/// only. A later route would write the logger fields of the node. The
/// start of that node reads the same fields, and a live node writes
/// its log through them. The overlay gives this code for such a call.
/// It makes no file, so the caller keeps the descriptor.
#[cfg(unix)]
const LOG_ROUTE_BUSY_CODE: c_int = libc::EBUSY;

/// The start of the health text of a failed login.
///
/// The node keeps the error of its last login in its health list. The
/// text reads "You are logged out. The last login error was: <error>"
/// (`health/warnings.go`, the login state warning). A refused key and
/// an unreachable control server both give that text.
const LOGIN_ERROR_PREFIX: &str = "You are logged out. The last login error was:";

/// Map one status snapshot to a stack state.
///
/// The vendored node reports the backend state as one of seven strings:
/// "NoState", "InUseOtherUser", "NeedsLogin", "NeedsMachineAuth",
/// "Stopped", "Starting", and "Running". "NoState" and "Starting" are
/// transitional. "NeedsLogin" waits for a login, and "NeedsMachineAuth"
/// waits for the approval of an admin. "Stopped" names a node whose
/// prefs do not want it to run. The other states map to an error with
/// a reason.
///
/// A login error in the health list wins over every backend state but
/// "Running". The node then reads as an error with that text. A running
/// node keeps its tailnet when its control server goes away. It then
/// stays joined, and its health texts name the login error.
///
/// Known gap: the node reports "Starting" both for a slow join and for
/// a control server that went away after the login. The status offers
/// no field that separates the two, so such a node keeps the join state.
fn state_from_status(status: &serde_json::Value) -> StackState {
    let backend = status
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("NoState");
    if backend != "Running"
        && let Some(text) = login_error(status)
    {
        return StackState::Error(text);
    }
    match backend {
        "Running" => StackState::Joined,
        // "NoState" means the backend holds no profile yet. Both
        // states can still become "Running".
        "NoState" | "Starting" => StackState::Joining,
        "NeedsLogin" => StackState::NeedsAuth,
        "NeedsMachineAuth" => StackState::WaitingForApproval,
        // The prefs of the node do not want it to run. The node keeps
        // its keys, and a prefs edit starts it again.
        "Stopped" => StackState::Stopped,
        // Another user account holds the backend.
        "InUseOtherUser" => {
            StackState::Error(health_reason(status, "another user account holds the node"))
        }
        // A state that this version does not know. Report it instead
        // of hiding it behind a join state.
        other => StackState::Error(health_reason(
            status,
            &format!("the node reports an unknown state: {other}"),
        )),
    }
}

/// The login error text of the health list of one status, if any.
fn login_error(status: &serde_json::Value) -> Option<String> {
    status
        .get("Health")
        .and_then(|v| v.as_array())?
        .iter()
        .filter_map(|v| v.as_str())
        .find(|text| text.starts_with(LOGIN_ERROR_PREFIX))
        .map(str::to_string)
}

/// The path kind and the relay of one peer of a status.
///
/// The rule is the rule of `tailscale status` (`cmd/tailscale/cli/
/// status.go`). A peer that sent no packet lately (`Active` false) has
/// no path. An active peer with a DERP region and no other address is
/// relayed by that region. An active peer with a current address is
/// direct. An active peer with a peer-relay address is relayed by that
/// address.
fn path_of_peer(peer: &serde_json::Value) -> (Option<PathKind>, Option<String>) {
    let text = |key: &str| {
        peer.get(key)
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let active = peer
        .get("Active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !active {
        return (None, None);
    }
    let (cur_addr, peer_relay, region) = (text("CurAddr"), text("PeerRelay"), text("Relay"));
    match (cur_addr, peer_relay, region) {
        (None, None, Some(region)) => (Some(PathKind::Relay), Some(region)),
        (Some(_), _, _) => (Some(PathKind::Direct), None),
        (None, Some(address), _) => (Some(PathKind::Relay), Some(address)),
        (None, None, None) => (None, None),
    }
}

/// Map the peer table of one status snapshot to overlay peer rows.
///
/// A peer without a tailnet address is no dial candidate, so it gets no
/// row. That rule holds the `OverlayPeer` address invariant at the
/// source. A node in the "Stopped" state has no peers. It sends no
/// packet, and its peer table is the last one it knew.
fn peers_from_status(status: &serde_json::Value) -> Vec<OverlayPeer> {
    if status.get("BackendState").and_then(|v| v.as_str()) == Some("Stopped") {
        return Vec::new();
    }
    let peer_map = match status.get("Peer").and_then(|v| v.as_object()) {
        Some(m) => m,
        None => return Vec::new(),
    };
    peer_map
        .values()
        .filter_map(|peer| {
            let address = peer
                .get("TailscaleIPs")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if address.is_empty() {
                return None;
            }
            let name = peer
                .get("HostName")
                .and_then(|v| v.as_str())
                .or_else(|| peer.get("DNSName").and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            let online = peer
                .get("Online")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (path, relay) = path_of_peer(peer);
            // The status carries no latency of a peer.
            Some(OverlayPeer {
                name,
                address,
                presence: if online { "online" } else { "offline" }.to_string(),
                path,
                relay,
                latency_ms: None,
            })
        })
        .collect()
}

/// Build the reason text for a failed backend state.
///
/// The status carries a health list. An empty list means the node
/// found no known problem, so the caller's default text applies.
fn health_reason(status: &serde_json::Value, default: &str) -> String {
    let problems: Vec<&str> = status
        .get("Health")
        .and_then(|v| v.as_array())
        .map(|items| items.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if problems.is_empty() {
        return default.to_string();
    }
    format!("{default}: {}", problems.join("; "))
}

/// The count of live node log reader threads.
///
/// One node holds one reader for the life of its log route. The count
/// falls back to zero when a node closes, so it shows that a node let
/// its route go.
static LIVE_LOG_READERS: AtomicUsize = AtomicUsize::new(0);

/// Return the count of live node log reader threads.
///
/// A node adds one reader at its start and removes it at its close. A
/// count above zero after the close of every node names a leak.
pub fn live_log_readers() -> usize {
    LIVE_LOG_READERS.load(Ordering::Relaxed)
}

/// The presence mark of one live log reader.
///
/// The mark counts down on every exit path of the reader, including a
/// panic.
struct LogReaderMark;

impl LogReaderMark {
    /// Count one more live reader.
    fn new() -> Self {
        LIVE_LOG_READERS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for LogReaderMark {
    fn drop(&mut self) {
        LIVE_LOG_READERS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Report whether every embedded node keeps its log at home.
///
/// The tsnet server always builds an uploader to the log service of
/// Tailscale. The overlay file `go/looptier_logs.go` turns that upload
/// off before the first node exists. This function reads the state
/// from the Go runtime.
///
/// The node still keeps a small log ring in its state directory.
pub fn log_upload_disabled() -> bool {
    // SAFETY: the function takes no argument and reads one
    // process-wide flag of the Go runtime.
    unsafe { tailscale_log_upload_disabled() == 1 }
}

/// Return the count of embedded nodes that this process holds.
///
/// One node enters the node table of the Go package at its creation
/// and leaves the table at its close. A count above the value from
/// before a failed setup names a node without an owner.
///
/// The table is otherwise invisible from this side, so a test reads
/// the count to assert that no setup path leaks a node.
pub fn tracked_nodes() -> usize {
    // SAFETY: the function takes no argument and reads the length of
    // one Go map under the lock of that map.
    let count = unsafe { tailscale_tracked_count() };
    count.max(0) as usize
}

/// Return the count of tsnet server closes that this process made.
///
/// The overlay counts each call of the server close that returned. A
/// close of a node that never started makes no such call, so it leaves
/// the count as it is.
///
/// The close of the server frees the netstack, the WireGuard engine,
/// the magic socket, and the local API listener of the node. Nothing
/// else on this side shows that the call ran, so a test reads the
/// count.
pub fn server_closes() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_server_close_count() };
    count.max(0) as usize
}

/// Return the count of node log files that the overlay made.
///
/// The overlay makes one file for each log route that it takes. A
/// rejected route makes none, and the caller then keeps its
/// descriptor. A test asserts that the count stands over such a call.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn log_files_created() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_log_files_created() };
    count.max(0) as usize
}

/// Return the code of the last join call of the overlay.
///
/// The join maps several codes to one error, so the code itself is
/// invisible from this side. A test of one branch of the join reads
/// it here.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn last_join_code() -> c_int {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    unsafe { tailscale_last_up_code() }
}

/// One listener of the overlay, for a test of the accept path.
///
/// The record carries the socket set, the duplicate of the receive
/// end, and the closed flag of a live listener. It carries no tailnet
/// listener, so a test needs no control server.
///
/// The value is the descriptor of this side. The test closes it, and
/// it calls [`close_test_listener`] before that close.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn open_test_listener() -> Option<c_int> {
    let mut ld: TailscaleListener = -1;
    // SAFETY: the overlay writes one descriptor into the pointer on
    // success, and it writes nothing on a failure.
    let rc = unsafe { tailscale_listen_test_record(&mut ld) };
    if rc != 0 { None } else { Some(ld) }
}

/// Send one descriptor through the listener `ld`.
///
/// The call mirrors the send step of the accept loop of the overlay.
/// The overlay takes the descriptor, so the caller must not close it.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn send_test_conn(ld: c_int, fd: c_int) -> bool {
    // SAFETY: `ld` names a listener record of the overlay, and `fd`
    // is a descriptor of this process.
    unsafe { tailscale_send_test_conn(ld, fd) == 0 }
}

/// Send one descriptor with a part of a record through `ld`.
///
/// The frame of the call is one byte shorter than a record. The
/// accept of that message therefore meets a short record, the state
/// that a split stream transfer leaves. The overlay takes the
/// descriptor, so the caller must not close it.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn send_short_test_conn(ld: c_int, fd: c_int) -> bool {
    // SAFETY: `ld` names a listener record of the overlay, and `fd`
    // is a descriptor of this process.
    unsafe { tailscale_send_short_test_conn(ld, fd) == 0 }
}

/// Send one whole record with the descriptors `fds` through `ld`.
///
/// A record of the accept path carries one descriptor. An empty slice
/// sends the frame without rights. A longer slice sends a message of
/// another shape. The overlay takes every descriptor, so the caller
/// must not close them.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn send_rights_test_conn(ld: c_int, fds: &[c_int]) -> bool {
    let Ok(count) = c_int::try_from(fds.len()) else {
        return false;
    };
    // An empty slice gives no pointer to the Go side.
    let ptr = if fds.is_empty() {
        std::ptr::null()
    } else {
        fds.as_ptr()
    };
    // SAFETY: `ld` names a listener record of the overlay. The pointer
    // names `count` descriptors of this process, or it is null for a
    // count of zero. The overlay reads that many values.
    unsafe { tailscale_send_rights_test_conn(ld, ptr, count) == 0 }
}

/// Take one connection from the listener `ld`.
///
/// It returns the descriptor of the connection, or the return code of
/// the overlay. The caller closes the descriptor.
///
/// The function belongs to the test hooks of the crate. The listen
/// call of the node uses the same overlay function.
#[cfg(looptier_test_hooks)]
pub fn accept_test_conn(ld: c_int) -> Result<c_int, c_int> {
    let mut conn: TailscaleConn = -1;
    // SAFETY: the overlay writes one descriptor into the pointer on
    // success, and it writes nothing on a failure.
    let rc = unsafe { tailscale_accept_tracked(ld, &mut conn) };
    if rc != 0 { Err(rc) } else { Ok(conn) }
}

/// Return the count of listener records that the overlay holds.
///
/// One listener enters the record table of the overlay at the listen.
/// It leaves the table at the retirement. A count above the value
/// from before a close names a listener without an owner.
///
/// The table is otherwise invisible from this side, so a test reads
/// the count. The test runner gives each test its own process. A
/// listener of one test therefore cannot move the count of another
/// test.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn tracked_listeners() -> usize {
    // SAFETY: the function takes no argument and reads the length of
    // one Go map under the lock of that map.
    let count = unsafe { tailscale_tracked_listener_count() };
    count.max(0) as usize
}

/// One listener of the overlay, for a probe of its retirement.
///
/// The record is the record of [`open_test_listener`]. It also holds
/// a network listener that counts its close calls. The overlay keeps
/// the identity of each descriptor of the Go side. A test then reads
/// the parts that stay open with [`probe_listener_parts`].
///
/// The value is the descriptor of this side. The test closes it.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn open_probe_listener() -> Option<c_int> {
    let mut ld: TailscaleListener = -1;
    // SAFETY: the overlay writes one descriptor into the pointer on
    // success. It closes that descriptor itself on a failure.
    let rc = unsafe { tailscale_listen_probe_record(&mut ld) };
    if rc != 0 { None } else { Some(ld) }
}

/// The parts of a probe listener that stay open (test hook).
///
/// A retirement of the listener must close each part. The Go side
/// holds a copy of the receive end and the send end. The record also
/// holds the network listener of the node.
#[cfg(looptier_test_hooks)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerParts {
    /// The Go copy of the receive end still names its socket.
    pub receive_copy: bool,
    /// The send end still names its socket.
    pub send_end: bool,
    /// The network listener took no close call.
    pub network_listener: bool,
}

/// Return the parts of the last probe listener that stay open.
///
/// A descriptor number that names another socket counts as closed.
/// A later descriptor then took the free number.
///
/// It returns `None` when no probe listener exists.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn probe_listener_parts() -> Option<ListenerParts> {
    // SAFETY: the function takes no argument and reads the probe of
    // the Go package under the lock of that probe.
    let bits = unsafe { tailscale_listen_probe_open_parts() };
    if bits < 0 {
        return None;
    }
    Some(ListenerParts {
        receive_copy: bits & 1 != 0,
        send_end: bits & 2 != 0,
        network_listener: bits & 4 != 0,
    })
}

/// One connection of the accept path, for a test of its ownership.
///
/// The overlay holds the record of the connection. The test reads the
/// marks of that record with [`test_conn_cleanups`] and
/// [`test_conn_copy_exits`].
#[cfg(looptier_test_hooks)]
pub struct TestConn {
    /// The far end of the connection of the test.
    ///
    /// The far end stands for the tailnet. A read of this descriptor
    /// gives the end of file when the overlay closed the connection.
    /// A close of it stands for a close from the tailnet. The test
    /// owns the descriptor, and the test closes it.
    pub peer_fd: c_int,
    /// The id of the connection record inside the overlay.
    pub id: u64,
}

/// One connection of the dial path, for a test of its ownership.
///
/// The overlay holds the record of the connection. The host program
/// owns the descriptor of the connection, exactly as it does after a
/// dial.
#[cfg(looptier_test_hooks)]
pub struct TestDialConn {
    /// The far end of the connection of the test.
    ///
    /// The far end stands for the tailnet, the same way as the field
    /// of [`TestConn`].
    pub peer_fd: c_int,
    /// The descriptor of the connection on this side.
    ///
    /// The dial gives this number to the host program. The test owns
    /// it, and the test closes it.
    pub host_fd: c_int,
    /// The id of the connection record inside the overlay.
    pub id: u64,
}

/// Build one connection of the accept path on the listener `ld`.
///
/// The overlay calls the forwarding step of its accept loop. That
/// step builds the record first. It then sends the descriptor of the
/// connection through the listener. The overlay keeps its copy of
/// that number until the accept reads the record. This side takes the
/// descriptor with [`accept_test_conn`].
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn open_test_conn(ld: c_int) -> Option<TestConn> {
    let mut peer_fd: c_int = -1;
    let mut id: libc::c_ulonglong = 0;
    // SAFETY: `ld` names a listener record of the overlay. The
    // overlay writes the two values on success only.
    let rc = unsafe { tailscale_test_tracked_conn(ld, &mut peer_fd, &mut id) };
    if rc != 0 {
        return None;
    }
    Some(TestConn { peer_fd, id })
}

/// Give the number of the last forwarded connection to a second
/// forwarded connection.
///
/// The accept closes the copy of the overlay after it reads the
/// record. A later socket set can then take that number, so the test
/// accepts the first connection before this call. The overlay holds
/// every lower number, so the second connection takes the number of
/// the first one. The call fails while the copy of the overlay still
/// holds the number.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn reuse_test_conn_number(ld: c_int) -> Option<TestConn> {
    let mut peer_fd: c_int = -1;
    let mut id: libc::c_ulonglong = 0;
    // SAFETY: `ld` names a listener record of the overlay. The
    // overlay writes the two values on success only.
    let rc = unsafe { tailscale_test_reuse_conn_number(ld, &mut peer_fd, &mut id) };
    if rc != 0 {
        return None;
    }
    Some(TestConn { peer_fd, id })
}

/// Build one connection of the dial path.
///
/// The overlay calls the connection step of its bounded dial. A
/// socket set stands for the connection of the tailnet, so the call
/// needs no control server. The live dial path runs in the overlay
/// test of the `lptr` crate, against the headscale fixture.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn open_test_dial_conn() -> Option<TestDialConn> {
    let mut peer_fd: c_int = -1;
    let mut host_fd: TailscaleConn = -1;
    let mut id: libc::c_ulonglong = 0;
    // SAFETY: the overlay writes the three values on success only.
    let rc = unsafe { tailscale_test_dial_conn(&mut peer_fd, &mut host_fd, &mut id) };
    if rc != 0 {
        return None;
    }
    Some(TestDialConn {
        peer_fd,
        host_fd,
        id,
    })
}

/// Give the number `host_fd` of one dialed connection to a second
/// dialed connection.
///
/// The caller gives the number away with the call: the overlay closes
/// it. The overlay then holds every lower number, so the second
/// dialed connection takes that number. The two connections carry the
/// same number, and the record of the first one must stay its own.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn reuse_test_dial_number(host_fd: c_int) -> Option<TestDialConn> {
    let mut peer_fd: c_int = -1;
    let mut second_fd: TailscaleConn = -1;
    let mut id: libc::c_ulonglong = 0;
    // SAFETY: `host_fd` is a descriptor of this process, and the
    // caller gives it away with the call. The overlay writes the
    // three values on success only.
    let rc =
        unsafe { tailscale_test_reuse_dial_conn(host_fd, &mut peer_fd, &mut second_fd, &mut id) };
    if rc != 0 {
        return None;
    }
    Some(TestDialConn {
        peer_fd,
        host_fd: second_fd,
        id,
    })
}

/// Return the cleanup count of one connection record.
///
/// The cleanup closes the Go end of the socket set and the
/// connection of the tailnet. It must run one time for one
/// connection.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn test_conn_cleanups(id: u64) -> usize {
    // SAFETY: the function takes one id and reads one Go map under
    // the lock of that map.
    let count = unsafe { tailscale_test_conn_cleanups(id) };
    count.max(0) as usize
}

/// Return the count of copy goroutines of one connection record that
/// reached their end.
///
/// One connection carries two copy goroutines. A close on either side
/// must end both of them, so the count must reach two. A goroutine
/// that parks on a read of a closed end leaves the count below that
/// value.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn test_conn_copy_exits(id: u64) -> usize {
    // SAFETY: the function takes one id and reads one Go map under
    // the lock of that map.
    let count = unsafe { tailscale_test_conn_copy_exits(id) };
    count.max(0) as usize
}

/// Return the count of connection records that the overlay holds.
///
/// One connection enters the record table of the overlay at its
/// start. It leaves the table in its cleanup. A count above the value
/// from before a closed connection names a connection without an
/// owner.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn tracked_conns() -> usize {
    // SAFETY: the function takes no argument and reads the length of
    // one Go map under the lock of that map.
    let count = unsafe { tailscale_tracked_conn_count() };
    count.max(0) as usize
}

/// Hold the next cleanup of the connection record `id` (test hook).
///
/// The cleanup of a record must find its own record. That rule holds
/// after a second connection took the descriptor number of the first
/// one. A test of that order arms the hold, waits with
/// [`wait_for_held_conn_cleanup`], and releases the cleanup with
/// [`release_held_conn_cleanup`].
///
/// An `id` of zero holds the next cleanup of any record. A test that
/// cannot name the record takes that form.
#[cfg(looptier_test_hooks)]
pub fn arm_conn_cleanup_hold(id: u64) {
    // SAFETY: the function takes one id and writes one field of the
    // Go package under the lock of that package.
    unsafe { tailscale_conn_cleanup_hold_arm(id) };
}

/// Wait until the cleanup enters the hold (test hook).
///
/// It reports whether the cleanup arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_conn_cleanup(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_conn_cleanup_hold_wait(ms) == 1 }
}

/// Let the held cleanup go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_conn_cleanup() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_conn_cleanup_hold_release() };
}

/// Hold the next dial inside its lifecycle gate (test hook).
///
/// The window stands between the gate of the node and the dial call
/// of the tsnet server. A test of the gate arms the hold, waits with
/// [`wait_for_held_dial`], and closes the node. It then releases the
/// dial with [`release_held_dial`].
#[cfg(looptier_test_hooks)]
pub fn arm_dial_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_dial_hold_arm() };
}

/// Wait until a dial enters its gate window (test hook).
///
/// It reports whether the dial arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_dial(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_dial_hold_wait(ms) == 1 }
}

/// Let the held dial go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_dial() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_dial_hold_release() };
}

/// Return the count of tsnet server closes that began (test hook).
///
/// [`server_closes`] counts the calls that returned. A call in flight
/// leaves that count as it is. This count rises before the call.
///
/// A test of the drain path reads both counts. The close of the server
/// must not begin while a dial of that node stands in its gate.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn server_close_starts() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_server_close_starts() };
    count.max(0) as usize
}

/// Hold the next node close at the drain recheck (test hook).
///
/// The window stands between the drain bound of the close and the
/// recheck of the dial count. A dial can return inside that window.
/// The close of the server then stays in the call of the host
/// program. A test arms the hold, waits with
/// [`wait_for_held_drain_recheck`], and releases the dial. It then
/// releases the close with [`release_held_drain_recheck`].
#[cfg(looptier_test_hooks)]
pub fn arm_drain_recheck_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_drain_recheck_hold_arm() };
}

/// Wait until a node close enters the recheck window (test hook).
///
/// It reports whether the close arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_drain_recheck(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_drain_recheck_hold_wait(ms) == 1 }
}

/// Let the held node close go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_drain_recheck() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_drain_recheck_hold_release() };
}

/// Return the count of deferred server closes (test hook).
///
/// The close of a node can give the close of its server away. That
/// happens when the drain bound passed with a dial in flight. The last
/// dial of the node then takes it. The overlay counts each such
/// answer.
///
/// The record of a node leaves the record table with its close. No
/// observer can therefore read the pending close of that record. A
/// test of the immediate path reads this count instead: the count must
/// stand.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn deferred_server_closes() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_deferred_server_closes() };
    count.max(0) as usize
}

/// Hold the next deferred close before the close of its server
/// (test hook).
///
/// The last dial of a node starts that close on a goroutine of its
/// own. The dial therefore returns at once. A test arms the hold,
/// releases the dial, and waits with
/// [`wait_for_held_deferred_close`]. The dial must report its result
/// while the hold stands. The test then releases the close with
/// [`release_held_deferred_close`].
#[cfg(looptier_test_hooks)]
pub fn arm_deferred_close_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_deferred_close_hold_arm() };
}

/// Wait until a deferred close enters its first hold (test hook).
///
/// It reports whether the close arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_deferred_close(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_deferred_close_hold_wait(ms) == 1 }
}

/// Let the held deferred close go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_deferred_close() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_deferred_close_hold_release() };
}

/// Hold the next deferred close before its log file close (test
/// hook).
///
/// The window stands between the close of the server and the close of
/// the log file. The close of the server writes its last lines through
/// the same route, so the file must close after it. A test arms the
/// hold, waits with [`wait_for_held_deferred_log_close`], and reads
/// the lines. It then releases the close with
/// [`release_held_deferred_log_close`].
#[cfg(looptier_test_hooks)]
pub fn arm_deferred_log_close_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_deferred_log_close_hold_arm() };
}

/// Wait until a deferred close enters the log file hold (test hook).
///
/// It reports whether the close arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_deferred_log_close(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_deferred_log_close_hold_wait(ms) == 1 }
}

/// Let the held deferred close go on to its log file close (test
/// hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_deferred_log_close() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_deferred_log_close_hold_release() };
}

/// Make the next deferred close report a failure (test hook).
///
/// The close of the server still runs. The hook changes the reported
/// result alone. The overlay then writes its failure line into the log
/// route of the node. A real close of a live server rarely fails, so a
/// test of that line needs this hook.
///
/// The request covers one close. The next close reports its own result
/// again.
#[cfg(looptier_test_hooks)]
pub fn fail_next_deferred_close() {
    // SAFETY: the function takes no argument and writes one atomic
    // flag of the Go runtime.
    unsafe { tailscale_fail_next_deferred_close() };
}

/// Return the count of pending server closes that a dial took (test
/// hook).
///
/// The close of a node can give the close of its server to the last
/// dial of that node. The overlay counts that transfer before it
/// starts the goroutine of the close. The count therefore stands when
/// the dial reports its result, and a test needs no timer.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn pending_close_transfers() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_pending_close_transfers() };
    count.max(0) as usize
}

/// Return the count of node log files that the overlay closed (test
/// hook).
///
/// The count covers the two close sites of a node. The first site is
/// the immediate path of the close. The second one is the goroutine
/// of the deferred path. A second log route install of one node
/// closes an earlier file, and that close stays out of the count.
///
/// The close of the log file gives the reader thread of this side its
/// end of file. One node closes its file one time. On the deferred
/// path that close must follow the close of the server. The close of
/// the server writes its last lines through the same route.
///
/// The file itself is invisible from this side, so a test reads this
/// count.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn log_file_closes() -> usize {
    // SAFETY: the function takes no argument and reads one atomic
    // counter of the Go runtime.
    let count = unsafe { tailscale_log_file_closes() };
    count.max(0) as usize
}

/// Hold the next forwarding step before its send (test hook).
///
/// The window stands between the record of a connection and the send
/// of its descriptor. A test of a failed send arms the hold, waits
/// with [`wait_for_held_forward`], and retires the listener. It then
/// releases the step with [`release_held_forward`].
#[cfg(looptier_test_hooks)]
pub fn arm_forward_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_forward_hold_arm() };
}

/// Wait until a forwarding step enters its window (test hook).
///
/// It reports whether the step arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_forward(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_forward_hold_wait(ms) == 1 }
}

/// Let the held forwarding step go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_forward() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_forward_hold_release() };
}

/// Return the cleanup count of every connection record of the
/// process.
///
/// A live test drives the accept path or the dial path through its
/// production entry point. That path hands the host program a
/// descriptor alone, so the test holds no record id. The test reads
/// this total against a value from before its own connections.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn conn_cleanup_total() -> usize {
    // SAFETY: the function takes no argument and sums one Go map
    // under the lock of that map.
    let count = unsafe { tailscale_test_conn_cleanup_total() };
    count.max(0) as usize
}

/// Return the count of copy goroutines of the process that ended.
///
/// One connection carries two copy goroutines. A live test reads this
/// total the same way as [`conn_cleanup_total`].
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn conn_copy_exit_total() -> usize {
    // SAFETY: the function takes no argument and sums one Go map
    // under the lock of that map.
    let count = unsafe { tailscale_test_conn_copy_exit_total() };
    count.max(0) as usize
}

/// Retire the listener `ld` inside the overlay.
///
/// The caller closes its own descriptor after this call.
///
/// The function belongs to the test hooks of the crate. The close of
/// the node uses the same overlay function.
#[cfg(looptier_test_hooks)]
pub fn close_test_listener(ld: c_int) -> c_int {
    // SAFETY: `ld` names a listener record of the overlay, or no
    // record at all. The overlay reports EBADF for the second case.
    unsafe { tailscale_listener_close_tracked(ld) }
}

/// Hold the next accept call in its window (test hook).
///
/// The window stands between the duplicate of the receive end and the
/// receive call. A test of a close inside that window arms the hold.
/// It waits with [`wait_for_held_accept`]. It then releases the call
/// with [`release_held_accept`].
#[cfg(looptier_test_hooks)]
pub fn arm_accept_hold() {
    // SAFETY: the function takes no argument and writes one field of
    // the Go package under the lock of that package.
    unsafe { tailscale_accept_hold_arm() };
}

/// Wait until an accept call enters the window (test hook).
///
/// It reports whether the call arrived inside `bound`.
#[cfg(looptier_test_hooks)]
pub fn wait_for_held_accept(bound: std::time::Duration) -> bool {
    let ms = bound.as_millis().min(c_int::MAX as u128) as c_int;
    // SAFETY: the function takes one number and waits on one channel
    // of the Go package.
    unsafe { tailscale_accept_hold_wait(ms) == 1 }
}

/// Let the held accept call go on (test hook).
#[cfg(looptier_test_hooks)]
pub fn release_held_accept() {
    // SAFETY: the function takes no argument and closes one channel
    // of the Go package under the lock of that package.
    unsafe { tailscale_accept_hold_release() };
}

/// The lifecycle phase of one node inside the overlay.
///
/// The overlay decides what a close may do from this phase. A test
/// waits for the exact phase before it closes a node.
#[cfg(looptier_test_hooks)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePhase {
    /// The record exists, and the start of the node did not run.
    Created,
    /// The start of the node runs now.
    Starting,
    /// The start of the node returned without an error.
    Started,
    /// The record left the table. The node closed, or it never was
    /// there.
    Gone,
}

/// The buffer size of one peer address read (bytes).
///
/// The text holds an IPv4 or an IPv6 address without a port. The
/// longest such text of a tailnet stays far below this size. The
/// overlay cuts a longer text at the buffer end.
const PEER_ADDRESS_BYTES: usize = 128;

/// The tailnet address of one accepted connection.
///
/// The overlay names the peer of the accept `conn`. The answer holds
/// the address without a port. It is `None` when the overlay names no
/// address for that connection.
///
/// The caller reads the address beside its accept. The record of the
/// connection leaves the overlay table at the end of that connection.
/// The overlay then names no address.
fn accepted_peer_address(conn: TailscaleConn) -> Option<String> {
    let mut buf = vec![0u8; PEER_ADDRESS_BYTES];
    // SAFETY: the buffer holds `PEER_ADDRESS_BYTES` bytes, and the
    // call takes that count. The overlay writes inside the buffer,
    // and it always writes a NUL byte.
    let rc =
        unsafe { tailscale_remote_addr_tracked(conn, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: the call returned zero, so the overlay wrote a NUL
    // byte inside the buffer.
    let text = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
    let text = text.to_string_lossy().into_owned();
    if text.is_empty() { None } else { Some(text) }
}

fn errmsg(sd: TailscaleHandle) -> String {
    let mut buf = vec![0u8; 1024];
    let rc = unsafe { tailscale_errmsg(sd, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc != 0 {
        return "unknown error".to_string();
    }
    let c_str = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
    c_str.to_string_lossy().into_owned()
}

// SAFETY: libc free is always available when linking the Go runtime.
unsafe extern "C" {
    #[link_name = "free"]
    fn libc_free(ptr: *mut std::ffi::c_void);
}

// ---------------------------------------------------------------------------
// The node log route
// ---------------------------------------------------------------------------

/// The most log lines that one node record holds.
const LOG_RING_LINES: usize = 32;

/// The most bytes that one recorded log line holds.
const LOG_LINE_BYTES: usize = 256;

/// The most log lines that one failure cause carries.
const CAUSE_RING_LINES: usize = 3;

/// The most bytes that one failure cause carries.
const CAUSE_BYTES: usize = 512;

/// The stack size of one log reader thread (bytes).
const LOG_THREAD_STACK: usize = 128 * 1024;

/// The text that separates two cause lines in one message.
const CAUSE_SEPARATOR: &str = " | ";

/// The most log lines that the queue to the log sink holds.
///
/// The reader thread drops a line above this count. A drop keeps the
/// node free: the node must never wait for the log sink of the
/// service.
const LOG_QUEUE_LINES: usize = 256;

/// The mark that replaces a secret in a log line.
const SECRET_MARK: &str = "***";

/// The words that name a dial failure in a node log line.
const DIAL_FAILURE_WORDS: [&str; 6] = [
    "connect:",
    "dial ",
    "no route to host",
    "connection refused",
    "i/o timeout",
    "unreachable",
];

/// The log prefix of the control client of the node.
///
/// The node writes the control client lines with this prefix
/// (`ipn/ipnlocal/local.go`). The test reads the prefix at the start
/// of the line, so a host name that holds the same text does not
/// qualify.
const CONTROL_PREFIX: &str = "control: ";

/// The whole tokens that name the control connection.
///
/// Both come from the control client itself
/// (`control/controlclient/direct.go`). A token inside a longer word
/// names another thing, so the test asks for word bounds.
const CONTROL_TOKENS: [&str; 2] = ["fetch control key", "TryLogin:"];

/// The line prefixes that never name a failed control dial.
///
/// The node dials the control server, the DERP servers, and the peers.
/// A failure of a DERP dial, of a peer dial, or of a network probe is
/// no cause of a failed join. Each of those lines carries its own
/// source prefix.
const NON_CONTROL_PREFIXES: [&str; 4] = ["derphttp:", "derp:", "magicsock:", "netcheck:"];

/// The key prefixes that the shape scrub knows.
///
/// `tskey-` is the Tailscale form: `tskey-auth-`, `tskey-client-`,
/// `tskey-api-`, and `tskey-webhook-`. `hskey-` is the headscale form:
/// `hskey-auth-` and `hskey-api-`.
const KEY_PREFIXES: [&str; 2] = ["tskey-", "hskey-"];

/// The bounded log record of one embedded node.
///
/// The embedded node writes its own log to a pipe. A reader thread
/// drains the pipe and calls [`NodeLog::record`] for each line. The
/// record keeps the last lines only, so the memory cost stays fixed.
/// Nothing writes the node log to a file.
///
/// A join that ends on a deadline leaves its blocking thread in the
/// FFI call. The caller therefore holds the record itself. It reads
/// the cause through the shared handle instead of the thread result,
/// and it ends the call with [`NodeLog::abandon_join`].
pub struct NodeLog {
    /// The `host:port` of the control server, or the host alone.
    endpoint: String,
    /// The secret of the join, or the empty text for a rejoin.
    ///
    /// The record removes this exact text from every line. The shape
    /// scrub covers the known key forms only, so a control server with
    /// another form needs the exact text.
    secret: String,
    /// The JSON string forms of the secret, without the quotes.
    ///
    /// A control server can answer with JSON, and the node then logs
    /// the escaped form of the secret. The escaped form differs from
    /// the exact secret when the secret holds a quote, a backslash, a
    /// control character, or a code point of [`GO_JSON_ESCAPES`]. The
    /// two encoders differ on the last group, so the record holds one
    /// form for each of them.
    ///
    /// A form that repeats the exact secret stays out: the first pass
    /// of the scrub already removes it.
    secret_json: Vec<String>,
    /// The secret of the login with an auth key in flight, if any.
    ///
    /// The record removes its exact forms from every line, as it does
    /// for the join secret. The login sets it, and the end of that
    /// login wipes it.
    login_secret: Mutex<Option<SecretForms>>,
    /// The line rings behind one lock.
    lines: Mutex<LogLines>,
    /// The count of lines that the queue to the log sink could not
    /// take.
    dropped: AtomicUsize,
    /// The state of the join in flight.
    join: Mutex<JoinState>,
    /// The line watch of a test.
    #[cfg(looptier_test_hooks)]
    watch: Mutex<LineWatch>,
}

/// The line watch of one node log record.
///
/// The general ring keeps the last lines alone. A later line of the
/// node therefore takes an earlier line out of that ring. The watch
/// reads every line at the record step, and its answer stays. No
/// later line can hide the answer.
#[cfg(looptier_test_hooks)]
#[derive(Default)]
struct LineWatch {
    /// The text that the watch looks for, or `None`.
    text: Option<String>,
    /// One recorded line held the text of the watch.
    seen: bool,
}

/// The join state of one node log record.
///
/// The handle and the abandon mark stand behind one lock, so a close
/// and the handle publication of the join cannot pass each other.
#[derive(Default)]
struct JoinState {
    /// The node handle of the join in flight, or `None`.
    ///
    /// A caller that gives up its join closes the node through this
    /// handle. The handle leaves the record when the join call
    /// returns, so no caller can close a live node.
    handle: Option<TailscaleHandle>,
    /// The caller gave the join up.
    ///
    /// The mark is sticky. A handle publication that finds it set
    /// closes the node at once, so a close before the publication
    /// leaves no node behind.
    abandoned: bool,
    /// The last node handle of this record.
    ///
    /// The handle stays after the join and after the close. A test
    /// therefore asks the overlay about a node that no longer runs.
    /// Production code never reads it.
    #[cfg(looptier_test_hooks)]
    last_handle: Option<TailscaleHandle>,
}

/// The bounded line rings of one node log.
#[derive(Default)]
struct LogLines {
    /// The last lines of any kind.
    recent: VecDeque<String>,
    /// The last lines that name the control endpoint.
    endpoint_hits: VecDeque<String>,
    /// The last lines that name a dial failure without the endpoint.
    failure_hits: VecDeque<String>,
}

impl NodeLog {
    /// Create an empty record for a node with this control URL.
    ///
    /// The record keeps the endpoint of the URL. A log line that names
    /// the endpoint is the first candidate for a failure cause.
    ///
    /// A caller with the join secret calls
    /// [`NodeLog::with_secret`] instead.
    pub fn new(control_url: &str) -> Self {
        Self::with_secret(control_url, "")
    }

    /// Create an empty record for a node with this control URL and
    /// this join secret.
    ///
    /// The record removes the exact secret from every log line. An
    /// empty secret keeps the shape scrub alone.
    pub fn with_secret(control_url: &str, secret: &str) -> Self {
        Self {
            endpoint: control_endpoint(control_url),
            secret: secret.to_string(),
            secret_json: json_string_forms(secret)
                .into_iter()
                .filter(|form| !form.is_empty() && form != secret)
                .collect(),
            login_secret: Mutex::new(None),
            lines: Mutex::new(LogLines::default()),
            dropped: AtomicUsize::new(0),
            join: Mutex::new(JoinState::default()),
            #[cfg(looptier_test_hooks)]
            watch: Mutex::new(LineWatch::default()),
        }
    }

    /// Remove every secret from one raw log line.
    ///
    /// The line loses the exact join secret first, then every JSON
    /// string form of that secret, then every text with the shape of
    /// an auth key. The reader thread calls this function before the
    /// line reaches a ring, the queue, or the tracing sink.
    fn scrub(&self, raw: &str) -> String {
        let mut text = remove_secret(raw, &self.secret, &self.secret_json);
        let login = self
            .login_secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(login) = login.as_ref() {
            text = remove_secret(&text, &login.exact, &login.json);
        }
        scrub_auth_keys(&text)
    }

    /// Set the secret of a login with an auth key.
    ///
    /// Every later line loses the exact forms of the secret too, until
    /// [`NodeLog::clear_login_secret`]. A control server can echo a key
    /// of any shape, and the shape scrub misses such a key. An empty
    /// secret clears the slot.
    pub fn set_login_secret(&self, secret: &str) {
        let forms = SecretForms::new(secret);
        *self
            .login_secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = forms;
    }

    /// Wipe the secret of the login with an auth key.
    ///
    /// The forms of the secret are wiped at their drop.
    pub fn clear_login_secret(&self) {
        self.login_secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    /// Record one raw log line from the node.
    ///
    /// The line loses every secret first. It then enters the bounded
    /// rings and goes to the tracing sink at debug level. A line
    /// longer than 256 bytes enters the rings cut.
    pub fn record(&self, raw: &str) {
        let line = self.scrub(raw);
        self.push_rings(&line);
        tracing::debug!(target: "lptr::tsnet", "{line}");
    }

    /// Put one scrubbed log line into the bounded rings.
    ///
    /// The reader thread calls this function before it offers the line
    /// to the log sink. The rings therefore hold the cause of a failed
    /// join even while the tracing sink takes nothing.
    fn push_rings(&self, line: &str) {
        #[cfg(looptier_test_hooks)]
        self.note_watch(line);
        let kept = cut_bytes(line, LOG_LINE_BYTES).to_string();
        if let Ok(mut lines) = self.lines.lock() {
            push_bounded(&mut lines.recent, kept.clone(), LOG_RING_LINES);
            if !self.endpoint.is_empty() && line.contains(&self.endpoint) {
                push_cause(&mut lines.endpoint_hits, kept);
            } else if names_control_failure(line) {
                push_cause(&mut lines.failure_hits, kept);
            }
        }
    }

    /// Watch every later line of this record for `text` (test hook).
    ///
    /// A test that reads the general ring can miss a line: a later
    /// line takes the earlier one out of that ring. The watch reads
    /// each line at the record step instead, and its answer stays.
    ///
    /// The call also clears the answer of an earlier watch.
    ///
    /// The method belongs to the test hooks of the crate.
    #[cfg(looptier_test_hooks)]
    pub fn watch_line(&self, text: &str) {
        if let Ok(mut watch) = self.watch.lock() {
            watch.text = Some(text.to_string());
            watch.seen = false;
        }
    }

    /// Report whether one line held the watched text (test hook).
    ///
    /// It gives `false` before a call of [`NodeLog::watch_line`].
    ///
    /// The method belongs to the test hooks of the crate.
    #[cfg(looptier_test_hooks)]
    pub fn watched_line_seen(&self) -> bool {
        match self.watch.lock() {
            Ok(watch) => watch.seen,
            Err(_) => false,
        }
    }

    /// Give one recorded line to the line watch (test hook).
    #[cfg(looptier_test_hooks)]
    fn note_watch(&self, line: &str) {
        if let Ok(mut watch) = self.watch.lock()
            && !watch.seen
            && watch
                .text
                .as_deref()
                .is_some_and(|text| line.contains(text))
        {
            watch.seen = true;
        }
    }

    /// Count one line that the queue to the log sink could not take.
    fn note_dropped_line(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Return the count of lines that the queue could not take.
    pub fn dropped_lines(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Lock the join state and recover from a poisoned lock.
    ///
    /// The lock guards two plain fields, and no code inside it can
    /// panic. A poisoned lock therefore still holds valid data, and
    /// the recovery keeps the close path of the node alive.
    fn join_state(&self) -> std::sync::MutexGuard<'_, JoinState> {
        self.join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record the node handle of the join in flight.
    ///
    /// It returns `false` when the caller already gave the join up. It
    /// then closes the node itself, because no later close can find
    /// the handle. The join call must report an error in that case,
    /// and it must not start the node.
    fn set_join_handle(&self, sd: TailscaleHandle) -> bool {
        {
            let mut join = self.join_state();
            #[cfg(looptier_test_hooks)]
            {
                join.last_handle = Some(sd);
            }
            if !join.abandoned {
                join.handle = Some(sd);
                return true;
            }
        }
        // SAFETY: the handle comes from tailscale_new. The overlay
        // close takes the node out of the table, so a second close
        // finds nothing.
        unsafe { tailscale_close_always(sd) };
        false
    }

    /// End the join in flight and report the abandon mark.
    ///
    /// The handle leaves the record, so the node closes one time only.
    /// The read of the mark and the take of the handle stand in one
    /// critical section, so a close cannot pass between them: it stays
    /// either before this call, and then the mark is set, or after it,
    /// and then it finds no handle.
    ///
    /// It returns `true` when the caller gave the join up. The node is
    /// then closed or closing, so the join must report an error even
    /// when the call itself succeeded.
    fn finish_join(&self) -> bool {
        let mut join = self.join_state();
        join.handle = None;
        join.abandoned
    }

    /// Close the node of a join that the caller gave up.
    ///
    /// The join call blocks its thread and offers no cancel point of
    /// its own. This function closes the node, so the join call
    /// returns and its thread ends. The log reader ends with it.
    ///
    /// The call marks the record as abandoned, and that mark stays.
    /// The join call publishes its node handle inside the call, so a
    /// caller at a short deadline can arrive first. The handle
    /// publication then reads the mark and closes the node itself.
    ///
    /// It returns `true` when it gave a node to the overlay close. It
    /// returns `false` when the record held no handle: the join
    /// already returned, or it did not reach the publication yet.
    ///
    /// A `true` result names the close of a started node as done. For
    /// a node in its start the overlay records the close instead: the
    /// upstream forbids a close before or with the start of a server.
    /// The join call then performs that close right after the start.
    ///
    /// The call blocks for the shutdown of a started node, so a caller
    /// on an async runtime runs it on a blocking thread.
    pub fn abandon_join(&self) -> bool {
        let taken = {
            let mut join = self.join_state();
            join.abandoned = true;
            join.handle.take()
        };
        let Some(sd) = taken else {
            return false;
        };
        // SAFETY: the handle comes from tailscale_new. The overlay
        // close takes the node out of the table, so a second close
        // finds nothing.
        unsafe { tailscale_close_always(sd) };
        true
    }

    /// Return the last recorded lines, oldest line first.
    pub fn recent(&self) -> Vec<String> {
        match self.lines.lock() {
            Ok(lines) => lines.recent.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Return the cause of a join that ran into a deadline, or `None`.
    ///
    /// The cause holds the last lines that name the control endpoint.
    /// When the node named no endpoint, the lines that name a failed
    /// control dial take their place. The text carries at most three
    /// lines and 512 bytes. A node that logged neither kind of line
    /// gives `None`, and the caller then keeps its own message.
    pub fn cause(&self) -> Option<String> {
        let lines = self.lines.lock().ok()?;
        let picked = if lines.endpoint_hits.is_empty() {
            &lines.failure_hits
        } else {
            &lines.endpoint_hits
        };
        pick_cause(picked)
    }

    /// Return the cause of a join that the node itself ended, or
    /// `None`.
    ///
    /// The node reports its own reason for such a join, and that
    /// reason is already exact. Only a failed control dial adds
    /// something to it, so the endpoint lines stay out.
    pub fn failure_cause(&self) -> Option<String> {
        let lines = self.lines.lock().ok()?;
        pick_cause(&lines.failure_hits)
    }

    /// Return the overlay phase of the node of this record.
    ///
    /// It gives `None` before the join publishes its node handle. It
    /// gives [`NodePhase::Gone`] after the close of the node.
    ///
    /// The method belongs to the test hooks of the crate.
    #[cfg(looptier_test_hooks)]
    pub fn node_phase(&self) -> Option<NodePhase> {
        let sd = self.join_state().last_handle?;
        // SAFETY: the handle comes from tailscale_new. The overlay
        // reads its record table under the lock of that table, and it
        // reports a closed node as -1.
        let raw = unsafe { tailscale_tracked_phase(sd) };
        Some(match raw {
            0 => NodePhase::Created,
            1 => NodePhase::Starting,
            2 => NodePhase::Started,
            _ => NodePhase::Gone,
        })
    }

    /// Give the node of this record another log route.
    ///
    /// The overlay takes a log route in the created phase of the node
    /// only. This method drives that rule from a test: it hands the
    /// descriptor `fd` to the overlay and reports the code. A code
    /// above zero means that the overlay kept the descriptor out, and
    /// the caller then still owns it.
    ///
    /// It gives `None` before the join publishes its node handle.
    ///
    /// The method belongs to the test hooks of the crate.
    #[cfg(looptier_test_hooks)]
    pub fn install_log_route(&self, fd: c_int) -> Option<c_int> {
        let sd = self.join_state().last_handle?;
        // SAFETY: the handle comes from tailscale_new. The overlay
        // takes the descriptor only when it accepts the route.
        Some(unsafe { tailscale_set_logfd_tracked(sd, fd) })
    }
}

/// Build the cause text from one line ring.
///
/// The text carries at most [`CAUSE_RING_LINES`] lines and
/// [`CAUSE_BYTES`] bytes. An empty ring gives `None`.
fn pick_cause(ring: &VecDeque<String>) -> Option<String> {
    // Walk from the newest line backwards, then restore the log
    // order. The newest line names the last failure.
    let mut chosen: Vec<&str> = Vec::new();
    let mut bytes = 0usize;
    for line in ring.iter().rev() {
        let separator = if chosen.is_empty() {
            0
        } else {
            CAUSE_SEPARATOR.len()
        };
        let cost = line.len() + separator;
        if !chosen.is_empty() && bytes + cost > CAUSE_BYTES {
            break;
        }
        chosen.push(line.as_str());
        bytes += cost;
    }
    if chosen.is_empty() {
        return None;
    }
    chosen.reverse();
    let text = chosen.join(CAUSE_SEPARATOR);
    Some(cut_bytes(&text, CAUSE_BYTES).to_string())
}

/// Report whether one line names a failed dial of the control server.
///
/// A line qualifies with a dial failure word and a control source. The
/// control source is the line prefix [`CONTROL_PREFIX`], or one whole
/// token of [`CONTROL_TOKENS`]. A line with a source prefix of
/// [`NON_CONTROL_PREFIXES`] never qualifies.
///
/// A line that names the control endpoint needs no word: the record
/// keeps it in the endpoint ring.
fn names_control_failure(line: &str) -> bool {
    if !DIAL_FAILURE_WORDS.iter().any(|word| line.contains(word)) {
        return false;
    }
    let body = strip_log_fragments(line);
    if NON_CONTROL_PREFIXES
        .iter()
        .any(|prefix| body.starts_with(prefix))
    {
        return false;
    }
    body.starts_with(CONTROL_PREFIX)
        || CONTROL_TOKENS
            .iter()
            .any(|token| holds_whole_token(line, token))
}

/// Remove the leading fragments from one node log line.
///
/// A line can start with a verbosity mark (`[v1] `) or with a
/// timestamp. Both stand before the source prefix of the line, so the
/// caller reads the source prefix at the start of the result.
fn strip_log_fragments(line: &str) -> &str {
    let mut rest = line.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("[v1] ") {
            rest = after.trim_start();
            continue;
        }
        match strip_timestamp(rest) {
            Some(after) => rest = after.trim_start(),
            None => return rest,
        }
    }
}

/// Remove one leading timestamp word from a log line, or give `None`.
///
/// A timestamp word holds a digit, and it holds the characters of a
/// date or a clock time only. The date form and the clock form of the
/// Go standard logger stand in two words, so the caller repeats the
/// call.
fn strip_timestamp(line: &str) -> Option<&str> {
    let (word, rest) = line.split_once(' ')?;
    if !word.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let stamp = word
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | '/' | 'T' | 'Z' | '+'));
    if stamp { Some(rest) } else { None }
}

/// Report whether one line holds a token with a bound on both sides.
///
/// A token inside a longer word names another thing. The bound test
/// keeps a host name such as a DERP target out of the control set.
fn holds_whole_token(line: &str, token: &str) -> bool {
    let mut from = 0;
    while let Some(at) = line[from..].find(token) {
        let start = from + at;
        let end = start + token.len();
        let open = !line[..start].ends_with(is_token_char);
        let close = !line[end..].starts_with(is_token_char);
        if open && close {
            return true;
        }
        from = end;
    }
    false
}

/// Report whether one character belongs to a log token.
///
/// The set holds the characters of a word, of a host name, and of a
/// path, so a token inside one of those keeps its neighbour.
fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')
}

/// Add the cause of a failed control dial to a join failure message.
///
/// The message comes from the node itself and already names its own
/// reason. Only a failed control dial adds something to it.
///
/// The node log is English, so the cause text stays English. The
/// message keeps its own text when the node logged no such failure.
fn with_failure_cause(message: &str, log: &NodeLog) -> String {
    match log.failure_cause() {
        Some(cause) => cause_text(message, &cause),
        None => message.to_string(),
    }
}

/// Build the error text of a join that the node itself ended.
///
/// The message comes from the node. Its primary form is the error text
/// of the control server: `RegisterResponse.Error` reaches the caller
/// through `control/controlclient/direct.go:745` and
/// `ipn/ipnlocal/local.go:1574`. That text is free, so a control
/// server can echo the join secret in it. The scrub of the record
/// therefore runs on the message before the cause joins it.
fn join_failure_text(message: &str, log: &NodeLog) -> String {
    with_failure_cause(&log.scrub(message), log)
}

/// Add the cause from the node log to the message of a join that ran
/// into the deadline of its caller.
///
/// The node itself gave no reason: the join call still runs. The
/// record therefore names the cause, and [`NodeLog::cause`] picks it.
///
/// The node log is English, so the cause text stays English. The
/// message keeps its own text when the node logged no such line.
pub fn with_cause(message: &str, log: &NodeLog) -> String {
    match log.cause() {
        Some(cause) => cause_text(message, &cause),
        None => message.to_string(),
    }
}

/// Join one message and one node log cause into one text.
///
/// Every path that names a node log cause uses this one form.
fn cause_text(message: &str, cause: &str) -> String {
    format!("{message}; the node log shows: {cause}")
}

/// Return the `host:port` part of a control server URL.
///
/// The port stays in the result. Two control servers on one host
/// differ by the port only.
fn control_endpoint(control_url: &str) -> String {
    let rest = control_url
        .split_once("://")
        .map_or(control_url, |(_, after)| after);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string()
}

/// The exact forms of one secret, wiped at their drop.
///
/// The forms are the secret itself and its JSON string forms
/// ([`json_string_forms`]).
struct SecretForms {
    /// The exact secret.
    exact: zeroize::Zeroizing<String>,
    /// The JSON string forms that differ from the exact secret.
    json: Vec<zeroize::Zeroizing<String>>,
}

impl SecretForms {
    /// The forms of one secret, or `None` for an empty secret.
    fn new(secret: &str) -> Option<Self> {
        if secret.is_empty() {
            return None;
        }
        let json = json_string_forms(secret)
            .into_iter()
            .filter(|form| !form.is_empty() && form != secret)
            .map(zeroize::Zeroizing::new)
            .collect();
        Some(Self {
            exact: zeroize::Zeroizing::new(secret.to_string()),
            json,
        })
    }
}

/// Remove one secret and its JSON forms from a text.
///
/// An empty secret leaves the text as it is.
fn remove_secret(text: &str, secret: &str, forms: &[impl AsRef<str>]) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    let mut text = text.replace(secret, SECRET_MARK);
    for form in forms {
        text = text.replace(form.as_ref(), SECRET_MARK);
    }
    text
}

/// The filter of every status read of one node.
///
/// A control server can echo a key into its login error. The node keeps
/// that error in its health list. Every status read and every frame of
/// the peer watch therefore pass this filter first. Each health text
/// then loses every secret. A state map, `show`, a reply of the
/// Service, and a log line read the text after that step. The filter
/// uses the scrub of the node log record. That scrub holds the secret
/// of a login with a key in flight.
///
/// The filter also keeps the login error of a refused key. The end of
/// that login builds the control client of the node again. The new
/// client clears the error from the health list. The filter then puts
/// the kept error back, until the next login or logout, or until the
/// node runs.
struct StatusFilter {
    /// The log record of the node, with its secrets.
    log: Option<Arc<NodeLog>>,
    /// The scrubbed login error of a refused key, if any.
    refused: Mutex<Option<String>>,
}

impl StatusFilter {
    /// A filter with the secrets of `log`, or with the shape scrub
    /// alone.
    fn new(log: Option<Arc<NodeLog>>) -> Self {
        Self {
            log,
            refused: Mutex::new(None),
        }
    }

    /// Remove every secret from one text.
    fn scrub(&self, raw: &str) -> String {
        match &self.log {
            Some(log) => log.scrub(raw),
            None => scrub_auth_keys(raw),
        }
    }

    /// Keep the login error of a refused key, or drop it with `None`.
    fn set_refused(&self, cause: Option<&str>) {
        let cause = cause.map(|text| self.scrub(text));
        *self
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cause;
    }

    /// Scrub every health text of one status, and put a kept login
    /// error in its place.
    fn apply(&self, status: &mut serde_json::Value) {
        let running = status.get("BackendState").and_then(|v| v.as_str()) == Some("Running");
        let refused = if running {
            None
        } else {
            self.refused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        let Some(object) = status.as_object_mut() else {
            return;
        };
        let health = object
            .entry("Health")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if !health.is_array() {
            *health = serde_json::Value::Array(Vec::new());
        }
        let Some(items) = health.as_array_mut() else {
            return;
        };
        let mut kept = false;
        for item in items.iter_mut() {
            let Some(text) = item.as_str() else {
                continue;
            };
            let text = match &refused {
                Some(cause) if text.starts_with(LOGIN_ERROR_PREFIX) => {
                    kept = true;
                    cause.clone()
                }
                _ => self.scrub(text),
            };
            *item = serde_json::Value::String(text);
        }
        if let Some(cause) = refused
            && !kept
        {
            items.push(serde_json::Value::String(cause));
        }
    }
}

/// Replace every auth key in one text.
///
/// An auth key starts with a known prefix and continues with key
/// characters: letters, digits, the hyphen, and the underscore. The
/// prefixes are in [`KEY_PREFIXES`]. An id part follows each prefix.
/// The scrub keeps the prefix and removes the rest, so the text stays
/// readable.
///
/// A control server that mints another key shape needs the exact
/// secret. [`NodeLog::with_secret`] takes it, and the service removes
/// the exact secret of the request from every join error.
///
/// The function is idempotent. A prefix without key characters after
/// it stays as it is.
fn scrub_auth_keys(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // Take the first prefix in the rest of the text, whichever form it
    // has.
    while let Some((at, prefix)) = KEY_PREFIXES
        .iter()
        .filter_map(|prefix| rest.find(prefix).map(|at| (at, *prefix)))
        .min_by_key(|(at, _)| *at)
    {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let body = &tail[prefix.len()..];
        // Key characters are ASCII, so the index is a char boundary.
        let end = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(body.len());
        out.push_str(prefix);
        if end == 0 {
            rest = body;
            continue;
        }
        out.push_str(SECRET_MARK);
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

/// The code points that the Go JSON encoder escapes and `serde_json`
/// keeps.
///
/// The Go encoder writes `<`, `>`, and `&` in the numeric form, so a
/// JSON body stays safe inside an HTML script element
/// (`encoding/json/encode.go`, `appendString` with `htmlSafeSet`). It
/// writes U+2028 and U+2029 in the numeric form as well, and that pass
/// runs whatever the HTML setting says.
const GO_JSON_ESCAPES: [(char, &str); 5] = [
    ('<', "\\u003c"),
    ('>', "\\u003e"),
    ('&', "\\u0026"),
    ('\u{2028}', "\\u2028"),
    ('\u{2029}', "\\u2029"),
];

/// Return the JSON string form of one text, without the quotes, in the
/// form of the Go encoder.
///
/// A control server can answer with JSON, and the node then logs the
/// escaped form of a secret. The escaped form differs from the exact
/// text when the text holds a quote, a backslash, a control character,
/// or one of [`GO_JSON_ESCAPES`].
///
/// The control server of the node is a Go program, so its form is the
/// first candidate. [`json_string_forms`] adds the form of
/// `serde_json` when the two differ.
///
/// An empty text gives an empty result, and the caller then skips the
/// second pass.
fn json_string_body(text: &str) -> String {
    escape_go_json(&serde_json_string_body(text))
}

/// Return the JSON string form of one text from `serde_json`, without
/// the quotes.
fn serde_json_string_body(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap_or_default();
    quoted
        .strip_prefix('"')
        .and_then(|body| body.strip_suffix('"'))
        .unwrap_or_default()
        .to_string()
}

/// Add the escapes of the Go encoder to one JSON string body.
///
/// `serde_json` keeps the five code points of [`GO_JSON_ESCAPES`] as
/// they are. The pass runs on the body of a JSON string, so no escape
/// of the body can hold one of those characters: the body carries them
/// as themselves.
fn escape_go_json(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for character in body.chars() {
        match GO_JSON_ESCAPES.iter().find(|(from, _)| *from == character) {
            Some((_, escape)) => out.push_str(escape),
            None => out.push(character),
        }
    }
    out
}

/// Return every JSON string form of one text, without the quotes.
///
/// The result holds the form of the Go encoder first, and the form of
/// `serde_json` after it when the two differ. The scrub of the record
/// removes each form, so a control server with either encoder loses
/// its echo of the secret.
///
/// An empty text gives an empty list.
fn json_string_forms(text: &str) -> Vec<String> {
    let serde_form = serde_json_string_body(text);
    let go_form = json_string_body(text);
    if go_form == serde_form {
        return vec![go_form];
    }
    vec![go_form, serde_form]
}

/// Cut a text at a byte limit on a character boundary.
fn cut_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Push one line into a ring and drop the oldest line above the cap.
fn push_bounded(ring: &mut VecDeque<String>, line: String, cap: usize) {
    while ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(line);
}

/// Push one cause line into a ring, without a repeat.
///
/// The node retries a dead control server, so it logs the same line
/// again and again. A repeat costs one place in the ring and tells the
/// user nothing new, so the ring keeps distinct lines only.
fn push_cause(ring: &mut VecDeque<String>, line: String) {
    if ring.iter().any(|kept| kept == &line) {
        return;
    }
    push_bounded(ring, line, CAUSE_RING_LINES);
}

/// Give one node a log route into `log`.
///
/// The route covers both loggers of the node: the backend logger, and
/// the user logger that carries the backend state lines and the
/// authentication URL. The overlay function `TsnetSetLogFDTracked`
/// sets both. It gives the file descriptor to a bounded log route, which
/// writes each line with one call. The Go runtime owns the descriptor after
/// the call, so this function gives the write end away and keeps no
/// copy.
///
/// Two threads carry the lines:
///
/// 1. The reader drains the pipe, removes every secret from the line,
///    puts the line into the rings of the record, and offers it to a
///    bounded queue. It drops a line when the queue is full, and
///    counts the drop.
/// 2. The sink thread takes each line from the queue and writes it to
///    the tracing sink.
///
/// The rings therefore hold the cause of a failed join even while the
/// tracing sink takes nothing. A blocked sink cannot delay the cause
/// past the deadline of the caller.
///
/// The route never blocks the node:
///
/// 1. The reader drains the pipe for the life of the node, so the pipe
///    buffer never fills. The reader itself never waits for the queue
///    or for the tracing sink.
/// 2. A write to a broken pipe on a descriptor other than 1 or 2
///    returns `EPIPE` and takes no signal action. The Go runtime
///    raises `SIGPIPE` for standard output and standard error only
///    (`os.epipecheck` in `os/file_unix.go`), and the `os/signal`
///    documentation states the same rule. The c-archive build
///    installs the Go `SIGPIPE` handler at global constructor time, so
///    the rule holds in this process.
/// 3. The log route of the overlay holds a queue of its own. A reader
///    that gets no processor time costs the node one short wait. The
///    route then drops each line that finds the queue full.
///
/// A descriptor of -1 makes the node discard both logs. The function
/// falls back to that value when it cannot build the route.
#[cfg(unix)]
fn attach_log_route(sd: TailscaleHandle, log: Arc<NodeLog>) {
    use std::os::fd::{IntoRawFd, OwnedFd};

    let (reader, writer) = match std::io::pipe() {
        Ok(sockets) => sockets,
        Err(e) => {
            tracing::debug!(target: "lptr::tsnet", "the node log route is unavailable: {e}");
            unsafe { tailscale_set_logfd_tracked(sd, -1) };
            return;
        }
    };
    let write_fd = OwnedFd::from(writer).into_raw_fd();
    // SAFETY: the handle comes from tailscale_new, and the descriptor
    // is open. The Go side takes ownership of the descriptor.
    let installed = unsafe { tailscale_set_logfd_tracked(sd, write_fd) };
    if installed != 0 {
        // The node kept no copy, so this side closes the descriptor.
        // SAFETY: this side still owns the descriptor.
        unsafe { libc::close(write_fd) };
        tracing::debug!(
            target: "lptr::tsnet",
            "the node log route did not install: {}",
            log_route_error(installed)
        );
        return;
    }
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE_LINES);
    let sink_log = Arc::clone(&log);
    let sink = std::thread::Builder::new()
        .name("tsnet-log-sink".to_string())
        .stack_size(LOG_THREAD_STACK)
        .spawn(move || forward_node_log(&receiver, &sink_log));
    if let Err(e) = sink {
        tracing::debug!(target: "lptr::tsnet", "the node log sink did not start: {e}");
        unsafe { tailscale_set_logfd_tracked(sd, -1) };
        return;
    }
    let mark = LogReaderMark::new();
    let spawned = std::thread::Builder::new()
        .name("tsnet-log".to_string())
        .stack_size(LOG_THREAD_STACK)
        .spawn(move || {
            let _mark = mark;
            drain_node_log(reader, &log, &sender);
        });
    if let Err(e) = spawned {
        // Without a reader the route would drop each line of the node
        // after a short wait. Send the node back to the discard
        // logger. The overlay closes the log file, so the sink thread
        // ends with the queue.
        tracing::debug!(target: "lptr::tsnet", "the node log reader did not start: {e}");
        unsafe { tailscale_set_logfd_tracked(sd, -1) };
    }
}

/// Name the reason of a log route that the overlay did not take.
///
/// The overlay gives one code for each reason. The node then keeps no
/// route, and it discards its log. The setup of the node goes on, so
/// the reason reaches the log record of the service only.
#[cfg(unix)]
fn log_route_error(rc: c_int) -> String {
    match rc {
        LOG_ROUTE_BUSY_CODE => "the node already left its created phase".to_string(),
        libc::EBADF => "the overlay holds no such node".to_string(),
        other => format!("the overlay gave the code {other}"),
    }
}

/// Give one node a log route on a platform without file descriptors.
///
/// The node discards its log there. The vendored FFI takes a file
/// descriptor, which only a Unix host offers.
#[cfg(not(unix))]
fn attach_log_route(sd: TailscaleHandle, _log: Arc<NodeLog>) {
    unsafe { tailscale_set_logfd_tracked(sd, -1) };
}

/// Drain the node log pipe until the write end closes.
///
/// The reader removes every secret from the line, puts the line into
/// the rings of the record, and then hands the line to the sink
/// thread. A full queue costs the tracing of the line: the node must
/// never wait for the tracing sink of the service. The rings still
/// hold the line. The reader takes whole lines only. It drops an
/// overlong line, and it drops a last line with no line end.
#[cfg(unix)]
fn drain_node_log(
    reader: std::io::PipeReader,
    log: &NodeLog,
    sink: &std::sync::mpsc::SyncSender<String>,
) {
    crate::log_lines::read_log_lines(reader, |line| {
        let text = log.scrub(&line);
        log.push_rings(&text);
        if sink.try_send(text).is_err() {
            log.note_dropped_line();
        }
    });
}

/// Write each queued log line to the tracing sink.
///
/// The rings of the record already hold the line: the reader thread
/// puts it there. This thread therefore carries the tracing call
/// alone, and a slow sink delays nothing else.
///
/// The thread ends when the reader drops the other end of the queue.
fn forward_node_log(lines: &std::sync::mpsc::Receiver<String>, log: &NodeLog) {
    while let Ok(line) = lines.recv() {
        tracing::debug!(target: "lptr::tsnet", "{line}");
    }
    let dropped = log.dropped_lines();
    if dropped > 0 {
        tracing::debug!(target: "lptr::tsnet", "the node log route dropped {dropped} lines");
    }
}

// ---------------------------------------------------------------------------
// TailscaleNode
// ---------------------------------------------------------------------------

/// One embedded Tailscale node backed by libtailscale.
///
/// The handle (`sd`) is a plain integer index into a global Go-side
/// table. It is Send and Sync because the Go runtime serializes access.
pub struct TailscaleNode {
    sd: TailscaleHandle,
    #[allow(dead_code)]
    state_dir: PathBuf,
    /// The persistent listener of the node and its state.
    ///
    /// The first listen builds the listener, and the close of the
    /// node retires it. See [`ListenerState`].
    ///
    /// Invariant: the daemon calls `listen` with one port only
    /// (`DEFAULT_PORT`). The `listen_port` field records the first
    /// port and asserts that later calls use the same value.
    persistent_listener: Arc<std::sync::Mutex<ListenerState>>,
    /// The port the persistent listener is bound to (`None` before the
    /// first `listen` call). Used only for the single-port assertion.
    listen_port: Arc<std::sync::Mutex<Option<u16>>>,
    /// The mark of a close call that is in flight.
    ///
    /// [`NetworkStack::close`] sets the mark before it starts the
    /// close, and the drop of the node then leaves the close alone.
    /// Without the mark, a caller that abandons the close at its own
    /// deadline drops the node. The drop then runs the same close a
    /// second time, on its own thread. The service would then wait for
    /// the full close at the end of the process.
    close_started: std::sync::atomic::AtomicBool,
    /// The filter of every status read of the node.
    ///
    /// The peer watch of the node holds the same filter.
    filter: Arc<StatusFilter>,
}

/// The listener cache of one node.
///
/// The node holds one listener for its whole life. The state names
/// the position of that listener between the first listen and the
/// close of the node.
///
/// The close moves the state to [`ListenerState::Closed`] under the
/// lock of the cache. It then retires the listener. A listen call of
/// an accept loop can stand between those two steps. The closed state
/// makes that call fail, so it builds no listener that the close
/// already passed.
///
/// A failed accept moves the state from [`ListenerState::Open`] back
/// to [`ListenerState::None`]. The overlay retires a listener at a
/// record of another shape, and such a listener takes no connection
/// again. The next listen then builds a new listener. The closed state
/// stays final: no listen leaves it.
enum ListenerState {
    /// The node holds no listener. The next listen builds one.
    None,
    /// The node holds one listener.
    Open {
        /// The descriptor of this side.
        fd: TailscaleListener,
        /// The number of the listen that built the listener.
        ///
        /// A failed accept frees the descriptor, and a later listener
        /// can take the same number. The generation tells the two
        /// listeners apart.
        generation: u64,
    },
    /// The close of the node took the listener. The node takes no new
    /// connection.
    Closed,
}

/// The source of the listener generations of the process.
static LISTENER_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Drop the listener of a failed accept from the cache of a node.
///
/// The function moves the state to [`ListenerState::None`] under the
/// lock. It does so only while the cache still holds the same listener.
/// The listener then belongs to this call alone. The close of the node
/// finds no listener, and a later listen builds a new one. The function
/// retires the listener in the overlay, and it closes the descriptor
/// of this side last.
///
/// A closed cache stays closed. The close of the node owns its
/// listener, and this function leaves it.
fn drop_failed_listener(cache: &Mutex<ListenerState>, fd: TailscaleListener, generation: u64) {
    // A poisoned lock names a panic of another thread inside one of
    // these short sections. The state still holds, so the step takes
    // it whatever the lock reports.
    let taken = {
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            ListenerState::Open {
                fd: held,
                generation: held_generation,
            } if held == fd && held_generation == generation => {
                *guard = ListenerState::None;
                true
            }
            _ => false,
        }
    };
    if taken {
        // SAFETY: the descriptor comes from the tracked listen of the
        // overlay. The overlay reports EBADF for a listener that it
        // already retired.
        unsafe { tailscale_listener_close_tracked(fd) };
        // SAFETY: this side owns the descriptor, and the cache no
        // longer names it. The retirement above returned, so no call
        // of the Go side reads this number.
        unsafe { libc::close(fd) };
    }
}

/// The knob that makes each listen build a listener record of a test.
#[cfg(looptier_test_hooks)]
static TEST_LISTEN_RECORDS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Make every listen build a listener record of a test (test hook).
///
/// The record of a test carries the socket set, the duplicate, and
/// the closed flag of a live listener. It needs no tailnet and no
/// control server. A test of the listener cache therefore drives the
/// ordinary listen path of the node.
///
/// The knob stands for the whole process. The test runner gives each
/// test its own process, so the knob reaches no other test.
#[cfg(looptier_test_hooks)]
pub fn use_test_listen_records() {
    TEST_LISTEN_RECORDS.store(true, Ordering::Release);
}

/// Report whether the listen builds a listener record of a test.
#[cfg(looptier_test_hooks)]
fn test_listen_records() -> bool {
    TEST_LISTEN_RECORDS.load(Ordering::Acquire)
}

/// Build the listener record of one listen call.
///
/// The call writes the descriptor of the record into `out`. The
/// overlay owns the accept path behind that descriptor.
///
/// The knob of a test replaces the tailnet listener with a record of
/// a test. Every other step of the listen path stays the same.
///
/// It returns 0 on success. The caller reads the detail of a failure
/// with `errmsg`.
#[cfg(looptier_test_hooks)]
fn open_listener(sd: TailscaleHandle, bind: &str, out: &mut TailscaleListener) -> c_int {
    if test_listen_records() {
        // SAFETY: the overlay writes one descriptor into the pointer
        // on success, and it writes nothing on a failure.
        return unsafe { tailscale_listen_test_record(out) };
    }
    live_listener(sd, bind, out)
}

/// Build the listener record of one listen call.
///
/// A build without the test hooks holds the tailnet listener alone.
#[cfg(not(looptier_test_hooks))]
fn open_listener(sd: TailscaleHandle, bind: &str, out: &mut TailscaleListener) -> c_int {
    live_listener(sd, bind, out)
}

/// Listen on the tailnet of the node `sd` at the address `bind`.
///
/// It returns 0 on success. The caller reads the detail of a failure
/// with `errmsg`.
fn live_listener(sd: TailscaleHandle, bind: &str, out: &mut TailscaleListener) -> c_int {
    let c_net = CString::new("tcp").unwrap();
    let c_addr = CString::new(bind).unwrap();
    // SAFETY: the handle comes from `tailscale_new`, and the two
    // strings hold a NUL byte at their end. The overlay writes one
    // descriptor on success only.
    unsafe { tailscale_listen_tracked(sd, c_net.as_ptr(), c_addr.as_ptr(), out) }
}

/// Configure one new node handle.
///
/// Every error path returns without a close. The caller holds the
/// handle in a [`NodeGuard`], and the guard closes the node on that
/// path.
fn setup_node(
    sd: TailscaleHandle,
    state_dir: &std::path::Path,
    control_url: &str,
    hostname: &str,
    log: &Arc<NodeLog>,
) -> Result<(), TransportError> {
    std::fs::create_dir_all(state_dir).map_err(|e| TransportError::Io {
        context: "create state dir".into(),
        source: e,
    })?;
    // The node keeps its own state and its own log ring in this
    // directory. Only the user of the service may read it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| TransportError::Io {
                context: "state dir mode".into(),
                source: e,
            },
        )?;
    }
    attach_log_route(sd, Arc::clone(log));

    let c_dir =
        CString::new(state_dir.to_string_lossy().as_ref()).map_err(|_| TransportError::Io {
            context: "dir path".into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
        })?;
    if unsafe { tailscale_set_dir(sd, c_dir.as_ptr()) } != 0 {
        return Err(TransportError::Io {
            context: "set dir".into(),
            source: std::io::Error::other(errmsg(sd)),
        });
    }

    let c_url = CString::new(control_url).map_err(|_| TransportError::Io {
        context: "URL".into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
    })?;
    if unsafe { tailscale_set_control_url(sd, c_url.as_ptr()) } != 0 {
        return Err(TransportError::Io {
            context: "set URL".into(),
            source: std::io::Error::other(errmsg(sd)),
        });
    }

    let c_host = CString::new(hostname).map_err(|_| TransportError::Io {
        context: "hostname".into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
    })?;
    if unsafe { tailscale_set_hostname(sd, c_host.as_ptr()) } != 0 {
        return Err(TransportError::Io {
            context: "set hostname".into(),
            source: std::io::Error::other(errmsg(sd)),
        });
    }

    unsafe { tailscale_set_ephemeral(sd, 0) };
    Ok(())
}

/// The owner of one node handle before the node record takes it.
///
/// Every setup step after `tailscale_new` can fail. The guard closes
/// the node on such a path, so no node stays in the table of the Go
/// package without an owner. The caller disarms the guard with
/// [`NodeGuard::release`] when [`TailscaleNode`] takes the handle.
struct NodeGuard {
    /// The node handle from `tailscale_new`.
    sd: TailscaleHandle,
    /// The guard still owns the handle.
    armed: bool,
}

impl NodeGuard {
    /// Take one new node handle from the Go package.
    ///
    /// The call is the first Go call of each node start. It first adds
    /// the alternate stack flag to each signal handler of the process
    /// (see [`crate::signal_stack`]).
    fn new() -> Self {
        crate::signal_stack::add_onstack_flag();
        // SAFETY: the call takes no argument. It returns a handle of
        // the node table of the Go package.
        let sd = unsafe { tailscale_new() };
        Self { sd, armed: true }
    }

    /// Give the handle away without a close.
    fn release(mut self) -> TailscaleHandle {
        self.armed = false;
        self.sd
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // SAFETY: the handle comes from tailscale_new. The overlay
        // close takes the node out of the table, so a later close
        // finds nothing and reports EBADF.
        unsafe { tailscale_close_always(self.sd) };
    }
}

/// The hook between the join call and the end-of-join decision.
///
/// The join call returns from the FFI, and the decision that follows
/// reads the abandon mark of the record. A close that lands in that
/// window must still make the join report the abandon. The window is
/// a few instructions long, so a test cannot reach it with a timer.
/// The hook holds the join call there instead.
///
/// The hook belongs to the test hooks of the crate. It does nothing
/// until a test arms it.
#[cfg(looptier_test_hooks)]
pub struct JoinReturnHook {
    /// The state of the hook behind one lock.
    state: Mutex<JoinHookState>,
    /// The signal of every change of that state.
    changed: std::sync::Condvar,
}

/// The state of the join return hook.
#[cfg(looptier_test_hooks)]
struct JoinHookState {
    /// A test waits for the next join call.
    armed: bool,
    /// A join call reached the hook.
    reached: bool,
    /// The test let the join call go on.
    released: bool,
    /// The count of the arms of the hook.
    ///
    /// Each arm raises the number. The hold of one join call carries
    /// the number of its own arm. A disarm from that hold therefore
    /// leaves a later arm alone.
    generation: u64,
    /// The longest hold of one join call, in milliseconds.
    hold_ms: u64,
}

/// The longest time that the hook holds one join call, in
/// milliseconds.
///
/// A test that fails between the arm and the release leaves the join
/// call in the hook. The bound gives that call its thread back, so the
/// test binary ends.
#[cfg(looptier_test_hooks)]
const JOIN_HOOK_HOLD_MS: u64 = 60_000;

/// The one join return hook of the process.
#[cfg(looptier_test_hooks)]
static JOIN_RETURN_HOOK: JoinReturnHook = JoinReturnHook::new();

/// Return the join return hook of the process.
///
/// The function belongs to the test hooks of the crate.
#[cfg(looptier_test_hooks)]
pub fn join_return_hook() -> &'static JoinReturnHook {
    &JOIN_RETURN_HOOK
}

#[cfg(looptier_test_hooks)]
impl JoinReturnHook {
    /// Build the idle hook.
    const fn new() -> Self {
        Self {
            state: Mutex::new(JoinHookState {
                armed: false,
                reached: false,
                released: false,
                generation: 0,
                hold_ms: JOIN_HOOK_HOLD_MS,
            }),
            changed: std::sync::Condvar::new(),
        }
    }

    /// Lock the state and recover from a poisoned lock.
    fn lock(&self) -> std::sync::MutexGuard<'_, JoinHookState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Arm the hook for the next join call.
    pub fn arm(&self) {
        let mut state = self.lock();
        state.armed = true;
        state.reached = false;
        state.released = false;
        state.generation += 1;
    }

    /// Set the longest hold of one join call (test hook).
    ///
    /// The bound gives a held join call its thread back. A test of
    /// that path lowers the bound, so the test needs no long wait.
    pub fn set_hold_bound(&self, bound: std::time::Duration) {
        let mut state = self.lock();
        state.hold_ms = bound.as_millis().min(u64::MAX as u128) as u64;
    }

    /// Wait until a join call reaches the hook.
    ///
    /// It reports whether the call arrived inside the bound.
    pub fn wait_for_join(&self, bound: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + bound;
        let mut state = self.lock();
        while !state.reached {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        true
    }

    /// Let the held join call go on, and disarm the hook.
    pub fn release(&self) {
        let mut state = self.lock();
        state.armed = false;
        state.released = true;
        self.changed.notify_all();
    }

    /// Hold the join call until the test releases it.
    ///
    /// The call goes on at once while no test holds the hook.
    ///
    /// The hold belongs to one join call. A guard therefore disarms
    /// the hook at every exit of this function. The three exits are
    /// the release of the test, the bound, and a panic. A test that
    /// fails between the arm and the release then holds no later join
    /// call.
    ///
    /// The join call of the crate reaches this function through
    /// `up_node`. A test of the hook itself calls it directly, so
    /// that test needs no join.
    pub fn reach(&self) {
        let hold;
        let generation;
        {
            let mut state = self.lock();
            if !state.armed {
                return;
            }
            state.reached = true;
            hold = std::time::Duration::from_millis(state.hold_ms);
            generation = state.generation;
            self.changed.notify_all();
        }
        // The guard stands before the lock guard below, so the lock
        // guard drops first. The disarm then takes the lock itself.
        let _disarm = JoinHookDisarm {
            hook: self,
            generation,
        };
        let deadline = std::time::Instant::now() + hold;
        let mut state = self.lock();
        while !state.released {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }
}

/// The disarm of the join return hook at the end of one hold.
///
/// The hook holds one join call at a time. The drop of this guard
/// takes the arm away. The bound of the hold and a panic of the test
/// therefore both leave the hook idle.
///
/// The guard carries the arm count of its own hold. A test that arms
/// the hook again while an earlier hold ends therefore keeps that new
/// arm.
#[cfg(looptier_test_hooks)]
struct JoinHookDisarm<'a> {
    /// The hook that this guard disarms.
    hook: &'a JoinReturnHook,
    /// The arm count of the hold of this guard.
    generation: u64,
}

#[cfg(looptier_test_hooks)]
impl Drop for JoinHookDisarm<'_> {
    fn drop(&mut self) {
        let mut state = self.hook.lock();
        if state.generation != self.generation {
            // A later arm took the hook. This guard belongs to the
            // hold of an earlier arm, so it clears nothing.
            return;
        }
        state.armed = false;
        state.reached = false;
        self.hook.changed.notify_all();
    }
}

/// Join the tailnet with one node and wait for the result.
///
/// The record holds the node handle for the life of the call, so a
/// caller at its own deadline ends the call with
/// [`NodeLog::abandon_join`]. The handle leaves the record when the
/// call returns.
///
/// A caller that gave the join up before this point leaves the abandon
/// mark in the record. The handle publication then closes the node,
/// and this function reports an error without a start.
///
/// A failed join leaves the close to the guard of the caller. The
/// message carries the cause of a failed control dial.
///
/// The function is the single reader of the node error text. Every
/// failure message of a join goes through [`join_failure_text`], which
/// removes the join secret from it.
fn up_node(sd: TailscaleHandle, log: &Arc<NodeLog>, context: &str) -> Result<(), TransportError> {
    if !log.set_join_handle(sd) {
        return Err(TransportError::JoinAbandoned {
            context: context.into(),
        });
    }
    // SAFETY: the handle comes from tailscale_new, and the node holds
    // its full configuration.
    let rc = unsafe { tailscale_up_tracked(sd) };
    // The test hook holds the call here. A test then closes the node
    // between the return of the join call and the decision below.
    #[cfg(looptier_test_hooks)]
    JOIN_RETURN_HOOK.reach();
    // The join is over, so no other thread may close through the
    // record. The guard of the caller closes a failed node.
    //
    // The take of the handle and the read of the abandon mark stand in
    // one critical section. A close that arrives at this point
    // therefore stands before the take, and the mark then names the
    // node as closed or closing. The call must not hand a closed node
    // back to the caller.
    let abandoned = log.finish_join();
    if abandoned || rc == JOIN_ABANDONED_CODE {
        return Err(TransportError::JoinAbandoned {
            context: context.into(),
        });
    }
    if rc != 0 {
        return Err(TransportError::Io {
            context: context.into(),
            source: std::io::Error::other(join_failure_text(&errmsg(sd), log)),
        });
    }
    lptr_log::emit!(target: "lptr::tsnet", lptr_log::catalog::NODE_SERVER_STARTED);
    Ok(())
}

/// Start one node without the wait for the tailnet.
///
/// The record holds the node handle for the life of the call, as for
/// [`up_node`]. A caller at its own deadline ends the call with
/// [`NodeLog::abandon_join`]. The start of a node without a key returns
/// once the node runs its login. A failed start leaves the close to the
/// guard of the caller.
fn start_node(
    sd: TailscaleHandle,
    log: &Arc<NodeLog>,
    context: &str,
) -> Result<(), TransportError> {
    if !log.set_join_handle(sd) {
        return Err(TransportError::JoinAbandoned {
            context: context.into(),
        });
    }
    // SAFETY: the handle comes from tailscale_new, and the node holds
    // its full configuration.
    let rc = unsafe { tailscale_start_tracked(sd) };
    let abandoned = log.finish_join();
    if abandoned || rc == JOIN_ABANDONED_CODE {
        return Err(TransportError::JoinAbandoned {
            context: context.into(),
        });
    }
    if rc != 0 {
        return Err(TransportError::Io {
            context: context.into(),
            source: std::io::Error::other(join_failure_text(&errmsg(sd), log)),
        });
    }
    lptr_log::emit!(target: "lptr::tsnet", lptr_log::catalog::NODE_SERVER_STARTED);
    Ok(())
}

/// The bound of one call in whole milliseconds, for the C side.
///
/// A bound above the range of the C type takes the largest value. A
/// bound below one millisecond takes one millisecond. The C side reads
/// zero as "no bound given" and waits its default bound.
fn bound_ms(bound: std::time::Duration) -> c_int {
    c_int::try_from(bound.as_millis())
        .unwrap_or(c_int::MAX)
        .max(1)
}

/// A key for the C side in a buffer that is wiped at its drop.
///
/// The buffer holds the key and one NUL byte at its end. A key with a
/// NUL byte gives the error of `context`. A `CString` would leave its
/// bytes in freed memory, so a key never takes that form.
pub(crate) fn key_buffer(
    key: &str,
    context: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, TransportError> {
    let mut buffer = zeroize::Zeroizing::new(Vec::with_capacity(key.len() + 1));
    buffer.extend_from_slice(key.as_bytes());
    if buffer.contains(&0) {
        return Err(TransportError::Io {
            context: context.into(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
        });
    }
    buffer.push(0);
    Ok(buffer)
}

/// A text for the C side, or the error of a text with a NUL byte.
fn c_text(text: &str, context: &str) -> Result<CString, TransportError> {
    CString::new(text).map_err(|_| TransportError::Io {
        context: context.into(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
    })
}

/// The JSON form of one prefs edit, as `ipn.MaskedPrefs` reads it.
///
/// The Go type embeds the prefs, so their fields stand at the top level
/// beside the `…Set` flags. A field without a value gets no key and no
/// flag, so the node keeps it.
fn masked_prefs_json(prefs: &crate::stack::NodePrefs) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(want) = prefs.want_running {
        map.insert("WantRunning".into(), want.into());
        map.insert("WantRunningSet".into(), true.into());
    }
    if let Some(out) = prefs.logged_out {
        map.insert("LoggedOut".into(), out.into());
        map.insert("LoggedOutSet".into(), true.into());
    }
    if let Some(hostname) = &prefs.hostname {
        map.insert("Hostname".into(), hostname.clone().into());
        map.insert("HostnameSet".into(), true.into());
    }
    serde_json::Value::Object(map)
}

impl TailscaleNode {
    /// Create and join a new embedded Tailscale node.
    ///
    /// The node gets its own log record. A caller that must read the
    /// cause of a failed join at its own deadline calls
    /// [`TailscaleNode::join_with_log`] instead.
    pub fn join(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let log = Arc::new(NodeLog::with_secret(control_url, auth_key));
        Self::join_with_log(state_dir, control_url, auth_key, hostname, log)
    }

    /// Create and join a new node, and record its log in `log`.
    ///
    /// The join call blocks until the node joins or fails. A caller
    /// that bounds the wait keeps the log handle: the blocking call
    /// stays alive after that bound, and the record still names the
    /// cause. Such a caller then ends the call with
    /// [`NodeLog::abandon_join`].
    pub fn join_with_log(
        state_dir: PathBuf,
        control_url: &str,
        auth_key: &str,
        hostname: &str,
        log: Arc<NodeLog>,
    ) -> Result<Self, TransportError> {
        // The guard owns the node until this function returns it. Every
        // error path below closes the node through the guard.
        let guard = NodeGuard::new();
        let sd = guard.sd;
        setup_node(sd, &state_dir, control_url, hostname, &log)?;

        // The buffer is wiped at its drop, on every path.
        let c_key = key_buffer(auth_key, "key")?;
        // SAFETY: the handle comes from tailscale_new. The key buffer
        // holds one NUL byte at its end and lives past the call. The Go
        // side copies the key.
        let rc = unsafe { tailscale_set_authkey(sd, c_key.as_ptr().cast::<c_char>()) };
        drop(c_key);
        if rc != 0 {
            return Err(TransportError::Io {
                context: "set key".into(),
                source: std::io::Error::other(errmsg(sd)),
            });
        }

        up_node(sd, &log, "tailscale up")?;

        Ok(Self {
            sd: guard.release(),
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(ListenerState::None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
            close_started: std::sync::atomic::AtomicBool::new(false),
            filter: Arc::new(StatusFilter::new(Some(log))),
        })
    }

    /// Rejoin from an existing state directory (no auth key needed).
    ///
    /// The node gets its own log record, and a failed rejoin carries
    /// the cause from that record. A caller that must read the cause at
    /// its own deadline calls [`TailscaleNode::rejoin_with_log`]
    /// instead.
    pub fn rejoin(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
    ) -> Result<Self, TransportError> {
        let log = Arc::new(NodeLog::new(control_url));
        Self::rejoin_with_log(state_dir, control_url, hostname, log)
    }

    /// Rejoin from an existing state directory, and record its log in
    /// `log`.
    ///
    /// The rejoin carries no secret, so the record holds the control
    /// URL only. The shape scrub still covers the known key forms.
    ///
    /// The rejoin call blocks until the node joins or fails. A caller
    /// that bounds the wait keeps the log handle: the blocking call
    /// stays alive after that bound, and the record still names the
    /// cause. Such a caller then ends the call with
    /// [`NodeLog::abandon_join`].
    pub fn rejoin_with_log(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
        log: Arc<NodeLog>,
    ) -> Result<Self, TransportError> {
        // The guard owns the node until this function returns it. Every
        // error path below closes the node through the guard.
        let guard = NodeGuard::new();
        let sd = guard.sd;
        setup_node(sd, &state_dir, control_url, hostname, &log)?;

        up_node(sd, &log, "rejoin")?;

        Ok(Self {
            sd: guard.release(),
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(ListenerState::None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
            close_started: std::sync::atomic::AtomicBool::new(false),
            filter: Arc::new(StatusFilter::new(Some(log))),
        })
    }

    /// Start a node without a key and without the wait for the tailnet,
    /// and record its log in `log`.
    ///
    /// A node without a stored state then asks the control server for a
    /// login URL. Its status then carries that URL. A node with a stored
    /// state joins as at a rejoin. The caller reads the state of the
    /// node from its status.
    ///
    /// The start call blocks until the node runs. A caller that bounds
    /// the wait keeps the log handle, and it gives the call up with
    /// [`NodeLog::abandon_join`]. The start itself has no bound
    /// (`TsnetStartTracked`, `go/looptier_login.go`). An abandoned start
    /// closes its node only when the start returns. A start that never
    /// returns keeps its thread and its node until the process exits.
    pub fn start_with_log(
        state_dir: PathBuf,
        control_url: &str,
        hostname: &str,
        log: Arc<NodeLog>,
    ) -> Result<Self, TransportError> {
        // The guard owns the node until this function returns it. Every
        // error path below closes the node through the guard.
        let guard = NodeGuard::new();
        let sd = guard.sd;
        setup_node(sd, &state_dir, control_url, hostname, &log)?;

        start_node(sd, &log, "tailscale start")?;

        Ok(Self {
            sd: guard.release(),
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(ListenerState::None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
            close_started: std::sync::atomic::AtomicBool::new(false),
            filter: Arc::new(StatusFilter::new(Some(log))),
        })
    }

    /// Make one node handle without a join (test hook).
    ///
    /// The node holds a handle of the node table of the overlay. It
    /// never starts a server, so its close takes the record out of
    /// that table and closes nothing else. A test reads the table
    /// count with [`tracked_nodes`].
    ///
    /// The ordinary join needs a control server, so a test of the
    /// close mark alone takes this node instead.
    #[cfg(looptier_test_hooks)]
    pub fn new_for_test(state_dir: PathBuf) -> Self {
        let guard = NodeGuard::new();
        Self {
            sd: guard.release(),
            state_dir,
            persistent_listener: Arc::new(std::sync::Mutex::new(ListenerState::None)),
            listen_port: Arc::new(std::sync::Mutex::new(None)),
            close_started: std::sync::atomic::AtomicBool::new(false),
            filter: Arc::new(StatusFilter::new(None)),
        }
    }

    /// Return the descriptor of the listener of the node (test hook).
    ///
    /// The first listen builds the listener, and the close of the node
    /// retires it. A live test of the accept path reads the descriptor
    /// and drives the listener record of the overlay through it.
    ///
    /// It returns `None` while the node holds no open listener.
    #[cfg(looptier_test_hooks)]
    pub fn listener_fd(&self) -> Option<c_int> {
        let guard = self.persistent_listener.lock().ok()?;
        match *guard {
            ListenerState::Open { fd, .. } => Some(fd),
            _ => None,
        }
    }

    /// Return the Tailscale IPs as strings.
    pub fn get_ips(&self) -> Vec<String> {
        let mut buf = vec![0u8; 256];
        let rc = unsafe { tailscale_getips(self.sd, buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if rc != 0 {
            return Vec::new();
        }
        let c_str = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
        c_str
            .to_string_lossy()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    /// Return the status JSON from the embedded node.
    ///
    /// Every health text of the status has lost every secret of the
    /// node ([`StatusFilter`]).
    pub fn status_json(&self) -> Option<serde_json::Value> {
        let mut status = status_json_of(self.sd)?;
        self.filter.apply(&mut status);
        Some(status)
    }

    /// The result of one call of the overlay, with the error text of the
    /// node.
    ///
    /// The text loses every secret of the node, so an error that echoes
    /// a key cannot carry it.
    fn result_of(&self, rc: c_int, context: &str) -> Result<(), TransportError> {
        if rc == 0 {
            return Ok(());
        }
        let detail = if rc == libc::EBADF {
            "the node is closed".to_string()
        } else {
            self.filter.scrub(&errmsg(self.sd))
        };
        Err(TransportError::Io {
            context: context.into(),
            source: std::io::Error::other(detail),
        })
    }
}

/// Map one frame of the peer subscription to the peers and the state of
/// the node.
///
/// The frame holds the keys of the status JSON that the two mapping
/// functions read. The frame passes the status filter of the node
/// first. A frame that is no JSON object gives no update.
fn update_from_frame(body: &[u8], filter: &StatusFilter) -> Option<crate::stack::PeerUpdate> {
    let mut status: serde_json::Value = serde_json::from_slice(body).ok()?;
    filter.apply(&mut status);
    status.is_object().then(|| crate::stack::PeerUpdate {
        state: state_from_status(&status),
        peers: peers_from_status(&status),
    })
}

/// Return the status JSON of one embedded node.
fn status_json_of(sd: TailscaleHandle) -> Option<serde_json::Value> {
    let mut json_ptr: *mut c_char = std::ptr::null_mut();
    let rc = unsafe { tailscale_status_json(sd, &mut json_ptr) };
    if rc != 0 || json_ptr.is_null() {
        return None;
    }
    let c_str = unsafe { CStr::from_ptr(json_ptr) };
    let value = serde_json::from_str(&c_str.to_string_lossy()).ok();
    unsafe { libc_free(json_ptr as *mut std::ffi::c_void) };
    value
}

impl NetworkStack for TailscaleNode {
    /// Follow the peer reports of the node.
    ///
    /// The node writes one frame per message of its IPN bus to a pipe.
    /// A frame holds the state, the peers, and the health after that
    /// message, in the form of the status JSON. A thread maps each frame
    /// with the functions of the status reading and gives the update to
    /// the sink. It never reads the node, so a later state never stands
    /// in for an earlier message. The close of the node cancels the bus
    /// watch first. The node then closes its end of the pipe, and the
    /// thread ends.
    fn watch_peers(&self, sink: crate::stack::PeerSink) -> bool {
        use std::os::fd::IntoRawFd;
        let Ok((reader, writer)) = std::io::pipe() else {
            return false;
        };
        let fd = writer.into_raw_fd();
        // SAFETY: the call takes the descriptor in every case, so this
        // side never closes it. The handle names a node of this stack.
        let rc = unsafe { tailscale_watch_peers(self.sd, fd) };
        if rc != 0 {
            return false;
        }
        let filter = Arc::clone(&self.filter);
        std::thread::Builder::new()
            .name("tsnet-peers".into())
            .spawn(move || {
                crate::stack::follow_frames(reader, |body| update_from_frame(body, &filter), &sink);
            })
            .is_ok()
    }

    fn state_sync(&self) -> StackState {
        match self.status_json() {
            Some(json) => state_from_status(&json),
            None => StackState::Error("status unavailable".to_string()),
        }
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        self.get_ips()
            .into_iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        match self.status_json() {
            Some(json) => peers_from_status(&json),
            None => Vec::new(),
        }
    }

    fn status_detail(&self) -> Option<serde_json::Value> {
        self.status_json()
    }

    /// Start a login through the browser on the node.
    ///
    /// The call carries the control server and the hostname of the
    /// profile. A logout left the node with an empty profile, and the
    /// login then applies both again.
    fn login_interactive(
        &self,
        target: crate::stack::LoginTarget<'_>,
        bound: std::time::Duration,
    ) -> Result<(), TransportError> {
        let url = c_text(target.control_url, "login")?;
        let host = c_text(target.hostname, "login")?;
        // A new login drops the kept error of a refused key.
        self.filter.set_refused(None);
        // SAFETY: the handle names a node of this stack. The two texts
        // hold a NUL byte at their end and live past the call.
        let rc = unsafe {
            tailscale_login_interactive(self.sd, url.as_ptr(), host.as_ptr(), bound_ms(bound))
        };
        self.result_of(rc, "login")
    }

    /// Log the node in with an auth key.
    ///
    /// The key crosses to the node in one buffer. The call wipes that
    /// buffer after the node took the key. From the call on, the exact
    /// key leaves every status read, error text, and log line of the
    /// node. That stands until [`NetworkStack::clear_login_secret`], or
    /// until the node closes.
    fn login_with_key(
        &self,
        key: &str,
        target: crate::stack::LoginTarget<'_>,
        bound: std::time::Duration,
    ) -> Result<(), TransportError> {
        let url = c_text(target.control_url, "login")?;
        let host = c_text(target.hostname, "login")?;
        // The wrapper wipes the buffer at its drop, on every path.
        let buffer = key_buffer(key, "login")?;
        self.filter.set_refused(None);
        if let Some(log) = &self.filter.log {
            log.set_login_secret(key);
        }
        // SAFETY: the handle names a node of this stack. The key buffer
        // and the two texts hold one NUL byte at their end, and they
        // live past the call. The Go side copies the key.
        let rc = unsafe {
            tailscale_login_with_key(
                self.sd,
                buffer.as_ptr().cast::<c_char>(),
                url.as_ptr(),
                host.as_ptr(),
                bound_ms(bound),
            )
        };
        drop(buffer);
        self.result_of(rc, "login")
    }

    /// End a login with an auth key.
    ///
    /// The node builds its control client again, without the key. A
    /// refused key leaves its scrubbed login error in the status, until
    /// the next login or logout. The end keeps the exact scrub of the
    /// key, also after a good end. The caller wipes it with
    /// [`NetworkStack::clear_login_secret`] when it receives the good
    /// end in time. Else the scrub stays until the close of the node.
    fn end_login_with_key(
        &self,
        refused: Option<&str>,
        bound: std::time::Duration,
    ) -> Result<(), TransportError> {
        if refused.is_some() {
            self.filter.set_refused(refused);
        }
        // SAFETY: the handle names a node of this stack.
        let rc = unsafe { tailscale_end_key_login(self.sd, bound_ms(bound)) };
        self.result_of(rc, "login end")
    }

    /// Wipe the exact scrub of the key of the last login with a key.
    ///
    /// The forms of the key are wiped at their drop.
    fn clear_login_secret(&self) {
        if let Some(log) = &self.filter.log {
            log.clear_login_secret();
        }
    }

    fn logout(&self, bound: std::time::Duration) -> Result<(), TransportError> {
        // A logout drops the kept error of a refused key.
        self.filter.set_refused(None);
        // SAFETY: the handle names a node of this stack.
        let rc = unsafe { tailscale_logout(self.sd, bound_ms(bound)) };
        self.result_of(rc, "logout")
    }

    fn edit_prefs(
        &self,
        prefs: &crate::stack::NodePrefs,
        bound: std::time::Duration,
    ) -> Result<(), TransportError> {
        let text = c_text(&masked_prefs_json(prefs).to_string(), "prefs edit")?;
        // SAFETY: the handle names a node of this stack. The text holds
        // a NUL byte at its end and lives past the call.
        let rc = unsafe { tailscale_edit_prefs(self.sd, text.as_ptr(), bound_ms(bound)) };
        self.result_of(rc, "prefs edit")
    }

    /// Report whether the close of the node started.
    ///
    /// The close sets the mark before it moves the listener cache to
    /// its closed state. An accept that the close ended therefore
    /// always finds the mark.
    fn is_closed(&self) -> bool {
        self.close_started
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn dial(&self, addr: &str, port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        let addr = addr.to_string();
        let sd = self.sd;
        Box::pin(async move {
            let target = format!("{addr}:{port}");
            // Run the blocking dial on a dedicated thread. The fd is
            // wrapped in OwnedRawFd so a cancelled future closes it.
            //
            // The dial carries its own deadline. A tokio timeout would
            // only drop the future: the blocking thread would stay in
            // the FFI call, and the thread would leak for the life of
            // the process. The Go side cancels the dial context
            // instead, so the call returns and the thread ends.
            //
            // The overlay also holds the dial under the lifecycle gate
            // of the node. A dial of a node that never started gives
            // the abandoned code. A dial that the close of the node
            // ended gives the same code. The node is then closed or
            // closing, and it holds no failure of its own.
            let owned_fd = tokio::task::spawn_blocking(move || {
                let c_net = CString::new("tcp").unwrap();
                let c_addr = CString::new(target.as_str()).map_err(|_| TransportError::Io {
                    context: "addr".into(),
                    source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL"),
                })?;
                let mut conn: TailscaleConn = 0;
                let timeout_ms = (crate::TAILSCALE_DIAL_TIMEOUT_SECS * 1000) as c_int;
                let rc = unsafe {
                    tailscale_dial_timeout(
                        sd,
                        c_net.as_ptr(),
                        c_addr.as_ptr(),
                        timeout_ms,
                        &mut conn,
                    )
                };
                if rc == JOIN_ABANDONED_CODE {
                    return Err(TransportError::Io {
                        context: format!("dial {target}"),
                        source: std::io::Error::other("the node closed"),
                    });
                }
                if rc != 0 {
                    return Err(TransportError::Io {
                        context: format!("dial {target}"),
                        source: std::io::Error::other(errmsg(sd)),
                    });
                }
                Ok(OwnedRawFd(conn))
            })
            .await
            .map_err(|e| TransportError::Io {
                context: "dial join".into(),
                source: std::io::Error::other(e.to_string()),
            })??;

            // Take ownership of the fd from the wrapper so wrap_fd can
            // consume it. Prevent the OwnedRawFd destructor from
            // closing the fd by forgetting it.
            let raw = owned_fd.0;
            std::mem::forget(owned_fd);
            let stream = wrap_fd(raw)?;
            Ok(Box::new(stream) as Box<dyn Connection>)
        })
    }

    /// Accept one inbound connection of the node.
    ///
    /// The node gives the host program a local socket, and that
    /// socket carries no address of the tailnet. The overlay file
    /// holds the connection of the tailnet itself. The accept
    /// therefore reads the address of the peer from the overlay, and
    /// the result names that peer.
    fn listen(&self, port: u16) -> crate::stack::BoxFut<'_, crate::stack::AcceptResult> {
        // Assert the single-port invariant: every call must use the
        // same port, because the persistent listener is not keyed.
        if let Ok(mut lp) = self.listen_port.lock() {
            match *lp {
                Some(p) => debug_assert_eq!(
                    p, port,
                    "TailscaleNode::listen called with port {port} but bound to {p}"
                ),
                None => *lp = Some(port),
            }
        }
        let listener_cache = self.persistent_listener.clone();
        let sd = self.sd;
        Box::pin(async move {
            // Run the blocking listen+accept on a dedicated thread.
            // The fd is wrapped in OwnedRawFd so a cancelled future
            // closes it.
            let accepted = tokio::task::spawn_blocking(move || {
                // Ensure the persistent listener exists.
                let mut guard = listener_cache.lock().map_err(|_| TransportError::Io {
                    context: "listener lock".into(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let (listener, generation) = match *guard {
                    ListenerState::Open { fd, generation } => (fd, generation),
                    ListenerState::Closed => {
                        // The close of the node took the listener. A
                        // record from this call would have no owner:
                        // the close already passed the listener step.
                        // The accept loop of the caller ends here.
                        return Err(TransportError::Io {
                            context: "listen".into(),
                            source: std::io::Error::other("the node closed"),
                        });
                    }
                    ListenerState::None => {
                        let bind = format!(":{port}");
                        let mut l: TailscaleListener = 0;
                        let rc = open_listener(sd, &bind, &mut l);
                        if rc != 0 {
                            return Err(TransportError::Io {
                                context: format!("listen {bind}"),
                                source: std::io::Error::other(errmsg(sd)),
                            });
                        }
                        let generation = LISTENER_GENERATION.fetch_add(1, Ordering::Relaxed);
                        *guard = ListenerState::Open { fd: l, generation };
                        (l, generation)
                    }
                };
                drop(guard);
                // Accept one connection. The overlay receives on a
                // descriptor of its own side. This thread may
                // therefore close the listener at any point of the
                // call.
                let mut conn: TailscaleConn = 0;
                // SAFETY: `listener` comes from the tracked listen
                // above. The overlay writes one descriptor on success
                // only.
                let rc = unsafe { tailscale_accept_tracked(listener, &mut conn) };
                if rc != 0 {
                    let detail = errmsg(sd);
                    // The overlay retires a listener at a record of
                    // another shape. That listener takes no connection
                    // again, so the cache lets it go. The next listen
                    // then builds a new listener. A closed cache keeps
                    // its state, and no listener follows.
                    drop_failed_listener(&listener_cache, listener, generation);
                    return Err(TransportError::Io {
                        context: "accept".into(),
                        source: std::io::Error::other(detail),
                    });
                }
                // The read stands beside the accept. The overlay
                // holds the record of the connection from the accept
                // to the end of that connection.
                let peer_address = accepted_peer_address(conn);
                Ok((OwnedRawFd(conn), peer_address))
            })
            .await
            .map_err(|e| TransportError::Io {
                context: "accept join".into(),
                source: std::io::Error::other(e.to_string()),
            })??;

            let (owned_fd, peer_address) = accepted;
            let raw = owned_fd.0;
            std::mem::forget(owned_fd);
            let stream = wrap_fd(raw)?;
            Ok(crate::stack::OverlayAccept {
                conn: Box::new(stream) as Box<dyn Connection>,
                peer_address,
            })
        })
    }

    /// Close the node on a blocking thread.
    ///
    /// The FFI close talks to the Go runtime. It cancels the join and
    /// stops the node. It then waits for the shutdown of the netstack,
    /// the engine, and the message bus. The call therefore blocks its
    /// thread for as long as that shutdown needs. A tokio worker must
    /// not carry it, so the call runs on a blocking thread. The caller
    /// can then bound its wait with a timeout.
    ///
    /// The call marks the node right before it starts the blocking
    /// close. A caller that gives up at its own deadline then drops
    /// the node. The drop leaves the close to the blocking thread.
    ///
    /// The mark stands inside the returned future. A caller that
    /// drops that future without a poll therefore leaves no mark. The
    /// drop of the node then runs the close itself.
    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        let sd = self.sd;
        let listener = Arc::clone(&self.persistent_listener);
        Box::pin(async move {
            self.close_started
                .store(true, std::sync::atomic::Ordering::Release);
            let closed =
                tokio::task::spawn_blocking(move || close_node_handle(sd, &listener)).await;
            if let Err(e) = closed {
                // The blocking task did not finish the close: it
                // panicked, or the runtime stopped before the task
                // ran. The mark stays. The node keeps its handle, and
                // it leaks by design. A second close from the drop of
                // the node would block the thread of that drop. It
                // could also run beside the first close.
                lptr_log::emit!(target: "lptr::tsnet", lptr_log::catalog::NODE_CLOSE_STOPPED, error = e);
            }
        })
    }
}

impl Drop for TailscaleNode {
    /// Close a node that the close call never reached.
    ///
    /// [`NetworkStack::close`] is the ordinary path of a node of the
    /// service. This drop is the backstop for every other path. Two
    /// such paths are a node that no registry took, and a node of a
    /// startup that failed. It runs the FFI close on the thread of the
    /// drop. A drop cannot wait for a blocking task, so it takes the
    /// block itself.
    ///
    /// The overlay close runs whatever the node did before. It closes
    /// the node, and the reader thread reads the last lines of the
    /// shutdown. A node that the close call already took reports EBADF
    /// here, and the drop leaves it.
    ///
    /// The log file closes on one of two paths. On the immediate path
    /// the overlay closes it inside this call. On the deferred path a
    /// dial stood past the drain bound of the overlay. The last dial
    /// of the node then takes the close of the server, on a goroutine
    /// of its own. That goroutine owns the log file, and it closes the
    /// file after the close of the server.
    ///
    /// Nothing synchronizes that goroutine with this drop. The
    /// goroutine can end before the drop returns, and it can end after
    /// it.
    ///
    /// The reader thread of the route ends when it reads the end of
    /// file. The close of the log file makes that end available. No
    /// caller joins the reader thread. The exit of the process waits
    /// for neither the thread nor the goroutine.
    ///
    /// A close that is in flight owns the node. The drop then returns
    /// at once. A second close would otherwise block the thread of the
    /// drop for the full close. The deadline of the caller would then
    /// count for nothing.
    fn drop(&mut self) {
        if self
            .close_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        close_node_handle(self.sd, &self.persistent_listener);
    }
}

/// Close the listener of one node, then the node itself.
///
/// The cache of the listener moves to [`ListenerState::Closed`] under
/// its lock, before this function retires anything. A listen call of
/// an accept loop can arrive after that step. It then fails, and it
/// builds no listener that this close would miss.
///
/// The order of the listener close is fixed. The overlay retires the
/// listener first. That retirement ends every accept call, stops the
/// accept loop, and closes the two descriptors of the Go side. This
/// side closes its own descriptor after that call. The number of this
/// side therefore stays valid for the whole retirement. No call of the
/// Go side can meet a socket that took the free number.
///
/// The retirement shuts the socket of the listener down, so a parked
/// accept call returns with an error. The accept loop of the caller
/// then stops.
///
/// The overlay close also holds the dials of the node. It cancels the
/// dial context of the node, and it then waits for every dial in
/// flight. No dial therefore stands inside the close of the tsnet
/// server. The wait carries its own bound inside the overlay.
///
/// The function blocks its thread. The close of the node waits for the
/// shutdown of the netstack, the engine, and the message bus.
fn close_node_handle(sd: TailscaleHandle, listener: &Mutex<ListenerState>) {
    // A poisoned lock names a panic of another thread inside one of
    // these short sections. The close must still run, so it takes the
    // state whatever the lock reports.
    let held = {
        let mut guard = listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::replace(&mut *guard, ListenerState::Closed)
    };
    if let ListenerState::Open { fd, .. } = held {
        // SAFETY: the descriptor comes from the tracked listen of the
        // overlay. The overlay reports EBADF for a listener that it
        // already retired.
        unsafe { tailscale_listener_close_tracked(fd) };
        // SAFETY: this side owns the descriptor, and the retirement
        // above returned. No call of the Go side reads this number.
        unsafe { libc::close(fd) };
    }
    // The test hook of the shutdown bound. It holds this thread, so
    // the close of the node runs past the deadline of the service.
    crate::stack::hold_close_for_test();
    // SAFETY: the handle comes from tailscale_new. The overlay close
    // takes the node out of the table, so a second close finds
    // nothing and reports EBADF.
    unsafe { tailscale_close_always(sd) };
    // The close of the server leaves no other mark on this side. The
    // debug line carries the count, so a reader of the log tells a kept
    // node from a closed one.
    lptr_log::emit!(
        target: "lptr::tsnet",
        lptr_log::catalog::NODE_SERVER_CLOSED,
        closes = server_closes()
    );
}

/// Wrap a libtailscale fd in a tokio TcpStream with nonblocking mode.
/// An owned raw fd that closes on drop.
///
/// This prevents fd leaks when an async future holding a raw fd is
/// cancelled between `spawn_blocking` and `wrap_fd`.
#[cfg(unix)]
struct OwnedRawFd(c_int);

#[cfg(unix)]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        // SAFETY: the fd is valid and we own it.
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
fn wrap_fd(fd: c_int) -> Result<tokio::net::TcpStream, TransportError> {
    use std::os::unix::io::FromRawFd;
    // SAFETY: the fd is valid and we take ownership.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| TransportError::Io {
            context: "set nonblocking".into(),
            source: e,
        })?;
    tokio::net::TcpStream::from_std(std_stream).map_err(|e| TransportError::Io {
        context: "wrap fd".into(),
        source: e,
    })
}

#[cfg(not(unix))]
fn wrap_fd(_fd: c_int) -> Result<tokio::net::TcpStream, TransportError> {
    Err(TransportError::Io {
        context: "fd wrap".into(),
        source: std::io::Error::other("not supported"),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CAUSE_BYTES, CAUSE_RING_LINES, LOG_LINE_BYTES, LOG_QUEUE_LINES, LOG_RING_LINES,
        LOGIN_ERROR_PREFIX, NodeLog, StatusFilter, bound_ms, control_endpoint, join_failure_text,
        json_string_body, json_string_forms, key_buffer, log_upload_disabled, peers_from_status,
        scrub_auth_keys, state_from_status, update_from_frame, with_failure_cause,
    };
    use crate::stack::StackState;
    use std::sync::Arc;

    /// A spent bound reaches the C side as one millisecond, not as zero.
    ///
    /// The C side reads zero as "no bound given" and waits ten seconds.
    /// A bound above the C range takes the largest value.
    ///
    /// Falsification: drop the lower clamp of `bound_ms`. A zero bound
    /// gives 0, and the first assertion goes RED.
    #[test]
    fn a_spent_bound_reaches_the_c_side_as_one_millisecond() {
        assert_eq!(bound_ms(std::time::Duration::ZERO), 1);
        assert_eq!(bound_ms(std::time::Duration::from_micros(400)), 1);
        assert_eq!(bound_ms(std::time::Duration::from_millis(2500)), 2500);
        assert_eq!(
            bound_ms(std::time::Duration::from_secs(u64::MAX / 4)),
            std::os::raw::c_int::MAX
        );
    }

    /// A frame of the peer subscription maps to the state and the peers
    /// that the same status JSON gives. A peer without a Tailscale
    /// address gets no row. A frame that is no JSON object gives none.
    #[test]
    fn a_frame_maps_like_a_status() {
        let frame = serde_json::json!({
            "BackendState": "Running",
            "Peer": {
                "nodekey:1": {
                    "HostName": "peer-one",
                    "DNSName": "peer-one.tailnet.",
                    "TailscaleIPs": ["100.64.0.7", "fd7a:115c:a1e0::7"],
                    "Online": true
                },
                "nodekey:2": {
                    "HostName": "",
                    "DNSName": "peer-two.tailnet.",
                    "TailscaleIPs": [],
                    "Online": false
                }
            },
            "Health": []
        });
        let body = serde_json::to_vec(&frame).expect("a frame");
        let update = update_from_frame(&body, &StatusFilter::new(None)).expect("an update");
        assert_eq!(update.state, state_from_status(&frame));
        assert_eq!(update.state, StackState::Joined);
        let rows = |peers: &[crate::stack::OverlayPeer]| {
            peers
                .iter()
                .map(|peer| {
                    (
                        peer.name.clone(),
                        peer.address.clone(),
                        peer.presence.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(rows(&update.peers), rows(&peers_from_status(&frame)));
        assert_eq!(
            rows(&update.peers),
            [(
                "peer-one".to_string(),
                "100.64.0.7".to_string(),
                "online".to_string()
            )]
        );
        let login = serde_json::to_vec(&status("NeedsLogin")).expect("a frame");
        assert_eq!(
            update_from_frame(&login, &StatusFilter::new(None)).map(|update| update.state),
            Some(StackState::NeedsAuth)
        );
        assert!(
            update_from_frame(b"[1]", &StatusFilter::new(None)).is_none(),
            "an array is no frame"
        );
        assert!(
            update_from_frame(b"{", &StatusFilter::new(None)).is_none(),
            "a cut frame is none"
        );
    }

    /// Build a status fixture with one backend state.
    fn status(backend: &str) -> serde_json::Value {
        serde_json::json!({ "BackendState": backend, "Health": [] })
    }

    /// A prefs edit carries one value and one `…Set` flag per field
    /// with a value, in the form of `ipn.MaskedPrefs`.
    ///
    /// Falsification: drop the `WantRunningSet` flag in
    /// `masked_prefs_json`. The node then keeps its prefs, and the
    /// document assertion goes RED.
    #[test]
    fn the_masked_prefs_json_flags_each_field() {
        let empty = super::masked_prefs_json(&crate::stack::NodePrefs::default());
        assert_eq!(empty, serde_json::json!({}));
        let down = super::masked_prefs_json(&crate::stack::NodePrefs {
            want_running: Some(false),
            ..Default::default()
        });
        assert_eq!(
            down,
            serde_json::json!({ "WantRunning": false, "WantRunningSet": true })
        );
        let all = super::masked_prefs_json(&crate::stack::NodePrefs {
            want_running: Some(true),
            logged_out: Some(false),
            hostname: Some("node-c".to_string()),
        });
        assert_eq!(
            all,
            serde_json::json!({
                "WantRunning": true, "WantRunningSet": true,
                "LoggedOut": false, "LoggedOutSet": true,
                "Hostname": "node-c", "HostnameSet": true,
            })
        );
    }

    /// Each of the seven backend states maps to its profile word.
    ///
    /// `Running` is joined. `Starting` and `NoState` are joins.
    /// `NeedsLogin` waits for a login and `NeedsMachineAuth` for the
    /// approval of an admin. `Stopped` is the stopped stack state. A
    /// node of another user account is an error.
    ///
    /// Falsification: map "NeedsMachineAuth" to `NeedsAuth` in
    /// `state_from_status`. The approval assertion goes RED.
    #[test]
    fn backend_states_map_to_the_profile_words() {
        assert_eq!(state_from_status(&status("Running")), StackState::Joined);
        assert_eq!(state_from_status(&status("Starting")), StackState::Joining);
        assert_eq!(state_from_status(&status("NoState")), StackState::Joining);
        assert_eq!(
            state_from_status(&status("NeedsLogin")),
            StackState::NeedsAuth
        );
        assert_eq!(
            state_from_status(&status("NeedsMachineAuth")),
            StackState::WaitingForApproval
        );
        assert_eq!(
            StackState::WaitingForApproval.to_string(),
            "waiting-for-approval"
        );
        assert_eq!(state_from_status(&status("Stopped")), StackState::Stopped);
        assert_eq!(StackState::Stopped.to_string(), "stopped");
        match state_from_status(&status("InUseOtherUser")) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("user"),
                    "the reason must name the cause: {reason}"
                );
            }
            other => panic!("a held node must report an error, got {other}"),
        }
    }

    /// A login error in the health list makes the node an error. The
    /// error carries the text of the node. A running node stays joined.
    ///
    /// Falsification: drop the login error check of
    /// `state_from_status`. The state reads `needs-auth` and goes RED.
    #[test]
    fn a_login_error_in_the_health_list_reads_error() {
        let text = "You are logged out. The last login error was: connection refused";
        for backend in ["NeedsLogin", "Starting", "NoState"] {
            let json = serde_json::json!({ "BackendState": backend, "Health": [text] });
            assert_eq!(
                state_from_status(&json),
                StackState::Error(text.to_string()),
                "the login error wins over {backend}"
            );
        }
        // A running node keeps its tailnet: it stays joined.
        let running = serde_json::json!({ "BackendState": "Running", "Health": [text] });
        assert_eq!(state_from_status(&running), StackState::Joined);
        // The plain logged-out text carries no error, so it is no
        // failure: the node waits for a login.
        let plain = serde_json::json!({
            "BackendState": "NeedsLogin",
            "Health": ["You are logged out."],
        });
        assert_eq!(state_from_status(&plain), StackState::NeedsAuth);
    }

    /// A status in the stopped state gives no peer row, whatever its
    /// peer table holds.
    ///
    /// Falsification: drop the stopped check of `peers_from_status`.
    /// The two peers come back, and the count goes RED.
    #[test]
    fn a_stopped_status_gives_no_peers() {
        let peer = |ip: &str| serde_json::json!({ "HostName": "node", "TailscaleIPs": [ip], "Online": true });
        let json = serde_json::json!({
            "BackendState": "Stopped",
            "Peer": { "nodekey:1": peer("100.64.0.2"), "nodekey:2": peer("100.64.0.3") },
            "Health": [],
        });
        assert!(
            peers_from_status(&json).is_empty(),
            "a stopped node has no peers"
        );
        let running = serde_json::json!({
            "BackendState": "Running",
            "Peer": json["Peer"].clone(),
        });
        assert_eq!(
            peers_from_status(&running).len(),
            2,
            "a running node keeps them"
        );
    }

    /// The path of each peer follows the rule of `tailscale status`.
    ///
    /// An active peer with a current address is direct. An active peer
    /// with a peer-relay address is relayed by that address. An active
    /// peer with a DERP region alone is relayed by the region code. An
    /// idle peer has no path. No row carries a latency.
    ///
    /// Falsification: read the current address before the active flag
    /// in `path_of_peer`. The idle peer reads `direct` and goes RED.
    #[test]
    fn path_of_a_peer_status() {
        let json = serde_json::json!({
            "BackendState": "Running",
            "Peer": {
                "nodekey:1": {
                    "HostName": "direct", "TailscaleIPs": ["100.64.0.1"], "Online": true,
                    "Active": true, "CurAddr": "192.0.2.1:41641", "Relay": "test",
                },
                "nodekey:2": {
                    "HostName": "peer-relay", "TailscaleIPs": ["100.64.0.2"], "Online": true,
                    "Active": true, "CurAddr": "", "PeerRelay": "192.0.2.9:7777:5",
                    "Relay": "test",
                },
                "nodekey:3": {
                    "HostName": "derp", "TailscaleIPs": ["100.64.0.3"], "Online": true,
                    "Active": true, "CurAddr": "", "PeerRelay": "", "Relay": "test",
                },
                "nodekey:4": {
                    "HostName": "idle", "TailscaleIPs": ["100.64.0.4"], "Online": true,
                    "Active": false, "CurAddr": "192.0.2.4:41641", "Relay": "test",
                },
            },
        });
        let mut rows: Vec<_> = peers_from_status(&json)
            .into_iter()
            .map(|peer| {
                (
                    peer.name,
                    peer.path.map(|path| path.word()),
                    peer.relay,
                    peer.latency_ms,
                )
            })
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            [
                (
                    "derp".to_string(),
                    Some("relay"),
                    Some("test".to_string()),
                    None
                ),
                ("direct".to_string(), Some("direct"), None, None),
                ("idle".to_string(), None, None, None),
                (
                    "peer-relay".to_string(),
                    Some("relay"),
                    Some("192.0.2.9:7777:5".to_string()),
                    None
                ),
            ]
        );
    }

    /// A state outside the vendored set becomes an error that names it.
    #[test]
    fn an_unknown_state_becomes_an_error() {
        match state_from_status(&status("Frobnicating")) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("Frobnicating"),
                    "the reason must carry the raw state: {reason}"
                );
            }
            other => panic!("an unknown state must report an error, got {other}"),
        }
    }

    /// The health list gives the reason when the node reports one.
    ///
    /// Falsification: drop the health list from the reason -> the
    /// message keeps the default text only and this assertion fails.
    #[test]
    fn the_health_list_feeds_the_error_reason() {
        let json = serde_json::json!({
            "BackendState": "InUseOtherUser",
            "Health": ["control server unreachable"],
        });
        match state_from_status(&json) {
            StackState::Error(reason) => {
                assert!(
                    reason.contains("control server unreachable"),
                    "the reason must carry the health text: {reason}"
                );
            }
            other => panic!("a held node must report an error, got {other}"),
        }
    }

    /// A peer with a tailnet address becomes one row.
    #[test]
    fn a_peer_row_carries_the_status_data() {
        let status = serde_json::json!({
            "Peer": {
                "key-one": {
                    "HostName": "node-two",
                    "TailscaleIPs": ["100.64.0.2"],
                    "Online": true,
                },
            },
        });
        let rows = peers_from_status(&status);
        assert_eq!(rows.len(), 1, "one peer must give one row: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
        assert_eq!(rows[0].address, "100.64.0.2");
        assert_eq!(rows[0].presence, "online");
    }

    /// A peer without a tailnet address is no dial candidate, so it
    /// gets no row. This rule holds the OverlayPeer address invariant.
    ///
    /// Falsification: map an address-less peer to an empty address
    /// again -> the row count rises and this assertion fails.
    #[test]
    fn a_peer_without_an_address_gets_no_row() {
        let status = serde_json::json!({
            "Peer": {
                "key-one": { "HostName": "no-address", "Online": true },
                "key-two": {
                    "HostName": "node-two",
                    "TailscaleIPs": ["100.64.0.2"],
                    "Online": false,
                },
            },
        });
        let rows = peers_from_status(&status);
        assert_eq!(rows.len(), 1, "only the addressed peer must stay: {rows:?}");
        assert_eq!(rows[0].name, "node-two");
        assert_eq!(rows[0].presence, "offline");
        assert!(
            rows.iter().all(|row| !row.address.is_empty()),
            "no row may carry an empty address: {rows:?}"
        );
    }

    /// The URL of the fixture control server in these tests.
    const TEST_CONTROL_URL: &str = "http://127.0.0.1:39657";

    /// One control dial failure line from the node.
    fn refused_line(port: u16) -> String {
        format!(
            "Received error: fetch control key: Get \
             \"http://127.0.0.1:{port}/key?v=118\": dial tcp 127.0.0.1:{port}: \
             connect: connection refused"
        )
    }

    /// The endpoint keeps the host and the port of the control URL.
    #[test]
    fn the_endpoint_carries_the_host_and_the_port() {
        assert_eq!(control_endpoint(TEST_CONTROL_URL), "127.0.0.1:39657");
        assert_eq!(
            control_endpoint("https://control.example.com/path"),
            "control.example.com"
        );
        assert_eq!(control_endpoint(""), "");
    }

    /// The ring keeps the last lines and drops the older ones.
    ///
    /// Falsification: remove the cap from `push_bounded` -> the ring
    /// grows past the limit and the length assertion fails.
    #[test]
    fn the_ring_keeps_the_last_lines() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for i in 0..(LOG_RING_LINES * 2) {
            log.record(&format!("line {i}"));
        }
        let lines = log.recent();
        assert_eq!(
            lines.len(),
            LOG_RING_LINES,
            "the ring must hold the cap only: {lines:?}"
        );
        assert_eq!(lines[0], format!("line {}", LOG_RING_LINES));
        assert_eq!(
            lines[LOG_RING_LINES - 1],
            format!("line {}", LOG_RING_LINES * 2 - 1)
        );
    }

    /// A long line enters the ring cut to the byte limit.
    #[test]
    fn a_long_line_enters_the_ring_cut() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record(&"a".repeat(LOG_LINE_BYTES * 4));
        let lines = log.recent();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0].len(),
            LOG_LINE_BYTES,
            "the ring must cut a long line"
        );
    }

    /// A cut never splits a character.
    #[test]
    fn a_cut_line_stays_valid_text() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        // Each character takes 3 bytes, so the limit falls inside one.
        log.record(&"中".repeat(LOG_LINE_BYTES));
        let lines = log.recent();
        assert!(
            lines[0].len() <= LOG_LINE_BYTES,
            "the cut must hold the limit: {}",
            lines[0].len()
        );
        assert!(
            lines[0].chars().all(|c| c == '中'),
            "the cut must keep whole characters: {}",
            lines[0]
        );
    }

    /// A node keeps the exact scrub of a login key until its caller
    /// wipes it.
    ///
    /// The old control client can still hold the key after a failed or
    /// a late end. The record then keeps removing the key until the
    /// node closes. Only the wipe of the caller ends the scrub.
    ///
    /// Falsification: let `TailscaleNode::clear_login_secret` do
    /// nothing. The wipe assertion goes RED.
    #[cfg(looptier_test_hooks)]
    #[test]
    fn the_scrub_stays_until_the_caller_wipes_it() {
        use crate::stack::NetworkStack;
        let key = "odd-key-4567";
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let log = Arc::new(NodeLog::new("http://127.0.0.1:9"));
        let mut node = super::TailscaleNode::new_for_test(dir.path().join("scrub"));
        node.filter = Arc::new(StatusFilter::new(Some(Arc::clone(&log))));
        log.set_login_secret(key);
        log.record(&format!("control: RegisterReq: {key}"));
        assert!(
            log.recent().iter().all(|line| !line.contains(key)),
            "the scrub stays before the wipe: {:?}",
            log.recent()
        );
        node.clear_login_secret();
        log.record(&format!("control: echo {key}"));
        assert!(
            log.recent().iter().any(|line| line.contains(key)),
            "the wipe ends the scrub: {:?}",
            log.recent()
        );
    }

    /// Both key paths hand the key to the node in a wiped buffer.
    ///
    /// The buffer holds the key and one NUL byte, and a key with a NUL
    /// byte is refused. The type of the buffer wipes its bytes at the
    /// drop. The test pins that type at compile time. The join of
    /// `network add` and the login with a key both build the buffer
    /// with `key_buffer`. Neither path builds a `CString` of the key.
    ///
    /// The buffer takes its full size at its start. A buffer that grows
    /// moves its bytes, and the old block keeps the key unwiped.
    ///
    /// Falsification: let `key_buffer` return a plain `Vec<u8>`. The
    /// type pin then fails the build. Let `key_buffer` start from
    /// `Vec::new()`. The capacity assertion goes RED. Let `join_with_log`
    /// build `CString::new(auth_key)` again. The source assertion goes
    /// RED.
    #[test]
    fn both_key_paths_use_the_wiped_buffer() {
        let key = "tskey-auth-k1";
        let buffer: zeroize::Zeroizing<Vec<u8>> =
            key_buffer(key, "key").expect("a key without NUL");
        assert_eq!(buffer.as_slice(), b"tskey-auth-k1\0");
        // The buffer never grows, so no freed block keeps the key.
        assert_eq!(
            buffer.capacity(),
            key.len() + 1,
            "the buffer takes its size at once"
        );
        assert!(key_buffer("a\0b", "key").is_err(), "a NUL byte is refused");
        let source = include_str!("tailscale.rs");
        for (start, end) in [
            ("    pub fn join_with_log(", "    pub fn rejoin("),
            ("    fn login_with_key(", "    fn end_login_with_key("),
        ] {
            let from = source.find(start).expect("the function is in the file");
            let to = from + source[from..].find(end).expect("the next item");
            let body = &source[from..to];
            assert!(body.contains("key_buffer("), "{start} uses the buffer");
            assert!(!body.contains("CString::new("), "{start} builds no CString");
        }
    }

    /// Every status read of a node loses a key that the control server
    /// echoes, whatever its shape.
    ///
    /// The key has no known key shape, so the shape scrub misses it.
    /// The login sets the exact key in the record. The filter then
    /// removes it from each health text and the state word of a reply.
    /// It also removes it from a peer frame, an error text, and a log
    /// line. After the end of the
    /// login a refused key stays as the scrubbed login error, until the
    /// node runs.
    ///
    /// Falsification: let `StatusFilter::apply` keep each health text
    /// as it is. The status assertion goes RED.
    #[test]
    fn every_status_read_loses_an_echoed_key() {
        let key = "odd-key-0123";
        let log = Arc::new(NodeLog::new("http://127.0.0.1:9"));
        log.set_login_secret(key);
        let filter = StatusFilter::new(Some(Arc::clone(&log)));
        let echo = format!("{LOGIN_ERROR_PREFIX} invalid key {key}");
        let raw = serde_json::json!({
            "BackendState": "NeedsLogin",
            "Health": [echo, format!("another text {key}")],
        });

        let mut status = raw.clone();
        filter.apply(&mut status);
        assert!(
            !status.to_string().contains(key),
            "the status holds no key: {status}"
        );
        match state_from_status(&status) {
            StackState::Error(text) => {
                assert!(text.starts_with(LOGIN_ERROR_PREFIX), "{text}");
                assert!(!text.contains(key), "the state word holds no key: {text}");
            }
            other => panic!("the refused key reads error: {other:?}"),
        }
        let frame = serde_json::to_vec(&raw).expect("the frame encodes");
        let update = update_from_frame(&frame, &filter).expect("an update");
        assert!(
            !format!("{:?}", update.state).contains(key),
            "the frame holds no key"
        );
        assert!(
            !filter.scrub(&format!("login: {key}")).contains(key),
            "an error text holds no key"
        );
        log.record(&format!("control: RegisterReq: {key}"));
        assert!(
            log.recent().iter().all(|line| !line.contains(key)),
            "the log holds no key: {:?}",
            log.recent()
        );

        // The end of the login keeps the refusal and wipes the key.
        filter.set_refused(Some(&echo));
        log.clear_login_secret();
        let mut cleared = serde_json::json!({ "BackendState": "NeedsLogin", "Health": null });
        filter.apply(&mut cleared);
        match state_from_status(&cleared) {
            StackState::Error(text) => {
                assert!(text.starts_with(LOGIN_ERROR_PREFIX), "{text}");
                assert!(!text.contains(key), "the kept error holds no key: {text}");
            }
            other => panic!("the kept refusal reads error: {other:?}"),
        }
        let mut running = serde_json::json!({ "BackendState": "Running", "Health": [] });
        filter.apply(&mut running);
        assert_eq!(state_from_status(&running), StackState::Joined);
        filter.set_refused(None);
        let mut fresh = serde_json::json!({ "BackendState": "NeedsLogin" });
        filter.apply(&mut fresh);
        assert_eq!(state_from_status(&fresh), StackState::NeedsAuth);
    }

    /// The scrub removes every auth key and keeps the rest.
    ///
    /// Falsification: return the text unchanged from `scrub_auth_keys`
    /// -> the key survives and the first assertion fails.
    #[test]
    fn the_scrub_removes_an_auth_key() {
        let text = "register with tskey-auth-k123CNTRL-abcDEF_09 failed";
        let out = scrub_auth_keys(text);
        assert!(
            !out.contains("k123CNTRL"),
            "the key must not survive the scrub: {out}"
        );
        assert!(out.contains("tskey-***"), "the scrub must mark it: {out}");
        assert!(
            out.starts_with("register with ") && out.ends_with(" failed"),
            "the scrub must keep the rest of the line: {out}"
        );
        // A second pass changes nothing.
        assert_eq!(scrub_auth_keys(&out), out, "the scrub must be idempotent");
        // Two keys in one line both go.
        let two = scrub_auth_keys("tskey-client-aa1 and tskey-api-bb2");
        assert_eq!(two, "tskey-*** and tskey-***");
        // A text without a key stays as it is.
        assert_eq!(scrub_auth_keys("no key here"), "no key here");
    }

    /// A recorded line carries no auth key.
    #[test]
    fn the_ring_holds_no_auth_key() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("control: key tskey-auth-kSECRET1CNTRL-9f8e7d rejected");
        let lines = log.recent();
        assert!(
            !lines[0].contains("kSECRET1CNTRL"),
            "the ring must hold no key: {lines:?}"
        );
    }

    /// The cause names the control endpoint and the connect failure.
    ///
    /// Falsification: drop the endpoint ring from `NodeLog::record` ->
    /// the cause loses the endpoint line and the assertion fails.
    #[test]
    fn the_cause_names_the_control_endpoint() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record(&refused_line(39657));
        // Noise after the failure must not hide it.
        for i in 0..LOG_RING_LINES {
            log.record(&format!("netcheck: probe {i}"));
        }
        let cause = log.cause().expect("the node named a cause");
        assert!(
            cause.contains("127.0.0.1:39657"),
            "the cause must name the control endpoint: {cause}"
        );
        assert!(
            cause.contains("connection refused"),
            "the cause must name the connect failure: {cause}"
        );
    }

    /// A repeated line takes one place in the cause only.
    ///
    /// The node retries the control server, so the same failure line
    /// comes again and again.
    ///
    /// Falsification: push every cause line without the repeat check
    /// -> the cause holds three copies of one line and the second
    /// assertion fails.
    #[test]
    fn a_repeated_line_takes_one_place_in_the_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for _ in 0..5 {
            log.record(&refused_line(39657));
        }
        log.record("control: [v1] TryLogin: dial tcp 127.0.0.1:39657: connect: refused");
        let cause = log.cause().expect("the node named a cause");
        assert_eq!(
            cause.split(" | ").count(),
            2,
            "the cause must hold the distinct lines only: {cause}"
        );
        assert!(
            cause.contains("TryLogin"),
            "the newest line must stay in the cause: {cause}"
        );
    }

    /// A dial failure without the endpoint still gives a cause.
    #[test]
    fn a_dial_failure_alone_gives_a_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record("control: dial tcp 100.64.0.5:443: connect: no route to host");
        let cause = log.cause().expect("a dial failure is a cause");
        assert!(
            cause.contains("no route to host"),
            "the cause must carry the dial failure: {cause}"
        );
    }

    /// A log without a failure line gives no cause.
    ///
    /// The caller then keeps its own message.
    ///
    /// Falsification: return the last line of the ring as the cause ->
    /// the cause is no longer `None` and the assertion fails.
    #[test]
    fn a_log_without_a_failure_gives_no_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("magicsock: home is derp-1");
        log.record("netcheck: report: udp=true v4=true");
        assert!(log.cause().is_none(), "a healthy log names no cause");
        assert_eq!(
            with_failure_cause("the network did not answer", &log),
            "the network did not answer",
            "the message must stay as it is without a cause"
        );
    }

    /// The cause stays inside the line and byte bounds.
    #[test]
    fn the_cause_stays_bounded() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        for i in 0..10 {
            // The index keeps the lines distinct after the cut.
            log.record(&format!("{i} {} 127.0.0.1:39657", "x".repeat(300 + i)));
        }
        let cause = log.cause().expect("the node named a cause");
        assert!(
            cause.len() <= CAUSE_BYTES,
            "the cause must hold the byte bound: {}",
            cause.len()
        );
        let count = cause.split(" | ").count();
        assert!(
            count <= CAUSE_RING_LINES,
            "the cause must hold the line bound: {count}"
        );
    }

    /// The cause enters the failure message after the caller's text.
    #[test]
    fn the_cause_follows_the_caller_message() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("control: [v1] TryLogin: dial tcp 100.64.0.5:443: connect: no route to host");
        let message = with_failure_cause("the network did not answer within 25 seconds", &log);
        assert!(
            message.starts_with("the network did not answer within 25 seconds"),
            "the caller message must stay first: {message}"
        );
        assert!(
            message.contains("100.64.0.5:443") && message.contains("no route to host"),
            "the message must carry the cause: {message}"
        );
    }

    /// A line that names the control endpoint alone is no cause for a
    /// node that reported its own reason.
    ///
    /// The node reason is already exact, for example a used key. An
    /// endpoint line would only add noise to it.
    ///
    /// Falsification: let `failure_cause` fall back to the endpoint
    /// ring -> the message grows a cause and the first assertion
    /// fails.
    #[test]
    fn an_endpoint_line_alone_is_no_failure_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("control: [v1] Sending pull request to 127.0.0.1:39657");
        assert!(
            log.failure_cause().is_none(),
            "an endpoint line alone names no failure: {:?}",
            log.failure_cause()
        );
        assert_eq!(
            with_failure_cause("backend: authkey already used", &log),
            "backend: authkey already used",
            "the node reason must stay as it is"
        );
        // The deadline path still reads the endpoint line.
        assert!(
            log.cause().is_some(),
            "the deadline cause must keep the endpoint line"
        );
    }

    /// A failed DERP dial is no cause of a failed join.
    ///
    /// The node dials the control server, the DERP servers, and the
    /// peers. Only the control dial belongs to the join.
    ///
    /// Falsification: drop the control word test from
    /// `names_control_failure` -> the DERP line enters the failure
    /// ring and the first assertion fails.
    #[test]
    fn a_derp_dial_failure_is_no_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("derphttp: CONNECT dial to 203.0.113.7:443: connect: connection refused");
        assert!(
            log.failure_cause().is_none(),
            "a DERP dial failure names no join cause: {:?}",
            log.failure_cause()
        );
        assert!(
            log.cause().is_none(),
            "a DERP dial failure names no deadline cause: {:?}",
            log.cause()
        );
        // A control dial failure still counts.
        log.record("control: dial tcp 198.51.100.9:443: connect: connection refused");
        let cause = log.failure_cause().expect("a control failure is a cause");
        assert!(
            cause.contains("198.51.100.9:443"),
            "the cause must carry the control failure: {cause}"
        );
        assert!(
            !cause.contains("203.0.113.7"),
            "the cause must leave the DERP line out: {cause}"
        );
    }

    /// The scrub removes a key of the headscale shape.
    ///
    /// Falsification: remove the `hskey-` prefix from `KEY_PREFIXES`
    /// -> the key survives and the first assertion fails.
    #[test]
    fn the_scrub_removes_a_headscale_key() {
        let out = scrub_auth_keys("register with hskey-auth-aBcD1234efGH failed");
        assert!(
            !out.contains("aBcD1234efGH"),
            "the key must not survive the scrub: {out}"
        );
        assert_eq!(out, "register with hskey-*** failed");
        assert_eq!(scrub_auth_keys(&out), out, "the scrub must be idempotent");
        // Both shapes in one line go.
        assert_eq!(
            scrub_auth_keys("hskey-auth-aa1 then tskey-auth-bb2"),
            "hskey-*** then tskey-***"
        );
    }

    /// The record removes the exact join secret from a line.
    ///
    /// A control server can mint a key of any shape. The shape scrub
    /// cannot know it, so the record holds the exact text.
    ///
    /// Falsification: give `NodeLog::scrub` the raw line -> the secret
    /// reaches the ring and the first assertion fails.
    #[test]
    fn the_record_removes_the_exact_secret() {
        let secret = "aUniqueJoinSecret-9f8e7d";
        let log = NodeLog::with_secret(TEST_CONTROL_URL, secret);
        log.record(&format!("control: register with {secret} failed"));
        let lines = log.recent();
        assert!(
            !lines[0].contains(secret),
            "the ring must hold no secret: {lines:?}"
        );
        assert!(
            lines[0].contains("***"),
            "the scrub must mark the secret: {lines:?}"
        );
        // A record without a secret keeps the line as it is.
        let plain = NodeLog::new(TEST_CONTROL_URL);
        plain.record("control: register with aUniqueJoinSecret-9f8e7d failed");
        assert!(
            plain.recent()[0].contains(secret),
            "a record without a secret keeps the text: {:?}",
            plain.recent()
        );
    }

    /// No embedded node uploads its log.
    ///
    /// The node keeps a small log ring in its state directory. The
    /// upload to the log service of Tailscale stays off.
    ///
    /// Falsification: remove the `init` function from the overlay file
    /// `go/looptier_logs.go` -> the node uploads again and this
    /// assertion fails.
    #[test]
    fn the_node_log_upload_is_off() {
        assert!(log_upload_disabled(), "no embedded node may upload its log");
    }

    /// The probe returns only after the package init of the Go runtime
    /// wrote the environment.
    ///
    /// The init sets `TS_NO_LOGS_NO_SUPPORT` through `os.Setenv`, which also
    /// writes the environment of the C library. An exported Go call waits
    /// for the end of that init. So the variable is set when the probe
    /// returns. The first step of `main` in `lptr` relies on this order
    /// before the holder changes the environment.
    ///
    /// Falsification: remove the `init` function from the overlay file
    /// `go/looptier_logs.go`. The variable then stays unset, and the
    /// assertion goes RED.
    #[test]
    fn the_log_probe_returns_after_the_go_init_wrote_the_environment() {
        assert!(log_upload_disabled(), "the probe answers");
        assert_eq!(
            std::env::var("TS_NO_LOGS_NO_SUPPORT").ok().as_deref(),
            Some("true"),
            "the init of the Go runtime wrote the environment before the probe returned"
        );
    }

    /// A control name inside a DERP target is no cause of a failed
    /// join.
    ///
    /// The node dials the DERP servers by name. A DERP server named
    /// after the control client would qualify under an unanchored
    /// substring test, and the cause would then name the wrong dial.
    ///
    /// Falsification: replace the anchored test in
    /// `names_control_failure` with `line.contains("controlclient")`
    /// -> the DERP line enters the failure ring and the first
    /// assertion fails.
    #[test]
    fn a_control_name_in_a_derp_target_is_no_cause() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record(
            "derphttp: derp-1 v4: dial tcp controlclient.example:443: \
             connect: connection refused",
        );
        assert!(
            log.failure_cause().is_none(),
            "a DERP dial names no join cause: {:?}",
            log.failure_cause()
        );
        log.record("magicsock: dial to controlclient.example: connect: no route to host");
        assert!(
            log.failure_cause().is_none(),
            "a magicsock dial names no join cause: {:?}",
            log.failure_cause()
        );
        // The real line of the control client qualifies.
        log.record(
            "control: [v1] TryLogin: fetch control key: Get \
             \"http://198.51.100.9:8080/key?v=118\": dial tcp 198.51.100.9:8080: \
             connect: connection refused",
        );
        let cause = log.failure_cause().expect("a control failure is a cause");
        assert!(
            cause.contains("198.51.100.9:8080"),
            "the cause must carry the control failure: {cause}"
        );
        assert!(
            !cause.contains("controlclient.example"),
            "the cause must leave the DERP line out: {cause}"
        );
    }

    /// A timestamp before the source prefix keeps the anchor.
    ///
    /// The node writes some lines through the standard logger, which
    /// puts a timestamp first. The anchor reads the source prefix
    /// after that fragment.
    #[test]
    fn a_timestamp_keeps_the_control_anchor() {
        let log = NodeLog::new(TEST_CONTROL_URL);
        log.record("2026-09-02T10:11:12Z control: dial tcp 198.51.100.9:8080: connect: refused");
        assert!(
            log.failure_cause().is_some(),
            "a timestamp must not hide the control prefix"
        );
        let quiet = NodeLog::new(TEST_CONTROL_URL);
        quiet.record("2026-09-02T10:11:12Z derp: dial tcp 198.51.100.9:8080: connect: refused");
        assert!(
            quiet.failure_cause().is_none(),
            "a timestamp must not hide the DERP prefix: {:?}",
            quiet.failure_cause()
        );
    }

    /// The JSON form of a text matches the form of the Go encoder.
    ///
    /// The control server of a node is a Go program, and the standard
    /// Go encoder escapes five code points that `serde_json` keeps:
    /// `<`, `>`, `&`, U+2028, and U+2029
    /// (`encoding/json/encode.go`, `appendString` with `htmlSafeSet`;
    /// the two separators leave through the pass at the same
    /// function). A secret that holds one of them therefore reaches
    /// the log in a form that the serde escape does not name.
    ///
    /// Falsification: return the `serde_json` body from
    /// `json_string_body` -> the first three assertions fail.
    #[test]
    fn the_json_form_matches_the_go_encoder() {
        // Each expected text is the output of json.Marshal from Go
        // 1.24.5 for that input, without the two quotes.
        let cases: [(&str, &str); 9] = [
            ("a<b", r"a\u003cb"),
            ("a>b", r"a\u003eb"),
            ("a&b", r"a\u0026b"),
            ("a\u{2028}b", r"a\u2028b"),
            ("a\u{2029}b", r"a\u2029b"),
            ("a\"b", r#"a\"b"#),
            ("a\\b", r"a\\b"),
            ("a\tb", r"a\tb"),
            ("aüb", "aüb"),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                json_string_body(raw),
                expected,
                "the Go form of {raw:?} must match the Go encoder"
            );
        }
        // The two encoders differ on the five code points, so the
        // record keeps one form for each of them.
        assert_eq!(
            json_string_forms("a<b"),
            vec![r"a\u003cb".to_string(), "a<b".to_string()],
            "the record must keep the Go form and the serde form"
        );
        // The two encoders agree on every other text, so one form
        // stays.
        assert_eq!(json_string_forms("a\"b"), vec![r#"a\"b"#.to_string()]);
        assert_eq!(json_string_forms(""), vec![String::new()]);
    }

    /// The record removes the Go escaped form of the secret.
    ///
    /// A control server that answers with JSON writes `<`, `>`, and
    /// `&` in the numeric form. The exact secret and the serde form
    /// both miss that text.
    ///
    /// Falsification: return the `serde_json` body from
    /// `json_string_body` -> the Go form of the fixture secret comes
    /// back as the secret itself, and the first assertion fails.
    #[test]
    fn the_ring_holds_no_go_escaped_secret() {
        let secret = "aJoinSecretWithMarks-<&>9f8e7d";
        let go_form = json_string_body(secret);
        assert_ne!(go_form, secret, "the fixture secret must need an escape");
        let log = NodeLog::with_secret(TEST_CONTROL_URL, secret);
        log.record(&format!(
            "control: register body {{\"authkey\":\"{go_form}\"}}"
        ));
        let lines = log.recent();
        assert!(
            !lines[0].contains(secret),
            "the ring must hold no plain secret: {lines:?}"
        );
        assert!(
            !lines[0].contains(go_form.as_str()),
            "the ring must hold no Go escaped secret: {lines:?}"
        );
        // A secret that needs both escapes loses both forms. The Go
        // form and the serde form differ here.
        let both = "aJoinSecret-\"<9f8e7d";
        let both_log = NodeLog::with_secret(TEST_CONTROL_URL, both);
        let forms = json_string_forms(both);
        assert_eq!(forms.len(), 2, "the fixture must need two forms: {forms:?}");
        for form in &forms {
            both_log.record(&format!("control: register body \"{form}\""));
        }
        for line in both_log.recent() {
            assert!(
                forms.iter().all(|form| !line.contains(form.as_str())),
                "the ring must hold no escaped secret: {line}"
            );
        }
    }

    /// The primary error of a failed join carries no join secret.
    ///
    /// The text comes from the control server. `RegisterResponse.Error`
    /// reaches the caller through
    /// `control/controlclient/direct.go:745` and
    /// `ipn/ipnlocal/local.go:1574`, so the server chooses the words.
    /// A server can echo the key back, in the plain form or in the
    /// JSON form.
    ///
    /// The test calls the helper, not the production call site. The
    /// call site stands behind the FFI seam: `up_node` reads the node
    /// error text with `tailscale_errmsg` and gives it to this helper.
    /// No fixture can drive that path, because the headscale fixture
    /// never echoes the key. `up_node` therefore holds one reader of
    /// that text only, and this test covers what the reader does with
    /// it. The service adds a second scrub on the final IPC text
    /// (`join_failure_detail` of the daemon router).
    ///
    /// Falsification: give `join_failure_text` the raw message -> the
    /// key survives in the error of the caller and the first assertion
    /// fails.
    #[test]
    fn the_join_failure_text_removes_the_secret() {
        let secret = "aJoinSecretWithAQuote-\"9f8e7d";
        let escaped = json_string_body(secret);
        assert_ne!(escaped, secret, "the fixture secret must need an escape");
        let log = NodeLog::with_secret(TEST_CONTROL_URL, secret);
        let message = format!(
            "tsnet.Up: backend: the server refused the key {secret}; \
             the request held \"{escaped}\""
        );
        let text = join_failure_text(&message, &log);
        assert!(
            !text.contains(secret),
            "the error must carry no plain secret: {text}"
        );
        assert!(
            !text.contains(escaped.as_str()),
            "the error must carry no escaped secret: {text}"
        );
        assert!(text.contains("***"), "the scrub must mark it: {text}");
    }

    /// The ring holds no escaped secret either.
    ///
    /// Falsification: drop the JSON pass from `NodeLog::scrub` -> the
    /// escaped secret reaches the ring and the second assertion fails.
    #[test]
    fn the_ring_holds_no_escaped_secret() {
        let secret = "aJoinSecretWithABackslash-\\9f8e7d";
        let escaped = json_string_body(secret);
        assert_ne!(escaped, secret, "the fixture secret must need an escape");
        let log = NodeLog::with_secret(TEST_CONTROL_URL, secret);
        log.record(&format!(
            "control: register body {{\"authkey\":\"{escaped}\"}}"
        ));
        let lines = log.recent();
        assert!(
            !lines[0].contains(secret),
            "the ring must hold no plain secret: {lines:?}"
        );
        assert!(
            !lines[0].contains(escaped.as_str()),
            "the ring must hold no escaped secret: {lines:?}"
        );
    }

    /// A close at the end of the join never hands a closed node back.
    ///
    /// The join call ends with one critical section: it takes the node
    /// handle and reads the abandon mark together. A close that took
    /// the handle therefore always shows in the mark, and `up_node`
    /// turns that mark into an error. The caller can never receive a
    /// node that a close already took.
    ///
    /// The test drives the record, not the join call: the call of a
    /// live node offers no stop point at its end. The loop runs the
    /// close against that end.
    ///
    /// Falsification: let `finish_join` take the handle and give
    /// `false`, the form of the call before it -> the closed node
    /// passes as a live one, and the first assertion fails.
    #[test]
    fn a_close_at_the_end_of_the_join_reports_the_abandon() {
        // The close runs first: the join must see the mark.
        let log = NodeLog::new(TEST_CONTROL_URL);
        // SAFETY: the call takes no argument and gives one node handle
        // of the Go package.
        let sd = unsafe { super::tailscale_new() };
        assert!(log.set_join_handle(sd), "the record must take the handle");
        assert!(log.abandon_join(), "the close must find the handle");
        assert!(
            log.finish_join(),
            "the join must see the mark of a close that took the node"
        );

        // The close and the end of the join run together. The
        // forbidden result is a close that took the node while the
        // join reports no abandon.
        for _ in 0..64 {
            let log = std::sync::Arc::new(NodeLog::new(TEST_CONTROL_URL));
            // SAFETY: as above.
            let sd = unsafe { super::tailscale_new() };
            assert!(log.set_join_handle(sd), "the record must take the handle");
            let closer_log = std::sync::Arc::clone(&log);
            let closer = std::thread::spawn(move || closer_log.abandon_join());
            let ended = log.finish_join();
            let closed = closer.join().expect("the close thread must not panic");
            assert!(
                !closed || ended,
                "a close that took the node must show in the mark"
            );
            // The node leaves the table on either path. A second close
            // finds nothing.
            // SAFETY: the handle comes from tailscale_new.
            unsafe { super::tailscale_close_always(sd) };
        }
    }

    /// The overlay answers an abandoned join with its own code.
    ///
    /// A join that the caller gave up carries no failure of the node:
    /// the close ended the wait. The overlay therefore answers with
    /// `ECANCELED`, and `up_node` maps that code to the abandon error.
    /// Every other failure code names an error of the node itself, and
    /// the caller reads that text.
    ///
    /// The test drives the FFI seam directly. A close through the
    /// record sets the abandon mark as well, so the record alone would
    /// answer the question there. This close takes the mark out of the
    /// picture and leaves the code.
    ///
    /// Falsification: give the recorded error back from
    /// `closeAbandoned` in the overlay file `go/looptier_node.go` ->
    /// the call answers -1 and the code assertion fails.
    #[cfg(unix)]
    #[test]
    fn an_abandoned_join_answers_with_its_own_code() {
        /// The wait for the first log line of the node.
        const START_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

        let dir = tempfile::TempDir::new().expect("the temporary directory must open");
        let log = std::sync::Arc::new(NodeLog::new(TEST_CONTROL_URL));
        // SAFETY: the call takes no argument and gives one node handle
        // of the Go package.
        let sd = unsafe { super::tailscale_new() };
        super::setup_node(
            sd,
            &dir.path().join("node"),
            TEST_CONTROL_URL,
            "code-test",
            &log,
        )
        .expect("the node setup must work");
        let joiner = std::thread::Builder::new()
            .name("code-test-join".to_string())
            // SAFETY: the handle comes from tailscale_new, and the
            // node holds its full configuration.
            .spawn(move || unsafe { super::tailscale_up_tracked(sd) })
            .expect("the join thread must start");

        // The node writes its first line at the start of its backend.
        // The close then meets a node in its start or after it.
        let deadline = std::time::Instant::now() + START_WAIT;
        while log.recent().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // SAFETY: the handle comes from tailscale_new. The overlay
        // close takes the node out of the table.
        assert_eq!(
            unsafe { super::tailscale_close_always(sd) },
            0,
            "the close of the node must work"
        );
        let rc = joiner.join().expect("the join thread must not panic");
        assert_eq!(
            rc,
            super::JOIN_ABANDONED_CODE,
            "the overlay must answer an abandoned join with its own code"
        );
    }

    /// A second log route closes the file of the first one, and a
    /// route on a closed node makes no file.
    ///
    /// `TsnetSetLogFDTracked` tests the server table and installs the
    /// file under both table locks, so a close of the node stands
    /// either before the install or after it. The two calls of this
    /// test name the two ends of that rule. The second call must close
    /// the file of the first one. A call after the close must report
    /// EBADF and make no file of its own. A file that no record owns
    /// would stay open for the life of the process.
    ///
    /// The test drives the FFI seam directly. The join path attaches
    /// the route inside the constructor, before any other thread can
    /// hold the node handle, so no fixture can call the function twice
    /// or call it after a close.
    ///
    /// Falsification: remove the close of the earlier file from
    /// `installLogFile` in the overlay file `go/looptier_node.go` ->
    /// the first reader waits for the end of file and the first
    /// assertion fails at its bound.
    #[cfg(unix)]
    #[test]
    fn a_second_log_route_closes_the_first_file() {
        use std::io::Read;
        use std::os::fd::{IntoRawFd, OwnedFd};

        /// Give the write end of one pipe away and keep the reader.
        fn route_pipe() -> (std::io::PipeReader, super::c_int) {
            let (reader, writer) = std::io::pipe().expect("the pipe must open");
            (reader, OwnedFd::from(writer).into_raw_fd())
        }

        /// Read one pipe to its end on its own thread.
        ///
        /// The read ends when the last write end closes. The caller
        /// bounds the wait, so a file that stays open fails the test
        /// instead of holding it.
        fn read_to_end(reader: std::io::PipeReader) -> std::thread::JoinHandle<String> {
            std::thread::Builder::new()
                .name("logfd-test".to_string())
                .spawn(move || {
                    let mut text = String::new();
                    let mut reader = reader;
                    let _ = reader.read_to_string(&mut text);
                    text
                })
                .expect("the reader thread must start")
        }

        /// The wait for the end of file after a close.
        const END_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

        // SAFETY: the call takes no argument and gives one node handle
        // of the Go package.
        let sd = unsafe { super::tailscale_new() };
        let (first_reader, first_fd) = route_pipe();
        // SAFETY: the handle comes from tailscale_new, and the
        // descriptor is open. The Go side takes it.
        assert_eq!(
            unsafe { super::tailscale_set_logfd_tracked(sd, first_fd) },
            0,
            "the first route must reach the node"
        );
        let first = read_to_end(first_reader);

        let (second_reader, second_fd) = route_pipe();
        // SAFETY: the same node handle, and a second open descriptor.
        assert_eq!(
            unsafe { super::tailscale_set_logfd_tracked(sd, second_fd) },
            0,
            "the second route must reach the node"
        );
        let deadline = std::time::Instant::now() + END_WAIT;
        while !first.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            first.is_finished(),
            "the second route must close the file of the first one"
        );
        assert_eq!(
            first.join().expect("the reader thread must not panic"),
            "",
            "the first route carried no line"
        );

        // The close takes the node out of both tables and closes the
        // file of the second route.
        // SAFETY: the handle comes from tailscale_new. A second close
        // finds no node.
        assert_eq!(
            unsafe { super::tailscale_close_always(sd) },
            0,
            "the close of a node that never started must work"
        );
        let second = read_to_end(second_reader);
        let deadline = std::time::Instant::now() + END_WAIT;
        while !second.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            second.is_finished(),
            "the close of the node must close its log file"
        );
        second.join().expect("the reader thread must not panic");

        // A route on a closed node reports EBADF and makes no file, so
        // this side still owns its descriptor.
        let (third_reader, third_fd) = route_pipe();
        // SAFETY: the handle names no node any more. The call reads
        // the node table and gives EBADF.
        assert_eq!(
            unsafe { super::tailscale_set_logfd_tracked(sd, third_fd) },
            libc::EBADF,
            "a route on a closed node must report EBADF"
        );
        // SAFETY: the Go side made no file, so this side owns the
        // descriptor.
        assert_eq!(
            unsafe { libc::close(third_fd) },
            0,
            "the caller must still own the descriptor"
        );
        drop(third_reader);
    }

    /// A blocked log sink does not delay the cause.
    ///
    /// The reader thread puts each line into the rings before it
    /// offers the line to the sink. A caller at its deadline therefore
    /// reads the cause while the tracing sink still takes nothing.
    ///
    /// Falsification: move the `push_rings` call from `drain_node_log`
    /// into `forward_node_log` -> the full queue drops the cause line
    /// before any ring sees it, and the cause assertion fails.
    #[cfg(unix)]
    #[test]
    fn a_blocked_sink_does_not_delay_the_cause() {
        use std::io::Write;

        let log = std::sync::Arc::new(NodeLog::new(TEST_CONTROL_URL));
        let (reader, mut writer) = std::io::pipe().expect("the pipe must open");
        // Nothing takes a line from the queue, so the queue fills.
        let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE_LINES);
        let reader_log = std::sync::Arc::clone(&log);
        let thread = std::thread::Builder::new()
            .name("tsnet-log-test".to_string())
            .spawn(move || super::drain_node_log(reader, &reader_log, &sender))
            .expect("the reader thread must start");

        // Fill the queue first. The cause line then finds no place in
        // it, and only the ring can carry it.
        for i in 0..(LOG_QUEUE_LINES * 2) {
            writeln!(writer, "netcheck: probe {i}").expect("the write must reach the reader");
        }
        writeln!(writer, "{}", refused_line(39657)).expect("the write must reach the reader");
        drop(writer);
        thread.join().expect("the reader thread must end");

        assert!(
            log.dropped_lines() > 0,
            "the queue must hold the cap only for this test"
        );
        let cause = log
            .cause()
            .expect("the ring must hold the cause without the sink");
        assert!(
            cause.contains("connection refused"),
            "the cause must name the connect failure: {cause}"
        );
        // The queue stays connected for the whole run, so every drop
        // comes from a full queue.
        drop(receiver);
    }

    /// The reader drains the pipe while the log sink takes nothing.
    ///
    /// The node writes its log into a pipe. A reader that waits for
    /// the sink would fill that pipe and stop the node. The reader
    /// therefore drops a line when the queue is full.
    ///
    /// Falsification: replace `try_send` with `send` in
    /// `drain_node_log` -> the reader waits for the queue, the pipe
    /// fills, and the writer never reaches the end.
    #[cfg(unix)]
    #[test]
    fn the_reader_never_waits_for_the_log_sink() {
        use std::io::Write;

        let log = std::sync::Arc::new(NodeLog::new(TEST_CONTROL_URL));
        let (reader, mut writer) = std::io::pipe().expect("the pipe must open");
        // The queue holds the cap only, and nothing takes a line from
        // it. The receiver stays alive, so the queue answers "full".
        let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE_LINES);
        let reader_log = std::sync::Arc::clone(&log);
        let thread = std::thread::Builder::new()
            .name("tsnet-log-test".to_string())
            .spawn(move || super::drain_node_log(reader, &reader_log, &sender))
            .expect("the reader thread must start");

        // The lines are more than the queue holds. A pipe buffer holds
        // 64 KiB, so a reader that waits would stop the writer here.
        let lines = LOG_QUEUE_LINES * 8;
        for i in 0..lines {
            writeln!(writer, "netcheck: probe {i} {}", "x".repeat(64))
                .expect("the write must reach the reader");
        }
        drop(writer);
        thread.join().expect("the reader thread must end");

        assert!(
            log.dropped_lines() > 0,
            "the reader must drop a line above the queue cap"
        );
        assert_eq!(
            log.dropped_lines() + receiver.try_iter().count(),
            lines,
            "the reader must account for every line"
        );
    }

    /// The reader of the node log gives no part of a line.
    ///
    /// The close of a log route can cut a line. The reader drops a last
    /// line with no line end. It drops an overlong line through its line
    /// end, and the next line arrives whole. The sink and the rings get
    /// the same lines.
    ///
    /// Falsification: give the last part of the stream to the callback
    /// in `read_log_lines` -> the sink gets the cut line.
    #[cfg(unix)]
    #[test]
    fn the_node_log_reader_gives_no_part_of_a_line() {
        use std::io::Write;

        let log = NodeLog::new(TEST_CONTROL_URL);
        let (reader, mut writer) = std::io::pipe().expect("the pipe must open");
        let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE_LINES);
        // The stream can be larger than the pipe, so the writer has its
        // own thread.
        let writing = std::thread::spawn(move || {
            writeln!(writer, "one\r\n").expect("the pipe must take the line");
            writeln!(writer, "{}", "x".repeat(20_000)).expect("the pipe must take the line");
            write!(writer, "after\ncut par").expect("the pipe must take the line");
        });
        super::drain_node_log(reader, &log, &sender);
        writing.join().expect("the writer must not panic");

        let sink: Vec<String> = receiver.try_iter().collect();
        let long = sink.iter().filter(|line| line.contains("xx")).count();
        assert_eq!(long, 0, "an overlong line must give no part");
        assert_eq!(sink, ["one", "after"], "the sink must get whole lines only");
        assert_eq!(
            log.recent(),
            ["one", "after"],
            "the ring must get whole lines only"
        );
    }

    /// A join call that ran past the bound leaves the hook idle.
    ///
    /// The hook holds one join call. A test that fails between the
    /// arm and the release never releases that call. The bound then
    /// gives the call its thread back. The guard of the hold takes
    /// the arm away at that exit, so a later join call reaches no
    /// hold.
    ///
    /// The test lowers the bound of the hold. The default bound is
    /// one minute, and no test may wait that long.
    ///
    /// Falsification: drop the `_disarm` guard from
    /// `JoinReturnHook::reach`. The hook then stays armed after the
    /// bound, and the second call holds for the whole bound.
    #[cfg(looptier_test_hooks)]
    #[test]
    fn a_join_that_ran_past_the_bound_leaves_no_hold() {
        use std::time::{Duration, Instant};

        /// The bound of the hold in this test.
        const HOLD: Duration = Duration::from_millis(1500);
        /// The wait for the call that must reach no hold.
        const FREE_WAIT: Duration = Duration::from_millis(750);

        let hook = super::join_return_hook();
        hook.set_hold_bound(HOLD);
        hook.arm();

        let first = std::thread::Builder::new()
            .name("join-hook-first".to_string())
            .spawn(|| super::join_return_hook().reach())
            .expect("the first thread must start");
        assert!(
            hook.wait_for_join(HOLD),
            "the first call must reach the hook"
        );
        // The test releases nothing. The bound ends the hold.
        first
            .join()
            .expect("the held call must return at its bound");

        let start = Instant::now();
        let second = std::thread::Builder::new()
            .name("join-hook-second".to_string())
            .spawn(|| super::join_return_hook().reach())
            .expect("the second thread must start");
        second.join().expect("the second call must return");
        let took = start.elapsed();
        assert!(
            took < FREE_WAIT,
            "the second call must reach no hold: {took:?}"
        );
    }
}
