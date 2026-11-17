//! The intake of the listening socket that systemd passes to the holder.
//!
//! On Linux, `service install` writes a socket unit for the holder. systemd
//! binds `<data-dir>/holder.sock` and starts the holder at the first
//! connect. It passes the listening socket as descriptor 3, and it names
//! the holder in `LISTEN_PID` and the count in `LISTEN_FDS`
//! (sd_listen_fds(3)). The holder takes the socket under two conditions:
//! `LISTEN_PID` equals its process ID, and `LISTEN_FDS` is `1`.
//!
//! The intake checks that descriptor 3 is a listening `AF_UNIX` stream
//! socket on the socket path of the data directory. A failed check ends
//! the holder with one error line. The intake always removes
//! `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, and `LISTEN_PIDFDID` from
//! the environment, so no shell inherits them. systemd v258 and later sets
//! the last one. Without the two conditions, the holder binds the socket
//! itself, as before. An absent `LISTEN_FDS` and the value `0` with the
//! own `LISTEN_PID` count as zero sockets, as sd_listen_fds(3) reads them.
//! Two or more sockets fail the start.
//!
//! An activated holder keeps the socket file at its end, and it never
//! calls `shutdown(2)` on the socket. systemd owns the socket file and a
//! copy of the socket (systemd.socket(5), `Accept=`; sd_listen_fds(3)).

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crate::holder::HolderError;
use crate::holder::socket;

/// The variable of the Service unit that names how the holder starts.
///
/// `lptr.service` sets it to [`SERVICE_ACTIVATION_SOCKET`]. The Service
/// then never starts a holder itself. Its connect reaches the socket of
/// the socket unit, and systemd starts the holder. Without the variable,
/// the Service starts the holder at the first request that needs one.
pub const SERVICE_ACTIVATION_VAR: &str = "LPTR_HOLDER_ACTIVATION";

/// The value of [`SERVICE_ACTIVATION_VAR`] under the socket unit.
pub const SERVICE_ACTIVATION_SOCKET: &str = "socket";

/// The socket unit of the holder, for the log line of a Service that finds
/// no socket.
pub const SOCKET_UNIT: &str = "lptr-holder.socket";

/// The first descriptor that systemd passes (`SD_LISTEN_FDS_START`).
pub const LISTEN_FDS_START: RawFd = 3;

/// The variable that names the process that gets the descriptors.
pub const LISTEN_PID_VAR: &str = "LISTEN_PID";

/// The variable that holds the count of the passed descriptors.
pub const LISTEN_FDS_VAR: &str = "LISTEN_FDS";

/// The variable that holds the names of the passed descriptors.
pub const LISTEN_FDNAMES_VAR: &str = "LISTEN_FDNAMES";

/// The variable that names the process by the ID of its pidfd.
///
/// systemd v258 and later sets it beside `LISTEN_PID`.
pub const LISTEN_PIDFDID_VAR: &str = "LISTEN_PIDFDID";

/// The folder of the user units: `$XDG_CONFIG_HOME/systemd/user/`, else
/// `~/.config/systemd/user/`.
pub fn user_unit_dir() -> Option<PathBuf> {
    user_unit_dir_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The folder of the user units from the two variables.
///
/// systemd reads `XDG_CONFIG_HOME` only as an absolute path. A relative
/// or empty value is ignored, and `HOME/.config` is used.
pub fn user_unit_dir_from(
    config_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let base = match config_home.map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir,
        _ => PathBuf::from(home?).join(".config"),
    };
    Some(base.join("systemd").join("user"))
}

/// Report whether the socket unit file of the holder exists in the user
/// unit folder.
///
/// A folder that no variable names counts as no file.
pub fn socket_unit_file_exists() -> bool {
    user_unit_dir().is_some_and(|dir| dir.join(SOCKET_UNIT).is_file())
}

/// The process ID of a socket peer that a holder end may signal: an ID
/// greater than 1.
///
/// The kernel gives 0 for a peer in another PID namespace, and `kill`
/// with 0 signals the own process group. The ID 1 is the init process. A
/// caller signals only when the socket unit file is absent too. Under a
/// socket unit the peer of the socket is the user manager.
pub fn signal_target(peer: Option<i32>) -> Option<i32> {
    peer.filter(|pid| *pid > 1)
}

/// The values of the activation variables at the start of the holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationVars {
    /// The value of `LISTEN_PID`.
    pub pid: Option<OsString>,
    /// The value of `LISTEN_FDS`.
    pub fds: Option<OsString>,
}

impl ActivationVars {
    /// Report whether the variables pass one socket to process `pid`.
    ///
    /// An absent `LISTEN_FDS` and the value `0` pass no socket, as
    /// sd_listen_fds(3) reads them. The answer is then false. It is an
    /// error when `LISTEN_PID` names this process and `LISTEN_FDS` holds
    /// another value. systemd then started the holder with a socket unit
    /// of another form. A bind of the holder would take the path from that
    /// unit.
    pub fn passes_one_socket(&self, pid: u32) -> Result<bool, HolderError> {
        let names_this_process = self
            .pid
            .as_ref()
            .and_then(|value| value.to_str())
            .and_then(|value| value.parse::<u32>().ok())
            == Some(pid);
        if !names_this_process {
            return Ok(false);
        }
        match self.fds.as_ref().map(|value| value.to_str()) {
            Some(Some("1")) => Ok(true),
            None | Some(Some("0")) => Ok(false),
            _ => Err(HolderError::Activation {
                reason: format!(
                    "{LISTEN_FDS_VAR} must be 0 or 1, not {}",
                    self.fds
                        .as_ref()
                        .map(|value| value.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ),
            }),
        }
    }
}

/// Read and remove the activation variables, and take the passed socket.
///
/// The answer is the listening socket on descriptor 3 when systemd passed
/// one to this process. It is nothing when no socket came: the holder
/// then binds its socket itself. The call removes the four variables in
/// each case. It sets close-on-exec on the taken descriptor.
///
/// # Safety
///
/// The call changes the environment of the process. No other thread of
/// the process may read or write the environment during the call. A
/// caller runs it at the start of the process, before the runtime. It has
/// then started no thread of its own. The Go runtime of the embedded
/// overlay may run threads already. The caller first waits for its package
/// init, which writes the environment, with one exported Go call. After
/// that init, no Go code of the holder writes it.
pub unsafe fn take(data_dir: &Path) -> Result<Option<OwnedFd>, HolderError> {
    let vars = ActivationVars {
        pid: std::env::var_os(LISTEN_PID_VAR),
        fds: std::env::var_os(LISTEN_FDS_VAR),
    };
    for name in [
        LISTEN_PID_VAR,
        LISTEN_FDS_VAR,
        LISTEN_FDNAMES_VAR,
        LISTEN_PIDFDID_VAR,
    ] {
        // SAFETY: the caller guarantees that no other thread reads or
        // writes the environment during this call.
        unsafe { std::env::remove_var(name) };
    }
    if !vars.passes_one_socket(std::process::id())? {
        return Ok(None);
    }
    let expected = expected_path(data_dir)?;
    check_descriptor(LISTEN_FDS_START, &expected)?;
    // SAFETY: systemd passed descriptor 3 to this process, and the check
    // above found an open socket there. Nothing else in the process owns
    // the descriptor. The standard library opens no descriptor before
    // `main`. The variables that named it are gone, so no second intake
    // takes it.
    let fd = unsafe { OwnedFd::from_raw_fd(LISTEN_FDS_START) };
    set_cloexec(&fd)?;
    Ok(Some(fd))
}

/// The socket path that the socket of systemd must have.
///
/// The unit names the absolute data directory. A relative data directory
/// of the command line resolves against the working directory first.
fn expected_path(data_dir: &Path) -> Result<PathBuf, HolderError> {
    let data_dir = std::path::absolute(data_dir).map_err(|source| HolderError::Io {
        context: format!("resolve the data directory {}", data_dir.display()),
        source,
    })?;
    Ok(socket::socket_path(&data_dir))
}

/// Check that `fd` is a listening `AF_UNIX` stream socket on `expected`.
///
/// The check reads `SO_TYPE` and `SO_ACCEPTCONN`, then the address of the
/// socket. It takes no ownership of the descriptor.
pub fn check_descriptor(fd: RawFd, expected: &Path) -> Result<(), HolderError> {
    let kind = socket_option(fd, libc::SO_TYPE, "SO_TYPE")?;
    if kind != libc::SOCK_STREAM {
        return Err(HolderError::Activation {
            reason: format!("descriptor {fd} is no stream socket (SO_TYPE {kind})"),
        });
    }
    let listening = socket_option(fd, libc::SO_ACCEPTCONN, "SO_ACCEPTCONN")?;
    if listening == 0 {
        return Err(HolderError::Activation {
            reason: format!("descriptor {fd} is no listening socket"),
        });
    }
    let path = bound_path(fd)?;
    if path.as_deref() != Some(expected) {
        return Err(HolderError::Activation {
            reason: format!(
                "descriptor {fd} listens on {}, not on {}",
                path.map(|path| path.display().to_string())
                    .unwrap_or_else(|| "no path".to_string()),
                expected.display()
            ),
        });
    }
    Ok(())
}

/// Read one integer socket option of `fd`.
pub(crate) fn socket_option(
    fd: RawFd,
    option: libc::c_int,
    name: &str,
) -> Result<libc::c_int, HolderError> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` live for the call, and `len` holds the
    // size of `value`. The call writes at most `len` bytes to `value`. An
    // invalid descriptor gives an error and touches no memory.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(HolderError::Activation {
            reason: format!(
                "descriptor {fd} gives no {name}: {}",
                io::Error::last_os_error()
            ),
        });
    }
    Ok(value)
}

/// The path that the socket of `fd` is bound to.
///
/// A socket of another family fails the read. An unnamed socket and an
/// abstract socket give nothing.
pub(crate) fn bound_path(fd: RawFd) -> Result<Option<PathBuf>, HolderError> {
    // SAFETY: the copy is a new descriptor that this function owns, and the
    // listener below closes it at its drop. `fd` itself stays open.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(HolderError::Activation {
            reason: format!(
                "descriptor {fd} does not duplicate: {}",
                io::Error::last_os_error()
            ),
        });
    }
    // SAFETY: `copy` is an open descriptor that nothing else owns.
    let listener = UnixListener::from(unsafe { OwnedFd::from_raw_fd(copy) });
    let address = listener
        .local_addr()
        .map_err(|error| HolderError::Activation {
            reason: format!("descriptor {fd} is no Unix socket: {error}"),
        })?;
    Ok(address.as_pathname().map(Path::to_path_buf))
}

/// Set close-on-exec on the taken socket.
///
/// systemd passes the descriptor without the flag. With the flag, no
/// shell and no exec child keeps a copy of the listening socket.
fn set_cloexec(fd: &OwnedFd) -> Result<(), HolderError> {
    // SAFETY: `fd` is an open descriptor that this process owns. The call
    // changes one flag of it and touches no memory.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    if result < 0 {
        return Err(HolderError::Io {
            context: "set close-on-exec on the socket of systemd".to_string(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signal rule passes an ID greater than 1 alone.
    #[test]
    fn signal_target_skips_low_ids() {
        assert_eq!(signal_target(Some(4242)), Some(4242));
        assert_eq!(signal_target(Some(2)), Some(2));
        for low in [Some(1), Some(0), Some(-1), None] {
            assert_eq!(signal_target(low), None, "{low:?}");
        }
    }

    /// `XDG_CONFIG_HOME` counts only as an absolute path; a relative or
    /// an empty value gives `HOME/.config`.
    #[test]
    fn a_relative_config_home_is_ignored() {
        let home = Some(OsString::from("/home/u"));
        assert_eq!(
            user_unit_dir_from(Some(OsString::from("/etc/x")), home.clone()),
            Some(PathBuf::from("/etc/x/systemd/user"))
        );
        for value in ["cfg", "./cfg", ""] {
            assert_eq!(
                user_unit_dir_from(Some(OsString::from(value)), home.clone()),
                Some(PathBuf::from("/home/u/.config/systemd/user")),
                "{value:?} is ignored"
            );
        }
        assert_eq!(user_unit_dir_from(Some(OsString::from("cfg")), None), None);
    }

    /// The two conditions decide the intake.
    ///
    /// The own process ID with the count 1 takes the socket. Another
    /// process ID, a missing variable, and a value that is no number
    /// take none. So does the own process ID with no count or the count 0.
    /// The own process ID with another count fails.
    #[test]
    fn the_variables_decide_the_intake() {
        let vars = |pid: Option<&str>, fds: Option<&str>| ActivationVars {
            pid: pid.map(OsString::from),
            fds: fds.map(OsString::from),
        };
        assert_eq!(
            vars(Some("42"), Some("1")).passes_one_socket(42).ok(),
            Some(true)
        );
        for other in [
            vars(Some("41"), Some("1")),
            vars(None, Some("1")),
            vars(Some("x"), Some("1")),
            vars(None, None),
        ] {
            assert_eq!(other.passes_one_socket(42).ok(), Some(false), "{other:?}");
        }
        for count in [None, Some("0")] {
            assert_eq!(
                vars(Some("42"), count).passes_one_socket(42).ok(),
                Some(false),
                "{count:?}"
            );
        }
        for count in [Some("2"), Some("x")] {
            assert!(
                vars(Some("42"), count).passes_one_socket(42).is_err(),
                "{count:?}"
            );
        }
    }
}
