//! Signal handlers beside the embedded Go runtime.
//!
//! The Go runtime of the Tailscale stack runs each goroutine on a small
//! stack. It runs its own signal handlers on an alternate signal stack.
//! The documentation of `os/signal` gives the rule for every other
//! handler of the process: "If the non-Go code installs any signal
//! handlers, it must use the SA_ONSTACK flag with sigaction." A handler
//! without that flag runs on the stack of the interrupted goroutine. Its
//! frame can then overwrite the memory below that stack.
//!
//! The Go runtime adds the flag only to the handlers that exist at its
//! own start. The signal registry of tokio installs each handler with
//! the flag: the workspace takes a patched copy of
//! `signal-hook-registry`. Other code can still install a handler
//! without the flag. One example is the child wait of the `wait-timeout`
//! crate. [`add_onstack_flag`] adds the flag to each such handler. Each
//! node start of this crate calls it before its first Go call. The test
//! harness calls it after the call that makes `wait-timeout` install its
//! handler.

/// Add `SA_ONSTACK` to each installed signal handler that lacks it.
///
/// The call covers the handlers that do not come through the signal
/// registry of tokio. It reads the action of each signal. It skips
/// `SIG_DFL`, `SIG_IGN`, `SIGKILL`, and `SIGSTOP`. It writes an action
/// only when the handler lacks the flag. The write keeps the handler,
/// the mask, and every other flag.
///
/// The read and the write are two calls, and the call does not undo a
/// write. A handler that another thread installs between them is lost.
/// Call it only where no other thread installs a handler at the same
/// time. These places are a node start and the test harness.
///
/// The return value is the number of handlers that got the flag. A
/// platform without POSIX signals has no such handler and gives 0.
pub fn add_onstack_flag() -> usize {
    imp::add_onstack_flag()
}

#[cfg(unix)]
mod imp {
    use std::os::raw::c_int;

    /// The highest signal number that the loop reads.
    ///
    /// Linux numbers its signals from 1 to 64. macOS numbers them from
    /// 1 to 31. A read of a number that the system does not know fails
    /// with `EINVAL`, and the loop skips that number.
    const LAST_SIGNAL: c_int = 64;

    pub(super) fn add_onstack_flag() -> usize {
        (1..=LAST_SIGNAL)
            .filter(|&signal| signal != libc::SIGKILL && signal != libc::SIGSTOP)
            .filter(|&signal| add_flag(signal))
            .count()
    }

    /// Add the flag to the handler of one signal. Return true after a
    /// write.
    fn add_flag(signal: c_int) -> bool {
        let Some(current) = read_action(signal) else {
            return false;
        };
        lacks_flag(&current) && write_action(signal, &with_flag(current))
    }

    /// Report whether an action has a handler without `SA_ONSTACK`.
    fn lacks_flag(action: &libc::sigaction) -> bool {
        action.sa_sigaction != libc::SIG_DFL
            && action.sa_sigaction != libc::SIG_IGN
            && action.sa_flags & libc::SA_ONSTACK == 0
    }

    /// Return the action with `SA_ONSTACK` added to its flags.
    fn with_flag(mut action: libc::sigaction) -> libc::sigaction {
        action.sa_flags |= libc::SA_ONSTACK;
        action
    }

    /// Read the action of one signal. A failed read gives `None`.
    fn read_action(signal: c_int) -> Option<libc::sigaction> {
        // SAFETY: an all-zero `sigaction` is a valid value of the C
        // struct.
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: the new action is null, so the call changes nothing.
        // It writes the current action into `current`, which lives past
        // it.
        let rc = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
        (rc == 0).then_some(current)
    }

    /// Install `action` for one signal. Return true when the call
    /// passes. A failed call changes nothing.
    fn write_action(signal: c_int, action: &libc::sigaction) -> bool {
        // SAFETY: the only caller is `add_flag`. It passes the action that
        // the system gave out for this signal, with `SA_ONSTACK` added.
        // The handler address is thus one that the process installed
        // before, so the call installs no new code. The kernel copies the
        // action. The old action pointer is null.
        let rc = unsafe { libc::sigaction(signal, action, std::ptr::null_mut()) };
        rc == 0
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A handler that does nothing.
        extern "C" fn quiet(_: c_int) {}

        /// A handler of the three-argument form that does nothing.
        extern "C" fn quiet_info(_: c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {}

        /// Install an action, and return it as the system holds it.
        ///
        /// The system can add a flag of its own on the install. The test
        /// therefore compares with the read action, not with the input.
        fn install(
            signal: c_int,
            handler: libc::sighandler_t,
            flags: c_int,
            mask_member: c_int,
        ) -> libc::sigaction {
            // SAFETY: an all-zero `sigaction` is a valid value of the C
            // struct.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handler;
            action.sa_flags = flags;
            // SAFETY: the mask is a field of `action`, which lives past
            // both calls.
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaddset(&mut action.sa_mask, mask_member);
            }
            // SAFETY: the handler is a function of this file or a
            // disposition constant. The kernel copies the action.
            let rc = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
            assert_eq!(rc, 0, "the install of signal {signal} must pass");
            read_action(signal).expect("the read after the install must pass")
        }

        /// Report whether the mask of an action holds one signal.
        fn mask_holds(action: &libc::sigaction, member: c_int) -> bool {
            // SAFETY: the mask is a field of `action`, which lives past
            // the call.
            unsafe { libc::sigismember(&action.sa_mask, member) == 1 }
        }

        /// Assert that the action of `signal` has the handler, the mask,
        /// and the flags `flags`.
        fn assert_action(
            signal: c_int,
            handler: libc::sighandler_t,
            flags: c_int,
            mask_member: c_int,
        ) {
            let action = read_action(signal).expect("the read must pass");
            assert_eq!(action.sa_sigaction, handler, "signal {signal}: the handler");
            assert_eq!(action.sa_flags, flags, "signal {signal}: the flags");
            assert!(
                mask_holds(&action, mask_member),
                "signal {signal}: the mask keeps its member"
            );
            assert!(
                !mask_holds(&action, libc::SIGTERM),
                "signal {signal}: the mask gains no member"
            );
        }

        /// A handler without the flag gets it. A handler with the flag,
        /// `SIG_DFL`, and `SIG_IGN` stay the same. The handler address,
        /// the mask, and the other flags stay. A handler with
        /// `SA_SIGINFO` alone gets the flag too. On Linux, a handler of a
        /// signal above 31 gets the flag.
        ///
        /// Falsification: drop the flag in `with_flag`, skip a handler
        /// with `SA_SIGINFO` alone, or read up to signal 31 only. One
        /// assertion goes RED for each.
        #[test]
        fn a_handler_without_the_flag_gets_it_and_nothing_else_changes() {
            let handler = quiet as extern "C" fn(c_int) as libc::sighandler_t;
            let info_handler = quiet_info
                as extern "C" fn(c_int, *mut libc::siginfo_t, *mut libc::c_void)
                as libc::sighandler_t;
            let plain = install(libc::SIGUSR1, handler, libc::SA_RESTART, libc::SIGUSR2);
            let flagged = install(
                libc::SIGUSR2,
                handler,
                libc::SA_RESTART | libc::SA_ONSTACK,
                libc::SIGUSR1,
            );
            let info = install(libc::SIGXCPU, info_handler, libc::SA_SIGINFO, libc::SIGUSR1);
            let ignored = install(libc::SIGALRM, libc::SIG_IGN, 0, libc::SIGUSR1);
            let default = install(libc::SIGPROF, libc::SIG_DFL, 0, libc::SIGUSR1);
            #[cfg(target_os = "linux")]
            let high_signal = libc::SIGRTMAX() - 1;
            #[cfg(target_os = "linux")]
            let high = install(high_signal, handler, libc::SA_RESTART, libc::SIGUSR1);
            for (signal, action) in [(libc::SIGUSR1, &plain), (libc::SIGXCPU, &info)] {
                assert_eq!(
                    action.sa_flags & libc::SA_ONSTACK,
                    0,
                    "signal {signal} starts without the flag"
                );
            }

            let changed = add_onstack_flag();

            assert_action(
                libc::SIGUSR1,
                handler,
                plain.sa_flags | libc::SA_ONSTACK,
                libc::SIGUSR2,
            );
            assert_action(libc::SIGUSR2, handler, flagged.sa_flags, libc::SIGUSR1);
            assert_action(
                libc::SIGXCPU,
                info_handler,
                info.sa_flags | libc::SA_ONSTACK,
                libc::SIGUSR1,
            );
            #[cfg(target_os = "linux")]
            assert_action(
                high_signal,
                handler,
                high.sa_flags | libc::SA_ONSTACK,
                libc::SIGUSR1,
            );
            assert_action(
                libc::SIGALRM,
                libc::SIG_IGN,
                ignored.sa_flags,
                libc::SIGUSR1,
            );
            assert_action(
                libc::SIGPROF,
                libc::SIG_DFL,
                default.sa_flags,
                libc::SIGUSR1,
            );
            assert!(changed >= 2, "the call counts the handlers that it changed");
            assert_eq!(
                add_onstack_flag(),
                0,
                "a second call finds no handler without the flag"
            );
        }

        /// A handler that the signal registry of tokio installs has the
        /// flag right after the install. No call of the scan runs in this
        /// test, and no other test of this binary uses the signal.
        ///
        /// Falsification: drop `SA_ONSTACK` from the install flags of the
        /// patched registry copy. The flag assertion goes RED.
        #[test]
        fn a_tokio_signal_handler_has_the_flag_from_its_install() {
            use tokio::signal::unix::{SignalKind, signal};
            let before = read_action(libc::SIGVTALRM).expect("the first read must pass");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime must start");
            let _stream = runtime.block_on(async {
                signal(SignalKind::from_raw(libc::SIGVTALRM)).expect("the registration must pass")
            });
            let after = read_action(libc::SIGVTALRM).expect("the second read must pass");
            assert_ne!(
                after.sa_sigaction, before.sa_sigaction,
                "the registration installs a new handler"
            );
            assert_ne!(
                after.sa_flags & libc::SA_ONSTACK,
                0,
                "the new handler runs on the alternate stack"
            );
            assert_ne!(
                after.sa_flags & libc::SA_SIGINFO,
                0,
                "the new handler keeps its upstream flags"
            );
        }
    }
}

#[cfg(not(unix))]
mod imp {
    pub(super) fn add_onstack_flag() -> usize {
        0
    }
}
