//! Handlers for the `lptr service` group: `install`, `uninstall`,
//! `start`, `stop`, `restart`, `status`, `logs`, and `upgrade`.
//!
//! The service run logic lives in main.rs because it owns the process
//! lifecycle (signal handlers, runtime, TCP listener). This module holds
//! the manager commands and the output of `service status`.

use lptr::client::{self, ClientError};
use lptr::i18n::Catalog;
use lptr::service_manager::logs::{self, LogsArgs, LogsOutcome};
use lptr::service_manager::{
    self, CountDoubt, HostCondition, IoOperation, LastExit, LingerState, ManagedSessions, Manager,
    ManagerError, ManagerStatus, Preflight, SessionCommand,
};
use lptr_ipc::{
    CLIENT_CONNECT_TIMEOUT_SECS, CMD_SERVICE_INFO, EXIT_CODE_ERROR, EXIT_CODE_STOPPED,
    ServiceInfoResult,
};
use std::path::Path;

/// `lptr service install [--force]`: write the unit or the plist, enable
/// linger on Linux, and start. The manager check comes first. A reinstall
/// that ends the session holder follows the session rule. On Linux, that
/// is the move from the old unit form to the holder units. An install
/// that makes the move also refuses a held holder lock without `--force`.
/// A session count of the Service lifts that refusal. The Service then
/// answers, and the install moves a holder of another build in place.
/// [`install_and_wait`] holds the install part.
pub fn run_install(cat: &Catalog, data_dir: &Path, force: bool) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let preflight = match manager.preflight() {
        Ok(preflight) => preflight,
        Err(error) => return install_refusal(cat, manager.as_ref(), &error),
    };
    if let Err(code) = refuse_ending_install(cat, manager.as_ref(), &preflight, data_dir, force) {
        return code;
    }
    match install_and_wait(cat, manager.as_ref(), &preflight, data_dir, force, true) {
        Ok(_) => {
            // The Service is installed and runs, so the upgrade step of the
            // holder keeps exit code 0 on every result.
            super::holder::upgrade_after_install(cat, data_dir, true);
            0
        }
        Err(code) => code,
    }
}

/// The session rule of `service install`.
///
/// A reinstall that ends the session holder follows the session rule.
/// On Linux, that is the move from the old unit form to the holder
/// units. An install that makes the move also refuses a held holder lock
/// without `force`. A session count of the Service lifts that refusal.
fn refuse_ending_install(
    cat: &Catalog,
    manager: &dyn Manager,
    preflight: &Preflight,
    data_dir: &Path,
    force: bool,
) -> Result<(), i32> {
    // A first install has no Service of the manager to end. A Service
    // that runs by hand refuses the install as a foreground Service.
    let mut counted = false;
    if preflight.is_installed() {
        counted = refuse_open_sessions(cat, manager, data_dir, force, SessionCommand::Install)?;
    }
    // A count of the Service knows every session, so the lock test adds
    // nothing then.
    if !counted {
        refuse_running_holder(cat, manager, data_dir, force)?;
    }
    Ok(())
}

/// The install of `service install` up to the first `service_info`
/// answer. The answer is that `service_info` result, or the exit code of
/// a failed install.
///
/// The caller runs the session rule first. With `print`, the lines of
/// the file and of the Service go to stdout. The warnings and the errors
/// go to stderr in each case.
fn install_and_wait(
    cat: &Catalog,
    manager: &dyn Manager,
    preflight: &Preflight,
    data_dir: &Path,
    force: bool,
    print: bool,
) -> Result<ServiceInfoResult, i32> {
    let report = manager
        .install(preflight, force)
        .map_err(|error| install_refusal(cat, manager, &error))?;
    let path = report.path.to_string_lossy();
    if print {
        let line = if report.reinstalled && manager.name() == service_manager::files::LAUNCHD_LABEL
        {
            cat.service_plist_rewritten(&path)
        } else if report.reinstalled {
            cat.service_unit_rewritten(&path)
        } else {
            cat.service_unit_written(&path)
        };
        println!("{line}");
    }
    if let Some(LingerState::Refused { user }) = &report.linger {
        eprintln!("{}", cat.service_linger_refused(user));
    }
    if report.holder_socket_kept {
        eprintln!("{}", cat.get("warn-install-holder-socket-kept"));
    }
    match service_manager::wait_for_service(data_dir, service_manager::START_WAIT) {
        Some(info) => {
            if print {
                super::status::print_service_info(cat, &info);
            }
            Ok(info)
        }
        None => {
            // A failed install: the unit stays installed and enabled.
            // The message names the wait and the unit state of the
            // manager, so the user sees what the manager did.
            let state = manager
                .status()
                .ok()
                .map(|status| active_state_text(cat, &status))
                .unwrap_or_else(|| cat.service_value_unknown());
            eprint_error(
                cat,
                &cat.error_service_start_silent(service_manager::START_WAIT.as_secs(), &state),
            );
            Err(EXIT_CODE_ERROR)
        }
    }
}

/// Why `service upgrade` changed nothing, or that it ran the reinstall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeReason {
    /// No unit file or plist exists.
    NotInstalled,
    /// A Service answers, and the manager does not run it.
    OutsideManager,
    /// The unit path names another file than the running program.
    OtherBinary,
    /// The Service, the holder, and the unit text are of this build.
    Current,
    /// The reinstall ran.
    Upgraded,
}

impl UpgradeReason {
    /// The JSON word of the reason.
    fn word(self) -> &'static str {
        match self {
            UpgradeReason::NotInstalled => "not_installed",
            UpgradeReason::OutsideManager => "outside_manager",
            UpgradeReason::OtherBinary => "other_binary",
            UpgradeReason::Current => "current",
            UpgradeReason::Upgraded => "upgraded",
        }
    }
}

/// `lptr service upgrade [--json]`: move the installed Service and its
/// session holder to the build at the unit path.
///
/// One read of the Service holds the whole proof, see
/// [`service_manager::managed_sessions`]. It runs before any change. The
/// checks then run in this order. The first check that holds ends the
/// command with exit 0 and no change:
///
/// 1. No unit file or plist exists. This check runs before each probe and
///    before the manager check. Its result names no count. A lookup error
///    other than "not found" goes to the manager check first.
/// 2. A process that is not the main process of the unit took the
///    connection. That Service runs outside the manager, and the step
///    counts none of its sessions. The kernel names the process, so a
///    main process of the manager alone is no proof.
/// 3. The unit path names another file than the running program.
/// 4. The Service, the holder, and the unit text are of this build. The
///    unit text is the text of each file that the install writes. No
///    holder counts as current. A holder with no known build is not
///    current.
///
/// Else the reinstall of `service install` runs with no `--force`, and
/// the unit path stays. The reinstall needs a proven count or no
/// Service. The holder step then moves the holder in place. A check of
/// the new binary that refuses the saved state keeps the old holder with
/// every session. The command then exits 1, as it does for each other
/// end where the holder did not move.
///
/// An unknown session count is not zero. A reading that changes nothing
/// needs no count: it exits 0, and its JSON result names no count. Each
/// other end with an unknown count prints the error line with the cause
/// and exits 1. Stdout then holds no JSON. That holds before the step and
/// after it. The count after the step takes the same proof.
pub fn run_upgrade(cat: &Catalog, data_dir: &Path, json: bool) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let path = match manager.file_path() {
        Ok(path) => path,
        Err(error) => return report_error(cat, &error),
    };
    // The result names no count and no build.
    let not_installed = || {
        if json {
            print_upgrade_json(UpgradeReason::NotInstalled, None, None, None);
        } else {
            println!("{}", cat.get("msg-service-upgrade-not-installed"));
        }
        0
    };
    // With no unit, the step reads nothing more, and it needs no manager.
    // Another lookup error, such as a refused access, does not prove that
    // the file is absent. The manager check then runs first.
    let absent = match std::fs::metadata(&path) {
        Ok(metadata) => !metadata.is_file(),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    };
    if absent {
        return not_installed();
    }
    let preflight = match manager.preflight() {
        Ok(preflight) => preflight,
        Err(error) => return install_refusal(cat, manager.as_ref(), &error),
    };
    if !preflight.is_installed() {
        return not_installed();
    }
    let status = match manager.status() {
        Ok(status) => status,
        Err(error) => return report_error(cat, &error),
    };
    // This read holds the whole proof. No call below changes a unit file,
    // a unit, or a process before it gave a count or no Service.
    let main = status.pid;
    let read = service_manager::managed_sessions(data_dir, main);
    let unchanged = |reason: UpgradeReason, line: String| {
        if !json {
            println!("{line}");
            return 0;
        }
        // These readings change nothing, so they need no count. An
        // unknown count gives no count and no build. A Service outside the
        // manager is such a count.
        let (before, sessions) = match &read {
            ManagedSessions::Counted { info, sessions } => (info.build.as_deref(), Some(*sessions)),
            ManagedSessions::NoService => (None, Some(0)),
            ManagedSessions::Unknown(_) => (None, None),
        };
        print_upgrade_json(reason, before, before, sessions);
        0
    };
    if matches!(read, ManagedSessions::Unknown(CountDoubt::OtherProcess)) {
        return unchanged(
            UpgradeReason::OutsideManager,
            cat.get("msg-service-upgrade-outside-manager"),
        );
    }
    // A unit that the manager has not loaded gives no start path. The
    // file then names it.
    let unit_binary = match status.binary {
        Some(binary) => Some(binary.path),
        None => installed_program(manager.as_ref(), preflight.path()),
    };
    let unit_binary = match unit_binary {
        Some(path) if names_running_program(&path) => path,
        other => {
            let path = other.map_or_else(
                || cat.service_value_unknown(),
                |path| path.to_string_lossy().into_owned(),
            );
            return unchanged(
                UpgradeReason::OtherBinary,
                cat.get1("msg-service-upgrade-other-binary", "path", &path),
            );
        }
    };
    // The reinstall keeps the unit path, so the manager writes that path.
    let manager = match service_manager::platform_manager(unit_binary, data_dir) {
        Ok(manager) => manager,
        Err(error) => return report_error(cat, &error),
    };
    // A running holder whose build the Service does not know is not
    // current. No holder at all is current. An unproven count proves no
    // build.
    let (before, holder_current) = match &read {
        ManagedSessions::Counted { info, .. } => (
            info.build.clone(),
            match info.holder_build.as_deref() {
                Some(holder) => holder == lptr_build::BUILD,
                None => !service_manager::holder_lock_held(data_dir),
            },
        ),
        ManagedSessions::NoService => (None, true),
        ManagedSessions::Unknown(_) => (None, false),
    };
    let text_current = manager.install_files().is_ok_and(|files| {
        files
            .iter()
            .all(|(path, text)| std::fs::read_to_string(path).is_ok_and(|on_disk| on_disk == *text))
    });
    if before.as_deref() == Some(lptr_build::BUILD) && holder_current && text_current {
        return unchanged(
            UpgradeReason::Current,
            cat.get1("msg-service-upgrade-current", "build", lptr_build::BUILD),
        );
    }
    // The reinstall changes units, so it needs a proven count. Open
    // sessions refuse a reinstall that ends the holder.
    let sessions = match read {
        ManagedSessions::Counted { sessions, .. } => sessions,
        ManagedSessions::NoService => 0,
        ManagedSessions::Unknown(doubt) => return report_doubt(cat, doubt),
    };
    if sessions > 0 && manager.ends_sessions(SessionCommand::Install) {
        // The step has no option that ends sessions, so the line names none.
        eprint_error(
            cat,
            &cat.getn1(
                "error-service-upgrade-sessions-open",
                "count",
                i64::try_from(sessions).unwrap_or(i64::MAX),
            ),
        );
        return EXIT_CODE_ERROR;
    }
    let after = match install_and_wait(cat, manager.as_ref(), &preflight, data_dir, false, false) {
        Ok(info) => info.build,
        Err(code) => return code,
    };
    match super::holder::upgrade_after_install(cat, data_dir, false) {
        super::holder::HolderStepEnd::Ran => {}
        super::holder::HolderStepEnd::CheckFailed | super::holder::HolderStepEnd::Failed => {
            return EXIT_CODE_ERROR;
        }
    }
    // The count after the step takes the same proof, with the main
    // process of the restarted unit. An unknown count is not zero: the
    // error line goes to stderr, and stdout holds no JSON.
    let main = match manager.status() {
        Ok(status) => status.pid,
        Err(error) => return report_error(cat, &error),
    };
    let sessions = match service_manager::managed_sessions(data_dir, main) {
        ManagedSessions::Counted { sessions, .. } => sessions,
        ManagedSessions::NoService => 0,
        ManagedSessions::Unknown(doubt) => return report_doubt(cat, doubt),
    };
    if json {
        print_upgrade_json(
            UpgradeReason::Upgraded,
            before.as_deref(),
            after.as_deref(),
            Some(sessions),
        );
    } else {
        let unknown = cat.service_value_unknown();
        let shown = |build: Option<&str>| {
            super::status::checked_build(build)
                .unwrap_or(&unknown)
                .to_string()
        };
        println!(
            "{}",
            cat.get_count_args(
                "msg-service-upgraded",
                ("count", i64::try_from(sessions).unwrap_or(i64::MAX)),
                &[
                    ("before", &shown(before.as_deref())),
                    ("after", &shown(after.as_deref())),
                ],
            )
        );
    }
    0
}

/// The start path that the unit file or the plist at `path` names.
fn installed_program(manager: &dyn Manager, path: &Path) -> Option<std::path::PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    if manager.name() == service_manager::files::LAUNCHD_LABEL {
        service_manager::files::plist_program(&text)
    } else {
        service_manager::files::unit_program(&text)
    }
}

/// True when `path` names the file of the running program: both files
/// have one device number and one file number. A path that names no
/// file gives false.
fn names_running_program(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(running) = std::env::current_exe() else {
        return false;
    };
    match (std::fs::metadata(path), std::fs::metadata(running)) {
        (Ok(unit), Ok(running)) => unit.dev() == running.dev() && unit.ino() == running.ino(),
        _ => false,
    }
}

/// Print the JSON result of `service upgrade`. The result holds the
/// action, the reason, the two builds, and the session count after the
/// step. An unknown count, such as the count of a Service outside the
/// manager, is `null`.
fn print_upgrade_json(
    reason: UpgradeReason,
    before: Option<&str>,
    after: Option<&str>,
    sessions: Option<usize>,
) {
    let action = if reason == UpgradeReason::Upgraded {
        "upgraded"
    } else {
        "none"
    };
    let value = serde_json::json!({
        "action": action,
        "reason": reason.word(),
        "before": upgrade_build_json(before),
        "after": upgrade_build_json(after),
        "sessions": sessions,
    });
    println!("{value}");
}

/// The exit code of a failed install.
///
/// A host without a reachable manager gets one stderr line, then the
/// unit text on stdout for a manual setup. Every other failure gets its
/// error line.
fn install_refusal(cat: &Catalog, manager: &dyn Manager, error: &ManagerError) -> i32 {
    match error {
        ManagerError::NoUserManager(_) | ManagerError::NoRuntimeDir => {
            eprint_error(cat, &cat.service_manual_setup(&error_text(cat, error)));
            print!("{}", manager.file_text());
            EXIT_CODE_ERROR
        }
        _ => report_error(cat, error),
    }
}

/// The active state of the manager as `active (running)`, or `unknown`.
fn active_state_text(cat: &Catalog, status: &ManagerStatus) -> String {
    match (&status.active_state, &status.sub_state) {
        (Some(active), Some(sub)) => format!("{active} ({sub})"),
        (Some(active), None) => active.clone(),
        _ => cat.service_value_unknown(),
    }
}

/// `lptr service uninstall [--force]`: stop, disable, and remove the
/// unit.
pub fn run_uninstall(cat: &Catalog, data_dir: &Path, force: bool) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let preflight = match preflight_installed(cat, manager.as_ref()) {
        Ok(preflight) => preflight,
        Err(code) => return code,
    };
    if let Err(code) = refuse_open_sessions(
        cat,
        manager.as_ref(),
        data_dir,
        force,
        SessionCommand::Uninstall,
    ) {
        return code;
    }
    match manager.uninstall(&preflight) {
        Ok(()) => {
            let path = preflight.path().to_string_lossy();
            println!("{}", cat.service_uninstalled(&path));
            0
        }
        Err(error) => report_error(cat, &error),
    }
}

/// `lptr service start`: enable and start the managed Service.
pub fn run_start(cat: &Catalog, data_dir: &Path) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let preflight = match manager.preflight() {
        Ok(preflight) => preflight,
        Err(error) => return report_error(cat, &error),
    };
    match manager.start(&preflight) {
        Ok(()) => {
            println!("{}", cat.service_manager_started(manager.name()));
            0
        }
        Err(error) => report_error(cat, &error),
    }
}

/// `lptr service stop [--force]`: stop and disable the managed Service.
pub fn run_stop(cat: &Catalog, data_dir: &Path, force: bool) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let preflight = match preflight_installed(cat, manager.as_ref()) {
        Ok(preflight) => preflight,
        Err(code) => return code,
    };
    if let Err(code) =
        refuse_open_sessions(cat, manager.as_ref(), data_dir, force, SessionCommand::Stop)
    {
        return code;
    }
    match manager.stop(&preflight) {
        Ok(()) => {
            println!("{}", cat.service_manager_stopped(manager.name()));
            0
        }
        Err(error) => report_error(cat, &error),
    }
}

/// `lptr service restart [--force]`: enable and restart the managed
/// Service.
pub fn run_restart(cat: &Catalog, data_dir: &Path, force: bool) -> i32 {
    let manager = match manager_for(cat, data_dir) {
        Ok(manager) => manager,
        Err(code) => return code,
    };
    let preflight = match preflight_installed(cat, manager.as_ref()) {
        Ok(preflight) => preflight,
        Err(code) => return code,
    };
    if let Err(code) = refuse_open_sessions(
        cat,
        manager.as_ref(),
        data_dir,
        force,
        SessionCommand::Restart,
    ) {
        return code;
    }
    match manager.restart(&preflight) {
        Ok(()) => {
            println!("{}", cat.service_manager_restarted(manager.name()));
            0
        }
        Err(error) => report_error(cat, &error),
    }
}

/// `lptr service status [--json]`: the Service line, the manager line,
/// the binary line, and the holder line. The three lines name the build
/// of the Service, of the binary at the unit path, and of the holder.
/// The exit codes are 0, 3, and 1.
pub fn run_status(cat: &Catalog, data_dir: &Path, json: bool) -> i32 {
    let probe = probe_service(data_dir);
    let mut manager = service_manager::current_binary()
        .and_then(|binary| service_manager::platform_manager(binary, data_dir))
        .and_then(|manager| manager.status());
    // The status read runs no program. This command reads the build of
    // the binary at the unit path; a missing file gets no call.
    if let Ok(ManagerStatus {
        binary: Some(binary),
        ..
    }) = &mut manager
        && !binary.missing
    {
        binary.version_on_disk =
            service_manager::version_on_disk(&service_manager::ToolRunner, &binary.path);
    }
    if json {
        print_status_json(&probe, &manager);
    } else {
        print_status(cat, &probe, &manager);
    }
    match probe {
        ServiceProbe::Running(_) => 0,
        ServiceProbe::Stopped => EXIT_CODE_STOPPED,
        ServiceProbe::NotResponding => EXIT_CODE_ERROR,
    }
}

/// `lptr service logs [-n <N>] [-f] [--since <when>] [--json]`: run the
/// log tool of the platform with the argument map of the specification.
/// The exit code is the code of the tool.
pub fn run_logs(cat: &Catalog, args: &LogsArgs) -> i32 {
    let Some(tool) = logs::platform_tool() else {
        return report_error(cat, &ManagerError::Unsupported);
    };
    match tool.run(args) {
        Ok(LogsOutcome::Exited(code)) => code,
        Ok(LogsOutcome::ToolMissing) => {
            report_error(cat, &ManagerError::ToolMissing(tool.name().to_string()))
        }
        Err(error) => report_error(cat, &error),
    }
}

/// The answer of one `service_info` read.
enum ServiceProbe {
    /// The Service answered.
    Running(ServiceInfoResult),
    /// No Service listens on the socket.
    Stopped,
    /// A Service listens and gave no valid answer in time.
    NotResponding,
}

/// Read `service_info` with the connect bound of the client.
fn probe_service(data_dir: &Path) -> ServiceProbe {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return ServiceProbe::NotResponding,
    };
    let probe = runtime.block_on(async {
        let bound = tokio::time::Duration::from_secs(CLIENT_CONNECT_TIMEOUT_SECS);
        match tokio::time::timeout(bound, client::call_simple(data_dir, CMD_SERVICE_INFO)).await {
            Ok(Ok(Some(body))) => match lptr_ipc::decode_body::<ServiceInfoResult>(&body) {
                Ok(info) => ServiceProbe::Running(info),
                Err(_) => ServiceProbe::NotResponding,
            },
            Ok(Err(ClientError::NoService)) => ServiceProbe::Stopped,
            _ => ServiceProbe::NotResponding,
        }
    });
    runtime.shutdown_background();
    probe
}

/// Print the three lines of `service status`.
fn print_status(
    cat: &Catalog,
    probe: &ServiceProbe,
    manager: &Result<ManagerStatus, ManagerError>,
) {
    match probe {
        ServiceProbe::Running(info) => super::status::print_service_info(cat, info),
        ServiceProbe::Stopped => println!("{}", cat.service_status_stopped()),
        ServiceProbe::NotResponding => eprintln!("{}", cat.service_status_not_responding()),
    }
    let unknown = cat.service_value_unknown();
    match manager {
        Ok(status) => {
            println!(
                "{}",
                cat.service_manager_line(status.kind, &manager_fields(cat, status))
            );
            if let Some(binary) = &status.binary {
                let running = match probe {
                    ServiceProbe::Running(info) => super::status::service_build(info),
                    _ => unknown.as_str(),
                };
                let path = binary.path.to_string_lossy();
                if binary.missing {
                    println!(
                        "{}",
                        cat.get2(
                            "service-binary-missing-line",
                            "path",
                            &path,
                            "running",
                            running
                        )
                    );
                } else {
                    println!(
                        "{}",
                        cat.service_binary_line(
                            &path,
                            binary.version_on_disk.as_deref().unwrap_or(&unknown),
                            running,
                        )
                    );
                }
            }
        }
        Err(error) => println!("{}", cat.service_manager_unknown(&error_text(cat, error))),
    }
    // The third build: the running session holder, as the mirror of the
    // Service knows it. The read starts no holder.
    println!(
        "{}",
        cat.get1(
            "service-holder-line",
            "build",
            holder_build(probe).unwrap_or(&unknown)
        )
    );
}

/// The build text of the running session holder in a `service_info`
/// answer, when the Service names one.
fn holder_build(probe: &ServiceProbe) -> Option<&str> {
    match probe {
        ServiceProbe::Running(info) => super::status::checked_build(info.holder_build.as_deref()),
        _ => None,
    }
}

/// The JSON keys of one build text: `version`, `commit`, and `dirty`.
///
/// A text that is not a build text gives `null` in each key. The bare
/// version of an older build gives its version and a `null` commit.
fn build_json(build: Option<&str>) -> serde_json::Value {
    let parts = super::status::checked_build(build).and_then(lptr_build::parse);
    serde_json::json!({
        "version": parts.map(|parts| parts.version),
        "commit": parts.and_then(|parts| parts.commit),
        "dirty": parts.map(|parts| parts.dirty),
    })
}

/// The JSON value of one build of `service upgrade`.
///
/// A build text gives the keys of [`build_json`]. A build with no value
/// is `null`, not an object of `null` keys. That is no Service, or a text
/// that is not a build text.
fn upgrade_build_json(build: Option<&str>) -> serde_json::Value {
    if super::status::checked_build(build)
        .and_then(lptr_build::parse)
        .is_some()
    {
        build_json(build)
    } else {
        serde_json::Value::Null
    }
}

/// The comma-separated fields of the manager line.
fn manager_fields(cat: &Catalog, status: &ManagerStatus) -> String {
    if !status.installed {
        return cat.service_manager_not_installed();
    }
    let mut fields = vec![cat.service_manager_installed()];
    match status.enabled {
        Some(true) => fields.push(cat.service_manager_enabled()),
        Some(false) => fields.push(cat.service_manager_disabled()),
        None => {}
    }
    if status.active_state.is_some() {
        fields.push(active_state_text(cat, status));
    }
    if let Some(pid) = status.pid {
        fields.push(cat.service_manager_pid(pid));
    }
    if let Some(count) = status.restarts {
        fields.push(cat.service_manager_restarts(count));
    }
    match status.last_exit {
        Some(LastExit::Code(code)) => fields.push(cat.service_manager_last_exit(code)),
        Some(LastExit::Signal(signal)) => fields.push(cat.service_manager_last_signal(signal)),
        None => {}
    }
    fields.join(", ")
}

/// Print the status as one JSON object with stable keys.
fn print_status_json(probe: &ServiceProbe, manager: &Result<ManagerStatus, ManagerError>) {
    // `version` keeps the package version of the Service. `commit` and
    // `dirty` come from its build text.
    let service = match probe {
        ServiceProbe::Running(info) => {
            let build = build_json(info.build.as_deref());
            serde_json::json!({
                "state": info.state,
                "version": info.version,
                "commit": build["commit"],
                "dirty": build["dirty"],
                "uptime_seconds": info.uptime_seconds,
            })
        }
        ServiceProbe::Stopped => serde_json::json!({
            "state": "stopped",
            "version": serde_json::Value::Null,
            "commit": serde_json::Value::Null,
            "dirty": serde_json::Value::Null,
            "uptime_seconds": serde_json::Value::Null,
        }),
        ServiceProbe::NotResponding => serde_json::json!({
            "state": "not_responding",
            "version": serde_json::Value::Null,
            "commit": serde_json::Value::Null,
            "dirty": serde_json::Value::Null,
            "uptime_seconds": serde_json::Value::Null,
        }),
    };
    let (manager_json, binary) = match manager {
        Ok(status) => (
            serde_json::json!({
                "kind": status.kind,
                "name": status.name,
                "installed": status.installed,
                "enabled": status.enabled,
                "active_state": status.active_state,
                "sub_state": status.sub_state,
                "pid": status.pid,
                "restarts": status.restarts,
                "last_exit": match status.last_exit {
                    Some(LastExit::Code(code)) => serde_json::json!({ "code": code, "signal": null }),
                    Some(LastExit::Signal(signal)) => serde_json::json!({ "code": null, "signal": signal }),
                    None => serde_json::Value::Null,
                },
            }),
            match &status.binary {
                Some(binary) => binary_json(Some(binary)),
                None => binary_json(None),
            },
        ),
        // The key set stays the same on the failure path: every field
        // is `null`. The text form carries the reason.
        Err(_) => (
            serde_json::json!({
                "kind": null,
                "name": null,
                "installed": null,
                "enabled": null,
                "active_state": null,
                "sub_state": null,
                "pid": null,
                "restarts": null,
                "last_exit": null,
            }),
            binary_json(None),
        ),
    };
    let json = serde_json::json!({
        "service": service,
        "manager": manager_json,
        "binary": binary,
        "holder": build_json(holder_build(probe)),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The `binary` object of the status JSON. It holds the path, the
/// package version on disk, and the keys of [`build_json`] for the build
/// text on disk. It also holds the missing mark. With no binary, every
/// key is `null`.
///
/// `version_on_disk` keeps its meaning: the package version. A text on
/// disk that is no build text stays as the binary printed it, as before
/// the build text.
fn binary_json(binary: Option<&service_manager::BinaryInfo>) -> serde_json::Value {
    let on_disk = binary.and_then(|binary| binary.version_on_disk.as_deref());
    let build = build_json(on_disk);
    let version_on_disk =
        on_disk.map(|text| lptr_build::parse(text).map_or(text, |parts| parts.version));
    serde_json::json!({
        "path": binary.map(|binary| binary.path.to_string_lossy()),
        "version_on_disk": version_on_disk,
        "version": build["version"],
        "commit": build["commit"],
        "dirty": build["dirty"],
        "missing": binary.map(|binary| binary.missing),
    })
}

/// The session rule of a command that ends the holder.
///
/// The manager answers whether `command` ends the holder. When it does,
/// open sessions refuse the command with `sessions_open` and their count.
/// The count holds the terminal sessions and the Agent sessions. A
/// reachable Service without a usable count refuses with
/// `sessions_unknown`. `force` skips both refusals. A command that keeps
/// the holder alive never refuses. A Service that is not reachable has
/// no sessions.
///
/// The answer is true when a Service answered a count of zero. It is
/// false when the rule made no count or no Service answered. A refusal
/// gives the exit code.
fn refuse_open_sessions(
    cat: &Catalog,
    manager: &dyn Manager,
    data_dir: &Path,
    force: bool,
    command: SessionCommand,
) -> Result<bool, i32> {
    if force || !manager.ends_sessions(command) {
        return Ok(false);
    }
    let count = service_manager::answered_session_count(data_dir)
        .map_err(|error| report_error(cat, &error))?;
    match count {
        None => Ok(false),
        Some(0) => Ok(true),
        Some(count) => Err(report_error(cat, &ManagerError::SessionsOpen { count })),
    }
}

/// Refuse an install that ends a running holder, unless `force` is set.
///
/// An install that ends the holder moves the host from the old unit form
/// to the holder units. The session count of the Service misses a holder
/// that outlived its Service. When no Service answered a count, a held
/// holder lock refuses the install with `sessions_unknown`, on a first
/// install too. The holder can hold sessions, and nothing is written.
fn refuse_running_holder(
    cat: &Catalog,
    manager: &dyn Manager,
    data_dir: &Path,
    force: bool,
) -> Result<(), i32> {
    if force || !manager.ends_sessions(SessionCommand::Install) {
        return Ok(());
    }
    if service_manager::holder_lock_held(data_dir) {
        return Err(report_error(cat, &ManagerError::SessionsUnknown));
    }
    Ok(())
}

/// Run the manager check and the unit check of a command that ends the
/// Service. A failed check gives the exit code of its refusal.
///
/// Both checks come before the terminal session rule. A host without a
/// manager, or without a unit, then gets its own refusal, not a
/// session refusal.
fn preflight_installed(cat: &Catalog, manager: &dyn Manager) -> Result<Preflight, i32> {
    let preflight = manager
        .preflight()
        .map_err(|error| report_error(cat, &error))?;
    preflight
        .require_installed()
        .map_err(|error| report_error(cat, &error))?;
    Ok(preflight)
}

/// The manager of this platform, or the exit code of the refusal.
fn manager_for(cat: &Catalog, data_dir: &Path) -> Result<Box<dyn Manager>, i32> {
    service_manager::current_binary()
        .and_then(|binary| service_manager::platform_manager(binary, data_dir))
        .map_err(|error| report_error(cat, &error))
}

/// Print one error line and return the exit code 1.
fn report_error(cat: &Catalog, error: &ManagerError) -> i32 {
    eprint_error(cat, &error_text(cat, error));
    EXIT_CODE_ERROR
}

/// Print the error line of a session count that the step cannot prove,
/// and return the exit code 1. The line names the cause.
fn report_doubt(cat: &Catalog, doubt: CountDoubt) -> i32 {
    let cause = match doubt {
        CountDoubt::OtherProcess => cat.get("service-count-doubt-other-process"),
        CountDoubt::NoCredential => cat.get("service-count-doubt-no-credential"),
        CountDoubt::NoAnswer => cat.get("service-count-doubt-no-answer"),
        CountDoubt::HolderLock => cat.get("service-count-doubt-holder-lock"),
        CountDoubt::HolderState => cat.get("service-count-doubt-holder-state"),
    };
    eprint_error(
        cat,
        &cat.get1("error-service-upgrade-count-unknown", "cause", &cause),
    );
    EXIT_CODE_ERROR
}

/// The catalog text of one manager error.
fn error_text(cat: &Catalog, error: &ManagerError) -> String {
    match error {
        ManagerError::NoRuntimeDir => cat.error_service_no_runtime_dir(),
        ManagerError::NoUserManager(condition) => {
            cat.error_service_no_user_manager(&condition_text(cat, condition))
        }
        ManagerError::ForegroundService => cat.error_service_foreground(),
        ManagerError::NotInstalled => cat.error_service_not_installed(),
        ManagerError::SessionsOpen { count } => cat.error_service_sessions_open(*count),
        ManagerError::SessionsUnknown => {
            cat.error_service_sessions_unknown(service_manager::SESSION_COUNT_WAIT.as_secs())
        }
        ManagerError::ManagerFailed { tool, code, detail } => match detail {
            Some(detail) => cat.error_service_manager_failed_detail(tool, *code, detail),
            None => cat.error_service_manager_failed(tool, *code),
        },
        ManagerError::BootoutPastBound { secs, state } => {
            let state = state.clone().unwrap_or_else(|| cat.service_value_unknown());
            cat.error_service_bootout_past_bound(*secs, &state)
        }
        ManagerError::HolderUnits { detail } => match detail {
            service_manager::HolderUnitsDetail::HolderLock => cat.get("error-service-holder-lock"),
            service_manager::HolderUnitsDetail::SocketPath(path) => {
                cat.get1("error-service-socket-path", "path", &path.to_string_lossy())
            }
        },
        ManagerError::SocketNotStarted { first, start } => cat.get2(
            "error-service-socket-not-started",
            "error",
            &error_text(cat, first),
            "start",
            &error_text(cat, start),
        ),
        ManagerError::Unsupported => cat.error_service_manager_unsupported(),
        ManagerError::NoHome => cat.error_service_no_home(),
        ManagerError::ToolMissing(tool) => cat.error_service_tool_missing(tool),
        ManagerError::Io { operation, source } => {
            let error = source.to_string();
            match operation {
                IoOperation::RunTool(tool) => cat.error_service_io_run_tool(tool, &error),
                IoOperation::BinaryPath => cat.error_service_io_binary_path(&error),
                IoOperation::CreateFolder(path) => {
                    cat.error_service_io_create_folder(&path.to_string_lossy(), &error)
                }
                IoOperation::WriteFile(path) => {
                    cat.error_service_io_write_file(&path.to_string_lossy(), &error)
                }
                IoOperation::RemoveFile(path) => {
                    cat.error_service_io_remove_file(&path.to_string_lossy(), &error)
                }
            }
        }
    }
}

/// The catalog text of one host condition.
fn condition_text(cat: &Catalog, condition: &HostCondition) -> String {
    match condition {
        HostCondition::NoSystemctl => cat.service_condition_no_systemctl(),
        HostCondition::ManagerState(state) => cat.service_condition_manager_state(state),
    }
}

/// Print `error: <text>` on stderr.
fn eprint_error(cat: &Catalog, text: &str) {
    eprintln!("{}: {text}", cat.error_prefix());
}
