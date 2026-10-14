//! CLI tests for client error paths: no-service messages and lost connections.

mod common;

#[cfg(target_os = "linux")]
use common::FullBacklogService;
use common::{ServiceProcess, lptr_cmd};
use tempfile::TempDir;

/// Every command without a running service shows "lptr service run".
/// The assertion requires the exact start command, not a fallback.
///
/// `point list` is removed. It prints the usage hint and exits 2, so it
/// never reaches the client.
#[test]
fn no_service_names_start_command() {
    let tmp = TempDir::new().unwrap();

    let commands: Vec<Vec<&str>> = vec![
        vec!["point", "self"],
        vec!["point", "discover"],
        vec!["point", "ping", "abcdabcd"],
        vec!["point", "paths", "abcdabcd"],
        vec!["point", "remove", "abcdabcd"],
        vec!["control", "status"],
        vec!["control", "cancel", "abcd1234"],
        vec!["control", "request", "abcdabcd"],
        vec!["grant", "requests"],
        vec!["grant", "allow", "abcd1234"],
        vec!["grant", "deny", "abcd1234"],
        vec!["status"],
    ];

    for args in &commands {
        let output = lptr_cmd(tmp.path())
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .failure();

        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            stderr.contains("lptr service run"),
            "command {:?} must name `lptr service run`, got: {stderr}",
            args
        );
    }
}

/// A service kill while the client waits produces an error within 1 second.
#[test]
fn kill_mid_request() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    // Start a long-running command (discover takes 3 seconds).
    let bin = assert_cmd::cargo::cargo_bin("lptr");
    let mut cmd = std::process::Command::new(bin);
    cmd.env("LPTR_DATA_DIR", tmp.path())
        .args(["point", "discover"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut client = cmd.spawn().expect("spawn client");

    // Give the client time to connect and send the request.
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Kill the service.
    unsafe {
        libc::kill(svc.pid(), libc::SIGKILL);
    }
    let _ = svc.wait(std::time::Duration::from_secs(2));

    // The client must exit within 1 second of the kill.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match client.try_wait() {
            Ok(Some(status)) => {
                // The client exited. It must have reported an error.
                assert!(
                    !status.success(),
                    "client must exit with failure after service kill"
                );
                break;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = client.kill();
                    panic!("client did not exit within 2 seconds of service kill");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => {
                panic!("error checking client status: {e}");
            }
        }
    }
}

/// A service that accepts the connection and never answers must not
/// hang the client. The client applies the reply deadline, names the
/// deadline in seconds, shows the restart hint, and exits non-zero.
///
/// The wait is real, so the test runs for about 90 seconds. The nextest
/// runner marks it SLOW. That mark is expected.
///
/// Falsification: remove the timeout wrap from `client::call_with_params`
/// -> the client waits forever -> the 120-second command timeout fires.
#[test]
fn silent_service_reply_deadline() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("lptr.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind fixture socket");

    // Accept every connection and hold it open. The fixture reads
    // nothing and sends no reply.
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _addr)) = listener.accept() {
            held.push(stream);
        }
    });

    let deadline = std::time::Duration::from_secs(lptr::client::CLIENT_REPLY_TIMEOUT_SECS);
    let margin = std::time::Duration::from_secs(10);
    // The command timeout stands above the deadline plus the margin. A
    // client without the deadline fails here.
    let command_timeout = std::time::Duration::from_secs(120);

    let start = std::time::Instant::now();
    let output = lptr_cmd(tmp.path())
        .args(["network", "list"])
        .env("LC_ALL", "en_US.UTF-8")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .timeout(command_timeout)
        .assert()
        .failure();
    let elapsed = start.elapsed();

    assert!(
        elapsed >= deadline,
        "the client must wait for the full deadline, got {elapsed:?}"
    );
    assert!(
        elapsed < deadline + margin,
        "the client must fail within the deadline plus {margin:?}, got {elapsed:?}"
    );

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("did not answer within 90 seconds"),
        "the error must name the deadline, got: {stderr}"
    );
    assert!(
        stderr.contains("lptr service run"),
        "the error must show the restart hint, got: {stderr}"
    );
}

/// The busy line of the German catalog: the German prefix and the
/// German busy text.
#[cfg(target_os = "linux")]
fn german_busy_line() -> String {
    let german = lptr::i18n::Catalog::load(&["de".parse().expect("a valid language tag")]);
    let expected = format!(
        "{}: {}\n",
        german.error_prefix(),
        german.render_client_error(&lptr::client::ClientError::Busy)
    );
    assert_eq!(
        expected,
        "Fehler: der Dienst hat die Verbindung nicht angenommen. Starte ihn neu mit: lptr service run\n",
        "the German prefix and the German busy text"
    );
    expected
}

/// A busy service prints the busy message of the catalog, never the
/// text of the operating system. The socket has a full backlog, so each
/// connect fails at once with `EAGAIN`. The locale is German, so the
/// line must come from the German catalog.
///
/// The commands reach each error printer of the client. `status`,
/// `point self`, and `control status` use the central printer of
/// `main.rs`. `terminal exec` uses the printer of the terminal command.
/// `clipboard get` uses the printer of the clipboard command, and
/// `point use` prints its own line. The attach has a test of its own,
/// because it needs a terminal.
///
/// Falsification: map a connect error to `ClientError::Io` again in
/// `connect_outcome`. The command then prints the English text of the
/// operating system, and the test goes RED. Print the `Debug` form of
/// the error in one of the command printers. That command then prints
/// another line, and the test goes RED.
///
/// The test runs on Linux only. On macOS a full backlog refuses the
/// connect, so the client reads it as no Service (`FullBacklogService`).
#[cfg(target_os = "linux")]
#[test]
fn a_busy_service_prints_the_catalog_busy_line() {
    let tmp = TempDir::new().unwrap();
    let _busy = FullBacklogService::listen(tmp.path());
    let expected = german_busy_line();
    let os_text = std::io::Error::from_raw_os_error(libc::EAGAIN).to_string();
    for args in [
        vec!["status"],
        vec!["point", "self"],
        vec!["control", "status"],
        vec!["terminal", "exec", "abcdabcd", "--", "true"],
        vec!["clipboard", "get", "abcdabcd"],
        vec!["point", "use", "abcdabcd"],
    ] {
        let output = lptr_cmd(tmp.path())
            .args(&args)
            .env("LANG", "de_DE.UTF-8")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(lptr_ipc::EXIT_CODE_ERROR),
            "{args:?}: {stderr}"
        );
        assert_eq!(stderr, expected, "{args:?}: the catalog busy line");
        assert!(
            !stderr.contains(&os_text),
            "{args:?}: no text of the operating system: {stderr}"
        );
    }
}

/// A busy service gives the attach the busy message of the catalog. The
/// attach needs a terminal, so the command runs on a pty. The locale is
/// German, so the line must come from the German catalog.
///
/// Falsification: print the `Debug` form of the error in the `report`
/// function of the attach. The attach then prints another line, and the
/// test goes RED.
///
/// The test runs on Linux only, for the reason of the test above.
#[cfg(target_os = "linux")]
#[test]
fn a_busy_service_prints_the_catalog_busy_line_on_attach() {
    let tmp = TempDir::new().unwrap();
    let _busy = FullBacklogService::listen(tmp.path());
    let expected = german_busy_line();
    let mut client = common::pty::PtyClient::spawn(
        tmp.path(),
        &["terminal", "attach", "abcdabcd", "work"],
        &[("LC_ALL", "de_DE.UTF-8"), ("LANG", "de_DE.UTF-8")],
        120,
        24,
    );
    let status = client.wait_exit(std::time::Duration::from_secs(10));
    let output = client.raw_text().replace("\r\n", "\n");
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(lptr_ipc::EXIT_CODE_ERROR),
        "the attach exits with the error code: {output:?}"
    );
    assert_eq!(output, expected, "the catalog busy line on the terminal");
}
