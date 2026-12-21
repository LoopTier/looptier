//! Command-line tests of the help text of the default Point rows.

mod common;

use common::lptr_cmd;
use tempfile::TempDir;

/// The connect rows: each takes an optional Point and the network flag.
const CONNECT_ROWS: [[&str; 2]; 8] = [
    ["point", "ping"],
    ["terminal", "exec"],
    ["terminal", "result"],
    ["terminal", "new"],
    ["terminal", "attach"],
    ["terminal", "list"],
    ["terminal", "show"],
    ["terminal", "stop"],
];

/// Run `lptr <row> --help`, require exit 0, and return the stdout.
fn help_of(data_dir: &std::path::Path, row: &[&str]) -> String {
    let output = lptr_cmd(data_dir)
        .args(row)
        .arg("--help")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the help must run");
    assert_eq!(output.status.code(), Some(0), "{row:?}: the help exits 0");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// `--version` prints `lptr <build text>` and one newline, and exits 0.
/// The text equals the constant of the build crate. The command needs
/// no Service: the data directory stays empty.
///
/// Falsification: let clap print the package version in `main.rs`. The
/// equality assertion goes RED.
#[test]
fn version_prints_the_build_text() {
    let tmp = TempDir::new().expect("a data directory");
    let output = lptr_cmd(tmp.path())
        .arg("--version")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the version must run");
    assert_eq!(output.status.code(), Some(0), "the version exits 0");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(stdout, format!("lptr {}\n", lptr_build::BUILD));
    let parts = lptr_build::parse(lptr_build::BUILD).expect("the text parses");
    assert_eq!(parts.version, env!("CARGO_PKG_VERSION"));
    assert_ne!(
        lptr_build::BUILD,
        env!("CARGO_PKG_VERSION"),
        "the text holds more than the version"
    );
    let entries = std::fs::read_dir(tmp.path())
        .expect("the data directory reads")
        .count();
    assert_eq!(entries, 0, "no Service and no file start");
}

/// The help of each row shows the optional Point and its flags.
///
/// Every connect row shows `[<point>]` and `--network <name>`. `point
/// paths` shows `[<point>]` and no `--network`. `point use` shows
/// `[<point>]` and `--clear`.
///
/// The usage line of a row is a fixed text. The case therefore reads
/// the option line of the flag, which clap writes from the argument.
///
/// Falsification: rename the flag of `NetworkArg` in `main.rs` to
/// `--net`. Every connect row then goes RED on the option line.
#[test]
fn default_point_rows() {
    let tmp = TempDir::new().expect("a data directory");
    for row in CONNECT_ROWS {
        let text = help_of(tmp.path(), &row);
        assert!(
            text.contains("[<point>]"),
            "{row:?}: the optional Point: {text}"
        );
        assert!(
            text.contains("--network <name>"),
            "{row:?}: the network flag: {text}"
        );
        assert!(
            text.lines()
                .any(|line| line.trim_start().starts_with("--network <name>")),
            "{row:?}: the option line of the network flag: {text}"
        );
    }

    let paths = help_of(tmp.path(), &["point", "paths"]);
    assert!(
        paths.contains("[<point>]"),
        "paths: the optional Point: {paths}"
    );
    assert!(
        !paths.contains("--network"),
        "paths: no network flag: {paths}"
    );

    let used = help_of(tmp.path(), &["point", "use"]);
    assert!(
        used.contains("[<point>]"),
        "use: the optional Point: {used}"
    );
    assert!(used.contains("--clear"), "use: the clear flag: {used}");
}

/// The help of `file rm` names both Ctrl-C ends of a removal.
///
/// Falsification: drop the Ctrl-C paragraph from the `Rm` doc comment
/// in `main.rs`. The help then lacks the sentences, and the test goes
/// RED.
#[test]
fn file_rm_names_ctrl_c() {
    let tmp = TempDir::new().expect("a data directory");
    let text = help_of(tmp.path(), &["file", "rm"]);
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for sentence in [
        "The first Ctrl-C stops the removal before its next path.",
        "The command prints the count of the removed paths and exits 1.",
        "The second Ctrl-C ends the command at once with exit 130.",
    ] {
        assert!(flat.contains(sentence), "{sentence}: {text}");
    }
}

/// The help of each `service` row with `--force` shows the catalog text
/// on the option line of the flag.
///
/// Falsification: let `localize_help` in `main.rs` match the group name
/// `services`. The flag then has no help text and the option line
/// assertion goes RED.
#[test]
fn service_force_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    assert_eq!(
        cat.service_force_help(),
        "End the open sessions of this Point (Linux)."
    );
    for (action, text) in [
        ("install", cat.service_force_help_reinstall()),
        ("uninstall", cat.service_force_help()),
        ("stop", cat.service_force_help()),
        ("restart", cat.service_force_help()),
    ] {
        let output = lptr_cmd(tmp.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .args(["service", action, "--help"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the help must run");
        assert_eq!(output.status.code(), Some(0), "{action}: the help exits 0");
        let help = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = help.lines().map(str::trim).collect();
        let index = lines
            .iter()
            .position(|line| line.starts_with("--force"))
            .unwrap_or_else(|| panic!("{action}: an option line for --force: {help}"));
        // The long help puts the text on the line below the flag.
        let same_line = lines[index].trim_start_matches("--force").trim_start();
        let shown = if same_line.is_empty() {
            lines.get(index + 1).copied().unwrap_or_default()
        } else {
            same_line
        };
        assert_eq!(shown, text, "{action}: the help text of --force: {help}");
    }
}

/// The help of `service run` and `service logs` and the usage errors of
/// `--log-level` and `--since` show the catalog texts.
///
/// The short help of `service` lists each summary. The long help of
/// each row shows the summary, the example, and the help of each flag.
/// A value outside the accepted forms is a usage error, exit 2, with the
/// catalog text.
///
/// Falsification: let `localize_help` in `main.rs` skip the `logs` row.
/// The row then has no summary, and the assertion on it goes RED.
#[test]
fn service_run_and_logs_help_come_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run = |args: &[&str]| {
        lptr_cmd(tmp.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run")
    };

    let group = flat(&String::from_utf8_lossy(
        &run(&["service", "--help"]).stdout,
    ));
    for about in [cat.service_run_about(), cat.service_logs_about()] {
        assert!(group.contains(&about), "{about}: {group}");
    }

    let rows = [
        (
            "run",
            vec![
                cat.service_run_about(),
                cat.service_help_example("`lptr service run --log-level debug`"),
                cat.service_run_log_level_help(),
            ],
        ),
        (
            "logs",
            vec![
                cat.service_logs_about(),
                cat.service_help_example("`lptr service logs -n 50 --since 10m --json`"),
                cat.service_logs_lines_help(),
                cat.service_logs_follow_help(),
                cat.service_logs_since_help(),
                cat.service_logs_json_help(),
            ],
        ),
    ];
    for (action, texts) in rows {
        let output = run(&["service", action, "--help"]);
        assert_eq!(output.status.code(), Some(0), "{action}: the help exits 0");
        let help = flat(&String::from_utf8_lossy(&output.stdout));
        for text in texts {
            assert!(help.contains(&flat(&text)), "{action}: {text}: {help}");
        }
    }

    for (args, text) in [
        (
            &["service", "run", "--log-level", "loud"][..],
            cat.service_run_log_level_unknown("loud"),
        ),
        (
            &["service", "logs", "--since", "soon"][..],
            cat.service_logs_since_invalid("soon"),
        ),
    ] {
        let output = run(args);
        let stderr = flat(&String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(&flat(&text)), "{args:?}: {text}: {stderr}");
    }
}

/// The help of the network management rows comes from the catalog.
///
/// The short help of `network` lists the summary of `up`, `down`, and
/// `reconnect`. The long help of `add easytier` shows the help of
/// `--peer`.
///
/// Falsification: let `localize_network_help` in `main.rs` match the
/// group name `networks`. The summaries then come from the doc
/// comments, and the first assertion goes RED.
#[test]
fn network_management_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run = |args: &[&str]| {
        lptr_cmd(tmp.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run")
    };
    let group = run(&["network", "--help"]);
    assert_eq!(group.status.code(), Some(0), "the help exits 0");
    let group = flat(&String::from_utf8_lossy(&group.stdout));
    for key in [
        "msg-network-up-help",
        "msg-network-down-help",
        "msg-network-reconnect-help",
        "msg-network-set-help",
        "msg-network-remove-help",
    ] {
        let about = cat.get(key);
        assert!(
            ["Start", "Stop", "Restart", "Change", "Remove"]
                .iter()
                .any(|word| about.starts_with(word)),
            "{key}: a catalog text: {about}"
        );
        assert!(group.contains(&about), "{key}: {about}: {group}");
    }
    let add = run(&["network", "add", "easytier", "--help"]);
    assert_eq!(add.status.code(), Some(0), "the add help exits 0");
    let add = flat(&String::from_utf8_lossy(&add.stdout));
    let peer_help = cat.get("msg-network-add-peer-help");
    assert!(add.contains(&peer_help), "the help of --peer: {add}");
    let set = run(&["network", "set", "--help"]);
    assert_eq!(set.status.code(), Some(0), "the set help exits 0");
    let set = flat(&String::from_utf8_lossy(&set.stdout));
    for key in [
        "msg-network-set-name-help",
        "msg-network-set-secret-help",
        "msg-network-set-peer-help",
        "msg-network-set-address-help",
    ] {
        let help = cat.get(key);
        assert!(set.contains(&help), "{key}: {help}: {set}");
    }
}

/// The help of `network login` and the hint of a control-server change
/// come from the catalog. An unsupported locale shows them in English.
///
/// The long help of `login` under `fi_FI` shows the summary and the
/// help of `--auth-key-stdin` and `--timeout`. `set --control-server`
/// exits 2 with the catalog hint. The hint keeps the command words in
/// English.
///
/// Falsification: let `localize_network_help` in `main.rs` skip the
/// `login` row. The summary then comes from the doc comment, and the
/// help assertion goes RED.
#[test]
fn network_login_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run = |args: &[&str]| {
        lptr_cmd(tmp.path())
            .env("LANG", "fi_FI.UTF-8")
            .env("LC_ALL", "fi_FI.UTF-8")
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run")
    };
    let login = run(&["network", "login", "--help"]);
    assert_eq!(login.status.code(), Some(0), "the login help exits 0");
    let help = flat(&String::from_utf8_lossy(&login.stdout));
    for key in [
        "msg-network-login-help",
        "msg-network-login-key-help",
        "msg-network-login-timeout-help",
    ] {
        let text = flat(&cat.get(key));
        assert!(help.contains(&text), "{key}: {text}: {help}");
    }

    let set = run(&["network", "set", "t", "--control-server", "x"]);
    let stderr = flat(&String::from_utf8_lossy(&set.stderr));
    assert_eq!(set.status.code(), Some(2), "a usage error: {stderr}");
    let hint = flat(&cat.get("error-control-server-change"));
    assert!(stderr.contains(&hint), "the catalog hint: {stderr}");
    assert!(
        stderr.contains("`lptr network logout`"),
        "the command words stay English: {stderr}"
    );
}

/// The help of the agent rows comes from the catalog.
///
/// The help of `lptr` lists the summary of the group. The help of the
/// group lists the summary of each of the five commands. The help of
/// `agent add` holds the help of each typed flag and the example line.
/// The help of `agent list` holds the help of the Point and of `--json`.
///
/// Falsification: let `localize_help` in `main.rs` match the group name
/// `agents`. The summaries then come from the doc comments, and the
/// assertions go RED.
#[test]
fn agent_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run = |args: &[&str]| {
        let output = lptr_cmd(tmp.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run");
        assert_eq!(output.status.code(), Some(0), "{args:?}: the help exits 0");
        flat(&String::from_utf8_lossy(&output.stdout))
    };
    let top = run(&["--help"]);
    assert!(top.contains(&cat.get("msg-agent-help")), "{top}");
    let group = run(&["agent", "--help"]);
    for key in [
        "msg-agent-list-help",
        "msg-agent-show-help",
        "msg-agent-add-help",
        "msg-agent-set-help",
        "msg-agent-remove-help",
    ] {
        let about = flat(&cat.get(key));
        assert!(group.contains(&about), "{key}: {about}: {group}");
    }
    let add = run(&["agent", "add", "--help"]);
    for key in [
        "msg-agent-type-help",
        "msg-agent-name-help",
        "msg-agent-exec-help",
        "msg-agent-arg-help",
        "msg-agent-env-help",
        "msg-agent-network-help",
        "msg-agent-codex-home-help",
        "msg-agent-profile-help",
        "msg-agent-config-dir-help",
        "msg-agent-permission-mode-help",
        "msg-agent-agent-dir-help",
        "msg-agent-session-dir-help",
        "msg-agent-provider-help",
        "msg-agent-pi-model-help",
        "msg-agent-thinking-help",
        "msg-agent-config-file-help",
    ] {
        let help = flat(&cat.get(key));
        assert!(add.contains(&help), "{key}: {help}: {add}");
    }
    assert!(add.contains("Example: `lptr agent add codex-work"), "{add}");
    let list = run(&["agent", "list", "--help"]);
    for key in ["msg-agent-point-help", "msg-agent-json-help"] {
        let help = flat(&cat.get(key));
        assert!(list.contains(&help), "{key}: {help}: {list}");
    }
    let set = run(&["agent", "set", "--help"]);
    for key in ["msg-agent-no-args-help", "msg-agent-no-env-help"] {
        let help = flat(&cat.get(key));
        assert!(set.contains(&help), "{key}: {help}: {set}");
    }
}

/// The help of the Agent session rows and of `file agent` comes from the
/// catalog.
///
/// The help of the `agent` group lists the summary of the `session`
/// group. The help of that group lists the summary of each of the seven
/// commands. The help of each command holds the help of its own flags and
/// its example line. The help of `list` holds `--all` and `--watch`. The
/// help of `send` says that a prompt with a leading hyphen goes after
/// `--`. The session is a hidden value, so no option line names it. The
/// help of each command with a session holds the rule of its selector.
/// The rule of `attach` adds the native session ID. The help of `new`
/// and of `list` holds no selector rule. The help of `file agent` holds
/// its summary and its directory line. An unsupported locale gives the
/// same English text.
///
/// Falsification: let `localize_help` of `agent_session.rs` match the
/// action name `create`. The help of `new` then comes from the doc
/// comment, and the assertion goes RED.
#[test]
fn agent_session_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run_in = |locale: &str, args: &[&str]| {
        let output = lptr_cmd(tmp.path())
            .env("LANG", locale)
            .env("LC_ALL", locale)
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run");
        assert_eq!(output.status.code(), Some(0), "{args:?}: the help exits 0");
        flat(&String::from_utf8_lossy(&output.stdout))
    };
    let run = |args: &[&str]| run_in("C", args);
    let group = run(&["agent", "--help"]);
    let about = flat(&cat.get("msg-agent-session-help"));
    assert!(group.contains(&about), "{about}: {group}");
    let sessions = run(&["agent", "session", "--help"]);
    // (the action, its summary key, the keys of its own flags)
    let actions: [(&str, &str, &[&str]); 7] = [
        (
            "new",
            "msg-agent-session-new-help",
            &[
                "msg-agent-session-agent-help",
                "msg-agent-session-cwd-help",
                "msg-agent-session-branch-help",
                "msg-agent-session-name-help",
                "msg-agent-session-detached-help",
            ],
        ),
        (
            "attach",
            "msg-agent-session-attach-help",
            &[
                "msg-agent-session-agent-help",
                "msg-agent-session-detach-keys-help",
            ],
        ),
        (
            "list",
            "msg-agent-session-list-help",
            &[
                "msg-agent-session-list-agent-help",
                "msg-agent-session-all-help",
                "msg-terminal-list-watch-help",
                "msg-agent-json-help",
            ],
        ),
        (
            "show",
            "msg-agent-session-show-help",
            &["msg-agent-json-help"],
        ),
        (
            "send",
            "msg-agent-session-send-help",
            &["msg-agent-session-stdin-help"],
        ),
        ("interrupt", "msg-agent-session-interrupt-help", &[]),
        ("stop", "msg-agent-session-stop-help", &[]),
    ];
    for (action, summary, flags) in actions {
        let about = flat(&cat.get(summary));
        assert!(sessions.contains(&about), "{summary}: {about}: {sessions}");
        let help = run(&["agent", "session", action, "--help"]);
        assert!(help.contains(&about), "{action}: {about}: {help}");
        assert!(
            help.contains(&format!("Example: `lptr agent session {action} ")),
            "{action}: the example line: {help}"
        );
        for key in flags.iter().chain(&["msg-agent-network-help"]) {
            let line = flat(&cat.get(key));
            assert!(help.contains(&line), "{action}: {key}: {line}: {help}");
        }
        assert_eq!(
            run_in("fi_FI.UTF-8", &["agent", "session", action, "--help"]),
            help,
            "{action}: an unsupported locale shows the English help"
        );
    }
    // The values of `send` are hidden. Its help names the rule of a
    // prompt that starts with a hyphen.
    let send = run(&["agent", "session", "send", "--help"]);
    let prompt = flat(&cat.get("msg-agent-session-prompt-help"));
    assert!(prompt.contains("after '--'"), "{prompt}");
    assert!(send.contains(&prompt), "{prompt}: {send}");
    // The session is a hidden value too. The help of each command with
    // a session names the rule of its selector.
    let selector = flat(&cat.get("msg-agent-session-selector-help"));
    let attach_selector = flat(&cat.get("msg-agent-session-attach-selector-help"));
    assert!(selector.contains("'$' and its ID"), "{selector}");
    assert!(attach_selector.contains("'@' and a native session ID"));
    for (action, own, other) in [
        ("attach", &attach_selector, &selector),
        ("show", &selector, &attach_selector),
        ("send", &selector, &attach_selector),
        ("interrupt", &selector, &attach_selector),
        ("stop", &selector, &attach_selector),
    ] {
        let help = run(&["agent", "session", action, "--help"]);
        assert!(help.contains(own.as_str()), "{action}: {own}: {help}");
        assert!(!help.contains(other.as_str()), "{action}: {other}: {help}");
    }
    for action in ["new", "list"] {
        let help = run(&["agent", "session", action, "--help"]);
        assert!(!help.contains(&selector), "{action}: {help}");
        assert!(!help.contains(&attach_selector), "{action}: {help}");
    }
    let file_agent = run(&["file", "agent", "--help"]);
    for key in [
        "msg-file-agent-help",
        "msg-file-agent-directory-help",
        "msg-agent-session-agent-help",
        "msg-agent-session-branch-help",
        "msg-agent-session-name-help",
        "msg-agent-session-detached-help",
    ] {
        let line = flat(&cat.get(key));
        assert!(file_agent.contains(&line), "{key}: {line}: {file_agent}");
    }
}

/// The help of the `holder` group and of its two actions comes from the
/// catalog, also under an unsupported locale.
///
/// `holder --help` lists `restart` and `stop` with their catalog
/// summaries. It lists no hidden action: no `run` line and no `formats`
/// line. The help of each action holds its summary, the help of
/// `--force` and of `--dry-run`, and one example line. `--dry-run` with
/// `--force` is a usage error with exit code 2 on both actions.
///
/// Falsification: let `localize_help` in `main.rs` skip the `holder`
/// group. The summaries then come from the doc comments, and the
/// assertions go RED.
#[test]
fn holder_help_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::english();
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let run = |args: &[&str]| {
        lptr_cmd(tmp.path())
            .env("LANG", "fi_FI.UTF-8")
            .env("LC_ALL", "fi_FI.UTF-8")
            .args(args)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run")
    };
    let group = run(&["holder", "--help"]);
    assert_eq!(group.status.code(), Some(0), "the group help exits 0");
    let text = String::from_utf8_lossy(&group.stdout).into_owned();
    let help = flat(&text);
    for key in [
        "msg-holder-help",
        "msg-holder-restart-help",
        "msg-holder-stop-help",
    ] {
        let about = flat(&cat.get(key));
        assert!(help.contains(&about), "{key}: {about}: {help}");
    }
    let actions: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' ') && !line.starts_with('-'))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        actions,
        ["restart", "stop", "help"],
        "the group lists the two actions and no hidden one: {text}"
    );
    assert_eq!(help.matches("Example:").count(), 1, "one example: {help}");

    for (action, keys) in [
        (
            "restart",
            [
                "msg-holder-restart-help",
                "msg-holder-restart-force-help",
                "msg-holder-restart-dry-run-help",
            ],
        ),
        (
            "stop",
            [
                "msg-holder-stop-help",
                "msg-holder-stop-force-help",
                "msg-holder-stop-dry-run-help",
            ],
        ),
    ] {
        let output = run(&["holder", action, "--help"]);
        assert_eq!(output.status.code(), Some(0), "{action}: the help exits 0");
        let help = flat(&String::from_utf8_lossy(&output.stdout));
        for key in keys {
            let text = flat(&cat.get(key));
            assert!(help.contains(&text), "{action}: {key}: {text}: {help}");
        }
        assert_eq!(
            help.matches("Example: `lptr holder").count(),
            1,
            "{action}: one example line: {help}"
        );
        assert!(
            help.contains("[<point>]") && help.contains("--network <name>"),
            "{action}: the optional Point and the network flag: {help}"
        );

        let both = run(&["holder", action, "--dry-run", "--force"]);
        assert_eq!(
            both.status.code(),
            Some(2),
            "{action}: --dry-run with --force is a usage error"
        );
    }
}

/// The long help of `network add tailcat` comes from the catalog of the
/// language.
///
/// Under German, the help holds the summary of the German catalog and
/// the German example line. It holds no English example line. The
/// summary waits for its translation, so the German catalog gives the
/// English text for it.
///
/// Falsification: let `localize_network_help` in `main.rs` set only the
/// summary of `add tailcat`. The long help then keeps the doc comment
/// with its English example line, and the test goes RED.
#[test]
fn the_long_help_of_add_tailcat_comes_from_the_catalog() {
    let tmp = TempDir::new().expect("a data directory");
    let cat = lptr::i18n::Catalog::load(&["de".parse().expect("a tag")]);
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let output = lptr_cmd(tmp.path())
        .env("LANG", "de_DE.UTF-8")
        .env("LC_ALL", "de_DE.UTF-8")
        .args(["network", "add", "tailcat", "--help"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the help must run");
    assert_eq!(output.status.code(), Some(0), "the help exits 0");
    let help = flat(&String::from_utf8_lossy(&output.stdout));
    let example = cat.service_help_example("`lptr network add tailcat --name home`");
    assert!(
        example.starts_with("Beispiel:"),
        "the German example line: {example}"
    );
    assert!(help.contains(&flat(&example)), "{example}: {help}");
    let about = cat.get("msg-network-add-tailcat-help");
    assert!(help.contains(&flat(&about)), "{about}: {help}");
    assert!(
        !help.contains("Example:"),
        "no English example line: {help}"
    );
}

/// `lptr completions bash` prints a bash script and exits 0.
///
/// Falsification: let the command print nothing in `main.rs`. The script
/// assertion goes RED.
#[test]
fn completions_bash_prints_a_script() {
    let tmp = TempDir::new().expect("a data directory");
    let output = lptr_cmd(tmp.path())
        .args(["completions", "bash"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the completions command must run");
    assert_eq!(output.status.code(), Some(0), "the command exits 0");
    let script = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(
        script.contains("complete -F _lptr"),
        "the bash script registers its function: {script}"
    );
}

/// The three shells of `lptr completions`.
const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

/// The visible tree of the parser, as the built program shows it.
///
/// clap renders each `--help` output from the parser of `main.rs`. A new
/// command or option of the parser thus enters the tree with no edit of
/// a list.
struct ParserTree {
    /// Each visible command path below the top command.
    commands: Vec<Vec<String>>,
    /// Each long option with the path of its command. The empty path is
    /// the top command.
    options: Vec<(Vec<String>, String)>,
}

impl ParserTree {
    /// Whether `long` is a long option of some visible command.
    fn has_option(&self, long: &str) -> bool {
        self.options.iter().any(|(_, option)| option == long)
    }
}

/// A data directory path that does not exist and that no process can
/// make: its parent is a plain file.
fn unmakeable_data_dir(tmp: &TempDir) -> std::path::PathBuf {
    let file = tmp.path().join("file");
    std::fs::write(&file, b"").expect("a plain file");
    file.join("data")
}

/// Require that the data directory of `unmakeable_data_dir` is still
/// absent and that its parent is still a plain file.
fn assert_untouched(data_dir: &std::path::Path) {
    assert!(!data_dir.exists(), "no data directory: {data_dir:?}");
    let parent = data_dir.parent().expect("a parent");
    assert!(parent.is_file(), "the parent stays a file: {parent:?}");
}

/// Run `lptr <args>`, require exit 0 and an empty stderr, and return the
/// stdout.
fn stdout_of(data_dir: &std::path::Path, args: &[&str]) -> String {
    let output = lptr_cmd(data_dir)
        .args(args)
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command must run");
    assert_eq!(output.status.code(), Some(0), "{args:?}: exit 0");
    assert!(
        output.stderr.is_empty(),
        "{args:?}: no stderr, so no notice of another build: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8")
}

/// Read the command names and the long options of one `--help` output.
///
/// A command row of the `Commands:` section has an indent of two. An
/// option row has an indent of two or six and starts with `-`. The names
/// of a row end at the first gap of two spaces, where the help starts.
fn parse_help(help: &str) -> (Vec<String>, Vec<String>) {
    let mut commands = Vec::new();
    let mut options = Vec::new();
    let mut in_commands = false;
    for line in help.lines() {
        if line.trim().is_empty() {
            in_commands = false;
            continue;
        }
        if !line.starts_with(' ') {
            in_commands = line == "Commands:";
            continue;
        }
        let text = line.trim_start();
        let indent = line.len() - text.len();
        let names = text.split("  ").next().unwrap_or_default();
        if in_commands && indent == 2 {
            if let Some(name) = names.split_whitespace().next() {
                commands.push(name.to_owned());
            }
        } else if (indent == 2 || indent == 6) && text.starts_with('-') {
            for token in names.split_whitespace() {
                if let Some(long) = token.strip_prefix("--") {
                    let long = long.split(['<', '=', '[', ',']).next().unwrap_or_default();
                    if !long.is_empty() {
                        options.push(long.to_owned());
                    }
                }
            }
        }
    }
    (commands, options)
}

/// Walk the visible parser through `lptr <path> --help` at each depth.
///
/// The `help` command of clap repeats the tree below it, so the walk
/// lists it and does not enter it.
fn walk_parser(data_dir: &std::path::Path) -> ParserTree {
    let mut tree = ParserTree {
        commands: Vec::new(),
        options: Vec::new(),
    };
    let mut queue: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(path) = queue.pop() {
        let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
        args.push("--help");
        let (commands, options) = parse_help(&stdout_of(data_dir, &args));
        for option in options {
            tree.options.push((path.clone(), option));
        }
        for command in commands {
            let mut child = path.clone();
            child.push(command);
            if child.last().map(String::as_str) != Some("help") {
                queue.push(child.clone());
            }
            tree.commands.push(child);
        }
    }
    assert!(
        tree.commands.iter().any(|path| path.len() == 3),
        "the walk reaches the third level: {:?}",
        tree.commands
    );
    assert!(tree.has_option("help"), "the walk reads the options");
    tree
}

/// Whether `text` holds `word` with no name character on either side.
fn has_word(text: &str, word: &str) -> bool {
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(name_char) && !after.is_some_and(name_char)
    })
}

/// The separator of two command names in a name of the bash script and
/// of the zsh script.
const SEPARATOR: &str = "__subcmd__";

/// The case name of `path` in the bash script, such as
/// `lptr__subcmd__network__subcmd__add`.
fn bash_case(path: &[String]) -> String {
    let mut name = String::from("lptr");
    for part in path {
        name.push_str(SEPARATOR);
        name.push_str(&part.replace('-', SEPARATOR));
    }
    name
}

/// The function name of `path` in the zsh script, such as
/// `_lptr__subcmd__network__subcmd__add_commands`.
fn zsh_function(path: &[String]) -> String {
    let mut name = String::from("_lptr");
    for part in path {
        name.push_str(SEPARATOR);
        name.push_str(part);
    }
    name.push_str("_commands");
    name
}

/// Whether the fish script offers the last name of `path` below its
/// parent. A row holds the condition of the parent and `-a "<name>"`.
fn fish_offers(script: &str, path: &[String]) -> bool {
    let (name, parent) = path.split_last().expect("a command path");
    let condition = match parent {
        [] => "-n \"__fish_lptr_needs_command\"".to_owned(),
        [group] => format!("-n \"__fish_lptr_using_subcommand {group};"),
        [group, action] => format!(
            "-n \"__fish_lptr_using_subcommand {group}; and __fish_seen_subcommand_from {action}\""
        ),
        _ => panic!("fish nests three levels at most: {path:?}"),
    };
    let offer = format!("-a \"{name}\"");
    script
        .lines()
        .any(|line| line.contains(&condition) && line.contains(&offer))
}

/// Whether the script of `shell` offers the command of `path`.
fn script_offers(shell: &str, script: &str, path: &[String]) -> bool {
    match shell {
        "bash" => has_word(script, &bash_case(path)),
        "zsh" => has_word(script, &zsh_function(path)),
        _ => fish_offers(script, path),
    }
}

/// The word list of `opts` for `path` in the bash script.
fn bash_opts<'a>(script: &'a str, path: &[String]) -> &'a str {
    let label = format!("\n        {})\n            opts=\"", bash_case(path));
    let start = script
        .find(&label)
        .unwrap_or_else(|| panic!("bash: no case for {path:?}"))
        + label.len();
    let end = script[start..].find('"').expect("the end of opts") + start;
    &script[start..end]
}

/// Whether the script of `shell` holds the long option `long`.
fn script_has_option(shell: &str, script: &str, long: &str) -> bool {
    match shell {
        "fish" => has_word(script, &format!("-l {long}")),
        _ => has_word(script, &format!("--{long}")),
    }
}

/// The long options that the script of `shell` holds.
///
/// The fish script also holds shell code, such as `set -l cmd`. Only its
/// `complete` rows name options.
fn script_options(shell: &str, script: &str) -> Vec<String> {
    let mark = if shell == "fish" { " -l " } else { "--" };
    let script: String = if shell == "fish" {
        script
            .lines()
            .filter(|line| line.starts_with("complete -c lptr "))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        script.to_owned()
    };
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '-';
    script
        .match_indices(mark)
        .filter(|(at, _)| {
            let before = script[..*at].chars().next_back();
            shell == "fish" || !before.is_some_and(|c| name_char(c) || c == '_')
        })
        .map(|(at, _)| {
            script[at + mark.len()..]
                .chars()
                .take_while(|c| name_char(*c))
                .collect::<String>()
        })
        .filter(|long| long.starts_with(|c: char| c.is_ascii_lowercase()))
        .collect()
}

/// The command names of one form in a script, such as each
/// `lptr__subcmd__network` of the bash script. A name below a `help`
/// command of clap is left out: that tree repeats the parser.
fn script_command_names(script: &str, prefix: &str, suffix: &str) -> Vec<String> {
    script
        .match_indices(prefix)
        .map(|(at, _)| {
            script[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
        })
        .filter(|name| name.ends_with(suffix))
        .filter(|name| {
            let help = format!("{SEPARATOR}help");
            !name.contains(&format!("{help}{SEPARATOR}"))
                && !name.ends_with(&format!("{help}_commands"))
        })
        .collect()
}

/// Each script holds each visible command, subcommand, and long option of
/// the parser. No script asks for a Point name or a network name. The run
/// has no Service, and its data directory cannot exist.
///
/// Falsification: let the filter in `commands/completions.rs` drop one
/// visible subcommand. The script assertion of that path goes RED.
#[test]
fn each_visible_command_is_in_each_script() {
    let tmp = TempDir::new().expect("a temporary folder");
    let data_dir = unmakeable_data_dir(&tmp);
    let tree = walk_parser(&data_dir);
    for shell in SHELLS {
        let script = stdout_of(&data_dir, &["completions", shell]);
        assert!(!script.is_empty(), "{shell}: a script");
        for path in &tree.commands {
            assert!(
                script_offers(shell, &script, path),
                "{shell}: the command {path:?}"
            );
            assert!(
                has_word(&script, path.last().expect("a name")),
                "{shell}: the name of {path:?}"
            );
        }
        for (path, long) in &tree.options {
            // `clap_complete` writes no fish option row below the second
            // level (`src/aot/shells/fish.rs`, the early return of three
            // parent names). Tab in fish then offers no option there.
            if shell == "fish" && path.len() > 2 {
                continue;
            }
            assert!(
                script_has_option(shell, &script, long),
                "{shell}: the option --{long} of {path:?}"
            );
            if shell == "bash" {
                assert!(
                    has_word(bash_opts(&script, path), &format!("--{long}")),
                    "bash: the option --{long} in the case of {path:?}"
                );
            }
        }
        // A live name comes only from a call of the program at Tab time.
        // The call is a command substitution: `$(lptr ...)`, or
        // `"(lptr ...)"` in a fish list. A help text can name the program.
        let call = if shell == "fish" { "\"(lptr" } else { "$(lptr" };
        assert!(!script.contains(call), "{shell}: no call {call:?}");
    }
    assert_untouched(&data_dir);
}

/// No script holds a hidden command or a hidden option.
///
/// The case names three hidden commands: `holder run`, `holder formats`,
/// and `man`. Each command name and each long option of a script must
/// also be in the visible tree. That check finds each other hidden item
/// with no list. In the bash script, each option of the case of a path
/// must be an option of that path.
///
/// Falsification: let the filter in `commands/completions.rs` keep the
/// hidden subcommands. The assertion of `holder run` goes RED. Let it
/// keep the hidden arguments. The option assertion goes RED.
#[test]
fn no_hidden_command_is_in_a_script() {
    let tmp = TempDir::new().expect("a temporary folder");
    let data_dir = unmakeable_data_dir(&tmp);
    let tree = walk_parser(&data_dir);
    let hidden: [&[&str]; 3] = [&["holder", "run"], &["holder", "formats"], &["man"]];
    for shell in SHELLS {
        let script = stdout_of(&data_dir, &["completions", shell]);
        for path in hidden {
            let path: Vec<String> = path.iter().map(|part| (*part).to_owned()).collect();
            assert!(
                !script_offers(shell, &script, &path),
                "{shell}: the hidden command {path:?}"
            );
        }
        for long in script_options(shell, &script) {
            assert!(
                tree.has_option(&long),
                "{shell}: the option --{long} is not visible"
            );
        }
        if shell == "bash" {
            // An option can be visible on one command and hidden on
            // another. The case of each path holds the options of that
            // path only.
            let mut paths = tree.commands.clone();
            paths.push(Vec::new());
            for path in paths
                .iter()
                .filter(|path| path.last().map(String::as_str) != Some("help"))
            {
                for word in bash_opts(&script, path).split_whitespace() {
                    let Some(long) = word.strip_prefix("--") else {
                        continue;
                    };
                    assert!(
                        tree.options
                            .iter()
                            .any(|(at, option)| at == path && option == long),
                        "bash: the option --{long} of {path:?} is not visible"
                    );
                }
            }
        }
        let (names, visible): (Vec<String>, Vec<String>) = match shell {
            "bash" => (
                script_command_names(&script, "lptr__subcmd__", ""),
                tree.commands.iter().map(|path| bash_case(path)).collect(),
            ),
            "zsh" => (
                script_command_names(&script, "_lptr__subcmd__", "_commands"),
                tree.commands
                    .iter()
                    .map(|path| zsh_function(path))
                    .collect(),
            ),
            _ => continue,
        };
        for name in names {
            assert!(
                visible.contains(&name),
                "{shell}: the command {name} is not visible"
            );
        }
    }
    assert_untouched(&data_dir);
}

/// Another shell name is a usage error of the parser, with exit 2 and
/// no script.
///
/// Falsification: take `clap_complete::Shell` as the type of the shell
/// argument in `main.rs`. The parser then lists five shells, and the
/// list assertion goes RED.
#[test]
fn an_unknown_shell_is_a_usage_error() {
    let tmp = TempDir::new().expect("a temporary folder");
    let data_dir = unmakeable_data_dir(&tmp);
    let output = lptr_cmd(&data_dir)
        .args(["completions", "tcsh"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command must run");
    assert_eq!(output.status.code(), Some(2), "a usage error exits 2");
    assert!(output.stdout.is_empty(), "no script");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8");
    assert!(
        stderr.starts_with("error: invalid value 'tcsh' for '<SHELL>'"),
        "the form of the parser: {stderr}"
    );
    assert!(
        stderr.contains("[possible values: bash, zsh, fish]"),
        "the three shells: {stderr}"
    );
    assert_untouched(&data_dir);
}

/// `lptr man` prints the page in the roff form. The page lists each
/// visible command group and no hidden one.
///
/// Falsification: drop `hide = true` from `Man` in `main.rs`. The page
/// then lists `man`, and the hidden assertion goes RED.
#[test]
fn the_manual_page_lists_each_command_group() {
    let tmp = TempDir::new().expect("a temporary folder");
    let data_dir = unmakeable_data_dir(&tmp);
    let tree = walk_parser(&data_dir);
    let page = stdout_of(&data_dir, &["man"]);
    assert!(
        page.starts_with(".ie") || page.starts_with(".TH"),
        "roff: {page}"
    );
    assert!(page.contains(".TH lptr 1"), "the title line: {page}");
    let plain = page.replace("\\-", "-");
    let mut listed: Vec<String> = plain
        .lines()
        .filter_map(|line| line.strip_prefix("lptr-")?.strip_suffix("(1)"))
        .map(str::to_owned)
        .collect();
    let mut groups: Vec<String> = tree
        .commands
        .iter()
        .filter(|path| path.len() == 1)
        .map(|path| path[0].clone())
        .collect();
    listed.sort();
    groups.sort();
    assert_eq!(listed, groups, "the page lists each group and no other");
    assert!(
        !listed.iter().any(|name| name == "man"),
        "the hidden command man: {page}"
    );
    assert_untouched(&data_dir);
}
