//! Command-line cases of the Agent registry on the own Point.
//!
//! Each case starts `lptr service run` on a fresh data folder with the
//! fake agents of `common::agents` alone on its `PATH` and a fresh home.
//! No real agent of the host answers a probe. Every command reads an
//! empty CLI config folder with no `LPTR_POINT`, so it runs on the own
//! Point. A case of a usage error runs against a socket that counts each
//! connection, so it shows that no request leaves the command line.

mod common;

use common::ServiceProcess;
use common::agents::{
    FakeAgents, RecordingSocket, registry, registry_bytes, registry_ids, registry_mode,
    registry_temp_files,
};
use std::path::Path;
use std::process::Output;

/// One Point under test: the Service, its data folder, its fakes, and
/// the empty CLI config folder of its commands.
struct Point {
    /// The Service. It stops at the drop.
    _service: ServiceProcess,
    /// The data folder.
    data: tempfile::TempDir,
    /// The fake agents on the `PATH` of the Service.
    fakes: FakeAgents,
    /// The empty CLI config folder.
    config: tempfile::TempDir,
}

impl Point {
    /// Start a Service with the fakes of the four agent names.
    fn start() -> Self {
        Self::start_with(FakeAgents::with_all())
    }

    /// Start a Service with the fakes of `fakes` alone on its `PATH`.
    fn start_with(fakes: FakeAgents) -> Self {
        let data = tempfile::TempDir::new().expect("the data folder");
        Self::start_in(data, fakes)
    }

    /// Start a Service on a prepared data folder.
    fn start_in(data: tempfile::TempDir, fakes: FakeAgents) -> Self {
        let path = fakes.bin().display().to_string();
        let home = fakes.home().display().to_string();
        let service = ServiceProcess::builder(data.path())
            .env("PATH", &path)
            .env("HOME", &home)
            .without_local_discovery()
            .start();
        Self {
            _service: service,
            data,
            fakes,
            config: tempfile::TempDir::new().expect("the config folder"),
        }
    }

    /// Run one `lptr agent` command.
    fn agent(&self, args: &[&str]) -> Output {
        agent_in(self.data.path(), self.config.path(), args)
    }

    /// The data folder.
    fn dir(&self) -> &Path {
        self.data.path()
    }
}

/// Run one `lptr agent` command against a data folder with an empty
/// config and no `LPTR_POINT`.
fn agent_in(data: &Path, config: &Path, args: &[&str]) -> Output {
    common::lptr_cmd(data)
        .env("LPTR_CONFIG_DIR", config)
        .env_remove("LPTR_POINT")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env_remove("COLUMNS")
        .arg("agent")
        .args(args)
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("the command runs")
}

/// The standard output and the error output of a command as text.
fn texts(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The value of one `<label>:  <value>` line of `agent show`.
fn shown(stdout: &str, label: &str) -> Option<String> {
    let prefix = format!("{label}:  ");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_string))
}

/// The cells of the rows of `agent list`, split at the column gaps.
fn rows(stdout: &str) -> Vec<Vec<String>> {
    stdout
        .lines()
        .map(|line| {
            line.split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .map(str::to_string)
                .collect()
        })
        .collect()
}

/// The usage-error cases: a data folder with a counting socket and an
/// empty config.
struct NoService {
    /// The data folder.
    data: tempfile::TempDir,
    /// The counting socket at the place of the IPC socket.
    socket: RecordingSocket,
    /// The empty CLI config folder.
    config: tempfile::TempDir,
}

impl NoService {
    /// A data folder whose socket counts every connection.
    fn new() -> Self {
        let data = tempfile::TempDir::new().expect("the data folder");
        let socket = RecordingSocket::listen(data.path());
        Self {
            data,
            socket,
            config: tempfile::TempDir::new().expect("the config folder"),
        }
    }

    /// Run one command and check the usage error: code 2, the clap
    /// error line, no connection, and no registry file. The answer is the
    /// error output.
    fn refuse(&self, args: &[&str]) -> String {
        let output = agent_in(self.data.path(), self.config.path(), args);
        let (_, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        // The clap form of a usage error: one error line and the help
        // hint.
        assert!(
            stderr.starts_with("error: "),
            "{args:?}: the usage line: {stderr}"
        );
        assert!(
            stderr.contains("For more information, try '--help'."),
            "{args:?}: the help hint: {stderr}"
        );
        assert_eq!(self.socket.connections(), 0, "{args:?} sends no request");
        assert!(
            registry_bytes(self.data.path()).is_none(),
            "{args:?}: no registry file exists"
        );
        stderr
    }
}

/// An ID outside the ID rule is a usage error before any IPC call.
///
/// `Codex` holds an uppercase letter, and `-a` starts with a hyphen. Each
/// command exits 2 with the usage line, connects to no socket, and
/// writes no file.
///
/// Falsification: drop the ID check of `point_and_id`. The command then
/// connects to the socket, and the count goes RED.
#[test]
fn an_id_outside_the_form_is_a_usage_error() {
    let point = NoService::new();
    let stderr = point.refuse(&["add", "Codex", "--type", "codex", "--name", "x"]);
    assert!(
        stderr.contains("the Agent ID \"Codex\" is invalid"),
        "{stderr}"
    );
    point.refuse(&["add", "-a", "--type", "codex", "--name", "x"]);
    let stderr = point.refuse(&["add", "a-", "--type", "codex", "--name", "x"]);
    assert!(
        stderr.contains("the Agent ID \"a-\" is invalid"),
        "{stderr}"
    );
    point.refuse(&["show", "a_b"]);
    point.refuse(&["remove", "a..b"]);
}

/// An unknown `--type` word is a usage error before any IPC call.
#[test]
fn an_unknown_type_word_is_a_usage_error() {
    let point = NoService::new();
    let stderr = point.refuse(&["add", "ok", "--type", "gemini", "--name", "x"]);
    assert!(stderr.contains("'gemini'"), "{stderr}");
    assert!(
        stderr.contains("codex, claude, pi, opencode, custom"),
        "the line names the five words: {stderr}"
    );
}

/// A custom Agent without `--exec` is a usage error.
#[test]
fn a_custom_type_without_exec_is_a_usage_error() {
    let point = NoService::new();
    let stderr = point.refuse(&["add", "my-1", "--type", "custom", "--name", "Mine"]);
    assert!(
        stderr.contains("a custom Agent needs --exec <path>"),
        "{stderr}"
    );
}

/// A relative `--exec` is a usage error.
#[test]
fn a_relative_exec_is_a_usage_error() {
    let point = NoService::new();
    let stderr = point.refuse(&[
        "add",
        "my-1",
        "--type",
        "custom",
        "--name",
        "Mine",
        "--exec",
        "bin/agent",
    ]);
    assert!(
        stderr.contains("the --exec path \"bin/agent\" is not absolute"),
        "{stderr}"
    );
}

/// A field of another type on `add` names the type and its fields.
///
/// Falsification: let `check_fields` take a field of every type. The
/// command then connects to the socket, and the count goes RED.
#[test]
fn a_field_of_another_type_on_add_names_the_fields() {
    let point = NoService::new();
    let stderr = point.refuse(&[
        "add",
        "c-1",
        "--type",
        "codex",
        "--name",
        "C",
        "--config-dir",
        "/x",
    ]);
    assert!(
        stderr.contains(
            "the type codex takes no --config-dir; its fields are: --codex-home, --profile"
        ),
        "{stderr}"
    );
    let stderr = point.refuse(&[
        "add",
        "cl-1",
        "--type",
        "claude",
        "--name",
        "C",
        "--permission-mode",
        "bypassPermissions",
    ]);
    assert!(
        stderr.contains("use one of: default, acceptEdits, plan, auto, dontAsk"),
        "{stderr}"
    );
}

/// One Agent of each type is added, listed, and shown.
///
/// Each add prints `added "<id>" (<type>, available)`. The list holds
/// five rows in add order with the fake versions; the custom row reads
/// `-`. Each show prints the type, the name, and each typed field of its
/// type. It prints the arguments on one line and the environment key
/// without its value. The created time and the probed path with the
/// version follow. The
/// file holds `v: 1` and the five entries, with mode 0600.
///
/// Falsification: let the probe take the configured path of a custom
/// entry as missing. The custom row then reads `unavailable`, and the
/// test goes RED.
#[test]
fn add_of_each_type_lists_and_shows_its_fields() {
    let point = Point::start();
    let homes = tempfile::TempDir::new().expect("the folders");
    let dir = |name: &str| homes.path().join(name).display().to_string();
    let custom = homes.path().join("mine");
    point.fakes.write_at(&custom, "mine");
    let custom = custom.display().to_string();
    let codex_home = dir("codex-home");
    let claude_dir = dir("claude");
    let pi_agent = dir("pi-agent");
    let pi_sessions = dir("pi-sessions");
    let oc_file = dir("opencode.json");
    let adds: [(&str, &str, Vec<&str>); 5] = [
        (
            "codex-work",
            "codex",
            vec![
                "--name",
                "Codex (work)",
                "--codex-home",
                &codex_home,
                "--profile",
                "work",
                "--arg",
                "--model",
                "--arg",
                "gpt-5",
                "--env",
                "OPENAI_BASE_URL=https://example.invalid/v1",
            ],
        ),
        (
            "claude-1",
            "claude",
            vec![
                "--name",
                "Claude",
                "--config-dir",
                &claude_dir,
                "--permission-mode",
                "plan",
            ],
        ),
        (
            "pi-1",
            "pi",
            vec![
                "--name",
                "Pi",
                "--agent-dir",
                &pi_agent,
                "--session-dir",
                &pi_sessions,
                "--provider",
                "anthropic",
                "--pi-model",
                "claude-sonnet",
                "--thinking",
                "high",
            ],
        ),
        (
            "oc-1",
            "opencode",
            vec!["--name", "OpenCode", "--config-file", &oc_file],
        ),
        (
            "my-1",
            "custom",
            vec!["--name", "Mine", "--exec", &custom, "--arg", "--serve"],
        ),
    ];
    for (id, agent_type, fields) in &adds {
        let mut args = vec!["add", id, "--type", agent_type];
        args.extend(fields.iter().copied());
        let output = point.agent(&args);
        let (stdout, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(0), "{id}: {stderr}");
        assert_eq!(
            stdout.trim_end(),
            format!("added \"{id}\" ({agent_type}, available)"),
            "the add line"
        );
    }

    let list = point.agent(&["list"]);
    let (stdout, stderr) = texts(&list);
    assert_eq!(list.status.code(), Some(0), "{stderr}");
    let table = rows(&stdout);
    assert_eq!(
        table[0],
        ["AGENT", "TYPE", "NAME", "AVAILABILITY", "VERSION"]
    );
    let expected = [
        [
            "codex-work",
            "codex",
            "Codex (work)",
            "available",
            "fake codex 1.0",
        ],
        [
            "claude-1",
            "claude",
            "Claude",
            "available",
            "fake claude 1.0",
        ],
        ["pi-1", "pi", "Pi", "available", "fake pi 1.0"],
        [
            "oc-1",
            "opencode",
            "OpenCode",
            "available",
            "fake opencode 1.0",
        ],
        ["my-1", "custom", "Mine", "available", "-"],
    ];
    assert_eq!(table.len(), 6, "{stdout}");
    for (row, want) in table[1..].iter().zip(expected) {
        assert_eq!(row, &want, "{stdout}");
    }

    let fields: [(&str, Vec<(&str, String)>); 5] = [
        (
            "codex-work",
            vec![
                ("Codex home", codex_home.clone()),
                ("Profile", "work".into()),
            ],
        ),
        (
            "claude-1",
            vec![
                ("Configuration folder", claude_dir.clone()),
                ("Permission mode", "plan".into()),
            ],
        ),
        (
            "pi-1",
            vec![
                ("Agent folder", pi_agent.clone()),
                ("Session folder", pi_sessions.clone()),
                ("Provider", "anthropic".into()),
                ("Model", "claude-sonnet".into()),
                ("Thinking", "high".into()),
            ],
        ),
        ("oc-1", vec![("Configuration file", oc_file.clone())]),
        ("my-1", Vec::new()),
    ];
    for ((id, agent_type, _), (_, typed)) in adds.iter().zip(&fields) {
        let show = point.agent(&["show", id]);
        let (stdout, stderr) = texts(&show);
        assert_eq!(show.status.code(), Some(0), "{id}: {stderr}");
        assert_eq!(shown(&stdout, "Agent ID").as_deref(), Some(*id), "{stdout}");
        assert_eq!(
            shown(&stdout, "Type").as_deref(),
            Some(*agent_type),
            "{stdout}"
        );
        let name = adds_name(&adds, id);
        assert_eq!(shown(&stdout, "Name").as_deref(), Some(name), "{stdout}");
        for (label, value) in typed {
            assert_eq!(
                shown(&stdout, label).as_ref(),
                Some(value),
                "{id}: {stdout}"
            );
        }
        let created = shown(&stdout, "Created").expect("the created line");
        assert!(
            created.ends_with(" UTC") && created.len() == 20,
            "{created}"
        );
        let availability = shown(&stdout, "Availability").expect("the availability line");
        let (path, version) = if *agent_type == "custom" {
            (custom.clone(), None)
        } else {
            (
                point.fakes.path_of(agent_type).display().to_string(),
                Some(format!("fake {agent_type} 1.0")),
            )
        };
        let want = match version {
            Some(version) => format!("available ({path}, {version})"),
            None => format!("available ({path})"),
        };
        assert_eq!(availability, want, "{id}");
        if *id == "codex-work" {
            assert_eq!(
                shown(&stdout, "Arguments").as_deref(),
                Some("--model gpt-5")
            );
            assert_eq!(
                shown(&stdout, "Environment").as_deref(),
                Some("OPENAI_BASE_URL")
            );
            assert!(
                !stdout.contains("example.invalid"),
                "no env value prints: {stdout}"
            );
            assert_eq!(shown(&stdout, "Executable").as_deref(), Some("-"));
        }
        if *id == "my-1" {
            assert_eq!(shown(&stdout, "Arguments").as_deref(), Some("--serve"));
            assert_eq!(shown(&stdout, "Executable").as_ref(), Some(&custom));
        }
    }

    let file = registry(point.dir()).expect("the registry exists");
    assert_eq!(file["v"], 1);
    let entries = file["agents"].as_array().expect("the entries");
    assert_eq!(
        registry_ids(point.dir()),
        ["codex-work", "claude-1", "pi-1", "oc-1", "my-1"]
    );
    let codex = &entries[0];
    assert_eq!(codex["type"], "codex");
    assert_eq!(codex["name"], "Codex (work)");
    assert_eq!(codex["fields"]["home"], codex_home.as_str());
    assert_eq!(codex["fields"]["profile"], "work");
    assert_eq!(codex["args"], serde_json::json!(["--model", "gpt-5"]));
    assert_eq!(
        codex["env"]["OPENAI_BASE_URL"],
        "https://example.invalid/v1"
    );
    assert!(codex["created"].as_u64().is_some_and(|created| created > 0));
    assert!(codex.get("exec").is_none(), "an unset exec is absent");
    assert_eq!(entries[1]["fields"]["permission_mode"], "plan");
    assert_eq!(entries[2]["fields"]["thinking"], "high");
    assert_eq!(entries[2]["fields"]["provider"], "anthropic");
    assert_eq!(entries[2]["fields"]["model"], "claude-sonnet");
    assert_eq!(entries[3]["fields"]["config_file"], oc_file.as_str());
    assert_eq!(entries[4]["exec"], custom.as_str());
    assert_eq!(registry_mode(point.dir()), Some(0o600));
    assert!(registry_temp_files(point.dir()).is_empty());
    let calls = point.fakes.calls();
    assert!(
        calls.iter().all(|call| call.ends_with(" --version")),
        "each probe passes the version flag only: {calls:?}"
    );
    assert!(
        !calls.iter().any(|call| call.starts_with("mine")),
        "the custom probe runs nothing: {calls:?}"
    );
}

/// The display name that one add of the case gave.
fn adds_name<'a>(adds: &'a [(&str, &str, Vec<&'a str>)], id: &str) -> &'a str {
    adds.iter()
        .find(|(add_id, _, _)| *add_id == id)
        .and_then(|(_, _, fields)| {
            let at = fields.iter().position(|field| *field == "--name")?;
            fields.get(at + 1).copied()
        })
        .unwrap_or_default()
}

/// A duplicate ID is refused, and the file stays byte for byte.
///
/// Falsification: let the registry replace an entry of the same ID.
/// The add then exits 0, and the test goes RED.
#[test]
fn a_duplicate_id_is_refused_and_the_file_stays() {
    let point = Point::start();
    let added = point.agent(&[
        "add",
        "codex-work",
        "--type",
        "codex",
        "--name",
        "Codex (work)",
    ]);
    assert_eq!(added.status.code(), Some(0), "{:?}", texts(&added));
    let before = registry_bytes(point.dir()).expect("the file");
    let again = point.agent(&["add", "codex-work", "--type", "claude", "--name", "Other"]);
    let (_, stderr) = texts(&again);
    assert_eq!(again.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("an Agent with the ID \"codex-work\" exists on this Point already"),
        "the duplicate_agent line: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    let list = point.agent(&["list"]);
    let (stdout, _) = texts(&list);
    let table = rows(&stdout);
    assert_eq!(table.len(), 2, "one row: {stdout}");
    assert_eq!(table[1][1], "codex");
}

/// A display name in use is refused without case; the own name passes.
#[test]
fn a_display_name_in_use_is_refused_without_case() {
    let point = Point::start();
    let added = point.agent(&[
        "add",
        "codex-work",
        "--type",
        "codex",
        "--name",
        "Codex (work)",
    ]);
    assert_eq!(added.status.code(), Some(0), "{:?}", texts(&added));
    let before = registry_bytes(point.dir()).expect("the file");
    let taken = point.agent(&["add", "other", "--type", "codex", "--name", "codex (WORK)"]);
    let (_, stderr) = texts(&taken);
    assert_eq!(taken.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("an Agent named \"codex (WORK)\" exists on this Point already"),
        "the duplicate_name line: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    let own = point.agent(&["set", "codex-work", "--name", "Codex (work)"]);
    let (stdout, stderr) = texts(&own);
    assert_eq!(own.status.code(), Some(0), "{stderr}");
    assert_eq!(stdout.trim_end(), "changed: name");
}

/// An absent executable adds, and `show` reads `unavailable` with
/// `not_found`. With the fake on the `PATH`, `show` reads `available`.
///
/// Falsification: cache the probe result of an entry. The second show
/// then still reads `unavailable`, and the test goes RED.
#[test]
fn an_absent_executable_adds_and_shows_unavailable() {
    let fakes = FakeAgents::new();
    fakes.write("codex");
    let point = Point::start_with(fakes);
    let added = point.agent(&["add", "claude-1", "--type", "claude", "--name", "Claude"]);
    let (stdout, stderr) = texts(&added);
    assert_eq!(added.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stdout.trim_end(),
        "added \"claude-1\" (claude, unavailable)"
    );
    let show = point.agent(&["show", "claude-1"]);
    let (stdout, _) = texts(&show);
    assert_eq!(
        shown(&stdout, "Availability").as_deref(),
        Some("unavailable (not_found)"),
        "{stdout}"
    );
    let path = point.fakes.write("claude").display().to_string();
    let show = point.agent(&["show", "claude-1"]);
    let (stdout, _) = texts(&show);
    assert_eq!(
        shown(&stdout, "Availability"),
        Some(format!("available ({path}, fake claude 1.0)")),
        "{stdout}"
    );
}

/// The `--env` pairs follow the key rule, and a key repeats once only.
///
/// `1BAD=x` and `A=1 --env A=2` exit 2 with the usage line. `A=x=y`
/// keeps the text after the first `=`, and `show` names the key `A`.
#[test]
fn env_keys_follow_the_form_and_repeat_once() {
    let point = NoService::new();
    let stderr = point.refuse(&[
        "add", "a-1", "--type", "codex", "--name", "A", "--env", "1BAD=x",
    ]);
    assert!(
        stderr.contains("\"1BAD=x\" is not in the form KEY=VALUE"),
        "{stderr}"
    );
    let stderr = point.refuse(&[
        "add", "a-1", "--type", "codex", "--name", "A", "--env", "A=1", "--env", "A=2",
    ]);
    assert!(
        stderr.contains("the environment key A is given twice"),
        "{stderr}"
    );
    drop(point);

    let point = Point::start();
    let added = point.agent(&[
        "add", "a-1", "--type", "codex", "--name", "A", "--env", "A=x=y", "--arg", "--b", "--arg",
        "a",
    ]);
    assert_eq!(added.status.code(), Some(0), "{:?}", texts(&added));
    let show = point.agent(&["show", "a-1"]);
    let (stdout, _) = texts(&show);
    assert_eq!(shown(&stdout, "Environment").as_deref(), Some("A"));
    assert_eq!(shown(&stdout, "Arguments").as_deref(), Some("--b a"));
    assert!(!stdout.contains("x=y"), "no env value prints: {stdout}");
    let file = registry(point.dir()).expect("the file");
    assert_eq!(file["agents"][0]["env"]["A"], "x=y");
}

/// The launch arguments keep their order, and the Service refuses 65 of
/// them with `invalid_params` and the detail `args`.
///
/// An entry over one frame body exits 2 before the IPC call. The Service
/// refuses the same body with `invalid_params` and the detail `size`.
///
/// Falsification: sort the arguments before the write. The file then
/// reads `--b -y a z`, and the test goes RED.
#[test]
fn args_keep_their_order() {
    let point = Point::start();
    let added = point.agent(&[
        "add", "a-1", "--type", "codex", "--name", "A", "--arg", "--b", "--arg", "a", "--arg", "z",
        "--arg", "-y",
    ]);
    assert_eq!(added.status.code(), Some(0), "{:?}", texts(&added));
    let show = point.agent(&["show", "a-1"]);
    let (stdout, _) = texts(&show);
    assert_eq!(shown(&stdout, "Arguments").as_deref(), Some("--b a z -y"));
    let file = registry(point.dir()).expect("the file");
    assert_eq!(
        file["agents"][0]["args"],
        serde_json::json!(["--b", "a", "z", "-y"])
    );

    let mut args = vec!["add", "b-1", "--type", "codex", "--name", "B"];
    for _ in 0..65 {
        args.extend(["--arg", "x"]);
    }
    let over = point.agent(&args);
    let (_, stderr) = texts(&over);
    assert_eq!(over.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("an Agent parameter breaks its rule: args"),
        "the invalid_params line names args: {stderr}"
    );
    assert_eq!(registry_ids(point.dir()), ["a-1"]);

    // The whole entry must fit one frame body. 64 arguments of 2 000
    // bytes pass each field bound and break the size rule.
    let long = "a".repeat(2_000);
    let mut args = vec!["add", "big-1", "--type", "codex", "--name", "Big"];
    for _ in 0..64 {
        args.extend(["--arg", long.as_str()]);
    }
    let before = registry_bytes(point.dir()).expect("the file");
    let large = point.agent(&args);
    let (_, stderr) = texts(&large);
    assert_eq!(large.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("the Agent entry does not fit one frame body"),
        "the usage line of the size rule: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    let error = common::agents::raw_agent_add(point.dir(), None, vec![long; 64]);
    assert_eq!(error.code, "invalid_params", "{error:?}");
    assert_eq!(error.args["detail"], "size", "{error:?}");
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// The exit codes of the agent commands.
///
/// The rows run in order on a registry with `codex-work` and the
/// planted entry `future-1` of an unknown type. The codes read 1, 1, 1,
/// 2, 2, 2, 2, 2, and 0. The eighth row is an entry over one frame
/// body. The rows of code 1 carry the lines of `duplicate_agent`,
/// `unknown_agent`, and `unknown_type`.
#[test]
fn exit_codes_of_the_agent_commands() {
    let data = tempfile::TempDir::new().expect("the data folder");
    let planted = r#"{ "v": 1, "agents": [
        { "id": "codex-work", "type": "codex", "name": "Codex (work)", "created": 1761955200 },
        { "id": "future-1", "type": "future", "name": "Future", "wheels": 4 } ] }"#;
    std::fs::write(data.path().join("agents.json"), planted).expect("the plant");
    let point = Point::start_in(data, FakeAgents::with_all());
    let long = "a".repeat(2_000);
    let mut big = vec!["add", "big-1", "--type", "codex", "--name", "Big"];
    for _ in 0..64 {
        big.extend(["--arg", long.as_str()]);
    }
    let cases: [(&[&str], i32, Option<&str>); 9] = [
        (
            &["add", "codex-work", "--type", "codex", "--name", "x"],
            1,
            Some("an Agent with the ID \"codex-work\" exists on this Point already"),
        ),
        (
            &["show", "nothing"],
            1,
            Some("no Agent has the ID \"nothing\"; the known IDs are: codex-work, future-1"),
        ),
        (
            &["set", "future-1", "--name", "x"],
            1,
            Some("the Agent type \"future\" is unknown to the Point"),
        ),
        (&["add", "Bad", "--type", "codex", "--name", "x"], 2, None),
        (&["add", "x", "--type", "nope", "--name", "x"], 2, None),
        (
            &["set", "codex-work"],
            2,
            Some("agent set needs at least one field"),
        ),
        (&["list", "--watch"], 2, None),
        (&big, 2, Some("the Agent entry does not fit one frame body")),
        (&["remove", "codex-work"], 0, None),
    ];
    for (args, code, line) in cases {
        let output = point.agent(args);
        let (_, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {stderr}");
        if let Some(line) = line {
            assert!(stderr.contains(line), "{args:?}: {stderr}");
        }
    }
    let file = registry(point.dir()).expect("the file");
    assert_eq!(registry_ids(point.dir()), ["future-1"]);
    assert_eq!(
        file["agents"][0]["wheels"], 4,
        "the unknown entry keeps its key"
    );
    let list = point.agent(&["list"]);
    let (stdout, _) = texts(&list);
    let table = rows(&stdout);
    assert_eq!(
        table[1],
        ["future-1", "future", "Future", "unsupported", "-"]
    );
}

/// The first entry of the registry file of a data folder.
fn first_entry(dir: &Path) -> serde_json::Value {
    registry(dir).expect("the file")["agents"][0].clone()
}

/// Run one command, check code 0 and its one output line.
fn ok_line(point: &Point, args: &[&str], line: &str) {
    let output = point.agent(args);
    let (stdout, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
    assert_eq!(stdout.trim_end(), line, "{args:?}");
}

/// Add the entry `codex-work` of the five-type case.
fn add_codex_work(point: &Point, home: &str) {
    ok_line(
        point,
        &[
            "add",
            "codex-work",
            "--type",
            "codex",
            "--name",
            "Codex (work)",
            "--codex-home",
            home,
            "--profile",
            "work",
            "--arg",
            "--model",
            "--arg",
            "gpt-5",
            "--env",
            "OPENAI_BASE_URL=https://example.invalid/v1",
        ],
        "added \"codex-work\" (codex, available)",
    );
}

/// `set` changes the named field and keeps every other field.
///
/// `--profile other` prints `changed: profile`. `show` then reads the new
/// profile, and the home, the name, the arguments, and the key stay. Then `--arg` replaces the list, `--no-args` empties it, `--env`
/// replaces the map, and `--no-env` empties it. An empty profile clears
/// the field, and `show` prints `-`. The new name reads back. After each
/// step the file entry equals the expected entry, the created time too.
///
/// Falsification: let `apply` extend the arguments in place of the
/// replace. The file then holds `--model gpt-5 --x`, and the test goes
/// RED.
#[test]
fn set_changes_one_field_and_keeps_the_others() {
    let point = Point::start();
    let home = point.fakes.home().join("codex").display().to_string();
    add_codex_work(&point, &home);
    let mut expected = first_entry(point.dir());

    ok_line(
        &point,
        &["set", "codex-work", "--profile", "other"],
        "changed: profile",
    );
    expected["fields"]["profile"] = "other".into();
    assert_eq!(first_entry(point.dir()), expected);
    let show = point.agent(&["show", "codex-work"]);
    let (stdout, _) = texts(&show);
    assert_eq!(shown(&stdout, "Profile").as_deref(), Some("other"));
    assert_eq!(shown(&stdout, "Codex home").as_ref(), Some(&home));
    assert_eq!(shown(&stdout, "Name").as_deref(), Some("Codex (work)"));
    assert_eq!(
        shown(&stdout, "Arguments").as_deref(),
        Some("--model gpt-5")
    );
    assert_eq!(
        shown(&stdout, "Environment").as_deref(),
        Some("OPENAI_BASE_URL")
    );

    let steps: [(&[&str], &str); 6] = [
        (&["set", "codex-work", "--arg", "--x"], "changed: args"),
        (&["set", "codex-work", "--no-args"], "changed: args"),
        (&["set", "codex-work", "--env", "B=2"], "changed: env"),
        (&["set", "codex-work", "--no-env"], "changed: env"),
        (&["set", "codex-work", "--profile", ""], "changed: profile"),
        (
            &["set", "codex-work", "--name", "Codex (home)"],
            "changed: name",
        ),
    ];
    for (index, (args, line)) in steps.into_iter().enumerate() {
        ok_line(&point, args, line);
        match index {
            0 => expected["args"] = serde_json::json!(["--x"]),
            1 => expected["args"] = serde_json::json!([]),
            2 => expected["env"] = serde_json::json!({ "B": "2" }),
            3 => expected["env"] = serde_json::json!({}),
            4 => {
                expected["fields"]
                    .as_object_mut()
                    .expect("the fields")
                    .remove("profile");
            }
            _ => expected["name"] = "Codex (home)".into(),
        }
        assert_eq!(first_entry(point.dir()), expected, "after {args:?}");
    }
    let show = point.agent(&["show", "codex-work"]);
    let (stdout, _) = texts(&show);
    assert_eq!(shown(&stdout, "Profile").as_deref(), Some("-"));
    assert_eq!(shown(&stdout, "Name").as_deref(), Some("Codex (home)"));
    assert_eq!(shown(&stdout, "Arguments").as_deref(), Some("-"));
    assert_eq!(shown(&stdout, "Environment").as_deref(), Some("-"));
    assert_eq!(shown(&stdout, "Codex home").as_ref(), Some(&home));
}

/// A registry with `codex-work` and the planted entry `future-1` of an
/// unknown type.
fn point_with_future() -> Point {
    let data = tempfile::TempDir::new().expect("the data folder");
    let planted = r#"{ "v": 1, "agents": [
        { "id": "codex-work", "type": "codex", "name": "Codex (work)", "created": 1761955200 },
        { "id": "future-1", "type": "future", "name": "Future", "wheels": 4 } ] }"#;
    std::fs::write(data.path().join("agents.json"), planted).expect("the plant");
    Point::start_in(data, FakeAgents::with_all())
}

/// `set` of a field of another type names the type and its fields.
///
/// `set codex-work --config-dir /x` exits 2 and names `codex`,
/// `--codex-home`, and `--profile`. `set future-1 --name x` exits 1 with
/// `unknown_type`. The file is unchanged after each step.
///
/// Falsification: let `check_fields` take a field of every type. The
/// first command then reaches the Service and exits 1, and the test goes
/// RED.
#[test]
fn set_of_a_field_of_another_type_names_the_fields() {
    let point = point_with_future();
    let before = registry_bytes(point.dir()).expect("the file");
    let foreign = point.agent(&["set", "codex-work", "--config-dir", "/x"]);
    let (_, stderr) = texts(&foreign);
    assert_eq!(foreign.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(
            "the type codex takes no --config-dir; its fields are: --codex-home, --profile"
        ),
        "{stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    let unknown = point.agent(&["set", "future-1", "--name", "x"]);
    let (_, stderr) = texts(&unknown);
    assert_eq!(unknown.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the Agent type \"future\" is unknown to the Point"),
        "the unknown_type line: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// A Pi provider without a model is a usage error on `add` and `set`.
///
/// `set pi-2 --provider anthropic` on an entry with no provider and no
/// model exits 2 and names `--pi-model`. So does `add pi-3 --type pi
/// --provider anthropic`. The file is unchanged after both. A set of
/// the provider with `--pi-model` then passes.
///
/// Falsification: let the command line skip its dependent-field check. The set then
/// reaches the Service and exits 1, and the test goes RED.
#[test]
fn a_pi_provider_without_a_model_is_a_usage_error() {
    let point = Point::start();
    ok_line(
        &point,
        &["add", "pi-2", "--type", "pi", "--name", "Pi 2"],
        "added \"pi-2\" (pi, available)",
    );
    let before = registry_bytes(point.dir()).expect("the file");
    let set = point.agent(&["set", "pi-2", "--provider", "anthropic"]);
    let (_, stderr) = texts(&set);
    assert_eq!(set.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("a Pi provider needs a model; give --pi-model <pattern>"),
        "{stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    let add = point.agent(&[
        "add",
        "pi-3",
        "--type",
        "pi",
        "--name",
        "Pi 3",
        "--provider",
        "anthropic",
    ]);
    let (_, stderr) = texts(&add);
    assert_eq!(add.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--pi-model"), "{stderr}");
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
    ok_line(
        &point,
        &[
            "set",
            "pi-2",
            "--provider",
            "anthropic",
            "--pi-model",
            "claude-sonnet",
        ],
        "changed: model, provider",
    );
}

/// `set` without a field is a usage error, and the file stays.
#[test]
fn set_without_a_field_is_a_usage_error() {
    let point = point_with_future();
    let before = registry_bytes(point.dir()).expect("the file");
    let none = point.agent(&["set", "codex-work"]);
    let (_, stderr) = texts(&none);
    assert_eq!(none.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("agent set needs at least one field to change"),
        "the no-field line: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// `set` takes no `--type` and no `--id`: both are immutable.
///
/// Each command exits 2 with the clap error of an unknown flag, and the
/// file stays byte for byte.
#[test]
fn set_refuses_type_and_id() {
    let point = point_with_future();
    let before = registry_bytes(point.dir()).expect("the file");
    for (flag, value) in [("--type", "claude"), ("--id", "other")] {
        let output = point.agent(&["set", "codex-work", flag, value]);
        let (_, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(2), "{flag}: {stderr}");
        assert!(
            stderr.contains(&format!("unexpected argument '{flag}' found")),
            "the clap unknown-flag error: {stderr}"
        );
    }
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// `remove` drops the entry, and `list` and the file follow.
///
/// Falsification: let the registry keep the entry on a removal. The list
/// then holds two rows, and the test goes RED.
#[test]
fn remove_drops_the_entry() {
    let point = Point::start();
    ok_line(
        &point,
        &[
            "add",
            "codex-work",
            "--type",
            "codex",
            "--name",
            "Codex (work)",
        ],
        "added \"codex-work\" (codex, available)",
    );
    ok_line(
        &point,
        &["add", "claude-1", "--type", "claude", "--name", "Claude"],
        "added \"claude-1\" (claude, available)",
    );
    ok_line(&point, &["remove", "codex-work"], "removed \"codex-work\"");
    let list = point.agent(&["list"]);
    let (stdout, _) = texts(&list);
    let table = rows(&stdout);
    assert_eq!(table.len(), 2, "{stdout}");
    assert_eq!(table[1][0], "claude-1");
    assert_eq!(registry_ids(point.dir()), ["claude-1"]);
}

/// `show`, `set`, and `remove` of an unknown ID exit 1 with
/// `unknown_agent`, and the line names the known IDs.
#[test]
fn an_unknown_id_lists_the_known_ids() {
    let point = Point::start();
    ok_line(
        &point,
        &["add", "claude-1", "--type", "claude", "--name", "Claude"],
        "added \"claude-1\" (claude, available)",
    );
    let before = registry_bytes(point.dir()).expect("the file");
    for args in [
        &["show", "nothing"][..],
        &["set", "nothing", "--name", "x"],
        &["remove", "nothing"],
    ] {
        let output = point.agent(args);
        let (_, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("no Agent has the ID \"nothing\"; the known IDs are: claude-1"),
            "{args:?}: the unknown_agent line: {stderr}"
        );
    }
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// A registry file that does not parse fails every command and stays.
///
/// `list`, `show`, `add`, `set`, and `remove` each exit 1 with the line
/// of `agent_registry_invalid`, the path, and a parse detail. No
/// temporary file stays, and the file is byte-equal.
///
/// Falsification: let `list` answer an empty list on a broken file. The
/// list then exits 0, and the test goes RED.
#[test]
fn a_broken_file_fails_every_command_and_stays() {
    let data = tempfile::TempDir::new().expect("the data folder");
    let broken = b"{ \"v\": 1, \"agents\": [ }";
    std::fs::write(data.path().join("agents.json"), broken).expect("the plant");
    let point = Point::start_in(data, FakeAgents::with_all());
    let path = point.dir().join("agents.json").display().to_string();
    for args in [
        &["list"][..],
        &["show", "x"],
        &["add", "x", "--type", "codex", "--name", "x"],
        &["set", "x", "--name", "y"],
        &["remove", "x"],
    ] {
        let output = point.agent(args);
        let (stdout, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?} prints no result: {stdout}");
        let line = stderr.lines().next().unwrap_or_default();
        assert!(
            line.contains("the Agent registry does not parse:"),
            "{args:?}: {stderr}"
        );
        assert!(line.contains(&path), "{args:?}: the path: {stderr}");
        assert!(
            line.contains("line 1 column"),
            "{args:?}: the detail: {stderr}"
        );
    }
    assert!(registry_temp_files(point.dir()).is_empty());
    assert_eq!(registry_bytes(point.dir()).expect("the file"), broken);
}

/// The JSON documents of `list` and `show` hold the fields of the table.
///
/// `list --json` holds `agents` with `id`, `type`, `name`, and the four
/// keys of `availability`. `show --json` holds the keys `id`, `type`,
/// `name`, `exec`, `fields`, `args`, `env`, `created`, and
/// `availability`. On the own Point `env` holds the value, and the
/// human form names the key only.
///
/// Falsification: drop the `exec` key from the show document. The key
/// list then differs, and the test goes RED.
#[test]
fn list_and_show_json_have_the_table_fields() {
    let point = Point::start();
    ok_line(
        &point,
        &[
            "add",
            "codex-work",
            "--type",
            "codex",
            "--name",
            "Codex (work)",
            "--profile",
            "work",
            "--arg",
            "--x",
            "--env",
            "TOKEN=secret-1",
        ],
        "added \"codex-work\" (codex, available)",
    );
    let list = point.agent(&["list", "--json"]);
    let document: serde_json::Value =
        serde_json::from_slice(&list.stdout).expect("one JSON document");
    let row = &document["agents"][0];
    let keys: Vec<&String> = row.as_object().expect("a row").keys().collect();
    assert_eq!(keys, ["availability", "id", "name", "type"]);
    assert_eq!(row["id"], "codex-work");
    assert_eq!(row["type"], "codex");
    assert_eq!(row["name"], "Codex (work)");
    let path = point.fakes.path_of("codex").display().to_string();
    assert_eq!(
        row["availability"],
        serde_json::json!({
            "state": "available",
            "path": path,
            "version": "fake codex 1.0",
            "cause": null,
        })
    );

    let show = point.agent(&["show", "codex-work", "--json"]);
    let document: serde_json::Value =
        serde_json::from_slice(&show.stdout).expect("one JSON document");
    let keys: Vec<&String> = document.as_object().expect("a document").keys().collect();
    assert_eq!(
        keys,
        [
            "args",
            "availability",
            "created",
            "env",
            "exec",
            "fields",
            "id",
            "name",
            "type"
        ]
    );
    assert_eq!(document["env"], serde_json::json!({ "TOKEN": "secret-1" }));
    assert_eq!(document["exec"], serde_json::Value::Null);
    assert_eq!(document["fields"], serde_json::json!({ "profile": "work" }));
    assert_eq!(document["args"], serde_json::json!(["--x"]));
    let created = document["created"].as_str().expect("the created text");
    assert!(created.ends_with(" UTC"), "{created}");
    let human = point.agent(&["show", "codex-work"]);
    let (stdout, _) = texts(&human);
    assert!(
        stdout.contains("TOKEN") && !stdout.contains("secret-1"),
        "{stdout}"
    );
}

/// The arguments of one entry at the size bound.
///
/// They are `full` values of 4 096 bytes and one of `last` bytes. Each
/// value follows `--arg`.
fn bound_args(full: usize, last: usize) -> Vec<String> {
    let mut args = Vec::new();
    for _ in 0..full {
        args.push("--arg".to_string());
        args.push("a".repeat(4_096));
    }
    if last > 0 {
        args.push("--arg".to_string());
        args.push("a".repeat(last));
    }
    args
}

/// `set` over the size rule is a usage error, and the file stays.
///
/// The entry `small` takes 15 arguments of 4 096 bytes. Each field bound
/// holds, but the `agent_info` answer would pass one frame body. The
/// command exits 2 with the usage line before the IPC call.
///
/// Falsification: drop the size check of the `set` command. The Service
/// then refuses with exit 1, and the test goes RED.
#[test]
fn set_over_the_size_rule_is_a_usage_error() {
    let point = Point::start();
    ok_line(
        &point,
        &["add", "small", "--type", "codex", "--name", "Small"],
        "added \"small\" (codex, available)",
    );
    let before = registry_bytes(point.dir()).expect("the file");
    let args = bound_args(15, 0);
    let mut command = vec!["set", "small"];
    command.extend(args.iter().map(String::as_str));
    let over = point.agent(&command);
    let (_, stderr) = texts(&over);
    assert_eq!(over.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("the Agent entry does not fit one frame body"),
        "the usage line of the size rule: {stderr}"
    );
    assert_eq!(registry_bytes(point.dir()).expect("the file"), before);
}

/// The command line and the Service agree at the size bound.
///
/// Take 14 arguments of 4 096 bytes. A last one of 3 576 bytes exits 2
/// before the IPC call. One of 3 575 bytes adds with exit 0. The command
/// line measures the entry with a created time of the width that the
/// Service writes.
///
/// Falsification: build the entry of the command line with a created
/// time of 0. The 3 576-byte entry then passes the command line, and the
/// Service refuses it with exit 1.
#[test]
fn the_command_line_and_the_service_agree_at_the_size_bound() {
    let point = Point::start();
    let over_args = bound_args(14, 3_576);
    let mut over = vec!["add", "edge-1", "--type", "codex", "--name", "Edge"];
    over.extend(over_args.iter().map(String::as_str));
    let refused = point.agent(&over);
    let (_, stderr) = texts(&refused);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("the Agent entry does not fit one frame body"),
        "{stderr}"
    );
    assert!(registry_bytes(point.dir()).is_none(), "no file is written");
    let fit_args = bound_args(14, 3_575);
    let mut fit = vec!["add", "edge-1", "--type", "codex", "--name", "Edge"];
    fit.extend(fit_args.iter().map(String::as_str));
    let added = point.agent(&fit);
    let (stdout, stderr) = texts(&added);
    assert_eq!(added.status.code(), Some(0), "{stderr}");
    assert_eq!(stdout.trim_end(), "added \"edge-1\" (codex, available)");
}

/// The count and the value bounds of `--env` are usage errors before
/// the IPC call.
///
/// 65 keys and one value of 4 097 bytes each exit 2 with the line of the
/// rule. No request reaches the socket, and no file exists.
///
/// Falsification: drop the bound check of `parse_env`. The request then
/// reaches the socket, and the count goes RED.
#[test]
fn env_bounds_are_usage_errors_before_the_ipc_call() {
    let point = NoService::new();
    let keys: Vec<String> = (0..65).map(|index| format!("K{index}=v")).collect();
    let mut args = vec!["add", "a-1", "--type", "codex", "--name", "A"];
    for key in &keys {
        args.extend(["--env", key.as_str()]);
    }
    let stderr = point.refuse(&args);
    assert!(
        stderr.contains("an Agent parameter breaks its rule: env"),
        "the line of the rule: {stderr}"
    );
    let long = format!("K={}", "v".repeat(4_097));
    let stderr = point.refuse(&[
        "add", "a-1", "--type", "codex", "--name", "A", "--env", &long,
    ]);
    assert!(
        stderr.contains("an Agent parameter breaks its rule: env"),
        "the line of the rule: {stderr}"
    );
    let stderr = point.refuse(&["set", "a-1", "--env", &long]);
    assert!(stderr.contains("breaks its rule: env"), "{stderr}");
}
