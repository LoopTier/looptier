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
}

/// The exit codes of the agent commands.
///
/// The rows run in order on a registry with `codex-work` and the
/// planted entry `future-1` of an unknown type. The codes read 1, 1, 1,
/// 2, 2, 2, 2, and 0. The rows of code 1 carry the lines of
/// `duplicate_agent`, `unknown_agent`, and `unknown_type`.
#[test]
fn exit_codes_of_the_agent_commands() {
    let data = tempfile::TempDir::new().expect("the data folder");
    let planted = r#"{ "v": 1, "agents": [
        { "id": "codex-work", "type": "codex", "name": "Codex (work)", "created": 1761955200 },
        { "id": "future-1", "type": "future", "name": "Future", "wheels": 4 } ] }"#;
    std::fs::write(data.path().join("agents.json"), planted).expect("the plant");
    let point = Point::start_in(data, FakeAgents::with_all());
    let cases: [(&[&str], i32, Option<&str>); 8] = [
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
