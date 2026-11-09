//! Command-line cases of the Agents of a controlled Point.
//!
//! One Target and one Controller run inside the test process, as in
//! `common::services`. The Controller controls the Target, and the
//! Target holds the grant of the Controller. Each Service probes the
//! fake agents of `common::agents` alone. Every command reads a CLI
//! config folder of the case, never the config or the `LPTR_POINT` of
//! the user.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::agents::{FakeAgents, registry, registry_ids};
use common::default_point::run_in;
use common::log_sink::LogSink;
use common::services::{Fixture, Output, controller_name};

/// The bound of one remote command.
///
/// The bound is the 5 s of the spec plus the settle of the link.
const REMOTE_BOUND: Duration = Duration::from_secs(15);

/// The bound of the refusal of a Point without a grant.
const REFUSAL_BOUND: Duration = Duration::from_secs(5);

/// One linked Target and Controller, with an empty CLI config.
///
/// The fake `codex` is on the search of the Target alone.
struct Linked {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The fake agents of the Target.
    _fakes: FakeAgents,
    /// The parent of the empty CLI config folder.
    configs: tempfile::TempDir,
}

impl Linked {
    /// Start the Target and the Controller.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let fakes = FakeAgents::new();
        fakes.write("codex");
        fixture.target.daemon().agent().set_search(fakes.search());
        fixture.controllers[0]
            .daemon()
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        Self {
            fixture,
            _fakes: fakes,
            configs: tempfile::TempDir::new().expect("the config folder"),
        }
    }

    /// The empty CLI config folder.
    fn config(&self) -> std::path::PathBuf {
        self.configs.path().join("empty")
    }

    /// The data folder of the Target.
    fn target_dir(&self) -> &Path {
        self.fixture.target.dir()
    }

    /// Run one `agent` command on the Controller against the Target. The
    /// Point goes after the action word.
    async fn remote(&self, action: &str, rest: &[&str]) -> Output {
        let target = self.fixture.target_prefix();
        let mut args = vec!["agent", action, target.as_str()];
        args.extend_from_slice(rest);
        run_in(
            self.fixture.controllers[0].dir(),
            &self.config(),
            &[],
            &args,
        )
        .await
    }

    /// Run one `agent` command on the Target without a Point.
    async fn local(&self, action: &str, rest: &[&str]) -> Output {
        let mut args = vec!["agent", action];
        args.extend_from_slice(rest);
        run_in(self.target_dir(), &self.config(), &[], &args).await
    }
}

/// Check that a remote run and a local run gave the same output.
fn same_output(remote: &Output, local: &Output, what: &str) {
    assert_eq!(
        remote.code, local.code,
        "{what}: {} | {}",
        remote.stderr, local.stderr
    );
    assert_eq!(
        remote.stdout_text(),
        local.stdout_text(),
        "{what}: the remote output equals the local output"
    );
}

/// The IDs of the rows of `agent list`, without the header.
fn listed_ids(output: &Output) -> Vec<String> {
    output
        .lines()
        .iter()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next().map(str::to_string))
        .collect()
}

/// The Point of an `agent` command comes from the chain of sources, and
/// the own Point is the last source.
///
/// The Target holds `t-1`, and the Controller holds `c-1`. On the
/// Controller:
///
/// 1. `agent list` with no source lists `c-1` with no `Point:` line.
/// 2. `LPTR_POINT=<target>` lists `t-1` with `Point: <value> (LPTR_POINT)`.
/// 3. After `point use <target>`, the list reads `t-1` with
///    `Point: <name> (<short id>)`.
/// 4. A positional prefix of the own Device ID lists `c-1`, while the
///    default names the Target.
/// 5. `--network local` with no source exits 1 with `invalid_params` and
///    the detail `network`.
///
/// An own prefix in `LPTR_POINT` lists `c-1` and prints no `Point:` line,
/// as the positional own prefix does.
///
/// Falsification: drop the own-prefix check of `is_own_point`. The
/// fourth run then dials the own Point as a peer, fails, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_the_point_comes_from_the_source_chain_then_the_own_point() {
    let fixture = Fixture::start(1).await;
    let fakes = FakeAgents::with_all();
    fixture.target.daemon().agent().set_search(fakes.search());
    let controller = &fixture.controllers[0];
    controller.daemon().agent().set_search(fakes.search());
    let configs = tempfile::TempDir::new().expect("the config folders");
    let empty = configs.path().join("empty");
    let main = configs.path().join("main");
    let target = fixture.target_prefix();

    let added = run_in(
        fixture.target.dir(),
        &empty,
        &[],
        &["agent", "add", "t-1", "--type", "codex", "--name", "T"],
    )
    .await;
    assert_eq!(added.code, 0, "the Target adds: {}", added.stderr);
    let added = run_in(
        controller.dir(),
        &empty,
        &[],
        &["agent", "add", "c-1", "--type", "codex", "--name", "C"],
    )
    .await;
    assert_eq!(added.code, 0, "the Controller adds: {}", added.stderr);

    let own = run_in(controller.dir(), &empty, &[], &["agent", "list"]).await;
    assert_eq!(own.code, 0, "{}", own.stderr);
    assert_eq!(listed_ids(&own), ["c-1"], "{}", own.stdout_text());
    assert!(
        !own.stderr.contains("Point:"),
        "no Point line: {}",
        own.stderr
    );

    let from_env = run_in(
        controller.dir(),
        &empty,
        &[("LPTR_POINT", target.as_str())],
        &["agent", "list"],
    )
    .await;
    assert_eq!(from_env.code, 0, "{}", from_env.stderr);
    assert_eq!(listed_ids(&from_env), ["t-1"], "{}", from_env.stdout_text());
    assert!(
        from_env
            .stderr
            .contains(&format!("Point: {target} (LPTR_POINT)")),
        "{}",
        from_env.stderr
    );

    let used = run_in(controller.dir(), &main, &[], &["point", "use", &target]).await;
    assert_eq!(used.code, 0, "{}", used.stderr);
    let from_config = run_in(controller.dir(), &main, &[], &["agent", "list"]).await;
    assert_eq!(from_config.code, 0, "{}", from_config.stderr);
    assert_eq!(listed_ids(&from_config), ["t-1"]);
    let short = fixture.target.short_id();
    assert!(
        from_config
            .stderr
            .contains(&format!("Point: target ({short})")),
        "{}",
        from_config.stderr
    );

    let own_prefix = controller.device_id().full()[..12].to_string();
    let positional = run_in(
        controller.dir(),
        &main,
        &[],
        &["agent", "list", &own_prefix],
    )
    .await;
    assert_eq!(positional.code, 0, "{}", positional.stderr);
    assert_eq!(
        listed_ids(&positional),
        ["c-1"],
        "{}",
        positional.stdout_text()
    );
    assert!(
        !positional.stderr.contains("Point:"),
        "a positional value prints no Point line: {}",
        positional.stderr
    );
    let from_env = run_in(
        controller.dir(),
        &empty,
        &[("LPTR_POINT", own_prefix.as_str())],
        &["agent", "list"],
    )
    .await;
    assert_eq!(from_env.code, 0, "{}", from_env.stderr);
    assert_eq!(listed_ids(&from_env), ["c-1"], "{}", from_env.stdout_text());
    assert!(
        !from_env.stderr.contains("Point:"),
        "an own prefix of LPTR_POINT prints no Point line: {}",
        from_env.stderr
    );

    let network = run_in(
        controller.dir(),
        &empty,
        &[],
        &["agent", "list", "--network", "local"],
    )
    .await;
    assert_eq!(network.code, 1, "{}", network.stderr);
    assert!(
        network
            .stderr
            .contains("an Agent parameter breaks its rule: network"),
        "the invalid_params line names network: {}",
        network.stderr
    );
}

/// The five commands run on the controlled Point.
///
/// The Controller adds `codex-work` on the Target within the bound, then
/// lists, shows, changes, and removes it. After each step the file of the
/// Target holds the entry, the new profile, and then no entry. Each remote
/// output equals the output of the local form on the Target, byte for
/// byte. The Controller holds no registry file. The Target log holds the
/// three change lines with the ID and the short ID of the Controller.
///
/// Falsification: drop the `env_keys` mapping of the relay, and let
/// `show` take the values of the Controller. The show outputs then
/// differ, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_the_five_commands_run_on_the_controlled_point() {
    let log = LogSink::install();
    let linked = Linked::start().await;
    let add = [
        "codex-work",
        "--type",
        "codex",
        "--name",
        "W",
        "--codex-home",
        "/tmp/h",
    ];

    let start = Instant::now();
    let remote = linked.remote("add", &add).await;
    let took = start.elapsed();
    assert_eq!(remote.code, 0, "{}", remote.stderr);
    assert!(took < REMOTE_BOUND, "the add took {took:?}");
    assert_eq!(registry_ids(linked.target_dir()), ["codex-work"]);
    let file = registry(linked.target_dir()).expect("the file of the Target");
    assert_eq!(file["agents"][0]["fields"]["home"], "/tmp/h");
    assert_eq!(linked.local("remove", &["codex-work"]).await.code, 0);
    let local = linked.local("add", &add).await;
    same_output(&remote, &local, "add");

    let remote = linked.remote("list", &[]).await;
    let local = linked.local("list", &[]).await;
    same_output(&remote, &local, "list");
    assert!(
        remote.stdout_text().contains("fake codex 1.0"),
        "{}",
        remote.stdout_text()
    );

    let remote = linked.remote("show", &["codex-work"]).await;
    let local = linked.local("show", &["codex-work"]).await;
    same_output(&remote, &local, "show");

    let remote = linked
        .remote("set", &["codex-work", "--profile", "p"])
        .await;
    assert_eq!(remote.stdout_text().trim_end(), "changed: profile");
    let file = registry(linked.target_dir()).expect("the file of the Target");
    assert_eq!(file["agents"][0]["fields"]["profile"], "p");
    let local = linked.local("set", &["codex-work", "--profile", "p"]).await;
    same_output(&remote, &local, "set");

    let remote = linked.remote("remove", &["codex-work"]).await;
    assert!(
        registry_ids(linked.target_dir()).is_empty(),
        "the entry is gone"
    );
    assert_eq!(linked.local("add", &add).await.code, 0);
    let local = linked.local("remove", &["codex-work"]).await;
    same_output(&remote, &local, "remove");

    let controller = &linked.fixture.controllers[0];
    assert!(
        registry(controller.dir()).is_none(),
        "the Controller holds no registry file"
    );
    let short = controller.short_id();
    for line in ["agent added", "agent changed", "agent removed"] {
        let lines = log.lines_with(&format!("{line}: codex-work (controller {short})"));
        assert_eq!(lines.len(), 1, "one {line} line of the stream: {lines:?}");
    }
}

/// A Controller without a grant gets `no_grant` within 5 s.
///
/// The Target keeps the record of the Controller with a control link and
/// revokes its grant. `agent list <target>` and `agent add <target>` each
/// exit 1 with the `no_grant` line within the bound. The Target holds no
/// registry file. Its debug log holds one `link refused` line with the
/// purpose `agent` and the code `no_grant` per command.
///
/// Falsification: let the gate admit the agent stream without a grant.
/// The list then exits 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_point_without_a_grant_gets_no_grant() {
    let log = LogSink::install_with("info,lptr_daemon=debug");
    let linked = Linked::start().await;
    let controller = &linked.fixture.controllers[0];
    linked
        .fixture
        .target
        .seed_record(controller, true, true, &controller_name(0));
    let prefix = controller.device_id().full()[..12].to_string();
    let revoked = run_in(
        linked.target_dir(),
        &linked.config(),
        &[],
        &["grant", "revoke", &prefix],
    )
    .await;
    assert_eq!(revoked.code, 0, "the revoke: {}", revoked.stderr);
    let refused = lptr::i18n::Catalog::english().get("error-no-grant");
    let refusals = || {
        log.lines_with("link refused")
            .into_iter()
            .filter(|line| line.contains("agent") && line.contains("no_grant"))
            .count()
    };

    let start = Instant::now();
    let list = linked.remote("list", &[]).await;
    let took = start.elapsed();
    assert_eq!(list.code, 1, "{}", list.stderr);
    assert!(
        list.stderr.contains(&refused),
        "the no_grant line: {}",
        list.stderr
    );
    assert!(took < REFUSAL_BOUND, "the refusal took {took:?}");
    assert_eq!(refusals(), 1, "one refusal line of the list");

    let start = Instant::now();
    let add = linked
        .remote("add", &["x", "--type", "codex", "--name", "x"])
        .await;
    let took = start.elapsed();
    assert_eq!(add.code, 1, "{}", add.stderr);
    assert!(
        add.stderr.contains(&refused),
        "the no_grant line: {}",
        add.stderr
    );
    assert!(took < REFUSAL_BOUND, "the refusal took {took:?}");
    assert_eq!(refusals(), 2, "one refusal line per command");
    assert!(
        registry(linked.target_dir()).is_none(),
        "the Target writes no file"
    );
}

/// The JSON documents carry the environment values on the own Point
/// only.
///
/// The Target holds `codex-work` with `TOKEN=secret-1`. Its local `show
/// --json` holds the value and the nine keys; its `list --json` holds the
/// four row keys. The Controller's `show <target> --json` holds `null`
/// for the key. No answer body of the Target holds `secret-1`. The human
/// `show` on either Point names `TOKEN` and never the value.
///
/// Falsification: let `agent_info` carry the values. The remote document
/// then holds `secret-1`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_json_holds_env_values_on_the_own_point_only() {
    let linked = Linked::start().await;
    let added = linked
        .local(
            "add",
            &[
                "codex-work",
                "--type",
                "codex",
                "--name",
                "W",
                "--env",
                "TOKEN=secret-1",
            ],
        )
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);

    let local = linked.local("show", &["codex-work", "--json"]).await;
    let document: serde_json::Value =
        serde_json::from_slice(&local.stdout).expect("one JSON document");
    assert_eq!(document["env"], serde_json::json!({ "TOKEN": "secret-1" }));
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
    let list = linked.local("list", &["--json"]).await;
    let listed: serde_json::Value =
        serde_json::from_slice(&list.stdout).expect("one JSON document");
    let row_keys: Vec<&String> = listed["agents"][0]
        .as_object()
        .expect("a row")
        .keys()
        .collect();
    assert_eq!(row_keys, ["availability", "id", "name", "type"]);

    let remote = linked.remote("show", &["codex-work", "--json"]).await;
    assert_eq!(remote.code, 0, "{}", remote.stderr);
    let document: serde_json::Value =
        serde_json::from_slice(&remote.stdout).expect("one JSON document");
    assert_eq!(document["env"], serde_json::json!({ "TOKEN": null }));

    let bodies = linked.fixture.target.daemon().agent().sent_bodies();
    assert!(!bodies.is_empty(), "the Target answered on the wire");
    let secret = b"secret-1";
    assert!(
        bodies
            .iter()
            .all(|body| !body.windows(secret.len()).any(|part| part == secret)),
        "no answer body of the Target holds the value"
    );
    for output in [
        linked.local("show", &["codex-work"]).await,
        linked.remote("show", &["codex-work"]).await,
    ] {
        let text = output.stdout_text();
        assert!(
            text.contains("TOKEN") && !text.contains("secret-1"),
            "{text}"
        );
    }
}

/// No log line of either Service holds an argument, an environment
/// value, or the display name.
///
/// Both Services log at `trace`. The Controller adds, changes, and
/// removes `s-1` on the Target with a secret argument and two secret
/// values. The display name is `Name-s1-only`, so a search for it finds
/// no other text. The Target log holds the three change lines with `s-1`
/// and the short ID of the Controller.
///
/// Falsification: log the request of the stream task with its `Debug`
/// form and derive `Debug` for the message. The secret value then enters
/// the log, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_the_logs_hold_no_argument_and_no_env_value() {
    let log = LogSink::install_with("trace");
    let linked = Linked::start().await;
    let steps: [(&str, Vec<&str>); 3] = [
        (
            "add",
            vec![
                "s-1",
                "--type",
                "custom",
                "--name",
                "Name-s1-only",
                "--exec",
                "/bin/true",
                "--arg",
                "secret-arg-7",
                "--env",
                "TOKEN=secret-env-7",
            ],
        ),
        ("set", vec!["s-1", "--env", "TOKEN=secret-env-8"]),
        ("remove", vec!["s-1"]),
    ];
    for (action, rest) in &steps {
        let output = linked.remote(action, rest).await;
        assert_eq!(output.code, 0, "{action}: {}", output.stderr);
    }
    for text in [
        "secret-arg-7",
        "secret-env-7",
        "secret-env-8",
        "Name-s1-only",
    ] {
        assert!(
            log.lines_with(text).is_empty(),
            "no log line holds {text}: {:?}",
            log.lines_with(text)
        );
    }
    let short = linked.fixture.controllers[0].short_id();
    for line in ["agent added", "agent changed", "agent removed"] {
        let lines = log.lines_with(&format!("{line}: s-1 (controller {short})"));
        assert_eq!(lines.len(), 1, "one {line} line: {lines:?}");
    }
}

/// A raw `agent_add` to a controlled Point over one frame body gets the
/// detail `size`.
///
/// The request skips the checks of the command line. The relay of the
/// Controller cannot encode it as one body. It answers `invalid_params`
/// with the detail `size`, the detail of the own Point. The Target writes
/// no file.
///
/// Falsification: map every encode error of the relay to `params`. The
/// detail then reads `params`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_raw_add_over_one_frame_body_gets_the_size_detail() {
    let linked = Linked::start().await;
    let data = linked.fixture.controllers[0].dir().to_path_buf();
    let target = linked.fixture.target_prefix();
    let error = tokio::task::spawn_blocking(move || {
        common::agents::raw_agent_add(&data, Some(&target), vec!["a".repeat(2_000); 64])
    })
    .await
    .expect("the raw call ends");
    assert_eq!(error.code, "invalid_params", "{error:?}");
    assert_eq!(error.args["detail"], "size", "{error:?}");
    assert!(
        registry(linked.target_dir()).is_none(),
        "the Target writes no file"
    );
}

/// A long remote list and a remote error line equal their local forms.
///
/// The Target holds 2 000 planted custom entries, more than one frame
/// body of rows. `agent list <target>` on the Controller prints the same
/// bytes as `agent list` on the Target. `agent show <target> nothing`
/// prints the same error line as the local form, with the known IDs.
///
/// Falsification: let the relay drop the `agents_more` parts. The remote
/// list then holds fewer rows. Let it drop the detail of an error. The
/// remote line then names no known ID. Each goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_long_list_and_an_error_line_equal_the_local_form() {
    let linked = Linked::start().await;
    let agents: Vec<serde_json::Value> = (0..2_000)
        .map(|index| {
            serde_json::json!({
                "id": format!("agent-{index:04}"),
                "type": "custom",
                "name": format!("Agent number {index}"),
                "exec": "/bin/true",
                "created": 1_761_955_200u64,
            })
        })
        .collect();
    let file = serde_json::json!({ "v": 1, "agents": agents });
    std::fs::write(
        linked.target_dir().join(common::agents::REGISTRY_FILE),
        serde_json::to_vec(&file).expect("the registry encodes"),
    )
    .expect("the plant");

    let remote = linked.remote("list", &[]).await;
    let local = linked.local("list", &[]).await;
    assert_eq!(remote.code, 0, "{}", remote.stderr);
    assert_eq!(remote.lines().len(), 2_001, "the header and the 2 000 rows");
    same_output(&remote, &local, "list");

    let remote = linked.remote("show", &["nothing"]).await;
    let local = linked.local("show", &["nothing"]).await;
    assert_eq!(remote.code, 1, "{}", remote.stderr);
    assert!(
        remote
            .stderr
            .contains("the known IDs are: agent-0000, agent-0001"),
        "{}",
        remote.stderr
    );
    assert_eq!(remote.stderr, local.stderr, "the error lines are equal");
}
