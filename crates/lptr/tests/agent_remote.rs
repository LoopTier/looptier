//! Command-line cases of the Agents of a controlled Point.
//!
//! One Target and one Controller run inside the test process, as in
//! `common::services`. The Controller controls the Target, and the
//! Target holds the grant of the Controller. Each Service probes the
//! fake agents of `common::agents` alone. Every command reads a CLI
//! config folder of the case, never the config or the `LPTR_POINT` of
//! the user.

mod common;

use common::agents::FakeAgents;
use common::default_point::run_in;
use common::services::{Fixture, Output};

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
