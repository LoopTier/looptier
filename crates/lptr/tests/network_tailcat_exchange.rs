#![allow(missing_docs)]
#![cfg(feature = "net-tailcat")]
//! CLI tests of the token exchange of two linked Points.
//!
//! Point A is a Service in the test process. Point B runs as its own
//! `lptr service run` process. A knows the loopback address of B, so the
//! two link over a Local Path with no discovery daemon. Neither Service
//! advertises on the local network.
//!
//! Each test starts the test relay server in the test process. Both
//! Services read its region through the test variable of the test
//! build, so no test reaches a public relay server.

mod common;

use common::log_sink::LogSink;
use common::seeded::{Markers, write_trust};
use common::services::Service;
use common::tailcat::{OWN_RELAY_HOST, TestRelay};
use common::{ServiceProcess, detail_field, lptr_cmd, profile_id_of, write_identity};
use lptr::i18n::Catalog;
use lptr_daemon::network::tailcat::{PeerFile, load_peer, offer_mark};
use lptr_identity::DeviceId;
use lptr_transport::tailcat::{NO_PATH_PURPOSE_VAR, RELAY_VAR};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The bound of one CLI command. It holds the join deadline of an add.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The bound of an exchange: both peer files exist inside it.
const EXCHANGE_WAIT: Duration = Duration::from_secs(60);

/// The time that a case gives an exchange that must save nothing.
const QUIET_WAIT: Duration = Duration::from_secs(10);

/// The text of the warning of B about the blocked discovery daemon.
const BLOCKED_DISCOVERY: &str = "the DNS-SD daemon is not available";

/// The name of the Tailcat network of each Service.
const NETWORK: &str = "cat";

/// The log filter of both Services: the lines of the exchange and of
/// the gate are at the `debug` level.
const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// Run one async case body on a runtime of its own.
///
/// The call starts the test relay server. The test variable gives its
/// region to the Service of the test process. It sets the
/// variable before the runtime starts.
fn run_case<F, Fut>(body: F)
where
    F: FnOnce(TestRelay) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let relay = TestRelay::start();
    // SAFETY: the runner gives each test its own process, and no runtime
    // thread exists yet. No other thread of this process reads the
    // environment at this point. The relay threads of the overlay read
    // their own copy of it.
    unsafe { std::env::set_var(RELAY_VAR, relay.region()) };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("the runtime must build")
        .block_on(body(relay));
}

/// Two Services that know each other, and the log of the first one.
///
/// The fields drop in this order: B stops before its folder goes.
struct Pair {
    /// Point B, its own process.
    b: ServiceProcess,
    /// The data folder of B.
    b_dir: tempfile::TempDir,
    /// The Device of B.
    b_id: DeviceId,
    /// Point A, in the test process.
    a: Service,
    /// The log of A.
    log: LogSink,
}

impl Pair {
    /// Start A and B. A controls B, and B holds no grant on A.
    ///
    /// The record of A in B also holds a control link. A command of B
    /// toward A therefore leaves B and meets the gate of A.
    ///
    /// `older` removes the `path` purpose from the stream table of B, as
    /// in a build before the exchange.
    fn start(relay: &TestRelay, older: bool) -> Self {
        let log = LogSink::install_with(LOG_FILTER);
        let mut a = Service::start();
        a.serve_ipc();
        let b_dir = tempfile::TempDir::new().expect("the data folder of B must exist");
        write_identity(b_dir.path());
        write_trust(
            b_dir.path(),
            &[(
                a.dir(),
                Markers {
                    grant: Some(1_789_000_000),
                    link: Some(1_789_000_000),
                },
            )],
        );
        let b = start_b(relay, b_dir.path(), older);
        a.seed_peer_process(b_dir.path(), "b", b.port);
        let b_id = a.seed_peer_record(b_dir.path(), "b");
        Self {
            b,
            b_dir,
            b_id,
            a,
            log,
        }
    }

    /// Open one linked Session from A to B. Give the ID of the Session.
    async fn open_session(&self) -> String {
        let request = lptr_daemon::dial_session_by_id(self.a.daemon(), &self.b_id)
            .await
            .expect("the linked dial of A must pass");
        format!("{:?}", request.id())
    }

    /// The ID of the Session of A with B, or nothing.
    fn session_id(&self) -> Option<String> {
        let table = self
            .a
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock must hold");
        table
            .get(&self.b_id)
            .map(|session| format!("{:?}", session.id()))
    }

    /// The Tailcat profile folder of A.
    fn a_profile(&self) -> PathBuf {
        profile_dir(self.a.dir())
    }

    /// The Tailcat profile folder of B.
    fn b_profile(&self) -> PathBuf {
        profile_dir(self.b_dir.path())
    }

    /// The peer file of A for B.
    fn a_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.a_profile(), &self.b_id)
    }

    /// The peer file of B for A.
    fn b_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.b_profile(), &self.a.device_id())
    }

    /// Wait until both peer files parse. Give both, or nothing at the
    /// bound.
    async fn both_files(&self, bound: Duration) -> Option<(PeerFile, PeerFile)> {
        let deadline = Instant::now() + bound;
        let (a_profile, b_profile) = (self.a_profile(), self.b_profile());
        let a_id = self.a.device_id();
        loop {
            let a_file = lptr_daemon::network::tailcat::peer_path(&a_profile, &self.b_id);
            let b_file = lptr_daemon::network::tailcat::peer_path(&b_profile, &a_id);
            if a_file.exists() && b_file.exists() {
                let a = load_peer(&a_profile, &self.b_id);
                let b = load_peer(&b_profile, &a_id);
                if let (Some(a), Some(b)) = (a, b) {
                    return Some((a, b));
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// The lines of A and B at the `warn` and `error` levels.
    ///
    /// The fixture keeps B away from the discovery daemon, and B warns
    /// about that once. The list leaves that line out.
    fn warnings(&self) -> Vec<String> {
        let mut lines = self.log.lines_with(" WARN ");
        lines.extend(self.log.lines_with(" ERROR "));
        lines.extend(
            self.b
                .captured_stderr()
                .into_iter()
                .filter(|line| line.contains(" WARN ") || line.contains(" ERROR "))
                .filter(|line| !line.contains(BLOCKED_DISCOVERY)),
        );
        lines
    }
}

/// Start B with the region of the test relay server.
fn start_b(relay: &TestRelay, dir: &Path, older: bool) -> ServiceProcess {
    let mut builder = relay.service(dir).env("RUST_LOG", LOG_FILTER);
    if older {
        builder = builder.env(NO_PATH_PURPOSE_VAR, "1");
    }
    builder.start()
}

/// The Tailcat profile folder of one data folder.
fn profile_dir(data_dir: &Path) -> PathBuf {
    data_dir
        .join("net")
        .join(profile_id_of(data_dir, "tailcat"))
}

/// Run one `lptr` command against a data folder, off the runtime.
async fn lptr(dir: &Path, args: &[&str]) -> std::process::Output {
    let dir = dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        lptr_cmd(&dir)
            .env("LC_ALL", "C")
            .args(&args)
            .timeout(COMMAND_BOUND)
            .output()
            .expect("the command must run")
    })
    .await
    .expect("the command task must end")
}

/// Add the Tailcat network on the relay server of the user. The add
/// must pass.
async fn add_tailcat(dir: &Path) {
    let output = lptr(
        dir,
        &[
            "network",
            "add",
            "tailcat",
            "--name",
            NETWORK,
            "--relay",
            OWN_RELAY_HOST,
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "the add must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The mode bits of one path.
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("the path must exist")
        .permissions()
        .mode()
        & 0o777
}

/// Assert that `file` holds the offer that `other` confirmed.
///
/// The mark of the other side names the token and the client key that
/// the other side sent. This side holds both values. The two values
/// match the mark only when this side holds the token of the other.
fn assert_holds_offer_of(file: &PeerFile, other: &PeerFile, side: &str) {
    let mark = offer_mark(file.peer_token(), file.peer_client_key());
    assert_eq!(
        other.confirmed_offer(),
        Some(mark.as_str()),
        "{side} holds the token and the client key of the other side"
    );
    assert!(
        file.confirmed_offer().is_some(),
        "{side} holds a confirmed mark"
    );
}

/// Two linked Points each add a Tailcat network. Each Service then
/// holds the peer file of the other within 60 s. Each file has mode
/// 0600 and a confirmed mark. The token and the client key in each file
/// are the values that the other side sent. No log line holds a token
/// or a client key.
///
/// Falsification: let `Daemon::offer_path` return at once. No Service
/// then opens a path stream, and the wait for the files goes RED.
#[test]
fn lan_tailcat_two_linked_points_hold_the_token_of_each_other() {
    run_case(|relay| async move {
        let mut pair = Pair::start(&relay, false);
        pair.open_session().await;

        add_tailcat(pair.a.dir()).await;
        let clock = Instant::now();
        add_tailcat(pair.b_dir.path()).await;
        let (a_file, b_file) = pair
            .both_files(EXCHANGE_WAIT.saturating_sub(clock.elapsed()))
            .await
            .expect("both peer files exist within 60 s");
        assert!(clock.elapsed() <= EXCHANGE_WAIT, "{:?}", clock.elapsed());

        assert_eq!(mode_of(&pair.a_file()), 0o600, "the peer file of A");
        assert_eq!(mode_of(&pair.b_file()), 0o600, "the peer file of B");
        assert_holds_offer_of(&a_file, &b_file, "A");
        assert_holds_offer_of(&b_file, &a_file, "B");
        assert_ne!(
            **a_file.peer_token(),
            **b_file.peer_token(),
            "each side holds the token of the other, not its own"
        );

        let capture = pair.b.stop_and_collect();
        let b_log = String::from_utf8_lossy(&capture.stderr).into_owned();
        for file in [&a_file, &b_file] {
            for secret in [file.peer_token().as_str(), file.own_client_key().as_str()] {
                assert!(
                    pair.log.lines_with(secret).is_empty(),
                    "the log of A holds no secret"
                );
                assert!(!b_log.contains(secret), "the log of B holds no secret");
            }
        }
    });
}

/// The exchange runs on the Session that was open before the adds. The
/// Session keeps its ID, and B keeps running.
///
/// Falsification: let the path stream of A open on a new Session. The
/// Session ID then changes, and the test goes RED.
#[test]
fn lan_tailcat_the_exchange_runs_on_an_open_session() {
    run_case(|relay| async move {
        let mut pair = Pair::start(&relay, false);
        let session = pair.open_session().await;

        add_tailcat(pair.a.dir()).await;
        add_tailcat(pair.b_dir.path()).await;
        pair.both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");

        assert_eq!(
            pair.session_id(),
            Some(session),
            "the exchange keeps the Session of the start"
        );
        // The child of the start still runs, so B kept its process ID.
        // A runs in the test process.
        assert!(pair.b.is_alive(), "B did not restart");
    });
}

/// Only A has a Tailcat network. B answers `path_none`, and A saves
/// nothing. No log holds a warning or an error. The profile of A reads
/// `joined` with no cause, and the Session stays.
///
/// Falsification: let B answer a Tailcat offer with an empty offer in
/// `PathOffers::answer`. A then logs the refusal of the offer, and the
/// log assertion goes RED.
#[test]
fn lan_tailcat_a_peer_with_no_tailcat_network_answers_path_none() {
    run_case(|relay| async move {
        let pair = Pair::start(&relay, false);
        let session = pair.open_session().await;

        add_tailcat(pair.a.dir()).await;
        tokio::time::sleep(QUIET_WAIT).await;

        let peers = lptr_daemon::network::tailcat::peers_dir(&pair.a_profile());
        assert!(
            std::fs::read_dir(&peers).map_or(true, |mut entries| entries.next().is_none()),
            "A holds no peer file"
        );
        assert!(
            pair.b
                .captured_stderr()
                .iter()
                .any(|line| line.contains("the path stream goes to the path exchange")),
            "the offer of A reached the exchange of B"
        );
        assert_eq!(pair.warnings(), Vec::<String>::new(), "no warning");
        let show = lptr(pair.a.dir(), &["network", "show", NETWORK]).await;
        let text = String::from_utf8_lossy(&show.stdout).into_owned();
        assert_eq!(detail_field(&text, "State").as_deref(), Some("joined"));
        assert_eq!(detail_field(&text, "Cause"), None, "{text}");
        assert_eq!(pair.session_id(), Some(session), "the Session stays");
    });
}

/// A peer file that does not parse is deleted at its read. A new
/// Session then writes a good file again within 60 s.
///
/// The Service of the test process keeps its folder only while it runs.
/// B is therefore the Point that stops and holds the broken file.
///
/// Falsification: drop the delete of a broken file in `load_path`. The
/// broken file then stays. B finds no confirmation of A, and no good
/// file comes. The wait goes RED.
#[test]
fn lan_tailcat_a_broken_peer_file_is_deleted_and_written_again() {
    run_case(|relay| async move {
        let mut pair = Pair::start(&relay, false);
        pair.open_session().await;
        add_tailcat(pair.a.dir()).await;
        add_tailcat(pair.b_dir.path()).await;
        pair.both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");

        // The path comes from the list of B, so it needs the running B.
        let b_path = pair.b_file();
        pair.b.stop_and_collect();
        std::fs::write(&b_path, "{").expect("the broken file must be written");
        pair.b = start_b(&relay, pair.b_dir.path(), false);
        pair.a
            .seed_peer_process(pair.b_dir.path(), "b", pair.b.port);
        assert!(pair.b.is_alive(), "B starts with the broken file");
        pair.open_session().await;

        let (_, b_file) = pair
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("B writes a good peer file again within 60 s");
        assert!(b_file.confirmed_offer().is_some());
        assert_eq!(mode_of(&b_path), 0o600);
        assert!(
            pair.b
                .captured_stderr()
                .iter()
                .all(|line| !line.contains(" ERROR ")),
            "B starts with no error"
        );
    });
}

/// B is an older build with no `path` purpose. B closes the path stream
/// of A with no answer. A saves nothing and shows no error. The Session
/// stays, and a ping over the Local Path passes. The log of B names the
/// purpose outside the table.
///
/// Falsification: let the session task of A close the Session when a
/// path stream ends with no answer. The Session ID then changes, and
/// the test goes RED.
#[test]
fn lan_tailcat_an_older_peer_closes_the_stream_and_nothing_breaks() {
    run_case(|relay| async move {
        let pair = Pair::start(&relay, true);
        add_tailcat(pair.a.dir()).await;
        let session = pair.open_session().await;
        tokio::time::sleep(QUIET_WAIT).await;

        assert!(
            !pair.a_file().exists(),
            "A saves nothing from an older peer"
        );
        assert_eq!(pair.warnings(), Vec::<String>::new(), "no warning");
        let show = lptr(pair.a.dir(), &["network", "show", NETWORK]).await;
        let text = String::from_utf8_lossy(&show.stdout).into_owned();
        assert_eq!(detail_field(&text, "State").as_deref(), Some("joined"));
        assert_eq!(detail_field(&text, "Cause"), None, "{text}");

        let prefix = pair.b_id.full()[..12].to_string();
        let ping = lptr(pair.a.dir(), &["point", "ping", &prefix]).await;
        assert!(
            ping.status.success(),
            "the ping passes: {}",
            String::from_utf8_lossy(&ping.stderr)
        );
        assert_eq!(pair.session_id(), Some(session), "the Session stays");
        assert!(
            pair.b
                .captured_stderr()
                .iter()
                .any(|line| line.contains("the purpose is outside the table")),
            "the log of B names the purpose outside the table"
        );
    });
}

/// A controls B, and B holds no grant on A. Both sides still hold the
/// peer file of the other. A command of B toward A gets the grant
/// error.
///
/// Falsification: let the gate ask for a grant on the path stream in
/// `StreamGate::answer`. A then refuses the stream of B, B gets no
/// answer, and the wait for the files goes RED.
#[test]
fn lan_tailcat_a_point_with_no_grant_takes_part_in_the_exchange() {
    run_case(|relay| async move {
        let pair = Pair::start(&relay, false);
        pair.open_session().await;
        add_tailcat(pair.a.dir()).await;
        add_tailcat(pair.b_dir.path()).await;
        pair.both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");

        let english = Catalog::load(&["en".parse().expect("a valid language tag")]);
        let prefix = pair.a.device_id().full()[..12].to_string();
        let exec = lptr(
            pair.b_dir.path(),
            &["terminal", "exec", &prefix, "--", "true"],
        )
        .await;
        let stderr = String::from_utf8_lossy(&exec.stderr).into_owned();
        assert_eq!(exec.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&english.get("error-no-grant")),
            "the line names the missing grant: {stderr}"
        );
    });
}
