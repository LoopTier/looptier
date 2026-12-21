//! Live two-service link test.
//!
//! Spawns two `lptr service run` instances with separate data directories
//! and separate listen ports. Service A sends `control request` to B.
//! Service B runs `grant requests` to see the inbound request, then
//! `grant allow <id>` with the deterministic correct pick on stdin.
//! Both trust stores must hold the peer and `status` on both must show
//! linked 1 / online 1 while the session is up.
//!
//! This test requires a running DNS-SD daemon (Avahi on Linux) because
//! discovery runs over mDNS. It is gated with `#[ignore]` and the same
//! reason string as the existing DNS-SD tests.

mod common;

use assert_cmd::Command;
use common::ServiceProcess;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Extract the emoji body from a triple line or a card line.
///
/// A triple line is `emoji1 name1   emoji2 name2   emoji3 name3 - 30s`.
/// A card line is `N) emoji1 name1   emoji2 name2   emoji3 name3`.
/// This function returns the `emoji1 name1   emoji2 name2   emoji3 name3`
/// part with leading/trailing whitespace stripped.
fn extract_emoji_body(line: &str) -> String {
    let s = line.trim();
    // Strip card prefix `N) `
    let s = if s.len() > 2 && s.as_bytes()[1] == b')' {
        s[2..].trim_start()
    } else {
        s
    };
    // Strip triple suffix ` - Ns`
    let s = if let Some(idx) = s.rfind(" - ") {
        let after = &s[idx + 3..];
        if after.ends_with('s') && after[..after.len() - 1].parse::<u64>().is_ok() {
            &s[..idx]
        } else {
            s
        }
    } else {
        s
    };
    s.trim().to_string()
}

/// Spawn `lptr control request` with stdout piped and a background reader
/// that sends each stdout line to an mpsc channel.
fn spawn_control_request(
    data_dir: &std::path::Path,
    target: &str,
) -> (Child, mpsc::Receiver<String>) {
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", data_dir)
        .args(["control", "request", target])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn control request");
    let stdout = child.stdout.take().expect("control request stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = tx.send(l);
                }
                Err(_) => break,
            }
        }
    });
    (child, rx)
}

/// Full end-to-end link between two local services.
///
/// The test reads A's requester emoji triple and B's three verification
/// cards, matches them deterministically, and picks the correct card.
/// One attempt, always correct.
///
/// Falsification: revert the parked-decision change (make the responder
/// deny immediately) -> the allow step finds no pending request -> RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn two_service_live_link() {
    let tmp_a = tempfile::TempDir::new().expect("tmp dir A");
    let tmp_b = tempfile::TempDir::new().expect("tmp dir B");

    // Start both services.
    let _svc_a = ServiceProcess::start(tmp_a.path());
    let _svc_b = ServiceProcess::start(tmp_b.path());

    // Give discovery time to register.
    std::thread::sleep(Duration::from_secs(4));

    // Get device B's short ID from `point self`.
    let self_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["point", "self"])
        .output()
        .expect("point self B");
    let self_b_out = String::from_utf8_lossy(&self_b.stdout);
    let short_b = self_b_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for B")
        .to_string();

    // Start A's control request in the background with a stdout reader.
    let (mut request_child, request_rx) = spawn_control_request(tmp_a.path(), &short_b);

    // Poll grant requests on B until the inbound request appears.
    let mut req_id = String::new();
    let poll_end = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < poll_end {
        std::thread::sleep(Duration::from_secs(2));
        let reqs_out = Command::cargo_bin("lptr")
            .unwrap()
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", tmp_b.path())
            .args(["grant", "requests"])
            .output()
            .expect("grant requests");
        let text = String::from_utf8_lossy(&reqs_out.stdout);
        if let Some(id) = text
            .lines()
            .find(|l| {
                l.split_whitespace()
                    .next()
                    .map(|w| w.len() == 8 && w.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or(false)
            })
            .and_then(|l| l.split_whitespace().next())
        {
            req_id = id.to_string();
            break;
        }
    }
    assert!(
        !req_id.is_empty(),
        "must find a request ID in grant requests output within 30 s"
    );

    // Spawn B's `grant allow` with stdin and stdout piped.
    // Read stdout in a background thread to avoid closing the pipe
    // before the process finishes.
    let mut allow_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["grant", "allow", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grant allow");

    let allow_stdout = allow_child.stdout.take().expect("allow stdout");
    let (allow_tx, allow_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(allow_stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = allow_tx.send(l);
                }
                Err(_) => break,
            }
        }
    });

    // Read B's card lines from grant allow stdout. The output has
    // three card lines followed by "Pick 1, 2, or 3:".
    let mut cards: Vec<String> = Vec::new();
    let card_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < card_deadline {
        match allow_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains("Pick") {
                    break;
                }
                if line.starts_with("1)") || line.starts_with("2)") || line.starts_with("3)") {
                    cards.push(line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert_eq!(cards.len(), 3, "must read exactly 3 card lines from B");

    // Read A's triple line. With VerifyStart sent before the decide
    // callback, A's triple arrives before B picks. The triple line is
    // the first non-empty stdout line from the control request process.
    let triple_line = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut found = String::new();
        while std::time::Instant::now() < deadline {
            match request_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(l) if !l.trim().is_empty() => {
                    found = l;
                    break;
                }
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        found
    };
    assert!(
        !triple_line.is_empty(),
        "must read the triple line from A's control request stdout"
    );

    // Match the triple against the three cards.
    let triple_body = extract_emoji_body(&triple_line);
    let mut correct_pick: Option<usize> = None;
    for (i, card_line) in cards.iter().enumerate() {
        let card_body = extract_emoji_body(card_line);
        if card_body == triple_body {
            correct_pick = Some(i + 1); // 1-based
            break;
        }
    }
    let pick = correct_pick.unwrap_or_else(|| {
        panic!(
            "no card matches the triple; triple=[{triple_body}] cards={:?}",
            cards
                .iter()
                .map(|c| extract_emoji_body(c))
                .collect::<Vec<_>>()
        )
    });

    // Write the correct pick to B's grant allow stdin.
    if let Some(ref mut stdin) = allow_child.stdin {
        writeln!(stdin, "{pick}").expect("write pick to stdin");
    }
    drop(allow_child.stdin.take());

    // Wait for both processes to finish.
    let allow_out = allow_child.wait_with_output().expect("wait grant allow");
    let allow_stderr = String::from_utf8_lossy(&allow_out.stderr);
    let request_status = request_child.wait().expect("wait control request");

    assert!(
        allow_out.status.success(),
        "grant allow must succeed; stderr=[{allow_stderr}]"
    );
    assert!(
        request_status.success(),
        "control request must succeed; exit={request_status}"
    );

    // Verify both trust stores hold the peer via `status --json`.
    // Both services are still running, so we also check online 1.
    std::thread::sleep(Duration::from_secs(1));

    let status_a = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["status", "--json"])
        .output()
        .expect("status A");
    let sa = String::from_utf8_lossy(&status_a.stdout);

    let status_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["status", "--json"])
        .output()
        .expect("status B");
    let sb = String::from_utf8_lossy(&status_b.stdout);

    // A asked for the link, so A controls B and B holds the grant.
    assert!(
        sa.contains("\"control\":1") || sa.contains("\"control\": 1"),
        "A must show one control link; got: {sa}"
    );
    assert!(
        sb.contains("\"grant\":1") || sb.contains("\"grant\": 1"),
        "B must show one grant; got: {sb}"
    );

    // Online = live session OR discovery-cache presence.
    // Both services are still advertising on the network, so the
    // background browse puts each peer in the other's cache.
    // Give the background browse a moment to populate.
    let online_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut a_online = false;
    let mut b_online = false;
    while std::time::Instant::now() < online_deadline && (!a_online || !b_online) {
        std::thread::sleep(Duration::from_secs(1));
        let sa2 = Command::cargo_bin("lptr")
            .unwrap()
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", tmp_a.path())
            .args(["status", "--json"])
            .output()
            .expect("status A");
        let sb2 = Command::cargo_bin("lptr")
            .unwrap()
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", tmp_b.path())
            .args(["status", "--json"])
            .output()
            .expect("status B");
        let sa2t = String::from_utf8_lossy(&sa2.stdout);
        let sb2t = String::from_utf8_lossy(&sb2.stdout);
        a_online = sa2t.contains("\"online\":1") || sa2t.contains("\"online\": 1");
        b_online = sb2t.contains("\"online\":1") || sb2t.contains("\"online\": 1");
    }
    assert!(a_online, "A must show online 1 (via discovery cache)");
    assert!(b_online, "B must show online 1 (via discovery cache)");
}

/// A deliberately wrong pick results in no trust record on either end.
///
/// Falsification: feed the correct pick instead of a wrong one -> the
/// assertion on the empty trust stores goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn two_service_wrong_pick_no_trust() {
    let tmp_a = tempfile::TempDir::new().expect("tmp dir A");
    let tmp_b = tempfile::TempDir::new().expect("tmp dir B");

    let _svc_a = ServiceProcess::start(tmp_a.path());
    let _svc_b = ServiceProcess::start(tmp_b.path());

    std::thread::sleep(Duration::from_secs(4));

    let self_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["point", "self"])
        .output()
        .expect("point self B");
    let self_b_out = String::from_utf8_lossy(&self_b.stdout);
    let short_b = self_b_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for B")
        .to_string();

    let (mut request_child, request_rx) = spawn_control_request(tmp_a.path(), &short_b);

    // Poll for the inbound request on B.
    let mut req_id = String::new();
    let poll_end = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < poll_end {
        std::thread::sleep(Duration::from_secs(2));
        let reqs_out = Command::cargo_bin("lptr")
            .unwrap()
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", tmp_b.path())
            .args(["grant", "requests"])
            .output()
            .expect("grant requests");
        let text = String::from_utf8_lossy(&reqs_out.stdout);
        if let Some(id) = text
            .lines()
            .find(|l| {
                l.split_whitespace()
                    .next()
                    .map(|w| w.len() == 8 && w.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or(false)
            })
            .and_then(|l| l.split_whitespace().next())
        {
            req_id = id.to_string();
            break;
        }
    }
    assert!(!req_id.is_empty(), "must find a request ID");

    let mut allow_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["grant", "allow", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grant allow");

    let allow_stdout = allow_child.stdout.take().expect("allow stdout");
    let (allow_tx, allow_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(allow_stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = allow_tx.send(l);
                }
                Err(_) => break,
            }
        }
    });

    // Read the card lines.
    let mut cards: Vec<String> = Vec::new();
    let card_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < card_deadline {
        match allow_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains("Pick") {
                    break;
                }
                if line.starts_with("1)") || line.starts_with("2)") || line.starts_with("3)") {
                    cards.push(line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert_eq!(cards.len(), 3, "must read 3 card lines");

    // Read A's triple line to determine the correct card.
    let triple_line = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut found = String::new();
        while std::time::Instant::now() < deadline {
            match request_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(l) if !l.trim().is_empty() => {
                    found = l;
                    break;
                }
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        found
    };
    assert!(!triple_line.is_empty(), "must read the triple line from A");

    // Find the correct pick and deliberately choose the wrong one.
    let triple_body = extract_emoji_body(&triple_line);
    let correct = cards
        .iter()
        .position(|c| extract_emoji_body(c) == triple_body)
        .expect("one card must match");
    let wrong_pick = ((correct + 1) % 3) + 1; // 1-based, different from correct

    // Write the wrong pick.
    if let Some(ref mut stdin) = allow_child.stdin {
        writeln!(stdin, "{wrong_pick}").expect("write wrong pick");
    }
    drop(allow_child.stdin.take());

    let allow_out = allow_child.wait_with_output().expect("wait grant allow");
    let _ = request_child.wait();

    // The grant allow command must exit with an error.
    assert!(
        !allow_out.status.success(),
        "grant allow with wrong pick must fail"
    );
    let stderr = String::from_utf8_lossy(&allow_out.stderr);
    assert!(
        stderr.contains("wrong") || stderr.contains("pick"),
        "stderr must mention the wrong pick; got: {stderr}"
    );

    // Neither trust store must hold the peer.
    let status_a = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["status", "--json"])
        .output()
        .expect("status A");
    let sa = String::from_utf8_lossy(&status_a.stdout);
    // A wrote no marker, so no link of either direction exists.
    assert!(
        sa.contains("\"control\":0") || sa.contains("\"control\": 0"),
        "A must show no control link after the wrong pick; got: {sa}"
    );

    let status_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["status", "--json"])
        .output()
        .expect("status B");
    let sb = String::from_utf8_lossy(&status_b.stdout);
    assert!(
        sb.contains("\"grant\":0") || sb.contains("\"grant\": 0"),
        "B must show no grant after the wrong pick; got: {sb}"
    );
}

/// After link, `point ping` from A prints 4 round-trip lines and a
/// summary. `point paths` prints one local row with the active marker.
/// `status` on both shows the peer online via the session. Then
/// `point remove` on B and `point ping` from A prints the recovery hint.
///
/// Falsification: skip the dial (remove the outbound dial path) -> ping
/// returns "no session" -> RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn ping_paths_and_remove_recovery() {
    let tmp_a = tempfile::TempDir::new().expect("tmp dir A");
    let tmp_b = tempfile::TempDir::new().expect("tmp dir B");

    let _svc_a = ServiceProcess::start(tmp_a.path());
    let _svc_b = ServiceProcess::start(tmp_b.path());

    std::thread::sleep(Duration::from_secs(4));

    // Get device IDs.
    let self_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["point", "self"])
        .output()
        .expect("point self B");
    let self_b_out = String::from_utf8_lossy(&self_b.stdout);
    let short_b = self_b_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for B")
        .to_string();

    let self_a = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["point", "self"])
        .output()
        .expect("point self A");
    let self_a_out = String::from_utf8_lossy(&self_a.stdout);
    let short_a = self_a_out
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .expect("must find short ID for A")
        .to_string();

    // Link A and B.
    let (mut request_child, request_rx) = spawn_control_request(tmp_a.path(), &short_b);

    let mut req_id = String::new();
    let poll_end = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < poll_end {
        std::thread::sleep(Duration::from_secs(2));
        let reqs_out = Command::cargo_bin("lptr")
            .unwrap()
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", tmp_b.path())
            .args(["grant", "requests"])
            .output()
            .expect("grant requests");
        let text = String::from_utf8_lossy(&reqs_out.stdout);
        if let Some(id) = text
            .lines()
            .find(|l| {
                l.split_whitespace()
                    .next()
                    .map(|w| w.len() == 8 && w.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or(false)
            })
            .and_then(|l| l.split_whitespace().next())
        {
            req_id = id.to_string();
            break;
        }
    }
    assert!(!req_id.is_empty(), "must find a request ID");

    let mut allow_child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["grant", "allow", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grant allow");

    let allow_stdout = allow_child.stdout.take().expect("allow stdout");
    let (allow_tx, allow_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(allow_stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    let _ = allow_tx.send(l);
                }
                Err(_) => break,
            }
        }
    });

    let mut cards: Vec<String> = Vec::new();
    let card_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < card_deadline {
        match allow_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains("Pick") {
                    break;
                }
                if line.starts_with("1)") || line.starts_with("2)") || line.starts_with("3)") {
                    cards.push(line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert_eq!(cards.len(), 3, "must read 3 card lines");

    let triple_line = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut found = String::new();
        while std::time::Instant::now() < deadline {
            match request_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(l) if !l.trim().is_empty() => {
                    found = l;
                    break;
                }
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        found
    };
    assert!(!triple_line.is_empty(), "must read the triple line from A");

    let triple_body = extract_emoji_body(&triple_line);
    let correct = cards
        .iter()
        .position(|c| extract_emoji_body(c) == triple_body)
        .expect("one card must match");
    let pick = correct + 1;

    if let Some(ref mut stdin) = allow_child.stdin {
        writeln!(stdin, "{pick}").expect("write pick");
    }
    drop(allow_child.stdin.take());

    let allow_out = allow_child.wait_with_output().expect("wait grant allow");
    assert!(allow_out.status.success(), "grant allow must succeed");
    let request_status = request_child.wait().expect("wait control request");
    assert!(request_status.success(), "control request must succeed");

    // Give the background browse time to see the linked peer.
    std::thread::sleep(Duration::from_secs(3));

    // --- point ping from A ---
    let ping_out = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["point", "ping", &short_b])
        .timeout(Duration::from_secs(30))
        .output()
        .expect("point ping");
    let ping_text = String::from_utf8_lossy(&ping_out.stdout);
    let ping_stderr = String::from_utf8_lossy(&ping_out.stderr);
    assert!(
        ping_out.status.success(),
        "point ping must succeed; stderr=[{ping_stderr}]"
    );
    // Count reply lines.
    let reply_lines: Vec<&str> = ping_text.lines().filter(|l| l.contains("reply")).collect();
    assert_eq!(
        reply_lines.len(),
        4,
        "must have 4 reply lines; got: {ping_text}"
    );
    assert!(
        ping_text.contains("4 probes sent, 4 received"),
        "summary must show 4/4; got: {ping_text}"
    );
    assert!(
        ping_text.contains("min="),
        "summary must have min; got: {ping_text}"
    );

    // --- point paths from A ---
    let paths_out = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["point", "paths", &short_b])
        .timeout(Duration::from_secs(30))
        .output()
        .expect("point paths");
    let paths_text = String::from_utf8_lossy(&paths_out.stdout);
    let paths_stderr = String::from_utf8_lossy(&paths_out.stderr);
    assert!(
        paths_out.status.success(),
        "point paths must succeed; stderr=[{paths_stderr}]"
    );
    assert!(
        paths_text.contains("local"),
        "must contain 'local' network; got: {paths_text}"
    );
    assert!(
        paths_text.contains("*"),
        "must contain the active-path marker; got: {paths_text}"
    );

    // --- status on both counts one online link ---
    // The `control list` and `grant list` commands arrive with their own
    // stories. The status overview holds the online count today.
    let status_a = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["status"])
        .output()
        .expect("status A");
    let status_a_text = String::from_utf8_lossy(&status_a.stdout);
    assert!(
        status_a_text.contains("1 online"),
        "A's status must count B as online; got: {status_a_text}"
    );

    let status_b = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["status"])
        .output()
        .expect("status B");
    let status_b_text = String::from_utf8_lossy(&status_b.stdout);
    assert!(
        status_b_text.contains("1 online"),
        "B's status must count A as online; got: {status_b_text}"
    );

    // --- point remove on B, then ping from A shows recovery hint ---
    let remove_out = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_b.path())
        .args(["point", "remove", &short_a])
        .output()
        .expect("point remove on B");
    assert!(remove_out.status.success(), "point remove must succeed");

    // Give the session a moment to close.
    std::thread::sleep(Duration::from_secs(2));

    let ping2_out = Command::cargo_bin("lptr")
        .unwrap()
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", tmp_a.path())
        .args(["point", "ping", &short_b])
        .timeout(Duration::from_secs(30))
        .output()
        .expect("point ping after remove");
    let ping2_stderr = String::from_utf8_lossy(&ping2_out.stderr);
    assert!(
        !ping2_out.status.success(),
        "point ping must fail after remove"
    );
    assert!(
        ping2_stderr.contains("rejected") || ping2_stderr.contains("remove"),
        "error must mention the recovery hint; got: {ping2_stderr}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_emoji_body_triple() {
        let line = "🐼 panda   🚲 bicycle   🌵 cactus - 30s";
        assert_eq!(
            extract_emoji_body(line),
            "🐼 panda   🚲 bicycle   🌵 cactus"
        );
    }

    #[test]
    fn extract_emoji_body_card() {
        let line = "2) 🐼 panda   🚲 bicycle   🌵 cactus";
        assert_eq!(
            extract_emoji_body(line),
            "🐼 panda   🚲 bicycle   🌵 cactus"
        );
    }

    #[test]
    fn extract_emoji_body_no_suffix() {
        let line = "🐼 panda   🚲 bicycle   🌵 cactus";
        assert_eq!(
            extract_emoji_body(line),
            "🐼 panda   🚲 bicycle   🌵 cactus"
        );
    }
}
