//! CLI tests for `lptr network list`, `lptr network local`, and locale
//! output.

mod common;

use common::{ServiceProcess, detail_field as view_field, host_ipv4_addresses, lptr_cmd};

/// The five local state words that the service can print. The list
/// mirrors the local arm of the production state enum.
const LOCAL_STATES: [&str; 5] = [
    "wifi",
    "ethernet",
    "no-point-nearby",
    "permission-off",
    "no-interface",
];

/// Return the single local state word in the output.
///
/// Panics when zero or more than one state word appears.
fn single_local_state(stdout: &str) -> &'static str {
    let matched: Vec<&'static str> = LOCAL_STATES
        .iter()
        .copied()
        .filter(|state| stdout.contains(state))
        .collect();
    assert_eq!(
        matched.len(),
        1,
        "the view must carry exactly one local state word: {stdout}"
    );
    matched[0]
}

/// Run `network local` until the discovery cache settles, then return
/// the output.
///
/// A service that stopped a moment ago still sits in the mDNS cache of
/// the host. A fresh service therefore counts one Point for about one
/// second, until the departure record reaches it. The helper repeats
/// the command until the discovery line reports no Point, or until the
/// budget ends. A live second Point holds the count above zero for the
/// whole budget, so a caller that expects an empty view still fails.
fn settled_local_view(data_dir: &std::path::Path) -> String {
    let budget = std::time::Duration::from_secs(10);
    let deadline = std::time::Instant::now() + budget;
    loop {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["network", "local"])
            .output()
            .expect("command must run");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        match view_field(&stdout, "Discovery").as_deref() {
            // No discovery line, or an empty result: the view settled.
            None | Some("no Point nearby") => return stdout,
            Some(_) => {}
        }
        if std::time::Instant::now() >= deadline {
            return stdout;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// A clean service shows exactly one profile row. The row is the Local
/// profile, it carries one state word, and its address is an address of
/// a real host interface.
///
/// Falsification: return the string "1.2.3.4" from `primary_ip` in
/// `lptr-daemon/src/network/local_status.rs` -> the shown address
/// belongs to no host interface and the membership assertion fails.
#[test]
fn single_local_row() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Data rows are all lines after the header. The header contains
    // uppercase column titles.
    let data_rows: Vec<&str> = stdout
        .lines()
        .skip(1) // skip header
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        data_rows.len(),
        1,
        "must have exactly one data row: {stdout}"
    );
    let row = data_rows[0];
    let columns: Vec<&str> = row.split_whitespace().collect();
    // The sole row must be the Local profile: the ID column and the
    // type column both read "local".
    assert_eq!(columns[0], "local", "the sole row must be Local: {row}");
    assert_eq!(columns[1], "local", "the type column must be local: {row}");
    // The row must contain one state word from the production set.
    let state = columns[2];
    assert!(
        LOCAL_STATES.contains(&state),
        "the local row must carry a state word: {row}"
    );

    if state == "no-interface" {
        // With no usable interface the row invents no address.
        assert_eq!(
            columns.len(),
            3,
            "the no-interface row must carry no address: {row}"
        );
        return;
    }

    // The address column must hold an address of a real host interface.
    // The test reads the host interface table itself, so the service
    // cannot pass with an invented address.
    let address = columns[3];
    let host = host_ipv4_addresses();
    assert!(
        !host.is_empty(),
        "the host must expose at least one IPv4 interface address"
    );
    assert!(
        host.iter().any(|h| h.address == address),
        "the shown address {address} must belong to a host interface; host addresses: {:?}",
        host.iter().map(|h| h.address.as_str()).collect::<Vec<_>>()
    );
}

/// An unknown-type entry from a registry file shows unsupported
/// through network list. This test runs in the no-default build:
/// it proves that the service reads and displays the unknown type
/// without any overlay stack compiled in.
///
/// Falsification: filter out unknown types during registry load -> the
/// frobnet row vanishes and this test fails.
#[test]
fn unknown_type_unsupported() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Plant a registry file with an unknown type before starting.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();

    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("unsupported"),
        "output must contain 'unsupported': {stdout}"
    );
    assert!(
        stdout.contains("frobnet"),
        "output must contain the unknown type: {stdout}"
    );
    // In the no-default build, no registry add path runs and no
    // rewrite occurs. The entry survives the read-back only.
    let content = std::fs::read_to_string(tmp.path().join("networks.json"))
        .expect("networks.json must exist");
    assert!(
        content.contains("frobnet"),
        "the frobnet entry must survive the service read-back: {content}"
    );
}

/// An unknown-type entry survives a registry rewrite. The rewrite is
/// provable: the add command succeeds, and the registry file gains the
/// new profile while it keeps the unknown entry.
///
/// The added profile is an EasyTier joiner that dials an unreachable
/// address in the documentation range. A joiner binds no listener, so
/// the add returns in about a second and no port is taken.
///
/// Falsification: filter out unknown types during the registry save in
/// `lptr-daemon/src/network/registry.rs` -> the frobnet entry vanishes
/// from the rewritten file and this test fails.
#[cfg(feature = "net-easytier")]
#[test]
fn unknown_type_survives_rewrite() {
    let tmp = tempfile::TempDir::new().unwrap();
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    let registry_path = tmp.path().join("networks.json");
    std::fs::write(
        &registry_path,
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    let before = std::fs::read_to_string(&registry_path).expect("networks.json must exist");

    let _svc = ServiceProcess::start(tmp.path());

    // Add a real profile. The add must succeed, otherwise no rewrite
    // happens and the test proves nothing.
    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "rewrite-et",
            "--network-id",
            "rewrite-net",
            "--secret-stdin",
            "--peer",
            "tcp://192.0.2.1:21010",
        ])
        .write_stdin("rewrite-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");
    assert!(
        add.status.success(),
        "the add must succeed so that a rewrite happens; exit={:?}",
        add.status.code()
    );

    // Re-read the file. The content must change (the rewrite happened)
    // and the unknown entry must survive it. The messages name no file
    // content: the file must never carry the network secret.
    let after = std::fs::read_to_string(&registry_path).expect("networks.json must exist");
    assert_ne!(before, after, "the add must rewrite the registry file");
    assert!(
        after.contains("rewrite-et"),
        "the rewritten file must carry the added profile"
    );
    assert!(
        after.contains("frobnet"),
        "the frobnet entry must survive the registry rewrite"
    );

    // Verify through the CLI. The timeout keeps a regression fast: a
    // service that a failed join blocks never answers this call.
    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(std::time::Duration::from_secs(20))
        .output()
        .expect("command must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("frobnet"),
        "the frobnet entry must still appear after rewrite: {stdout}"
    );
    assert!(
        stdout.contains("unsupported"),
        "the unknown type must still show unsupported: {stdout}"
    );
}

/// Locale output: the German locale shows translated text for the
/// `network list` header and for a failing `network add`; an
/// unsupported locale falls back to English word for word.
///
/// Falsification: change `error-secret-empty` in the German catalog ->
/// the German add-error assertion fails. Remove the German catalog ->
/// the header assertions fail.
#[test]
fn localized_output() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // German locale.
    let de_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "de_DE.UTF-8")
        .args(["network", "list"])
        .output()
        .expect("de command must run");
    let de_stdout = String::from_utf8_lossy(&de_output.stdout);

    // English baseline.
    let en_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("en command must run");
    let en_stdout = String::from_utf8_lossy(&en_output.stdout);

    // The German header must contain the translated column labels.
    assert!(
        de_stdout.contains("NETZWERK"),
        "German output must contain NETZWERK: {de_stdout}"
    );
    assert!(
        de_stdout.contains("TYP"),
        "German output must contain TYP: {de_stdout}"
    );
    assert!(
        de_stdout.contains("ZUSTAND"),
        "German output must contain ZUSTAND: {de_stdout}"
    );
    assert!(
        de_stdout.contains("ADRESSE"),
        "German output must contain ADRESSE: {de_stdout}"
    );

    // The English header must differ from the German header.
    let de_header = de_stdout.lines().next().unwrap_or("");
    let en_header = en_stdout.lines().next().unwrap_or("");
    assert_ne!(
        de_header, en_header,
        "German and English headers must differ"
    );

    // An add command that fails must use the German catalog. The
    // empty secret on stdin fails the add in every build, with no
    // network traffic and no feature dependency.
    let de_add_err = failing_add(tmp.path(), "de_DE.UTF-8");
    assert!(
        de_add_err.contains("Fehler:"),
        "the German add error must carry the German error prefix: {de_add_err}"
    );
    assert!(
        de_add_err.contains("das Secret ist leer; leite es an stdin weiter"),
        "the German add error must come from the German catalog: {de_add_err}"
    );

    // The same add under the C locale gives the English text.
    let en_add_err = failing_add(tmp.path(), "C");
    assert!(
        en_add_err.contains("error:"),
        "the English add error must carry the English error prefix: {en_add_err}"
    );
    assert!(
        en_add_err.contains("the secret is empty; pipe it to stdin"),
        "the English add error must come from the English catalog: {en_add_err}"
    );
    assert_ne!(
        de_add_err, en_add_err,
        "the German and the English add errors must differ"
    );

    // An unsupported locale falls back to English, word for word.
    let xx_add_err = failing_add(tmp.path(), "xx_XX.UTF-8");
    assert_eq!(
        xx_add_err, en_add_err,
        "an unsupported locale must fall back to the English add error"
    );

    // Unsupported locale falls back to English.
    let xx_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "xx_XX.UTF-8")
        .args(["network", "list"])
        .output()
        .expect("xx command must run");
    let xx_stdout = String::from_utf8_lossy(&xx_output.stdout);
    let xx_header = xx_stdout.lines().next().unwrap_or("");
    assert_eq!(
        xx_header, en_header,
        "an unsupported locale must fall back to English"
    );
}

/// Run a `network add` that must fail, and return its stderr.
///
/// The command sends an empty line to stdin, so the client rejects the
/// empty secret before it opens any connection. Every build reaches
/// this path.
fn failing_add(data_dir: &std::path::Path, locale: &str) -> String {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", locale)
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "locale-et",
            "--network-id",
            "locale-net",
            "--secret-stdin",
        ])
        .write_stdin("\n")
        .timeout(std::time::Duration::from_secs(20))
        .output()
        .expect("the add command must run");
    assert!(
        !output.status.success(),
        "an empty secret must fail the add command"
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `network local` on an active path shows the interface-type title,
/// the interface name, the host address, the discovery result, and
/// exactly one state word.
///
/// Falsification: print the interface name in place of the interface
/// type in `lptr/src/commands/network.rs` -> the title line carries no
/// interface type and the title assertion fails.
#[test]
fn active_path() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let stdout = settled_local_view(tmp.path());
    let state = single_local_state(&stdout);
    assert!(
        matches!(state, "wifi" | "ethernet" | "no-point-nearby"),
        "the case needs an active local path; the host reports {state}: {stdout}"
    );

    let host = host_ipv4_addresses();
    assert!(
        !host.is_empty(),
        "the host must expose at least one IPv4 interface address"
    );

    // The address line must hold an address of a real host interface.
    let address = view_field(&stdout, "Local IP")
        .unwrap_or_else(|| panic!("an active local view must carry the address line: {stdout}"));
    assert!(
        host.iter().any(|h| h.address == address),
        "the shown address {address} must belong to a host interface"
    );

    if state == "no-point-nearby" {
        // This state means the service found an address but no
        // interface type. The view must then invent neither the type
        // nor the name.
        assert!(
            view_field(&stdout, "Interface type").is_none(),
            "the no-point-nearby view must invent no interface type: {stdout}"
        );
        assert!(
            view_field(&stdout, "Interface name").is_none(),
            "the no-point-nearby view must invent no interface name: {stdout}"
        );
    } else {
        // The title line carries the interface type, and the type must
        // match the state word.
        let interface_type = view_field(&stdout, "Interface type").unwrap_or_else(|| {
            panic!("an active local view must carry the interface-type title: {stdout}")
        });
        let expected_type = if state == "wifi" { "Wi-Fi" } else { "Ethernet" };
        assert_eq!(
            interface_type, expected_type,
            "the interface-type title must match the state word {state}: {stdout}"
        );
        // The name line must carry a real host interface name.
        let interface_name = view_field(&stdout, "Interface name").unwrap_or_else(|| {
            panic!("an active local view must carry the interface name: {stdout}")
        });
        assert!(
            host.iter().any(|h| h.name == interface_name),
            "the shown interface name {interface_name} must belong to a host interface"
        );
    }

    // A clean host runs no second service, so the discovery line must
    // report no Point.
    let discovery = view_field(&stdout, "Discovery")
        .unwrap_or_else(|| panic!("an active local view must carry the discovery line: {stdout}"));
    assert_eq!(
        discovery, "no Point nearby",
        "a clean host must report no Point nearby: {stdout}"
    );

    // The permission fields belong to the permission-off state alone.
    assert!(
        view_field(&stdout, "Permission").is_none(),
        "an active local view must carry no permission field: {stdout}"
    );
    assert!(
        view_field(&stdout, "Settings").is_none(),
        "an active local view must carry no settings field: {stdout}"
    );
}

/// The local view reports exactly one state, and the fields that the
/// state does not own stay absent.
///
/// The production enum defines five local states. The test drives the
/// state that the host produces and asserts the full field set of that
/// state. Reachable states on a test host: `wifi` and `ethernet` (a host
/// with a route through a wireless or a wired interface) and
/// `no-point-nearby` (a host whose route uses an interface that the
/// detector does not classify).
///
/// Excluded states, with the reason:
/// - `permission-off`: no code path builds it. The macOS local-network
///   permission check is not implemented.
/// - `no-interface`: it needs a host with no route at all. A test
///   process cannot remove the host route.
///
/// The unit tests of `lptr-daemon/src/network/local_status.rs` drive
/// every reachable state, including `no-interface`, through the view
/// builder.
///
/// Falsification: return `Some(discovered_count as u64)` in the
/// no-interface branch of `view_from_probe` -> the no-interface arm
/// finds a discovery line and fails. For the active arms: return a
/// fixed interface name from `detect_interface` -> the name belongs to
/// no host interface and `active_path` fails.
#[test]
fn failure_states() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let stdout = settled_local_view(tmp.path());
    let state = single_local_state(&stdout);

    match state {
        "wifi" | "ethernet" => {
            // An active path: address, interface, and discovery result
            // are present; the permission fields stay absent.
            assert!(
                view_field(&stdout, "Local IP").is_some(),
                "an active state must show the host address: {stdout}"
            );
            assert!(
                view_field(&stdout, "Interface name").is_some(),
                "an active state must show the interface name: {stdout}"
            );
            assert_eq!(
                view_field(&stdout, "Discovery").as_deref(),
                Some("no Point nearby"),
                "a clean host must report no Point nearby: {stdout}"
            );
            assert!(
                view_field(&stdout, "Permission").is_none(),
                "an active state must carry no permission field: {stdout}"
            );
            assert!(
                view_field(&stdout, "Settings").is_none(),
                "an active state must carry no settings field: {stdout}"
            );
        }
        "no-point-nearby" => {
            // The detector found no interface type, so the view keeps
            // the address but invents no interface.
            assert!(
                view_field(&stdout, "Local IP").is_some(),
                "the no-point-nearby state must show the host address: {stdout}"
            );
            assert!(
                view_field(&stdout, "Interface type").is_none(),
                "the no-point-nearby state must invent no interface type: {stdout}"
            );
            assert!(
                view_field(&stdout, "Interface name").is_none(),
                "the no-point-nearby state must invent no interface name: {stdout}"
            );
            assert_eq!(
                view_field(&stdout, "Discovery").as_deref(),
                Some("no Point nearby"),
                "a clean host must report no Point nearby: {stdout}"
            );
        }
        "permission-off" => {
            // The permission state names the permission and the
            // settings path, and invents no address.
            assert!(
                view_field(&stdout, "Permission").is_some(),
                "the permission-off state must name the permission: {stdout}"
            );
            assert!(
                view_field(&stdout, "Local IP").is_none(),
                "the permission-off state must invent no address: {stdout}"
            );
        }
        "no-interface" => {
            // The failure state invents no interface, no address, and
            // no discovery result.
            assert!(
                view_field(&stdout, "Interface type").is_none(),
                "the no-interface state must invent no interface type: {stdout}"
            );
            assert!(
                view_field(&stdout, "Interface name").is_none(),
                "the no-interface state must invent no interface name: {stdout}"
            );
            assert!(
                view_field(&stdout, "Local IP").is_none(),
                "the no-interface state must invent no address: {stdout}"
            );
            assert!(
                view_field(&stdout, "Discovery").is_none(),
                "the no-interface state must carry no discovery result: {stdout}"
            );
        }
        other => panic!("unknown local state word {other}: {stdout}"),
    }
}

/// When a second service runs on the same host, the discovery cache
/// contains one Point and the output shows "1 Point(s) nearby".
///
/// The test also holds the peer-scoped discovery signal. The service
/// prints one `discovered: <short id>` line on stderr the first time an
/// identity enters its discovery cache. A test waits for that line
/// instead of an aggregate count, because the line names the peer.
///
/// Falsification: hardcode the discovery text to "no Point nearby"
/// -> the count assertion fails. Delete the discovery line in the
/// production insert path -> the stderr assertion fails.
#[test]
fn found_points_branch() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    // The second service is the peer. Read its short Device ID: the
    // discovery line of the first service must name it.
    let short2 = short_device_id(tmp2.path());
    let line = format!("discovered: {short2}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut announced = false;
    while std::time::Instant::now() < deadline {
        if svc1.captured_stderr().iter().any(|l| l.contains(&line)) {
            announced = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(
        announced,
        "the first service must print [{line}] when the peer enters its \
         discovery cache; stderr: {:?}",
        svc1.captured_stderr()
    );

    let output = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["network", "local"])
        .output()
        .expect("command must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Read the count from the discovery line. The zero text says "no
    // Point nearby" and carries no number, so a zero report fails here.
    let count = discovered_count(&stdout);
    assert!(
        count >= 1,
        "with a second service the discovery must count at least one Point: {stdout}"
    );
}

/// Return the short Device ID of the service in `data_dir`.
///
/// `point self` prints the full 52-character ID on the "Point ID" line.
/// The discovery line and the POINT column hold the short form, so the
/// helper parses the ID and calls `DeviceId::short`.
fn short_device_id(data_dir: &std::path::Path) -> String {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("point self must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let full = stdout
        .lines()
        .find(|l| l.contains("ID:"))
        .and_then(|l| l.split_whitespace().last())
        .unwrap_or_else(|| panic!("`point self` must print a Point ID: {stdout}"));
    lptr_identity::DeviceId::parse(full)
        .unwrap_or_else(|e| panic!("`point self` must print a full Device ID [{full}]: {e}"))
        .short()
}

/// Read the Point count from the discovery line of `network local`.
///
/// Returns zero when the line is absent or carries no number.
fn discovered_count(stdout: &str) -> u32 {
    stdout
        .lines()
        .find_map(|line| {
            let value = line.split_once(": ")?.1.trim();
            let (number, rest) = value.split_once(' ')?;
            if !rest.contains("nearby") {
                return None;
            }
            number.parse::<u32>().ok()
        })
        .unwrap_or(0)
}
