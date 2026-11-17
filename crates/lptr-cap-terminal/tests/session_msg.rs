//! Tests for the messages of the session protocol.
//!
//! Every field of a message comes from the peer. The codec checks the
//! body size before it reads, and every field bound after it reads. The
//! hostile bodies of this file come from a peer that does not run this
//! codec, so the tests build them by hand.

use std::collections::BTreeSet;

use ciborium::Value;
use lptr_cap_terminal::session_msg::{
    ChildEnd, ChildSummary, ClientInfo, ClientKind, ControllerInfo, Cursor, HolderState, Joined,
    MAX_BODY_BYTES, MAX_CELL_TEXT_BYTES, MAX_DATA_BYTES, MAX_LABEL_BYTES, MAX_NAME_BYTES,
    MAX_NAME_CHARS, MAX_SELECTOR_BYTES, MAX_WORDS, NameError, ScrollbackAnswer, ScrollbackError,
    ScrollbackJoin, SessionMsg, SessionMsgError, SessionSummary, ShellEnd, SnapshotHead,
    check_session_name, check_session_selector, decode, encode, id_selector, split_handle,
    split_scrollback, split_session_info, split_sessions, split_snapshot, split_watch_list,
};
use lptr_cap_terminal::session_msg::{
    KIND_AGENT, KIND_TERMINAL, MAX_COMMAND_BYTES, MAX_ENV_NAME_BYTES, MAX_PATH_BYTES,
    MAX_PROGRAM_VARS, PaneProgram,
};

/// A Controller identity for the samples.
fn controller(name: &str) -> ControllerInfo {
    ControllerInfo {
        id: "a".repeat(52),
        short_id: "a".repeat(12),
        name: name.to_string(),
    }
}

/// A session summary for the samples.
fn summary() -> SessionSummary {
    SessionSummary {
        id: "0a1b2c3d".to_string(),
        name: "build".to_string(),
        shell: "/bin/bash".to_string(),
        start_dir: "/home/user".to_string(),
        created: 1_790_000_000_000,
        creator: controller("laptop"),
        shell_pid: 4242,
        attached: 2,
        state: "running".to_string(),
        kind: "terminal".to_string(),
        agent: None,
        command: None,
    }
}

/// An exec child for the samples.
fn child(end: Option<ChildEnd>) -> ChildSummary {
    ChildSummary {
        id: "11223344".to_string(),
        session: "0a1b2c3d".to_string(),
        handle: Some("build:1".to_string()),
        controller: controller("phone"),
        command: "make test".to_string(),
        cwd: "/src".to_string(),
        pid: 777,
        created: 1_790_000_000_000,
        end,
        ephemeral: false,
    }
}

/// One sample of every message, with optional fields set and unset.
fn every_message() -> Vec<SessionMsg> {
    let every_byte: Vec<u8> = (0..=255u8).collect();
    vec![
        SessionMsg::SessionNew {
            name: Some("build".to_string()),
            cwd: Some("/tmp".to_string()),
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            attach: true,
            controller: Some(controller("laptop")),
            kind: None,
            agent: None,
            program: None,
        },
        SessionMsg::SessionNew {
            name: None,
            cwd: None,
            shell: None,
            cols: 120,
            rows: 40,
            attach: false,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        },
        SessionMsg::SessionAttach {
            session: "build".to_string(),
            cols: Some(100),
            rows: Some(30),
            control: false,
            controller: None,
            rejoin: None,
        },
        SessionMsg::SessionAttach {
            session: "0a1b2c3d".to_string(),
            cols: None,
            rows: None,
            control: true,
            controller: Some(controller("laptop")),
            rejoin: Some(7),
        },
        SessionMsg::SessionList { controller: None },
        SessionMsg::SessionShow {
            session: "build".to_string(),
            controller: Some(controller("laptop")),
        },
        SessionMsg::SessionStop {
            session: "build".to_string(),
            controller: None,
        },
        SessionMsg::ExecStart {
            session: Some("build".to_string()),
            run_async: true,
            words: vec!["echo".to_string(), "a  b".to_string()],
            cwd: Some("/".to_string()),
            controller: None,
        },
        SessionMsg::ExecStart {
            session: None,
            run_async: false,
            words: vec!["id".to_string()],
            cwd: None,
            controller: Some(controller("laptop")),
        },
        SessionMsg::ExecResult {
            handle: "build:12".to_string(),
            controller: None,
        },
        SessionMsg::Hello {
            min: 1,
            max: 3,
            build: "0.1.0".to_string(),
        },
        SessionMsg::Watch {},
        SessionMsg::Input {
            pane: 3,
            data: b"ls -l\r".to_vec(),
        },
        SessionMsg::Resize {
            cols: 132,
            rows: 50,
        },
        SessionMsg::Scrollback {
            id: 9,
            pane: 3,
            start: 0,
            count: 100,
        },
        SessionMsg::Continue {},
        SessionMsg::Detach {},
        SessionMsg::ExecStop {},
        SessionMsg::SessionStarted {
            session: "0a1b2c3d".to_string(),
            name: "0".to_string(),
            pane: 1,
        },
        SessionMsg::Attached {
            session: "0a1b2c3d".to_string(),
            name: "build".to_string(),
            pane: 1,
            client: 7,
        },
        SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary()],
            children: Vec::new(),
            more: true,
        },
        SessionMsg::SessionsMore {
            list: vec![summary(), summary()],
            children: Vec::new(),
            more: false,
        },
        SessionMsg::Sessions {
            holder: HolderState::Running,
            list: vec![summary()],
            children: vec![child(None), child(Some(ChildEnd::Code(2)))],
            more: true,
        },
        SessionMsg::SessionsMore {
            list: Vec::new(),
            children: vec![child(Some(ChildEnd::Signal(9)))],
            more: false,
        },
        SessionMsg::Sessions {
            holder: HolderState::NeedsRestart,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        },
        SessionMsg::Sessions {
            holder: HolderState::Absent,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        },
        SessionMsg::SessionInfo {
            session: summary(),
            clients: vec![
                ClientInfo {
                    client: 1,
                    controller: controller("laptop"),
                    attached: 1_790_000_000_500,
                    kind: ClientKind::Interactive,
                },
                ClientInfo {
                    client: 2,
                    controller: controller("phone"),
                    attached: 1_790_000_000_900,
                    kind: ClientKind::Control,
                },
            ],
            children: vec![
                child(None),
                child(Some(ChildEnd::Code(3))),
                child(Some(ChildEnd::Signal(15))),
            ],
            more: true,
        },
        SessionMsg::SessionInfoMore {
            clients: Vec::new(),
            children: vec![child(None)],
            more: false,
        },
        SessionMsg::SessionStopped {
            session: "0a1b2c3d".to_string(),
            shell_end: ShellEnd::Signal(1),
        },
        SessionMsg::SessionStopped {
            session: "0a1b2c3d".to_string(),
            shell_end: ShellEnd::Code(0),
        },
        SessionMsg::SessionStopped {
            session: "0a1b2c3d".to_string(),
            shell_end: ShellEnd::RunningPid(31337),
        },
        SessionMsg::ExecStarted {
            id: "11223344".to_string(),
            handle: None,
        },
        SessionMsg::ExecStarted {
            id: "11223344".to_string(),
            handle: Some("build:1".to_string()),
        },
        SessionMsg::ExecQueued {
            id: "11223344".to_string(),
            handle: "build:1".to_string(),
        },
        SessionMsg::ExecOutput {
            fd: 1,
            data: every_byte.clone(),
        },
        SessionMsg::ExecOutput {
            fd: 2,
            data: Vec::new(),
        },
        SessionMsg::ExecExit {
            code: Some(5),
            signal: None,
        },
        SessionMsg::ExecExit {
            code: None,
            signal: Some(9),
        },
        SessionMsg::Output {
            pane: 1,
            data: every_byte.clone(),
        },
        SessionMsg::Snapshot {
            pane: 1,
            cols: 80,
            rows: 24,
            cursor: Cursor { col: 4, row: 23 },
            modes: 0b1011,
            data: b"\x1b[H\x1b[2Jhello".to_vec(),
            more: false,
        },
        SessionMsg::SnapshotMore {
            pane: 1,
            data: every_byte,
            more: true,
        },
        SessionMsg::Resized {
            pane: 1,
            cols: 100,
            rows: 30,
        },
        SessionMsg::Pause { pane: 1 },
        SessionMsg::ScrollbackLines {
            id: 9,
            pane: 1,
            data: b"\x1b[31mred\x1b[0m\n\nplain\nla".to_vec(),
            more: true,
        },
        SessionMsg::ScrollbackMore {
            id: 9,
            data: b"st\n".to_vec(),
            more: false,
        },
        SessionMsg::PaneExit {
            pane: 1,
            code: Some(4),
            signal: None,
        },
        SessionMsg::PaneExit {
            pane: 1,
            code: None,
            signal: Some(1),
        },
        SessionMsg::SessionExit {
            session: "0a1b2c3d".to_string(),
            reason: "shell_exit".to_string(),
        },
        SessionMsg::Detached {
            reason: "detach".to_string(),
        },
        SessionMsg::Error {
            code: "session_not_found".to_string(),
            id: None,
        },
        SessionMsg::Error {
            code: "control_client".to_string(),
            id: Some(9),
        },
        SessionMsg::SessionAdded { session: summary() },
        SessionMsg::SessionChanged { session: summary() },
        SessionMsg::SessionRemoved {
            session: "0a1b2c3d".to_string(),
        },
        SessionMsg::ChildAdded { child: child(None) },
        SessionMsg::ChildAdded {
            child: ChildSummary {
                handle: None,
                ephemeral: true,
                ..child(None)
            },
        },
        SessionMsg::ChildRemoved {
            id: "11223344".to_string(),
            end: None,
        },
        SessionMsg::ChildRemoved {
            id: "11223344".to_string(),
            end: Some(ChildEnd::Signal(15)),
        },
        SessionMsg::ChildRemoved {
            id: "11223344".to_string(),
            end: Some(ChildEnd::Code(5)),
        },
        SessionMsg::ChildEndSeen {
            id: "11223344".to_string(),
        },
        SessionMsg::ChildStop {
            id: "11223344".to_string(),
        },
        SessionMsg::ChildStopped {
            id: "11223344".to_string(),
            end: ChildEnd::Signal(15),
        },
        SessionMsg::ChildStopped {
            id: "11223344".to_string(),
            end: ChildEnd::Code(9),
        },
        SessionMsg::SessionNew {
            name: Some("task-1".to_string()),
            cwd: Some("/work".to_string()),
            shell: None,
            cols: 80,
            rows: 24,
            attach: false,
            controller: Some(controller("laptop")),
            kind: Some(KIND_AGENT.to_string()),
            agent: Some("codex-work".to_string()),
            program: Some(PaneProgram {
                path: "/usr/bin/codex".to_string(),
                args: vec!["--profile".to_string(), "work".to_string()],
                env: vec![("CODEX_HOME".to_string(), "/h".to_string())],
            }),
        },
        SessionMsg::SessionInput {
            session: "$0a1b2c3d".to_string(),
            data: (0..=255u8).collect(),
        },
        SessionMsg::SessionInputDone {
            session: "0a1b2c3d".to_string(),
        },
        SessionMsg::HolderRestart {
            exe: "/usr/local/bin/lptr".to_string(),
            force: true,
            dry_run: false,
        },
        SessionMsg::HolderRestarted {
            before: "0.1.0".to_string(),
            after: "0.2.0".to_string(),
            sessions: 20,
            millis: 1_234,
            running: Some(true),
            forced: Some(false),
        },
        SessionMsg::HolderStop {
            force: false,
            dry_run: true,
        },
        SessionMsg::HolderStopped {
            stopped: true,
            running: None,
            sessions: Vec::new(),
            more: false,
        },
        SessionMsg::HolderStopped {
            stopped: false,
            running: Some(true),
            sessions: vec![lptr_cap_terminal::session_msg::SessionRef {
                id: "3fa9c01b".to_string(),
                name: "alpha".to_string(),
                kind: "terminal".to_string(),
            }],
            more: true,
        },
        SessionMsg::HolderStoppedMore {
            sessions: vec![lptr_cap_terminal::session_msg::SessionRef {
                id: "0c1d2e3f".to_string(),
                name: "task-1".to_string(),
                kind: KIND_AGENT.to_string(),
            }],
            more: false,
        },
        SessionMsg::HolderRestartChecked {
            passed: false,
            code: Some("state_version".to_string()),
            running: Some(true),
            before: Some("0.1.0".to_string()),
            after: Some("0.2.0".to_string()),
            sessions: vec![lptr_cap_terminal::session_msg::SessionRef {
                id: "3fa9c01b".to_string(),
                name: "alpha".to_string(),
                kind: "terminal".to_string(),
            }],
            more: true,
        },
        SessionMsg::HolderRestartCheckedMore {
            sessions: vec![lptr_cap_terminal::session_msg::SessionRef {
                id: "0c1d2e3f".to_string(),
                name: "task-1".to_string(),
                kind: KIND_AGENT.to_string(),
            }],
            more: false,
        },
        SessionMsg::HolderRestarting { client: Some(3) },
        SessionMsg::HolderRestarting { client: None },
        SessionMsg::SessionAdded {
            session: SessionSummary {
                kind: KIND_AGENT.to_string(),
                agent: Some("codex-work".to_string()),
                command: Some("/usr/bin/codex --profile work".to_string()),
                ..summary()
            },
        },
    ]
}

/// The type words of the session protocol, as the specification names
/// them.
const TYPE_WORDS: [&str; 55] = [
    "session_input",
    "session_input_done",
    "holder_restart",
    "holder_restarted",
    "holder_restart_checked",
    "holder_restart_checked_more",
    "holder_stop",
    "holder_stopped",
    "holder_stopped_more",
    "holder_restarting",
    "session_new",
    "session_attach",
    "session_list",
    "session_show",
    "session_stop",
    "exec_start",
    "exec_result",
    "hello",
    "watch",
    "child_end_seen",
    "child_stop",
    "child_stopped",
    "input",
    "resize",
    "scrollback",
    "continue",
    "detach",
    "exec_stop",
    "session_started",
    "attached",
    "sessions",
    "sessions_more",
    "session_info",
    "session_info_more",
    "session_stopped",
    "exec_started",
    "exec_queued",
    "exec_output",
    "exec_exit",
    "output",
    "snapshot",
    "snapshot_more",
    "resized",
    "pause",
    "scrollback_lines",
    "scrollback_more",
    "pane_exit",
    "session_exit",
    "detached",
    "error",
    "session_added",
    "session_removed",
    "session_changed",
    "child_added",
    "child_removed",
];

/// Encode a CBOR value by hand, without the checks of the codec.
fn raw(value: Value) -> Vec<u8> {
    let mut body = Vec::new();
    ciborium::into_writer(&value, &mut body).expect("the raw body must encode");
    body
}

/// Build a CBOR map from text keys.
fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (Value::Text(key.to_string()), value))
            .collect(),
    )
}

/// Read the `type` field of an encoded body.
fn type_of(body: &[u8]) -> String {
    let value: Value = ciborium::from_reader(body).expect("the body must be CBOR");
    let Value::Map(entries) = value else {
        panic!("the body must be a map");
    };
    entries
        .into_iter()
        .find_map(|(key, value)| match (key, value) {
            (Value::Text(key), Value::Text(word)) if key == "type" => Some(word),
            _ => None,
        })
        .expect("the body must carry a type")
}

/// Every message round-trips as one CBOR body under its own type word.
///
/// The samples cover every message of the protocol, and every optional
/// field set and unset. Each body is a map whose `type` field holds the
/// word of the specification.
///
/// Falsification: rename the `Continue` variant to `Resume`
/// (`src/session_msg.rs`). Its body then carries `resume`, and the word
/// assertion goes RED.
#[test]
fn every_message_round_trips() {
    let messages = every_message();
    let mut seen = BTreeSet::new();
    for msg in messages {
        let body =
            encode(&msg).unwrap_or_else(|error| panic!("{} must encode: {error}", msg.kind()));
        assert!(body.len() <= MAX_BODY_BYTES);
        assert_eq!(type_of(&body), msg.kind(), "the type word of {msg:?}");
        let back =
            decode(&body).unwrap_or_else(|error| panic!("{} must decode: {error}", msg.kind()));
        assert_eq!(back, msg, "{} must round-trip", msg.kind());
        seen.insert(msg.kind());
    }
    let expected: BTreeSet<&str> = TYPE_WORDS.into_iter().collect();
    assert_eq!(seen, expected, "the samples must cover every message");
}

/// Byte fields ride as CBOR byte strings.
///
/// The byte string form keeps one output block small on the wire: 256
/// bytes of data plus a small head.
///
/// Falsification: drop `with = "serde_bytes"` from the data field of
/// `Output`. The body then carries a list of numbers, and the length
/// assertion goes RED.
#[test]
fn byte_fields_ride_as_byte_strings() {
    let data: Vec<u8> = (0..=255u8).collect();
    for msg in [
        SessionMsg::Output {
            pane: 1,
            data: data.clone(),
        },
        SessionMsg::Input {
            pane: 1,
            data: data.clone(),
        },
        SessionMsg::ExecOutput {
            fd: 1,
            data: data.clone(),
        },
        SessionMsg::ScrollbackMore {
            id: 1,
            data: data.clone(),
            more: false,
        },
    ] {
        let body = encode(&msg).expect("the message must encode");
        assert!(
            body.len() < 300,
            "{} must carry bytes as a byte string: {} bytes",
            msg.kind(),
            body.len()
        );
    }
}

/// The byte blocks of `input`, `output`, and `exec_output` carry a bound.
///
/// The exact bound passes both ways. One byte more fails the encode, and
/// a hostile body with one byte more fails the decode.
///
/// Falsification: remove the data bound of `Input` and `Output` in
/// `SessionMsg::check`. The two refusals then go RED.
#[test]
fn data_blocks_carry_the_bound() {
    for kind in ["input", "output", "exec_output"] {
        let build = |len: usize| match kind {
            "input" => SessionMsg::Input {
                pane: 1,
                data: vec![b'x'; len],
            },
            "output" => SessionMsg::Output {
                pane: 1,
                data: vec![b'x'; len],
            },
            _ => SessionMsg::ExecOutput {
                fd: 1,
                data: vec![b'x'; len],
            },
        };
        let at_bound = build(MAX_DATA_BYTES);
        let body = encode(&at_bound).expect("the exact bound must encode");
        assert_eq!(
            decode(&body).expect("the exact bound must decode"),
            at_bound
        );

        match encode(&build(MAX_DATA_BYTES + 1)) {
            Err(SessionMsgError::FieldTooLong { field, len, limit }) => {
                assert_eq!(
                    (field, len, limit),
                    ("data", MAX_DATA_BYTES + 1, MAX_DATA_BYTES)
                );
            }
            other => panic!("expected the data bound of {kind}, got {other:?}"),
        }

        let mut entries = vec![("type", Value::Text(kind.to_string()))];
        if kind == "exec_output" {
            entries.push(("fd", Value::Integer(1.into())));
        } else {
            entries.push(("pane", Value::Integer(1.into())));
        }
        entries.push(("data", Value::Bytes(vec![b'x'; MAX_DATA_BYTES + 1])));
        match decode(&raw(map(entries))) {
            Err(SessionMsgError::FieldTooLong {
                field: "data", len, ..
            }) => {
                assert_eq!(len, MAX_DATA_BYTES + 1)
            }
            other => panic!("expected the data bound of {kind} on decode, got {other:?}"),
        }
    }
}

/// A body larger than one frame body fails both ways.
///
/// Falsification: remove the length check at the start of `decode`. The
/// hostile body then decodes, and the first match goes RED.
#[test]
fn body_over_one_frame_rejected() {
    let hostile = raw(map(vec![
        ("type", Value::Text("snapshot_more".to_string())),
        ("pane", Value::Integer(1.into())),
        ("data", Value::Bytes(vec![0u8; MAX_BODY_BYTES])),
        ("more", Value::Bool(false)),
    ]));
    match decode(&hostile) {
        Err(SessionMsgError::BodyTooLong { len }) => assert_eq!(len, hostile.len()),
        other => panic!("expected the body bound, got {other:?}"),
    }

    let oversize = SessionMsg::SnapshotMore {
        pane: 1,
        data: vec![0u8; MAX_BODY_BYTES],
        more: false,
    };
    assert!(matches!(
        encode(&oversize),
        Err(SessionMsgError::BodyTooLong { .. })
    ));
}

/// Session names follow the name rules.
///
/// A name holds 1 to 64 characters, no `:`, no `.`, no control
/// character, and no leading `-` or `$`. The count is in characters, so 64
/// characters of three bytes each pass. A request with a bad name fails
/// the decode as well.
///
/// Falsification: drop the `.` arm of `check_session_name`. The name
/// `a.b` then passes, and its assertion goes RED.
#[test]
fn session_names_follow_the_rules() {
    for good in ["0", "build", "work-2", "a_b", "日本", "0a1b2c3d", "x-"] {
        assert_eq!(check_session_name(good), Ok(()), "{good:?} must pass");
    }
    assert_eq!(check_session_name(&"n".repeat(MAX_NAME_CHARS)), Ok(()));
    let wide = "語".repeat(MAX_NAME_CHARS);
    assert_eq!(wide.len(), 3 * MAX_NAME_CHARS);
    assert_eq!(
        check_session_name(&wide),
        Ok(()),
        "the count is in characters"
    );

    let cases: [(&str, NameError); 10] = [
        ("", NameError::Empty),
        ("a:b", NameError::Colon),
        ("a.b", NameError::Dot),
        ("-x", NameError::LeadingDash),
        ("$x", NameError::LeadingDollar),
        ("a\tb", NameError::Control),
        ("a\u{7f}", NameError::Control),
        ("a\u{85}b", NameError::Control),
        ("a\nb", NameError::Control),
        ("\u{1b}[31m", NameError::Control),
    ];
    for (name, expected) in cases {
        assert_eq!(check_session_name(name), Err(expected), "{name:?}");
    }
    let long = "n".repeat(MAX_NAME_CHARS + 1);
    assert_eq!(
        check_session_name(&long),
        Err(NameError::TooLong {
            chars: MAX_NAME_CHARS + 1
        })
    );

    // The rule holds on the way in.
    for (name, expected) in [
        ("a:b", NameError::Colon),
        ("-x", NameError::LeadingDash),
        (long.as_str(), NameError::TooLong { chars: 65 }),
    ] {
        let body = raw(map(vec![
            ("type", Value::Text("session_new".to_string())),
            ("name", Value::Text(name.to_string())),
            ("cols", Value::Integer(80.into())),
            ("rows", Value::Integer(24.into())),
            ("attach", Value::Bool(false)),
        ]));
        assert_eq!(
            decode(&body),
            Err(SessionMsgError::Name(expected)),
            "{name:?}"
        );
        let body = raw(map(vec![
            ("type", Value::Text("session_attach".to_string())),
            ("session", Value::Text(name.to_string())),
            ("control", Value::Bool(false)),
        ]));
        assert_eq!(
            decode(&body),
            Err(SessionMsgError::Name(expected)),
            "{name:?}"
        );
    }
}

/// A selector is a name, or `$` and an ID.
///
/// A selector without `$` meets the name rules. A selector of `$` and an
/// ID passes. A `$` with a rest that is no ID passes as well, also a rest
/// longer than a name. The holder finds no session for it and answers
/// `session_not_found`. Only the transport bound limits a `$` selector:
/// 256 bytes and no control character. A peer request with a `$` word of
/// 65 characters decodes. A peer request over the bound, or with a
/// control character, fails the decode. A `session_new` whose name starts
/// with `$` fails the decode too.
///
/// Falsification: let `check_session_selector` check a `$` selector with
/// the name rules. The selector `$0a1b2c3d` then fails with
/// `LeadingDollar`, and its assertion goes RED. Let it bound the rest of
/// a `$` selector by the name length, and the long word goes RED.
#[test]
fn selectors_follow_the_rules() {
    assert_eq!(id_selector("0a1b2c3d"), "$0a1b2c3d");
    for good in [
        "build",
        "20260925",
        "$0a1b2c3d",
        "$",
        "$a:b",
        "$-x",
        "$build",
    ] {
        assert_eq!(check_session_selector(good), Ok(()), "{good:?} must pass");
    }
    let long = format!("${}", "f".repeat(MAX_NAME_CHARS + 1));
    let widest = format!("${}", "f".repeat(MAX_SELECTOR_BYTES - 1));
    for good in [long.as_str(), widest.as_str()] {
        assert_eq!(check_session_selector(good), Ok(()), "{good:?} must pass");
    }
    let over = format!("${}", "f".repeat(MAX_SELECTOR_BYTES));
    for (selector, expected) in [
        ("a:b", NameError::Colon),
        ("", NameError::Empty),
        ("$0a1b\n2c3d", NameError::Control),
        (
            over.as_str(),
            NameError::SelectorTooLong {
                bytes: MAX_SELECTOR_BYTES + 1,
            },
        ),
    ] {
        assert_eq!(
            check_session_selector(selector),
            Err(expected),
            "{selector:?}"
        );
    }
    for selector in ["$0a1b2c3d", "$a:b", long.as_str()] {
        let request = SessionMsg::SessionShow {
            session: selector.to_string(),
            controller: None,
        };
        let body = encode(&request).expect("the selector must encode");
        assert_eq!(decode(&body), Ok(request), "{selector:?}");
    }
    let body = raw(map(vec![
        ("type", Value::Text("session_stop".to_string())),
        ("session", Value::Text("$0a1b\u{1b}2c3d".to_string())),
    ]));
    assert_eq!(
        decode(&body),
        Err(SessionMsgError::Name(NameError::Control)),
        "a peer selector with a control character"
    );
    let body = raw(map(vec![
        ("type", Value::Text("session_new".to_string())),
        ("name", Value::Text("$x".to_string())),
        ("cols", Value::Integer(80.into())),
        ("rows", Value::Integer(24.into())),
        ("attach", Value::Bool(false)),
    ]));
    assert_eq!(
        decode(&body),
        Err(SessionMsgError::Name(NameError::LeadingDollar)),
        "a peer name that starts with $"
    );
}

/// A handle is `<session>:<n>`, with `n` from 1.
///
/// Falsification: drop the leading-zero check of `split_handle`. The
/// handle `work:03` then passes, and its assertion goes RED.
#[test]
fn handles_follow_the_rules() {
    assert_eq!(split_handle("work:3"), Ok(("work", 3)));
    assert_eq!(split_handle("0:1"), Ok(("0", 1)));
    assert_eq!(
        split_handle("build:18446744073709551615"),
        Ok(("build", u64::MAX))
    );
    for bad in [
        "work",
        "work:",
        ":3",
        "work:0",
        "work:03",
        "work:+3",
        "work:-3",
        "work:x",
        "work:1:2",
        "a.b:1",
        "-w:1",
        "work: 3",
        "work:18446744073709551616",
    ] {
        assert!(
            matches!(
                split_handle(bad),
                Err(SessionMsgError::HandleInvalid { .. })
            ),
            "{bad:?} must fail"
        );
    }
    let body = raw(map(vec![
        ("type", Value::Text("exec_result".to_string())),
        ("handle", Value::Text("work:0".to_string())),
    ]));
    assert!(matches!(
        decode(&body),
        Err(SessionMsgError::HandleInvalid { .. })
    ));
}

/// The words, the command text, and the directory of an exec carry a
/// bound. An asynchronous exec without a session never crosses the codec.
///
/// Falsification: drop the word count check of `check_words`. The
/// refusal of too many words then goes RED. Drop the session check of an
/// asynchronous exec: the two refusals of that request go RED.
#[test]
fn exec_start_carries_the_bounds() {
    let start = |words: Vec<String>, cwd: Option<String>| SessionMsg::ExecStart {
        session: None,
        run_async: false,
        words,
        cwd,
        controller: None,
    };
    assert_eq!(
        encode(&start(Vec::new(), None)),
        Err(SessionMsgError::NoWords)
    );
    assert_eq!(
        encode(&start(vec!["x".to_string(); MAX_WORDS + 1], None)),
        Err(SessionMsgError::TooManyWords {
            count: MAX_WORDS + 1
        })
    );
    assert_eq!(
        encode(&start(vec!["y".repeat(MAX_COMMAND_BYTES + 1)], None)),
        Err(SessionMsgError::FieldTooLong {
            field: "command",
            len: MAX_COMMAND_BYTES + 1,
            limit: MAX_COMMAND_BYTES,
        })
    );
    assert_eq!(
        encode(&start(
            vec!["pwd".to_string()],
            Some("d".repeat(MAX_PATH_BYTES + 1))
        )),
        Err(SessionMsgError::FieldTooLong {
            field: "cwd",
            len: MAX_PATH_BYTES + 1,
            limit: MAX_PATH_BYTES,
        })
    );
    // The two words of the joined text carry one space between them.
    let half = MAX_COMMAND_BYTES / 2;
    let exact = start(vec!["a".repeat(half), "b".repeat(half - 1)], None);
    encode(&exact).expect("the exact command bound must encode");

    let body = raw(map(vec![
        ("type", Value::Text("exec_start".to_string())),
        ("async", Value::Bool(false)),
        ("words", Value::Array(Vec::new())),
    ]));
    assert_eq!(decode(&body), Err(SessionMsgError::NoWords));

    // Only a named session keeps the result of an asynchronous child.
    let lone = SessionMsg::ExecStart {
        session: None,
        run_async: true,
        words: vec!["true".to_string()],
        cwd: None,
        controller: None,
    };
    assert_eq!(encode(&lone), Err(SessionMsgError::AsyncWithoutSession));
    let body = raw(map(vec![
        ("type", Value::Text("exec_start".to_string())),
        ("async", Value::Bool(true)),
        ("words", Value::Array(vec![Value::Text("true".to_string())])),
    ]));
    assert_eq!(
        decode(&body),
        Err(SessionMsgError::AsyncWithoutSession),
        "a peer cannot ask for an asynchronous child without a session"
    );

    let body = raw(map(vec![
        ("type", Value::Text("session_new".to_string())),
        ("shell", Value::Text("s".repeat(MAX_PATH_BYTES + 1))),
        ("cols", Value::Integer(80.into())),
        ("rows", Value::Integer(24.into())),
        ("attach", Value::Bool(false)),
    ]));
    assert!(matches!(
        decode(&body),
        Err(SessionMsgError::FieldTooLong { field: "shell", .. })
    ));
}

/// Labels, display names, and the build text carry a bound.
///
/// Falsification: drop the `code` label check of `Error` in
/// `SessionMsg::check`. The long code then passes, and its assertion goes
/// RED.
#[test]
fn labels_carry_the_bound() {
    let long = "c".repeat(MAX_LABEL_BYTES + 1);
    let cases = [
        (
            SessionMsg::Error {
                code: long.clone(),
                id: None,
            },
            "code",
        ),
        (
            SessionMsg::Hello {
                min: 1,
                max: 1,
                build: long.clone(),
            },
            "build",
        ),
        (
            SessionMsg::Detached {
                reason: long.clone(),
            },
            "reason",
        ),
        (
            SessionMsg::ChildRemoved {
                id: long.clone(),
                end: None,
            },
            "id",
        ),
        (SessionMsg::ChildEndSeen { id: long.clone() }, "id"),
        (SessionMsg::ChildStop { id: long.clone() }, "id"),
        (
            SessionMsg::ChildStopped {
                id: long.clone(),
                end: ChildEnd::Code(0),
            },
            "id",
        ),
        (
            SessionMsg::SessionList {
                controller: Some(ControllerInfo {
                    id: long.clone(),
                    short_id: "s".to_string(),
                    name: "n".to_string(),
                }),
            },
            "controller.id",
        ),
        (
            SessionMsg::SessionList {
                controller: Some(controller(&"n".repeat(MAX_NAME_BYTES + 1))),
            },
            "controller.name",
        ),
    ];
    for (msg, expected) in cases {
        match encode(&msg) {
            Err(SessionMsgError::FieldTooLong { field, .. }) => {
                assert_eq!(field, expected, "{}", msg.kind())
            }
            other => panic!("expected the bound of {expected}, got {other:?}"),
        }
    }
    let body = raw(map(vec![
        ("type", Value::Text("error".to_string())),
        ("code", Value::Text(long)),
    ]));
    assert!(matches!(
        decode(&body),
        Err(SessionMsgError::FieldTooLong { field: "code", .. })
    ));
}

/// An end message carries exactly one status.
///
/// Falsification: let the end arm of `SessionMsg::check` answer `Ok` for
/// both fields. The refusals then go RED.
#[test]
fn end_messages_carry_one_status() {
    for (code, signal) in [(None, None), (Some(0), Some(15))] {
        assert_eq!(
            encode(&SessionMsg::ExecExit { code, signal }),
            Err(SessionMsgError::NoStatus)
        );
        assert_eq!(
            encode(&SessionMsg::PaneExit {
                pane: 1,
                code,
                signal
            }),
            Err(SessionMsgError::NoStatus)
        );
    }
    let body = raw(map(vec![
        ("type", Value::Text("pane_exit".to_string())),
        ("pane", Value::Integer(1.into())),
    ]));
    assert_eq!(decode(&body), Err(SessionMsgError::NoStatus));
}

/// A `hello` range holds at least one version. The descriptor of an exec
/// block names one of the two outputs.
#[test]
fn hello_range_and_descriptor_rules() {
    assert_eq!(
        encode(&SessionMsg::Hello {
            min: 2,
            max: 1,
            build: "b".to_string(),
        }),
        Err(SessionMsgError::EmptyRange { min: 2, max: 1 })
    );
    let body = raw(map(vec![
        ("type", Value::Text("hello".to_string())),
        ("min", Value::Integer(3.into())),
        ("max", Value::Integer(1.into())),
        ("build", Value::Text("b".to_string())),
    ]));
    assert_eq!(
        decode(&body),
        Err(SessionMsgError::EmptyRange { min: 3, max: 1 })
    );
    for fd in [0u8, 3, 255] {
        assert_eq!(
            encode(&SessionMsg::ExecOutput {
                fd,
                data: Vec::new()
            }),
            Err(SessionMsgError::UnknownDescriptor { fd })
        );
    }
}

/// A body holds exactly one message and nothing after it.
///
/// Every sample message decodes alone. The same body with one more byte,
/// and a body with two whole messages, fail the decode.
///
/// Falsification: let `decode` skip the check that it read the whole
/// body. The body with one more byte then decodes, and its assertion goes
/// RED.
#[test]
fn trailing_bytes_rejected() {
    for msg in every_message() {
        let body = encode(&msg).expect("the sample must encode");
        assert_eq!(decode(&body).expect("the sample must decode"), msg);
        let mut longer = body.clone();
        longer.push(0x00);
        assert!(
            matches!(decode(&longer), Err(SessionMsgError::Decode { .. })),
            "one byte after {}",
            type_of(&body)
        );
        let mut twice = body.clone();
        twice.extend_from_slice(&body);
        if twice.len() <= MAX_BODY_BYTES {
            assert!(
                matches!(decode(&twice), Err(SessionMsgError::Decode { .. })),
                "two messages of {}",
                type_of(&body)
            );
        }
    }
}

/// Hostile bodies fail the decode.
///
/// The cases cover an unknown type, a missing type, and a missing field.
/// They cover a field of the wrong type and a number out of range. A
/// scrollback fetch with a negative start or a count past `u32` fails too.
/// They also cover a body that is no map, a cut body, and a deep nest.
///
/// Falsification: give the `pane` field of `Output` a serde default. The
/// body without a pane then decodes, and its assertion goes RED.
#[test]
fn hostile_bodies_rejected() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty body", Vec::new()),
        ("empty map", raw(Value::Map(Vec::new()))),
        ("no map", raw(Value::Text("output".to_string()))),
        (
            "unknown type",
            raw(map(vec![("type", Value::Text("exec_spawn".to_string()))])),
        ),
        (
            "type of the wrong kind",
            raw(map(vec![("type", Value::Integer(1.into()))])),
        ),
        (
            "missing field data",
            raw(map(vec![
                ("type", Value::Text("output".to_string())),
                ("pane", Value::Integer(1.into())),
            ])),
        ),
        (
            "missing field pane",
            raw(map(vec![
                ("type", Value::Text("output".to_string())),
                ("data", Value::Bytes(b"x".to_vec())),
            ])),
        ),
        (
            "missing field cols",
            raw(map(vec![
                ("type", Value::Text("session_new".to_string())),
                ("rows", Value::Integer(24.into())),
                ("attach", Value::Bool(true)),
            ])),
        ),
        (
            "missing field more",
            raw(map(vec![
                ("type", Value::Text("snapshot_more".to_string())),
                ("pane", Value::Integer(1.into())),
                ("data", Value::Bytes(Vec::new())),
            ])),
        ),
        (
            "pane as text",
            raw(map(vec![
                ("type", Value::Text("output".to_string())),
                ("pane", Value::Text("one".to_string())),
                ("data", Value::Bytes(b"x".to_vec())),
            ])),
        ),
        (
            "data as text",
            raw(map(vec![
                ("type", Value::Text("output".to_string())),
                ("pane", Value::Integer(1.into())),
                ("data", Value::Text("x".to_string())),
            ])),
        ),
        (
            "attach as text",
            raw(map(vec![
                ("type", Value::Text("session_new".to_string())),
                ("cols", Value::Integer(80.into())),
                ("rows", Value::Integer(24.into())),
                ("attach", Value::Text("yes".to_string())),
            ])),
        ),
        (
            "cols over u16",
            raw(map(vec![
                ("type", Value::Text("resize".to_string())),
                ("cols", Value::Integer(70_000.into())),
                ("rows", Value::Integer(24.into())),
            ])),
        ),
        (
            "negative pane",
            raw(map(vec![
                ("type", Value::Text("pause".to_string())),
                ("pane", Value::Integer((-1).into())),
            ])),
        ),
        (
            "negative scrollback start",
            raw(map(vec![
                ("type", Value::Text("scrollback".to_string())),
                ("id", Value::Integer(1.into())),
                ("pane", Value::Integer(1.into())),
                ("start", Value::Integer((-5).into())),
                ("count", Value::Integer(100.into())),
            ])),
        ),
        (
            "scrollback count over u32",
            raw(map(vec![
                ("type", Value::Text("scrollback".to_string())),
                ("id", Value::Integer(1.into())),
                ("pane", Value::Integer(1.into())),
                ("start", Value::Integer(0.into())),
                ("count", Value::Integer(4_294_967_296_i64.into())),
            ])),
        ),
        (
            "shell end with two keys",
            raw(map(vec![
                ("type", Value::Text("session_stopped".to_string())),
                ("session", Value::Text("0a1b2c3d".to_string())),
                (
                    "shell_end",
                    map(vec![
                        ("code", Value::Integer(0.into())),
                        ("signal", Value::Integer(1.into())),
                    ]),
                ),
            ])),
        ),
        (
            "unknown holder state",
            raw(map(vec![
                ("type", Value::Text("sessions".to_string())),
                ("holder", Value::Text("sleeping".to_string())),
                ("list", Value::Array(Vec::new())),
                ("more", Value::Bool(false)),
            ])),
        ),
        (
            "scrollback data as text",
            raw(map(vec![
                ("type", Value::Text("scrollback_more".to_string())),
                ("id", Value::Integer(1.into())),
                ("data", Value::Text("x".to_string())),
                ("more", Value::Bool(false)),
            ])),
        ),
        ("cut body", {
            let mut body = encode(&SessionMsg::Detach {}).expect("the message must encode");
            body.pop();
            body
        }),
        ("deep nest", {
            let mut body = vec![0x81u8; 10_000];
            body.push(0x00);
            body
        }),
    ];
    for (case, body) in cases {
        match decode(&body) {
            Err(SessionMsgError::Decode { .. }) => {}
            other => panic!("{case}: expected a decode refusal, got {other:?}"),
        }
    }
}

/// A snapshot larger than one body splits into `snapshot_more` messages.
///
/// Each message fills at most one body, and the parts carry the bytes in
/// order. Only the last part carries `more: false`. A snapshot that
/// fits gives one message. The first part fills the body to within a
/// few bytes, so the split wastes no frame. The snapshot of a real pane
/// grid of 200 by 50 cells in direct colors also splits. Its joined parts
/// restore the same bytes and rebuild the same grid.
///
/// Falsification: drop the `- 2` of `byte_room`. The largest part then
/// passes the body bound, and the encode assertion goes RED. Let each
/// `snapshot_more` part lose its first byte. The joined bytes then
/// differ, and the join assertions go RED.
#[test]
fn snapshot_split_fills_each_body() {
    let head = SnapshotHead {
        pane: 7,
        cols: 200,
        rows: 60,
        cursor: Cursor { col: 3, row: 59 },
        modes: 0xffff_ffff,
    };
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let parts = split_snapshot(&head, &data).expect("the split must pass");
    assert!(parts.len() >= 4, "200 000 bytes need four bodies");

    let mut joined = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let body = encode(part).expect("every part must fit in one body");
        let last = index + 1 == parts.len();
        match part {
            SessionMsg::Snapshot {
                pane,
                cols,
                rows,
                cursor,
                modes,
                data,
                more,
            } => {
                assert_eq!(index, 0, "only the first part is a snapshot");
                assert_eq!(
                    (*pane, *cols, *rows, *cursor, *modes),
                    (head.pane, head.cols, head.rows, head.cursor, head.modes)
                );
                assert!(body.len() + 8 >= MAX_BODY_BYTES, "the first body is full");
                assert_eq!(*more, !last);
                joined.extend_from_slice(data);
            }
            SessionMsg::SnapshotMore { pane, data, more } => {
                assert!(index > 0);
                assert_eq!(*pane, head.pane);
                assert_eq!(*more, !last, "part {index}");
                if !last {
                    assert!(body.len() + 8 >= MAX_BODY_BYTES, "a middle body is full");
                }
                joined.extend_from_slice(data);
            }
            other => panic!("unexpected part {other:?}"),
        }
    }
    assert_eq!(joined, data, "the parts must give the same bytes");

    let small = split_snapshot(&head, b"hello").expect("the split must pass");
    assert_eq!(small.len(), 1);
    assert!(matches!(
        &small[0],
        SessionMsg::Snapshot { more: false, data, .. } if data == b"hello"
    ));

    // The largest snapshot of one body, and one byte more.
    let room = {
        let mut low = 0;
        let mut high = MAX_BODY_BYTES;
        while low < high {
            let mid = (low + high).div_ceil(2);
            if split_snapshot(&head, &vec![0u8; mid])
                .expect("the split must pass")
                .len()
                == 1
            {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    };
    let one = split_snapshot(&head, &vec![0u8; room]).expect("the split must pass");
    encode(&one[0]).expect("the largest single snapshot must fit");
    let two = split_snapshot(&head, &vec![0u8; room + 1]).expect("the split must pass");
    assert_eq!(two.len(), 2);
    for part in &two {
        encode(part).expect("each part must fit");
    }

    // The snapshot of a real grid, larger than one body.
    let mut grid = lptr_grid::PaneGrid::new(200, 50, 0);
    for y in 0..50u32 {
        for x in 0..200u32 {
            let letter = char::from(b'a' + u8::try_from(x % 26).unwrap_or(0));
            let (r, g, b) = (x % 256, y * 5 % 256, (x + y) % 256);
            grid.feed(format!("\x1b[38;2;{r};{g};{b}m{letter}").as_bytes());
        }
    }
    let snapshot = grid.snapshot();
    let head = SnapshotHead {
        pane: 1,
        cols: snapshot.cols,
        rows: snapshot.rows,
        cursor: Cursor {
            col: snapshot.cursor.col,
            row: snapshot.cursor.row,
        },
        modes: snapshot.modes,
    };
    let parts = split_snapshot(&head, &snapshot.data).expect("the split must pass");
    assert!(parts.len() > 1, "the snapshot needs more than one body");
    let joined: Vec<u8> = parts
        .iter()
        .flat_map(|part| match part {
            SessionMsg::Snapshot { data, .. } | SessionMsg::SnapshotMore { data, .. } => {
                data.clone()
            }
            other => panic!("unexpected part {other:?}"),
        })
        .collect();
    assert_eq!(joined, snapshot.data, "the parts restore the same bytes");
    let mut copy = lptr_grid::PaneGrid::new(snapshot.cols, snapshot.rows, 0);
    copy.feed(&joined);
    assert_eq!(
        copy.snapshot(),
        snapshot,
        "the joined bytes rebuild the grid"
    );
}

/// Split a scrollback answer and send every part through the codec.
///
/// Each part must encode into one body and decode to the same message.
fn split_and_carry(id: u32, lines: &[Vec<u8>]) -> Vec<SessionMsg> {
    split_scrollback(id, 2, lines)
        .expect("the split must pass")
        .iter()
        .map(|part| {
            let body = encode(part).expect("every part must fit in one body");
            assert!(body.len() <= MAX_BODY_BYTES);
            decode(&body).expect("every part must decode")
        })
        .collect()
}

/// Join the parts of one answer and return the whole answer.
///
/// Every part but the last leaves the answer open.
fn join_all(parts: &[SessionMsg]) -> ScrollbackAnswer {
    let mut join = ScrollbackJoin::new();
    for (index, part) in parts.iter().enumerate() {
        match join.take(part).expect("the parts must join") {
            Joined::Done(answer) => {
                assert_eq!(index + 1, parts.len(), "only the last part ends it");
                return answer;
            }
            Joined::Waiting => assert!(index + 1 < parts.len(), "the last part ends it"),
            Joined::Other => panic!("part {index} is no part: {part:?}"),
        }
    }
    panic!("the answer must end")
}

/// The data of one part of a scrollback answer.
fn part_data(part: &SessionMsg) -> &[u8] {
    match part {
        SessionMsg::ScrollbackLines { data, .. } | SessionMsg::ScrollbackMore { data, .. } => data,
        other => panic!("unexpected part {other:?}"),
    }
}

/// A scrollback answer is one byte stream across messages.
///
/// The stream holds the colored text of each line and a line feed after
/// each line. The first message is a `scrollback_lines`, and
/// `scrollback_more` messages follow. Each message fills at most one
/// body, and each message but the last is full. Only the last message
/// carries `more: false`. The join gives the same lines in order. An
/// empty answer is one empty message and no line. One empty line is one
/// line feed. A scrollback of 10 000 empty lines gives 10 000 lines.
///
/// Falsification: let `split_scrollback` drop its last part. The stream
/// then ends short, and the stream assertion goes RED.
#[test]
fn scrollback_split_fills_each_body() {
    let lines: Vec<Vec<u8>> = (0..5000u32)
        .map(|i| {
            format!("\x1b[3{}mline {i}\x1b[0m", i % 8)
                .repeat((i % 7 + 1) as usize)
                .into_bytes()
        })
        .collect();
    let parts = split_and_carry(9, &lines);
    assert!(parts.len() > 1, "the lines need more than one body");
    let mut stream = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        match part {
            SessionMsg::ScrollbackLines { id, pane, more, .. } => {
                assert_eq!(index, 0);
                assert_eq!((*id, *pane, *more), (9, 2, !last));
            }
            SessionMsg::ScrollbackMore { id, more, .. } => {
                assert!(index > 0);
                assert_eq!((*id, *more), (9, !last));
            }
            other => panic!("unexpected part {other:?}"),
        }
        if !last {
            let body = encode(part).expect("the part must encode");
            assert!(body.len() + 8 >= MAX_BODY_BYTES, "a middle body is full");
        }
        stream.extend_from_slice(part_data(part));
    }
    let expected: Vec<u8> = lines
        .iter()
        .flat_map(|line| line.iter().copied().chain(*b"\n"))
        .collect();
    assert_eq!(stream, expected, "the parts carry one stream");
    let answer = join_all(&parts);
    assert_eq!((answer.id, answer.pane), (9, 2));
    assert_eq!(answer.lines, lines, "the join gives the same lines");

    let none = split_and_carry(1, &[]);
    assert_eq!(
        none,
        vec![SessionMsg::ScrollbackLines {
            id: 1,
            pane: 2,
            data: Vec::new(),
            more: false,
        }]
    );
    assert!(join_all(&none).lines.is_empty(), "an empty answer");
    let one_empty = split_and_carry(1, &[Vec::new()]);
    assert_eq!(part_data(&one_empty[0]), b"\n");
    assert_eq!(join_all(&one_empty).lines, vec![Vec::<u8>::new()]);
    let empties = vec![Vec::new(); lptr_grid::MAX_SCROLLBACK_LINES];
    assert_eq!(join_all(&split_and_carry(1, &empties)).lines, empties);
}

/// Build one grid line with a new direct color in every cell.
///
/// The answer holds the bytes for the grid and the colored text that the
/// grid gives back for the line. Each color field takes three digits, so
/// each cell takes a fixed number of bytes. With `background` each cell
/// also sets a new direct background color.
fn colored_line(cols: u32, background: bool) -> (Vec<u8>, Vec<u8>) {
    let mut input = Vec::new();
    let mut text = Vec::new();
    for i in 0..cols {
        let (a, b) = (100 + i % 150, 100 + (i / 150) % 150);
        let mut codes = format!("38;2;{a};{b};200");
        if background {
            codes.push_str(&format!(";48;2;200;{a};{b}"));
        }
        let letter = char::from(b'a' + u8::try_from(i % 26).unwrap_or(0));
        input.extend_from_slice(format!("\x1b[{codes}m{letter}").as_bytes());
        text.extend_from_slice(format!("\x1b[0;{codes}m{letter}").as_bytes());
    }
    input.extend_from_slice(b"\x1b[0m\r\n");
    text.extend_from_slice(b"\x1b[0m");
    (input, text)
}

/// A scrollback line larger than one body comes back whole and equal.
///
/// A grid of 2000 columns takes one line with a new direct text and
/// background color in every cell. A grid of 10 000 columns is as wide as
/// the widest pane. It takes one line with a new direct text color in
/// every cell. Each line moves into the scrollback. Its colored text is
/// larger than one body. The split cuts it across messages, and the join
/// gives the same line. The text of the line also equals the text that
/// the test built by hand. No cell takes more than the cell bound.
///
/// Falsification: let `split_scrollback` cut at line edges only and drop
/// a line that fits in no body. The line then takes no second part and
/// does not come back, and the assertions go RED.
#[test]
fn scrollback_line_larger_than_a_body() {
    for (cols, background) in [(2000u16, true), (10_000u16, false)] {
        let (input, expected) = colored_line(u32::from(cols), background);
        let mut grid = lptr_grid::PaneGrid::new(cols, 1, 10);
        grid.feed(&input);
        let lines = grid.scrollback(0, usize::MAX);
        assert_eq!(lines, vec![expected.clone()], "the grid keeps the line");
        assert!(
            expected.len() > MAX_BODY_BYTES,
            "the line of {cols} columns takes {} bytes",
            expected.len()
        );
        assert!(expected.len() <= usize::from(cols) * MAX_CELL_TEXT_BYTES);
        let parts = split_and_carry(3, &lines);
        assert!(parts.len() >= 2, "{cols} columns: {} parts", parts.len());
        let answer = join_all(&parts);
        assert_eq!(
            answer.lines,
            vec![expected],
            "{cols} columns come back whole"
        );
    }
}

/// The longest cell of the grid stays inside the cell bound.
///
/// Each cell sets every attribute and three direct colors with three
/// digits each. Its glyph is one letter and 15 combining marks. Two such
/// styles alternate, so each cell carries its own SGR sequence.
///
/// Falsification: set `MAX_CELL_TEXT_BYTES` to 100. The cell then passes
/// the bound, and the assertion goes RED.
#[test]
fn the_longest_cell_stays_inside_the_cell_bound() {
    let mut grid = lptr_grid::PaneGrid::new(20, 1, 10);
    for i in 0..20u32 {
        let c = 254 + i % 2;
        for sequence in [
            "\x1b[0;1;2;3;5;7;8;9;53m".to_string(),
            "\x1b[4:3m".to_string(),
            format!("\x1b[38;2;{c};{c};{c}m"),
            format!("\x1b[48;2;{c};{c};{c}m"),
            format!("\x1b[58;2;{c};{c};{c}m"),
        ] {
            grid.feed(sequence.as_bytes());
        }
        grid.feed("e".as_bytes());
        grid.feed("\u{301}".repeat(15).as_bytes());
    }
    grid.feed(b"\x1b[0m\r\n");
    let lines = grid.scrollback(0, 1);
    assert_eq!(lines.len(), 1);
    let per_cell = lines[0].len() / 20;
    assert!(
        per_cell > 100 && per_cell <= MAX_CELL_TEXT_BYTES,
        "one cell takes {per_cell} bytes"
    );
}

/// The room of the first part of a scrollback answer, in bytes.
///
/// The probe splits many lines of one letter, so its first part is full.
fn first_room() -> usize {
    let parts =
        split_scrollback(1, 2, &vec![b"a".to_vec(); MAX_BODY_BYTES]).expect("the split must pass");
    part_data(&parts[0]).len()
}

/// A cut may fall inside a UTF-8 character and inside an escape sequence.
///
/// The first line ends one byte into a character of three bytes at the
/// end of the first body. The second answer ends its first body with
/// `ESC [`, and the rest of the sequence goes in the next body. Neither
/// first part is whole text, and each join gives the lines unchanged.
///
/// Falsification: let `split_scrollback` cut at line edges only. The first
/// part then ends on a line edge, and the cut assertions go RED.
#[test]
fn scrollback_cut_inside_a_character_and_a_sequence() {
    let room = first_room();

    let mut line = vec![b'a'; room - 1];
    line.extend_from_slice("漢字".as_bytes());
    let lines = vec![line, b"next".to_vec()];
    let parts = split_and_carry(5, &lines);
    let head = part_data(&parts[0]);
    assert_eq!(head.len(), room);
    let cut = std::str::from_utf8(head).expect_err("the cut falls inside a character");
    assert_eq!(cut.valid_up_to(), room - 1);
    assert_eq!(cut.error_len(), None, "the character is cut, not invalid");
    assert_eq!(join_all(&parts).lines, lines);

    let mut line = vec![b'b'; room - 2];
    line.extend_from_slice(b"\x1b[38;2;1;2;3mX\x1b[0m");
    let lines = vec![line];
    let parts = split_and_carry(6, &lines);
    assert!(
        part_data(&parts[0]).ends_with(b"b\x1b["),
        "the cut ends in ESC ["
    );
    assert!(part_data(&parts[1]).starts_with(b"38;2;1;2;3mX"));
    assert_eq!(join_all(&parts).lines, lines);
}

/// The join refuses every part that breaks the order of an answer.
///
/// A hostile peer sends these messages:
///
/// - A `scrollback_more` without its start.
/// - A part of another request.
/// - Another message between two parts.
/// - A second `scrollback_lines` inside an answer.
/// - A part after `more: false`.
/// - A stream without its last line feed.
/// - More lines than a scrollback keeps.
///
/// Each fails with its own error, and the join then holds no answer.
/// Output before an answer is no part.
///
/// Falsification: let the join take a `scrollback_more` of any request.
/// The part of request 8 then joins, and its assertion goes RED.
#[test]
fn scrollback_join_refuses_a_hostile_peer() {
    let lines_msg = |id: u32, data: &[u8], more: bool| SessionMsg::ScrollbackLines {
        id,
        pane: 1,
        data: data.to_vec(),
        more,
    };
    let more_msg = |id: u32, data: &[u8], more: bool| SessionMsg::ScrollbackMore {
        id,
        data: data.to_vec(),
        more,
    };
    let output = SessionMsg::Output {
        pane: 1,
        data: b"x".to_vec(),
    };
    let mut join = ScrollbackJoin::new();
    assert_eq!(join.take(&output), Ok(Joined::Other), "output is no part");
    assert_eq!(
        join.take(&more_msg(7, b"a\n", false)),
        Err(ScrollbackError::NoStart { id: 7 })
    );

    assert_eq!(join.take(&lines_msg(7, b"a", true)), Ok(Joined::Waiting));
    assert_eq!(
        join.take(&more_msg(8, b"\n", false)),
        Err(ScrollbackError::OtherRequest { open: 7, got: 8 })
    );
    assert!(!join.is_open());

    assert_eq!(join.take(&lines_msg(7, b"a", true)), Ok(Joined::Waiting));
    assert_eq!(
        join.take(&output),
        Err(ScrollbackError::Interrupted {
            open: 7,
            kind: "output"
        })
    );
    assert_eq!(join.take(&lines_msg(7, b"a", true)), Ok(Joined::Waiting));
    assert_eq!(
        join.take(&lines_msg(9, b"a\n", false)),
        Err(ScrollbackError::Interrupted {
            open: 7,
            kind: "scrollback_lines"
        })
    );

    assert_eq!(
        join.take(&lines_msg(7, b"a\nb\n", false)),
        Ok(Joined::Done(ScrollbackAnswer {
            id: 7,
            pane: 1,
            lines: vec![b"a".to_vec(), b"b".to_vec()],
        }))
    );
    assert_eq!(
        join.take(&more_msg(7, b"c\n", false)),
        Err(ScrollbackError::NoStart { id: 7 }),
        "a part after more: false"
    );

    assert_eq!(join.take(&lines_msg(7, b"a\nb", true)), Ok(Joined::Waiting));
    assert_eq!(
        join.take(&more_msg(7, b"c", false)),
        Err(ScrollbackError::Unterminated { id: 7 })
    );

    let flood = vec![b'\n'; lptr_grid::MAX_SCROLLBACK_LINES + 1];
    assert_eq!(
        join.take(&lines_msg(7, &flood, false)),
        Err(ScrollbackError::TooManyLines {
            id: 7,
            lines: lptr_grid::MAX_SCROLLBACK_LINES + 1,
            limit: lptr_grid::MAX_SCROLLBACK_LINES,
        })
    );
    assert!(!join.is_open());
}

/// The Service replaces the Controller of a request.
///
/// A Controller can put any identity in its request. The Service sets
/// the authenticated peer in its place. A message that is no request
/// keeps its fields.
///
/// Falsification: let `set_controller` keep a value that is already
/// set. The forged identity then stays, and its assertion goes RED.
#[test]
fn set_controller_replaces_a_forged_value() {
    let real = controller("real");
    let forged = ControllerInfo {
        id: "b".repeat(52),
        short_id: "b".repeat(12),
        name: "someone else".to_string(),
    };
    let mut request = SessionMsg::SessionNew {
        name: None,
        cwd: None,
        shell: None,
        cols: 80,
        rows: 24,
        attach: true,
        controller: Some(forged),
        kind: None,
        agent: None,
        program: None,
    };
    assert!(request.is_request());
    assert!(request.set_controller(real.clone()));
    match &request {
        SessionMsg::SessionNew { controller, .. } => {
            assert_eq!(controller.as_ref(), Some(&real))
        }
        other => panic!("unexpected message {other:?}"),
    }

    let requests = every_message()
        .into_iter()
        .filter(SessionMsg::is_request)
        .map(|msg| msg.kind())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        requests,
        [
            "session_new",
            "session_attach",
            "session_list",
            "session_show",
            "session_stop",
            "exec_start",
            "exec_result",
            "holder_stop",
        ]
        .into_iter()
        .collect()
    );

    let mut event = SessionMsg::Pause { pane: 1 };
    assert!(!event.is_request());
    assert!(!event.set_controller(real));
    assert_eq!(event, SessionMsg::Pause { pane: 1 });
}

/// A list answer larger than one body splits into `sessions_more`
/// messages.
///
/// Two thousand sessions need several bodies. Each message fits one
/// body, the entries keep their order, and only the last message carries
/// `more: false`. A short list gives one `sessions` message.
///
/// Falsification: let `pack` keep every item in the current message
/// (drop its size check). The first part then passes the body bound,
/// and the encode assertion goes RED.
#[test]
fn sessions_split_fills_each_body() {
    let list: Vec<SessionSummary> = (0..2000u32)
        .map(|index| SessionSummary {
            id: format!("{index:08x}"),
            name: format!("session-{index}"),
            ..summary()
        })
        .collect();
    let parts = split_sessions(HolderState::Running, list.clone()).expect("the split must pass");
    assert!(
        parts.len() > 1,
        "two thousand sessions need more than one body"
    );

    let mut joined = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let body = encode(part).expect("every part must fit in one body");
        assert_eq!(decode(&body).expect("every part must decode"), *part);
        let last = index + 1 == parts.len();
        match part {
            SessionMsg::Sessions {
                holder,
                list,
                children,
                more,
            } => {
                assert!(children.is_empty(), "a list answer holds no child");
                assert_eq!(index, 0, "only the first part is a sessions message");
                assert_eq!((*holder, *more), (HolderState::Running, !last));
                joined.extend(list.iter().cloned());
            }
            SessionMsg::SessionsMore {
                list,
                children,
                more,
            } => {
                assert!(children.is_empty(), "a list answer holds no child");
                assert!(index > 0);
                assert_eq!(*more, !last, "part {index}");
                if !last {
                    assert!(body.len() + 400 >= MAX_BODY_BYTES, "a middle body is full");
                }
                joined.extend(list.iter().cloned());
            }
            other => panic!("unexpected part {other:?}"),
        }
    }
    assert_eq!(joined, list, "the parts must give the same list");

    let short = split_sessions(HolderState::Absent, Vec::new()).expect("the split must pass");
    assert_eq!(
        short,
        vec![SessionMsg::Sessions {
            holder: HolderState::Absent,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        }]
    );
}

/// A show answer larger than one body splits into `session_info_more`
/// messages.
///
/// The session rides the first message. The clients go out first, then
/// the children, in order. Each message fits one body.
///
/// Falsification: let `pack` keep every item in the current message
/// (drop its size check). The first part then passes the body bound,
/// and the encode assertion goes RED.
#[test]
fn session_info_split_fills_each_body() {
    let clients: Vec<ClientInfo> = (0..700u32)
        .map(|client| ClientInfo {
            client,
            controller: controller("laptop"),
            attached: 1_790_000_000_000 + u64::from(client),
            kind: ClientKind::Interactive,
        })
        .collect();
    let children: Vec<ChildSummary> = (0..400u32)
        .map(|index| ChildSummary {
            id: format!("{index:08x}"),
            pid: index,
            ..child(Some(ChildEnd::Code(0)))
        })
        .collect();
    let parts = split_session_info(summary(), clients.clone(), children.clone())
        .expect("the split must pass");
    assert!(parts.len() > 1, "the members need more than one body");

    let mut got_clients = Vec::new();
    let mut got_children = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        encode(part).expect("every part must fit in one body");
        let last = index + 1 == parts.len();
        match part {
            SessionMsg::SessionInfo {
                session,
                clients,
                children,
                more,
            } => {
                assert_eq!(index, 0);
                assert_eq!(*session, summary());
                assert_eq!(*more, !last);
                got_clients.extend(clients.iter().cloned());
                got_children.extend(children.iter().cloned());
            }
            SessionMsg::SessionInfoMore {
                clients,
                children,
                more,
            } => {
                assert!(index > 0);
                assert_eq!(*more, !last);
                got_clients.extend(clients.iter().cloned());
                got_children.extend(children.iter().cloned());
            }
            other => panic!("unexpected part {other:?}"),
        }
    }
    assert_eq!(got_clients, clients);
    assert_eq!(got_children, children);
}

/// A watch list larger than one body splits into `sessions_more`
/// messages, with the sessions first and the children after them.
///
/// Three hundred sessions and five hundred children need several bodies.
/// Each part fits one body. The joined parts give both lists in order,
/// and only the last part carries `more: false`. The running children
/// and the end records keep their `end`. Without children the parts
/// equal the parts of a list answer.
///
/// Falsification: let `split_watch_list` leave the field out of its
/// plan (drop the `field` term). The part with commands of 109 bytes
/// then passes the body bound, and the fit assertion goes RED.
#[test]
fn watch_list_split_fills_each_body() {
    let list: Vec<SessionSummary> = (0..300u32)
        .map(|index| SessionSummary {
            id: format!("{index:08x}"),
            name: format!("session-{index}"),
            ..summary()
        })
        .collect();
    let children: Vec<ChildSummary> = (0..500u32)
        .map(|index| ChildSummary {
            id: format!("{:08x}", 1000 + index),
            pid: index,
            command: "x".repeat(200),
            ..child((index % 2 == 0).then_some(ChildEnd::Signal(15)))
        })
        .collect();
    let parts = split_watch_list(list.clone(), children.clone()).expect("the split must pass");
    assert!(parts.len() > 2, "the list needs several bodies");

    let mut got_list = Vec::new();
    let mut got_children = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let body = encode(part).expect("every part must fit in one body");
        assert_eq!(decode(&body).expect("every part must decode"), *part);
        let last = index + 1 == parts.len();
        let (part_list, part_children, more) = match part {
            SessionMsg::Sessions {
                holder,
                list,
                children,
                more,
            } => {
                assert_eq!(index, 0, "only the first part is a sessions message");
                assert_eq!(*holder, HolderState::Running);
                (list, children, *more)
            }
            SessionMsg::SessionsMore {
                list,
                children,
                more,
            } => {
                assert!(index > 0);
                (list, children, *more)
            }
            other => panic!("unexpected part {other:?}"),
        };
        assert_eq!(more, !last, "part {index}");
        assert!(
            part_list.is_empty() || got_children.is_empty(),
            "the sessions come before the children"
        );
        got_list.extend(part_list.iter().cloned());
        got_children.extend(part_children.iter().cloned());
    }
    assert_eq!(got_list, list, "the parts give the sessions");
    assert_eq!(got_children, children, "the parts give the children");

    assert_eq!(
        split_watch_list(list.clone(), Vec::new()).expect("the split must pass"),
        split_sessions(HolderState::Running, list).expect("the split must pass"),
        "without children the parts equal a list answer"
    );

    // Each length of the command moves the end of a full part. Some parts
    // thus end inside the bytes of the field.
    for length in 100..400 {
        let children: Vec<ChildSummary> = (0..300u32)
            .map(|index| ChildSummary {
                id: format!("{index:08x}"),
                command: "y".repeat(length),
                ..child(None)
            })
            .collect();
        for part in split_watch_list(Vec::new(), children).expect("the split must pass") {
            assert!(
                encode(&part).is_ok(),
                "a part with commands of {length} bytes must fit one body"
            );
        }
    }
}

/// `child_removed` carries the end of a child in the form of the stop
/// results: `{ code }` or `{ signal }`. A child that left before its end
/// carries no `end` key.
///
/// Falsification: drop the `end` field from the encode of `child_removed`
/// (`skip_serializing` on the field). The body then has no `end` key, and
/// the first assertion goes RED.
#[test]
fn child_removed_carries_the_end() {
    let end_of = |end: Option<ChildEnd>| -> Option<Value> {
        let body = encode(&SessionMsg::ChildRemoved {
            id: "11223344".to_string(),
            end,
        })
        .expect("the event must encode");
        let Value::Map(entries) = ciborium::from_reader(&body[..]).expect("the body is CBOR")
        else {
            panic!("the body must be a map");
        };
        entries.into_iter().find_map(|(key, value)| match key {
            Value::Text(key) if key == "end" => Some(value),
            _ => None,
        })
    };
    assert_eq!(
        end_of(Some(ChildEnd::Code(5))),
        Some(map(vec![("code", Value::Integer(5.into()))])),
    );
    assert_eq!(
        end_of(Some(ChildEnd::Signal(15))),
        Some(map(vec![("signal", Value::Integer(15.into()))])),
    );
    assert_eq!(end_of(None), None, "a child without an end has no key");
}

/// A `session_new` of the start form with `words` words: the path and
/// `words - 1` arguments.
fn program_new(program: PaneProgram) -> SessionMsg {
    SessionMsg::SessionNew {
        name: Some("task-1".to_string()),
        cwd: Some("/work".to_string()),
        shell: None,
        cols: 80,
        rows: 24,
        attach: false,
        controller: None,
        kind: Some(KIND_AGENT.to_string()),
        agent: Some("codex-work".to_string()),
        program: Some(program),
    }
}

/// A program of one path and `args` arguments of one byte.
fn program_of(args: usize) -> PaneProgram {
    PaneProgram {
        path: "/usr/bin/codex".to_string(),
        args: vec!["a".to_string(); args],
        env: Vec::new(),
    }
}

/// The start form round-trips with its bounds, and a summary of an old
/// holder reads as a terminal session.
///
/// A program of 1 024 words (the path and 1 023 arguments) round-trips.
/// One of 1 025 words fails the encode and, built by hand, the decode.
/// So do an empty path and a variable name with `=` or over 128 bytes.
/// So do 129 variables and a zero byte in an argument. A summary body with no
/// `kind` decodes as `terminal`. The start form and the key-sequence
/// input need holder protocol version 3, and every other message
/// version 1. The relay strip drops the three fields. The `Debug` form
/// of a program shows no argument and no variable value.
///
/// Falsification: drop the word count check of `PaneProgram::check`. The
/// program of 1 025 words then encodes, and the test goes RED.
#[test]
fn a_program_round_trips_with_its_bounds() {
    let fits = program_new(program_of(MAX_WORDS - 1));
    let body = encode(&fits).expect("1 024 words encode");
    assert_eq!(decode(&body).expect("1 024 words decode"), fits);

    let over = program_new(program_of(MAX_WORDS));
    assert_eq!(
        encode(&over).expect_err("1 025 words fail the encode"),
        SessionMsgError::TooManyWords {
            count: MAX_WORDS + 1
        }
    );
    let mut raw_body = Vec::new();
    ciborium::into_writer(&over, &mut raw_body).expect("the raw body writes");
    assert_eq!(
        decode(&raw_body).expect_err("1 025 words fail the decode"),
        SessionMsgError::TooManyWords {
            count: MAX_WORDS + 1
        }
    );

    let refused = [
        (
            PaneProgram {
                path: String::new(),
                ..program_of(0)
            },
            SessionMsgError::NoWords,
        ),
        (
            PaneProgram {
                env: vec![("A=B".to_string(), "1".to_string())],
                ..program_of(0)
            },
            SessionMsgError::VariableName,
        ),
        (
            PaneProgram {
                env: vec![("A".repeat(MAX_ENV_NAME_BYTES + 1), "1".to_string())],
                ..program_of(0)
            },
            SessionMsgError::FieldTooLong {
                field: "program.env",
                len: MAX_ENV_NAME_BYTES + 1,
                limit: MAX_ENV_NAME_BYTES,
            },
        ),
        (
            PaneProgram {
                env: vec![("A".to_string(), "1".to_string()); MAX_PROGRAM_VARS + 1],
                ..program_of(0)
            },
            SessionMsgError::FieldTooLong {
                field: "program.env",
                len: MAX_PROGRAM_VARS + 1,
                limit: MAX_PROGRAM_VARS,
            },
        ),
        (
            PaneProgram {
                args: vec!["a\0b".to_string()],
                ..program_of(0)
            },
            SessionMsgError::ZeroByte,
        ),
        (
            PaneProgram {
                path: "/".repeat(MAX_PATH_BYTES + 1),
                ..program_of(0)
            },
            SessionMsgError::FieldTooLong {
                field: "program.path",
                len: MAX_PATH_BYTES + 1,
                limit: MAX_PATH_BYTES,
            },
        ),
    ];
    for (program, expected) in refused {
        assert_eq!(encode(&program_new(program)), Err(expected));
    }

    // A summary of a holder before version 3 has no `kind`.
    let mut old = summary();
    old.kind = KIND_AGENT.to_string();
    let added = SessionMsg::SessionAdded { session: old };
    let mut value: Value =
        ciborium::from_reader(&encode(&added).expect("encodes")[..]).expect("the body is CBOR");
    if let Value::Map(entries) = &mut value
        && let Some((_, Value::Map(session))) = entries
            .iter_mut()
            .find(|(key, _)| *key == Value::Text("session".to_string()))
    {
        session.retain(|(key, _)| *key != Value::Text("kind".to_string()));
    }
    match decode(&raw(value)).expect("the old summary decodes") {
        SessionMsg::SessionAdded { session } => {
            assert_eq!(session.kind, KIND_TERMINAL, "no kind reads as terminal");
            assert!(!session.is_agent());
        }
        other => panic!("a summary event, not {}", other.kind()),
    }

    assert_eq!(fits.needs_version(), 3, "the start form needs version 3");
    let input = SessionMsg::SessionInput {
        session: "task-1".to_string(),
        data: b"x".to_vec(),
    };
    assert_eq!(input.needs_version(), 3, "the input needs version 3");
    let plain = SessionMsg::SessionList { controller: None };
    assert_eq!(plain.needs_version(), 1, "a list serves every version");
    let mut stripped = fits.clone();
    stripped.strip_start_form();
    assert!(
        matches!(
            stripped,
            SessionMsg::SessionNew {
                kind: None,
                agent: None,
                program: None,
                ..
            }
        ),
        "the strip drops the start form"
    );
    assert_eq!(stripped.needs_version(), 1);

    let secret = PaneProgram {
        path: "/usr/bin/codex".to_string(),
        args: vec!["secret-arg".to_string()],
        env: vec![("TOKEN".to_string(), "secret-value".to_string())],
    };
    let text = format!("{secret:?}");
    assert!(
        text.contains("/usr/bin/codex") && text.contains("TOKEN"),
        "{text}"
    );
    assert!(!text.contains("secret"), "{text}");
    assert_eq!(secret.command_text(), "/usr/bin/codex secret-arg");
}
