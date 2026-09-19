//! Tests for the messages of the exec stream.
//!
//! Every field of a message comes from the peer. The codec therefore
//! checks a bound before it keeps a value.

use lptr_cap_terminal::wire::{
    ExecMsg, FD_STDERR, FD_STDOUT, MAX_COMMAND_BYTES, MAX_OUTPUT_BYTES, MAX_PATH_BYTES, MAX_WORDS,
    OUTPUT_ENVELOPE, WireError, decode, encode,
};

/// Every message round-trips as one CBOR body.
///
/// The output bytes cross unchanged, so a binary stream reaches the
/// Controller byte for byte.
///
/// Falsification: drop the `serde_bytes_vec` helper from the output
/// field of `ExecMsg` (`src/wire.rs`). The body then carries an array
/// of numbers, the length assertion on the encoded body goes RED.
#[test]
fn exec_msg_round_trip() {
    let every_byte: Vec<u8> = (0..=255u8).collect();
    let messages = [
        ExecMsg::Start {
            words: vec!["echo".to_string(), "a  b".to_string()],
            cwd: Some("/tmp".to_string()),
        },
        ExecMsg::Start {
            words: vec!["id".to_string()],
            cwd: None,
        },
        ExecMsg::Started {
            id: "0a1b2c3d".to_string(),
        },
        ExecMsg::Error {
            code: "cwd_missing".to_string(),
        },
        ExecMsg::Output {
            fd: FD_STDOUT,
            data: every_byte.clone(),
        },
        ExecMsg::Output {
            fd: FD_STDERR,
            data: Vec::new(),
        },
        ExecMsg::Exit {
            code: Some(3),
            signal: None,
        },
        ExecMsg::Exit {
            code: None,
            signal: Some(15),
        },
        ExecMsg::Stop {},
    ];

    for msg in messages {
        let body = encode(&msg).expect("the message must encode");
        let back = decode(&body).expect("the body must decode");
        assert_eq!(back, msg, "{} must round-trip", msg.kind());
    }

    // The byte string form keeps one block small: 256 bytes of data
    // plus a small header.
    let body = encode(&ExecMsg::Output {
        fd: FD_STDOUT,
        data: every_byte,
    })
    .expect("the output must encode");
    assert!(
        body.len() < 300,
        "the output must ride as a byte string: {} bytes",
        body.len()
    );
}

/// An output block over the bound is refused.
///
/// The Target never builds one. A peer that sends one meets the check
/// of the decode, and the stream ends.
///
/// Falsification: remove the `OutputTooLong` check in `ExecMsg::check`
/// (`src/wire.rs`). Both matches then go RED.
#[test]
fn output_over_32k_rejected() {
    let over = ExecMsg::Output {
        fd: FD_STDOUT,
        data: vec![0u8; MAX_OUTPUT_BYTES + 1],
    };
    match encode(&over) {
        Err(WireError::OutputTooLong { len }) => assert_eq!(len, MAX_OUTPUT_BYTES + 1),
        other => panic!("expected the output bound, got {other:?}"),
    }

    // The bound also holds on the way in. The body comes from a peer
    // that does not run this codec.
    let body = hostile_output_body(MAX_OUTPUT_BYTES + 1);
    match decode(&body) {
        Err(WireError::OutputTooLong { len }) => assert_eq!(len, MAX_OUTPUT_BYTES + 1),
        other => panic!("expected the output bound on decode, got {other:?}"),
    }

    // The exact bound passes.
    let at_bound = ExecMsg::Output {
        fd: FD_STDOUT,
        data: vec![0u8; MAX_OUTPUT_BYTES],
    };
    let body = encode(&at_bound).expect("the exact bound must encode");
    assert_eq!(
        decode(&body).expect("the exact bound must decode"),
        at_bound
    );
}

/// Build an output body of the given size without the bound check.
///
/// A peer writes its own bytes. The test therefore builds the CBOR map
/// by hand.
fn hostile_output_body(len: usize) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct RawOutput<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        fd: u8,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    }
    let mut body = Vec::new();
    ciborium::into_writer(
        &RawOutput {
            kind: "exec_output",
            fd: FD_STDOUT,
            data: vec![0u8; len],
        },
        &mut body,
    )
    .expect("the raw body must encode");
    body
}

/// A start message without a word is refused.
///
/// The CLI refuses an empty command with a usage error. A peer that
/// sends one anyway meets this check, and no process starts.
#[test]
fn start_without_a_word_rejected() {
    let empty = ExecMsg::Start {
        words: Vec::new(),
        cwd: None,
    };
    assert!(matches!(encode(&empty), Err(WireError::NoWords)));
}

/// The word count, the command text, and the path carry a bound.
///
/// Each field comes from the peer. A field over its bound is refused
/// before the Target reads it.
#[test]
fn start_fields_carry_bounds() {
    let many = ExecMsg::Start {
        words: vec!["x".to_string(); MAX_WORDS + 1],
        cwd: None,
    };
    match encode(&many) {
        Err(WireError::TooManyWords { count }) => assert_eq!(count, MAX_WORDS + 1),
        other => panic!("expected the word bound, got {other:?}"),
    }

    let long = ExecMsg::Start {
        words: vec!["y".repeat(MAX_COMMAND_BYTES + 1)],
        cwd: None,
    };
    match encode(&long) {
        Err(WireError::CommandTooLong { len }) => assert_eq!(len, MAX_COMMAND_BYTES + 1),
        other => panic!("expected the command bound, got {other:?}"),
    }

    let deep = ExecMsg::Start {
        words: vec!["pwd".to_string()],
        cwd: Some("d".repeat(MAX_PATH_BYTES + 1)),
    };
    match encode(&deep) {
        Err(WireError::PathTooLong { len }) => assert_eq!(len, MAX_PATH_BYTES + 1),
        other => panic!("expected the path bound, got {other:?}"),
    }
}

/// A file descriptor outside the two outputs is refused.
#[test]
fn unknown_descriptor_rejected() {
    for fd in [0u8, 3, 255] {
        let msg = ExecMsg::Output {
            fd,
            data: b"x".to_vec(),
        };
        match encode(&msg) {
            Err(WireError::UnknownDescriptor { fd: got }) => assert_eq!(got, fd),
            other => panic!("expected the descriptor check for {fd}, got {other:?}"),
        }
    }
}

/// A body that no message names is refused.
#[test]
fn unknown_body_rejected() {
    assert!(matches!(decode(b""), Err(WireError::Decode { .. })));
    assert!(matches!(decode(b"\xa0"), Err(WireError::Decode { .. })));
    let body = {
        let mut out = Vec::new();
        ciborium::into_writer(&("exec_start", 1u8), &mut out).expect("the raw body must encode");
        out
    };
    assert!(matches!(decode(&body), Err(WireError::Decode { .. })));
}

/// The exit message carries one status.
///
/// A command ends with an exit code or with a signal. A message with
/// both, and a message with neither, carries no status that the
/// Controller can report. The codec refuses both forms on the way out
/// and on the way in.
///
/// Falsification: let the exit arm of `ExecMsg::check` (`src/wire.rs`)
/// answer `Ok` for both fields. The two refusals then go RED.
#[test]
fn exit_without_one_status_rejected() {
    let empty = ExecMsg::Exit {
        code: None,
        signal: None,
    };
    assert!(
        matches!(encode(&empty), Err(WireError::NoStatus)),
        "an exit without a status must not leave this end"
    );
    let both = ExecMsg::Exit {
        code: Some(0),
        signal: Some(15),
    };
    assert!(
        matches!(encode(&both), Err(WireError::NoStatus)),
        "an exit with two statuses must not leave this end"
    );

    // A peer can build the body without the check of this crate.
    let body = hostile_exit_body();
    assert!(
        matches!(decode(&body), Err(WireError::NoStatus)),
        "an exit without a status must not enter this end"
    );
}

/// Build an exit body with no status at all.
///
/// The helper writes the CBOR map by hand, so the bound check of this
/// crate does not run.
fn hostile_exit_body() -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Body {
        #[serde(rename = "type")]
        kind: &'static str,
    }
    let mut body = Vec::new();
    ciborium::into_writer(&Body { kind: "exec_exit" }, &mut body).expect("the body must encode");
    body
}

/// One output message never passes its block and the envelope.
///
/// The reader of a pipe takes the credit of a whole frame before it
/// reads. It reads the bytes that the credit carries, without the
/// envelope of the message. The envelope must therefore cover every
/// block size of this crate.
///
/// Falsification: lower `OUTPUT_ENVELOPE` (`src/wire.rs`) by one byte.
/// The largest block then passes the bound and the case goes RED.
#[test]
fn the_envelope_covers_every_output_message() {
    for len in [
        0,
        1,
        23,
        24,
        255,
        256,
        1024,
        65535_usize.min(MAX_OUTPUT_BYTES),
    ] {
        let len = len.min(MAX_OUTPUT_BYTES);
        let body = encode(&ExecMsg::Output {
            fd: FD_STDOUT,
            data: vec![7u8; len],
        })
        .expect("the message must encode");
        assert!(
            body.len() <= len + OUTPUT_ENVELOPE,
            "the message of {len} bytes takes {} bytes",
            body.len()
        );
    }
}
