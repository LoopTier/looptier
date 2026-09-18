//! Simulation tests for the multiplexer: interleaved streams, the
//! link-only limits, the frame codec, and CBOR recursion-limit
//! enforcement.
//!
//! The tests run the frames over an in-memory duplex stream. The TLS stack
//! takes no part: the multiplexer sees the same bytes on any byte stream.

use lptr_identity::DeviceId;
use lptr_secure::mux::{Mux, MuxEvent};
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_secure::{SecureError, SessionMode};
use tokio::io::{DuplexStream, duplex};

/// The buffer size of the in-memory connection.
///
/// One frame holds at most 65535 bytes and a 2-byte prefix. The buffer takes
/// a whole frame, so a write inside one task never blocks.
const DUPLEX_SIZE: usize = 1 << 18;

/// Build a Device ID from a seed byte.
fn test_id(seed: u8) -> DeviceId {
    DeviceId::from_spki(&[seed; 91])
}

/// Build a linked session on each end of one duplex stream.
fn paired_sessions() -> (Session, Session, DuplexStream, DuplexStream) {
    let id_a = test_id(80);
    let id_b = test_id(81);
    let (stream_a, stream_b) = duplex(DUPLEX_SIZE);
    let session_a = Session::new(id_b, SessionMode::Linked, true);
    let session_b = Session::new(id_a, SessionMode::Linked, false);
    (session_a, session_b, stream_a, stream_b)
}

/// Send one frame and process it on the other end.
async fn deliver(
    sender: &mut DuplexStream,
    receiver: &mut DuplexStream,
    session: &mut Session,
    frame: &[u8],
) -> Result<Option<MuxEvent>, SecureError> {
    write_frame(sender, frame)
        .await
        .expect("the write must pass");
    let received = read_frame(receiver).await.expect("the read must pass");
    session.mux_mut().process_frame(&received)
}

/// Two interleaved streams transfer data with per-stream order intact.
/// Data is delivered through MuxEvent::Data; the stream buffer is not used
/// on the event path.
#[tokio::test]
async fn two_streams_interleaved() {
    let (mut sess_a, mut sess_b, mut io_a, mut io_b) = paired_sessions();

    // A opens two streams (odd IDs: 1 and 3).
    let s1 = sess_a.mux_mut().open_stream("terminal").unwrap();
    let s3 = sess_a.mux_mut().open_stream("terminal").unwrap();
    assert_eq!(s1, 1);
    assert_eq!(s3, 3);

    // Send OPEN_STREAM for both.
    let open1 = sess_a.mux().build_open_stream(s1, "stream-1").unwrap();
    let open3 = sess_a.mux().build_open_stream(s3, "stream-3").unwrap();
    deliver(&mut io_a, &mut io_b, &mut sess_b, &open1)
        .await
        .unwrap();
    deliver(&mut io_a, &mut io_b, &mut sess_b, &open3)
        .await
        .unwrap();

    // Interleave data: s1 chunk 1, s3 chunk 1, s1 chunk 2, s3 chunk 2.
    let data: &[(u32, &[u8])] = &[
        (s1, b"s1-first"),
        (s3, b"s3-first"),
        (s1, b"s1-second"),
        (s3, b"s3-second"),
    ];

    let mut s1_received = Vec::new();
    let mut s3_received = Vec::new();

    for (stream_id, payload) in data {
        let frame = sess_a
            .mux_mut()
            .build_data_frame(*stream_id, payload)
            .unwrap();
        let event = deliver(&mut io_a, &mut io_b, &mut sess_b, &frame)
            .await
            .unwrap()
            .unwrap();
        match event {
            MuxEvent::Data {
                stream_id: sid,
                data: d,
            } => {
                if sid == s1 {
                    s1_received.extend_from_slice(&d);
                } else if sid == s3 {
                    s3_received.extend_from_slice(&d);
                }
            }
            other => panic!("expected Data event, got {other:?}"),
        }
    }

    // Verify per-stream order.
    assert_eq!(s1_received, b"s1-firsts1-second");
    assert_eq!(s3_received, b"s3-firsts3-second");
}

/// Link-only session violations: a second stream and a PING.
#[test]
fn pairing_session_violations() {
    // Build a link-only mux.
    let mut mux = Mux::new(false, true);
    let helper = Mux::new(true, false);

    // First stream opens: allowed.
    let open1 = helper.build_open_stream(1, "link").unwrap();
    mux.process_frame(&open1).unwrap();

    // Second stream: violation.
    let open2 = helper.build_open_stream(3, "extra").unwrap();
    let result = mux.process_frame(&open2);
    assert!(
        matches!(result, Err(SecureError::ProtocolViolation { .. })),
        "second stream must be a violation: {result:?}"
    );

    // PING on link-only: violation.
    let mut mux2 = Mux::new(false, true);
    let ping_result = mux2.build_ping(42);
    assert!(
        matches!(ping_result, Err(SecureError::ProtocolViolation { .. })),
        "PING on link-only must be a violation"
    );
}

/// A frame for an unopened stream closes a link-only session.
///
/// Falsification: drop the `contains_key` check in `handle_data` (mux.rs).
/// The frame then produces a Data event and the match goes RED.
#[test]
fn pairing_session_refuses_an_unopened_stream() {
    let mut mux = Mux::new(false, true);
    let mut helper = Mux::new(true, false);
    let frame = helper.build_data_frame(1, b"early").unwrap();
    let result = mux.process_frame(&frame);
    assert!(
        matches!(result, Err(SecureError::ProtocolViolation { .. })),
        "data on an unopened stream must be a violation: {result:?}"
    );
}

/// A control message with truncated CBOR (simulating a split across two
/// frames) is rejected. Control messages must be complete in one frame.
#[test]
fn pairing_only_split_control_message() {
    use lptr_proto::{INNER_HEADER_LEN, MessageType, encode_inner_header};

    let mut mux = Mux::new(false, true);

    // Build a valid OPEN_STREAM CBOR body, then truncate it so the CBOR
    // is incomplete. This simulates a sender splitting a control message
    // across two frames.
    let helper = Mux::new(true, false);
    let full = helper.build_open_stream(1, "link").unwrap();
    let truncated = &full[..full.len() - 2];
    assert!(truncated.len() > INNER_HEADER_LEN);

    let result = mux.process_frame(truncated);
    assert!(
        result.is_err(),
        "a split control message must be rejected: {result:?}"
    );

    // The same body inside a valid header still fails on the CBOR decode.
    let header = encode_inner_header(MessageType::OpenStream, 1);
    let mut frame = Vec::from(header);
    frame.extend_from_slice(&[0xA1, 0x65]);
    assert!(
        mux.process_frame(&frame).is_err(),
        "an incomplete CBOR body must be rejected"
    );
}

/// A deeply nested CBOR map is rejected by the recursion limit.
#[test]
fn deep_cbor_maps_rejected_by_recursion_limit() {
    use lptr_proto::{MessageType, encode_inner_header};

    let mut mux = Mux::new(false, false);

    // Build a CBOR body with 64 nested maps.
    let mut body = Vec::new();
    for _ in 0..64 {
        body.push(0xA1); // map(1)
        body.push(0x61); // text(1)
        body.push(b'a');
    }
    body.push(0xF6); // null

    let header = encode_inner_header(MessageType::OpenStream, 1);
    let mut frame = Vec::from(header);
    frame.extend_from_slice(&body);

    let result = mux.process_frame(&frame);
    assert!(
        result.is_err(),
        "a deeply nested CBOR body must be rejected: {result:?}"
    );
}

/// Two streams keep their order under interleaved delivery, and neither
/// stream starves the other.
#[tokio::test]
async fn interleaved_streams_keep_order() {
    let (mut sess_a, mut sess_b, mut io_a, mut io_b) = paired_sessions();

    // A opens stream 1 (odd ID, initiator).
    let s1 = sess_a.mux_mut().open_stream("terminal").unwrap();
    assert_eq!(s1, 1);

    // B opens stream 2 (even ID, responder).
    let s2 = sess_b.mux_mut().open_stream("terminal").unwrap();
    assert_eq!(s2, 2);

    // Exchange OPEN_STREAM messages both ways.
    let open_s1 = sess_a.mux().build_open_stream(s1, "stream-1").unwrap();
    deliver(&mut io_a, &mut io_b, &mut sess_b, &open_s1)
        .await
        .unwrap();
    let open_s2 = sess_b.mux().build_open_stream(s2, "stream-2").unwrap();
    deliver(&mut io_b, &mut io_a, &mut sess_a, &open_s2)
        .await
        .unwrap();

    // Pre-build the frames of both sides. The concurrency is in the
    // delivery and the processing.
    let count: usize = 50;

    let mut a_frames = Vec::with_capacity(count);
    let mut a_expected: Vec<Vec<u8>> = Vec::with_capacity(count);
    for i in 0..count {
        let data = format!("a{i}").into_bytes();
        a_frames.push(sess_a.mux_mut().build_data_frame(s1, &data).unwrap());
        a_expected.push(data);
    }

    let mut b_frames = Vec::with_capacity(count);
    let mut b_expected: Vec<Vec<u8>> = Vec::with_capacity(count);
    for i in 0..count {
        let data = format!("b{i}").into_bytes();
        b_frames.push(sess_b.mux_mut().build_data_frame(s2, &data).unwrap());
        b_expected.push(data);
    }

    // Bounded channels (capacity 1) force the producers to wait for the
    // consumer between sends. This creates interleaving without sleeps.
    let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(1);

    let prod_a = tokio::spawn(async move {
        for frame in a_frames {
            tx_a.send(frame).await.unwrap();
        }
    });

    let prod_b = tokio::spawn(async move {
        for frame in b_frames {
            tx_b.send(frame).await.unwrap();
        }
    });

    // Consumer: read from both channels concurrently and process.
    let mut s1_received: Vec<Vec<u8>> = Vec::new();
    let mut s2_received: Vec<Vec<u8>> = Vec::new();
    let mut a_count: usize = 0;
    let mut b_count: usize = 0;
    let mut max_imbalance: usize = 0;

    loop {
        if a_count >= count && b_count >= count {
            break;
        }
        tokio::select! {
            Some(frame) = rx_a.recv(), if a_count < count => {
                let event = deliver(&mut io_a, &mut io_b, &mut sess_b, &frame)
                    .await
                    .unwrap()
                    .unwrap();
                match event {
                    MuxEvent::Data { stream_id, data } => {
                        assert_eq!(stream_id, s1);
                        s1_received.push(data);
                        a_count += 1;
                    }
                    other => panic!("expected Data, got {other:?}"),
                }
                max_imbalance = max_imbalance.max(a_count.abs_diff(b_count));
            }
            Some(frame) = rx_b.recv(), if b_count < count => {
                let event = deliver(&mut io_b, &mut io_a, &mut sess_a, &frame)
                    .await
                    .unwrap()
                    .unwrap();
                match event {
                    MuxEvent::Data { stream_id, data } => {
                        assert_eq!(stream_id, s2);
                        s2_received.push(data);
                        b_count += 1;
                    }
                    other => panic!("expected Data, got {other:?}"),
                }
                max_imbalance = max_imbalance.max(a_count.abs_diff(b_count));
            }
        }
    }

    prod_a.await.unwrap();
    prod_b.await.unwrap();

    // 1. Per-stream ordering.
    assert_eq!(
        s1_received, a_expected,
        "stream-1 data must arrive in send order"
    );
    assert_eq!(
        s2_received, b_expected,
        "stream-2 data must arrive in send order"
    );

    // 2. No starvation. If one stream drained completely before the
    //    other started, the imbalance would equal `count`. With bounded
    //    channels and round-robin select, the imbalance stays low.
    assert!(
        max_imbalance < count,
        "one stream must not drain completely before the other starts: \
         max_imbalance={max_imbalance}, count={count}"
    );
}

/// A MAX_FRAME_PAYLOAD-sized payload survives the full path:
/// build_data_frame -> write_frame -> read_frame -> process_frame.
#[tokio::test]
async fn max_frame_payload_end_to_end() {
    use lptr_proto::MAX_FRAME_PAYLOAD;

    let (mut sess_a, mut sess_b, mut io_a, mut io_b) = paired_sessions();

    // Open a stream.
    let s1 = sess_a.mux_mut().open_stream("terminal").unwrap();
    let open = sess_a.mux().build_open_stream(s1, "big").unwrap();
    deliver(&mut io_a, &mut io_b, &mut sess_b, &open)
        .await
        .unwrap();

    // Build a payload that fills one frame exactly.
    let payload: Vec<u8> = (0..MAX_FRAME_PAYLOAD).map(|i| (i % 251) as u8).collect();
    assert_eq!(payload.len(), MAX_FRAME_PAYLOAD);
    assert_eq!(payload.len(), 65530, "the body limit of the protocol");

    let frame = sess_a.mux_mut().build_data_frame(s1, &payload).unwrap();
    let event = deliver(&mut io_a, &mut io_b, &mut sess_b, &frame)
        .await
        .unwrap()
        .expect("must produce a Data event");

    match event {
        MuxEvent::Data { stream_id, data } => {
            assert_eq!(stream_id, s1);
            assert_eq!(
                data, payload,
                "MAX_FRAME_PAYLOAD data must round-trip byte-identical"
            );
        }
        other => panic!("expected Data event, got {other:?}"),
    }
}

/// A stream carries more than one window when the credit refills.
///
/// The sender fills the window and then waits. The receiver hands the
/// bytes to its consumer and gives the credit back on the control
/// stream. The sender then sends the rest. The test proves the two ends
/// agree on the counter over the wire.
///
/// Falsification: drop the `credit.send -= len` line in
/// `Mux::build_data_frame`. The sender then never waits, and the
/// receiver closes the session on the first frame over its window. The
/// delivery assertion goes RED.
#[tokio::test]
async fn credit_refill_carries_more_than_one_window() {
    use lptr_proto::{INITIAL_STREAM_CREDIT, MAX_FRAME_PAYLOAD};
    use lptr_secure::mux::CreditDirection;

    let (mut sess_a, mut sess_b, mut io_a, mut io_b) = paired_sessions();
    let stream = sess_a.mux_mut().open_stream("terminal").unwrap();
    let open = sess_a.mux().build_open_stream(stream, "terminal").unwrap();
    deliver(&mut io_a, &mut io_b, &mut sess_b, &open)
        .await
        .expect("the open frame must arrive");

    let chunk = vec![0x7eu8; MAX_FRAME_PAYLOAD];
    let total = INITIAL_STREAM_CREDIT as usize * 2;
    let mut sent = 0usize;
    let mut received = 0usize;
    let mut refills = 0usize;

    while sent < total {
        let frame = match sess_a.mux_mut().build_data_frame(stream, &chunk) {
            Ok(frame) => frame,
            Err(SecureError::NoSendCredit { .. }) => {
                // The window is empty. The receiver gives it back.
                let credit = sess_b
                    .mux_mut()
                    .build_credit(stream, received as u32)
                    .expect("the credit frame must build")
                    .expect("an empty window grants bytes");
                received = 0;
                refills += 1;
                deliver(&mut io_b, &mut io_a, &mut sess_a, &credit)
                    .await
                    .expect("the credit frame must arrive")
                    .expect("the credit must raise the send window");
                continue;
            }
            Err(other) => panic!("unexpected frame error: {other:?}"),
        };
        let event = deliver(&mut io_a, &mut io_b, &mut sess_b, &frame)
            .await
            .expect("a frame inside the credit must arrive")
            .expect("the frame must carry a data event");
        match event {
            MuxEvent::Data { stream_id, data } => {
                assert_eq!(stream_id, stream);
                assert_eq!(data.len(), MAX_FRAME_PAYLOAD);
                received += data.len();
                sent += data.len();
            }
            other => panic!("expected a data event, got {other:?}"),
        }
    }

    assert!(
        refills > 0,
        "the sender must wait for at least one refill: {sent} bytes"
    );
    assert_eq!(
        sess_a.mux().credit_for(stream, CreditDirection::Send),
        sess_b.mux().credit_for(stream, CreditDirection::Receive),
        "both ends must hold the same counter"
    );
}
