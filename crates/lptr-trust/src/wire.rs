//! Pairing stream wire protocol: CBOR message exchange over the encrypted
//! pairing-only session.
//!
//! The pairing stream carries CBOR messages between two ends during a
//! pairing flow. Each message is a DATA frame on the pairing stream. The
//! stream is opened by the initiator (requester) with purpose `"pairing"`.

use crate::TrustError;
use crate::pairing::{Direction, PairingManager, VERIFICATION_WINDOW_SECS};
use crate::verify;
use lptr_identity::DeviceId;
use lptr_secure::XxOutcome;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::Session;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// CBOR recursion limit for pairing messages.
const CBOR_RECURSION_LIMIT: usize = 4;

// ---------------------------------------------------------------------------
// Cancel-safe frame reader
// ---------------------------------------------------------------------------

/// A cancel-safe encrypted frame reader.
///
/// `read_exact` inside a `tokio::select!` arm is NOT cancel-safe: when
/// another arm wins, the partially filled buffer is dropped and the
/// bytes already read are lost. This struct hoists the read buffer and
/// progress cursor outside the select so a cancelled read resumes from
/// where it left off on the next poll.
///
/// Usage: create once, call `read_event` inside the select arm. When
/// the select cancels the future mid-read, the partial state survives
/// in `self` and the next `read_event` call picks up from the same
/// byte offset.
struct FrameReader {
    /// The 4-byte length prefix being read. `len_pos` tracks how many
    /// bytes have been filled.
    len_buf: [u8; 4],
    len_pos: usize,
    /// The ciphertext body being read. `None` when the length prefix
    /// has not been fully read yet. `ct_pos` tracks progress.
    ct_buf: Option<Vec<u8>>,
    ct_pos: usize,
}

impl FrameReader {
    /// Create a new reader with an empty buffer.
    fn new() -> Self {
        Self {
            len_buf: [0u8; 4],
            len_pos: 0,
            ct_buf: None,
            ct_pos: 0,
        }
    }

    /// Read one encrypted frame from the stream, decrypt it, and
    /// process it through the mux. Cancel-safe: partial progress is
    /// retained across cancellations.
    async fn read_event<S>(
        &mut self,
        stream: &mut S,
        session: &mut Session,
    ) -> Result<Option<MuxEvent>, TrustError>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        // Phase 1: read the 4-byte length prefix.
        while self.len_pos < 4 {
            let n = stream
                .read(&mut self.len_buf[self.len_pos..])
                .await
                .map_err(io_err("read frame len"))?;
            if n == 0 {
                return Err(TrustError::Io {
                    context: "read frame len: EOF".to_string(),
                    source: std::io::Error::other("unexpected eof"),
                });
            }
            self.len_pos += n;
        }

        // Phase 2: allocate the ciphertext buffer once.
        if self.ct_buf.is_none() {
            let ct_len = u32::from_be_bytes(self.len_buf) as usize;
            if ct_len > lptr_proto::MAX_NOISE_MSG {
                return Err(TrustError::Io {
                    context: "frame too large".to_string(),
                    source: std::io::Error::other("frame too large"),
                });
            }
            self.ct_buf = Some(vec![0u8; ct_len]);
            self.ct_pos = 0;
        }

        // Phase 3: read the ciphertext body.
        let ct = self.ct_buf.as_mut().unwrap();
        while self.ct_pos < ct.len() {
            let n = stream
                .read(&mut ct[self.ct_pos..])
                .await
                .map_err(io_err("read frame ct"))?;
            if n == 0 {
                return Err(TrustError::Io {
                    context: "read frame ct: EOF".to_string(),
                    source: std::io::Error::other("unexpected eof"),
                });
            }
            self.ct_pos += n;
        }

        // Phase 4: decrypt and process. Reset state for the next frame.
        let ct_owned = self.ct_buf.take().unwrap();
        self.len_pos = 0;
        self.ct_pos = 0;

        let pt = session.decrypt(&ct_owned).map_err(|e| TrustError::Io {
            context: format!("decrypt: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
        session
            .mux_mut()
            .process_frame(&pt)
            .map_err(|e| TrustError::Io {
                context: format!("mux: {e}"),
                source: std::io::Error::other(e.to_string()),
            })
    }
}

// ---------------------------------------------------------------------------
// Pairing message types
// ---------------------------------------------------------------------------

/// Envelope for pairing messages on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PairingMsg {
    /// Display name exchange (both directions).
    #[serde(rename = "pair_info")]
    PairInfo {
        /// The sender's display name.
        display_name: String,
    },
    /// The target starts the verification step.
    #[serde(rename = "verify_start")]
    VerifyStart {},
    /// The verification result (target to requester).
    #[serde(rename = "verify_result")]
    VerifyResult {
        /// Whether the verification passed.
        ok: bool,
    },
    /// The target denied the request.
    #[serde(rename = "pair_deny")]
    PairDeny {},
    /// Either end cancelled the request.
    #[serde(rename = "pair_cancel")]
    PairCancel {},
    /// The requester acknowledges a successful verification and has
    /// written its own trust record. The target writes trust only
    /// after receiving this message.
    #[serde(rename = "pair_ack")]
    PairAck {},
}

// ---------------------------------------------------------------------------
// Encode / decode helpers
// ---------------------------------------------------------------------------

/// Encode a pairing message to CBOR bytes.
pub fn encode_msg(msg: &PairingMsg) -> Result<Vec<u8>, TrustError> {
    let mut buf = Vec::new();
    ciborium::into_writer(msg, &mut buf).map_err(|e| TrustError::Io {
        context: format!("encode pairing message: {e}"),
        source: std::io::Error::other(e.to_string()),
    })?;
    Ok(buf)
}

/// Decode a pairing message from CBOR bytes.
pub fn decode_msg(data: &[u8]) -> Result<PairingMsg, TrustError> {
    ciborium::de::from_reader_with_recursion_limit(data, CBOR_RECURSION_LIMIT).map_err(|e| {
        TrustError::Io {
            context: format!("decode pairing message: {e}"),
            source: std::io::Error::other(e.to_string()),
        }
    })
}

// ---------------------------------------------------------------------------
// Session-level encrypt/decrypt helpers
// ---------------------------------------------------------------------------

/// Encrypt a mux frame and write it to the stream, prefixed with a u32 BE
/// length.
async fn send_frame<S>(
    stream: &mut S,
    session: &mut Session,
    frame: &[u8],
) -> Result<(), TrustError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let ct = session.encrypt(frame).map_err(|e| TrustError::Io {
        context: format!("encrypt: {e}"),
        source: std::io::Error::other(e.to_string()),
    })?;
    let len = (ct.len() as u32).to_be_bytes();
    stream.write_all(&len).await.map_err(io_err("write len"))?;
    stream.write_all(&ct).await.map_err(io_err("write ct"))?;
    stream.flush().await.map_err(io_err("flush"))?;
    Ok(())
}

/// Read one encrypted frame from the stream, decrypt it, and process it
/// through the mux.
async fn recv_event<S>(
    stream: &mut S,
    session: &mut Session,
) -> Result<Option<MuxEvent>, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(io_err("read frame len"))?;
    let ct_len = u32::from_be_bytes(len_buf) as usize;
    if ct_len > lptr_proto::MAX_NOISE_MSG {
        return Err(TrustError::Io {
            context: "frame too large".to_string(),
            source: std::io::Error::other("frame too large"),
        });
    }
    let mut ct = vec![0u8; ct_len];
    stream
        .read_exact(&mut ct)
        .await
        .map_err(io_err("read frame ct"))?;
    let pt = session.decrypt(&ct).map_err(|e| TrustError::Io {
        context: format!("decrypt: {e}"),
        source: std::io::Error::other(e.to_string()),
    })?;
    session
        .mux_mut()
        .process_frame(&pt)
        .map_err(|e| TrustError::Io {
            context: format!("mux: {e}"),
            source: std::io::Error::other(e.to_string()),
        })
}

/// Build a DATA frame with a pairing message, encrypt it, and send it.
async fn send_pairing_msg<S>(
    stream: &mut S,
    session: &mut Session,
    stream_id: u32,
    msg: &PairingMsg,
) -> Result<(), TrustError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let body = encode_msg(msg)?;
    let frame = session
        .mux()
        .build_data_frame(stream_id, &body)
        .map_err(|e| TrustError::Io {
            context: format!("build data frame: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
    send_frame(stream, session, &frame).await
}

/// Per-read timeout for individual reads inside the pairing stream.
/// Prevents a silent-after-XX peer from holding the slot indefinitely.
///
/// The initiator applies this bound to the first read of the flow: the
/// `pair_info` message from the target. The client uses the value to
/// derive its own first-read deadline.
pub const READ_TIMEOUT_SECS: u64 = 30;

/// Wait for one DATA event on the pairing stream and decode it.
///
/// Each underlying read has a per-read timeout so a silent peer cannot
/// hold the connection open forever. The first StreamOpened event sets the
/// pairing stream ID (stored in `pairing_sid`); subsequent DATA frames on
/// any other stream are rejected.
async fn recv_pairing_msg<S>(
    stream: &mut S,
    session: &mut Session,
    pairing_sid: &mut Option<u32>,
) -> Result<PairingMsg, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    recv_pairing_msg_timed(
        stream,
        session,
        pairing_sid,
        std::time::Duration::from_secs(READ_TIMEOUT_SECS),
    )
    .await
}

/// Wait for one DATA event with a caller-specified read timeout.
///
/// The initiator uses [`PENDING_WINDOW_SECS`](crate::pairing::PENDING_WINDOW_SECS)
/// for the "waiting for target decision" read so the human has the
/// full pending window to run `access allow`.
async fn recv_pairing_msg_timed<S>(
    stream: &mut S,
    session: &mut Session,
    pairing_sid: &mut Option<u32>,
    timeout: std::time::Duration,
) -> Result<PairingMsg, TrustError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    loop {
        let event = tokio::time::timeout(timeout, recv_event(stream, session))
            .await
            .map_err(|_| TrustError::Io {
                context: "per-read timeout waiting for pairing message".to_string(),
                source: std::io::Error::other("timeout"),
            })??;
        match event {
            Some(MuxEvent::Data { stream_id, data }) => {
                // Reject DATA on any stream other than the pairing stream.
                if let Some(sid) = pairing_sid
                    && stream_id != *sid
                {
                    return Err(TrustError::Io {
                        context: format!(
                            "data on stream {stream_id}, expected pairing stream {sid}"
                        ),
                        source: std::io::Error::other("protocol error"),
                    });
                }
                return decode_msg(&data);
            }
            Some(MuxEvent::StreamOpened { stream_id, purpose }) => {
                if purpose != "pairing" {
                    return Err(TrustError::Io {
                        context: format!("expected purpose \"pairing\", got \"{purpose}\""),
                        source: std::io::Error::other("protocol error"),
                    });
                }
                *pairing_sid = Some(stream_id);
                continue;
            }
            Some(MuxEvent::StreamClosed { .. }) => {
                return Err(TrustError::Io {
                    context: "pairing stream closed by peer".to_string(),
                    source: std::io::Error::other("stream closed"),
                });
            }
            None => continue,
            Some(_) => continue,
        }
    }
}

fn io_err(ctx: &str) -> impl FnOnce(std::io::Error) -> TrustError + '_ {
    move |e| TrustError::Io {
        context: ctx.to_string(),
        source: e,
    }
}

// ---------------------------------------------------------------------------
// Responder (target) side
// ---------------------------------------------------------------------------

/// The external decision for an inbound pairing request.
///
/// The wire responder awaits a future that resolves to this value. The
/// daemon delivers `Allow` when the human runs `access allow` and `Deny`
/// when the human runs `access deny`. A pending-window timeout in the
/// responder maps to `Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderDecision {
    /// Proceed to the verification step.
    Allow,
    /// Deny the request and send `PairDeny`.
    Deny,
}

/// Result of the responder pairing flow.
pub struct ResponderResult {
    /// The request ID in the pairing manager.
    pub request_id: String,
    /// Whether the pairing succeeded.
    pub paired: bool,
    /// Whether the requester cancelled during the flow.
    pub cancelled_by_requester: bool,
}

/// Run the responder (target) side of the pairing flow on an XX session.
///
/// This function runs after the XX handshake completes on the inbound side.
/// It:
/// 1. Creates a pairing-only Session from the XX transport state.
/// 2. Waits for the initiator to open the pairing stream and send pair_info.
/// 3. Sends its own pair_info.
/// 4. Creates the inbound pending request in the PairingManager.
/// 5. Calls `on_request_created` with the request ID so the caller can
///    register the rendezvous channels in the decision registry.
/// 6. Awaits the `decision` future for the allow/deny signal, bounded by
///    the remaining pending window. No decision within the window sends
///    `PairDeny` and cleans the slot.
///
/// The `decision` future resolves to [`ResponderDecision::Allow`] or
/// [`ResponderDecision::Deny`]. The daemon builds this future from a
/// `tokio::sync::oneshot::Receiver` that the IPC handler resolves.
///
/// The `decide` callback runs only after `Allow`. It receives the request
/// ID, the three verification cards, and the true card index. It returns
/// `Some(pick)` with the user's choice (0, 1, or 2), or `None` to abort.
/// The callback is async so the daemon can wait for a human pick over a
/// cross-process channel without blocking a tokio worker.
///
/// The `on_request_created` callback fires once, right after
/// `create_inbound`, with the request ID as the argument. The daemon uses
/// it to register the decision and card/pick channels in the per-request
/// rendezvous registry.
#[allow(clippy::too_many_arguments)]
pub async fn run_responder<S, Dec, Fut>(
    stream: &mut S,
    xx: XxOutcome,
    local_display_name: &str,
    local_public_key: &[u8; 32],
    manager: &Arc<Mutex<PairingManager>>,
    decision: Dec,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
    on_request_created: impl FnOnce(&str),
) -> Result<ResponderResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    Dec: std::future::Future<Output = ResponderDecision>,
    Fut: std::future::Future<Output = Option<usize>>,
{
    let peer_id = xx.outcome.remote_device_id();

    // Create a pairing-only session from the XX transport.
    let mut session = Session::new_pairing(peer_id.clone(), xx.transport, false);

    // The pairing stream ID is set by the first StreamOpened event.
    let mut pairing_sid: Option<u32> = None;

    // Wait for the initiator to open the pairing stream and send pair_info.
    let peer_name = {
        let msg = recv_pairing_msg(stream, &mut session, &mut pairing_sid).await?;
        match msg {
            PairingMsg::PairInfo { display_name } => display_name,
            _ => {
                return Err(TrustError::Io {
                    context: "expected pair_info from initiator".to_string(),
                    source: std::io::Error::other("protocol error"),
                });
            }
        }
    };

    let pairing_stream_id = pairing_sid.ok_or_else(|| TrustError::Io {
        context: "no pairing stream opened by initiator".to_string(),
        source: std::io::Error::other("protocol error"),
    })?;
    send_pairing_msg(
        stream,
        &mut session,
        pairing_stream_id,
        &PairingMsg::PairInfo {
            display_name: local_display_name.to_string(),
        },
    )
    .await?;

    // Create the inbound pending request.
    let request_id = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock pairing manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.create_inbound(&peer_id, xx.outcome.clone(), &peer_name)?
    };

    // Notify the caller so it can register the rendezvous channels.
    on_request_created(&request_id);

    // Compute the remaining pending window. The request deadline was set
    // by create_inbound; use whatever time is left.
    let remaining = {
        let mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock pairing manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        match mgr.find(&request_id) {
            Some(req) => req.remaining(),
            None => std::time::Duration::from_secs(0),
        }
    };

    // A single FrameReader spans the pending-window select, the
    // verification select, and the pre-complete drain. A partial read
    // dropped in one select survives in the reader and resumes on the
    // next poll, so no bytes are lost across phases.
    let mut frame_reader = FrameReader::new();

    // Await the external decision, bounded by the pending window.
    // Race against a read on the pairing stream so the responder
    // detects a requester disconnect (EOF or unexpected frame) and
    // aborts the request instead of parking for the full window.
    let resolved = {
        let decision_or_timeout = async {
            match tokio::time::timeout(remaining, decision).await {
                Ok(d) => d,
                Err(_) => ResponderDecision::Deny,
            }
        };
        tokio::pin!(decision_or_timeout);
        loop {
            let peer_read = frame_reader.read_event(stream, &mut session);
            tokio::pin!(peer_read);
            tokio::select! {
                d = &mut decision_or_timeout => break d,
                read_result = &mut peer_read => {
                    // The peer sent data, a cancel, or disconnected.
                    // The only legitimate in-window message from the
                    // initiator is PairCancel. EOF and StreamClosed
                    // mean the requester dropped the connection.
                    match read_result {
                        Err(_) | Ok(None) => {
                            let _ = manager.lock().map(|mut m| {
                                let _ = m.cancel(&request_id);
                            });
                            return Ok(ResponderResult {
                                request_id,
                                paired: false,
                                cancelled_by_requester: false,
                            });
                        }
                        Ok(Some(MuxEvent::StreamClosed { .. })) => {
                            let _ = manager.lock().map(|mut m| {
                                let _ = m.cancel(&request_id);
                            });
                            return Ok(ResponderResult {
                                request_id,
                                paired: false,
                                cancelled_by_requester: false,
                            });
                        }
                        Ok(Some(MuxEvent::Data { data, .. })) => {
                            // PairCancel is the one legitimate message
                            // during the pending window.
                            if let Ok(PairingMsg::PairCancel {}) = decode_msg(&data) {
                                let _ = manager.lock().map(|mut m| {
                                    let _ = m.cancel(&request_id);
                                });
                                return Ok(ResponderResult {
                                    request_id,
                                    paired: false,
                                    cancelled_by_requester: true,
                                });
                            }
                            return Err(TrustError::Io {
                                context: "unexpected data from requester during pending window"
                                    .to_string(),
                                source: std::io::Error::other("protocol error"),
                            });
                        }
                        Ok(Some(_)) => {
                            // Non-data frame (e.g. StreamOpened): ignore
                            // and loop back to read the next frame.
                            continue;
                        }
                    }
                }
            }
        }
    };

    if resolved == ResponderDecision::Deny {
        // The IPC handler may have already transitioned the state.
        // Ignore errors from deny(). The lock guard is scoped to
        // this block and dropped before the next await point.
        {
            let deny_result = manager.lock().map(|mut m| {
                let _ = m.deny(&request_id);
            });
            if deny_result.is_err() {
                return Err(TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                });
            }
        }
        send_pairing_msg(
            stream,
            &mut session,
            pairing_stream_id,
            &PairingMsg::PairDeny {},
        )
        .await?;
        return Ok(ResponderResult {
            request_id,
            paired: false,
            cancelled_by_requester: false,
        });
    }

    // Allow: start verification.
    let (_triple, cards, true_index) = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock pairing manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        mgr.allow(&request_id)?
    };

    // Send verify_start BEFORE the pick so the requester can show the
    // emoji triple while the target human chooses the card.
    send_pairing_msg(
        stream,
        &mut session,
        pairing_stream_id,
        &PairingMsg::VerifyStart {},
    )
    .await?;

    // Call the async decision callback (the human pick over IPC) while
    // also polling the pairing stream for a PairCancel from the
    // requester. The same FrameReader from the pending-window select
    // carries any partial read state into this phase. The only
    // legitimate in-window message from the requester during
    // verification is PairCancel.
    let decision = {
        let decide_fut = decide(request_id.clone(), cards, true_index);
        tokio::pin!(decide_fut);
        loop {
            let read_event = frame_reader.read_event(stream, &mut session);
            tokio::pin!(read_event);
            tokio::select! {
                d = &mut decide_fut => break d,
                read_result = &mut read_event => {
                    match read_result {
                        Ok(Some(MuxEvent::Data { data, .. })) => {
                            if let Ok(PairingMsg::PairCancel {}) = decode_msg(&data) {
                                // The requester cancelled. Abort the
                                // verification: no trust record.
                                let _ = manager.lock().map(|mut m| {
                                    let _ = m.cancel(&request_id);
                                });
                                return Ok(ResponderResult {
                                    request_id,
                                    paired: false,
                                    cancelled_by_requester: true,
                                });
                            }
                            // Any other message is a protocol error.
                            return Err(TrustError::Io {
                                context: "unexpected data during verification".to_string(),
                                source: std::io::Error::other("protocol error"),
                            });
                        }
                        Ok(Some(MuxEvent::StreamClosed { .. })) | Err(_) | Ok(None) => {
                            // The requester disconnected. Abort.
                            let _ = manager.lock().map(|mut m| {
                                let _ = m.cancel(&request_id);
                            });
                            return Ok(ResponderResult {
                                request_id,
                                paired: false,
                                cancelled_by_requester: true,
                            });
                        }
                        Ok(Some(_)) => {
                            // Non-data frame (e.g. StreamOpened): ignore.
                            continue;
                        }
                    }
                }
            }
        }
    };

    match decision {
        Some(pick) => {
            // Validate the pick.
            let correct = {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                mgr.validate_pick(&request_id, pick)?
            };

            if correct {
                // Guard: verify the request is still in Verifying state
                // before sending the result. A concurrent cancel could
                // have moved it to Cancelled.
                {
                    let mgr = manager.lock().map_err(|_| TrustError::Io {
                        context: "lock pairing manager".to_string(),
                        source: std::io::Error::other("poisoned"),
                    })?;
                    match mgr.find(&request_id) {
                        Some(req) if req.state.to_string() == "verifying" => {}
                        _ => {
                            return Ok(ResponderResult {
                                request_id,
                                paired: false,
                                cancelled_by_requester: false,
                            });
                        }
                    }
                }

                // Non-blocking drain: if the decide arm won the same
                // poll as a buffered PairCancel, check before sending
                // the result.
                {
                    use tokio::time::Duration;
                    let drain = tokio::time::timeout(
                        Duration::from_millis(0),
                        frame_reader.read_event(stream, &mut session),
                    )
                    .await;
                    if let Ok(Ok(Some(MuxEvent::Data { data, .. }))) = drain
                        && let Ok(PairingMsg::PairCancel {}) = decode_msg(&data)
                    {
                        let _ = manager.lock().map(|mut m| {
                            let _ = m.cancel(&request_id);
                        });
                        return Ok(ResponderResult {
                            request_id,
                            paired: false,
                            cancelled_by_requester: true,
                        });
                    }
                }

                // Send verify_result ok=true. Do NOT write trust yet.
                // The requester writes trust first and then sends
                // PairAck. The target writes trust only after PairAck.
                // This guarantees the dangerous direction (target has
                // trust + ControlGrant, requester has nothing) is
                // impossible by construction.
                send_pairing_msg(
                    stream,
                    &mut session,
                    pairing_stream_id,
                    &PairingMsg::VerifyResult { ok: true },
                )
                .await?;

                // Wait for PairAck, PairCancel, or EOF/timeout.
                let remaining = {
                    let mgr = manager.lock().map_err(|_| TrustError::Io {
                        context: "lock pairing manager".to_string(),
                        source: std::io::Error::other("poisoned"),
                    })?;
                    match mgr.find(&request_id) {
                        Some(req) => req.remaining(),
                        None => std::time::Duration::from_secs(0),
                    }
                };

                let ack_timeout = remaining.max(std::time::Duration::from_secs(5));
                let ack_read = tokio::time::timeout(
                    ack_timeout,
                    frame_reader.read_event(stream, &mut session),
                )
                .await;

                match ack_read {
                    Ok(Ok(Some(MuxEvent::Data { data, .. }))) => {
                        match decode_msg(&data) {
                            Ok(PairingMsg::PairAck {}) => {
                                // The requester wrote trust and acked.
                                // Now write trust on the target side.
                                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                                    context: "lock pairing manager".to_string(),
                                    source: std::io::Error::other("poisoned"),
                                })?;
                                mgr.complete_pairing(
                                    &request_id,
                                    Direction::Inbound,
                                    local_public_key,
                                    local_display_name,
                                )?;
                                Ok(ResponderResult {
                                    request_id,
                                    paired: true,
                                    cancelled_by_requester: false,
                                })
                            }
                            Ok(PairingMsg::PairCancel {}) => {
                                let _ = manager.lock().map(|mut m| {
                                    let _ = m.cancel(&request_id);
                                });
                                Ok(ResponderResult {
                                    request_id,
                                    paired: false,
                                    cancelled_by_requester: true,
                                })
                            }
                            _ => {
                                let _ = manager.lock().map(|mut m| {
                                    let _ = m.cancel(&request_id);
                                });
                                Ok(ResponderResult {
                                    request_id,
                                    paired: false,
                                    cancelled_by_requester: false,
                                })
                            }
                        }
                    }
                    // EOF, stream closed, error, or timeout: no ack.
                    _ => {
                        let _ = manager.lock().map(|mut m| {
                            let _ = m.cancel(&request_id);
                        });
                        Ok(ResponderResult {
                            request_id,
                            paired: false,
                            cancelled_by_requester: false,
                        })
                    }
                }
            } else {
                // Wrong pick: record failure.
                {
                    let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                        context: "lock pairing manager".to_string(),
                        source: std::io::Error::other("poisoned"),
                    })?;
                    let _ = mgr.record_failure(&request_id, Direction::Inbound);
                }

                // Send verify_result ok=false.
                send_pairing_msg(
                    stream,
                    &mut session,
                    pairing_stream_id,
                    &PairingMsg::VerifyResult { ok: false },
                )
                .await?;

                Ok(ResponderResult {
                    request_id,
                    paired: false,
                    cancelled_by_requester: false,
                })
            }
        }
        None => {
            // The callback declined to pick. Record a failure.
            {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let _ = mgr.record_failure(&request_id, Direction::Inbound);
            }

            send_pairing_msg(
                stream,
                &mut session,
                pairing_stream_id,
                &PairingMsg::VerifyResult { ok: false },
            )
            .await?;

            Ok(ResponderResult {
                request_id,
                paired: false,
                cancelled_by_requester: false,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Initiator (requester) side
// ---------------------------------------------------------------------------

/// Result of the initiator pairing flow.
pub struct InitiatorResult {
    /// The request ID in the pairing manager.
    pub request_id: String,
    /// Whether the pairing succeeded.
    pub paired: bool,
    /// Whether the user cancelled the request.
    pub cancelled: bool,
    /// The derived verification triple (set when verification starts).
    pub triple: Option<[u8; verify::TRIPLE_LEN]>,
}

/// Run the initiator (requester) side of the pairing flow on an XX session.
///
/// This function runs after the XX handshake completes on the outbound side.
/// It:
/// 1. Creates a pairing-only Session from the XX transport state.
/// 2. Opens the pairing stream and sends pair_info.
/// 3. Receives the target's pair_info.
/// 4. Creates the outbound pending request in the PairingManager.
/// 5. Calls `on_request_created` with the request ID so the daemon
///    can capture the outbound slot for disconnect cancellation.
/// 6. Waits for verify_start, then derives the triple and calls
///    `on_verify` so the caller can display the emoji BEFORE the
///    verification result arrives.
/// 7. Waits for verify_result.
///
/// The `cancel_rx` channel lets the daemon signal a user-initiated
/// cancel (`pair cancel`). When the signal arrives during the pending
/// window, the initiator sends `PairCancel` on the wire and returns
/// with `paired = false`.
#[allow(clippy::too_many_arguments)]
pub async fn run_initiator<S>(
    stream: &mut S,
    xx: XxOutcome,
    target: &DeviceId,
    local_display_name: &str,
    local_public_key: &[u8; 32],
    manager: &Arc<Mutex<PairingManager>>,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    on_request_created: impl FnOnce(&str),
    on_verify: impl FnOnce(&str, &[u8; verify::TRIPLE_LEN]),
) -> Result<InitiatorResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let peer_id = xx.outcome.remote_device_id();

    // Create a pairing-only session from the XX transport.
    let mut session = Session::new_pairing(peer_id.clone(), xx.transport, true);

    // Open the pairing stream.
    let pairing_stream_id = session
        .mux_mut()
        .open_stream()
        .map_err(|e| TrustError::Io {
            context: format!("open pairing stream: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
    let open_frame = session
        .mux()
        .build_open_stream(pairing_stream_id, "pairing")
        .map_err(|e| TrustError::Io {
            context: format!("build open stream: {e}"),
            source: std::io::Error::other(e.to_string()),
        })?;
    send_frame(stream, &mut session, &open_frame).await?;

    // Send pair_info.
    send_pairing_msg(
        stream,
        &mut session,
        pairing_stream_id,
        &PairingMsg::PairInfo {
            display_name: local_display_name.to_string(),
        },
    )
    .await?;

    // The initiator opened the stream; set the pairing stream ID.
    let mut pairing_sid: Option<u32> = Some(pairing_stream_id);

    // Receive the target's pair_info.
    let peer_name = {
        let msg = recv_pairing_msg(stream, &mut session, &mut pairing_sid).await?;
        match msg {
            PairingMsg::PairInfo { display_name } => display_name,
            PairingMsg::PairDeny {} => {
                return Ok(InitiatorResult {
                    request_id: String::new(),
                    paired: false,
                    cancelled: false,
                    triple: None,
                });
            }
            _ => {
                return Err(TrustError::Io {
                    context: "expected pair_info from target".to_string(),
                    source: std::io::Error::other("protocol error"),
                });
            }
        }
    };

    // Create the outbound pending request.
    let request_id = {
        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
            context: "lock pairing manager".to_string(),
            source: std::io::Error::other("poisoned"),
        })?;
        let id = mgr.create_outbound(target, xx.outcome.clone())?;
        mgr.set_outbound_name(&peer_name);
        id
    };

    // Notify the caller so it can capture the outbound request ID
    // for disconnect cancellation.
    on_request_created(&request_id);

    // Wait for verify_start, deny, cancel-from-peer, or cancel-from-user.
    // Two time bounds apply: a per-read timeout catches a silent peer, and
    // an outer timeout caps the total wait to the pending window. The
    // cancel_rx channel lets the daemon signal a user-initiated cancel.
    //
    // The select result is captured as an enum so the pinned future is
    // dropped before the rest of the function borrows stream and session.
    // The cancel receiver threads through both the pending wait and
    // the verification wait so a user cancel can fire at any phase.
    enum PendingOutcome {
        /// The peer sent a message. The cancel receiver survives for
        /// the verification phase.
        Msg(PairingMsg, tokio::sync::oneshot::Receiver<()>),
        UserCancel,
        ReadError(TrustError),
        Timeout,
    }
    let pending_dur = std::time::Duration::from_secs(crate::pairing::PENDING_WINDOW_SECS);
    let outcome = {
        let read_fut = tokio::time::timeout(
            pending_dur,
            recv_pairing_msg_timed(stream, &mut session, &mut pairing_sid, pending_dur),
        );
        tokio::pin!(read_fut);
        tokio::select! {
            r = &mut read_fut => match r {
                Ok(Ok(m)) => PendingOutcome::Msg(m, cancel_rx),
                Ok(Err(e)) => PendingOutcome::ReadError(e),
                Err(_) => PendingOutcome::Timeout,
            },
            _ = &mut cancel_rx => PendingOutcome::UserCancel,
        }
    };

    let (msg, mut cancel_rx) = match outcome {
        PendingOutcome::Msg(m, crx) => (m, crx),
        PendingOutcome::UserCancel => {
            let _ = manager.lock().map(|mut mgr| {
                let _ = mgr.cancel(&request_id);
            });
            let _ = send_pairing_msg(
                stream,
                &mut session,
                pairing_stream_id,
                &PairingMsg::PairCancel {},
            )
            .await;
            return Ok(InitiatorResult {
                request_id,
                paired: false,
                cancelled: true,
                triple: None,
            });
        }
        PendingOutcome::ReadError(e) => {
            let _ = manager.lock().map(|mut mgr| {
                let _ = mgr.cancel(&request_id);
            });
            if e.to_string().contains("read frame len") {
                return Err(e);
            }
            return Err(TrustError::Io {
                context: format!("waiting for target decision: {e}"),
                source: std::io::Error::other("timeout"),
            });
        }
        PendingOutcome::Timeout => {
            let _ = manager.lock().map(|mut mgr| {
                let _ = mgr.cancel(&request_id);
            });
            return Err(TrustError::Io {
                context: "pending window expired waiting for target decision".to_string(),
                source: std::io::Error::other("timeout"),
            });
        }
    };

    match msg {
        PairingMsg::VerifyStart {} => {
            // Start verification on the requester side.
            let triple = {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                mgr.start_verification(&request_id)?
            };

            // Show the emoji to the human BEFORE waiting for the result.
            on_verify(&request_id, &triple);

            // Wait for verify_result OR a user cancel. The cancel_rx
            // survives from the pending-window select so a user cancel
            // during verification sends PairCancel and aborts.
            //
            // The cancel_rx must also survive into the ack phase: a
            // cancel between verify_result and pair_ack sends PairCancel
            // instead of PairAck (no trust write on either side).
            enum VerifyOutcome {
                Msg(PairingMsg, tokio::sync::oneshot::Receiver<()>),
                UserCancel,
                Timeout,
                ReadError(TrustError),
            }
            let verify_outcome = {
                let read_fut = tokio::time::timeout(
                    std::time::Duration::from_secs(VERIFICATION_WINDOW_SECS),
                    recv_pairing_msg(stream, &mut session, &mut pairing_sid),
                );
                tokio::pin!(read_fut);
                tokio::select! {
                    r = &mut read_fut => match r {
                        Ok(Ok(m)) => VerifyOutcome::Msg(m, cancel_rx),
                        Ok(Err(e)) => VerifyOutcome::ReadError(e),
                        Err(_) => VerifyOutcome::Timeout,
                    },
                    _ = &mut cancel_rx => VerifyOutcome::UserCancel,
                }
            };

            // Handle cancel and error outcomes before the message match.
            let (result_msg, mut cancel_rx) = match verify_outcome {
                VerifyOutcome::Msg(m, crx) => (m, crx),
                VerifyOutcome::UserCancel => {
                    let _ = manager.lock().map(|mut mgr| {
                        let _ = mgr.cancel(&request_id);
                    });
                    let _ = send_pairing_msg(
                        stream,
                        &mut session,
                        pairing_stream_id,
                        &PairingMsg::PairCancel {},
                    )
                    .await;
                    return Ok(InitiatorResult {
                        request_id,
                        paired: false,
                        cancelled: true,
                        triple: Some(triple),
                    });
                }
                VerifyOutcome::Timeout => {
                    return Err(TrustError::Io {
                        context: "verification window expired".to_string(),
                        source: std::io::Error::other("timeout"),
                    });
                }
                VerifyOutcome::ReadError(e) => return Err(e),
            };

            match result_msg {
                PairingMsg::VerifyResult { ok: true } => {
                    // Check if a cancel arrived between the read and
                    // now. A non-blocking poll on cancel_rx: if it
                    // fires, send PairCancel instead of PairAck.
                    if cancel_rx.try_recv().is_ok() {
                        let _ = manager.lock().map(|mut mgr| {
                            let _ = mgr.cancel(&request_id);
                        });
                        let _ = send_pairing_msg(
                            stream,
                            &mut session,
                            pairing_stream_id,
                            &PairingMsg::PairCancel {},
                        )
                        .await;
                        return Ok(InitiatorResult {
                            request_id,
                            paired: false,
                            cancelled: true,
                            triple: Some(triple),
                        });
                    }

                    // Write trust on the requester side FIRST.
                    {
                        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                            context: "lock pairing manager".to_string(),
                            source: std::io::Error::other("poisoned"),
                        })?;
                        mgr.complete_pairing(
                            &request_id,
                            Direction::Outbound,
                            local_public_key,
                            local_display_name,
                        )?;
                    }

                    // Send PairAck so the target can write trust.
                    // Once the ack is sent, a later cancel is not a
                    // cancel: the local state is paired and the user
                    // path is `point remove`.
                    send_pairing_msg(
                        stream,
                        &mut session,
                        pairing_stream_id,
                        &PairingMsg::PairAck {},
                    )
                    .await?;

                    Ok(InitiatorResult {
                        request_id,
                        paired: true,
                        cancelled: false,
                        triple: Some(triple),
                    })
                }
                PairingMsg::VerifyResult { ok: false } => {
                    {
                        let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                            context: "lock pairing manager".to_string(),
                            source: std::io::Error::other("poisoned"),
                        })?;
                        let _ = mgr.record_failure(&request_id, Direction::Outbound);
                    }
                    Ok(InitiatorResult {
                        request_id,
                        paired: false,
                        cancelled: false,
                        triple: Some(triple),
                    })
                }
                _ => Err(TrustError::Io {
                    context: "unexpected message during verification".to_string(),
                    source: std::io::Error::other("protocol error"),
                }),
            }
        }
        PairingMsg::PairDeny {} => {
            // A deny is not a verification failure. Set the state to
            // Denied without bumping the cooldown counter.
            {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let _ = mgr.deny_outbound(&request_id);
            }
            Ok(InitiatorResult {
                request_id,
                paired: false,
                cancelled: false,
                triple: None,
            })
        }
        PairingMsg::PairCancel {} => {
            {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                let _ = mgr.cancel(&request_id);
            }
            Ok(InitiatorResult {
                request_id,
                paired: false,
                cancelled: true,
                triple: None,
            })
        }
        _ => Err(TrustError::Io {
            context: "unexpected message while pending".to_string(),
            source: std::io::Error::other("protocol error"),
        }),
    }
}
