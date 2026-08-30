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
const READ_TIMEOUT_SECS: u64 = 30;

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
    loop {
        let event = tokio::time::timeout(
            std::time::Duration::from_secs(READ_TIMEOUT_SECS),
            recv_event(stream, session),
        )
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

/// Result of the responder pairing flow.
pub struct ResponderResult {
    /// The request ID in the pairing manager.
    pub request_id: String,
    /// Whether the pairing succeeded.
    pub paired: bool,
}

/// Run the responder (target) side of the pairing flow on an XX session.
///
/// This function runs after the XX handshake completes on the inbound side.
/// It:
/// 1. Creates a pairing-only Session from the XX transport state.
/// 2. Waits for the initiator to open the pairing stream and send pair_info.
/// 3. Sends its own pair_info.
/// 4. Creates the inbound pending request in the PairingManager.
/// 5. Waits for an IPC decision (allow/deny/cancel) or timeout.
///
/// The `decide` callback is called after the request is allowed and the
/// verification cards are ready. It receives the request ID, the three
/// cards, and the true card index. It must return `Some(pick)` with the
/// user's choice (0, 1, or 2), or `None` to deny the request.
///
/// When `auto_allow` is `true`, the function calls `allow()` immediately.
/// When `false`, it calls `deny()` and sends `pair_deny`.
///
/// The `decide` callback receives the request ID, the three verification
/// cards, and the true card index. It returns `Some(pick)` with the
/// user's choice (0, 1, or 2), or `None` to deny. The callback is async
/// so the daemon IPC feature can wait for a human decision over a cross-
/// process channel without blocking a tokio worker.
pub async fn run_responder<S, Fut>(
    stream: &mut S,
    xx: XxOutcome,
    local_display_name: &str,
    local_public_key: &[u8; 32],
    manager: &Arc<Mutex<PairingManager>>,
    auto_allow: bool,
    decide: impl FnOnce(String, [[u8; 3]; 3], usize) -> Fut,
) -> Result<ResponderResult, TrustError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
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

    if !auto_allow {
        // Deny the request.
        {
            let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                context: "lock pairing manager".to_string(),
                source: std::io::Error::other("poisoned"),
            })?;
            let _ = mgr.deny(&request_id);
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

    // Call the async decision callback with the cards and true index.
    let decision = decide(request_id.clone(), cards, true_index).await;

    match decision {
        Some(pick) => {
            // Send verify_start to the requester.
            send_pairing_msg(
                stream,
                &mut session,
                pairing_stream_id,
                &PairingMsg::VerifyStart {},
            )
            .await?;

            // Validate the pick.
            let correct = {
                let mut mgr = manager.lock().map_err(|_| TrustError::Io {
                    context: "lock pairing manager".to_string(),
                    source: std::io::Error::other("poisoned"),
                })?;
                mgr.validate_pick(&request_id, pick)?
            };

            if correct {
                // Complete pairing on the target side.
                {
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
                }

                // Send verify_result ok=true.
                send_pairing_msg(
                    stream,
                    &mut session,
                    pairing_stream_id,
                    &PairingMsg::VerifyResult { ok: true },
                )
                .await?;

                Ok(ResponderResult {
                    request_id,
                    paired: true,
                })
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
/// 5. Waits for verify_start, then derives the triple and calls
///    `on_verify` so the caller can display the emoji BEFORE the
///    verification result arrives.
/// 6. Waits for verify_result.
pub async fn run_initiator<S>(
    stream: &mut S,
    xx: XxOutcome,
    target: &DeviceId,
    local_display_name: &str,
    local_public_key: &[u8; 32],
    manager: &Arc<Mutex<PairingManager>>,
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

    // Wait for verify_start or deny/cancel.
    let msg = tokio::time::timeout(
        std::time::Duration::from_secs(crate::pairing::PENDING_WINDOW_SECS),
        recv_pairing_msg(stream, &mut session, &mut pairing_sid),
    )
    .await
    .map_err(|_| TrustError::Io {
        context: "pending window expired waiting for target decision".to_string(),
        source: std::io::Error::other("timeout"),
    })??;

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

            // Wait for verify_result.
            let result_msg = tokio::time::timeout(
                std::time::Duration::from_secs(VERIFICATION_WINDOW_SECS),
                recv_pairing_msg(stream, &mut session, &mut pairing_sid),
            )
            .await
            .map_err(|_| TrustError::Io {
                context: "verification window expired".to_string(),
                source: std::io::Error::other("timeout"),
            })??;

            match result_msg {
                PairingMsg::VerifyResult { ok: true } => {
                    // Complete pairing on the requester side.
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
                    Ok(InitiatorResult {
                        request_id,
                        paired: true,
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
                triple: None,
            })
        }
        _ => Err(TrustError::Io {
            context: "unexpected message while pending".to_string(),
            source: std::io::Error::other("protocol error"),
        }),
    }
}
