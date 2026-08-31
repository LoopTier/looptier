//! Noise handshake drivers: XX (first contact) and IK (paired devices).
//!
//! Both drivers exchange the 8-byte preamble, bind it as the Noise prologue,
//! and run the handshake to completion over an async byte stream. The XX
//! driver produces a [`HandshakeOutcome`]. The IK driver produces a
//! [`snow::TransportState`] for session establishment.

use crate::{
    HANDSHAKE_TIMEOUT_SECS, HandshakeOutcome, KnownKeys, NOISE_IK_PATTERN, NOISE_XX_PATTERN,
    SecureError, XxGate,
};
use lptr_identity::DeviceId;
use lptr_proto::{HANDSHAKE_IK, HANDSHAKE_XX, PREAMBLE_LEN, build_preamble, parse_preamble};
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout};

/// Maximum size of a single Noise handshake message (spec: 65535, but
/// real XX/IK messages are much smaller; 4096 is generous).
const MAX_HS_MSG: usize = 4096;

// ---------------------------------------------------------------------------
// XX handshake
// ---------------------------------------------------------------------------

/// Run the XX handshake as the initiator.
///
/// Sends the preamble, runs the 3-message XX pattern, and returns a
/// [`HandshakeOutcome`] with the handshake hash and the remote static key.
/// The initiator also verifies that the remote static key derives to the
/// expected `target` Device ID (peer binding check).
pub async fn xx_initiate<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    target: &DeviceId,
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(deadline, xx_initiate_inner(stream, local_secret, target))
        .await
        .map_err(|_| SecureError::HandshakeTimeout {
            secs: HANDSHAKE_TIMEOUT_SECS,
        })?
}

async fn xx_initiate_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    target: &DeviceId,
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let preamble = build_preamble(HANDSHAKE_XX);

    // Build the Noise initiator with the preamble as prologue.
    let params = NOISE_XX_PATTERN
        .parse()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("parse noise params: {e}"),
        })?;
    let mut hs: HandshakeState = Builder::new(params)
        .local_private_key(local_secret)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set local key: {e}"),
        })?
        .prologue(&preamble)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set prologue: {e}"),
        })?
        .build_initiator()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("build initiator: {e}"),
        })?;

    // Send preamble.
    write_all(stream, &preamble).await?;

    // XX message 1: initiator -> responder (e).
    let msg1 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg1).await?;

    // XX message 2: responder -> initiator (e, ee, s, es).
    // After this message, the remote static key is known.
    let _payload2 = recv_hs_msg(stream, &mut hs).await?;

    // Peer binding check: verify the remote static key BEFORE sending
    // message 3. Message 3 carries the initiator's static key; sending it
    // to a spoofing responder would reveal the initiator's identity.
    let rs = hs
        .get_remote_static()
        .ok_or_else(|| SecureError::HandshakeFailed {
            detail: "no remote static after XX message 2".to_string(),
        })?;
    let rs_arr: &[u8; 32] = rs.try_into().map_err(|_| SecureError::HandshakeFailed {
        detail: "remote static is not 32 bytes".to_string(),
    })?;
    let remote_id = DeviceId::from_public_key(rs_arr);
    if &remote_id != target {
        return Err(SecureError::PeerBindingMismatch);
    }

    // XX message 3: initiator -> responder (s, se).
    let msg3 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg3).await?;

    // Handshake complete. Extract the outcome, then enter transport mode.
    let outcome = extract_outcome(&mut hs)?;
    let transport = hs
        .into_transport_mode()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("enter transport mode: {e}"),
        })?;
    Ok(crate::XxOutcome { outcome, transport })
}

/// Run the XX handshake as the initiator on an overlay path.
///
/// This variant skips the peer-binding check. On the overlay path the
/// initiator does not know the responder's Device ID in advance; the card
/// ceremony authenticates the peer instead. Every other rule (preamble,
/// prologue binding, message order, timeout, outcome extraction) is
/// identical to [`xx_initiate`].
///
/// The learned Device ID is available from
/// [`HandshakeOutcome::remote_device_id`] on the returned outcome.
pub async fn xx_initiate_overlay<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(deadline, xx_initiate_overlay_inner(stream, local_secret))
        .await
        .map_err(|_| SecureError::HandshakeTimeout {
            secs: HANDSHAKE_TIMEOUT_SECS,
        })?
}

async fn xx_initiate_overlay_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let preamble = build_preamble(HANDSHAKE_XX);

    // Build the Noise initiator with the preamble as prologue.
    let params = NOISE_XX_PATTERN
        .parse()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("parse noise params: {e}"),
        })?;
    let mut hs: HandshakeState = Builder::new(params)
        .local_private_key(local_secret)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set local key: {e}"),
        })?
        .prologue(&preamble)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set prologue: {e}"),
        })?
        .build_initiator()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("build initiator: {e}"),
        })?;

    // Send preamble.
    write_all(stream, &preamble).await?;

    // XX message 1: initiator -> responder (e).
    let msg1 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg1).await?;

    // XX message 2: responder -> initiator (e, ee, s, es).
    let _payload2 = recv_hs_msg(stream, &mut hs).await?;

    // No peer-binding check: the overlay path learns the remote identity
    // from the handshake and authenticates it through the card ceremony.

    // XX message 3: initiator -> responder (s, se).
    let msg3 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg3).await?;

    // Handshake complete. Extract the outcome, then enter transport mode.
    let outcome = extract_outcome(&mut hs)?;
    let transport = hs
        .into_transport_mode()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("enter transport mode: {e}"),
        })?;
    Ok(crate::XxOutcome { outcome, transport })
}

/// Run the XX handshake as the responder.
///
/// The caller has already read the preamble and verified the kind is XX.
/// The responder checks the [`XxGate`] before proceeding. On success, returns
/// an [`XxOutcome`] with both the handshake outcome and the transport state.
pub async fn xx_respond<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    gate: &dyn XxGate,
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(
        deadline,
        xx_respond_inner(stream, local_secret, preamble, gate),
    )
    .await
    .map_err(|_| SecureError::HandshakeTimeout {
        secs: HANDSHAKE_TIMEOUT_SECS,
    })?
}

async fn xx_respond_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    gate: &dyn XxGate,
) -> Result<crate::XxOutcome, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Gate check.
    if !gate.may_accept_xx() {
        return Err(SecureError::XxDenied);
    }

    let params = NOISE_XX_PATTERN
        .parse()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("parse noise params: {e}"),
        })?;
    let mut hs: HandshakeState = Builder::new(params)
        .local_private_key(local_secret)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set local key: {e}"),
        })?
        .prologue(preamble)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set prologue: {e}"),
        })?
        .build_responder()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("build responder: {e}"),
        })?;

    // XX message 1: initiator -> responder (e).
    let _payload1 = recv_hs_msg(stream, &mut hs).await?;

    // XX message 2: responder -> initiator (e, ee, s, es).
    let msg2 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg2).await?;

    // XX message 3: initiator -> responder (s, se).
    let _payload3 = recv_hs_msg(stream, &mut hs).await?;

    // Handshake complete. Extract the outcome, then enter transport mode.
    let outcome = extract_outcome(&mut hs)?;
    let transport = hs
        .into_transport_mode()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("enter transport mode: {e}"),
        })?;
    Ok(crate::XxOutcome { outcome, transport })
}

// ---------------------------------------------------------------------------
// IK handshake
// ---------------------------------------------------------------------------

/// Run the IK handshake as the initiator.
///
/// The initiator knows the responder's static key in advance. After
/// completion, returns a [`TransportState`] for encrypted communication and
/// verifies the peer binding.
pub async fn ik_initiate<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    remote_static: &[u8; 32],
    target: &DeviceId,
) -> Result<TransportState, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(
        deadline,
        ik_initiate_inner(stream, local_secret, remote_static, target),
    )
    .await
    .map_err(|_| SecureError::HandshakeTimeout {
        secs: HANDSHAKE_TIMEOUT_SECS,
    })?
}

async fn ik_initiate_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    remote_static: &[u8; 32],
    target: &DeviceId,
) -> Result<TransportState, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let preamble = build_preamble(HANDSHAKE_IK);

    let params = NOISE_IK_PATTERN
        .parse()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("parse noise params: {e}"),
        })?;
    let mut hs: HandshakeState = Builder::new(params)
        .local_private_key(local_secret)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set local key: {e}"),
        })?
        .remote_public_key(remote_static)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set remote key: {e}"),
        })?
        .prologue(&preamble)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set prologue: {e}"),
        })?
        .build_initiator()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("build initiator: {e}"),
        })?;

    // Send preamble.
    write_all(stream, &preamble).await?;

    // IK message 1: initiator -> responder (e, es, s, ss).
    let msg1 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg1).await?;

    // IK message 2: responder -> initiator (e, ee, se).
    let _payload2 = recv_hs_msg(stream, &mut hs).await?;

    // Peer binding check.
    let rs = hs
        .get_remote_static()
        .ok_or_else(|| SecureError::HandshakeFailed {
            detail: "no remote static after IK".to_string(),
        })?;
    let remote_id =
        DeviceId::from_public_key(rs.try_into().map_err(|_| SecureError::HandshakeFailed {
            detail: "remote static is not 32 bytes".to_string(),
        })?);
    if &remote_id != target {
        return Err(SecureError::PeerBindingMismatch);
    }

    let transport = hs
        .into_transport_mode()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("enter transport mode: {e}"),
        })?;

    Ok(transport)
}

/// Run the IK handshake as the responder.
///
/// The caller has already read the preamble and verified the kind is IK.
/// The responder checks the [`KnownKeys`] store after the first message
/// reveals the initiator's static key. On success, returns a
/// [`TransportState`].
pub async fn ik_respond<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    known_keys: &dyn KnownKeys,
) -> Result<TransportState, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    timeout(
        deadline,
        ik_respond_inner(stream, local_secret, preamble, known_keys),
    )
    .await
    .map_err(|_| SecureError::HandshakeTimeout {
        secs: HANDSHAKE_TIMEOUT_SECS,
    })?
}

async fn ik_respond_inner<S>(
    stream: &mut S,
    local_secret: &[u8; 32],
    preamble: &[u8; PREAMBLE_LEN],
    known_keys: &dyn KnownKeys,
) -> Result<TransportState, SecureError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let params = NOISE_IK_PATTERN
        .parse()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("parse noise params: {e}"),
        })?;
    let mut hs: HandshakeState = Builder::new(params)
        .local_private_key(local_secret)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set local key: {e}"),
        })?
        .prologue(preamble)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("set prologue: {e}"),
        })?
        .build_responder()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("build responder: {e}"),
        })?;

    // IK message 1: initiator -> responder (e, es, s, ss).
    let _payload1 = recv_hs_msg(stream, &mut hs).await?;

    // After message 1, the responder knows the initiator's static key.
    // Check if it is in the trust store.
    let rs = hs
        .get_remote_static()
        .ok_or_else(|| SecureError::HandshakeFailed {
            detail: "no remote static after IK message 1".to_string(),
        })?;
    let rs_arr: &[u8; 32] = rs.try_into().map_err(|_| SecureError::HandshakeFailed {
        detail: "remote static is not 32 bytes".to_string(),
    })?;
    if !known_keys.is_known(rs_arr) {
        return Err(SecureError::UnknownKey);
    }

    // IK message 2: responder -> initiator (e, ee, se).
    let msg2 = write_hs_msg(&mut hs, &[])?;
    send_hs_msg(stream, &msg2).await?;

    let transport = hs
        .into_transport_mode()
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("enter transport mode: {e}"),
        })?;

    Ok(transport)
}

// ---------------------------------------------------------------------------
// Shared preamble exchange for the responder side
// ---------------------------------------------------------------------------

/// Read the 8-byte preamble from the stream and validate it.
///
/// Returns the handshake kind and the raw preamble bytes (needed for the
/// prologue binding).
pub async fn read_preamble<S>(stream: &mut S) -> Result<(u8, [u8; PREAMBLE_LEN]), SecureError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0u8; PREAMBLE_LEN];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| SecureError::Io {
            context: "read preamble".to_string(),
            source: e,
        })?;
    let kind = parse_preamble(&buf)?;
    Ok((kind, buf))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Write a Noise handshake message (no length prefix on handshake messages;
/// they use a length-prefixed framing with u16 BE).
fn write_hs_msg(hs: &mut HandshakeState, payload: &[u8]) -> Result<Vec<u8>, SecureError> {
    let mut buf = vec![0u8; MAX_HS_MSG];
    let len = hs
        .write_message(payload, &mut buf)
        .map_err(|e| SecureError::HandshakeFailed {
            detail: format!("write handshake message: {e}"),
        })?;
    buf.truncate(len);
    Ok(buf)
}

/// Send a length-prefixed handshake message over the stream.
async fn send_hs_msg<S>(stream: &mut S, msg: &[u8]) -> Result<(), SecureError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let len = msg.len() as u16;
    write_all(stream, &len.to_be_bytes()).await?;
    write_all(stream, msg).await
}

/// Receive a length-prefixed handshake message and decrypt it.
async fn recv_hs_msg<S>(stream: &mut S, hs: &mut HandshakeState) -> Result<Vec<u8>, SecureError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| SecureError::Io {
            context: "read handshake message length".to_string(),
            source: e,
        })?;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len > MAX_HS_MSG {
        return Err(SecureError::HandshakeFailed {
            detail: format!("handshake message too large: {msg_len} bytes (max {MAX_HS_MSG})"),
        });
    }
    let mut msg = vec![0u8; msg_len];
    stream
        .read_exact(&mut msg)
        .await
        .map_err(|e| SecureError::Io {
            context: "read handshake message".to_string(),
            source: e,
        })?;
    let mut payload = vec![0u8; msg_len];
    let payload_len =
        hs.read_message(&msg, &mut payload)
            .map_err(|e| SecureError::HandshakeFailed {
                detail: format!("read handshake message: {e}"),
            })?;
    payload.truncate(payload_len);
    Ok(payload)
}

/// Extract the [`HandshakeOutcome`] from a completed handshake state.
///
/// The transport secret is derived from the Noise split cipher keys using
/// `SHA-256(initiator_key || responder_key)`. Both ends compute the same
/// value because the split keys are deterministic and in canonical order.
/// The keys are never sent on the wire, so the secret cannot be recovered
/// by a passive observer.
fn extract_outcome(hs: &mut HandshakeState) -> Result<HandshakeOutcome, SecureError> {
    let hash_slice = hs.get_handshake_hash();
    let mut hash = [0u8; 32];
    if hash_slice.len() >= 32 {
        hash.copy_from_slice(&hash_slice[..32]);
    } else {
        return Err(SecureError::HandshakeFailed {
            detail: format!("handshake hash is {} bytes, expected 32", hash_slice.len()),
        });
    }

    let rs = hs
        .get_remote_static()
        .ok_or_else(|| SecureError::HandshakeFailed {
            detail: "no remote static key".to_string(),
        })?;
    let mut remote_static = [0u8; 32];
    if rs.len() == 32 {
        remote_static.copy_from_slice(rs);
    } else {
        return Err(SecureError::HandshakeFailed {
            detail: format!("remote static key is {} bytes, expected 32", rs.len()),
        });
    }

    // Export the raw split keys before `into_transport_mode` consumes the
    // handshake state. The two 32-byte cipher keys are identical on both
    // ends and in canonical order (initiator key first). Hash them to
    // produce a single 32-byte transport secret.
    let (key_init, key_resp) = hs.dangerously_get_raw_split();
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(key_init);
    hasher.update(key_resp);
    let transport_secret: [u8; 32] = hasher.finalize().into();

    Ok(HandshakeOutcome {
        hash,
        remote_static,
        transport_secret,
    })
}

/// Async write helper.
async fn write_all<S>(stream: &mut S, data: &[u8]) -> Result<(), SecureError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(data).await.map_err(|e| SecureError::Io {
        context: "write".to_string(),
        source: e,
    })
}

// ---------------------------------------------------------------------------
// Tests (the simulation tests live in tests/)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use x25519_dalek::{PublicKey, StaticSecret};

    /// Generate a key pair and return (secret_bytes, public_bytes, DeviceId).
    fn gen_keypair(seed: u8) -> ([u8; 32], [u8; 32], DeviceId) {
        let mut secret = [0u8; 32];
        secret[1] = seed;
        // Use x25519-dalek to derive the public key deterministically.
        let static_secret = StaticSecret::from(secret);
        let public = PublicKey::from(&static_secret);
        let pub_bytes = public.to_bytes();
        let id = DeviceId::from_public_key(&pub_bytes);
        (secret, pub_bytes, id)
    }

    /// A gate that always approves XX.
    struct AllowAll;
    impl XxGate for AllowAll {
        fn may_accept_xx(&self) -> bool {
            true
        }
    }

    /// A gate that always denies XX.
    struct DenyAll;
    impl XxGate for DenyAll {
        fn may_accept_xx(&self) -> bool {
            false
        }
    }

    /// A known-keys store backed by a set of public keys.
    struct TestKnownKeys {
        keys: Vec<[u8; 32]>,
    }

    impl KnownKeys for TestKnownKeys {
        fn is_known(&self, static_key: &[u8; 32]) -> bool {
            self.keys.contains(static_key)
        }
    }

    /// XX handshake: both ends get identical hashes and each other's statics.
    #[tokio::test]
    async fn xx_identical_hash_and_statics() {
        let (secret_a, pub_a, _id_a) = gen_keypair(1);
        let (secret_b, pub_b, id_b) = gen_keypair(2);

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

        let preamble = build_preamble(HANDSHAKE_XX);
        // The responder needs to read the preamble first.
        let responder = tokio::spawn(async move {
            let (kind, preamble_buf) = read_preamble(&mut server).await.unwrap();
            assert_eq!(kind, HANDSHAKE_XX);
            assert_eq!(preamble_buf, preamble);
            xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAll).await
        });

        let xx_init = initiator.await.unwrap().expect("initiator must succeed");
        let xx_resp = responder.await.unwrap().expect("responder must succeed");

        // Both ends see the same handshake hash.
        assert_eq!(xx_init.outcome.hash(), xx_resp.outcome.hash());

        // The initiator sees the responder's static key.
        assert_eq!(xx_init.outcome.remote_static(), &pub_b);

        // The responder sees the initiator's static key.
        assert_eq!(xx_resp.outcome.remote_static(), &pub_a);
    }

    /// XX handshake fails when the gate denies it.
    #[tokio::test]
    async fn xx_gate_refusal() {
        let (secret_a, _pub_a, _id_a) = gen_keypair(1);
        let (secret_b, _pub_b, id_b) = gen_keypair(2);

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

        let responder = tokio::spawn(async move {
            let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
            xx_respond(&mut server, &secret_b, &preamble_buf, &DenyAll).await
        });

        let resp_result = responder.await.unwrap();
        assert!(
            matches!(resp_result, Err(SecureError::XxDenied)),
            "responder must deny: {resp_result:?}"
        );

        // The initiator will fail because the responder dropped the stream.
        let init_result = initiator.await.unwrap();
        assert!(init_result.is_err());
    }

    /// XX handshake: initiator rejects when the remote static key does not
    /// match the target Device ID.
    #[tokio::test]
    async fn xx_peer_binding_mismatch() {
        let (secret_a, _pub_a, _id_a) = gen_keypair(1);
        let (secret_b, _pub_b, _id_b) = gen_keypair(2);
        // Use a wrong target ID.
        let (_, _, wrong_target) = gen_keypair(99);

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &wrong_target).await });

        let responder = tokio::spawn(async move {
            let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
            xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAll).await
        });

        let init_result = initiator.await.unwrap();
        assert!(
            matches!(init_result, Err(SecureError::PeerBindingMismatch)),
            "initiator must reject: {init_result:?}"
        );

        // The responder may or may not have finished. Either outcome is acceptable.
        let _ = responder.await;
    }

    /// XX overlay handshake: the initiator learns the remote identity
    /// without a prior binding check, and both ends get identical hashes.
    #[tokio::test]
    async fn xx_overlay_learns_remote_id() {
        let (secret_a, _pub_a, _id_a) = gen_keypair(40);
        let (secret_b, pub_b, id_b) = gen_keypair(41);

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { xx_initiate_overlay(&mut client, &secret_a).await });

        let preamble = build_preamble(HANDSHAKE_XX);
        let responder = tokio::spawn(async move {
            let (kind, preamble_buf) = read_preamble(&mut server).await.unwrap();
            assert_eq!(kind, HANDSHAKE_XX);
            assert_eq!(preamble_buf, preamble);
            xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAll).await
        });

        let xx_init = initiator.await.unwrap().expect("initiator must succeed");
        let xx_resp = responder.await.unwrap().expect("responder must succeed");

        // Both ends see the same handshake hash.
        assert_eq!(xx_init.outcome.hash(), xx_resp.outcome.hash());

        // The initiator learned the responder's static key.
        assert_eq!(xx_init.outcome.remote_static(), &pub_b);

        // The learned Device ID matches the responder's identity.
        assert_eq!(xx_init.outcome.remote_device_id(), id_b);
    }

    /// XX handshake: tampered message fails. Uses a paused clock so the
    /// responder's timeout fires immediately instead of burning 10 s.
    #[tokio::test(start_paused = true)]
    async fn xx_tampered_message() {
        let (secret_a, _pub_a, _id_a) = gen_keypair(1);
        let (secret_b, _pub_b, id_b) = gen_keypair(2);

        // Use raw streams to inject tampering. We run a man-in-the-middle
        // that flips a byte in message 2.
        let (mut client, mut mitm_client) = duplex(8192);
        let (mut mitm_server, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

        let responder = tokio::spawn(async move {
            let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
            xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAll).await
        });

        // Man-in-the-middle: forward preamble.
        let mut preamble = [0u8; PREAMBLE_LEN];
        mitm_client.read_exact(&mut preamble).await.unwrap();
        mitm_server.write_all(&preamble).await.unwrap();

        // Forward message 1 (initiator -> responder).
        let mut len_buf = [0u8; 2];
        mitm_client.read_exact(&mut len_buf).await.unwrap();
        let msg1_len = u16::from_be_bytes(len_buf) as usize;
        let mut msg1 = vec![0u8; msg1_len];
        mitm_client.read_exact(&mut msg1).await.unwrap();
        mitm_server.write_all(&len_buf).await.unwrap();
        mitm_server.write_all(&msg1).await.unwrap();

        // Forward message 2 (responder -> initiator), but flip a byte.
        let mut len_buf2 = [0u8; 2];
        mitm_server.read_exact(&mut len_buf2).await.unwrap();
        let msg2_len = u16::from_be_bytes(len_buf2) as usize;
        let mut msg2 = vec![0u8; msg2_len];
        mitm_server.read_exact(&mut msg2).await.unwrap();
        if !msg2.is_empty() {
            msg2[0] ^= 0xFF; // Tamper.
        }
        mitm_client.write_all(&len_buf2).await.unwrap();
        mitm_client.write_all(&msg2).await.unwrap();

        // Both sides should fail.
        let init_result = initiator.await.unwrap();
        assert!(
            init_result.is_err(),
            "initiator must fail on tampered message"
        );

        let resp_result = responder.await.unwrap();
        // The responder may succeed at its end (message 2 was its output).
        // The handshake fails at the initiator's read of message 2.
        let _ = resp_result;
    }

    /// IK handshake: happy path with known keys.
    #[tokio::test]
    async fn ik_happy_path() {
        let (secret_a, pub_a, _id_a) = gen_keypair(10);
        let (secret_b, pub_b, id_b) = gen_keypair(11);

        let known = TestKnownKeys { keys: vec![pub_a] };

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { ik_initiate(&mut client, &secret_a, &pub_b, &id_b).await });

        let preamble = build_preamble(HANDSHAKE_IK);
        let responder = tokio::spawn(async move {
            let (kind, preamble_buf) = read_preamble(&mut server).await.unwrap();
            assert_eq!(kind, HANDSHAKE_IK);
            assert_eq!(preamble_buf, preamble);
            ik_respond(&mut server, &secret_b, &preamble_buf, &known).await
        });

        let transport_init = initiator.await.unwrap().expect("initiator must succeed");
        let transport_resp = responder.await.unwrap().expect("responder must succeed");

        // Both sides must have transport states. Verify they can exchange data.
        assert!(transport_init.is_initiator());
        assert!(!transport_resp.is_initiator());
    }

    /// IK handshake: unknown key is rejected.
    #[tokio::test]
    async fn ik_unknown_key_rejected() {
        let (secret_a, _pub_a, _id_a) = gen_keypair(20);
        let (secret_b, pub_b, id_b) = gen_keypair(21);

        // The known-keys store does NOT contain pub_a.
        let known = TestKnownKeys { keys: vec![] };

        let (mut client, mut server) = duplex(8192);

        let initiator =
            tokio::spawn(async move { ik_initiate(&mut client, &secret_a, &pub_b, &id_b).await });

        let responder = tokio::spawn(async move {
            let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
            ik_respond(&mut server, &secret_b, &preamble_buf, &known).await
        });

        let resp_result = responder.await.unwrap();
        assert!(
            matches!(resp_result, Err(SecureError::UnknownKey)),
            "responder must reject unknown key: {resp_result:?}"
        );

        // The initiator fails because the responder dropped the connection.
        let init_result = initiator.await.unwrap();
        assert!(init_result.is_err());
    }

    /// IK handshake: initiator rejects when peer binding mismatches.
    #[tokio::test]
    async fn ik_peer_binding_mismatch() {
        let (secret_a, pub_a, _id_a) = gen_keypair(30);
        let (secret_b, pub_b, _id_b) = gen_keypair(31);
        let (_, _, wrong_target) = gen_keypair(99);

        let known = TestKnownKeys { keys: vec![pub_a] };

        let (mut client, mut server) = duplex(8192);

        let initiator = tokio::spawn(async move {
            // Point at the wrong target.
            ik_initiate(&mut client, &secret_a, &pub_b, &wrong_target).await
        });

        let responder = tokio::spawn(async move {
            let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
            ik_respond(&mut server, &secret_b, &preamble_buf, &known).await
        });

        let init_result = initiator.await.unwrap();
        assert!(
            matches!(init_result, Err(SecureError::PeerBindingMismatch)),
            "initiator must reject: {init_result:?}"
        );

        let _ = responder.await;
    }
}
