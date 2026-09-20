//! The key update policy of one session and the call that performs it.
//!
//! TLS 1.3 refreshes the traffic keys with a KeyUpdate message. Each end
//! of a session runs its own policy over the records that it sends. A
//! KeyUpdate that arrives from the peer is not observable, and it resets
//! nothing here.
//!
//! Two triggers exist. The first is a volume of application bytes since
//! the last key install. The second is a time since the last key install.
//! The first trigger to fire wins. The time trigger fires only when the
//! session sent at least one application record after that install. An
//! idle session therefore sends no update, and the request counter of the
//! peer stays far from its bound.

use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_rustls::{client, server};

use crate::SecureError;

/// The volume trigger: application bytes sent since the last key install.
pub const BYTES_TRIGGER: u64 = 1 << 30;

/// The time trigger: time since the last key install.
pub const TIME_TRIGGER: Duration = Duration::from_secs(60 * 60);

/// The seal of the key refresh.
///
/// The trait is private, so only this crate can name it. A type outside
/// the crate therefore cannot implement [`TrafficKeys`].
mod sealed {
    /// The private supertrait of the key refresh.
    pub trait Sealed {}
}

/// The refresh of the traffic keys of one TLS connection.
///
/// The session task owns its stream, and the concrete stream type of the
/// two sides differs. This trait gives the task one call for both sides.
///
/// The trait is sealed. The two TLS stream types of this crate implement
/// it. The test adapter `NoTrafficKeys` implements it behind the
/// `test-util` feature, and it answers with an error. A type outside the
/// crate cannot answer the refresh with a silent success. Such an answer
/// would claim a key install that no connection made.
pub trait TrafficKeys: sealed::Sealed {
    /// Queue a KeyUpdate message and install the next send key.
    ///
    /// The message reaches the peer with the next flush of the stream.
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError>;
}

impl<S> sealed::Sealed for client::TlsStream<S> {}

impl<S> TrafficKeys for client::TlsStream<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        self.get_mut()
            .1
            .refresh_traffic_keys()
            .map_err(refresh_error)
    }
}

impl<S> sealed::Sealed for server::TlsStream<S> {}

impl<S> TrafficKeys for server::TlsStream<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        self.get_mut()
            .1
            .refresh_traffic_keys()
            .map_err(refresh_error)
    }
}

/// A stream that refuses every key refresh. Test use only.
///
/// The adapter passes every read and every write to the stream under it.
/// It answers the key refresh with an error, because a raw stream holds
/// no TLS state. A test that drives the session task over such a stream
/// needs that answer.
///
/// [`TrafficKeys`] is sealed, so a test outside this crate cannot write
/// the answer itself. The default feature set leaves this type out.
#[cfg(any(test, feature = "test-util"))]
pub struct NoTrafficKeys<S> {
    /// The stream under the adapter.
    inner: S,
}

#[cfg(any(test, feature = "test-util"))]
impl<S> NoTrafficKeys<S> {
    /// Wrap one stream.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S> sealed::Sealed for NoTrafficKeys<S> {}

#[cfg(any(test, feature = "test-util"))]
impl<S> TrafficKeys for NoTrafficKeys<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        Err(SecureError::KeyUpdateFailed {
            detail: "the stream carries no TLS state".to_string(),
        })
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for NoTrafficKeys<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S: AsyncWrite + Unpin> AsyncWrite for NoTrafficKeys<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream that holds every flush after a key refresh. Test use only.
///
/// The adapter passes every read, every write, and every key refresh to
/// the stream under it. The first refresh raises the flag of the
/// adapter. Every flush after that answers `Pending`, and that answer
/// holds no wake-up. The bound of the caller therefore ends the wait.
///
/// The adapter stands for a peer that takes no byte at the moment of a
/// key update. The refresh of the stream under the adapter answers the
/// call, so the adapter claims no key install of its own.
///
/// [`TrafficKeys`] is sealed, so a test outside this crate cannot wrap
/// a TLS stream. The default feature set leaves this type out.
#[cfg(any(test, feature = "test-util"))]
pub struct StallAfterRefresh<S> {
    /// The stream under the adapter.
    inner: S,
    /// Whether one key refresh passed the adapter.
    refreshed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(test, feature = "test-util"))]
impl<S> StallAfterRefresh<S> {
    /// Wrap one stream.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            refreshed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The flag that the first key refresh raises.
    ///
    /// The caller keeps this handle and moves the adapter into the task
    /// under test. A raised flag reports that the stall of the flush
    /// stands on a key update.
    pub fn refreshed(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        std::sync::Arc::clone(&self.refreshed)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S> sealed::Sealed for StallAfterRefresh<S> {}

#[cfg(any(test, feature = "test-util"))]
impl<S: TrafficKeys> TrafficKeys for StallAfterRefresh<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        self.refreshed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.refresh_traffic_keys()
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for StallAfterRefresh<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<S: AsyncWrite + Unpin> AsyncWrite for StallAfterRefresh<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.refreshed.load(std::sync::atomic::Ordering::SeqCst) {
            // The peer takes no byte. The bound of the caller ends this
            // wait, so the adapter needs no wake-up of its own.
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wrap a refusal of the TLS stack.
fn refresh_error(source: rustls::Error) -> SecureError {
    SecureError::KeyUpdateFailed {
        detail: source.to_string(),
    }
}

/// The key update state of one end of one session.
///
/// The caller writes every application record through the policy. It then
/// asks the policy to update the keys. Each end holds its own value.
pub struct KeyUpdatePolicy {
    /// Application bytes sent since the last key install.
    bytes_since: u64,
    /// When the last key install happened.
    installed_at: Instant,
    /// Whether one application record followed the last key install.
    record_since: bool,
    /// The volume trigger of this policy.
    bytes_trigger: u64,
    /// The time trigger of this policy.
    time_trigger: Duration,
}

impl Default for KeyUpdatePolicy {
    fn default() -> Self {
        Self {
            bytes_since: 0,
            installed_at: Instant::now(),
            record_since: false,
            bytes_trigger: BYTES_TRIGGER,
            time_trigger: TIME_TRIGGER,
        }
    }
}

impl KeyUpdatePolicy {
    /// Start a policy with the triggers of the specification.
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a policy with lowered triggers. Test use only.
    ///
    /// A test crosses a trigger of one gigabyte or one hour in no
    /// reasonable time. The constructor needs the `test-util` feature or
    /// a test build. The default feature set leaves it out, and no build
    /// of this repository asks for every feature. A build that asks for
    /// the feature holds the constructor in every profile.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_triggers(bytes_trigger: u64, time_trigger: Duration) -> Self {
        Self {
            bytes_trigger,
            time_trigger,
            ..Self::default()
        }
    }

    /// Write one frame to the stream and count what it put on the wire.
    ///
    /// This call is the only way to count application data. The policy
    /// takes the number from the writer, so a caller cannot write a frame
    /// and count a different number. It cannot write a frame and skip the
    /// count either.
    ///
    /// The call returns the bytes that reached the stream. The number
    /// holds the length prefix and the frame. The policy already counted
    /// them, so the caller needs the number only to report it.
    ///
    /// The caller asks [`KeyUpdatePolicy::update_if_due`] after this call.
    pub async fn write_frame<S>(
        &mut self,
        stream: &mut S,
        frame: &[u8],
    ) -> Result<usize, SecureError>
    where
        S: AsyncWrite + Unpin,
    {
        let sent = crate::session::write_frame(stream, frame).await?;
        self.record_sent(sent);
        Ok(sent)
    }

    /// Report one application record that this end sent.
    ///
    /// `bytes` counts every byte that the frame writer put on the stream.
    /// The length prefix of the frame codec travels inside the TLS
    /// records, so it belongs to the count.
    ///
    /// The method is private. [`KeyUpdatePolicy::write_frame`] is the one
    /// caller, and it takes the number from the writer itself.
    fn record_sent(&mut self, bytes: usize) {
        self.bytes_since = self.bytes_since.saturating_add(bytes as u64);
        self.record_since = true;
    }

    /// Report whether a trigger fired.
    ///
    /// The volume trigger stands on its own. The time trigger needs one
    /// application record after the last key install.
    pub fn is_due(&self) -> bool {
        if self.bytes_since >= self.bytes_trigger {
            return true;
        }
        self.record_since && self.installed_at.elapsed() >= self.time_trigger
    }

    /// Return the instant at which the time trigger fires.
    ///
    /// The value is `None` while no application record followed the last
    /// key install. A caller that waits on the time trigger then waits on
    /// nothing.
    pub fn time_deadline(&self) -> Option<Instant> {
        if self.record_since {
            Some(self.installed_at + self.time_trigger)
        } else {
            None
        }
    }

    /// Update the traffic keys when a trigger fired.
    ///
    /// The call refreshes the send key of this end. It then flushes the
    /// stream, so the KeyUpdate record leaves the buffer. It writes one
    /// debug line, and that line holds no key material.
    ///
    /// Returns true when it sent an update. The state resets only after
    /// the refresh and the flush both pass. A stream that fails one of
    /// them stays due, and the failure goes back to the caller. The
    /// caller then ends the session, because a live TLS stream refuses
    /// neither call.
    pub async fn update_if_due<S>(&mut self, stream: &mut S) -> Result<bool, SecureError>
    where
        S: AsyncWrite + TrafficKeys + Unpin,
    {
        if !self.is_due() {
            return Ok(false);
        }
        stream.refresh_traffic_keys()?;
        // The refresh only queues the record. The flush puts it on the
        // wire, so an idle session rolls its keys without more traffic.
        stream.flush().await.map_err(|source| SecureError::Io {
            context: "flush the key update".to_string(),
            source,
        })?;
        self.install();
        tracing::debug!("key update sent");
        Ok(true)
    }

    /// Count the current keys as newly installed.
    fn install(&mut self) {
        self.bytes_since = 0;
        self.installed_at = Instant::now();
        self.record_since = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// The volume trigger of these cases, in bytes.
    const CASE_BYTES_TRIGGER: u64 = 64;

    /// The time trigger of these cases.
    const CASE_TIME_TRIGGER: Duration = Duration::from_secs(60);

    /// A stream that answers the refresh and the flush as a case needs.
    ///
    /// The type carries no TLS state. It stands for a stream that holds
    /// a failure, which is the only state that refuses these two calls.
    struct FakeStream {
        /// Whether the key refresh passes.
        refresh_ok: bool,
        /// Whether the flush passes.
        flush_ok: bool,
    }

    impl sealed::Sealed for FakeStream {}

    impl TrafficKeys for FakeStream {
        fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
            if self.refresh_ok {
                Ok(())
            } else {
                Err(SecureError::KeyUpdateFailed {
                    detail: "the case refuses the refresh".to_string(),
                })
            }
        }
    }

    impl AsyncWrite for FakeStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.flush_ok {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Return a policy that one record puts over the volume trigger.
    fn due_policy() -> KeyUpdatePolicy {
        let mut policy = KeyUpdatePolicy::with_triggers(CASE_BYTES_TRIGGER, CASE_TIME_TRIGGER);
        policy.record_sent(CASE_BYTES_TRIGGER as usize);
        assert!(policy.is_due(), "the record must arm the trigger");
        policy
    }

    /// A refused refresh keeps the trigger due.
    ///
    /// The specification says each end refreshes the keys when a trigger
    /// fires. A reset before the refresh hides the failure and waits one
    /// full trigger. The failure must reach the caller, and the trigger
    /// must stay armed.
    ///
    /// Falsification: call `install` before `refresh_traffic_keys` in
    /// `update_if_due`. The policy then resets, `is_due` answers false,
    /// and the case goes RED.
    #[tokio::test]
    async fn a_refused_refresh_keeps_the_trigger_due() {
        let mut policy = due_policy();
        let mut stream = FakeStream {
            refresh_ok: false,
            flush_ok: true,
        };
        let error = policy
            .update_if_due(&mut stream)
            .await
            .expect_err("the refused refresh must reach the caller");
        assert!(
            matches!(error, SecureError::KeyUpdateFailed { .. }),
            "the error must name the failed key update: {error:?}"
        );
        assert!(policy.is_due(), "the trigger must stay armed");
    }

    /// A failed flush keeps the trigger due.
    ///
    /// The refresh only queues the record. The keys of this end change
    /// only after the flush, so a failed flush leaves the update undone.
    ///
    /// Falsification: call `install` before the flush in `update_if_due`.
    /// The policy then resets, `is_due` answers false, and the case goes
    /// RED.
    #[tokio::test]
    async fn a_failed_flush_keeps_the_trigger_due() {
        let mut policy = due_policy();
        let mut stream = FakeStream {
            refresh_ok: true,
            flush_ok: false,
        };
        let error = policy
            .update_if_due(&mut stream)
            .await
            .expect_err("the failed flush must reach the caller");
        assert!(
            matches!(error, SecureError::Io { .. }),
            "the error must name the stream failure: {error:?}"
        );
        assert!(policy.is_due(), "the trigger must stay armed");
    }

    /// A key update that passes resets the trigger.
    ///
    /// Falsification: remove the `install` call from `update_if_due`. The
    /// trigger then stays armed and the case goes RED.
    #[tokio::test]
    async fn a_passed_update_resets_the_trigger() {
        let mut policy = due_policy();
        let mut stream = FakeStream {
            refresh_ok: true,
            flush_ok: true,
        };
        assert!(
            policy
                .update_if_due(&mut stream)
                .await
                .expect("the key update must pass"),
            "the armed trigger must send one update"
        );
        assert!(!policy.is_due(), "the update must disarm the trigger");
    }
}
