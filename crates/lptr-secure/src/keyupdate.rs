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

/// The refresh of the traffic keys of one TLS connection.
///
/// The session task owns its stream, and the concrete stream type of the
/// two sides differs. This trait gives the task one call for both sides.
/// A type that carries no TLS state must answer with an error, never with
/// a silent success.
pub trait TrafficKeys {
    /// Queue a KeyUpdate message and install the next send key.
    ///
    /// The message reaches the peer with the next flush of the stream.
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError>;
}

impl<S> TrafficKeys for client::TlsStream<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        self.get_mut()
            .1
            .refresh_traffic_keys()
            .map_err(refresh_error)
    }
}

impl<S> TrafficKeys for server::TlsStream<S> {
    fn refresh_traffic_keys(&mut self) -> Result<(), SecureError> {
        self.get_mut()
            .1
            .refresh_traffic_keys()
            .map_err(refresh_error)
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
/// The caller reports every application record that it sends. It then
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
    /// reasonable time. This constructor never reaches a release build.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_triggers(bytes_trigger: u64, time_trigger: Duration) -> Self {
        Self {
            bytes_trigger,
            time_trigger,
            ..Self::default()
        }
    }

    /// Report one application record that this end sent.
    ///
    /// `bytes` counts the payload of the record. The framing overhead of
    /// the caller stays out of the count, because the trigger is a coarse
    /// volume bound.
    pub fn record_sent(&mut self, bytes: usize) {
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
    /// Returns true when it sent an update. The state resets on every
    /// attempt. A stream that refuses the refresh therefore gets the next
    /// attempt one full trigger later.
    pub async fn update_if_due<S>(&mut self, stream: &mut S) -> Result<bool, SecureError>
    where
        S: AsyncWrite + TrafficKeys + Unpin,
    {
        if !self.is_due() {
            return Ok(false);
        }
        self.install();
        stream.refresh_traffic_keys()?;
        // The refresh only queues the record. The flush puts it on the
        // wire, so an idle session rolls its keys without more traffic.
        stream.flush().await.map_err(|source| SecureError::Io {
            context: "flush the key update".to_string(),
            source,
        })?;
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
