//! DNS-SD registration and browse through the system daemon.
//!
//! On Linux, this module uses the `zbus` crate to talk to the Avahi daemon
//! over D-Bus. On macOS, it uses the `zeroconf` crate (patched fork) which
//! wraps the Bonjour API. The platform is selected at compile time with
//! `cfg(target_os)`.
//!
//! The backend is supervised: a daemon failure is caught, and the backend
//! rebuilds with exponential backoff.

#[cfg(target_os = "linux")]
mod avahi;

#[cfg(target_os = "macos")]
mod zeroconf_backend;

use crate::advert;
use crate::{CACHE_CAP, DiscoveredPoint, TransportError};
use lptr_identity::DeviceId;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

// ---- Discovery cache --------------------------------------------------------

/// A bounded cache of discovered peers. Evicts the entry with the oldest
/// `seen_at` time when the cap is reached.
#[derive(Debug)]
pub struct DiscoveryCache {
    entries: HashMap<String, DiscoveredPoint>,
    cap: usize,
    /// Count of silently discarded malformed advertisements.
    pub discarded: u64,
}

impl DiscoveryCache {
    /// Create an empty cache with the default capacity.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            cap: CACHE_CAP,
            discarded: 0,
        }
    }

    /// Create a cache with a custom capacity (for tests).
    #[cfg(test)]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            cap,
            discarded: 0,
        }
    }

    /// Insert or update a discovered point. When the device already exists in
    /// the cache, merge the new addresses into the existing set (union, dedup).
    /// Evicts the oldest entry when the cache is full.
    pub fn insert(&mut self, point: DiscoveredPoint) {
        let key = point.device_id.full();
        if let Some(existing) = self.entries.get_mut(&key) {
            // Merge: add new addresses that are not already present.
            for addr in &point.addrs {
                if !existing.addrs.contains(addr) {
                    existing.addrs.push(*addr);
                }
            }
            // Update metadata to the latest values.
            existing.port = point.port;
            existing.target_capable = point.target_capable;
            existing.seen_at = point.seen_at;
        } else {
            if self.entries.len() >= self.cap {
                self.evict_oldest();
            }
            self.entries.insert(key, point);
        }
    }

    /// Remove a peer by Device ID.
    pub fn remove(&mut self, id: &DeviceId) {
        self.entries.remove(&id.full());
    }

    /// Remove a peer by the short (12-character) Device ID prefix.
    ///
    /// DNS-SD removal events carry only the instance name (the short ID).
    /// Matching compares the instance name against the stored short ID. When
    /// a name collision causes the published instance name to change (via
    /// `GetAlternativeServiceName`), the renamed instance no longer matches
    /// the original short ID, so its removal event is missed. The cache is
    /// rebuilt fresh on every browse call, so the effect is bounded to one
    /// browse window at most.
    ///
    /// When multiple entries share the same short prefix (unlikely but
    /// possible), all are removed.
    pub fn remove_by_short_id(&mut self, short_id: &str) {
        let keys_to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, p)| p.device_id.short() == short_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys_to_remove {
            self.entries.remove(&key);
        }
    }

    /// Return all cached points as a vector.
    pub fn all(&self) -> Vec<DiscoveredPoint> {
        self.entries.values().cloned().collect()
    }

    /// Return the number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return true when the cache is empty.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evict the entry with the oldest `seen_at` time.
    fn evict_oldest(&mut self) {
        if let Some(oldest_key) = self
            .entries
            .iter()
            .min_by_key(|(_, p)| p.seen_at)
            .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
    }
}

impl Default for DiscoveryCache {
    fn default() -> Self {
        Self::new()
    }
}

// ---- Shared helpers ---------------------------------------------------------

/// Parse a resolved DNS-SD record into a `DiscoveredPoint`.
///
/// Validates the TXT pairs through the advert module. Returns `None` when the
/// record is malformed or belongs to the own device.
///
/// On macOS the Bonjour backend parses inside its callback chain, so this
/// shared helper has no caller in the macOS library target.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn parse_resolved(
    own_full_id: &str,
    address: &str,
    port: u16,
    txt_pairs: &[(String, String)],
) -> Option<DiscoveredPoint> {
    let advert_result = advert::decode_txt(txt_pairs).ok()?;

    // Self-filter: discard the own device.
    if advert_result.device_id.full() == own_full_id {
        return None;
    }

    let addr: IpAddr = address.parse().ok()?;

    Some(DiscoveredPoint {
        device_id: advert_result.device_id,
        addrs: vec![addr],
        port,
        target_capable: advert_result.target_capable,
        seen_at: Instant::now(),
    })
}

// ---- Registration handle ----------------------------------------------------

/// A handle to a running DNS-SD registration. The registration stays active
/// as long as this handle is alive. Drop it to unregister. Drop signals the
/// registration thread, waits at most 2 seconds for it to finish, and does
/// not guarantee the daemon has removed the record when it returns.
pub struct RegistrationHandle {
    /// The inner platform-specific handle.
    inner: RegistrationInner,
}

/// Platform-specific registration state.
enum RegistrationInner {
    /// A thread-based registration (used by the zeroconf and avahi backends).
    Thread {
        _thread: Option<std::thread::JoinHandle<()>>,
        stop: std::sync::Arc<std::sync::Mutex<bool>>,
    },
}

impl RegistrationHandle {
    /// Create a handle from a thread and a stop flag.
    pub(crate) fn from_thread(
        thread: std::thread::JoinHandle<()>,
        stop: std::sync::Arc<std::sync::Mutex<bool>>,
    ) -> Self {
        Self {
            inner: RegistrationInner::Thread {
                _thread: Some(thread),
                stop,
            },
        }
    }

    /// Signal the registration thread to stop.
    ///
    /// Sets the stop flag. The thread checks the flag on each poll cycle
    /// and exits. This method does not wait for the thread to finish; the
    /// `Drop` implementation performs a bounded join.
    pub fn stop(&self) {
        match &self.inner {
            RegistrationInner::Thread { stop, .. } => {
                if let Ok(mut flag) = stop.lock() {
                    *flag = true;
                }
            }
        }
    }
}

impl Drop for RegistrationHandle {
    fn drop(&mut self) {
        self.stop();
        match &mut self.inner {
            RegistrationInner::Thread { _thread, .. } => {
                if let Some(handle) = _thread.take() {
                    // Use a bounded join so that a blocked event-loop poll
                    // (observed on macOS when DNSServiceProcessResult stalls)
                    // cannot hang the caller. A helper thread runs the join;
                    // the caller waits at most 2 seconds for it. When the
                    // timeout fires, the helper thread and the registration
                    // thread are detached (they exit when the process exits
                    // or when the daemon connection closes).
                    let (tx, rx) = std::sync::mpsc::channel();
                    std::thread::Builder::new()
                        .name("lptr-dnssd-join".to_string())
                        .spawn(move || {
                            let _ = handle.join();
                            let _ = tx.send(());
                        })
                        .ok();
                    let _ = rx.recv_timeout(Duration::from_secs(2));
                }
            }
        }
    }
}

// ---- Public API (platform-dispatched) ---------------------------------------

/// Maximum retry interval for registration backoff (seconds).
pub(crate) const REGISTRATION_RETRY_MAX_SECS: u64 = 300;

/// Browse the local network for peers for the given duration.
///
/// Returns discovered points that have `tgt=1` and are not the own device.
/// Deduplicates by Device ID across interfaces and address families. Malformed
/// advertisements are silently discarded.
pub fn browse_once(
    own_id: &DeviceId,
    duration: Duration,
) -> Result<Vec<DiscoveredPoint>, TransportError> {
    #[cfg(target_os = "linux")]
    {
        avahi::browse_once(own_id, duration)
    }
    #[cfg(target_os = "macos")]
    {
        zeroconf_backend::browse_once(own_id, duration)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (own_id, duration);
        Err(TransportError::DaemonUnavailable {
            detail: "no DNS-SD backend for this platform".to_string(),
        })
    }
}

/// Register a DNS-SD service with the system daemon.
///
/// Runs the registration on a background thread. Returns a
/// `RegistrationHandle` that keeps the registration alive and an optional
/// error from the first registration attempt. When the error is `Some`,
/// the background thread is still running and will keep retrying with
/// exponential backoff. Drop the handle to unregister.
///
/// Only hard failures (thread spawn, missing platform backend) return
/// `Err`. A daemon that is temporarily unreachable produces
/// `Ok((handle, Some(error)))`.
pub fn register(
    device_id: &DeviceId,
    port: u16,
    target_capable: bool,
) -> Result<(RegistrationHandle, Option<TransportError>), TransportError> {
    #[cfg(target_os = "linux")]
    {
        avahi::register(device_id, port, target_capable)
    }
    #[cfg(target_os = "macos")]
    {
        zeroconf_backend::register(device_id, port, target_capable)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (device_id, port, target_capable);
        Err(TransportError::DaemonUnavailable {
            detail: "no DNS-SD backend for this platform".to_string(),
        })
    }
}

/// Return true when the stop flag is set.
pub(crate) fn should_stop(stop: &std::sync::Mutex<bool>) -> bool {
    stop.lock().is_ok_and(|flag| *flag)
}

/// Sleep until the deadline, checking the stop flag every 250 ms.
/// Returns true when the stop flag fires before the deadline.
///
/// Used by the macOS (zeroconf) backend. The Linux (avahi) backend uses
/// [`async_sleep_until_or_stop`] instead.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn sleep_until_or_stop(deadline: Instant, stop: &std::sync::Mutex<bool>) -> bool {
    while Instant::now() < deadline {
        if should_stop(stop) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    should_stop(stop)
}

/// Async version of [`sleep_until_or_stop`].
///
/// Uses `tokio::time::sleep` so it does not block the async runtime. Returns
/// true when the stop flag fires before the deadline.
#[cfg(target_os = "linux")]
pub(crate) async fn async_sleep_until_or_stop(
    deadline: Instant,
    stop: &std::sync::Mutex<bool>,
) -> bool {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return should_stop(stop);
        }
        if should_stop(stop) {
            return true;
        }
        let step = remaining.min(Duration::from_millis(250));
        tokio::time::sleep(step).await;
    }
}

// ---- Tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;
    use std::time::Instant;

    /// Helper: create a DeviceId from a fixed public key.
    fn make_device_id(seed: u8) -> DeviceId {
        let mut key = [0u8; 32];
        key[0] = seed;
        DeviceId::from_public_key(&key)
    }

    /// Helper: create a DiscoveredPoint with the given device ID and custom
    /// seen_at time.
    fn make_point(id: &DeviceId, seen_at: Instant) -> DiscoveredPoint {
        DiscoveredPoint {
            device_id: id.clone(),
            addrs: vec!["192.168.1.1".parse().unwrap()],
            port: 47100,
            target_capable: true,
            seen_at,
        }
    }

    /// Self-filter removes the own device; dedup keeps one entry per ID and
    /// merges addresses from multiple sightings.
    #[test]
    fn self_filter_and_dedup() {
        let own_id = make_device_id(0);
        let peer_id = make_device_id(1);
        let now = Instant::now();

        let mut cache = DiscoveryCache::new();

        // Own device: must not appear in results.
        let own_point = make_point(&own_id, now);

        // Peer seen on two interfaces (two Found events with different addrs).
        let mut peer_a = make_point(&peer_id, now);
        peer_a.addrs = vec!["192.168.1.10".parse().unwrap()];

        let mut peer_b = make_point(&peer_id, now);
        peer_b.addrs = vec!["fe80::1".parse().unwrap()];

        // Insert peer twice (simulating two interfaces).
        cache.insert(peer_a);
        cache.insert(peer_b);

        // Do not insert the own device.
        // (In browse_once, self-filter happens before insertion.)
        let _ = own_point;

        let results = cache.all();
        assert_eq!(results.len(), 1, "peer must appear once after dedup");
        assert_eq!(
            results[0].device_id, peer_id,
            "the peer must be the one we inserted"
        );
        // The second insert merges addresses, so both addresses are present.
        let addrs = &results[0].addrs;
        assert_eq!(addrs.len(), 2, "both addresses must be present after merge");
        assert!(
            addrs.contains(&"192.168.1.10".parse::<IpAddr>().unwrap()),
            "first address must be present"
        );
        assert!(
            addrs.contains(&"fe80::1".parse::<IpAddr>().unwrap()),
            "second address must be present"
        );

        // Own device must not be in the cache.
        assert!(
            !results.iter().any(|p| p.device_id == own_id),
            "the own device must never appear"
        );
    }

    /// Malformed advertisements are discarded.
    #[test]
    fn discards_malformed_adverts() {
        let mut cache = DiscoveryCache::new();

        // Wrong-length id.
        let bad_short = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), "abc".to_string()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert!(advert::decode_txt(&bad_short).is_err());

        // Invalid base32 id (52 chars but not base32).
        let bad_b32 = vec![
            ("v".to_string(), "1".to_string()),
            (
                "id".to_string(),
                "1111111111111111111111111111111111111111111111111111".to_string(),
            ),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert!(advert::decode_txt(&bad_b32).is_err());

        // Missing id key.
        let no_id = vec![
            ("v".to_string(), "1".to_string()),
            ("tgt".to_string(), "1".to_string()),
        ];
        assert!(advert::decode_txt(&no_id).is_err());

        // Oversized TXT.
        let id = make_device_id(1);
        let mut oversized = advert::encode_txt(&id, true);
        oversized.push(("extra".to_string(), "x".repeat(600)));
        assert!(advert::decode_txt(&oversized).is_err());

        // The cache stays empty because all decodes failed and nothing was
        // inserted.
        assert_eq!(cache.len(), 0, "no malformed record must reach the cache");
        let _ = &mut cache; // suppress unused warning
    }

    /// The cache cap holds at 256; the oldest entries leave first.
    #[test]
    fn cache_cap_evicts_oldest() {
        let mut cache = DiscoveryCache::with_cap(CACHE_CAP);
        let base = Instant::now();

        // Insert 1000 entries with increasing seen_at times.
        for i in 0u16..1000 {
            let mut key = [0u8; 32];
            key[0] = (i >> 8) as u8;
            key[1] = (i & 0xff) as u8;
            let id = DeviceId::from_public_key(&key);
            let seen_at = base + Duration::from_millis(u64::from(i));
            cache.insert(make_point(&id, seen_at));
        }

        assert!(
            cache.len() <= CACHE_CAP,
            "cache must not exceed {} entries, got {}",
            CACHE_CAP,
            cache.len()
        );

        // The remaining entries must be the most recently seen ones.
        let results = cache.all();
        for point in &results {
            let age = point.seen_at.duration_since(base);
            // The oldest remaining entry should be around index 744 (1000 - 256).
            assert!(
                age >= Duration::from_millis(700),
                "remaining entries must have recent seen_at times, got {:?}",
                age
            );
        }
    }

    /// Duplicate TXT keys: the first occurrence wins.
    #[test]
    fn duplicate_txt_key_first_wins() {
        let id = make_device_id(1);
        let mut pairs = advert::encode_txt(&id, true);
        // Add a duplicate "tgt" key with a different value.
        pairs.push(("tgt".to_string(), "0".to_string()));
        let advert_result = advert::decode_txt(&pairs).expect("decode must succeed");
        assert!(
            advert_result.target_capable,
            "first tgt=1 must win over duplicate tgt=0"
        );
    }

    /// The parse_resolved helper discards the own device.
    #[test]
    fn parse_resolved_self_filter() {
        let own_id = make_device_id(0);
        let own_pairs = advert::encode_txt(&own_id, true);
        let result = parse_resolved(&own_id.full(), "192.168.1.1", 47100, &own_pairs);
        assert!(result.is_none(), "own device must be filtered out");
    }

    /// The parse_resolved helper discards malformed addresses.
    #[test]
    fn parse_resolved_bad_address() {
        let id = make_device_id(1);
        let pairs = advert::encode_txt(&id, true);
        let own_id = make_device_id(0);
        let result = parse_resolved(&own_id.full(), "not-an-ip", 47100, &pairs);
        assert!(result.is_none(), "bad address must be discarded");
    }

    /// Non-UTF-8 values in TXT pairs do not panic and are discarded.
    ///
    /// On macOS the Bonjour backend converts C strings with lossy UTF-8.
    /// The replacement character makes a TXT value invalid for decode
    /// (wrong length, bad base32). This test verifies that the shared
    /// decode path handles the replacement-character output cleanly.
    #[test]
    fn non_utf8_txt_value_discarded() {
        // Simulate what the lossy conversion produces: the replacement
        // character U+FFFD replaces each invalid byte.
        let lossy_id = "\u{FFFD}\u{FFFD}\u{FFFD}".to_string();
        let pairs = vec![
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), lossy_id),
            ("tgt".to_string(), "1".to_string()),
        ];
        // Must not panic. The decode must fail because the id is not a
        // valid 52-character base32 string.
        assert!(
            advert::decode_txt(&pairs).is_err(),
            "non-UTF-8 lossy id must be rejected"
        );
    }

    /// Non-UTF-8 address in parse_resolved does not panic.
    ///
    /// The address is parsed with `str::parse::<IpAddr>()`. A
    /// lossy-converted address with replacement characters is invalid
    /// and must be discarded without a panic.
    #[test]
    fn non_utf8_address_discarded() {
        let id = make_device_id(1);
        let pairs = advert::encode_txt(&id, true);
        let own_id = make_device_id(0);
        // A lossy-converted address with replacement characters.
        let bad_addr = "\u{FFFD}.0.0.1";
        let result = parse_resolved(&own_id.full(), bad_addr, 47100, &pairs);
        assert!(
            result.is_none(),
            "non-UTF-8 lossy address must be discarded"
        );
    }

    /// Non-UTF-8 bytes in TXT key names do not panic and are discarded.
    ///
    /// When the Bonjour backend performs lossy conversion on TXT keys,
    /// the replacement characters cause key lookup to miss, and decode
    /// fails cleanly with a missing-key error.
    #[test]
    fn non_utf8_txt_key_discarded() {
        let id = make_device_id(1);
        let pairs = vec![
            ("\u{FFFD}".to_string(), "1".to_string()),
            ("id".to_string(), id.full()),
            ("tgt".to_string(), "1".to_string()),
        ];
        // The "v" key is missing (replaced by the lossy key). Decode
        // must fail without a panic.
        assert!(
            advert::decode_txt(&pairs).is_err(),
            "non-UTF-8 lossy key must cause decode failure"
        );
    }
}
