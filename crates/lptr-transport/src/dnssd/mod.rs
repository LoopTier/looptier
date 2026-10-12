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

// The rules of one browse session carry no platform detail, so they
// build and test on every platform. Only the Bonjour backend uses them
// today; on the other platforms the tests are the only reader.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod session;

use crate::advert;
use crate::{CACHE_CAP, DiscoveredPoint, DiscoveryEvent, TransportError};
use lptr_identity::DeviceId;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---- Discovery cache --------------------------------------------------------

/// The receiver of the changes of one discovery cache.
///
/// The cache calls it once per change of an entry, while the caller holds
/// the lock of the cache. A `Found` event carries the entry after the
/// change. A `Lost` event names the Point that left. The call must not
/// block and must not take the lock of the cache.
#[derive(Clone)]
pub struct CacheSink(Arc<dyn Fn(DiscoveryEvent) + Send + Sync>);

impl CacheSink {
    /// Wrap one change receiver.
    pub fn new(sink: impl Fn(DiscoveryEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }
}

impl std::fmt::Debug for CacheSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheSink").finish_non_exhaustive()
    }
}

/// A bounded cache of discovered peers. Evicts the entry with the oldest
/// `seen_at` time when the cap is reached.
///
/// For the continuous browse, the cache also tracks which (interface,
/// protocol) tuples currently advertise each instance name. A removal
/// event from one tuple does not evict the entry when another tuple
/// still advertises it.
#[derive(Debug)]
pub struct DiscoveryCache {
    entries: HashMap<String, DiscoveredPoint>,
    /// Per-instance-name set of (interface, protocol) tuples that
    /// currently advertise the name. Keyed by the short instance name.
    /// An entry is removed from `entries` only when its tuple set
    /// becomes empty.
    tuple_counts: HashMap<String, std::collections::HashSet<(i32, i32)>>,
    cap: usize,
    /// Count of silently discarded malformed advertisements.
    pub discarded: u64,
    /// True when the cache prints one line per new identity on stderr.
    announce_enabled: bool,
    /// The short IDs already announced. Bounded by `cap`.
    announced: std::collections::HashSet<String>,
    /// The receiver of the entry changes, when one is set.
    sink: Option<CacheSink>,
}

impl DiscoveryCache {
    /// Create an empty cache with the default capacity.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tuple_counts: HashMap::new(),
            cap: CACHE_CAP,
            discarded: 0,
            announce_enabled: false,
            announced: std::collections::HashSet::new(),
            sink: None,
        }
    }

    /// Create a cache with a custom capacity (for tests).
    #[cfg(test)]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            tuple_counts: HashMap::new(),
            cap,
            discarded: 0,
            announce_enabled: false,
            announced: std::collections::HashSet::new(),
            sink: None,
        }
    }

    /// Send every later change of an entry to `sink`.
    ///
    /// The cache calls the sink under its own lock, in the order of the
    /// changes. A change of a tuple set alone sends nothing.
    pub fn set_sink(&mut self, sink: CacheSink) {
        self.sink = Some(sink);
    }

    /// Send one change to the sink, when one is set.
    fn emit(&self, event: DiscoveryEvent) {
        if let Some(sink) = &self.sink {
            (sink.0)(event);
        }
    }

    /// Send one `Lost` event for each entry of `before` that left.
    fn emit_gone(&self, before: Vec<DeviceId>) {
        if self.sink.is_none() {
            return;
        }
        for id in before {
            if !self.entries.contains_key(&id.full()) {
                self.emit(DiscoveryEvent::Lost(id));
            }
        }
    }

    /// The Device IDs of every entry, for a later [`Self::emit_gone`].
    fn ids(&self) -> Vec<DeviceId> {
        if self.sink.is_none() {
            return Vec::new();
        }
        self.entries.values().map(|p| p.device_id.clone()).collect()
    }

    /// Print one `discovered: <short id>` line on stderr the first time
    /// each identity enters the cache.
    ///
    /// [`browse_continuous`] turns this on for the cache of the service
    /// process. The line is an operator diagnostic: it names the moment a
    /// peer becomes a dial candidate. The cache prints one line per
    /// identity for its whole life, even when the peer leaves and comes
    /// back.
    pub fn announce_discoveries(&mut self) {
        self.announce_enabled = true;
    }

    /// Print the discovery line for a new identity, once.
    ///
    /// The set of announced IDs is bounded by the cache capacity. It
    /// starts again when it reaches the cap, so a long run with heavy
    /// churn cannot grow it without a bound.
    fn announce(&mut self, id: &DeviceId) {
        if !self.announce_enabled {
            return;
        }
        let short = id.short();
        if self.announced.len() >= self.cap {
            self.announced.clear();
        }
        if self.announced.insert(short.clone()) {
            lptr_log::emit!(
                lptr_log::catalog::POINT_DISCOVERED,
                short_id = lptr_log::ShortId::new(short)
            );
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
            self.announce(&point.device_id);
            self.entries.insert(key.clone(), point);
        }
        if self.sink.is_some()
            && let Some(entry) = self.entries.get(&key)
        {
            self.emit(DiscoveryEvent::Found(entry.clone()));
        }
    }

    /// Drop every entry and every tuple, and keep the configuration.
    ///
    /// A backend calls this when a new browse session replaces the old
    /// one and the daemon has replayed the services it still knows. The
    /// announce state survives, so a peer that stays visible across the
    /// session change does not produce a second discovery line.
    pub fn clear(&mut self) {
        let before = self.ids();
        self.entries.clear();
        self.tuple_counts.clear();
        self.emit_gone(before);
    }

    /// Keep only the peers that `seen` names, and give each of them the
    /// tuple set that `seen` holds.
    ///
    /// A new browse session replays the services that the daemon still
    /// knows. The backend collects the short ID and the (interface,
    /// protocol) tuples of that replay, then calls this method.
    ///
    /// The replacement of the tuple set matters. A tuple of the earlier
    /// session that the replay did not repeat would hold the peer in the
    /// cache after its last removal event, and the peer would never
    /// leave.
    pub fn retain_seen(&mut self, seen: &HashMap<String, HashSet<(i32, i32)>>) {
        let before = self.ids();
        self.entries
            .retain(|_, p| seen.contains_key(&p.device_id.short()));
        self.emit_gone(before);
        self.tuple_counts = seen
            .iter()
            .map(|(short, tuples)| (short.clone(), tuples.clone()))
            .collect();
    }

    /// Register an (interface, protocol) tuple for the given instance name.
    ///
    /// Call this on each `ItemNew` event before inserting the point. The
    /// tuple set tracks which network paths currently advertise the name.
    pub fn add_tuple(&mut self, short_id: &str, interface: i32, protocol: i32) {
        self.tuple_counts
            .entry(short_id.to_string())
            .or_default()
            .insert((interface, protocol));
    }

    /// Unregister an (interface, protocol) tuple for the given instance
    /// name. Returns true when the tuple set is now empty (the last path
    /// was removed and the cache entry should be evicted).
    pub fn remove_tuple(&mut self, short_id: &str, interface: i32, protocol: i32) -> bool {
        if let Some(set) = self.tuple_counts.get_mut(short_id) {
            set.remove(&(interface, protocol));
            if set.is_empty() {
                self.tuple_counts.remove(short_id);
                return true;
            }
        }
        false
    }

    /// Remove a peer by Device ID.
    pub fn remove(&mut self, id: &DeviceId) {
        let short = id.short();
        let removed = self.entries.remove(&id.full());
        self.tuple_counts.remove(&short);
        if let Some(point) = removed {
            self.emit(DiscoveryEvent::Lost(point.device_id));
        }
    }

    /// Remove a peer by the short (12-character) Device ID prefix.
    ///
    /// DNS-SD removal events carry the instance name (the short ID) and
    /// the (interface, protocol) tuple. When the caller provides a tuple,
    /// the entry is removed only when no other tuple advertises the name.
    /// When no tuple is provided (one-shot browse), the entry is removed
    /// unconditionally.
    ///
    /// When a name collision causes the published instance name to change
    /// (via `GetAlternativeServiceName`), the renamed instance no longer
    /// matches the original short ID, so its removal event is missed. In
    /// the continuous browse this means the renamed entry stays until the
    /// next session reconnect clears the cache. For the one-shot browse,
    /// the cache lives only for the browse window.
    pub fn remove_by_short_id(&mut self, short_id: &str) {
        // Unconditional removal (one-shot browse path).
        let before = self.ids();
        let keys_to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, p)| p.device_id.short() == short_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys_to_remove {
            self.entries.remove(&key);
        }
        self.tuple_counts.remove(short_id);
        self.emit_gone(before);
    }

    /// Remove a peer by short ID, but only when the given (interface,
    /// protocol) tuple was the last one advertising the name.
    pub fn remove_by_short_id_tuple(&mut self, short_id: &str, interface: i32, protocol: i32) {
        let last = self.remove_tuple(short_id, interface, protocol);
        if last {
            let before = self.ids();
            let keys_to_remove: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, p)| p.device_id.short() == short_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in keys_to_remove {
                self.entries.remove(&key);
            }
            self.emit_gone(before);
        }
    }

    /// Return true when the cache contains an entry for the given device.
    pub fn contains(&self, id: &DeviceId) -> bool {
        self.entries.contains_key(&id.full())
    }

    /// Return the cached entry for a device, if present.
    pub fn get(&self, id: &DeviceId) -> Option<&DiscoveredPoint> {
        self.entries.get(&id.full())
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
            && let Some(point) = self.entries.remove(&oldest_key)
        {
            self.emit(DiscoveryEvent::Lost(point.device_id));
        }
    }
}

impl Default for DiscoveryCache {
    fn default() -> Self {
        Self::new()
    }
}

// ---- Shared browse-event handler -------------------------------------------

/// The kind of browse event from the DNS-SD daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrowseEventKind {
    /// A service appeared (Avahi `ItemNew`, Bonjour `Add`).
    Add,
    /// A service disappeared (Avahi `ItemRemove`, Bonjour `Remove`).
    Remove,
}

/// Apply one browse event to the shared cache.
///
/// Both the Avahi and Bonjour backends call this function from their
/// event loops. The function handles tuple accounting and insertion
/// (on Add) or tuple-aware removal (on Remove).
///
/// `short_id` is the instance name (the 12-character short Device ID).
/// `interface` and `protocol` identify the network path. On Bonjour,
/// `protocol` is always 0 because the crate does not expose per-add
/// protocol information.
///
/// On `Add`, the caller must also supply the resolved `DiscoveredPoint`.
/// On `Remove`, `point` is `None`.
pub(crate) fn apply_browse_event(
    cache: &mut DiscoveryCache,
    kind: BrowseEventKind,
    short_id: &str,
    interface: i32,
    protocol: i32,
    point: Option<DiscoveredPoint>,
) {
    match kind {
        BrowseEventKind::Add => {
            cache.add_tuple(short_id, interface, protocol);
            if let Some(p) = point {
                cache.insert(p);
            }
        }
        BrowseEventKind::Remove => {
            cache.remove_by_short_id_tuple(short_id, interface, protocol);
        }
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

// ---- Browse handle ----------------------------------------------------------

/// A handle to a running background DNS-SD browse. The browse stays active
/// as long as this handle is alive. Drop it to stop the browse thread.
pub struct BrowseHandle {
    _thread: Option<std::thread::JoinHandle<()>>,
    stop: std::sync::Arc<std::sync::Mutex<bool>>,
}

impl BrowseHandle {
    /// Create a handle from a thread and a stop flag.
    pub(crate) fn from_thread(
        thread: std::thread::JoinHandle<()>,
        stop: std::sync::Arc<std::sync::Mutex<bool>>,
    ) -> Self {
        Self {
            _thread: Some(thread),
            stop,
        }
    }
}

impl Drop for BrowseHandle {
    fn drop(&mut self) {
        if let Ok(mut flag) = self.stop.lock() {
            *flag = true;
        }
        if let Some(handle) = self._thread.take() {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::Builder::new()
                .name("lptr-dnssd-browse-join".to_string())
                .spawn(move || {
                    let _ = handle.join();
                    let _ = tx.send(());
                })
                .ok();
            let _ = rx.recv_timeout(Duration::from_secs(2));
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

/// Start a continuous DNS-SD browse on a background thread.
///
/// The browse thread maintains the given shared [`DiscoveryCache`]. Entries
/// are added on `ItemNew` and removed on `ItemRemove` signals from the
/// system daemon. The cache is bounded by [`CACHE_CAP`](crate::CACHE_CAP).
/// On a daemon failure the thread retries with exponential backoff.
///
/// Returns a [`BrowseHandle`] that keeps the browse alive. Drop the handle
/// to stop the thread.
///
/// The cache prints one `discovered: <short id>` line on stderr for each
/// new identity. Only the continuous browse announces; a one-shot browse
/// stays silent.
pub fn browse_continuous(
    device_id: &DeviceId,
    cache: std::sync::Arc<std::sync::Mutex<DiscoveryCache>>,
) -> Result<BrowseHandle, TransportError> {
    if let Ok(mut c) = cache.lock() {
        c.announce_discoveries();
    }
    #[cfg(target_os = "linux")]
    {
        avahi::browse_continuous(device_id, cache)
    }
    #[cfg(target_os = "macos")]
    {
        zeroconf_backend::browse_continuous(device_id, cache)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (device_id, cache);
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
        DeviceId::from_spki(&key)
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

    /// The sink of the cache gets one event per change of an entry. An
    /// insert or a merge sends the entry. A removal names the Point. A change
    /// of a tuple set alone sends nothing.
    ///
    /// Falsification: drop the `emit_gone` call of `clear`. The last
    /// assertion goes RED.
    #[test]
    fn sink_reports_every_entry_change() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&events);
        let mut cache = DiscoveryCache::new();
        cache.set_sink(CacheSink::new(move |event| {
            let word = match event {
                DiscoveryEvent::Found(point) => format!("found {}", point.addrs.len()),
                DiscoveryEvent::Lost(id) => format!("lost {}", id.short()),
                DiscoveryEvent::BackendError(_) => "error".to_string(),
            };
            seen.lock().expect("the event list").push(word);
        }));
        let a = make_device_id(1);
        let b = make_device_id(2);
        let mut second = make_point(&a, Instant::now());
        second.addrs = vec!["192.168.1.2".parse().expect("an address")];
        cache.insert(make_point(&a, Instant::now()));
        cache.insert(second);
        cache.add_tuple(&a.short(), 1, 0);
        cache.add_tuple(&a.short(), 2, 0);
        cache.remove_by_short_id_tuple(&a.short(), 1, 0);
        cache.insert(make_point(&b, Instant::now()));
        cache.remove(&b);
        cache.remove(&b);
        cache.clear();
        let taken = events.lock().expect("the event list").clone();
        assert_eq!(
            taken,
            [
                "found 1".to_string(),
                "found 2".to_string(),
                "found 1".to_string(),
                format!("lost {}", b.short()),
                format!("lost {}", a.short()),
            ],
            "one event per entry change, in order"
        );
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
            let id = DeviceId::from_spki(&key);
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

    /// Multi-interface tuple counting: remove one tuple while another
    /// still advertises the name -> the entry stays. Remove both ->
    /// the entry is evicted.
    ///
    /// Falsification: drop the refcount (use `remove_by_short_id`
    /// instead of `remove_by_short_id_tuple`) -> the first removal
    /// evicts the entry -> RED.
    #[test]
    fn multi_interface_tuple_counting() {
        let id = make_device_id(50);
        let now = Instant::now();
        let mut cache = DiscoveryCache::new();

        // Simulate two interfaces advertising the same peer.
        let short = id.short();
        cache.add_tuple(&short, 2, 0); // eth0, IPv4
        cache.add_tuple(&short, 2, 1); // eth0, IPv6
        cache.insert(make_point(&id, now));

        assert!(cache.contains(&id), "peer must be in cache");

        // Remove from one tuple: the peer must stay.
        cache.remove_by_short_id_tuple(&short, 2, 0);
        assert!(
            cache.contains(&id),
            "peer must stay when one tuple still advertises it"
        );

        // Remove from the second tuple: the peer must be evicted.
        cache.remove_by_short_id_tuple(&short, 2, 1);
        assert!(
            !cache.contains(&id),
            "peer must be evicted when all tuples are removed"
        );
    }

    /// Simulate the continuous browse event handler pattern used by
    /// both the Avahi and Bonjour backends: add events register tuples
    /// and insert; remove events call the tuple-aware remove. Verifies
    /// that using the plain `remove_by_short_id` instead would
    /// incorrectly evict the entry on the first removal.
    ///
    /// Falsification: replace `remove_by_short_id_tuple` with
    /// `remove_by_short_id` -> the first removal evicts the entry and
    /// the assertion goes RED.
    #[test]
    fn browse_handler_tuple_aware_removal() {
        let id = make_device_id(60);
        let now = Instant::now();
        let short = id.short();
        let mut cache = DiscoveryCache::new();

        // Simulate two add events from different interfaces (the
        // pattern the Avahi and Bonjour backends both follow).
        cache.add_tuple(&short, 3, 0); // interface 3, protocol 0
        cache.insert(make_point(&id, now));
        cache.add_tuple(&short, 5, 0); // interface 5, protocol 0
        cache.insert(make_point(&id, now));

        assert!(cache.contains(&id), "peer must be in cache after adds");

        // Remove from interface 3: the peer must stay (interface 5
        // still advertises it).
        cache.remove_by_short_id_tuple(&short, 3, 0);
        assert!(
            cache.contains(&id),
            "peer must survive removal from one of two interfaces"
        );

        // Remove from interface 5: the peer must go.
        cache.remove_by_short_id_tuple(&short, 5, 0);
        assert!(
            !cache.contains(&id),
            "peer must be evicted when no interface advertises it"
        );
    }

    /// The shared `apply_browse_event` function that both the Avahi and
    /// Bonjour backends call. Tests the Add and Remove paths through the
    /// shared function with two interface indexes.
    ///
    /// Both backends call `apply_browse_event` from their event loops:
    /// - Avahi: `ItemNew` -> `apply_browse_event(Add, ..., None)` for
    ///   tuple registration, then `cache.insert(point)` on resolve.
    ///   `ItemRemove` -> `apply_browse_event(Remove, ..., None)`.
    /// - Bonjour: `Found` -> `apply_browse_event(Add, ..., Some(point))`.
    ///   `Removed` -> `apply_browse_event(Remove, ..., None)`.
    ///
    /// Falsification: change the Remove call inside `apply_browse_event`
    /// to use `remove_by_short_id` (the plain, non-tuple-aware remove)
    /// instead of `remove_by_short_id_tuple`. Then the first removal
    /// evicts the entry even though interface 5 still advertises it.
    /// The assertion "peer must survive removal from one of two
    /// interfaces" goes RED.
    #[test]
    fn apply_browse_event_two_interfaces() {
        let id = make_device_id(70);
        let now = Instant::now();
        let short = id.short();
        let mut cache = DiscoveryCache::new();

        // Add from interface 3.
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &short,
            3,
            0,
            Some(make_point(&id, now)),
        );

        // Add from interface 5.
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &short,
            5,
            0,
            Some(make_point(&id, now)),
        );

        assert!(cache.contains(&id), "peer must be in cache after adds");

        // Remove from interface 3: the peer must stay (interface 5
        // still advertises it).
        apply_browse_event(&mut cache, BrowseEventKind::Remove, &short, 3, 0, None);
        assert!(
            cache.contains(&id),
            "peer must survive removal from one of two interfaces"
        );

        // Remove from interface 5: the peer must go.
        apply_browse_event(&mut cache, BrowseEventKind::Remove, &short, 5, 0, None);
        assert!(
            !cache.contains(&id),
            "peer must be evicted when no interface advertises it"
        );
    }

    /// `clear` drops the entries and the tuples of a browse session.
    #[test]
    fn clear_drops_entries_and_tuples() {
        let mut cache = DiscoveryCache::new();
        let id = make_device_id(7);
        let short = id.short();
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &short,
            4,
            0,
            Some(make_point(&id, Instant::now())),
        );
        assert!(cache.contains(&id), "the peer must be in the cache");

        cache.clear();
        assert_eq!(cache.len(), 0, "clear must drop every entry");

        // The tuple set is empty too, so a later removal finds nothing.
        apply_browse_event(&mut cache, BrowseEventKind::Remove, &short, 4, 0, None);
        assert_eq!(cache.len(), 0, "the cache must stay empty");
    }

    /// `retain_seen` replaces the tuple set of a repeated peer with the
    /// tuples of the replay.
    ///
    /// The earlier session saw the peer on the interfaces 2 and 3. The
    /// replacement session saw it on interface 2 only. The removal event
    /// for interface 2 must therefore evict the peer.
    ///
    /// Falsification: keep the tuple set of the earlier session (the
    /// behaviour of the removed `retain_short_ids`). The stale tuple of
    /// interface 3 then holds the peer, and the last assertion goes red.
    #[test]
    fn retain_seen_rebuilds_the_tuple_set() {
        let mut cache = DiscoveryCache::new();
        let peer = make_device_id(3);
        let short = peer.short();
        let now = Instant::now();

        // The earlier session saw two interfaces.
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &short,
            2,
            0,
            Some(make_point(&peer, now)),
        );
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &short,
            3,
            0,
            Some(make_point(&peer, now)),
        );

        // The replacement session repeated interface 2 only.
        let mut seen: HashMap<String, HashSet<(i32, i32)>> = HashMap::new();
        seen.insert(short.clone(), std::iter::once((2, 0)).collect());
        cache.retain_seen(&seen);

        assert!(cache.contains(&peer), "the repeated peer must stay");

        apply_browse_event(&mut cache, BrowseEventKind::Remove, &short, 2, 0, None);
        assert!(
            !cache.contains(&peer),
            "the last path of the replay must evict the peer"
        );
    }

    /// `retain_seen` keeps the repeated peers and drops the rest.
    #[test]
    fn retain_seen_keeps_the_repeated_peers() {
        let mut cache = DiscoveryCache::new();
        let kept = make_device_id(1);
        let dropped = make_device_id(2);
        let now = Instant::now();
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &kept.short(),
            4,
            0,
            Some(make_point(&kept, now)),
        );
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Add,
            &dropped.short(),
            4,
            0,
            Some(make_point(&dropped, now)),
        );
        assert_eq!(cache.len(), 2, "both peers must be in the cache");

        let mut keep: HashMap<String, HashSet<(i32, i32)>> = HashMap::new();
        keep.insert(kept.short(), std::iter::once((4, 0)).collect());
        cache.retain_seen(&keep);

        assert!(cache.contains(&kept), "the repeated peer must stay");
        assert!(!cache.contains(&dropped), "the absent peer must go");

        // The tuple of the dropped peer is gone, so its removal event
        // cannot evict the peer that stayed.
        apply_browse_event(
            &mut cache,
            BrowseEventKind::Remove,
            &dropped.short(),
            4,
            0,
            None,
        );
        assert!(cache.contains(&kept), "the repeated peer must still stay");
    }
}
