//! The state of one DNS-SD browse session.
//!
//! A browse callback produces one [`BrowseEvent`] per daemon event. This
//! module holds the rules that turn such an event into a cache change:
//! which failure ends the session, which failure keeps a peer, and which
//! peers a replacement session evicts.
//!
//! The rules carry no platform detail, so they build and test on every
//! platform. Only the Bonjour backend feeds them today.

use super::{BrowseEventKind, DiscoveryCache, apply_browse_event};
use crate::{CACHE_CAP, DiscoveredPoint, TransportError};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The protocol slot of a Bonjour browse event.
///
/// Bonjour resolves one address family per add, so one interface holds
/// one slot. Avahi carries a real protocol number.
pub(crate) const BONJOUR_PROTOCOL: i32 = 0;

/// One event of a DNS-SD browse callback.
#[derive(Debug)]
pub(crate) enum BrowseEvent {
    /// A peer appeared, or it updated its advertisement.
    Found {
        /// The peer that the daemon resolved.
        point: DiscoveredPoint,
        /// The interface index of the browse add.
        interface: i32,
    },
    /// A peer left one interface.
    Removed {
        /// The instance name (the short Device ID).
        short_id: String,
        /// The interface index of the browse removal.
        interface: i32,
    },
    /// One browse add produced no peer. The session stays alive, and the
    /// peer stays in the cache: a failed resolve is no proof that the
    /// peer left the network.
    AddFailed {
        /// The instance name (the short Device ID).
        short_id: String,
        /// The interface index of the browse add.
        interface: i32,
        /// The failure of the daemon.
        detail: String,
    },
    /// The browse session died. The backend must start a new one.
    SessionFailed {
        /// The failure of the daemon.
        detail: String,
    },
}

/// The failed adds that the browse already reported.
///
/// One line per service is enough for the operator. A peer that fails
/// again produces no second line.
pub(crate) struct BrowseErrorLog {
    /// The instance names already named in a report.
    reported: HashSet<String>,
}

impl BrowseErrorLog {
    /// Create an empty log.
    pub(crate) fn new() -> Self {
        Self {
            reported: HashSet::new(),
        }
    }

    /// Report one failed add, once per service.
    ///
    /// Returns true when the log printed a line. The set of names is
    /// bounded by the cache capacity; it starts again when it is full.
    pub(crate) fn report(&mut self, short_id: &str, detail: &str) -> bool {
        if self.reported.len() >= CACHE_CAP {
            self.reported.clear();
        }
        if !self.reported.insert(short_id.to_string()) {
            return false;
        }
        eprintln!("background browse: [{short_id}] {detail}");
        true
    }
}

/// The services that a replacement browse session has seen.
///
/// The daemon replays its service list to a new session. The backend
/// evicts the peers that the replay does not repeat, but only after a
/// grace time, so a session change never empties the cache.
///
/// Only a replacement session builds this record. The first session of a
/// browse has no earlier state to prune.
pub(crate) struct SessionReplay {
    /// The (interface, protocol) tuples per short instance name.
    seen: HashMap<String, HashSet<(i32, i32)>>,
    /// The time when the prune runs.
    prune_at: Instant,
    /// True when the session named more services than the cache holds.
    overflow: bool,
}

impl SessionReplay {
    /// Start a record that prunes after `grace`.
    pub(crate) fn new(grace: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            prune_at: Instant::now() + grace,
            overflow: false,
        }
    }

    /// Record one network path of one service.
    ///
    /// The record holds at most [`CACHE_CAP`] names, the bound of the
    /// cache itself. A session that names more services marks the record
    /// as overflowed, and the prune then keeps every peer.
    pub(crate) fn record(&mut self, short_id: &str, interface: i32, protocol: i32) {
        if let Some(tuples) = self.seen.get_mut(short_id) {
            tuples.insert((interface, protocol));
            return;
        }
        if self.seen.len() >= CACHE_CAP {
            self.overflow = true;
            return;
        }
        let mut tuples = HashSet::new();
        tuples.insert((interface, protocol));
        self.seen.insert(short_id.to_string(), tuples);
    }

    /// Drop one network path of a service that left the network.
    ///
    /// The prune gives each peer the tuple set of this record. A path
    /// that the daemon withdrew must therefore leave the record too.
    pub(crate) fn forget(&mut self, short_id: &str, interface: i32, protocol: i32) {
        if let Some(tuples) = self.seen.get_mut(short_id) {
            tuples.remove(&(interface, protocol));
            if tuples.is_empty() {
                self.seen.remove(short_id);
            }
        }
    }

    /// Return true when the grace time is over.
    pub(crate) fn due(&self, now: Instant) -> bool {
        now >= self.prune_at
    }

    /// Evict the peers that this session did not repeat.
    ///
    /// Each peer that stays gets the tuple set of this record. The
    /// replacement matters: a tuple of the earlier session that the
    /// replay did not repeat would hold the peer in the cache after its
    /// last removal event.
    ///
    /// An overflowed record prunes nothing. The session named more
    /// services than the cache holds, so the record is not complete, and
    /// an eviction would drop a peer that is still on the network.
    pub(crate) fn prune(self, cache: &mut DiscoveryCache) {
        if self.overflow {
            return;
        }
        cache.retain_seen(&self.seen);
    }
}

/// Apply one browse event of a continuous session.
///
/// Returns the error that ends the session, or `None` when the session
/// continues. Only [`BrowseEvent::SessionFailed`] ends a session: a
/// failed add keeps the session and every other peer.
pub(crate) fn apply_session_event(
    event: BrowseEvent,
    cache: &Mutex<DiscoveryCache>,
    replay: Option<&mut SessionReplay>,
    errors: &mut BrowseErrorLog,
) -> Option<TransportError> {
    match event {
        BrowseEvent::Found { point, interface } => {
            let short_id = point.device_id.short();
            if let Some(replay) = replay {
                replay.record(&short_id, interface, BONJOUR_PROTOCOL);
            }
            if let Ok(mut cache) = cache.lock() {
                apply_browse_event(
                    &mut cache,
                    BrowseEventKind::Add,
                    &short_id,
                    interface,
                    BONJOUR_PROTOCOL,
                    Some(point),
                );
            }
            None
        }
        BrowseEvent::Removed {
            short_id,
            interface,
        } => {
            if let Some(replay) = replay {
                replay.forget(&short_id, interface, BONJOUR_PROTOCOL);
            }
            if let Ok(mut cache) = cache.lock() {
                apply_browse_event(
                    &mut cache,
                    BrowseEventKind::Remove,
                    &short_id,
                    interface,
                    BONJOUR_PROTOCOL,
                    None,
                );
            }
            None
        }
        BrowseEvent::AddFailed {
            short_id,
            interface,
            detail,
        } => {
            // The daemon named this service in this session, so the
            // prune must keep its peer and its network path.
            if let Some(replay) = replay {
                replay.record(&short_id, interface, BONJOUR_PROTOCOL);
            }
            errors.report(&short_id, &detail);
            None
        }
        BrowseEvent::SessionFailed { detail } => Some(TransportError::BrowseFailed { detail }),
    }
}

// ---- Tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;

    /// Helper: build a Device ID from a fixed public key.
    fn make_device_id(seed: u8) -> DeviceId {
        let mut key = [0u8; 32];
        key[0] = seed;
        DeviceId::from_public_key(&key)
    }

    /// Helper: build a discovered point for the given device.
    fn make_point(id: &DeviceId) -> DiscoveredPoint {
        DiscoveredPoint {
            device_id: id.clone(),
            addrs: vec!["192.168.1.10".parse().expect("a valid address")],
            port: 47100,
            target_capable: true,
            seen_at: Instant::now(),
        }
    }

    /// A failed add keeps the session and the peer. A session failure
    /// ends the session.
    ///
    /// The two shapes come from the same callback: the patched zeroconf
    /// fork reports a failed add as `BrowserEvent::AddFailed`, and a dead
    /// session as an `Err`.
    ///
    /// Falsification: make `apply_session_event` answer `None` for
    /// `SessionFailed`, or answer `Some` for `AddFailed`. Either mutation
    /// turns one assertion red.
    #[test]
    fn only_a_session_failure_ends_the_session() {
        let peer = make_device_id(11);
        let cache = Mutex::new(DiscoveryCache::new());
        let mut errors = BrowseErrorLog::new();

        let add = apply_session_event(
            BrowseEvent::Found {
                point: make_point(&peer),
                interface: 2,
            },
            &cache,
            None,
            &mut errors,
        );
        assert!(add.is_none(), "an add must not end the session");

        let failed = apply_session_event(
            BrowseEvent::AddFailed {
                short_id: peer.short(),
                interface: 2,
                detail: "resolve timed out".to_string(),
            },
            &cache,
            None,
            &mut errors,
        );
        assert!(failed.is_none(), "a failed add must not end the session");
        assert!(
            cache.lock().expect("lock").contains(&peer),
            "a failed add must keep the peer in the cache"
        );

        let dead = apply_session_event(
            BrowseEvent::SessionFailed {
                detail: "browse_callback() reported error (code: -65537)".to_string(),
            },
            &cache,
            None,
            &mut errors,
        );
        let dead = dead.expect("a session failure must end the session");
        assert!(
            dead.to_string().contains("-65537"),
            "the session error must name the failure, got {dead}"
        );
    }

    /// The error log reports one failed add per service.
    ///
    /// Falsification: report every failure. The second call then returns
    /// true and the assertion goes red.
    #[test]
    fn the_error_log_reports_one_line_per_service() {
        let mut errors = BrowseErrorLog::new();
        assert!(
            errors.report("ab12cd34ef56", "resolve timed out"),
            "the first failure of a service must produce a line"
        );
        assert!(
            !errors.report("ab12cd34ef56", "resolve timed out again"),
            "a second failure of the same service must produce no line"
        );
        assert!(
            errors.report("00ff00ff00ff", "resolve timed out"),
            "another service must produce its own line"
        );
    }

    /// A failed add holds the peer through the prune, and it holds the
    /// network path of the add.
    #[test]
    fn a_failed_add_holds_the_peer_through_the_prune() {
        let kept = make_device_id(21);
        let dropped = make_device_id(22);
        let cache = Mutex::new(DiscoveryCache::new());
        let mut errors = BrowseErrorLog::new();

        // Both peers come from the earlier session.
        {
            let mut c = cache.lock().expect("lock");
            apply_browse_event(
                &mut c,
                BrowseEventKind::Add,
                &kept.short(),
                2,
                BONJOUR_PROTOCOL,
                Some(make_point(&kept)),
            );
            apply_browse_event(
                &mut c,
                BrowseEventKind::Add,
                &dropped.short(),
                2,
                BONJOUR_PROTOCOL,
                Some(make_point(&dropped)),
            );
        }

        // The replacement session repeats only the first peer, and its
        // resolve fails.
        let mut replay = SessionReplay::new(Duration::from_secs(0));
        apply_session_event(
            BrowseEvent::AddFailed {
                short_id: kept.short(),
                interface: 2,
                detail: "resolve timed out".to_string(),
            },
            &cache,
            Some(&mut replay),
            &mut errors,
        );

        assert!(
            replay.due(Instant::now()),
            "a zero grace time must be over at once"
        );
        replay.prune(&mut cache.lock().expect("lock"));

        let c = cache.lock().expect("lock");
        assert!(c.contains(&kept), "the failed add must keep its peer");
        assert!(!c.contains(&dropped), "the absent peer must go");
    }

    /// A removal during the grace time drops the network path from the
    /// record, so the prune leaves no tuple of a departed path.
    #[test]
    fn a_removal_drops_the_path_from_the_record() {
        let peer = make_device_id(23);
        let cache = Mutex::new(DiscoveryCache::new());
        let mut errors = BrowseErrorLog::new();
        let mut replay = SessionReplay::new(Duration::from_secs(0));

        // The replay repeats the peer on two interfaces, then the
        // daemon withdraws one of them.
        for interface in [2, 3] {
            apply_session_event(
                BrowseEvent::Found {
                    point: make_point(&peer),
                    interface,
                },
                &cache,
                Some(&mut replay),
                &mut errors,
            );
        }
        apply_session_event(
            BrowseEvent::Removed {
                short_id: peer.short(),
                interface: 3,
            },
            &cache,
            Some(&mut replay),
            &mut errors,
        );

        replay.prune(&mut cache.lock().expect("lock"));

        // Interface 2 is the last path. Its removal must evict the peer.
        apply_session_event(
            BrowseEvent::Removed {
                short_id: peer.short(),
                interface: 2,
            },
            &cache,
            None,
            &mut errors,
        );
        assert!(
            !cache.lock().expect("lock").contains(&peer),
            "the last path must evict the peer"
        );
    }

    /// An overflowed record prunes nothing.
    #[test]
    fn an_overflowed_record_prunes_nothing() {
        let cache = Mutex::new(DiscoveryCache::new());
        let stale = make_device_id(24);
        {
            let mut c = cache.lock().expect("lock");
            apply_browse_event(
                &mut c,
                BrowseEventKind::Add,
                &stale.short(),
                2,
                BONJOUR_PROTOCOL,
                Some(make_point(&stale)),
            );
        }

        let mut replay = SessionReplay::new(Duration::from_secs(0));
        for i in 0..=CACHE_CAP {
            replay.record(&format!("name-{i}"), 2, BONJOUR_PROTOCOL);
        }
        replay.prune(&mut cache.lock().expect("lock"));

        assert!(
            cache.lock().expect("lock").contains(&stale),
            "an overflowed record must evict no peer"
        );
    }
}
