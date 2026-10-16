//! macOS discovery backend: Bonjour through the patched `zeroconf` crate.
//!
//! The zeroconf event loop is blocking, so it runs on a dedicated OS thread.
//! Results cross into the caller through a standard `mpsc` channel.
//!
//! The backend is supervised: a panic or daemon failure is caught, and the
//! backend restarts with exponential backoff.

use crate::advert;
use crate::{CACHE_CAP, DiscoveredPoint, REGISTRATION_RETRY_BASE_SECS, TransportError};
use lptr_identity::DeviceId;
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroconf::prelude::*;
use zeroconf::{MdnsBrowser, MdnsService, ServiceType, TxtRecord};

use super::session::{
    BrowseErrorLog, BrowseEvent, SessionReplay, StampedEvent, apply_once_event, apply_session_event,
};
use super::{
    DiscoveryCache, REGISTRATION_RETRY_MAX_SECS, RegistrationHandle, should_stop,
    sleep_until_or_stop,
};

/// Build a `ServiceType` from the `SERVICE_TYPE` constant.
///
/// The constant is `"_looptier._tcp"`. The zeroconf crate expects the name
/// and protocol without the leading underscore and dot separator.
fn service_type() -> Result<ServiceType, TransportError> {
    let st = crate::SERVICE_TYPE;
    let parts: Vec<&str> = st.split('.').collect();
    if parts.len() != 2 {
        return Err(TransportError::RegistrationFailed {
            detail: format!("malformed SERVICE_TYPE constant: {st}"),
        });
    }
    let name = parts[0].strip_prefix('_').unwrap_or(parts[0]);
    let proto = parts[1].strip_prefix('_').unwrap_or(parts[1]);
    ServiceType::new(name, proto).map_err(|e| TransportError::RegistrationFailed {
        detail: e.to_string(),
    })
}

/// Format a detail string for `DaemonUnavailable` with the daemon name.
///
/// Every `DaemonUnavailable` error from this module names `mDNSResponder`
/// so the user-visible message identifies the daemon.
fn daemon_detail(msg: &str) -> String {
    format!("mDNSResponder: {msg}")
}

// ---- Browse -----------------------------------------------------------------

/// Map one zeroconf browser event to a session event.
///
/// This is the only classification of a browse failure. The patched
/// zeroconf fork reports a failed add as `BrowserEvent::AddFailed`, with
/// the instance name and the interface index of the add. Every `Err`
/// from the callback is a dead session.
///
/// Returns `None` when the record is malformed or names the own device.
fn to_session_event(
    result: zeroconf::Result<zeroconf::BrowserEvent>,
    own_full_id: &str,
) -> Option<BrowseEvent> {
    match result {
        Ok(zeroconf::BrowserEvent::Add(discovery)) => {
            // The interface index comes from the browse add. The removal
            // event of the same service carries the same index, so the
            // tuple of the add matches the tuple of the removal.
            let interface = i32::try_from(*discovery.interface_index()).unwrap_or(0);
            parse_discovery(&discovery, own_full_id)
                .map(|point| BrowseEvent::Found { point, interface })
        }
        Ok(zeroconf::BrowserEvent::Remove(removal)) => Some(BrowseEvent::Removed {
            short_id: removal.name().to_string(),
            interface: i32::try_from(*removal.interface_index()).unwrap_or(0),
        }),
        Ok(zeroconf::BrowserEvent::AddFailed(failure)) => Some(BrowseEvent::AddFailed {
            short_id: failure.name().to_string(),
            interface: i32::try_from(*failure.interface_index()).unwrap_or(0),
            detail: failure.detail().to_string(),
        }),
        Err(e) => Some(BrowseEvent::SessionFailed {
            detail: e.to_string(),
        }),
    }
}

/// The retry interval after a failed browse session, in seconds.
///
/// A browse session dies on a daemon error. The peer list is the base of
/// the online status, so the browse must come back fast. This base is far
/// below [`REGISTRATION_RETRY_BASE_SECS`], which paces a re-registration.
const BROWSE_RETRY_BASE_SECS: u64 = 1;

/// The maximum retry interval after a failed browse session, in seconds.
const BROWSE_RETRY_MAX_SECS: u64 = 8;

/// The time a new browse session gets to repeat the services that the
/// daemon still knows, in seconds.
///
/// The daemon replays its service list to a new session. The backend
/// evicts the entries that the replay does not repeat only after this
/// time, so a session change never empties the cache.
const SESSION_REPLAY_GRACE_SECS: u64 = 5;

/// Browse the local network for peers for the given duration.
///
/// Returns discovered points that are not the own device. Deduplicates by
/// Device ID across interfaces and address families. Malformed advertisements
/// are silently discarded.
///
/// The duration is the whole budget. The function stops collecting at the
/// deadline and returns what it holds. It never waits for the event loop:
/// the loop thread owns the browser and ends by itself one poll step after
/// the deadline. A slow resolve therefore delays no caller.
pub(super) fn browse_once(
    own_id: &DeviceId,
    duration: Duration,
) -> Result<Vec<DiscoveredPoint>, TransportError> {
    let svc_type = service_type()?;

    let (tx, rx) = mpsc::sync_channel::<StampedEvent>(CACHE_CAP);
    let own_full = own_id.full();

    let mut browser = MdnsBrowser::new(svc_type);

    // The callback uses try_send. It runs on the event loop thread and on
    // the resolve worker threads of the zeroconf crate. A blocking send
    // would hold such a thread after this function dropped the receiver.
    //
    // The callback stamps every event with its creation time. The event
    // loop thread outlives the deadline by one poll step, so the channel
    // can still receive an event of a later moment. The drain drops such
    // an event.
    browser.set_service_callback(Box::new(
        move |result: zeroconf::Result<zeroconf::BrowserEvent>,
              _context: Option<Arc<dyn std::any::Any + Send + Sync>>| {
            // A malformed record or the own device produces no event.
            if let Some(event) = to_session_event(result, &own_full) {
                let _ = tx.try_send(StampedEvent::now(event));
            }
        },
    ));

    let event_loop = browser
        .browse_services()
        .map_err(|e| TransportError::DaemonUnavailable {
            detail: daemon_detail(&e.to_string()),
        })?;

    let deadline = Instant::now() + duration;

    // Run the event loop on a dedicated thread. The thread owns the
    // browser, because the Bonjour callback reads the browser context on
    // every poll. The thread is not joined; it ends at the deadline.
    let poll_duration = Duration::from_millis(100);
    std::thread::Builder::new()
        .name("lptr-dnssd-browse-once".to_string())
        .spawn(move || {
            let browser = browser;
            while Instant::now() < deadline {
                if event_loop.poll(poll_duration).is_err() {
                    break;
                }
            }
            drop(event_loop);
            drop(browser);
        })
        .map_err(|e| TransportError::BrowseFailed {
            detail: format!("spawn browse thread: {e}"),
        })?;

    let mut cache = DiscoveryCache::new();

    // Collect until the deadline. The deadline is authoritative.
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(stamped) => {
                apply_once_event(&mut cache, stamped, deadline);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Final drain. The callback still runs after the deadline, and the
    // resolve workers send from their own threads, so a late event can
    // stand before an event of the window. The drain therefore reads
    // every pending event and keeps the events of the window only. The
    // channel capacity bounds the loop.
    while let Ok(stamped) = rx.try_recv() {
        apply_once_event(&mut cache, stamped, deadline);
    }

    Ok(cache.all())
}

/// Parse a `ServiceDiscovery` into a `DiscoveredPoint`, filtering out the own
/// device and malformed records. Returns `None` when the record should be
/// discarded.
fn parse_discovery(
    discovery: &zeroconf::ServiceDiscovery,
    own_full_id: &str,
) -> Option<DiscoveredPoint> {
    let txt = discovery.txt().as_ref()?;
    let pairs: Vec<(String, String)> = txt.iter().collect();

    let advert_result = advert::decode_txt(&pairs).ok()?;

    if advert_result.device_id.full() == own_full_id {
        return None;
    }

    let addr: IpAddr = discovery.address().parse().ok()?;

    Some(DiscoveredPoint {
        device_id: advert_result.device_id,
        addrs: vec![addr],
        port: *discovery.port(),
        target_capable: advert_result.target_capable,
        seen_at: Instant::now(),
    })
}

// ---- Background browse ------------------------------------------------------

/// Run a continuous DNS-SD browse on a background thread.
///
/// The browse thread maintains a shared [`DiscoveryCache`] that tracks
/// peers currently visible on the network. Entries are added on
/// `BrowserEvent::Add` and removed on `BrowserEvent::Remove` from the
/// Bonjour daemon. The cache is bounded by [`CACHE_CAP`](crate::CACHE_CAP).
///
/// Returns a [`BrowseHandle`](super::BrowseHandle) that keeps the browse
/// alive. Drop the handle to stop the browse thread.
pub(super) fn browse_continuous(
    own_id: &DeviceId,
    cache: Arc<Mutex<DiscoveryCache>>,
) -> Result<super::BrowseHandle, TransportError> {
    let own_full = own_id.full();
    let stop = Arc::new(Mutex::new(false));
    let stop_clone = Arc::clone(&stop);

    let thread = std::thread::Builder::new()
        .name("lptr-dnssd-browse".to_string())
        .spawn(move || {
            browse_continuous_loop(&own_full, &cache, &stop_clone);
        })
        .map_err(|e| TransportError::BrowseFailed {
            detail: format!("spawn browse thread: {e}"),
        })?;

    Ok(super::BrowseHandle::from_thread(thread, stop))
}

/// The supervised browse loop. Runs one browse session at a time.
///
/// A failed browse add never ends the session: the loop reports it once
/// per service and keeps the other peers. A dead session ends the run of
/// [`browse_continuous_inner`]. The loop then retries after
/// [`BROWSE_RETRY_BASE_SECS`] and doubles the interval up to
/// [`BROWSE_RETRY_MAX_SECS`]. It resets the interval after a session that
/// outlived it.
///
/// The loop never empties the cache on a failure. A session failure says
/// nothing about the peers, and an empty cache would drop every dial
/// candidate. The new session prunes the entries that the daemon does not
/// repeat; see [`SESSION_REPLAY_GRACE_SECS`].
fn browse_continuous_loop(
    own_full_id: &str,
    cache: &Arc<Mutex<DiscoveryCache>>,
    stop: &Mutex<bool>,
) {
    let mut retry_secs = BROWSE_RETRY_BASE_SECS;
    // The services already named in a browse-add failure.
    let mut reported = BrowseErrorLog::new();
    // False for the first session: it has no earlier state to prune.
    let mut replaces_session = false;

    loop {
        if should_stop(stop) {
            return;
        }

        let session_start = Instant::now();
        let result =
            browse_continuous_inner(own_full_id, cache, stop, replaces_session, &mut reported);

        if should_stop(stop) {
            return;
        }

        if let Err(ref e) = result {
            lptr_log::emit!(
                lptr_log::catalog::DISCOVERY_LOST,
                error = e,
                seconds = retry_secs
            );
        }

        replaces_session = true;

        // Reset backoff when the session ran longer than the backoff
        // interval (the daemon was healthy for a while).
        if session_start.elapsed() > Duration::from_secs(retry_secs) {
            retry_secs = BROWSE_RETRY_BASE_SECS;
        }

        // Backoff.
        let deadline = Instant::now() + Duration::from_secs(retry_secs);
        if sleep_until_or_stop(deadline, stop) {
            return;
        }
        retry_secs = (retry_secs * 2).min(BROWSE_RETRY_MAX_SECS);
    }
}

/// One browse session. Returns when the Bonjour event loop reports an
/// error, when the callback reports a dead session, or when the stop
/// flag is set. A failed add keeps the session.
///
/// `replaces_session` marks a session that follows an earlier one. Such a
/// session prunes the cache once, [`SESSION_REPLAY_GRACE_SECS`] after its
/// start: the daemon has repeated the services it still knows by then,
/// and the entries that stayed away are gone from the network.
fn browse_continuous_inner(
    own_full_id: &str,
    cache: &Arc<Mutex<DiscoveryCache>>,
    stop: &Mutex<bool>,
    replaces_session: bool,
    reported: &mut BrowseErrorLog,
) -> Result<(), TransportError> {
    let svc_type = service_type()?;

    let (tx, rx) = mpsc::sync_channel::<BrowseEvent>(CACHE_CAP);
    let own_full_clone = own_full_id.to_string();

    let mut browser = MdnsBrowser::new(svc_type);

    // The callback uses try_send so a burst above the channel capacity
    // drops events instead of blocking. The callback runs on the browse
    // thread and on the resolve worker threads of the zeroconf crate. A
    // blocking send would hold such a thread and prevent the stop-flag
    // check from running.
    browser.set_service_callback(Box::new(
        move |result: zeroconf::Result<zeroconf::BrowserEvent>,
              _context: Option<Arc<dyn std::any::Any + Send + Sync>>| {
            // A malformed record or the own device produces no event.
            if let Some(event) = to_session_event(result, &own_full_clone) {
                let _ = tx.try_send(event);
            }
        },
    ));

    let event_loop = browser
        .browse_services()
        .map_err(|e| TransportError::DaemonUnavailable {
            detail: daemon_detail(&e.to_string()),
        })?;

    // Poll the event loop until the stop flag fires or the session dies.
    let poll_duration = Duration::from_millis(100);
    let mut poll_error: Option<TransportError> = None;

    // The record of the replay. Only a replacement session builds it,
    // and the prune consumes it. A first session has no earlier state,
    // so it holds no record at all.
    let mut replay = replaces_session
        .then(|| SessionReplay::new(Duration::from_secs(SESSION_REPLAY_GRACE_SECS)));

    loop {
        if should_stop(stop) {
            return Ok(());
        }

        // Poll the Bonjour event loop for one step.
        if let Err(e) = event_loop.poll(poll_duration) {
            poll_error = Some(TransportError::BrowseFailed {
                detail: e.to_string(),
            });
            break;
        }

        // Drain all pending events from the channel.
        loop {
            match rx.try_recv() {
                Ok(event) => {
                    if let Some(e) = apply_session_event(event, cache, replay.as_mut(), reported) {
                        poll_error = Some(e);
                        break;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    poll_error = Some(TransportError::BrowseFailed {
                        detail: "browse callback channel closed".to_string(),
                    });
                    break;
                }
            }
        }

        if poll_error.is_some() {
            break;
        }

        // Evict the peers that this session did not repeat. The prune
        // consumes the record, so it runs one time. The session takes
        // the record only with the lock in hand: a failed lock must not
        // lose the record.
        if replay.as_ref().is_some_and(|r| r.due(Instant::now()))
            && let Ok(mut c) = cache.lock()
            && let Some(record) = replay.take()
        {
            record.prune(&mut c);
        }
    }

    match poll_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---- Register ---------------------------------------------------------------

/// Build a new DNS-SD service, set its TXT record, and call `register`.
fn build_and_register(
    service_type: &ServiceType,
    instance_name: &str,
    txt_pairs: &[(String, String)],
    port: u16,
) -> zeroconf::Result<(MdnsService, zeroconf::EventLoop)> {
    let mut service = MdnsService::new(service_type.clone(), port);
    service.set_name(instance_name);

    let mut txt = TxtRecord::new();
    for (key, value) in txt_pairs {
        txt.insert(key, value)?;
    }
    service.set_txt_record(txt);

    service.set_registered_callback(Box::new(
        |_result: zeroconf::Result<zeroconf::ServiceRegistration>,
         _context: Option<Arc<dyn std::any::Any + Send + Sync>>| {},
    ));

    let event_loop = service.register()?;
    Ok((service, event_loop))
}

/// Register a DNS-SD service with the system daemon.
///
/// Returns a `RegistrationHandle` and an optional error from the first
/// registration attempt. When the error is `Some`, the background thread
/// is still running and will keep retrying with backoff.
pub(super) fn register(
    device_id: &DeviceId,
    port: u16,
    target_capable: bool,
) -> Result<(RegistrationHandle, Option<TransportError>), TransportError> {
    let svc_type = service_type()?;

    let instance_name = advert::instance_name(device_id);
    let txt_pairs = advert::encode_txt(device_id, target_capable);

    let first_attempt = build_and_register(&svc_type, &instance_name, &txt_pairs, port);
    let first_cause = first_attempt.as_ref().err().map(ToString::to_string);
    let init_error = first_attempt
        .as_ref()
        .err()
        .map(|e| TransportError::DaemonUnavailable {
            detail: daemon_detail(&e.to_string()),
        });
    let first_success = first_attempt.ok();

    let stop = Arc::new(Mutex::new(false));
    let stop_clone = Arc::clone(&stop);

    let thread = std::thread::Builder::new()
        .name("lptr-dnssd-register".to_string())
        .spawn(move || {
            if let Some((service, event_loop)) = first_success {
                registration_loop(
                    service,
                    event_loop,
                    &stop_clone,
                    &svc_type,
                    &instance_name,
                    &txt_pairs,
                    port,
                );
            } else {
                let cause = first_cause.unwrap_or_default();
                retry_then_loop(
                    &cause,
                    &stop_clone,
                    &svc_type,
                    &instance_name,
                    &txt_pairs,
                    port,
                );
            }
        })
        .map_err(|e| TransportError::Io {
            context: "spawn registration thread".to_string(),
            source: e,
        })?;

    Ok((RegistrationHandle::from_thread(thread, stop), init_error))
}

/// Retry `build_and_register` with exponential backoff until it succeeds
/// or the stop flag is set, then enter the normal `registration_loop`.
///
/// Used when the first registration attempt fails at startup. `cause` is
/// the text of that failure. Each retry line comes before its wait and
/// names that wait, as on Linux.
fn retry_then_loop(
    cause: &str,
    stop: &Mutex<bool>,
    service_type: &ServiceType,
    instance_name: &str,
    txt_pairs: &[(String, String)],
    port: u16,
) {
    let mut retry_secs = REGISTRATION_RETRY_BASE_SECS;
    lptr_log::emit!(
        lptr_log::catalog::REGISTRATION_LOST,
        cause = cause,
        seconds = retry_secs
    );
    loop {
        if should_stop(stop) {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(retry_secs);
        if sleep_until_or_stop(deadline, stop) {
            return;
        }
        match build_and_register(service_type, instance_name, txt_pairs, port) {
            Ok((service, event_loop)) => {
                if should_stop(stop) {
                    return;
                }
                registration_loop(
                    service,
                    event_loop,
                    stop,
                    service_type,
                    instance_name,
                    txt_pairs,
                    port,
                );
                return;
            }
            Err(e) => {
                retry_secs = (retry_secs * 2).min(REGISTRATION_RETRY_MAX_SECS);
                lptr_log::emit!(
                    lptr_log::catalog::REGISTRATION_LOST,
                    cause = format_args!("rebuild failed: {e}"),
                    seconds = retry_secs
                );
            }
        }
    }
}

/// The supervised registration event loop. On poll failure, rebuild with
/// exponential backoff.
fn registration_loop(
    mut service: MdnsService,
    mut event_loop: zeroconf::EventLoop,
    stop: &Mutex<bool>,
    service_type: &ServiceType,
    instance_name: &str,
    txt_pairs: &[(String, String)],
    port: u16,
) {
    // Use a short poll timeout so the stop-flag check runs often. The
    // Bonjour event loop's poll calls select() with this timeout, then
    // DNSServiceProcessResult if data is ready. A shorter timeout means
    // the loop detects the stop flag within ~100 ms in the normal case.
    let poll_duration = Duration::from_millis(100);
    let mut retry_secs = REGISTRATION_RETRY_BASE_SECS;

    loop {
        if should_stop(stop) {
            break;
        }

        match event_loop.poll(poll_duration) {
            Ok(()) => {
                retry_secs = REGISTRATION_RETRY_BASE_SECS;
            }
            Err(e) => {
                lptr_log::emit!(
                    lptr_log::catalog::REGISTRATION_LOST,
                    cause = format_args!("poll failed: {e}"),
                    seconds = retry_secs
                );
                drop(event_loop);
                drop(service);

                loop {
                    let deadline = Instant::now() + Duration::from_secs(retry_secs);
                    if sleep_until_or_stop(deadline, stop) {
                        return;
                    }

                    match build_and_register(service_type, instance_name, txt_pairs, port) {
                        Ok((new_svc, new_el)) => {
                            // Check the stop flag before re-entering the
                            // poll loop. The build call registers with the
                            // daemon (create group, AddService, Commit)
                            // without checking the flag. Drop the new
                            // registration and exit when stop is set.
                            if should_stop(stop) {
                                drop(new_el);
                                drop(new_svc);
                                return;
                            }
                            service = new_svc;
                            event_loop = new_el;
                            retry_secs = REGISTRATION_RETRY_BASE_SECS;
                            break;
                        }
                        Err(rebuild_err) => {
                            retry_secs = (retry_secs * 2).min(REGISTRATION_RETRY_MAX_SECS);
                            lptr_log::emit!(
                                lptr_log::catalog::REGISTRATION_LOST,
                                cause = format_args!("rebuild failed: {rebuild_err}"),
                                seconds = retry_secs
                            );
                        }
                    }
                }
            }
        }
    }
    drop(event_loop);
    drop(service);
}
