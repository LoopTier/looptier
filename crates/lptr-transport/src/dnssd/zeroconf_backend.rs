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

/// Internal event type for the browse channel.
enum BrowseEvent {
    /// A peer appeared or updated its advertisement.
    Found(DiscoveredPoint, u32),
    /// A peer disappeared. The string is the instance name (short Device ID).
    /// The u32 is the interface index from the Bonjour callback.
    Removed(String, u32),
    /// The backend hit an error.
    #[allow(dead_code)]
    Error(TransportError),
}

/// Browse the local network for peers for the given duration.
///
/// Returns discovered points that are not the own device. Deduplicates by
/// Device ID across interfaces and address families. Malformed advertisements
/// are silently discarded.
pub(super) fn browse_once(
    own_id: &DeviceId,
    duration: Duration,
) -> Result<Vec<DiscoveredPoint>, TransportError> {
    let svc_type = service_type()?;

    let (tx, rx) = mpsc::sync_channel::<BrowseEvent>(CACHE_CAP);
    let own_full = own_id.full();

    let mut browser = MdnsBrowser::new(svc_type);

    let tx_clone = tx.clone();
    let own_full_clone = own_full.clone();
    browser.set_service_callback(Box::new(
        move |result: zeroconf::Result<zeroconf::BrowserEvent>,
              _context: Option<Arc<dyn std::any::Any + Send + Sync>>| {
            match result {
                Ok(zeroconf::BrowserEvent::Add(discovery)) => {
                    match parse_discovery(&discovery, &own_full_clone) {
                        Some(point) => {
                            let _ = tx_clone.send(BrowseEvent::Found(point, 0));
                        }
                        None => {
                            // Malformed or own device: silently discard.
                        }
                    }
                }
                Ok(zeroconf::BrowserEvent::Remove(removal)) => {
                    let short_id = removal.name().to_string();
                    let iface = *removal.interface_index();
                    let _ = tx_clone.send(BrowseEvent::Removed(short_id, iface));
                }
                Err(e) => {
                    let _ = tx_clone.send(BrowseEvent::Error(TransportError::BrowseFailed {
                        detail: e.to_string(),
                    }));
                }
            }
        },
    ));

    let event_loop = browser
        .browse_services()
        .map_err(|e| TransportError::DaemonUnavailable {
            detail: daemon_detail(&e.to_string()),
        })?;

    // Run the event loop on a dedicated thread.
    let poll_duration = Duration::from_millis(100);
    let browse_thread = std::thread::spawn(move || {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if let Err(e) = event_loop.poll(poll_duration) {
                let _ = tx.send(BrowseEvent::Error(TransportError::BrowseFailed {
                    detail: e.to_string(),
                }));
                break;
            }
        }
    });

    // Collect results from the channel until the thread finishes.
    //
    // The channel is a sync_channel(256). The browse thread's send()
    // blocks when the channel is full. If the main thread stops receiving
    // and then join()s, the browse thread cannot finish — deadlock.
    // Alternate between receiving events and checking whether the thread
    // has finished to prevent that.
    let mut cache = DiscoveryCache::new();
    let deadline = Instant::now() + duration + Duration::from_millis(500);

    let drain_event = |cache: &mut DiscoveryCache, event: BrowseEvent| match event {
        BrowseEvent::Found(point, _iface) => {
            cache.insert(point);
        }
        BrowseEvent::Removed(short_id, _iface) => {
            // The one-shot browse does not use tuple counting; the
            // cache lives only for the browse window.
            cache.remove_by_short_id(&short_id);
        }
        BrowseEvent::Error(_) => {}
    };

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(5));

        if remaining.is_zero() && browse_thread.is_finished() {
            break;
        }

        match rx.recv_timeout(step) {
            Ok(event) => drain_event(&mut cache, event),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Past the deadline and the thread is done: stop.
                // Past the deadline but the thread is still running: keep
                // draining so the thread can make progress on send().
                if remaining.is_zero() && browse_thread.is_finished() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let _ = browse_thread.join();

    // Final drain for events that arrived between the last recv and the
    // join completion.
    while let Ok(event) = rx.try_recv() {
        drain_event(&mut cache, event);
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

/// The supervised browse loop. Runs one browse session at a time. On
/// failure it clears the cache and retries with exponential backoff
/// up to 5 minutes. Resets the backoff after a session that outlived
/// the previous backoff interval.
fn browse_continuous_loop(
    own_full_id: &str,
    cache: &Arc<Mutex<DiscoveryCache>>,
    stop: &Mutex<bool>,
) {
    let mut retry_secs = REGISTRATION_RETRY_BASE_SECS;
    let max_retry_secs: u64 = 300;

    loop {
        if should_stop(stop) {
            return;
        }

        let session_start = Instant::now();
        let result = browse_continuous_inner(own_full_id, cache, stop);

        if should_stop(stop) {
            return;
        }

        if let Err(ref e) = result {
            eprintln!("background browse: {e}; retry in {retry_secs}s");
        }

        // Clear the cache on disconnect so stale entries do not persist.
        if let Ok(mut c) = cache.lock() {
            *c = DiscoveryCache::new();
        }

        // Reset backoff when the session ran longer than the backoff
        // interval (the daemon was healthy for a while).
        if session_start.elapsed() > Duration::from_secs(retry_secs) {
            retry_secs = REGISTRATION_RETRY_BASE_SECS;
        }

        // Backoff.
        let deadline = Instant::now() + Duration::from_secs(retry_secs);
        if sleep_until_or_stop(deadline, stop) {
            return;
        }
        retry_secs = (retry_secs * 2).min(max_retry_secs);
    }
}

/// One browse session. Returns when the Bonjour event loop reports an
/// error or the stop flag is set.
fn browse_continuous_inner(
    own_full_id: &str,
    cache: &Arc<Mutex<DiscoveryCache>>,
    stop: &Mutex<bool>,
) -> Result<(), TransportError> {
    let svc_type = service_type()?;

    let (tx, rx) = mpsc::sync_channel::<BrowseEvent>(CACHE_CAP);
    let own_full_clone = own_full_id.to_string();

    let mut browser = MdnsBrowser::new(svc_type);

    let tx_clone = tx.clone();
    // The callback uses try_send so a burst above the channel capacity
    // drops events instead of blocking the browse thread. A blocking
    // send would wedge the thread inside the channel mutex and prevent
    // the stop-flag check from running.
    browser.set_service_callback(Box::new(
        move |result: zeroconf::Result<zeroconf::BrowserEvent>,
              _context: Option<Arc<dyn std::any::Any + Send + Sync>>| {
            match result {
                Ok(zeroconf::BrowserEvent::Add(discovery)) => {
                    if let Some(point) = parse_discovery(&discovery, &own_full_clone) {
                        // Bonjour does not expose a per-add interface
                        // index through ServiceDiscovery. Use the
                        // resolve callback's interface_index (already
                        // part of the resolved address family).
                        let _ = tx_clone.try_send(BrowseEvent::Found(point, 0));
                    }
                }
                Ok(zeroconf::BrowserEvent::Remove(removal)) => {
                    let short_id = removal.name().to_string();
                    let iface = *removal.interface_index();
                    let _ = tx_clone.try_send(BrowseEvent::Removed(short_id, iface));
                }
                Err(e) => {
                    let _ = tx_clone.try_send(BrowseEvent::Error(TransportError::BrowseFailed {
                        detail: e.to_string(),
                    }));
                }
            }
        },
    ));

    let event_loop = browser
        .browse_services()
        .map_err(|e| TransportError::DaemonUnavailable {
            detail: daemon_detail(&e.to_string()),
        })?;

    // Poll the event loop until the stop flag fires or an error occurs.
    let poll_duration = Duration::from_millis(100);
    let mut poll_error: Option<TransportError> = None;

    // Drop the sender clone so the channel closes when the callback
    // sender drops (which happens when `browser` drops).
    drop(tx);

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
                Ok(BrowseEvent::Found(point, iface)) => {
                    if let Ok(mut c) = cache.lock() {
                        // Bonjour reports one address family per
                        // resolve; use protocol = 0 as a single slot
                        // per interface.
                        let short = point.device_id.short();
                        super::apply_browse_event(
                            &mut c,
                            super::BrowseEventKind::Add,
                            &short,
                            iface as i32,
                            0,
                            Some(point),
                        );
                    }
                }
                Ok(BrowseEvent::Removed(short_id, iface)) => {
                    if let Ok(mut c) = cache.lock() {
                        super::apply_browse_event(
                            &mut c,
                            super::BrowseEventKind::Remove,
                            &short_id,
                            iface as i32,
                            0,
                            None,
                        );
                    }
                }
                Ok(BrowseEvent::Error(e)) => {
                    poll_error = Some(e);
                    break;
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
                retry_then_loop(&stop_clone, &svc_type, &instance_name, &txt_pairs, port);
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
/// Used when the first registration attempt fails at startup.
fn retry_then_loop(
    stop: &Mutex<bool>,
    service_type: &ServiceType,
    instance_name: &str,
    txt_pairs: &[(String, String)],
    port: u16,
) {
    let mut retry_secs = REGISTRATION_RETRY_BASE_SECS;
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
                eprintln!("DNS-SD registration rebuild failed: {e}; retrying in {retry_secs}s");
                retry_secs = (retry_secs * 2).min(REGISTRATION_RETRY_MAX_SECS);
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
                eprintln!("DNS-SD registration poll failed: {e}; retrying in {retry_secs}s");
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
                            eprintln!(
                                "DNS-SD registration rebuild failed: {rebuild_err}; \
                                 retrying in {retry_secs}s"
                            );
                            retry_secs = (retry_secs * 2).min(REGISTRATION_RETRY_MAX_SECS);
                        }
                    }
                }
            }
        }
    }
    drop(event_loop);
    drop(service);
}
