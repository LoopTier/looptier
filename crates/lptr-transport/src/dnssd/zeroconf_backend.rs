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

// ---- Browse -----------------------------------------------------------------

/// Internal event type for the browse channel.
enum BrowseEvent {
    /// A peer appeared or updated its advertisement.
    Found(DiscoveredPoint),
    /// A peer disappeared. The string is the instance name (short Device ID).
    Removed(String),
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
                            let _ = tx_clone.send(BrowseEvent::Found(point));
                        }
                        None => {
                            // Malformed or own device: silently discard.
                        }
                    }
                }
                Ok(zeroconf::BrowserEvent::Remove(removal)) => {
                    let short_id = removal.name().to_string();
                    let _ = tx_clone.send(BrowseEvent::Removed(short_id));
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
            detail: e.to_string(),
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
    let mut cache = DiscoveryCache::new();
    let deadline = Instant::now() + duration + Duration::from_millis(500);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(BrowseEvent::Found(point)) => {
                cache.insert(point);
            }
            Ok(BrowseEvent::Removed(short_id)) => {
                cache.remove_by_short_id(&short_id);
            }
            Ok(BrowseEvent::Error(_)) => {
                // Logged at the source; continue collecting.
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let _ = browse_thread.join();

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
pub(super) fn register(
    device_id: &DeviceId,
    port: u16,
    target_capable: bool,
) -> Result<RegistrationHandle, TransportError> {
    let svc_type = service_type()?;

    let instance_name = advert::instance_name(device_id);
    let txt_pairs = advert::encode_txt(device_id, target_capable);

    let (service, event_loop) = build_and_register(&svc_type, &instance_name, &txt_pairs, port)
        .map_err(|e| TransportError::DaemonUnavailable {
            detail: e.to_string(),
        })?;

    let stop = Arc::new(Mutex::new(false));
    let stop_clone = Arc::clone(&stop);

    let thread = std::thread::Builder::new()
        .name("lptr-dnssd-register".to_string())
        .spawn(move || {
            registration_loop(
                service,
                event_loop,
                &stop_clone,
                &svc_type,
                &instance_name,
                &txt_pairs,
                port,
            );
        })
        .map_err(|e| TransportError::Io {
            context: "spawn registration thread".to_string(),
            source: e,
        })?;

    Ok(RegistrationHandle::from_thread(thread, stop))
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
    let poll_duration = Duration::from_millis(250);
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
