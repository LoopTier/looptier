//! Bonjour implementation for cross-platform browser

use super::service_ref::{
    BrowseServicesParams, GetAddressInfoParams, ManagedDNSServiceRef, ServiceResolveParams,
};
use super::txt_record_ref::ManagedTXTRecordRef;
use super::{bonjour_util, constants};
use crate::error::Error;
use crate::ffi::{AsRaw, FromRaw, c_str};
use crate::prelude::*;
use crate::{
    BrowserEvent, ServiceBrowserCallback, ServiceDiscovery, ServiceFailure, ServiceRemoval,
};
use crate::{EventLoop, NetworkInterface, Result, ServiceType, TxtRecord};
#[cfg(target_vendor = "pc")]
use bonjour_sys::sockaddr_in;
use bonjour_sys::{DNSServiceErrorType, DNSServiceFlags, DNSServiceRef};
use libc::{c_char, c_uchar, c_void};
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
use libc::{sockaddr, sockaddr_in};
use std::any::Any;
use std::ffi::{CStr, CString};
use std::fmt::{self, Formatter};
use std::net::IpAddr;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The maximum number of resolve workers that run at the same time.
///
/// Each worker holds one connection to the daemon and lives at most ten
/// seconds (two bounded five-second waits). The cap protects the daemon
/// and the process against a flood of advertisements. Above the cap the
/// browser reports an error for the add instead of starting a worker.
const MAX_RESOLVES_IN_FLIGHT: usize = 32;

/// The stack size of one resolve worker thread, in bytes.
///
/// The worker calls two C functions and builds one small struct. A small
/// stack keeps the cost of a burst of workers low.
const RESOLVE_STACK_BYTES: usize = 256 * 1024;

/// The number of resolve workers that run now.
static RESOLVES_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// The state of one resolve worker that the browse thread can reach.
///
/// The browse thread cancels a worker when the daemon withdraws the
/// service that the worker resolves. A cancelled worker delivers no
/// event.
struct ResolveTicket {
    /// The instance name of the browse add.
    name: String,
    /// The interface index of the browse add.
    interface_index: u32,
    /// True after a removal event for the same name and interface.
    ///
    /// The mutex also orders the cancel against the delivery of an
    /// event: the worker holds it while it delivers. A cancel therefore
    /// either wins the lock, and the worker drops its event, or waits
    /// for the delivery, and its `Remove` event follows.
    cancelled: Mutex<bool>,
}

impl ResolveTicket {
    /// Deliver one event of this worker, unless a removal cancelled it.
    ///
    /// The worker holds the cancel lock while `deliver` runs. A removal
    /// event that runs at the same time either wins the lock, and this
    /// worker drops its event, or waits for the delivery, and its
    /// `Remove` follows this event. Without the lock a cancel could pass
    /// between the check and the delivery, and the late event would put
    /// a departed service back in the cache of the consumer.
    ///
    /// Every event of a resolve worker goes through this method: the
    /// `Add` of a resolved service and the `AddFailed` of a failed
    /// chain.
    ///
    /// # Invariant
    ///
    /// `deliver` runs while this thread holds the ticket mutex. It must
    /// build one event and hand it to the consumer callback, and no
    /// more. It must not block. It must not re-enter the cancel path or
    /// the slot registry of the same browser, because
    /// `cancel_resolves` takes the registry lock and then this mutex.
    fn deliver_unless_cancelled(&self, deliver: impl FnOnce()) {
        // A poisoned lock cannot happen: no code panics while it holds
        // this mutex. Treat it as a cancel, which drops one event and
        // never invents a peer.
        let Ok(cancelled) = self.cancelled.lock() else {
            return;
        };
        if *cancelled {
            return;
        }
        deliver();
    }
}

/// The resolve workers of one browser that run now.
///
/// The registry is bounded by [`MAX_RESOLVES_IN_FLIGHT`], because a
/// worker enters it only with a slot of the resolve budget.
type ResolveRegistry = Mutex<Vec<Arc<ResolveTicket>>>;

/// One slot in the resolve worker budget and one entry in the registry
/// of the browser.
///
/// [`ResolveSlot::acquire`] takes a slot and registers the worker. The
/// `Drop` implementation gives the slot back and removes the entry when
/// the worker ends.
struct ResolveSlot {
    registry: Arc<ResolveRegistry>,
    ticket: Arc<ResolveTicket>,
}

impl ResolveSlot {
    /// Take one slot for the browse add of `name` on `interface_index`.
    ///
    /// Returns `None` when all slots are in use.
    fn acquire(registry: &Arc<ResolveRegistry>, name: &str, interface_index: u32) -> Option<Self> {
        let mut current = RESOLVES_IN_FLIGHT.load(Ordering::Acquire);
        loop {
            if current >= MAX_RESOLVES_IN_FLIGHT {
                return None;
            }
            match RESOLVES_IN_FLIGHT.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }

        let ticket = Arc::new(ResolveTicket {
            name: name.to_string(),
            interface_index,
            cancelled: Mutex::new(false),
        });

        let Ok(mut list) = registry.lock() else {
            RESOLVES_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
            return None;
        };
        list.push(Arc::clone(&ticket));
        drop(list);

        Some(Self {
            registry: Arc::clone(registry),
            ticket,
        })
    }

    /// Return the ticket of this worker.
    fn ticket(&self) -> Arc<ResolveTicket> {
        Arc::clone(&self.ticket)
    }
}

impl Drop for ResolveSlot {
    fn drop(&mut self) {
        if let Ok(mut list) = self.registry.lock() {
            list.retain(|t| !Arc::ptr_eq(t, &self.ticket));
        }
        RESOLVES_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
pub struct BonjourMdnsBrowser {
    service: Arc<Mutex<ManagedDNSServiceRef>>,
    kind: CString,
    interface_index: u32,
    context: Box<BonjourBrowserContext>,
}

unsafe impl Send for BonjourMdnsBrowser {}
unsafe impl Sync for BonjourMdnsBrowser {}

impl TMdnsBrowser for BonjourMdnsBrowser {
    fn new(service_type: ServiceType) -> Self {
        Self {
            service: Arc::default(),
            kind: bonjour_util::format_regtype(&service_type),
            interface_index: constants::BONJOUR_IF_UNSPEC,
            context: Box::default(),
        }
    }

    fn set_network_interface(&mut self, interface: NetworkInterface) {
        self.interface_index = bonjour_util::interface_index(interface);
    }

    fn network_interface(&self) -> NetworkInterface {
        bonjour_util::interface_from_index(self.interface_index)
    }

    fn set_service_callback(&mut self, service_discovered_callback: Box<ServiceBrowserCallback>) {
        // Hold the callback behind an `Arc`. A resolve worker keeps its own
        // clone, so it can deliver a result after the browser is dropped.
        self.context.service_discovered_callback = Some(Arc::from(service_discovered_callback));
    }

    fn set_context(&mut self, context: Box<dyn Any + Send + Sync>) {
        self.context.user_context = Some(Arc::from(context));
    }

    fn context(&self) -> Option<&(dyn Any + Send + Sync)> {
        self.context.user_context.as_ref().map(|c| c.as_ref())
    }

    fn browse_services(&mut self) -> Result<EventLoop> {
        debug!("Browsing services: {:?}", self);

        let mut service_lock = self
            .service
            .lock()
            .expect("should have been able to obtain lock on service ref");

        let browse_params = BrowseServicesParams::builder()
            .flags(0)
            .interface_index(self.interface_index)
            .regtype(self.kind.as_ptr())
            .domain(ptr::null_mut())
            .callback(Some(browse_callback))
            .context(self.context.as_raw())
            .build()?;

        unsafe { service_lock.browse_services(browse_params)? };

        Ok(EventLoop::new(self.service.clone()))
    }
}

/// The context of the browse callback.
///
/// The context holds only the shared callback and the user context. The
/// state of one resolve lives in a [`BonjourResolveContext`] on the worker
/// thread that runs the resolve.
#[derive(Default, FromRaw, AsRaw)]
struct BonjourBrowserContext {
    service_discovered_callback: Option<Arc<ServiceBrowserCallback>>,
    user_context: Option<Arc<dyn Any + Send + Sync>>,
    /// The resolve workers of this browser that run now.
    resolves: Arc<ResolveRegistry>,
}

impl BonjourBrowserContext {
    fn invoke_callback(&self, result: Result<BrowserEvent>) {
        if let Some(f) = &self.service_discovered_callback {
            f(result, self.user_context.clone());
        } else {
            warn!("attempted to invoke callback but none was set");
        }
    }

    /// Report a browse add that produced no service.
    fn invoke_add_failed(&self, name: &str, interface_index: u32, detail: String) {
        self.invoke_callback(Ok(add_failed(name, interface_index, detail)));
    }

    /// Cancel every resolve worker that runs for this name and interface.
    ///
    /// The daemon withdrew the service, so a later `Add` from such a
    /// worker would put a departed service back in the consumer's cache.
    fn cancel_resolves(&self, name: &str, interface_index: u32) {
        let Ok(list) = self.resolves.lock() else {
            return;
        };
        for ticket in list
            .iter()
            .filter(|t| t.name == name && t.interface_index == interface_index)
        {
            if let Ok(mut cancelled) = ticket.cancelled.lock() {
                *cancelled = true;
            }
        }
    }
}

impl fmt::Debug for BonjourBrowserContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BonjourBrowserContext")
            .field("has_callback", &self.service_discovered_callback.is_some())
            .finish()
    }
}

unsafe impl Send for BonjourBrowserContext {}
unsafe impl Sync for BonjourBrowserContext {}

/// The context of one resolve chain.
///
/// One browse add starts one resolve chain on one worker thread. The
/// context lives on that thread, so two resolves never share state.
#[derive(FromRaw, AsRaw)]
struct BonjourResolveContext {
    service_discovered_callback: Option<Arc<ServiceBrowserCallback>>,
    user_context: Option<Arc<dyn Any + Send + Sync>>,
    /// The instance name, the kind, and the domain of the browse add.
    name: String,
    kind: String,
    domain: String,
    /// The interface index that reported the browse add. The removal event
    /// of the same service carries the same index.
    interface_index: u32,
    resolved_port: u16,
    resolved_txt: Option<TxtRecord>,
    /// True after the chain delivered its `Add` event. The address lookup
    /// can call back more than once; only the first answer counts.
    dispatched: bool,
    /// The ticket of this worker. The browse thread cancels the ticket
    /// when the daemon withdraws the service.
    ticket: Arc<ResolveTicket>,
}

impl BonjourResolveContext {
    fn invoke_callback(&self, result: Result<BrowserEvent>) {
        if let Some(f) = &self.service_discovered_callback {
            f(result, self.user_context.clone());
        } else {
            warn!("attempted to invoke callback but none was set");
        }
    }

    /// Report a failure of this resolve chain.
    ///
    /// The event carries the instance name and the interface index of the
    /// add, so a consumer holds the service in its cache and reports the
    /// failure once per service.
    ///
    /// A cancelled chain reports nothing: the daemon withdrew the service,
    /// so the failure says nothing new.
    ///
    /// The delivery runs under the ticket lock, exactly like the `Add`
    /// path. [`ResolveTicket::deliver_unless_cancelled`] holds the
    /// order against a removal that runs at the same time.
    fn invoke_error(&self, detail: &Error) {
        // Build the event before the lock. The delivery under the lock
        // must stay short.
        let event = add_failed(&self.name, self.interface_index, detail.to_string());
        self.ticket
            .deliver_unless_cancelled(|| self.invoke_callback(Ok(event)));
    }
}

// SAFETY: the context moves from the browse callback to one worker thread,
// and only that thread reads it afterwards. Every field is `Send` at that
// moment: `resolved_txt` is `None` until the worker fills it, and the
// `TxtRecord` it then holds never leaves that thread. The context needs no
// `Sync` impl, because no two threads ever share a reference to it.
unsafe impl Send for BonjourResolveContext {}

/// Build the event of a browse add that produced no service.
///
/// The event carries the instance name and the interface index of the
/// add. A consumer separates it from a session failure, which arrives as
/// an `Err`.
fn add_failed(name: &str, interface_index: u32, detail: String) -> BrowserEvent {
    BrowserEvent::AddFailed(
        ServiceFailure::builder()
            .name(name.to_string())
            .interface_index(interface_index)
            .detail(detail)
            .build()
            .expect("could not build ServiceFailure"),
    )
}

unsafe extern "system" fn browse_callback(
    _sd_ref: DNSServiceRef,
    flags: DNSServiceFlags,
    interface_index: u32,
    error: DNSServiceErrorType,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    context: *mut c_void,
) {
    let ctx = unsafe { BonjourBrowserContext::from_raw(context) };

    if error != 0 {
        ctx.invoke_callback(Err(format!(
            "browse_callback() reported error (code: {})",
            error
        )
        .into()));
        return;
    }

    if flags & bonjour_sys::kDNSServiceFlagsAdd != 0 {
        unsafe { handle_browse_add(ctx, name, regtype, domain, interface_index) };
    } else {
        unsafe { handle_browse_remove(ctx, name, regtype, domain, interface_index) };
    }
}

/// Start the resolve of one browse add on a worker thread.
///
/// The resolve chain calls `DNSServiceResolve` and then
/// `DNSServiceGetAddrInfo`. Each call waits up to five seconds for the
/// daemon. A service that vanished between the add and the resolve (a
/// ghost) uses the whole wait. Upstream runs the chain inside the browse
/// callback, so one ghost stalls the browse event loop for up to ten
/// seconds and blocks every other add behind it. This function copies the
/// browse data and hands the chain to a worker thread instead. The browse
/// event loop returns at once, and one failed add never blocks another.
///
/// A failure of the start reports an `AddFailed` event for this add. The
/// browse session stays alive.
unsafe fn handle_browse_add(
    ctx: &BonjourBrowserContext,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    interface_index: u32,
) {
    // The daemon owns these strings for the length of this callback only.
    // Copy them for the worker thread. Keep the C form for the resolve
    // call and the Rust form for the event.
    assert_not_null!(name);
    assert_not_null!(regtype);
    assert_not_null!(domain);
    let name_c = unsafe { CStr::from_ptr(name) }.to_owned();
    let regtype_c = unsafe { CStr::from_ptr(regtype) }.to_owned();
    let domain_c = unsafe { CStr::from_ptr(domain) }.to_owned();
    let name_s = name_c.to_string_lossy().into_owned();
    let kind_s = regtype_c.to_string_lossy().into_owned();
    let domain_s = domain_c.to_string_lossy().into_owned();

    // Take the slot on the browse thread, before the worker starts. A
    // removal event that follows this add therefore always finds the
    // ticket of the worker and cancels it.
    let Some(slot) = ResolveSlot::acquire(&ctx.resolves, &name_s, interface_index) else {
        ctx.invoke_add_failed(
            &name_s,
            interface_index,
            format!("resolve skipped: {MAX_RESOLVES_IN_FLIGHT} resolves in flight"),
        );
        return;
    };

    let mut resolve_ctx = Box::new(BonjourResolveContext {
        service_discovered_callback: ctx.service_discovered_callback.clone(),
        user_context: ctx.user_context.clone(),
        name: name_s.clone(),
        kind: kind_s,
        domain: domain_s,
        interface_index,
        resolved_port: 0,
        resolved_txt: None,
        dispatched: false,
        ticket: slot.ticket(),
    });

    let spawned = std::thread::Builder::new()
        .name("zeroconf-resolve".to_string())
        .stack_size(RESOLVE_STACK_BYTES)
        .spawn(move || {
            // Hold the slot until the chain ends.
            let _slot = slot;
            let result = unsafe { run_resolve(&mut resolve_ctx, &name_c, &regtype_c, &domain_c) };
            if let Err(e) = result {
                resolve_ctx.invoke_error(&e);
            }
        });

    if let Err(e) = spawned {
        ctx.invoke_add_failed(
            &name_s,
            interface_index,
            format!("could not spawn resolve thread: {e}"),
        );
    }
}

/// Run the resolve chain of one browse add on the current thread.
///
/// # Safety
/// The context must stay at the same address until this function returns.
/// The C callbacks read it through a raw pointer.
unsafe fn run_resolve(
    ctx: &mut BonjourResolveContext,
    name: &CStr,
    regtype: &CStr,
    domain: &CStr,
) -> Result<()> {
    let interface_index = ctx.interface_index;

    // Flags: 0 lets the daemon use cached data first and fall back to a
    // multicast query only when needed. The upstream kDNSServiceFlagsForceMulticast
    // forced a fresh multicast query for every resolve, which stalls
    // DNSServiceProcessResult for seconds on interfaces where the peer
    // does not respond quickly (e.g. loopback, inactive Wi-Fi).
    unsafe {
        ManagedDNSServiceRef::default().resolve_service(
            ServiceResolveParams::builder()
                .flags(0)
                .interface_index(interface_index)
                .name(name.as_ptr())
                .regtype(regtype.as_ptr())
                .domain(domain.as_ptr())
                .callback(Some(resolve_callback))
                .context(ctx.as_raw())
                .build()?,
        )
    }
}

unsafe fn handle_browse_remove(
    ctx: &mut BonjourBrowserContext,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    interface_index: u32,
) {
    let name = unsafe { c_str::raw_to_str(name) };
    let regtype = unsafe { c_str::raw_to_str(regtype) };
    let domain = unsafe { c_str::raw_to_str(domain) };

    // Remove the "." suffix to be consistent with the Avahi implementation.
    let regtype_s = regtype.strip_suffix('.').unwrap_or(&domain).to_string();
    let domain_s = domain.strip_suffix('.').unwrap_or(&domain).to_string();

    // Stop the resolve of this service first. A worker that still runs
    // would otherwise deliver its `Add` after this `Remove`, and the
    // consumer would hold a service that left the network.
    ctx.cancel_resolves(&name, interface_index);

    ctx.invoke_callback(Ok(BrowserEvent::Remove(
        ServiceRemoval::builder()
            .name(name.to_string())
            .kind(regtype_s)
            .domain(domain_s)
            .interface_index(interface_index)
            .build()
            .expect("could not build ServiceRemoval"),
    )));
}

unsafe extern "system" fn resolve_callback(
    _sd_ref: DNSServiceRef,
    _flags: DNSServiceFlags,
    interface_index: u32,
    error: DNSServiceErrorType,
    _fullname: *const c_char,
    host_target: *const c_char,
    port: u16,
    txt_len: u16,
    txt_record: *const c_uchar,
    context: *mut c_void,
) {
    let ctx = unsafe { BonjourResolveContext::from_raw(context) };

    let result = unsafe {
        handle_resolve(
            ctx,
            error,
            port,
            interface_index,
            host_target,
            txt_len,
            txt_record,
        )
    };

    if let Err(e) = result {
        ctx.invoke_error(&e);
    }
}

unsafe fn handle_resolve(
    ctx: &mut BonjourResolveContext,
    error: DNSServiceErrorType,
    port: u16,
    interface_index: u32,
    host_target: *const c_char,
    txt_len: u16,
    txt_record: *const c_uchar,
) -> Result<()> {
    if error != 0 {
        return Err(format!("error reported by resolve_callback: (code: {})", error).into());
    }

    ctx.resolved_port = port;

    ctx.resolved_txt = if txt_len > 1 {
        Some(TxtRecord::from(unsafe {
            ManagedTXTRecordRef::clone_raw(txt_record, txt_len)?
        }))
    } else {
        None
    };

    // Same rationale as the resolve flags above: allow cached data.
    unsafe {
        ManagedDNSServiceRef::default().get_address_info(
            GetAddressInfoParams::builder()
                .flags(0)
                .interface_index(interface_index)
                .protocol(bonjour_sys::kDNSServiceProtocol_IPv4)
                .hostname(host_target)
                .callback(Some(get_address_info_callback))
                .context(ctx.as_raw())
                .build()?,
        )
    }
}

unsafe extern "system" fn get_address_info_callback(
    _sd_ref: DNSServiceRef,
    _flags: DNSServiceFlags,
    _interface_index: u32,
    error: DNSServiceErrorType,
    hostname: *const c_char,
    address: *const bonjour_sys::sockaddr,
    _ttl: u32,
    context: *mut c_void,
) {
    let ctx = unsafe { BonjourResolveContext::from_raw(context) };
    if let Err(e) = unsafe { handle_get_address_info(ctx, error, address, hostname) } {
        ctx.invoke_error(&e);
    }
}

unsafe fn handle_get_address_info(
    ctx: &mut BonjourResolveContext,
    error: DNSServiceErrorType,
    address: *const bonjour_sys::sockaddr,
    hostname: *const c_char,
) -> Result<()> {
    // This callback runs once per address family (IPv4, IPv6). When the
    // chain already delivered its event, this entry is done.
    if ctx.dispatched {
        return Ok(());
    }

    if error != 0 {
        return Err(format!(
            "get_address_info_callback() reported error (code: {})",
            error
        )
        .into());
    }

    // Check the address family before casting to sockaddr_in. An IPv6
    // sockaddr_in6 cast to sockaddr_in reads sin6_flowinfo as sin_addr,
    // which produces 0.0.0.0. Skip non-IPv4 answers WITHOUT marking the
    // chain as dispatched, so the later IPv4 callback can still produce a
    // correct result.
    assert_not_null!(address);
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    {
        // BSD sockaddr: sa_len (u8) then sa_family (u8).
        let family = unsafe { (*(address as *const sockaddr)).sa_family };
        if family as i32 != libc::AF_INET {
            return Ok(());
        }
    }
    #[cfg(target_vendor = "pc")]
    {
        // Windows sockaddr_in: sin_family at offset 0 shares the same
        // position as sa_family in sockaddr / sockaddr_in6.
        let family = unsafe { (*(address as *const sockaddr_in)).sin_family };
        if family != 2 {
            return Ok(());
        }
    }

    // on macOS the bytes are swapped for the port
    let port: u16 = ctx.resolved_port.to_be();

    // on macOS the bytes are swapped for the ip
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    let ip = {
        let address = address as *const sockaddr_in;
        let s_addr = unsafe { (*address).sin_addr.s_addr.to_le_bytes() };
        IpAddr::from(s_addr).to_string()
    };

    #[cfg(target_vendor = "pc")]
    let ip = {
        let address = address as *const sockaddr_in;
        let s_un = unsafe { (*address).sin_addr.S_un.S_un_b };
        let s_addr = [s_un.s_b1, s_un.s_b2, s_un.s_b3, s_un.s_b4];
        IpAddr::from(s_addr).to_string()
    };

    let hostname = unsafe { c_str::copy_raw(hostname) };

    let domain = bonjour_util::normalize_domain(&ctx.domain);
    let kind = bonjour_util::normalize_domain(&ctx.kind);

    let result = ServiceDiscovery::builder()
        .name(ctx.name.clone())
        .service_type(bonjour_util::parse_regtype(&kind)?)
        .domain(domain)
        .host_name(hostname)
        .address(ip)
        .port(port)
        .txt(ctx.resolved_txt.take())
        .interface_index(ctx.interface_index)
        .build()
        .expect("could not build ServiceResolution");

    // Deliver under the ticket lock. A removal event that runs now
    // either wins the lock, and this chain drops its event, or it waits
    // for the delivery, and its `Remove` follows this `Add`. Without the
    // lock the `Add` could pass the check and reach the consumer after
    // the `Remove`, which would put a departed service back in the
    // cache.
    //
    // The closure runs with the ticket mutex held. It must keep the
    // invariant of `ResolveTicket::deliver_unless_cancelled`: build one
    // event, hand it to the consumer callback, and nothing more. It must
    // not block, and it must not re-enter the cancel path or the slot
    // registry of the same browser.
    //
    // The chain counts as dispatched in every case. A cancelled chain
    // must not try the next address family either.
    let ticket = Arc::clone(&ctx.ticket);
    ctx.dispatched = true;
    ticket.deliver_unless_cancelled(|| ctx.invoke_callback(Ok(BrowserEvent::Add(result))));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Serializes every test that takes a slot of the resolve budget.
    ///
    /// [`RESOLVES_IN_FLIGHT`] is process-wide. Two such tests in
    /// parallel share the 32 slots, so the test that fills the budget
    /// would refuse the worker of the other test.
    static BUDGET: Mutex<()> = Mutex::new(());

    /// Take the budget lock.
    ///
    /// A failed assertion in an earlier test poisons the lock. The guard
    /// stays valid, so recover it instead of failing every later test.
    fn budget_lock() -> std::sync::MutexGuard<'static, ()> {
        BUDGET.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Report whether the ticket delivers one event now.
    fn delivers(ticket: &ResolveTicket) -> bool {
        let delivered = Cell::new(false);
        ticket.deliver_unless_cancelled(|| delivered.set(true));
        delivered.get()
    }

    /// A removal cancels only the resolve worker of the same name and
    /// interface. A worker leaves the registry when its slot drops, and
    /// the resolve budget bounds the registry.
    ///
    /// The two parts share the process-wide resolve budget, so they run
    /// in one test.
    ///
    /// Falsification: make `cancel_resolves` ignore the interface index.
    /// The assertion "must not cancel another interface" then goes red.
    /// `handle_browse_remove` reaches `cancel_resolves` through the C
    /// callback of the daemon, so only a live browse covers that call.
    #[test]
    fn removal_cancels_the_matching_resolve() {
        let _budget = budget_lock();
        let ctx = BonjourBrowserContext::default();

        let slot = ResolveSlot::acquire(&ctx.resolves, "peer-a", 3).expect("a slot must be free");
        let other = ResolveSlot::acquire(&ctx.resolves, "peer-b", 3).expect("a slot must be free");
        let other_interface =
            ResolveSlot::acquire(&ctx.resolves, "peer-a", 7).expect("a slot must be free");

        assert!(delivers(&slot.ticket()), "a new worker delivers its event");

        ctx.cancel_resolves("peer-a", 3);

        assert!(
            !delivers(&slot.ticket()),
            "the removal must cancel the worker of the same name and interface"
        );
        assert!(
            delivers(&other.ticket()),
            "the removal must not cancel another name"
        );
        assert!(
            delivers(&other_interface.ticket()),
            "the removal must not cancel another interface"
        );

        assert_eq!(
            ctx.resolves.lock().expect("lock").len(),
            3,
            "every running worker must be in the registry"
        );
        drop(slot);
        drop(other);
        drop(other_interface);
        assert_eq!(
            ctx.resolves.lock().expect("lock").len(),
            0,
            "a worker must leave the registry when it ends"
        );

        // The resolve budget bounds the registry. Above the cap the
        // browser takes no slot and reports a failed add instead.
        let mut slots = Vec::new();
        for i in 0..MAX_RESOLVES_IN_FLIGHT {
            slots.push(
                ResolveSlot::acquire(&ctx.resolves, &format!("peer-{i}"), 1)
                    .expect("the budget must hold the first workers"),
            );
        }
        assert!(
            ResolveSlot::acquire(&ctx.resolves, "one-too-many", 1).is_none(),
            "the budget must refuse a worker above the cap"
        );
        assert_eq!(
            ctx.resolves.lock().expect("lock").len(),
            MAX_RESOLVES_IN_FLIGHT,
            "the registry must hold one entry per running worker"
        );
    }

    /// A cancel that starts during a delivery waits for that delivery.
    ///
    /// The browse thread cancels the worker and then reports the
    /// `Remove`. The worker delivers its failed add. The consumer must
    /// see the failed add first and the `Remove` second. The other
    /// order puts a departed service back in the cache, because
    /// `apply_session_event` keeps the peer of a failed add.
    ///
    /// The test widens the race window: the delivery of the worker
    /// sleeps while it holds the ticket lock. Production code must not
    /// do this. The invariant of `deliver_unless_cancelled` forbids it.
    ///
    /// Falsification: revert `invoke_error` to the unlocked form, which
    /// reads the cancel state, releases the lock, and only then calls
    /// `invoke_callback`. The cancel then wins the gap, the `Remove`
    /// reaches the log first, and the order assertion goes red.
    #[test]
    fn a_cancel_during_a_failed_delivery_waits_for_it() {
        use std::sync::Barrier;
        use std::time::Duration;

        let _budget = budget_lock();
        let ctx = BonjourBrowserContext::default();

        // The log records the order the consumer sees.
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        // The browse thread starts the cancel only after the delivery
        // of the worker reached the consumer callback.
        let in_delivery = Arc::new(Barrier::new(2));

        let slot = ResolveSlot::acquire(&ctx.resolves, "peer-a", 3).expect("a slot must be free");
        let ticket = slot.ticket();

        let callback_log = Arc::clone(&log);
        let callback_gate = Arc::clone(&in_delivery);
        let callback: Arc<ServiceBrowserCallback> =
            Arc::new(move |result: Result<BrowserEvent>, _user| {
                assert!(
                    matches!(result, Ok(BrowserEvent::AddFailed(_))),
                    "a failed chain must report a failed add"
                );
                callback_gate.wait();
                // Widen the race window. The ticket lock must hold the
                // cancel back for this time.
                std::thread::sleep(Duration::from_millis(100));
                callback_log.lock().expect("lock").push("add-failed");
            });

        let worker = std::thread::spawn(move || {
            // Hold the slot until the chain ends, as a real worker does.
            let _slot = slot;
            let resolve_ctx = BonjourResolveContext {
                service_discovered_callback: Some(callback),
                user_context: None,
                name: "peer-a".to_string(),
                kind: "_looptier._tcp".to_string(),
                domain: "local".to_string(),
                interface_index: 3,
                resolved_port: 0,
                resolved_txt: None,
                dispatched: false,
                ticket,
            };
            let detail: Error = "resolve failed".to_string().into();
            resolve_ctx.invoke_error(&detail);
        });

        in_delivery.wait();
        ctx.cancel_resolves("peer-a", 3);
        log.lock().expect("lock").push("remove");

        worker.join().expect("the worker thread must end");

        assert_eq!(
            *log.lock().expect("lock"),
            vec!["add-failed", "remove"],
            "the cancel must wait for the delivery, so the removal follows the failed add"
        );
    }
}
