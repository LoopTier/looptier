//! Bonjour implementation for cross-platform browser

use super::service_ref::{
    BrowseServicesParams, GetAddressInfoParams, ManagedDNSServiceRef, ServiceResolveParams,
};
use super::txt_record_ref::ManagedTXTRecordRef;
use super::{bonjour_util, constants};
use crate::error::Error;
use crate::ffi::{AsRaw, FromRaw, c_str};
use crate::prelude::*;
use crate::{BrowserEvent, ServiceBrowserCallback, ServiceDiscovery, ServiceRemoval};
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

/// One slot in the resolve worker budget.
///
/// [`ResolveSlot::acquire`] takes a slot. The `Drop` implementation gives
/// the slot back when the worker ends.
struct ResolveSlot;

impl ResolveSlot {
    /// Take one slot. Returns `None` when all slots are in use.
    fn acquire() -> Option<Self> {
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
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ResolveSlot {
    fn drop(&mut self) {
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
}

impl BonjourBrowserContext {
    fn invoke_callback(&self, result: Result<BrowserEvent>) {
        if let Some(f) = &self.service_discovered_callback {
            f(result, self.user_context.clone());
        } else {
            warn!("attempted to invoke callback but none was set");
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
    /// The message starts with the instance name in brackets. A consumer
    /// reads the name to report the failure once per service.
    fn invoke_error(&self, detail: &Error) {
        self.invoke_callback(Err(add_error(&self.name, &detail.to_string())));
    }
}

// SAFETY: the context moves from the browse callback to one worker thread,
// and only that thread reads it afterwards. Every field is `Send` at that
// moment: `resolved_txt` is `None` until the worker fills it, and the
// `TxtRecord` it then holds never leaves that thread. The context needs no
// `Sync` impl, because no two threads ever share a reference to it.
unsafe impl Send for BonjourResolveContext {}

/// Build the error of a failed browse add.
///
/// Every failure of an add carries the instance name in brackets, so a
/// consumer can report the failure once per service.
fn add_error(name: &str, detail: &str) -> Error {
    Error::from(format!("[{name}] {detail}"))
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
        if let Err(e) = unsafe { handle_browse_add(ctx, name, regtype, domain, interface_index) } {
            ctx.invoke_callback(Err(e));
        }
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
unsafe fn handle_browse_add(
    ctx: &BonjourBrowserContext,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    interface_index: u32,
) -> Result<()> {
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

    let Some(slot) = ResolveSlot::acquire() else {
        return Err(add_error(
            &name_s,
            &format!("resolve skipped: {MAX_RESOLVES_IN_FLIGHT} resolves in flight"),
        ));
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
    });

    std::thread::Builder::new()
        .name("zeroconf-resolve".to_string())
        .stack_size(RESOLVE_STACK_BYTES)
        .spawn(move || {
            // Hold the slot until the chain ends.
            let _slot = slot;
            let result = unsafe { run_resolve(&mut resolve_ctx, &name_c, &regtype_c, &domain_c) };
            if let Err(e) = result {
                resolve_ctx.invoke_error(&e);
            }
        })
        .map(|_handle| ())
        .map_err(|e| add_error(&name_s, &format!("could not spawn resolve thread: {e}")))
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

    ctx.dispatched = true;
    ctx.invoke_callback(Ok(BrowserEvent::Add(result)));

    Ok(())
}
