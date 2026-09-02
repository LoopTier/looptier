# Patches applied to zeroconf 0.18.0

This fork vendors zeroconf 0.18.0 with the patches listed below. A
re-vendor must re-apply each one.

## Cargo.toml: avahi-sys target gate

Changed the `avahi-sys` dependency target from `cfg(unix)` to
`cfg(all(unix, not(target_vendor = "apple")))`. The upstream gate compiled
avahi-sys on macOS, where only bonjour-sys is used. The patched gate
restricts avahi-sys to non-Apple Unix targets.

## src/ffi/c_str.rs: Cow conversion

`raw_to_str` and `to_str` return `Cow<str>` instead of leaking an owned
`String` on the non-UTF-8 path. `copy_raw` uses
`to_string_lossy().into_owned()` instead of inheriting the upstream
`.expect(...)` from `raw_to_str`, so it no longer aborts on non-UTF-8
input. The `# Safety` section on `raw_to_str` documents that the returned
`Cow` may borrow from the input pointer.

## src/service.rs: TMdnsService trait signature

`TMdnsService::name()` returns `Option<Cow<'_, str>>` instead of
`Option<&str>` to accommodate the lossy conversion.

## Avahi call sites

The following files use the patched `raw_to_str` or `copy_raw`:
- src/avahi/client.rs
- src/avahi/string_list.rs
- src/avahi/browser.rs
- src/avahi/avahi_util.rs
- src/avahi/service.rs

## Bonjour call sites

The following files use the patched `raw_to_str`, `copy_raw`, or `to_str`:
- src/bonjour/browser.rs
- src/bonjour/service.rs
- src/bonjour/txt_record.rs

## src/bonjour/browser.rs: remove ForceMulticast from resolve and address lookup

Changed the `flags` argument in `handle_browse_add` (resolve) and
`handle_resolve` (get_address_info) from `kDNSServiceFlagsForceMulticast`
to `0`. The upstream flag forced the query exclusively over multicast
DNS, bypassing local and loopback answer paths. For a `.local` name both
settings use mDNS, but the removed flag skipped cached and loopback
results. On macOS, this caused `DNSServiceProcessResult` to block for
seconds (sometimes over two minutes) on interfaces where the peer does
not respond quickly (loopback, inactive Wi-Fi). With flags `0` the daemon
uses cached data first and falls back to multicast only when needed.

A resolve timeout surfaces to the browse callback as an error, and the
peer is skipped for that browse window.

## src/bonjour/browser.rs: address-family check in get_address_info callback

The `handle_get_address_info` callback cast every `sockaddr` to
`sockaddr_in` without checking the address family. When an IPv6 answer
arrived before the IPv4 answer, the cast read `sin6_flowinfo` as
`sin_addr`, producing address `0.0.0.0`. The callback then consumed
`resolved_name` via `.take()`, so the later IPv4 answer was silently
discarded. The fix checks `sa_family` and skips non-IPv4 answers
without consuming `resolved_name`.

## src/bonjour/service_ref.rs and event_loop.rs: guard DNSServiceRefSockFD returning -1

`timed_process_result` and `BonjourEventLoop::poll` now check for -1
from `DNSServiceRefSockFD` before passing the descriptor to `FD_SET`.
A -1 descriptor writes outside the `fd_set` buffer.

## src/bonjour/service_ref.rs: timed process_result for resolve and address lookup

Added `timed_process_result` to `ManagedDNSServiceRef`. It calls
`select()` with a 5-second timeout before `DNSServiceProcessResult`.
When the daemon does not respond within 5 seconds, it returns an error
instead of blocking indefinitely. `resolve_service` and
`get_address_info` now use this method instead of `process_result`.

## src/bonjour/browser.rs: request IPv4 addresses only in get_address_info

Changed the `protocol` argument in `handle_resolve` (get_address_info)
from `0` (both IPv4 and IPv6) to `kDNSServiceProtocol_IPv4`. With
protocol `0` the daemon sends one callback per address family. The
callback consumes `resolved_name` on the first reply and skips
subsequent ones. When an AAAA reply arrived before the A reply, the
IPv6 address was silently dropped by the `sa_family` guard and the
later IPv4 callback found `resolved_name` already consumed. The peer
was lost for that browse window. Requesting IPv4 only eliminates the
race. The `sa_family` check stays as defence in depth.

## src/ffi/mod.rs: read_select EINTR retry

`read_select` now retries when `select()` returns -1 with `EINTR`
instead of treating a signal interruption as a hard failure.

## src/browser.rs: interface index on ServiceRemoval and ServiceDiscovery

`ServiceRemoval` and `ServiceDiscovery` carry the network interface index
of the event. Bonjour reports one add and one remove per interface. A
consumer that counts network paths needs the index of both events; the
upstream `ServiceDiscovery` carried no index, so an add could never match
its removal. Both fields use `#[builder(default)]`, so the Avahi
implementation, which does not set them, keeps its behaviour.

## src/bonjour/browser.rs: resolve off the browse event loop

The upstream `handle_browse_add` runs the whole resolve chain inside the
browse callback: `DNSServiceResolve` and then `DNSServiceGetAddrInfo`,
each with a bounded five-second wait. A service that vanishes between the
add and the resolve (a ghost) uses the whole wait, so one ghost stalls the
browse event loop for up to ten seconds and blocks every other add behind
it.

The patch copies the browse data and runs the chain on a worker thread.
The browse callback returns at once. One failed add blocks no other add.

The patch also splits the callback state. `BonjourBrowserContext` now
holds only the shared callback and the user context. Each resolve gets its
own `BonjourResolveContext` on its worker thread, so two resolves never
share state. The callback moved from `Box` to `Arc`, so a worker can
deliver its result after the browser is dropped.

Two bounds protect the daemon and the process: at most 32 resolve workers
run at the same time, and a worker gets a 256 KiB stack. Above the cap the
browser reports an error for that add.

Every failure of one add now starts with the instance name in brackets,
for example `[ab12cd34ef56] resolve failed: ...`. A consumer reads the
name to report a failure once per service.

## src/browser.rs and src/bonjour/browser.rs: a typed event for a failed add

The patched browser runs the resolve of one add on a worker thread, so a
failed add and a failed browse session both reached the consumer as
`Err(Error)`. The consumer could only separate the two by the shape of
the message, and the message carried no interface index.

`BrowserEvent` now has a third variant, `AddFailed(ServiceFailure)`.
`ServiceFailure` holds the instance name, the interface index, and the
detail of the failure. Every failure of one add uses the new variant. An
`Err` from the browse callback now always means a dead session. The
Avahi implementation never sends the new variant.

The earlier `[<instance name>] <detail>` message format is gone. The
consumer reads the name from the event.

`src/tests/service_test.rs` reads the new variant, because the match on
`BrowserEvent` must stay exhaustive.

## src/bonjour/browser.rs: a removal cancels the resolve of the same service

The browse thread can report the removal of a service before the resolve
worker of the same service delivers its `Add`. The consumer then removes
the service and puts it back one moment later, and a departed peer stays
in the cache for the life of the session.

Each worker now holds a `ResolveTicket` in a per-browser registry. The
registry is bounded by the resolve budget, because a worker enters it
only with a slot. `handle_browse_remove` cancels every ticket with the
same instance name and interface index before it reports the removal. A
cancelled worker delivers neither its `Add` nor its failure.

The worker delivers the `Add` while it holds the lock of its ticket, so
a cancel that runs at the same time either wins the lock, and the worker
drops the event, or waits for the delivery, and its `Remove` follows the
`Add`.

## src/bonjour/browser.rs: the failed add delivers under the ticket lock

The first version of the cancel guard delivered the `Add` under the
ticket lock, but the failure path read the cancel state, released the
lock, and only then delivered the `AddFailed`. A removal that ran in
that gap set the cancel flag and reported its `Remove` first. The late
`AddFailed` then reached the consumer after the `Remove`, and
`apply_session_event` in LoopTier keeps the peer of a failed add. A
departed service came back into the cache.

`ResolveTicket::deliver_unless_cancelled` now holds the lock over the
whole delivery. Both events of a worker, the `Add` and the `AddFailed`,
go through it. The method documents the invariant of the closure: build
one event, hand it to the consumer callback, do not block, and do not
re-enter the cancel path or the slot registry of the same browser.

The unit tests of the module now take a lock over the process-wide
resolve budget, because a test that fills the budget would otherwise
refuse the worker of a test that runs in parallel.
