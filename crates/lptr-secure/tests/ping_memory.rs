//! The memory that the PING state of a multiplexer keeps.
//!
//! A counting allocator serves this test binary alone. It counts the
//! bytes that each allocation takes and each release gives back. The
//! binary holds one test, so no other test allocates beside it.

use lptr_secure::mux::{Mux, MuxEvent};
use std::alloc::{GlobalAlloc, Layout, System};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The rounds that size the tables of both multiplexers.
const WARM_UP: u64 = 100;

/// The rounds of the measure.
const ROUNDS: u64 = 10_000;

/// The growth of the live bytes that the measure accepts.
///
/// A history that keeps one token of eight bytes per round grows by at
/// least 80 000 bytes over the measure.
const SLACK: usize = 1024;

/// The bytes that every allocation of this process took.
static TAKEN: AtomicUsize = AtomicUsize::new(0);

/// The bytes that every release of this process gave back.
static FREED: AtomicUsize = AtomicUsize::new(0);

/// The system allocator with a count of the bytes.
struct Counting;

// SAFETY: each method passes its call to the system allocator with the
// same arguments and returns its answer. The system allocator holds the
// contract of `GlobalAlloc`. The count adds atomic additions only. It
// allocates nothing, takes no lock, and never panics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller holds the contract of `alloc` for `layout`.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            TAKEN.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller holds the contract of `alloc_zeroed`.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            TAKEN.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller gives a block of this allocator with its
        // layout. This allocator got each block from the system one.
        unsafe { System.dealloc(pointer, layout) };
        FREED.fetch_add(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller holds the contract of `realloc`, and the
        // block came from the system allocator.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            FREED.fetch_add(layout.size(), Ordering::Relaxed);
            TAKEN.fetch_add(new_size, Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The bytes that the process holds now.
fn live_bytes() -> usize {
    TAKEN
        .load(Ordering::SeqCst)
        .wrapping_sub(FREED.load(Ordering::SeqCst))
}

/// Run one PING round for each token: A asks, and B answers.
///
/// Each PONG must give its event with the token of its PING.
fn ping_rounds(a: &mut Mux, b: &mut Mux, tokens: Range<u64>) {
    for token in tokens {
        let ping = a.build_ping(token).expect("the PING must build");
        let asked = match b.process_frame(&ping) {
            Ok(Some(MuxEvent::Ping { token })) => token,
            other => panic!("B must read the PING: {other:?}"),
        };
        let pong = b.build_pong(asked).expect("the PONG must build");
        match a.process_frame(&pong) {
            Ok(Some(MuxEvent::Pong(result))) => assert_eq!(result.token, token),
            other => panic!("A must read the PONG: {other:?}"),
        }
    }
}

/// Completed PING rounds keep no memory in the multiplexer.
///
/// Mux A sends PINGs, and mux B answers each one. A warm-up of 100
/// rounds sizes the tables of both muxes. Over 10 000 more rounds, the
/// live bytes of the process then grow by at most 1024 bytes. A keeps
/// the last latency.
///
/// Falsification: let `handle_pong` push each result into a `Vec` of the
/// mux. The live bytes then grow with each round, and the slack assertion
/// goes RED.
#[test]
fn ping_rounds_keep_no_history() {
    let mut a = Mux::new(true, false);
    let mut b = Mux::new(false, false);
    ping_rounds(&mut a, &mut b, 0..WARM_UP);
    let before = live_bytes();
    ping_rounds(&mut a, &mut b, WARM_UP..WARM_UP + ROUNDS);
    let grown = live_bytes().saturating_sub(before);
    assert!(
        grown <= SLACK,
        "the live bytes grew by {grown} over {ROUNDS} rounds"
    );
    assert!(a.last_latency().is_some(), "A keeps the last latency");
}
