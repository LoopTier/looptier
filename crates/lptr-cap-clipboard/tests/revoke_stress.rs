//! A long stress run of the clipboard revoke.
//!
//! A real provider runs over a fake platform that stamps each write. A
//! mutex over a set of grants stands for the trust store. Each revoke
//! follows the order of the Service: it resolves the peer under a short
//! lock, then calls `end_streams_with_removal`. The removal closure takes
//! the lock, checks the grant again, removes it, and stamps the time.
//!
//! Gets, sets, and watches of three Controllers run against revokes and
//! new grants for one minute. Hand-over holds, registration holds, busy
//! answers, and slow writes run as well. After the run, the test counts
//! each hand-over and each platform write of a Controller between the
//! removal of its grant and its next grant. Every count must be zero.
//!
//! The run takes about one minute, so a default test run skips it. The
//! evidence run executes it with `--run-ignored`. Its three gate
//! mutations also turn the unit cases of the crate RED.
//!
//! The printed `harness_lock_wait_max_us` is the longest wait of the
//! stream gate of this test for the mutex over the set of grants. It is
//! not a latency of the trust store of the Service: it has no store
//! file, no serialization, and no link manager. No assertion reads it.

use lptr_cap_clipboard::clip_msg::{self, ClipMsg, ItemType, Want};
use lptr_cap_clipboard::platform::fake::MemoryPlatform;
use lptr_cap_clipboard::platform::{Payload, Platform, PlatformError, Snapshot};
use lptr_cap_clipboard::{
    ClipStream, ClipboardService, EndState, HandOverStop, Inbound, Peer, StreamGone,
};
use sha2::Digest;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The number of Controllers.
const CONTROLLERS: usize = 3;

/// The length of the run.
const RUN: Duration = Duration::from_secs(60);

/// The longest time with no finished revoke before the run counts as a
/// deadlock.
const STALL: Duration = Duration::from_secs(5);

/// The Controller with one number.
fn peer(index: usize) -> Peer {
    let letter = char::from(b'a' + u8::try_from(index).expect("a small index"));
    Peer {
        id: letter.to_string().repeat(64),
        short_id: letter.to_string().repeat(12),
    }
}

/// One step of the grant of one Controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// The removal closure removed the grant.
    Removed,
    /// A new grant came.
    Added,
}

/// The grant steps of every Controller, in time order.
#[derive(Default)]
struct Timeline {
    marks: Mutex<Vec<(usize, Mark, Instant)>>,
}

impl Timeline {
    fn push(&self, who: usize, mark: Mark) {
        self.marks
            .lock()
            .expect("the timeline")
            .push((who, mark, Instant::now()));
    }
}

/// The time of each hand-over, and the start and the end of each
/// platform write, per Controller.
#[derive(Clone, Default)]
struct Stamps {
    handovers: Arc<Mutex<Vec<(usize, Instant)>>>,
    writes: Arc<Mutex<Vec<(usize, Instant, Instant)>>>,
}

/// A stream over two channels that stamps each hand-over.
struct Chan {
    who: usize,
    inbound: mpsc::UnboundedReceiver<Inbound>,
    out: mpsc::Sender<Vec<u8>>,
    stamps: Stamps,
}

impl ClipStream for Chan {
    async fn next_event(&mut self) -> Inbound {
        self.inbound.recv().await.unwrap_or(Inbound::Closed)
    }

    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.out.send(body).await.map_err(|_| StreamGone)
    }

    async fn send_unless_ended(
        &mut self,
        body: Vec<u8>,
        end: &EndState,
    ) -> Result<bool, StreamGone> {
        let permit = self.out.reserve().await.map_err(|_| StreamGone)?;
        let stamps = &self.stamps;
        let who = self.who;
        Ok(end
            .hand_over(move || {
                stamps
                    .handovers
                    .lock()
                    .expect("the stamps")
                    .push((who, Instant::now()));
                permit.send(body)
            })
            .is_some())
    }

    async fn grant_credit(&mut self, _bytes: u32) {}

    async fn close(&mut self) {}

    async fn report_violation(&mut self) {}
}

/// A fake platform that stamps each write and adds a random delay.
struct Stamping {
    inner: Arc<MemoryPlatform>,
    stamps: Stamps,
    seed: u64,
}

impl Platform for Stamping {
    fn read(&mut self) -> Result<Snapshot, PlatformError> {
        Platform::read(&mut self.inner)
    }

    fn write(&mut self, item: &Payload, origin: &str) -> Result<u64, PlatformError> {
        let who = usize::from(origin.as_bytes()[0] - b'a');
        let start = Instant::now();
        let draw = next(&mut self.seed);
        let micros = if draw.is_multiple_of(16) {
            20_000
        } else {
            draw % 1500
        };
        std::thread::sleep(Duration::from_micros(micros));
        let answer = Platform::write(&mut self.inner, item, origin);
        self.stamps
            .writes
            .lock()
            .expect("the stamps")
            .push((who, start, Instant::now()));
        answer
    }

    fn pump(&mut self) {
        Platform::pump(&mut self.inner);
    }

    fn generation(&self) -> u64 {
        Platform::generation(&self.inner)
    }

    fn needs_pump(&self) -> bool {
        Platform::needs_pump(&self.inner)
    }

    fn stop(&mut self) {
        Platform::stop(&mut self.inner);
    }
}

/// One body of a message.
fn body(msg: &ClipMsg) -> Inbound {
    Inbound::Body(clip_msg::encode(msg).expect("encode"))
}

/// The next number of a small random sequence.
fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// The counters of the run.
#[derive(Default)]
struct Counters {
    admitted: AtomicU64,
    refused: AtomicU64,
    revokes: AtomicU64,
    lost_races: AtomicU64,
    adds: AtomicU64,
    holds: AtomicU64,
    harness_lock_wait_max_us: AtomicU64,
    leaked: AtomicU64,
}

/// The counts of hand-overs and writes after a removal.
#[derive(Debug, Default, PartialEq, Eq)]
struct Leaks {
    handover_after_removal: u64,
    write_start_after_removal: u64,
    write_across_removal: u64,
    write_end_after_removal: u64,
}

/// Count each hand-over and each write of a Controller between the
/// removal of its grant and its next grant.
fn leaks(marks: &[(usize, Mark, Instant)], stamps: &Stamps) -> (Leaks, u64) {
    let handovers = stamps.handovers.lock().expect("the stamps").clone();
    let writes = stamps.writes.lock().expect("the stamps").clone();
    let mut found = Leaks::default();
    let mut removals = 0;
    let far = Instant::now() + Duration::from_secs(3600);
    for who in 0..CONTROLLERS {
        let mine: Vec<_> = marks.iter().filter(|mark| mark.0 == who).collect();
        for (index, mark) in mine.iter().enumerate() {
            if mark.1 != Mark::Removed {
                continue;
            }
            removals += 1;
            let removed = mark.2;
            let added = mine
                .iter()
                .skip(index + 1)
                .find(|mark| mark.1 == Mark::Added)
                .map_or(far, |mark| mark.2);
            let after = |at: Instant| at > removed && at < added;
            found.handover_after_removal += handovers
                .iter()
                .filter(|stamp| stamp.0 == who && after(stamp.1))
                .count() as u64;
            for write in writes.iter().filter(|write| write.0 == who) {
                found.write_start_after_removal += u64::from(after(write.1));
                found.write_across_removal += u64::from(write.1 < removed && write.2 > removed);
                found.write_end_after_removal += u64::from(after(write.2));
            }
        }
    }
    (found, removals)
}

/// Serve one admitted stream of one Controller, and play its Controller.
async fn one_stream(
    service: Arc<ClipboardService>,
    who: usize,
    kind: u64,
    stamps: Stamps,
    seed: u64,
) -> bool {
    let mut seed = seed;
    let (to_task, inbound) = mpsc::unbounded_channel();
    let (out, mut from_task) = mpsc::channel::<Vec<u8>>(8);
    let chan = Chan {
        who,
        inbound,
        out,
        stamps,
    };
    let delay = Duration::from_micros(next(&mut seed) % 800);
    let slow = next(&mut seed).is_multiple_of(4);
    let lifetime = Duration::from_millis(5 + next(&mut seed) % 60);
    let server = tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        service.serve(chan, peer(who)).await;
    });
    let request = match kind {
        0 => ClipMsg::ClipGet { want: Want::Any },
        1 => ClipMsg::ClipSet {
            kind: ItemType::Text,
            size: 12,
        },
        _ => ClipMsg::ClipWatch {
            include_concealed: false,
        },
    };
    let _ = to_task.send(body(&request));
    if kind == 1 {
        let data = b"planted-12by".to_vec();
        let _ = to_task.send(body(&ClipMsg::Chunk { data: data.clone() }));
        let _ = to_task.send(body(&ClipMsg::ClipEnd {
            kind: None,
            size: None,
            sha256: sha2::Sha256::digest(&data).to_vec(),
        }));
    }
    let started = Instant::now();
    loop {
        let wait = if kind == 2 {
            lifetime.saturating_sub(started.elapsed())
        } else {
            Duration::from_secs(5)
        };
        let Ok(Some(answer)) = tokio::time::timeout(wait, from_task.recv()).await else {
            break;
        };
        match clip_msg::decode(&answer) {
            Ok(ClipMsg::Error { .. } | ClipMsg::ClipDone { .. }) | Err(_) => break,
            Ok(ClipMsg::ClipEnd { .. }) if kind == 0 => break,
            Ok(_) => {}
        }
        if slow {
            tokio::time::sleep(Duration::from_micros(300)).await;
        }
    }
    drop(to_task);
    let drain = async { while from_task.recv().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_millis(50), drain).await;
    drop(from_task);
    // A panic of the task is a failure too.
    matches!(
        tokio::time::timeout(Duration::from_secs(8), server).await,
        Ok(Ok(()))
    )
}

/// Under one minute of load, no hand-over and no platform write of a
/// Controller follows the removal of its grant.
///
/// Falsification: in `end_streams_with_removal`, run the removal before
/// the locks of the end states. Let the actor write with no hand-over of
/// the end state. Let `EndState::hand_over` ignore the state. Each makes
/// a count above zero, and the case goes RED.
#[test]
#[ignore = "the evidence run executes the one-minute stress of the clipboard revoke"]
fn no_hand_over_or_write_follows_a_removal() {
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("the runtime"),
    );
    let stamps = Stamps::default();
    let fake = Arc::new(MemoryPlatform::new());
    fake.put(Snapshot {
        text: Some(b"zero".to_vec()),
        ..Snapshot::default()
    });
    let grants: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(
        (0..CONTROLLERS).map(|index| peer(index).id).collect(),
    ));
    let resolver: lptr_cap_clipboard::Resolver = Arc::new(|short_id| {
        (0..CONTROLLERS)
            .map(peer)
            .find(|peer| peer.short_id == short_id)
            .map(|peer| peer.id)
    });
    let check = Arc::clone(&grants);
    let service = Arc::new(
        ClipboardService::new(
            Box::new(Stamping {
                inner: Arc::clone(&fake),
                stamps: stamps.clone(),
                seed: 0x77aa_55ee_1234_9999,
            }),
            resolver,
        )
        .expect("the provider")
        .with_grant_check(Arc::new(move |id| {
            check.lock().expect("the grants").contains(id)
        })),
    );
    let timeline = Arc::new(Timeline::default());
    let counters = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let live = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();

    // Copies of other programs, with a busy answer now and then.
    {
        let (fake, stop) = (Arc::clone(&fake), Arc::clone(&stop));
        threads.push(std::thread::spawn(move || {
            let mut count = 0u64;
            while !stop.load(Ordering::SeqCst) {
                count += 1;
                let size = usize::try_from(count % 7).expect("a small size") * 20_000;
                fake.put(Snapshot {
                    text: Some(format!("copy-{count}-{}", "x".repeat(size)).into_bytes()),
                    ..Snapshot::default()
                });
                if count.is_multiple_of(50) {
                    fake.busy_times(1);
                }
                std::thread::sleep(Duration::from_micros(700));
            }
        }));
    }
    // Registration holds.
    {
        let (service, stop) = (Arc::clone(&service), Arc::clone(&stop));
        threads.push(std::thread::spawn(move || {
            let mut seed = 0x1234_5678_9abc_def1u64;
            while !stop.load(Ordering::SeqCst) {
                let hold = service.hold_next_registration_for_test();
                std::thread::sleep(Duration::from_micros(next(&mut seed) % 3000));
                hold.release();
                std::thread::sleep(Duration::from_micros(next(&mut seed) % 1500));
            }
        }));
    }
    // Hand-over holds, before the check or under the lock.
    {
        let (service, stop, counters) = (
            Arc::clone(&service),
            Arc::clone(&stop),
            Arc::clone(&counters),
        );
        threads.push(std::thread::spawn(move || {
            let mut seed = 0xabcd_ef01_2345_6789u64;
            while !stop.load(Ordering::SeqCst) {
                let step = if next(&mut seed).is_multiple_of(2) {
                    HandOverStop::BeforeTheCheck
                } else {
                    HandOverStop::UnderTheLock
                };
                let passed = usize::try_from(next(&mut seed) % 3).expect("a small count");
                let hold = service.hold_hand_over_for_test(passed, step);
                let armed = Instant::now();
                while !hold.is_reached() && armed.elapsed() < Duration::from_millis(4) {
                    std::thread::sleep(Duration::from_micros(100));
                }
                if hold.is_reached() {
                    counters.holds.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_micros(next(&mut seed) % 2500));
                }
                hold.release();
                std::thread::sleep(Duration::from_micros(next(&mut seed) % 1000));
            }
        }));
    }
    // Two revokers, in the order of the Service.
    for revoker in 0..2u64 {
        let (service, grants, timeline, counters, stop, runtime) = (
            Arc::clone(&service),
            Arc::clone(&grants),
            Arc::clone(&timeline),
            Arc::clone(&counters),
            Arc::clone(&stop),
            Arc::clone(&runtime),
        );
        threads.push(std::thread::spawn(move || {
            let mut seed = 0xdead_beef_1234_5678u64 ^ (revoker * 0x9e37_79b9);
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_micros(500 + next(&mut seed) % 4000));
                let who =
                    usize::try_from(next(&mut seed) % CONTROLLERS as u64).expect("a small index");
                let id = peer(who).id;
                // The resolve takes the lock for a short time only.
                if !grants.lock().expect("the grants").contains(&id) {
                    continue;
                }
                let removed = service.end_streams_with_removal(&id, || {
                    let mut grants = grants.lock().expect("the grants");
                    if !grants.remove(&id) {
                        return Ok::<bool, ()>(false);
                    }
                    timeline.push(who, Mark::Removed);
                    Ok(true)
                });
                match removed {
                    Ok(true) => {
                        runtime
                            .block_on(service.wait_for_stream_ends(&id, Duration::from_millis(40)));
                        counters.revokes.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(false) => {
                        counters.lost_races.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(()) => unreachable!("the removal never fails"),
                }
            }
        }));
    }
    // New grants.
    {
        let (grants, timeline, counters, stop) = (
            Arc::clone(&grants),
            Arc::clone(&timeline),
            Arc::clone(&counters),
            Arc::clone(&stop),
        );
        threads.push(std::thread::spawn(move || {
            let mut seed = 0x0bad_cafe_f00d_1111u64;
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_micros(800 + next(&mut seed) % 6000));
                let who =
                    usize::try_from(next(&mut seed) % CONTROLLERS as u64).expect("a small index");
                let mut grants = grants.lock().expect("the grants");
                if grants.insert(peer(who).id) {
                    timeline.push(who, Mark::Added);
                    counters.adds.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    // The gate: admit a stream of a Controller with a grant.
    {
        let (service, grants, stamps, counters, stop, runtime, live) = (
            Arc::clone(&service),
            Arc::clone(&grants),
            stamps.clone(),
            Arc::clone(&counters),
            Arc::clone(&stop),
            Arc::clone(&runtime),
            Arc::clone(&live),
        );
        threads.push(std::thread::spawn(move || {
            let mut seed = 0x5eed_5eed_5eed_5eedu64;
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_micros(100 + next(&mut seed) % 600));
                if live.load(Ordering::SeqCst) > 400 {
                    continue;
                }
                let who =
                    usize::try_from(next(&mut seed) % CONTROLLERS as u64).expect("a small index");
                let kind = next(&mut seed) % 3;
                let asked = Instant::now();
                let admitted = grants.lock().expect("the grants").contains(&peer(who).id);
                let waited = u64::try_from(asked.elapsed().as_micros()).unwrap_or(u64::MAX);
                counters
                    .harness_lock_wait_max_us
                    .fetch_max(waited, Ordering::SeqCst);
                if !admitted {
                    counters.refused.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                counters.admitted.fetch_add(1, Ordering::SeqCst);
                live.fetch_add(1, Ordering::SeqCst);
                let (service, stamps, counters, live) = (
                    Arc::clone(&service),
                    stamps.clone(),
                    Arc::clone(&counters),
                    Arc::clone(&live),
                );
                let stream_seed = next(&mut seed);
                runtime.spawn(async move {
                    if !one_stream(service, who, kind, stamps, stream_seed).await {
                        counters.leaked.fetch_add(1, Ordering::SeqCst);
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }));
    }

    let end = Instant::now() + RUN;
    let mut last = 0;
    let mut still_since = Instant::now();
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(250));
        let now = counters.revokes.load(Ordering::SeqCst);
        if now != last {
            last = now;
            still_since = Instant::now();
        }
        if still_since.elapsed() > STALL {
            stop.store(true, Ordering::SeqCst);
            panic!("no revoke ended for {STALL:?}: a deadlock");
        }
    }
    stop.store(true, Ordering::SeqCst);
    for thread in threads {
        thread.join().expect("a load thread ends");
    }
    let drain_end = Instant::now() + Duration::from_secs(20);
    while live.load(Ordering::SeqCst) > 0 && Instant::now() < drain_end {
        std::thread::sleep(Duration::from_millis(50));
    }

    let marks = timeline.marks.lock().expect("the timeline").clone();
    let (found, removals) = leaks(&marks, &stamps);
    println!(
        "revokes={} lost_races={} removals={removals} adds={} admitted={} refused={} \
         hand_overs={} writes={} holds={} harness_lock_wait_max_us={} leaked={} live={} {found:?}",
        counters.revokes.load(Ordering::SeqCst),
        counters.lost_races.load(Ordering::SeqCst),
        counters.adds.load(Ordering::SeqCst),
        counters.admitted.load(Ordering::SeqCst),
        counters.refused.load(Ordering::SeqCst),
        stamps.handovers.lock().expect("the stamps").len(),
        stamps.writes.lock().expect("the stamps").len(),
        counters.holds.load(Ordering::SeqCst),
        counters.harness_lock_wait_max_us.load(Ordering::SeqCst),
        counters.leaked.load(Ordering::SeqCst),
        live.load(Ordering::SeqCst),
    );
    assert!(removals > 100, "the run removed few grants: {removals}");
    assert_eq!(
        found,
        Leaks::default(),
        "a hand-over or a write after a removal"
    );
    assert_eq!(
        counters.leaked.load(Ordering::SeqCst),
        0,
        "a stream task stays"
    );
    assert_eq!(live.load(Ordering::SeqCst), 0, "a stream stays");
}
