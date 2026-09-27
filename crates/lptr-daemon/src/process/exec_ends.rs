//! The once rule of the end line of each exec child.
//!
//! The debug log holds one start line and one end line for each exec
//! child. The relay writes the start line when the holder reports the
//! start. Two readers can see the end. The holder feed reads
//! `child_removed`, and the relay of a synchronous child reads
//! `exec_exit`. The feed can be down for a time, and the relay can end
//! before the exit. The rule here lets the first reader write the end
//! line and makes every later reader write nothing.
//!
//! A child that no reader reports gets its end line at the next start of
//! a feed. The list of that feed no longer holds the child, so the end is
//! not known, and the line reads `none`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, PoisonError};

use lptr_cap_terminal::session_msg::ChildEnd;

use crate::process::terminal::log_exec_end;

/// The most ends that the feed keeps for children that are not open yet.
///
/// The feed can read the end of a child before its relay reads the start.
/// The relay then finds the end here and writes both lines. The oldest end
/// goes first when the list is full, so the list stays bounded.
const EARLY_END_LIMIT: usize = 256;

/// The once rule of the end line of each exec child of one Service.
///
/// Every call takes the one lock, decides, and writes at most one line.
/// No call awaits under the lock, and no call takes another lock.
#[derive(Debug, Default)]
pub(crate) struct ExecEnds {
    /// The state of the rule.
    state: Mutex<EndState>,
}

/// The state of the once rule.
#[derive(Debug, Default)]
struct EndState {
    /// The children with a start line and no end line, by child ID.
    open: HashMap<String, OpenChild>,
    /// The ends that the feed read for children that were not open, oldest
    /// first.
    early: VecDeque<(String, Option<ChildEnd>)>,
    /// Whether a relay of this Service sent an exec start to the holder.
    own_start: bool,
}

/// One child with a start line and no end line.
#[derive(Debug)]
struct OpenChild {
    /// The short ID of the Controller that started the child.
    peer: String,
    /// Whether a relay still reads the exit of the child.
    relayed: bool,
}

/// One running exec child in the list at the start of a feed.
#[derive(Debug, Clone)]
pub(crate) struct ListedChild {
    /// The child ID.
    pub(crate) id: String,
    /// The short ID of the Controller that started the child.
    pub(crate) peer: String,
}

impl ExecEnds {
    /// Take the lock of the state.
    ///
    /// A poisoned lock means a panic while a call held it. Every call
    /// writes whole entries, so the recovery keeps the rule usable.
    fn state(&self) -> std::sync::MutexGuard<'_, EndState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record that a relay of this Service sends an exec start now.
    ///
    /// From here on, the list of a new feed can hold a child of this
    /// Service. The feed then opens no child from its list (see
    /// [`ExecEnds::feed_started`]).
    pub(crate) fn own_start(&self) {
        self.state().own_start = true;
    }

    /// Open one child after its start line.
    ///
    /// `relayed` is true for a synchronous child: its relay reads the
    /// exit. The feed can have read the end of the child already. The
    /// call then writes the end line at once, and the child stays closed.
    pub(crate) fn started(&self, id: &str, peer: &str, relayed: bool) {
        let mut state = self.state();
        if let Some(index) = state.early.iter().position(|(early, _)| early == id) {
            let end = state.early.remove(index).and_then(|(_, end)| end);
            drop(state);
            log_exec_end(peer, id, end);
            return;
        }
        state.open.insert(
            id.to_string(),
            OpenChild {
                peer: peer.to_string(),
                relayed,
            },
        );
    }

    /// Take the end of one child from the feed.
    ///
    /// An open child gets its end line with the status of the event. The
    /// feed can read the end before the relay reads the start. The end
    /// of a child that is not open thus waits for its start (see
    /// [`ExecEnds::started`]).
    pub(crate) fn feed_ended(&self, id: &str, end: Option<ChildEnd>) {
        let mut state = self.state();
        if let Some(child) = state.open.remove(id) {
            drop(state);
            log_exec_end(&child.peer, id, end);
            return;
        }
        if state.early.len() >= EARLY_END_LIMIT {
            state.early.pop_front();
        }
        state.early.push_back((id.to_string(), end));
    }

    /// Take the exit of one synchronous child from its relay.
    ///
    /// An open child gets its end line with the status of the exit. A
    /// child that the feed closed first gets nothing.
    pub(crate) fn relay_ended(&self, id: &str, end: Option<ChildEnd>) {
        let child = self.state().open.remove(id);
        if let Some(child) = child {
            log_exec_end(&child.peer, id, end);
        }
    }

    /// Record that the relay of one child ended before the exit.
    ///
    /// The child stays open. The feed then writes its end line, or the
    /// next start of a feed does.
    pub(crate) fn relay_gone(&self, id: &str) {
        if let Some(child) = self.state().open.get_mut(id) {
            child.relayed = false;
        }
    }

    /// Take the running children in the list at the start of a feed.
    ///
    /// `running` is `None` when a part of the list failed. The list then
    /// decides nothing.
    ///
    /// Before the first exec start of this Service, each listed child
    /// that is not open opens. Such a child comes from an earlier Service,
    /// and the feed writes its end line. After that start, a listed child
    /// can be one that a relay closed already, so no child opens.
    ///
    /// An open child that no relay reads and that the list does not hold
    /// ended while no feed ran. It gets its end line with no status. A
    /// child that a relay reads waits for its relay. The list holds no
    /// child of an ephemeral session. Such a child whose relay ended thus
    /// gets the line here, also while it still ends.
    pub(crate) fn feed_started(&self, running: Option<&[ListedChild]>) {
        let Some(running) = running else {
            return;
        };
        let mut state = self.state();
        if !state.own_start {
            for child in running {
                state
                    .open
                    .entry(child.id.clone())
                    .or_insert_with(|| OpenChild {
                        peer: child.peer.clone(),
                        relayed: false,
                    });
            }
        }
        let listed: HashSet<&str> = running.iter().map(|child| child.id.as_str()).collect();
        let gone: Vec<String> = state
            .open
            .iter()
            .filter(|(id, child)| !child.relayed && !listed.contains(id.as_str()))
            .map(|(id, _)| id.clone())
            .collect();
        let mut lines = Vec::with_capacity(gone.len());
        for id in gone {
            if let Some(child) = state.open.remove(&id) {
                lines.push((child.peer, id));
            }
        }
        drop(state);
        for (peer, id) in lines {
            log_exec_end(&peer, &id, None);
        }
    }

    /// The number of open children, for a test.
    #[cfg(test)]
    pub(crate) fn open_len(&self) -> usize {
        self.state().open.len()
    }

    /// The number of early ends, for a test.
    #[cfg(test)]
    pub(crate) fn early_len(&self) -> usize {
        self.state().early.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A log sink that keeps every line of the captured log.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        /// The end lines of one child.
        fn ends_of(&self, id: &str) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .lines()
                .filter(|line| line.contains("exec end") && line.contains(&format!("process={id}")))
                .map(ToString::to_string)
                .collect()
        }
    }

    /// Run one case with the debug log captured.
    fn capture(case: impl FnOnce(&ExecEnds)) -> Sink {
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || case(&ExecEnds::default()));
        sink
    }

    /// One listed child of the peer `p`.
    fn listed(id: &str) -> ListedChild {
        ListedChild {
            id: id.to_string(),
            peer: "p".to_string(),
        }
    }

    /// The first reader of an end writes the one end line.
    ///
    /// Child `a1` ends by the feed first and by its relay second. Child
    /// `a2` ends in the other order. The asynchronous child `a3` ends by
    /// the feed before its relay reads the start. Each child gets one end
    /// line with the status of the first reader, and no child stays open.
    ///
    /// Falsification: let `relay_ended` write a line for a child that is
    /// not open. `a1` then has two lines. Let `started` pass over the
    /// early ends. `a3` then has no line.
    #[test]
    fn the_first_reader_writes_the_one_end_line() {
        let mut open = usize::MAX;
        let sink = capture(|ends| {
            ends.started("a1", "p", true);
            ends.feed_ended("a1", Some(ChildEnd::Code(1)));
            ends.relay_ended("a1", Some(ChildEnd::Code(1)));
            ends.started("a2", "p", true);
            ends.relay_ended("a2", Some(ChildEnd::Signal(15)));
            ends.feed_ended("a2", Some(ChildEnd::Signal(15)));
            ends.feed_ended("a3", Some(ChildEnd::Code(3)));
            ends.started("a3", "p", false);
            open = ends.open_len();
        });
        for (id, status) in [("a1", "code 1"), ("a2", "signal 15"), ("a3", "code 3")] {
            let lines = sink.ends_of(id);
            assert_eq!(lines.len(), 1, "one end line of {id}: {lines:?}");
            assert!(lines[0].contains(status), "{id}: {lines:?}");
        }
        assert_eq!(open, 0, "no child stays open");
    }

    /// A feed start closes each child that ended while no feed ran.
    ///
    /// Child `b1` has no relay and is not listed: it gets `none`. Child
    /// `b2` has its relay still, and child `b3` is listed: both stay open.
    /// A list with a failed part decides nothing. After the relay of `b2`
    /// ends, the next list closes it too.
    ///
    /// Falsification: let `feed_started` close no child. Let it close
    /// relayed children too. In both cases the count of open children
    /// after the lists goes RED.
    #[test]
    fn a_feed_start_closes_the_children_it_no_longer_lists() {
        let mut open = Vec::new();
        let sink = capture(|ends| {
            ends.own_start();
            ends.started("b1", "p", false);
            ends.started("b2", "p", true);
            ends.started("b3", "p", false);
            ends.feed_started(None);
            open.push(ends.open_len());
            ends.feed_started(Some(&[listed("b3")]));
            open.push(ends.open_len());
            ends.relay_gone("b2");
            ends.feed_started(Some(&[listed("b3")]));
            open.push(ends.open_len());
        });
        assert_eq!(open, [3, 2, 1], "the open children after each list");
        for id in ["b1", "b2"] {
            let lines = sink.ends_of(id);
            assert_eq!(lines.len(), 1, "one end line of {id}: {lines:?}");
            assert!(lines[0].contains("status=none"), "{id}: {lines:?}");
        }
        assert!(sink.ends_of("b3").is_empty(), "the listed child runs");
    }

    /// Only a list before the first exec start of this Service opens a
    /// child.
    ///
    /// Such a list holds the children of an earlier Service. A list after
    /// that start can hold a child that a relay closed already.
    ///
    /// Falsification: let `feed_started` open listed children after an
    /// own start. The relay of `c2` then closed it, and the list opens it
    /// again: its end gets a second line.
    #[test]
    fn a_list_opens_the_children_of_an_earlier_service_only() {
        let sink = capture(|ends| {
            ends.feed_started(Some(&[listed("c1")]));
            ends.own_start();
            ends.started("c2", "p", true);
            ends.relay_ended("c2", Some(ChildEnd::Code(0)));
            ends.feed_started(Some(&[listed("c1"), listed("c2")]));
            ends.feed_ended("c1", Some(ChildEnd::Code(1)));
            ends.feed_ended("c2", Some(ChildEnd::Code(0)));
        });
        assert_eq!(sink.ends_of("c1").len(), 1, "the earlier child ends");
        assert_eq!(sink.ends_of("c2").len(), 1, "one end line of c2");
    }

    /// The early ends stay bounded.
    ///
    /// Falsification: drop the bound of `feed_ended`. The count goes to
    /// 300.
    #[test]
    fn the_early_ends_stay_bounded() {
        let ends = ExecEnds::default();
        for index in 0..300 {
            ends.feed_ended(&format!("{index:08x}"), None);
        }
        assert_eq!(ends.early_len(), EARLY_END_LIMIT);
    }
}
