//! The intake of the new image of a restart in place.
//!
//! The exec of a restart keeps the descriptors that the holder state
//! document names (see [`StateDocument::descriptors`]). The new image takes
//! each one as an owned value before it builds its runtime or opens any
//! other descriptor. A number that is not open at that time refuses the
//! load. The runtime thus never gets a number that the document names, and
//! no descriptor gets two owners. The import then takes each descriptor out
//! of the set by its number, once.
//!
//! Each refusal is a [`HolderError::Restore`] with the code
//! [`ERR_RESTART_FAILED`]. Its text names descriptor numbers alone.
//!
//! [`StateDocument::descriptors`]: crate::holder::state::StateDocument::descriptors

use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use crate::holder::HolderError;
use crate::session_msg::ERR_RESTART_FAILED;

/// The descriptors of one holder state document, owned by the new image of
/// a restart in place.
///
/// A descriptor that no part of the import takes closes at the drop of the
/// set.
#[derive(Debug, Default)]
pub struct Inherited {
    /// The owned descriptors, keyed by the number of the document.
    fds: BTreeMap<RawFd, OwnedFd>,
}

impl Inherited {
    /// Take each descriptor number of `numbers` as an owned value.
    ///
    /// A number that is not open refuses the take. A number that comes
    /// twice refuses it too. The descriptors that the call took before the
    /// refusal close.
    ///
    /// # Safety
    ///
    /// Each open number of `numbers` names a descriptor that no value of
    /// this process owns. The exec of a restart in place gives exactly
    /// that, before the new image opens a descriptor of its own.
    pub unsafe fn take(numbers: &[RawFd]) -> Result<Self, HolderError> {
        let mut fds = BTreeMap::new();
        for &fd in numbers {
            if fds.contains_key(&fd) {
                return Err(refused(format_args!("the descriptor {fd} comes twice")));
            }
            // SAFETY: `fcntl` takes plain numbers and touches no memory of
            // this process. A closed number gives an error.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
                return Err(refused(format_args!("the descriptor {fd} is not open")));
            }
            // SAFETY: the number is open, and the contract of this call
            // gives it no other owner. The set holds it once.
            fds.insert(fd, unsafe { OwnedFd::from_raw_fd(fd) });
        }
        Ok(Self { fds })
    }

    /// Hold descriptors that this process opened, for a test.
    #[cfg(test)]
    pub(crate) fn from_owned(fds: impl IntoIterator<Item = OwnedFd>) -> Self {
        use std::os::fd::AsRawFd;
        Self {
            fds: fds.into_iter().map(|fd| (fd.as_raw_fd(), fd)).collect(),
        }
    }

    /// Borrow the descriptor of the number `fd`, for a check.
    pub fn get(&self, fd: RawFd) -> Result<BorrowedFd<'_>, HolderError> {
        self.fds
            .get(&fd)
            .map(AsFd::as_fd)
            .ok_or_else(|| missing(fd))
    }

    /// Take the descriptor of the number `fd` out of the set.
    ///
    /// A number that the set does not hold gives an error. A second take
    /// of one number thus gives an error too.
    pub fn remove(&mut self, fd: RawFd) -> Result<OwnedFd, HolderError> {
        self.fds.remove(&fd).ok_or_else(|| missing(fd))
    }

    /// The number of descriptors that the set still holds.
    pub fn len(&self) -> usize {
        self.fds.len()
    }

    /// Report whether the set holds no descriptor.
    pub fn is_empty(&self) -> bool {
        self.fds.is_empty()
    }
}

/// The refusal of a number that the set does not hold.
fn missing(fd: RawFd) -> HolderError {
    refused(format_args!("the descriptor {fd} is not in the taken set"))
}

/// A refusal of the load with the code [`ERR_RESTART_FAILED`].
pub(crate) fn refused(reason: impl fmt::Display) -> HolderError {
    HolderError::Restore {
        reason: format!("{reason} ({ERR_RESTART_FAILED})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// A closed number refuses the take, and a number that comes twice
    /// refuses it too. Each open number is taken once: a second removal
    /// gives an error.
    ///
    /// Falsification: let the take skip its test of an open number. The
    /// closed number is then taken, and the first assertion goes RED.
    #[test]
    fn the_take_refuses_a_closed_number_and_takes_each_number_once() {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let closed = {
            let gone = std::fs::File::open("/dev/null").expect("the null device must open");
            gone.as_raw_fd()
        };
        // SAFETY: the number is closed, so the take must refuse it before
        // it takes any ownership.
        let refused = unsafe { Inherited::take(&[closed]) }.expect_err("a closed number");
        assert_eq!(
            refused.to_string(),
            format!(
                "the holder state does not load: the descriptor {closed} is not open (restart_failed)"
            )
        );

        let copy = file
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let number = copy.as_raw_fd();
        // The set takes the number. The copy is no longer the owner.
        std::mem::forget(copy);
        // SAFETY: the copy above was given up, so the set is the only
        // owner of the number.
        let refused =
            unsafe { Inherited::take(&[number, number]) }.expect_err("a number that comes twice");
        assert!(refused.to_string().contains("comes twice"), "{refused}");
        // The refusal closed the number that it took.
        // SAFETY: `fcntl` takes plain numbers and touches no memory.
        assert_eq!(unsafe { libc::fcntl(number, libc::F_GETFD) }, -1);

        let copy = file
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let number = copy.as_raw_fd();
        std::mem::forget(copy);
        // SAFETY: as above.
        let mut taken = unsafe { Inherited::take(&[number]) }.expect("an open number");
        assert_eq!(taken.len(), 1);
        assert!(taken.get(number).is_ok());
        let owned = taken.remove(number).expect("the first removal");
        assert_eq!(owned.as_raw_fd(), number);
        assert!(taken.remove(number).is_err(), "a second removal");
        assert!(taken.is_empty());
    }
}
