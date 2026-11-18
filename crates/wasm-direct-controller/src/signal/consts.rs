//! The stop of the signal owner.

/// The stops the pipe of the signal owner holds at once: its one stop, one
/// byte of `None` (a message of zero bytes ends each read at once).
pub(super) const QUEUE: i32 = 1;
