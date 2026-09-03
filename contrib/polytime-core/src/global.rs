//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it can be counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::core::sync::atomic::{AtomicUsize, Ordering};

/// How many bytes of private stack this run was answered, once it has asked.
///
/// The figure belongs to the host and not to this build, so it is read from
/// the host and remembered rather than written down. It is remembered because
/// reading it is a system call and the address resolution of every stepped
/// guest access would otherwise repeat one: the host cannot change its answer
/// while this process stands, so the first answer is the only answer.
///
/// Zero says the host has not been asked yet, and it can say nothing else: a
/// private stack of no bytes is no stack at all, so a host that lends none and
/// a host not yet asked are the same case, and asking such a host a second
/// time costs one call on a run that places no guest either way.
///
/// Relaxed on both sides, because the word carries no other state with it. Two
/// threads racing to ask both read one unchanging host and write the same
/// figure, so a reader sees either nothing yet or the answer, and never a
/// third thing.
static GUEST_STACK_BYTES: AtomicUsize = AtomicUsize::new(0);

/// What the host answered, or nothing while it has not been asked.
#[inline]
pub(crate) fn remembered_stack_bytes() -> Option<usize> {
    match GUEST_STACK_BYTES.load(Ordering::Relaxed) {
        0 => None,
        bytes => Some(bytes),
    }
}

/// Keeps what the host answered, for every later caller of this run.
#[inline]
pub(crate) fn remember_stack_bytes(bytes: usize) {
    GUEST_STACK_BYTES.store(bytes, Ordering::Relaxed);
}
