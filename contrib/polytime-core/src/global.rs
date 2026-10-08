//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where a reader counts it. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::core::sync::atomic::{AtomicUsize, Ordering};

/// How many bytes of private stack this run was answered, once it has asked.
///
/// The figure belongs to the host and stays outside this build, so it is read
/// from the host and remembered rather than written down. It is remembered
/// because reading it is a system call and the address resolution of every
/// stepped guest access would otherwise repeat one: the host keeps its answer
/// while this process stands, so the first answer is the only answer.
///
/// Zero stands for a host still unasked and for a host that lends no stack
/// alike: a private stack of zero bytes is absent, so the two are the same
/// case, and asking such a host a second time costs one call on a run that
/// places no guest either way.
///
/// Relaxed on both sides, because the word carries no other state with it. Two
/// threads racing to ask both read one unchanging host and write the same
/// figure, so a reader sees either the unasked zero or the answer, and those
/// two alone.
static GUEST_STACK_BYTES: AtomicUsize = AtomicUsize::new(0);

/// What the host answered, or `None` while it is still unasked.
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
