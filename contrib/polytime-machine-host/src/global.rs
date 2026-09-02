//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it can be counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::core::sync::atomic::{AtomicUsize, Ordering};

/// The address an emitted guest reads its linear memory's base from.
///
/// A word at a fixed place with a symbol on it, because that is the only shape
/// a linked guest can read. It is a window and no store: `GuestMapping` owns
/// the value, opens the window where it maps and closes it where it drops, and
/// nothing else writes it.
///
/// Zero closes the window. The first page is mapped in no process this runs
/// in, so no mapping answers zero and the number stands for nothing a mapping
/// could be.
#[unsafe(export_name = "wasm-direct::polytime::linear-memory-base")]
static GUEST_MEMORY_BASE: AtomicUsize = AtomicUsize::new(0);

/// Opens the window on `base`.
///
/// Reached from the one transition that maps, so the window and the mapping
/// open together.
#[inline]
pub(crate) fn publish_linear_memory_base(base: usize) {
    GUEST_MEMORY_BASE.store(base, Ordering::Release);
}

/// Closes the window.
///
/// Reached from the one transition that releases, and before the reservation
/// goes: a window left open over a released reservation shows an address that
/// maps nothing, and an emitted guest reading it forms every access against
/// memory the kernel has taken back.
#[inline]
pub(crate) fn withdraw_linear_memory_base() {
    GUEST_MEMORY_BASE.store(0, Ordering::Release);
}

/// Answers where the guest's memory stands, and nothing while none is mapped.
///
/// The window, read. A caller inside the machine holds no `GuestMapping` to
/// ask, so this is how the mapping's own state reaches it. The `Option` makes
/// "nothing is mapped" a case such a caller answers, where a bare address
/// would leave it one more number to reach.
#[inline]
pub fn linear_memory_base() -> Option<usize> {
    match GUEST_MEMORY_BASE.load(Ordering::Acquire) {
        0 => None,
        base => Some(base),
    }
}
