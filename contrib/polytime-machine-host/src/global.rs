//! Every `static` this crate defines.
//!
//! State that outlives a call is the thing hardest to reason about, so it is
//! gathered where it can be counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has none, and that is worth
//! saying explicitly rather than leaving a reader to search.

use ::core::cell::Cell;

/// The address an emitted guest reads its linear memory's base from.
///
/// A word in the calling thread's block with a symbol on it, because that is
/// the only shape a linked guest reads. One per thread for the reason the
/// register file is: each thread maps its own guest memory, and one word
/// shared across threads hands every guest the place the last thread to map
/// chose. It is a window and no store: `GuestMapping` owns
/// the value, opens the window where it maps and closes it where it drops, and
/// nothing else writes it.
///
/// One window per thread. A guest runs on the thread that entered it and holds
/// its own memory, so a single word would hand every thread the address the
/// thread that mapped last wrote, and one thread's release would send another
/// thread's guest to address zero. A thread-local needs no atomic either:
/// the only writer of a thread's word is that thread.
///
/// Zero closes the window. The first page is mapped in no process this runs
/// in, so no mapping answers zero and the number stands for nothing a mapping
/// could be.
#[thread_local]
#[unsafe(export_name = "wasm-direct::polytime::linear-memory-base")]
static GUEST_MEMORY_BASE: Cell<usize> = Cell::new(0);

/// Opens the window on `base`.
///
/// Reached from the one transition that maps, so the window and the mapping
/// open together.
#[inline]
pub(crate) fn publish_linear_memory_base(base: usize) {
    GUEST_MEMORY_BASE.set(base);
}

/// Closes the window.
///
/// Reached from the one transition that releases, and before the reservation
/// goes: a window left open over a released reservation shows an address that
/// maps nothing, and an emitted guest reading it forms every access against
/// memory the kernel has taken back.
#[inline]
pub(crate) fn withdraw_linear_memory_base() {
    GUEST_MEMORY_BASE.set(0);
}

/// Answers where the guest's memory stands, and nothing while none is mapped.
///
/// The window, read. A caller inside the machine holds no `GuestMapping` to
/// ask, so this is how the mapping's own state reaches it. The `Option` makes
/// "nothing is mapped" a case such a caller answers, where a bare address
/// would leave it one more number to reach.
#[inline]
pub fn linear_memory_base() -> Option<usize> {
    match GUEST_MEMORY_BASE.get() {
        0 => None,
        base => Some(base),
    }
}
