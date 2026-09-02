//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it can be counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::polytime_machine_host::options::NativeMachineOptions;
use ::std::{cell::Cell, sync::OnceLock, thread_local};

thread_local! {
    /// How much guest memory this thread reserved for an emitted image.
    ///
    /// The dispatcher an emitted body reaches the host through is handed the
    /// base of that memory and no length, and a bound it cannot see is a bound
    /// it cannot check. The reservation is the one place the length is known,
    /// so it is left here where it is made and read back where it is needed.
    ///
    /// Thread local, because a guest runs on each thread with its own mapping.
    /// One length shared across threads hands the second thread's dispatcher
    /// the first thread's bound, and a bound that names another mapping admits
    /// every access the two mappings differ by.
    static GUEST_MEMORY_BYTES: Cell<Option<usize>> = const { Cell::new(None) };
}

/// What the machine is told about how to emit.
///
/// The emitter and the dispatcher have to agree on the status words, and they
/// read them from the same command line and the same environment. Reading it
/// once is what keeps a host call off the path that parses one.
///
/// Process wide and no thread local, because the command line is one for the
/// whole process and every thread would parse the same answer.
static MACHINE_OPTIONS: OnceLock<NativeMachineOptions> = OnceLock::new();

/// Answers how much guest memory this thread reserved, and nothing before it
/// reserves any.
#[inline]
pub(crate) fn guest_memory_bytes() -> Option<usize> {
    GUEST_MEMORY_BYTES.get()
}

/// Answers what the machine is told, reading it the first time it is asked.
#[inline]
pub(crate) fn machine_options() -> NativeMachineOptions {
    *MACHINE_OPTIONS.get_or_init(NativeMachineOptions::default)
}

/// Records how much guest memory this thread's reservation covers.
///
/// The latest answer stands, because a thread that maps again has released
/// what it held and the length that matters is the one its guest is running
/// against.
#[inline]
pub(crate) fn set_guest_memory_bytes(bytes: usize) {
    GUEST_MEMORY_BYTES.set(Some(bytes));
}
