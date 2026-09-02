//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it can be counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::polytime_machine_host::options::NativeMachineOptions;
use ::std::sync::OnceLock;

/// How much guest memory this process reserved for an emitted image.
///
/// The dispatcher an emitted body reaches the host through is handed the base
/// of that memory and not its length, and a bound it cannot see is a bound it
/// cannot check. The reservation is the one place the length is known, so it
/// is left here when it is made and read back where it is needed.
static GUEST_MEMORY_BYTES: OnceLock<usize> = OnceLock::new();

/// What the machine is told about how to emit.
///
/// The emitter and the dispatcher have to agree on the status words, and they
/// read them from the same command line and the same environment. Reading it
/// once is what keeps a host call off the path that parses one.
static MACHINE_OPTIONS: OnceLock<NativeMachineOptions> = OnceLock::new();

/// Answers how much guest memory is reserved, and nothing before it is.
#[inline]
pub(crate) fn guest_memory_bytes() -> Option<usize> {
    GUEST_MEMORY_BYTES.get().copied()
}

/// Answers what the machine is told, reading it the first time it is asked.
#[inline]
pub(crate) fn machine_options() -> NativeMachineOptions {
    *MACHINE_OPTIONS.get_or_init(NativeMachineOptions::default)
}

/// Records how much guest memory a reservation covers.
///
/// The first answer stands. A second reservation in one process would be a
/// second image at the same fixed address, which the address space refuses
/// before this would have to.
#[inline]
pub(crate) fn set_guest_memory_bytes(bytes: usize) {
    let _ = GUEST_MEMORY_BYTES.set(bytes);
}
