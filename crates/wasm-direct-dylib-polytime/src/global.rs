//! Every `static` this crate defines.
//!
//! Process-wide mutable state is the thing hardest to reason about, so it is
//! gathered where it is counted. A crate with none keeps this module
//! anyway: an empty file states that the crate has no process-wide state, and
//! that is worth saying explicitly rather than leaving a reader to search.

use ::polytime_machine_host::NativeMachine;
use ::std::{cell::Cell, sync::OnceLock, thread_local};

/// The address an emitted guest reads its linear memory's base from.
///
/// A word in the calling thread's block with a symbol on it, because that is
/// the only shape a linked guest reads. One per thread for the reason the
/// register file is: each thread maps its own guest memory, and one word
/// shared across threads hands every guest the place the last thread to map
/// chose. It is a window and no store: the reservation this crate makes owns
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
/// produces.
#[thread_local]
#[unsafe(export_name = ::polytime_machine_host::library::linear_memory_base_symbol!())]
static GUEST_MEMORY_BASE: Cell<usize> = Cell::new(0);

thread_local! {
    /// How much guest memory this thread reserved for an emitted image.
    ///
    /// The dispatcher an emitted body reaches the host through is handed the
    /// base of that memory and no length, and a bound it sees is the only bound
    /// it checks. The reservation is the one place the length is known,
    /// so it is left here where it is made and read back where it is needed.
    ///
    /// Thread local, because a guest runs on each thread with its own mapping.
    /// One length shared across threads hands the second thread's dispatcher
    /// the first thread's bound, and a bound that names another mapping admits
    /// every access the two mappings differ by.
    static GUEST_MEMORY_BYTES: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The status words an emitted body answers, as the host machine states them.
///
/// The emitter and the dispatcher have to agree on the status words, and both
/// read them off the host machine's own settings. Reading them once is what
/// keeps a host call off the path that builds a machine.
///
/// Process wide and no thread local, because the host machine is one for the
/// whole process and every thread would read the same answer.
static MACHINE_STATUSES: OnceLock<MachineStatuses> = OnceLock::new();

/// The status words [`MACHINE_STATUSES`] holds.
#[derive(Copy, Clone, Debug)]
pub(crate) struct MachineStatuses {
    /// The status a body answers when it ran to its end.
    pub(crate) status_returned: u32,
    /// The status a body answers when it reached a trap.
    pub(crate) status_trapped: u32,
    /// The status a resident offload entry answers when the call stays with
    /// its source body.
    pub(crate) status_declined: u64,
}

/// Answers how much guest memory this thread reserved, and nothing before it
/// reserves any.
#[inline]
pub(crate) fn guest_memory_bytes() -> Option<usize> {
    GUEST_MEMORY_BYTES.get()
}

/// Answers where the guest's memory stands, and nothing while none is mapped.
///
/// The window, read. A caller inside the host holds no reservation to ask,
/// so this is how the mapping's own state reaches it. The `Option` makes
/// "nothing is mapped" a case such a caller answers, where a bare address
/// would leave it one more number to reach.
#[inline]
pub(crate) fn linear_memory_base() -> Option<usize> {
    match GUEST_MEMORY_BASE.get() {
        0 => None,
        base => Some(base),
    }
}

/// Answers the status words of the host machine, reading them the first time
/// they are asked for.
#[inline]
pub(crate) fn machine_statuses() -> MachineStatuses {
    *MACHINE_STATUSES.get_or_init(|| {
        let machine = NativeMachine::default();
        MachineStatuses {
            status_returned: machine.status_returned,
            status_trapped: machine.status_trapped,
            status_declined: machine.status_declined,
        }
    })
}

/// Opens the window on `base`.
///
/// Reached from the one transition that maps, so the window and the mapping
/// open together.
#[inline]
pub(crate) fn publish_linear_memory_base(base: usize) {
    GUEST_MEMORY_BASE.set(base);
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
