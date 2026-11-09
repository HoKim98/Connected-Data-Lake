//! Linear memory of the host machine, one mapping whose bytes past the end of
//! linear memory trap at every access, and the action of the faults of the
//! process, which turns each fault of the native code of a run inside that
//! mapping into the trap of the run.

use ::core::{
    cell::{Cell, SyncUnsafeCell},
    mem::{MaybeUninit, transmute, zeroed},
    ops::{Deref, DerefMut},
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU8, Ordering},
};
use ::libc::{
    PROT_READ, PROT_WRITE, REG_RDI, REG_RIP, SA_SIGINFO, SIG_DFL, SIG_IGN,
    SIGBUS, SIGSEGV, c_int, c_void, sigaction, siginfo_t, ucontext_t,
};
use ::polytime_core::{Result, consts::PAGE};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    Code, State,
    consts::{GUARD, NATIVE, RESERVE},
};

/// The state of the native run of this thread, zero outside every run.
#[thread_local]
static RUN: Cell<usize> = Cell::new(0);

/// Whether the process holds the fault action of the machine: zero ahead of
/// the hold, one during it and two past it.
static HELD: AtomicU8 = AtomicU8::new(0);

/// The fault actions ahead of the action of the machine, of `SIGSEGV` and of
/// `SIGBUS`.
static BEFORE: SyncUnsafeCell<[MaybeUninit<sigaction>; 2]> =
    SyncUnsafeCell::new([MaybeUninit::uninit(), MaybeUninit::uninit()]);

/// Linear memory: the bytes from the address of one mapping on, which spans
/// the capacity linear memory grows in and `GUARD` bytes past it, every byte
/// past the end of linear memory open to zero accesses.
#[derive(Debug, Default)]
pub(crate) struct Linear {
    /// The mapping.
    mapping: Option<Code>,
    /// The bytes linear memory spans.
    length: usize,
    /// The bytes linear memory grows to at most.
    capacity: usize,
}

impl Linear {
    /// Maps linear memory of `bytes` bytes, which grows in place up to the
    /// greater of `bytes` and `RESERVE`.
    pub(crate) fn map(bytes: usize) -> Result<Self> {
        let capacity = bytes.max(RESERVE);
        let Some(length) = capacity.checked_add(GUARD) else {
            bail!(OutOfMemory, "{bytes} bytes pass the memory of the host")
        };
        let mut linear = Self {
            mapping: Some(crate::reserve(length)?),
            length: 0,
            capacity,
        };
        if linear.open(bytes).is_none() {
            bail!(OutOfMemory, "the host maps zero pages for {bytes} bytes")
        }
        Ok(linear)
    }

    /// Grows linear memory by `pages` in place and answers the count of pages
    /// before, or `None` past the capacity.
    pub(crate) fn grow(&mut self, pages: u64) -> Option<u64> {
        let before = self.length.to_u64() / PAGE;
        let extra = usize::try_from(pages.checked_mul(PAGE)?).ok()?;
        self.open(extra)?;
        Some(before)
    }

    /// Answers the bytes of the mapping, past which every access stays
    /// outside linear memory.
    pub(crate) fn reach(&self) -> u64 {
        self.mapping.as_ref().map_or(0, |each| each.length.to_u64())
    }

    /// Opens `extra` bytes past the end to reads and writes, inside the
    /// capacity.
    fn open(&mut self, extra: usize) -> Option<()> {
        let total = self.length.checked_add(extra)?;
        let at = self.mapping.as_ref()?.at + self.length;
        if total > self.capacity {
            return None;
        }
        let place = ptr::with_exposed_provenance_mut::<c_void>(at);
        let protection = PROT_READ | PROT_WRITE;
        // SAFETY: the mapping spans the capacity, the bytes past the end
        // among it, and a page of linear memory spans whole pages of the host.
        let opened = extra == 0
            || unsafe { ::libc::mprotect(place, extra, protection) } == 0;
        opened.then(|| self.length = total)
    }

    /// Answers the address of the first byte.
    fn at(&self) -> *mut u8 {
        let at = self.mapping.as_ref().map(|each| each.at);
        at.map_or(NonNull::dangling().as_ptr(), |at| {
            ptr::with_exposed_provenance_mut(at)
        })
    }
}

/// Reads the bytes of linear memory.
impl Deref for Linear {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the mapping spans `length` bytes open to reads and writes
        // from its address on, and the borrow of the bytes holds the borrow
        // of linear memory.
        unsafe { slice::from_raw_parts(self.at(), self.length) }
    }
}

/// Writes the bytes of linear memory.
impl DerefMut for Linear {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: the mapping spans `length` bytes open to reads and writes
        // from its address on, and the borrow of the bytes holds the borrow
        // of linear memory.
        unsafe { slice::from_raw_parts_mut(self.at(), self.length) }
    }
}

/// Holds the fault action of the machine for the process, once, ahead of
/// every native run.
pub(crate) fn hold() {
    let (fresh, held) = (0, 2);
    let order = (Ordering::AcqRel, Ordering::Acquire);
    if HELD.compare_exchange(fresh, 1, order.0, order.1) != Ok(fresh) {
        while HELD.load(Ordering::Acquire) != held {
            ::core::hint::spin_loop();
        }
        return;
    }
    let before = BEFORE.get().cast::<sigaction>();
    for (k, signal) in [SIGSEGV, SIGBUS].into_iter().enumerate() {
        // SAFETY: a zeroed action names zero flags and an empty mask.
        let mut action: sigaction = unsafe { zeroed() };
        action.sa_sigaction = self::action();
        action.sa_flags = SA_SIGINFO;
        // SAFETY: the hold runs once, ahead of every reader of the fault
        // actions before it, and each pointer names one action.
        unsafe { ::libc::sigaction(signal, &raw const action, before.add(k)) };
    }
    HELD.store(held, Ordering::Release);
}

/// Runs `run` with `state` as the state of the native run of this thread.
pub(crate) fn within<T>(state: *mut State, run: impl FnOnce() -> T) -> T {
    let outer = RUN.replace(state.expose_provenance());
    let answer = run();
    RUN.set(outer);
    answer
}

/// The fault action of the machine: a fault of the native code of the run of
/// this thread inside linear memory leaves the run through its trap entry,
/// and every other fault reaches the action ahead of this one.
extern "C" fn fault(signal: c_int, info: *mut siginfo_t, context: *mut c_void) {
    let state = ptr::with_exposed_provenance_mut::<State>(RUN.get());
    // SAFETY: the run of this thread borrows the state, and the kernel hands
    // the fault its information and its context.
    let (state, frame) =
        unsafe { (state.as_ref(), context.cast::<ucontext_t>().as_mut()) };
    if let (Some(state), Some(frame)) = (state, frame) {
        // SAFETY: the kernel hands a fault of memory its address.
        let address = unsafe { (*info).si_addr() }.expose_provenance();
        let gregs = &mut frame.uc_mcontext.gregs;
        let rip = REG_RIP.cast_unsigned().to_usize();
        let at = usize::try_from(gregs[rip]).unwrap_or(0);
        let memory = state.native.memory;
        let reach = memory..memory + state.linear.reach().to_usize();
        let (start, end) = state.code;
        if reach.contains(&address) && (start..end).contains(&at) {
            let state = ptr::from_ref(state).expose_provenance();
            gregs[rip] = (start + NATIVE.len()).to_u64().cast_signed();
            gregs[REG_RDI.cast_unsigned().to_usize()] =
                state.to_u64().cast_signed();
            return;
        }
    }
    let k = usize::from(signal == SIGBUS);
    // SAFETY: the hold wrote both actions ahead of this action.
    let before = unsafe { (*BEFORE.get())[k].assume_init_ref() };
    match before.sa_sigaction {
        SIG_DFL | SIG_IGN => {
            // SAFETY: the action names the default the fault takes again.
            unsafe { ::libc::sigaction(signal, before, ptr::null_mut()) };
        }
        handler if before.sa_flags & SA_SIGINFO != 0 => {
            // SAFETY: an action of `SA_SIGINFO` names a handler of three
            // parameters.
            let handler: extern "C" fn(c_int, *mut siginfo_t, *mut c_void) =
                unsafe { transmute(handler) };
            handler(signal, info, context);
        }
        handler => {
            // SAFETY: an action without `SA_SIGINFO` names a handler of one
            // parameter.
            let handler: extern "C" fn(c_int) = unsafe { transmute(handler) };
            handler(signal);
        }
    }
}

/// Answers the address of the fault action.
#[expect(
    clippy::as_conversions,
    reason = "`as` takes the address of a function"
)]
fn action() -> usize {
    (self::fault as *const ()).expose_provenance()
}
