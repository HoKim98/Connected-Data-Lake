//! Linear memory of the host machine, one mapping whose bytes past the end of
//! linear memory trap at every access, and the action of the faults of the
//! process, which turns each fault of the native code of a run inside that
//! mapping or in the guard pages of the stack of the machine into the trap of
//! the run: the exception of a trap, which the unwind tables of the native
//! code carry out to the entry of the run.

use ::core::{
    cell::{Cell, SyncUnsafeCell, UnsafeCell},
    mem::{MaybeUninit, size_of, transmute, zeroed},
    ops::{Deref, DerefMut},
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU8, Ordering},
};

use ::libc::{c_int, c_void, sigaction, siginfo_t, ucontext_t};
use ::polytime_core::{
    Result,
    consts::{GAP, PAGE},
    machine::Native,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    Code, State,
    consts::{
        BELOW, CLASS, DISCARD, FENCE, GUARD, MADV_DONTNEED, PROT_READ,
        PROT_WRITE, REG_RIP, REG_RSP, RESERVE, ROOM, SA_ONSTACK, SA_SIGINFO,
        SIG_DFL, SIG_IGN, SIGBUS, SIGSEGV,
    },
};

/// The state of the native run of this thread, zero outside every run.
#[thread_local]
static RUN: Cell<usize> = Cell::new(0);

/// The exception of a trap of this thread, which every unwind of a trap
/// raises in place.
#[thread_local]
static TRAPPED: UnsafeCell<Exception> = UnsafeCell::new(Exception {
    class: CLASS,
    cleanup: 0,
    private: [0; 2],
});

/// Whether the process holds the fault action of the machine: zero ahead of
/// the hold, one during it and two past it.
static HELD: AtomicU8 = AtomicU8::new(0);

/// The fault actions ahead of the action of the machine, of `SIGSEGV` and of
/// `SIGBUS`.
static BEFORE: SyncUnsafeCell<[MaybeUninit<sigaction>; 2]> =
    SyncUnsafeCell::new([MaybeUninit::uninit(), MaybeUninit::uninit()]);

/// The exception object of the unwinder of the System V ABI.
#[repr(C, align(16))]
struct Exception {
    /// The class that names the raiser.
    class: u64,
    /// The address of the function that deletes the exception, zero here.
    cleanup: usize,
    /// The words the unwinder keeps.
    private: [usize; 2],
}

unsafe extern "C-unwind" {
    /// Unwinds the frames of the stack up to the first frame that catches
    /// `exception`, and returns where zero frames catch it.
    fn _Unwind_RaiseException(exception: *mut Exception) -> c_int;
}

/// Linear memory: the bytes of one mapping past its first pages, which end in
/// the [`Native`] words and hold the bits of the globals `GAP` bytes below
/// them, the mapping spanning the capacity linear memory grows in and `GUARD`
/// bytes past it, every byte past the end of linear memory open to zero
/// accesses.
#[derive(Debug, Default)]
pub(crate) struct Linear {
    /// The mapping.
    mapping: Option<Code>,
    /// The bytes linear memory spans.
    length: usize,
    /// The bytes linear memory grows to at most.
    capacity: usize,
    /// The bytes of the mapping below linear memory, whole pages of `BELOW`
    /// bytes.
    below: usize,
}

impl Linear {
    /// Maps linear memory of `bytes` bytes, which grows in place up to the
    /// greater of `bytes` and `RESERVE`, below it the bits of `globals`
    /// globals.
    pub(crate) fn map(bytes: usize, globals: usize) -> Result<Self> {
        let capacity = bytes.max(RESERVE);
        let below = self::held(globals).next_multiple_of(BELOW);
        let Some(length) = capacity.checked_add(GUARD + below) else {
            bail!(OutOfMemory, "{bytes} bytes pass the memory of the host")
        };
        let mut linear = Self {
            mapping: Some(crate::reserve(length)?),
            length: 0,
            capacity,
            below,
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
        let reach = self.mapping.as_ref().map(|each| each.length - self.below);
        reach.unwrap_or(0).to_u64()
    }

    /// Answers the bits of the `count` globals, which end `GAP` bytes below
    /// the [`Native`] words.
    pub(crate) fn bits(&mut self, count: usize) -> &mut [u64] {
        if self.mapping.is_none() {
            return &mut [];
        }
        // SAFETY: the mapping opens its bytes below linear memory to reads
        // and writes, the bits of `count` globals among them, on a bound of
        // eight bytes.
        unsafe {
            let at = self.at().sub(self::held(count)).cast();
            slice::from_raw_parts_mut(at, count)
        }
    }

    /// Writes `native` into the words right below linear memory.
    pub(crate) fn hold(&mut self, native: Native) {
        if self.mapping.is_some() {
            // SAFETY: the mapping opens the pages below linear memory to reads
            // and writes, the words aligned at its end.
            unsafe { self.at().cast::<Native>().sub(1).write(native) };
        }
    }

    /// Opens `extra` bytes past the end to reads and writes, inside the
    /// capacity, and the pages below linear memory with the first bytes.
    fn open(&mut self, extra: usize) -> Option<()> {
        let total = self.length.checked_add(extra)?;
        let at = self.mapping.as_ref()?.at + self.below + self.length;
        if total > self.capacity {
            return None;
        }
        let (at, extra) = match self.length {
            0 => (at - self.below, extra + self.below),
            _ => (at, extra),
        };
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
        let at = self.mapping.as_ref().map(|each| each.at + self.below);
        at.map_or(NonNull::dangling().as_ptr(), |at| {
            ptr::with_exposed_provenance_mut(at)
        })
    }
}

/// Answers the bytes below linear memory the [`Native`] words and the bits of
/// `globals` globals `GAP` bytes below them span.
fn held(globals: usize) -> usize {
    size_of::<Native>() + GAP.to_usize() + 8 * globals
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
        action.sa_flags = SA_ONSTACK | SA_SIGINFO;
        // SAFETY: the hold runs once, ahead of every reader of the fault
        // actions before it, and each pointer names one action.
        unsafe { ::libc::sigaction(signal, &raw const action, before.add(k)) };
    }
    HELD.store(held, Ordering::Release);
}

/// Runs `run` with `state` as the state of the native run of this thread,
/// which stands at zero past it.
pub(crate) fn within<T>(state: *mut State, run: impl FnOnce() -> T) -> T {
    RUN.set(state.expose_provenance());
    let answer = run();
    RUN.set(0);
    answer
}

/// Runs `run`, an answer of the consumer, which enters runs of its own on this
/// thread, and keeps the state of the native run of this thread across it.
pub(crate) fn kept<T>(run: impl FnOnce() -> T) -> T {
    let outer = RUN.get();
    let answer = run();
    RUN.set(outer);
    answer
}

/// Answers the state of the native run of this thread, which each entry of
/// native code serves.
pub(crate) fn state<'s>() -> &'s mut State {
    let state = ptr::with_exposed_provenance_mut::<State>(RUN.get());
    // SAFETY: an entry of native code runs inside the run of this thread,
    // which borrows the state whole.
    unsafe { &mut *state }
}

/// The trap entry of native code, which raises the exception of a trap of
/// this thread.
pub(crate) extern "C-unwind" fn raise(_native: *mut Native) {
    // SAFETY: the exception of this thread lies in place for every unwind,
    // and the unwind tables of the native code span each frame of the run.
    unsafe { _Unwind_RaiseException(TRAPPED.get()) };
    ::wasm_direct_core::intrinsics::abort()
}

/// The fault action of the machine, on the alternate signal stack of the
/// thread: a fault of the run of this thread in the guard pages of the stack
/// of the machine opens them, a fault of its native code there or inside
/// linear memory resumes the run at the fault entry as a call of the faulting
/// instruction, and every other fault reaches the action ahead of this one.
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
        let native = (start..end).contains(&at);
        let bottom = state.native.limit - ROOM;
        let fenced = (bottom..bottom + FENCE).contains(&address);
        if fenced && self::fence(bottom, PROT_READ | PROT_WRITE) && !native {
            return;
        }
        if (reach.contains(&address) || fenced) && native {
            let rsp = REG_RSP.cast_unsigned().to_usize();
            let below = usize::try_from(gregs[rsp]).unwrap_or(0) - 8;
            let below = ptr::with_exposed_provenance_mut::<usize>(below);
            // SAFETY: the stack of the run spans the word below its pointer,
            // which the frame of the faulting function leaves to its calls.
            unsafe { below.write(at) };
            gregs[rsp] = below.expose_provenance().to_u64().cast_signed();
            gregs[rip] = self::entry().to_u64().cast_signed();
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

/// Sets `protection` on the guard pages of the stack of the machine whose
/// bottom is `bottom`, and answers whether they take it.
pub(crate) fn fence(bottom: usize, protection: c_int) -> bool {
    let at = ptr::with_exposed_provenance_mut::<c_void>(bottom);
    // SAFETY: the stack of the machine spans its guard pages.
    unsafe { ::libc::mprotect(at, FENCE, protection) == 0 }
}

/// Writes the low byte of `value` into the `length` bytes from `to` on as
/// `memset` of the C library, where a fill of zero over `DISCARD` bytes or
/// more hands each whole page of the host, `BELOW` bytes, of its region back
/// to the kernel, whose next touch of the page reads zeros, and writes the
/// bytes around them.
pub(crate) unsafe extern "C" fn set(
    to: *mut c_void,
    value: c_int,
    length: usize,
) -> *mut c_void {
    let start = to.addr().next_multiple_of(BELOW);
    let end = (to.addr() + length) / BELOW * BELOW;
    let (head, tail) = (start - to.addr(), to.addr() + length - end);
    // SAFETY: the native code passes the `length` bytes from `to` on it
    // writes, in private mappings that hold each page between them whole.
    unsafe {
        if value == 0
            && length >= DISCARD
            && ::libc::madvise(to.add(head), end - start, MADV_DONTNEED) == 0
        {
            ::libc::memset(to, 0, head);
            ::libc::memset(to.add(end - to.addr()), 0, tail);
            return to;
        }
        ::libc::memset(to, value, length)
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

/// Answers the address of the fault entry.
#[expect(
    clippy::as_conversions,
    reason = "`as` takes the address of a function"
)]
fn entry() -> usize {
    (self::faulted as *const ()).expose_provenance()
}

/// The fault entry, which a fault resumes its run at as a call of the faulting
/// instruction and which raises the trap of the run over a stack aligned for a
/// call. Its unwind table names it a signal frame, so the unwinder reads the
/// frame of the faulting instruction at that instruction itself. A host of
/// another architecture raises the trap of the run from the entry itself.
#[cfg_attr(target_arch = "x86_64", unsafe(naked))]
extern "C-unwind" fn faulted() {
    cfg_select! {
        target_arch = "x86_64" => {
            ::core::arch::naked_asm!(
                ".cfi_startproc",
                ".cfi_signal_frame",
                "push rbp",
                ".cfi_def_cfa_offset 16",
                ".cfi_offset rbp, -16",
                "mov rbp, rsp",
                ".cfi_def_cfa_register rbp",
                "and rsp, -16",
                "call {raise}",
                "ud2",
                ".cfi_endproc",
                raise = sym self::raise,
            )
        }
        _ => self::raise(ptr::null_mut()),
    }
}
