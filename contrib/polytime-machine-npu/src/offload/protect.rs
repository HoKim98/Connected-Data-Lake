//! Page protection of the guest bytes a device call holds.
//!
//! A guest page that holds bytes of a device record carries `PROT_NONE`. A
//! CPU access to it faults; the handler brings the records on that page back
//! over D2H, opens the page and the access runs again. Guest code that
//! touches no device-held page runs with no emitted check. Runtime code
//! inside [`Busy`] opens a faulting page for the rest of its operation, and
//! `Execution::settle` closes every page that still holds device bytes.
//!
//! A guest access that names one memory operand and reaches no record byte
//! of its closed page ([`access_width`]) runs as one single step over the
//! opened page, which closes again at the trap: the page's device bytes stay
//! on the device. [`STEP_BUDGET`] steps per page between two device calls
//! bound it; further faults bring the page back.
//!
//! A page of a read-only device input carries `PROT_READ` (sealed): a write
//! to it faults once, opens the page and advances the seal epoch, so an
//! unchanged input costs its call no write scan.
//!
//! The page table leads the kernel when a page closes or seals and follows
//! it when a page opens, so a fault that reads an open page in the table
//! met the page before it opened: the access runs again. Guest threads
//! fault on one record's pages together while one of them brings it back.

use alloc::{boxed::Box, format, string::String};
use core::{cell::Cell, ffi::c_void, mem::MaybeUninit};
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering},
    },
    thread_local,
};

use wasm_direct_core::primitive::{
    ShortPrimitive, SignedPrimitive, SplitPrimitive, U64Primitive,
};

use super::Execution;
use crate::consts::offload::protect::REOPEN_LIMIT;
pub(super) use crate::consts::offload::protect::{
    BULK, CLOSED, COPY_BACK, EDGE, FAULT, MATERIALIZE, OPEN, PAGE, SEAL,
    SEALED, SETTLE_CLOSE, SETTLE_OPEN, STEP, STEP_BUDGET,
};

/// Counters of one guest memory, one entry per page.
pub(super) struct PageTable {
    /// Device records whose tensor starts on the page: the emitted release
    /// gate reads this map.
    pub(crate) starts: Box<[AtomicU32]>,
    /// Device records covering the page.
    pub(crate) cover: Box<[AtomicU32]>,
    /// [`OPEN`], [`CLOSED`] (`PROT_NONE`) or [`SEALED`] (`PROT_READ`).
    pub(crate) closed: Box<[AtomicU8]>,
    /// Single steps over the page: the device call interval in the upper
    /// half, the count in it in the lower half.
    pub(crate) steps: Box<[AtomicU32]>,
    /// The open sequence number at the latest point the page opened to the
    /// guest or the kernel.
    pub(crate) opened_at: Box<[AtomicU64]>,

    /// Advances at every opening of a page.
    pub(crate) open_seq: AtomicU64,
}

/// `count` values of zero bits in one zeroed allocation: the pages of a
/// wide guest window take memory where a call touches them.
///
/// # Safety
///
/// Zero bits are a valid `T`.
unsafe fn zeroed<T>(count: usize) -> Box<[T]> {
    unsafe { Box::<[T]>::new_zeroed_slice(count).assume_init() }
}

impl PageTable {
    pub(crate) fn new(count: usize) -> Self {
        // SAFETY: zero bits are the zero value of every atomic integer.
        unsafe {
            Self {
                starts: zeroed::<AtomicU32>(count),
                cover: zeroed::<AtomicU32>(count),
                closed: zeroed::<AtomicU8>(count),
                steps: zeroed::<AtomicU32>(count),
                opened_at: zeroed::<AtomicU64>(count),

                open_seq: AtomicU64::new(0),
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.cover.len()
    }

    pub(crate) fn covered(&self, page: usize) -> bool {
        self.cover[page].load(Ordering::Acquire) > 0
    }

    pub(crate) fn is_closed(&self, page: usize) -> bool {
        self.state(page) == CLOSED
    }

    pub(crate) fn state(&self, page: usize) -> u8 {
        self.closed[page].load(Ordering::Acquire)
    }

    /// Count one single step over `page` within device call interval
    /// `interval`; answers whether the step stays within the budget.
    pub(crate) fn take_step(&self, page: usize, interval: u64) -> bool {
        let interval = interval.low_half() << 16;
        let held = self.steps[page].load(Ordering::Acquire);
        let count = if held & 0xffff_0000 == interval {
            held & 0xffff
        } else {
            0
        };
        if count >= u32::from(STEP_BUDGET) {
            return false;
        }
        self.steps[page].store(interval | (count + 1), Ordering::Release);
        true
    }

    pub(crate) fn set(&self, pages: core::ops::Range<usize>, state: u8) {
        for page in pages {
            self.closed[page].store(state, Ordering::Release);
        }
    }

    /// The guest writes `pages` freely from now on: they carry a fresh open
    /// sequence number.
    pub(crate) fn stamp(&self, pages: core::ops::Range<usize>) {
        let seq = self.open_seq.fetch_add(1, Ordering::AcqRel) + 1;
        for page in pages {
            self.opened_at[page].store(seq, Ordering::Release);
        }
    }

    /// Whether every page of `pages` stayed protected (closed or sealed)
    /// since open sequence `seq`, and whether all of them are sealed.
    pub(crate) fn kept(
        &self,
        pages: core::ops::Range<usize>,
        seq: u64,
    ) -> Option<bool> {
        let mut sealed = true;
        for page in pages {
            let state = self.state(page);
            if state == OPEN
                || self.opened_at[page].load(Ordering::Acquire) > seq
            {
                return None;
            }
            sealed &= state == SEALED;
        }
        Some(sealed)
    }
}

thread_local! {
    /// Runtime operations in progress on this thread.
    static BUSY: Cell<u32> = const { Cell::new(0) };
}

/// One runtime operation on this thread: a fault it takes on a closed page
/// opens the page in place of bringing device bytes back.
pub(super) struct Busy;

impl Busy {
    pub(crate) fn enter() -> Self {
        BUSY.set(BUSY.get() + 1);
        Self
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.set(BUSY.get().saturating_sub(1));
    }
}

pub(super) fn busy() -> bool {
    BUSY.get() > 0
}

/// `--polytime-host-visibility-trace` reports each guest fault.
pub(super) fn tracing() -> bool {
    crate::offload::settings().host_visibility_trace
}

/// Guest faults resolved by a D2H, pages the runtime opened for itself, and
/// protection changes.
pub(super) static FAULTS: AtomicU64 = AtomicU64::new(0);
/// Guest faults whose address lies outside every record of its page.
pub(super) static SHARED: AtomicU64 = AtomicU64::new(0);
pub(super) static OPENS: AtomicU64 = AtomicU64::new(0);
/// Nanoseconds inside served device calls and inside guest fault handling.
pub(super) static CALL_NANOS: AtomicU64 = AtomicU64::new(0);
pub(super) static FAULT_NANOS: AtomicU64 = AtomicU64::new(0);
/// Nanoseconds inside the resident invocation of served device calls.
pub(super) static INVOKE_NANOS: AtomicU64 = AtomicU64::new(0);
pub(super) static PROTECTS: AtomicU64 = AtomicU64::new(0);
/// Guest faults by path: inside a record, near one, step budget spent,
/// stepped.
pub(super) static REASONS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Protection changes by site: materialize, input edge, copy-back, bulk,
/// settle close, settle open, step, fault, seal.
pub(super) static SITES: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

/// Give `pages` guest pages from page `first` of the memory at `base` the
/// protection of `state`. Answers whether the kernel applied it.
pub(super) fn protect(
    base: u64,
    first: usize,
    pages: usize,
    state: u8,
    site: usize,
) -> bool {
    PROTECTS.fetch_add(1, Ordering::Relaxed);
    SITES[site].fetch_add(1, Ordering::Relaxed);
    let address = base + first.to_u64() * PAGE;
    let protection = match state {
        CLOSED => polytime_core::linux_abi::PROT_NONE,
        SEALED => polytime_core::linux_abi::PROT_READ,
        _ => polytime_core::linux_abi::PROT_READ | polytime_core::linux_abi::PROT_WRITE,
    };
    let (Ok(address), Ok(page)) =
        (usize::try_from(address), usize::try_from(PAGE))
    else {
        return false;
    };
    unsafe {
        polytime_core::linux_abi::mprotect(
            core::ptr::with_exposed_provenance_mut(address),
            pages * page,
            protection,
        ) == 0
    }
}

/// Executions whose guest memory carries closed pages at times.
static REGISTRY: [AtomicPtr<Execution>; 8] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; 8];

pub(super) fn register(execution: *const Execution) -> bool {
    REGISTRY.iter().any(|slot| {
        slot.compare_exchange(
            core::ptr::null_mut(),
            execution.cast_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    })
}

pub(super) fn unregister(execution: *const Execution) {
    for slot in &REGISTRY {
        let _ = slot.compare_exchange(
            execution.cast_mut(),
            core::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Every registered execution. An execution leaves the registry in its
/// `Drop` before its memory goes.
pub(super) fn registered() -> impl Iterator<Item = &'static Execution> {
    REGISTRY.iter().filter_map(|slot| {
        let pointer = slot.load(Ordering::Acquire);
        (!pointer.is_null()).then(|| unsafe { &*pointer })
    })
}

/// How one fault on a registered guest memory ended.
pub(super) enum Fault {
    Resolved,
    Failed,
}

thread_local! {
    /// The address of this thread's newest fault on an open page and the
    /// faults in a row there.
    static REOPENED: Cell<(u64, u32)> = const { Cell::new((0, 0)) };
}

/// A fault at `address` on a page the table holds open: the page opened
/// after the access faulted, and the access runs again, up to
/// [`REOPEN_LIMIT`] faults in a row at one address.
pub(super) fn reopened(address: u64) -> bool {
    let (held, count) = REOPENED.get();
    let count = if held == address { count + 1 } else { 1 };
    REOPENED.set((address, count));
    count <= REOPEN_LIMIT
}

/// A fault on a closed page restarts the count of [`reopened`].
pub(super) fn settled() {
    REOPENED.set((0, 0));
}

static PREVIOUS: OnceLock<polytime_core::linux_abi::sigaction> = OnceLock::new();
static PREVIOUS_TRAP: OnceLock<polytime_core::linux_abi::sigaction> = OnceLock::new();
/// Guest instructions single-stepped over an opened page.
pub(super) static STEPS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Pages one single-stepped instruction runs over: (execution, page).
    static STEPPED: Cell<[(usize, usize); 2]> =
        const { Cell::new([(0, 0); 2]) };
    static STEPPED_COUNT: Cell<usize> = const { Cell::new(0) };
}

/// Run the faulting instruction once with `page` of `execution` open: the
/// trap after it closes the page again. Answers false where this machine
/// steps no instruction; [`access_width`] selects the instruction.
pub(super) unsafe fn step(
    context: *mut c_void,
    execution: &Execution,
    page: usize,
) -> bool {
    let count = STEPPED_COUNT.get();
    if count >= 2 || !unsafe { trace_next(context) } {
        return false;
    }
    let mut stepped = STEPPED.get();
    stepped[count] = (core::ptr::from_ref(execution).expose_provenance(), page);
    STEPPED.set(stepped);
    STEPPED_COUNT.set(count + 1);
    STEPS.fetch_add(1, Ordering::Relaxed);
    true
}

cfg_select! {
    target_arch = "x86_64" => {
        /// Set the trap flag of the interrupted context.
        unsafe fn trace_next(context: *mut c_void) -> bool {
            if context.is_null() {
                return false;
            }
            unsafe {
                (*context.cast::<polytime_core::linux_abi::ucontext_t>()).uc_mcontext.gregs
                    [polytime_core::linux_abi::REG_EFL.to_usize()] |= 0x100
            };
            true
        }
    }
    _ => {
        unsafe fn trace_next(_context: *mut c_void) -> bool {
            false
        }
    }
}

cfg_select! {
    target_arch = "x86_64" => {
        /// The widest memory access of the interrupted instruction when it
        /// names one memory operand: 8 bytes for one-byte opcodes, 16 for the
        /// 0F maps, 32 for VEX and 64 for EVEX. `None` for string instructions,
        /// vector gathers and scatters, x87 environment and state saves, and
        /// the 0F AE and 64-byte store families: they name several operands or
        /// wider ranges.
        pub(super) unsafe fn access_width(context: *mut c_void) -> Option<u64> {
            if context.is_null() {
                return None;
            }
            let site = core::ptr::with_exposed_provenance::<u8>(
                unsafe { instruction(context) }.to_usize(),
            );
            // Only the instruction's own bytes are read.
            let byte = |at: usize| unsafe { site.add(at).read() };
            let mut at = 0;
            while at < 14
                && matches!(
                    byte(at),
                    0xF0 | 0xF2
                        | 0xF3
                        | 0x2E
                        | 0x36
                        | 0x3E
                        | 0x26
                        | 0x64
                        | 0x65
                        | 0x66
                        | 0x67
                )
            {
                at += 1;
            }
            if (0x40..=0x4F).contains(&byte(at)) {
                at += 1;
            }
            let gather = |opcode: u8| matches!(opcode, 0x90..=0x93 | 0xA0..=0xA3 | 0xC6 | 0xC7);
            match byte(at) {
                0x6C..=0x6F | 0xA4..=0xA7 | 0xAA..=0xAF | 0xD8..=0xDF => None,
                0xC4 => (!(byte(at + 1) & 0x1F == 2 && gather(byte(at + 3))))
                    .then_some(32),
                0xC5 => Some(32),
                0x62 => (!(byte(at + 1) & 0x07 == 2 && gather(byte(at + 4))))
                    .then_some(64),
                0x0F => match (byte(at + 1), byte(at + 2)) {
                    (0xAE | 0x01 | 0xC7, _) | (0x38, 0xF8..=0xF9) => None,
                    _ => Some(16),
                },
                _ => Some(8),
            }
        }
    }
    _ => {
        pub(super) unsafe fn access_width(
            _context: *mut c_void,
        ) -> Option<u64> {
            None
        }
    }
}

unsafe extern "C" fn on_trap(
    signal: polytime_core::linux_abi::c_int,
    info: *mut polytime_core::linux_abi::siginfo_t,
    context: *mut c_void,
) {
    let count = STEPPED_COUNT.replace(0);
    if count == 0 {
        return unsafe { chain(&PREVIOUS_TRAP, signal, info, context) };
    }
    unsafe { clear_trace(context) };
    for &(execution, page) in &STEPPED.get()[..count] {
        unsafe { &*core::ptr::with_exposed_provenance::<Execution>(execution) }
            .close_stepped(page);
    }
}

cfg_select! {
    target_arch = "x86_64" => {
        unsafe fn clear_trace(context: *mut c_void) {
            if context.is_null() {
                return;
            }
            unsafe {
                (*context.cast::<polytime_core::linux_abi::ucontext_t>()).uc_mcontext.gregs
                    [polytime_core::linux_abi::REG_EFL.to_usize()] &= !0x100
            };
        }
    }
    _ => {
        unsafe fn clear_trace(_context: *mut c_void) {}
    }
}

/// Install the fault handler once per process; the handler it replaces
/// receives every fault outside the closed guest pages.
pub(super) fn install() -> Result<(), String> {
    static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();
    INSTALLED
        .get_or_init(|| unsafe {
            for (signal, handler, previous) in [
                (polytime_core::linux_abi::SIGSEGV, self::handler(on_fault), &PREVIOUS),
                (polytime_core::linux_abi::SIGTRAP, self::handler(on_trap), &PREVIOUS_TRAP),
            ] {
                let mut held = MaybeUninit::<polytime_core::linux_abi::sigaction>::zeroed();
                if polytime_core::linux_abi::sigaction(signal, core::ptr::null(), held.as_mut_ptr())
                    != 0
                {
                    return Err(format!(
                        "fault handler query: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let _ = previous.set(held.assume_init());
                let mut action =
                    MaybeUninit::<polytime_core::linux_abi::sigaction>::zeroed().assume_init();
                action.sa_sigaction = handler;
                action.sa_flags = polytime_core::linux_abi::SA_SIGINFO;
                polytime_core::linux_abi::sigemptyset(&mut action.sa_mask);
                if polytime_core::linux_abi::sigaction(signal, &action, core::ptr::null_mut()) != 0
                {
                    return Err(format!(
                        "fault handler: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            Ok(())
        })
        .clone()
}

/// The `sa_sigaction` word of one signal handler.
#[expect(
    clippy::as_conversions,
    reason = "a signal handler reaches the kernel as an address word, which a \
              function pointer gives through a cast alone"
)]
fn handler(
    handler: unsafe extern "C" fn(
        polytime_core::linux_abi::c_int,
        *mut polytime_core::linux_abi::siginfo_t,
        *mut c_void,
    ),
) -> polytime_core::linux_abi::sighandler_t {
    handler as polytime_core::linux_abi::sighandler_t
}

unsafe extern "C" fn on_fault(
    signal: polytime_core::linux_abi::c_int,
    info: *mut polytime_core::linux_abi::siginfo_t,
    context: *mut c_void,
) {
    let address = unsafe { (*info).si_addr() }.addr().to_u64();
    let site = unsafe { instruction(context) };
    for execution in registered() {
        match execution.resolve_fault(address, site, context) {
            Some(Fault::Resolved) => return,
            Some(Fault::Failed) => {
                // The access faults again under the default action.
                unsafe { restore_default(signal) };
                return;
            }
            None => {}
        }
    }
    unsafe { chain(&PREVIOUS, signal, info, context) }
}

cfg_select! {
    target_arch = "x86_64" => {
        /// The faulting instruction's address, for the fault report.
        unsafe fn instruction(context: *mut c_void) -> u64 {
            if context.is_null() {
                return 0;
            }
            unsafe {
                (*context.cast::<polytime_core::linux_abi::ucontext_t>()).uc_mcontext.gregs
                    [polytime_core::linux_abi::REG_RIP.to_usize()]
                .to_unsigned()
            }
        }
    }
    _ => {
        unsafe fn instruction(_context: *mut c_void) -> u64 {
            0
        }
    }
}

unsafe fn restore_default(signal: polytime_core::linux_abi::c_int) {
    unsafe {
        let mut action = MaybeUninit::<polytime_core::linux_abi::sigaction>::zeroed().assume_init();
        action.sa_sigaction = polytime_core::linux_abi::SIG_DFL;
        polytime_core::linux_abi::sigemptyset(&mut action.sa_mask);
        polytime_core::linux_abi::sigaction(signal, &action, core::ptr::null_mut());
    }
}

/// Hand a foreign fault to the handler this one replaced.
unsafe fn chain(
    previous: &OnceLock<polytime_core::linux_abi::sigaction>,
    signal: polytime_core::linux_abi::c_int,
    info: *mut polytime_core::linux_abi::siginfo_t,
    context: *mut c_void,
) {
    let Some(previous) = previous.get() else {
        return unsafe { restore_default(signal) };
    };
    let handler = previous.sa_sigaction;
    if handler == polytime_core::linux_abi::SIG_DFL || handler == polytime_core::linux_abi::SIG_IGN {
        return unsafe { restore_default(signal) };
    }
    if previous.sa_flags & polytime_core::linux_abi::SA_SIGINFO != 0 {
        let call: extern "C" fn(
            polytime_core::linux_abi::c_int,
            *mut polytime_core::linux_abi::siginfo_t,
            *mut c_void,
        ) = unsafe { core::mem::transmute(handler) };
        call(signal, info, context);
    } else {
        let call: extern "C" fn(polytime_core::linux_abi::c_int) =
            unsafe { core::mem::transmute(handler) };
        call(signal);
    }
}
