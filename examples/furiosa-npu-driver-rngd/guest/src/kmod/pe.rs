// SPDX-License-Identifier: GPL-2.0
//! PE firmware placement and the host completion queue lifecycle.
//!
//! The host-CQ and NPU_INIT payloads follow the installed RNGD 2026.3.1
//! `npu_pe_ncdev.c`. All state belongs to the bound PCI function. Firmware
//! uploads and PE opens share a per-function lock so an open sees either the
//! complete new image and its metadata or the previous image and metadata.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering, fence,
};

use kernel::bindings;
use kernel::prelude::*;

use crate::consts::pe::{
    BUSY, CQ_BYTES, CQ_ENTRIES, DEVICE, INVALID, IO, IO_URING_QUEUED,
    LOCK_SPINS, MAX_REPLY_BYTES, PE_BYTES, PE_MAP_BYTES,
    PE_WINDOW_DISPLACEMENT, PENDING_SLOTS, PES, PROFILE_BASE, PROFILE_BYTES,
    SQ_ENTRIES, TIMEOUT, WAIT_MS, WAIT_NS,
};

#[repr(transparent)]
struct RequestTimeout(UnsafeCell<u32>);

unsafe impl Sync for RequestTimeout {}

static IPC_TIMEOUT_MS: RequestTimeout = RequestTimeout(UnsafeCell::new(60_000));
static IPC_TIMEOUT_CONFIGURED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn set_ipc_timeout(
    value: *const kernel::ffi::c_char,
    parameter: *const bindings::kernel_param,
) -> core::ffi::c_int {
    let result = unsafe { bindings::param_set_uint(value, parameter) };
    if result == 0 {
        IPC_TIMEOUT_CONFIGURED.store(true, Ordering::Relaxed);
    }
    result
}

static IPC_TIMEOUT_OPS: bindings::kernel_param_ops =
    bindings::kernel_param_ops {
        flags: 0,
        set: Some(set_ipc_timeout),
        get: Some(bindings::param_get_uint),
        free: None,
    };

#[repr(transparent)]
struct RequestParameter(bindings::kernel_param);

unsafe impl Sync for RequestParameter {}

#[used]
#[link_section = "__param"]
static IPC_TIMEOUT_PARAMETER: RequestParameter =
    RequestParameter(bindings::kernel_param {
        name: b"ipc_timeout_ms\0".as_ptr().cast(),
        mod_: ptr::null_mut(),
        ops: &IPC_TIMEOUT_OPS,
        perm: 0,
        level: -1,
        flags: 0,
        __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 {
            arg: IPC_TIMEOUT_MS.0.get().cast::<c_void>(),
        },
    });

static TRACE_REQUESTS: RequestTimeout = RequestTimeout(UnsafeCell::new(0));

unsafe extern "C" fn read_profile(
    target: *mut kernel::ffi::c_char,
    _parameter: *const bindings::kernel_param,
) -> core::ffi::c_int {
    let mut printed = 0u32;
    SLOTS.each(|chip, slot| {
        let bar = slot.profile_bar.load(Ordering::Acquire);
        if bar.is_null() { return; }
        let mut offset = PROFILE_BASE;
        while offset < PROFILE_BASE + PROFILE_BYTES {
            let word = |at: usize| -> u64 {
                let low = unsafe { bindings::readl(bar.cast::<u8>().add(at).cast()) } as u64;
                let high = unsafe { bindings::readl(bar.cast::<u8>().add(at + 4).cast()) } as u64;
                low | (high << 32)
            };
            let count = word(offset);
            let ticks = word(offset + 8);
            if count != 0 || ticks != 0 {
                pr_info!("pe_profile chip={chip} slot={:#x} count={count} ticks={ticks}\n",
                    offset - PROFILE_BASE);
                printed += 1;
                for at in (offset..offset + 16).step_by(4) {
                    unsafe { bindings::writel(0, bar.cast::<u8>().add(at).cast()) };
                }
            }
            offset += 16;
        }
    });
    let mut length = 0;
    let text = target.cast::<u8>();
    for byte in b"printed=" {
        unsafe { ptr::write(text.add(length), *byte) };
        length += 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut value = printed;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while count != 0 {
        count -= 1;
        unsafe { ptr::write(text.add(length), digits[count]) };
        length += 1;
    }
    unsafe {
        ptr::write(text.add(length), b'\n');
        ptr::write(text.add(length + 1), 0);
    }
    (length + 1) as core::ffi::c_int
}

static PROFILE_OPS: bindings::kernel_param_ops = bindings::kernel_param_ops {
    flags: 0,
    set: None,
    get: Some(read_profile),
    free: None,
};

#[used]
#[link_section = "__param"]
static PROFILE_PARAMETER: RequestParameter =
    RequestParameter(bindings::kernel_param {
        name: b"pe_profile\0".as_ptr().cast(),
        mod_: ptr::null_mut(),
        ops: &PROFILE_OPS,
        perm: 0o444,
        level: -1,
        flags: 0,
        __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 {
            arg: ptr::null_mut(),
        },
    });

static TRACE_OPS: bindings::kernel_param_ops = bindings::kernel_param_ops {
    flags: 0,
    set: Some(bindings::param_set_uint),
    get: Some(bindings::param_get_uint),
    free: None,
};

#[used]
#[link_section = "__param"]
static TRACE_PARAMETER: RequestParameter =
    RequestParameter(bindings::kernel_param {
        name: b"pe_trace\0".as_ptr().cast(),
        mod_: ptr::null_mut(),
        ops: &TRACE_OPS,
        perm: 0o644,
        level: -1,
        flags: 0,
        __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 {
            arg: TRACE_REQUESTS.0.get().cast::<c_void>(),
        },
    });

/// The PE worker's idle policy: 0 polls the CQ every one to five
/// microseconds while the PE stands open; 1 polls that fast only while
/// requests stand outstanding, rests twenty to fifty microseconds between
/// polls otherwise, and the submitter wakes the resting worker.
static PE_IDLE: RequestTimeout = RequestTimeout(UnsafeCell::new(0));

#[used]
#[link_section = "__param"]
static IDLE_PARAMETER: RequestParameter =
    RequestParameter(bindings::kernel_param {
        name: b"pe_idle\0".as_ptr().cast(),
        mod_: ptr::null_mut(),
        ops: &TRACE_OPS,
        perm: 0o644,
        level: -1,
        flags: 0,
        __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 {
            arg: PE_IDLE.0.get().cast::<c_void>(),
        },
    });

/// The idle policy the worker and the submitter read.
fn parks() -> bool {
    // SAFETY: the parameter cell holds one aligned u32 that `param_set_uint`
    // writes whole.
    unsafe { ptr::read_volatile(PE_IDLE.0.get()) != 0 }
}

unsafe extern "C" {
    fn dma_alloc_attrs(
        dev: *mut c_void,
        size: usize,
        handle: *mut u64,
        flags: u32,
        attrs: usize,
    ) -> *mut c_void;
    fn dma_free_attrs(
        dev: *mut c_void,
        size: usize,
        address: *mut c_void,
        handle: u64,
        attrs: usize,
    );
    fn msleep(msecs: u32);
    fn usleep_range_state(min: usize, max: usize, state: u32);
    fn ktime_get_mono_fast_ns() -> u64;
    fn __io_uring_cmd_do_in_task(
        command: *mut bindings::io_uring_cmd,
        callback: Option<unsafe extern "C" fn(IoTwReq, IoTwState)>,
        flags: u32,
    );
    fn __io_uring_cmd_done(
        command: *mut bindings::io_uring_cmd,
        result: i32,
        result2: u64,
        issue_flags: u32,
        cqe32: bool,
    );
    fn kthread_create_on_node(
        threadfn: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
        data: *mut c_void,
        node: i32,
        namefmt: *const i8,
        ...
    ) -> *mut bindings::task_struct;
    fn wake_up_process(task: *mut bindings::task_struct) -> i32;
    fn kthread_should_stop() -> bool;
    fn kthread_stop(task: *mut bindings::task_struct) -> i32;
    fn __cond_resched() -> i32;
}

#[repr(C)]
struct IoTwReq {
    request: *mut c_void,
}

#[repr(C)]
struct IoTwState {
    cancel: bool,
}

struct Pending {
    id: u32,
    opcode: u8,
    started_ns: u64,
    command: *mut bindings::io_uring_cmd,
    user: u64,
    capacity: usize,
    deadline: u64,
    result: i32,
    bytes: usize,
    output: [u8; MAX_REPLY_BYTES],
    done: AtomicBool,
}

struct Firmware {
    address: AtomicU64,
    size: AtomicU32,
    raw: AtomicBool,
}

impl Firmware {
    const fn new() -> Self {
        Self {
            address: AtomicU64::new(0),
            size: AtomicU32::new(0),
            raw: AtomicBool::new(false),
        }
    }
}

struct Slot {
    lock: AtomicBool,
    ipc: [AtomicBool; PES],
    sq: [AtomicBool; PES],
    uncertain: AtomicU32,
    firmware: [Firmware; PES],
    /// The BAR of the group whose task-side counters `read_profile` reads.
    profile_bar: AtomicPtr<c_void>,
    /// Lead PE of the group whose BAR `profile_bar` holds: a chip's stage
    /// tasks lead from its lowest open group, so a lower lead takes the slot
    /// whichever group opens first.
    profile_lead: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            ipc: [const { AtomicBool::new(false) }; PES],
            sq: [const { AtomicBool::new(false) }; PES],
            uncertain: AtomicU32::new(0),
            firmware: [const { Firmware::new() }; PES],
            profile_bar: AtomicPtr::new(ptr::null_mut()),
            profile_lead: AtomicU32::new(u32::MAX),
        }
    }
}

/// Every function's PE state, by management index.
static SLOTS: crate::table::Table<Slot> = crate::table::Table::new(Slot::new);

/// The PE state of one function, allocating its page in process context.
fn slot(chip: u32) -> Result<&'static Slot, i32> {
    SLOTS.ensure(chip).map_err(|_| DEVICE)
}

/// Frees every PE state page at module unload.
pub(crate) fn release() {
    // SAFETY: the module root calls this after every PE file closed and
    // every function left.
    unsafe { SLOTS.release() };
}

struct Guard<'a>(&'a Slot, &'a AtomicBool);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.1.store(false, Ordering::Release);
    }
}

fn take(chip: u32) -> Result<Guard<'static>, i32> {
    let slot = slot(chip)?;
    take_lock(slot, &slot.lock)
}

fn take_ipc(chip: u32, pe: usize) -> Result<Guard<'static>, i32> {
    let slot = slot(chip)?;
    let lock = slot.ipc.get(pe).ok_or(INVALID)?;
    take_lock(slot, lock)
}

fn take_sq(chip: u32, pe: usize) -> Result<Guard<'static>, i32> {
    let slot = slot(chip)?;
    let lock = slot.sq.get(pe).ok_or(INVALID)?;
    take_lock(slot, lock)
}

fn try_take_sq(chip: u32, pe: usize) -> Result<Option<Guard<'static>>, i32> {
    let slot = slot(chip)?;
    let lock = slot.sq.get(pe).ok_or(INVALID)?;
    if lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        Ok(Some(Guard(slot, lock)))
    } else {
        Ok(None)
    }
}

fn take_lock(
    slot: &'static Slot,
    lock: &'static AtomicBool,
) -> Result<Guard<'static>, i32> {
    let deadline = unsafe { ktime_get_mono_fast_ns() }.saturating_add(WAIT_NS);
    let mut spins = 0u32;
    loop {
        if lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Guard(slot, lock));
        }
        if unsafe { ktime_get_mono_fast_ns() } >= deadline {
            return Err(BUSY);
        }
        // A holder's section is a few register writes or one CQ pass: the
        // waiter spins through it, as a kernel mutex spins on a running
        // owner, and sleeps once `LOCK_SPINS` polls pass. All callers run in
        // sleepable file-operation or worker context.
        if spins < LOCK_SPINS {
            spins += 1;
            core::hint::spin_loop();
        } else {
            unsafe { usleep_range_state(20, 50, 2) };
        }
    }
}

/// Serializes a mapping change with firmware placement and PE IPC. Mapping
/// replacement fails while any PE on the function remains open.
pub(crate) fn quiescent<T>(
    chip: u32,
    operation: impl FnOnce() -> Result<T, i32>,
) -> Result<T, i32> {
    let guard = take(chip)?;
    if guard.0.uncertain.load(Ordering::Acquire) != 0 {
        return Err(IO);
    }
    if crate::node::held(chip) != 0 {
        return Err(BUSY);
    }
    operation()
}

/// Serializes an ATU change with the selected PE group. An already running
/// disjoint group keeps its own mapping while the new group's mask is placed.
pub(crate) fn quiescent_mask<T>(
    chip: u32,
    mask: u8,
    operation: impl FnOnce() -> Result<T, i32>,
) -> Result<T, i32> {
    let guard = take(chip)?;
    if guard.0.uncertain.load(Ordering::Acquire) != 0 {
        return Err(IO);
    }
    let held = crate::node::held(chip);
    if held & u32::from(mask) != 0 {
        pr_err!(
            "pe: npu{chip} ATU mask={mask:#x} conflicts with held={held:#x}\n"
        );
        return Err(BUSY);
    }
    operation()
}

/// A failed PE completion leaves firmware using a mapped peer IOVA after
/// the userspace file closes. Mapping release consults this latch.
pub(crate) fn uncertain(chip: u32) -> bool {
    let Some(slot) = SLOTS.get(chip) else {
        return false;
    };
    slot.uncertain.load(Ordering::Acquire) != 0
}

/// Transfers one firmware image and publishes its PE-visible address only
/// after the complete DMA copy succeeds. `pdma_address` is the inward address
/// used by the controller; NPU_INIT uses the address 256 MiB above it on PFs.
pub(crate) fn stage(
    chip: u32,
    mask: u32,
    pdma_address: u64,
    size: u32,
    copy: impl FnOnce() -> Result<usize, i32>,
) -> Result<usize, i32> {
    if mask == 0 || mask & !0xff != 0 || size == 0 {
        pr_err!(
            "pe: npu{chip} firmware stage invalid mask={mask:#x} size={size}\n"
        );
        return Err(INVALID);
    }
    let address = pdma_address
        .checked_add(PE_WINDOW_DISPLACEMENT)
        .ok_or(INVALID)?;
    let guard = take(chip)?;
    let mut affected = mask;
    for pe in 0..PES {
        if guard.0.firmware[pe].address.load(Ordering::Acquire) == address {
            affected |= 1 << pe;
        }
    }
    if guard.0.uncertain.load(Ordering::Acquire) & affected != 0 {
        return Err(IO);
    }
    if crate::node::held(chip) & affected != 0 {
        return Err(BUSY);
    }
    // A failed write leaves part of an older image replaced. Clear
    // every metadata entry that aliases this destination before DMA begins.
    for pe in 0..PES {
        if affected & (1 << pe) != 0 {
            guard.0.firmware[pe].size.store(0, Ordering::Release);
            guard.0.firmware[pe].address.store(0, Ordering::Release);
            guard.0.firmware[pe].raw.store(false, Ordering::Release);
        }
    }
    let transferred = match copy() {
        Ok(bytes) => bytes,
        Err(code) => {
            pr_err!(
                "pe: npu{chip} firmware stage DMA returned {code} mask={mask:#x} size={size}\n"
            );
            return Err(code);
        }
    };
    if transferred != size as usize {
        pr_err!(
            "pe: npu{chip} firmware stage short DMA mask={mask:#x} expected={size} actual={transferred}\n"
        );
        return Err(IO);
    }
    pr_info!(
        "pe: npu{chip} staged bootloader mask={mask:#x} address={address:#x} size={size}\n"
    );
    for pe in 0..PES {
        if mask & (1 << pe) != 0 {
            guard.0.firmware[pe]
                .address
                .store(address, Ordering::Release);
            guard.0.firmware[pe].size.store(size, Ordering::Release);
            guard.0.firmware[pe].raw.store(false, Ordering::Release);
        }
    }
    Ok(transferred)
}

/// Places a self-authored PE image at each selected SRAM reset vector.
pub(crate) fn stage_raw(
    chip: u32,
    mask: u32,
    size: u32,
    copy: impl FnOnce() -> Result<usize, i32>,
) -> Result<usize, i32> {
    if mask == 0
        || mask & !0xff != 0
        || size == 0
        || size as usize > PE_MAP_BYTES
    {
        return Err(INVALID);
    }
    let guard = take(chip).map_err(|code| {
        pr_err!(
            "pe: npu{chip} raw stage mask={mask:#x} lock returned {code}\n"
        );
        code
    })?;
    if guard.0.uncertain.load(Ordering::Acquire) & mask != 0 {
        return Err(IO);
    }
    let held = crate::node::held(chip);
    if held & mask != 0 {
        pr_err!(
            "pe: npu{chip} raw stage mask={mask:#x} occupied elements={held:#x}\n"
        );
        return Err(BUSY);
    }
    for pe in 0..PES {
        if mask & (1 << pe) != 0 {
            guard.0.firmware[pe].size.store(0, Ordering::Release);
            guard.0.firmware[pe].address.store(0, Ordering::Release);
            guard.0.firmware[pe].raw.store(false, Ordering::Release);
        }
    }
    let transferred = copy()?;
    if transferred != size as usize {
        return Err(IO);
    }
    for pe in 0..PES {
        if mask & (1 << pe) != 0 {
            guard.0.firmware[pe].address.store(1, Ordering::Release);
            guard.0.firmware[pe].size.store(size, Ordering::Release);
            guard.0.firmware[pe].raw.store(true, Ordering::Release);
        }
    }
    Ok(transferred)
}

/// A coherent 4 KiB host CQ kept live while firmware writes completions.
pub(crate) struct Running {
    dev: *mut c_void,
    function: *mut bindings::pci_dev,
    cq: *mut c_void,
    pe_bar: *mut c_void,
    bus: u64,
    chip: u32,
    mask: u32,
    raw: bool,
    pe: usize,
    queue: usize,
    next_ipc_id: AtomicU32,
    outstanding: AtomicU32,
    sq_head: AtomicU32,
    sq_tail: AtomicU32,
    sq_ready: AtomicBool,
    pending: [AtomicPtr<Pending>; PENDING_SLOTS],
    peer_dma: UnsafeCell<Option<KBox<crate::peer_pdma::PendingPeerDma>>>,
    peer_dma_count: AtomicU32,
    worker: *mut bindings::task_struct,
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.pe_bar.is_null() {
            // SAFETY: the mapping belongs to the live PCI function and the
            // PE has completed NPU_DEINIT before normal drop.
            unsafe { bindings::pci_iounmap(self.function, self.pe_bar) };
        }
        if !self.cq.is_null() {
            // SAFETY: this coherent buffer was allocated for `dev`; the
            // normal caller sends NPU_DEINIT before dropping it.
            unsafe { dma_free_attrs(self.dev, CQ_BYTES, self.cq, self.bus, 0) };
        }
    }
}

/// Registers a host CQ, then starts one PF PE group with uploaded firmware.
///
/// # Safety
///
/// `function` remains live until `stop` succeeds, and the caller holds the
/// selected PE node's exclusive open claim.
pub(crate) unsafe fn start(
    chip: u32,
    mask: u32,
    function: *mut bindings::pci_dev,
) -> Result<*mut Running, i32> {
    if function.is_null() || mask == 0 || mask & !0xff != 0 {
        return Err(INVALID);
    }
    let guard = take(chip)?;
    if guard.0.uncertain.load(Ordering::Acquire) & mask != 0 {
        return Err(IO);
    }
    let vf_num = crate::admin::memory_word(chip, 0)?;
    let physical = crate::admin::memory_word(chip, 4)?;
    let fn_id = crate::admin::memory_word(chip, 16)?;
    if vf_num != 0 || mask & !physical != 0 {
        pr_err!(
            "pe: npu{chip} mask {mask:#x} invalid function config vf={vf_num} physical={physical:#x}\n"
        );
        return Err(DEVICE);
    }
    let pe = mask.trailing_zeros() as usize;
    let address = guard.0.firmware[pe].address.load(Ordering::Acquire);
    let size = guard.0.firmware[pe].size.load(Ordering::Acquire);
    let raw = guard.0.firmware[pe].raw.load(Ordering::Acquire);
    if address == 0 || size == 0 {
        pr_err!(
            "pe: npu{chip} mask {mask:#x} missing staged bootloader pe={pe} address={address:#x} size={size}\n"
        );
        return Err(INVALID);
    }
    for other in 0..PES {
        if mask & (1 << other) != 0
            && (guard.0.firmware[other].address.load(Ordering::Acquire)
                != address
                || guard.0.firmware[other].size.load(Ordering::Acquire) != size
                || guard.0.firmware[other].raw.load(Ordering::Acquire) != raw)
        {
            pr_err!(
                "pe: npu{chip} mask {mask:#x} staged bootloader mismatch pe={other}\n"
            );
            return Err(INVALID);
        }
    }
    // ID 1 publishes the CQ IOVA to firmware. Resolve every fallible
    // group precondition before it, so every error frees an unpublished CQ.
    let vid = crate::peer::vid(chip)?;
    let queue = usize::try_from(vid)
        .map_err(|_| INVALID)?
        .checked_mul(PES)
        .and_then(|value| value.checked_add(pe))
        .ok_or(INVALID)?;
    if queue >= 64 {
        pr_err!("pe: npu{chip} mask {mask:#x} queue {queue} is out of range\n");
        return Err(INVALID);
    }
    // SAFETY: the PCI function is live while this node holds its open claim.
    let dev = unsafe { (&raw mut (*function).dev).cast::<c_void>() };
    let mut running = KBox::new(
        Running {
            dev,
            function,
            cq: ptr::null_mut(),
            pe_bar: ptr::null_mut(),
            bus: 0,
            chip,
            mask,
            raw,
            pe,
            queue,
            next_ipc_id: AtomicU32::new(1),
            outstanding: AtomicU32::new(0),
            sq_head: AtomicU32::new(0),
            sq_tail: AtomicU32::new(0),
            sq_ready: AtomicBool::new(false),
            pending: [const { AtomicPtr::new(ptr::null_mut()) }; PENDING_SLOTS],
            peer_dma: UnsafeCell::new(None),
            peer_dma_count: AtomicU32::new(0),
            worker: ptr::null_mut(),
        },
        GFP_KERNEL,
    )
    .map_err(|_| -12)?;
    let mut bus = 0;
    // SAFETY: the PCI function's coherent DMA mask is established by probe.
    let cq = unsafe {
        dma_alloc_attrs(
            dev,
            CQ_BYTES,
            &raw mut bus,
            bindings::GFP_KERNEL as u32,
            0,
        )
    };
    if cq.is_null() || bus == 0 || bus >= (1u64 << 47) {
        if !cq.is_null() {
            // SAFETY: the CQ comes from the allocation above and stays
            // unpublished.
            unsafe { dma_free_attrs(dev, CQ_BYTES, cq, bus, 0) };
        }
        return Err(-12);
    }
    // SAFETY: the allocation covers exactly CQ_BYTES writable bytes.
    unsafe { ptr::write_bytes(cq.cast::<u8>(), 0, CQ_BYTES) };
    running.cq = cq;
    running.bus = bus;
    let offset = PE_BYTES.checked_mul(pe).ok_or(INVALID)?;
    // SAFETY: the PCI function remains live and owns BAR2; the range is one
    // PE's IPC memory and PEC doorbell registers, rather than the full BAR.
    if unsafe { bindings::pci_resource_len(function, 2) }
        < (offset + PE_MAP_BYTES) as u64
    {
        return Err(DEVICE);
    }
    let pe_bar = unsafe {
        bindings::pci_iomap_range(function, 2, offset as _, PE_MAP_BYTES as _)
    };
    if pe_bar.is_null() {
        return Err(DEVICE);
    }
    running.pe_bar = pe_bar;
    if let Some(slot) = SLOTS.get(chip) {
        if slot.profile_bar.load(Ordering::Acquire).is_null()
            || pe as u32 <= slot.profile_lead.load(Ordering::Acquire)
        {
            slot.profile_lead.store(pe as u32, Ordering::Release);
            slot.profile_bar.store(pe_bar, Ordering::Release);
        }
    }
    // Command ID 1 registers PE physical ID, host IOVA and PF function ID.
    if let Err(code) = crate::admin::exchange(
        chip,
        1,
        &[pe as u32, bus as u32, (bus >> 32) as u32, fn_id],
    ) {
        pr_err!(
            "pe: npu{chip} mask {mask:#x} host CQ registration returned {code}\n"
        );
        // A failed or timed-out exchange leaves the IOVA published to
        // firmware at times. Preserve the backing pages until a confirmed
        // reset.
        guard.0.uncertain.fetch_or(mask, Ordering::AcqRel);
        let _reserved = KBox::into_raw(running);
        return Err(code);
    }
    // The reference starts its PE IPC worker before ID 102. Firmware
    // requests PDMA during initialization, so release the PE lock before the
    // blocking admin exchange and let the worker consume those CQ entries.
    let state = (&mut *running) as *mut Running;
    let worker = unsafe {
        kthread_create_on_node(
            Some(poll_pe_tasks),
            state.cast(),
            -1,
            c"rngd-pe-pdma".as_ptr(),
        )
    };
    if worker.is_null() || worker as usize >= usize::MAX - 4095 {
        let code = if worker.is_null() {
            -12
        } else {
            worker as isize as i32
        };
        if crate::admin::exchange(chip, 103, &[mask]).is_err() {
            guard.0.uncertain.fetch_or(mask, Ordering::AcqRel);
            let _reserved = KBox::into_raw(running);
        }
        return Err(code);
    }
    running.worker = worker;
    let slot = guard.0;
    drop(guard);
    unsafe { wake_up_process(worker) };
    // Command ID 102 starts the PE group from the PE-visible FW address.
    let init = [mask, vid, size, address as u32, (address >> 32) as u32];
    let started = if raw {
        crate::native_boot::start(chip, mask)
    } else {
        match crate::admin::exchange(chip, 102, &init) {
            Err(BUSY) => {
                // An earlier owner leaves firmware's PE state active after
                // its host process goes away. One deinit is the recovery
                // sequence.
                match crate::admin::exchange(chip, 103, &[mask]) {
                    Ok(_) => crate::admin::exchange(chip, 102, &init),
                    Err(code) => Err(code),
                }
            }
            other => other,
        }
        .map(|_| ())
    };
    if let Err(code) = started {
        pr_err!("pe: npu{chip} mask {mask:#x} NPU_INIT returned {code}\n");
        // ID 1 already gave firmware this IOVA. Keep its DMA pages mapped
        // until a later confirmed device reset, and block further starts.
        unsafe { kthread_stop(worker) };
        running.worker = ptr::null_mut();
        slot.uncertain.fetch_or(mask, Ordering::AcqRel);
        let _reserved = KBox::into_raw(running);
        return Err(code);
    }
    // NPU_INIT resets either index. Hold the SQ lock against an early
    // firmware DMA reply while adopting the initialized hardware values.
    let sq_guard = match take_sq(chip, pe) {
        Ok(guard) => guard,
        Err(code) => {
            unsafe { kthread_stop(worker) };
            running.worker = ptr::null_mut();
            slot.uncertain.fetch_or(mask, Ordering::AcqRel);
            let _reserved = KBox::into_raw(running);
            return Err(code);
        }
    };
    let head = unsafe { mmio_read32(&running, 0x800900 + queue * 4) };
    let tail = unsafe { mmio_read32(&running, 0x800800 + queue * 4) };
    if head >= SQ_ENTRIES || tail >= SQ_ENTRIES {
        drop(sq_guard);
        unsafe { kthread_stop(worker) };
        running.worker = ptr::null_mut();
        slot.uncertain.fetch_or(mask, Ordering::AcqRel);
        let _reserved = KBox::into_raw(running);
        return Err(IO);
    }
    running.sq_head.store(head, Ordering::Release);
    running.sq_tail.store(tail, Ordering::Release);
    running.sq_ready.store(true, Ordering::Release);
    drop(sq_guard);
    Ok(KBox::into_raw(running))
}

/// Routes one completion to its outstanding request or serves a PE DMA task.
/// The PE's CQ has one reader; io_uring submissions continue while an
/// earlier instruction runs on the device.
unsafe fn poll_one(state: &Running, guard: &Guard<'_>) -> Result<bool, i32> {
    let tail = unsafe { ptr::read_volatile(state.cq.cast::<u32>()) };
    let head = unsafe { ptr::read_volatile(state.cq.cast::<u32>().add(1)) };
    fence(Ordering::Acquire);
    if tail >= CQ_ENTRIES || head >= CQ_ENTRIES {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(IO);
    }
    let available = (tail + CQ_ENTRIES - head) % CQ_ENTRIES;
    if available == 0 {
        return Ok(false);
    }
    let header = unsafe {
        ptr::read_volatile(
            state
                .cq
                .cast::<u8>()
                .add(8 + head as usize * 8)
                .cast::<u64>(),
        )
    };
    let opcode = (header >> 56) as u8;
    let count = ((header >> 48) & 0xff) as u32;
    let id = header as u32;
    // A zero header and its signed status occupy two published CQ entries.
    // Consume the complete orphan response so the queue keeps moving.
    if header == 0 {
        if available < 2 {
            return Ok(false);
        }
        let status = unsafe {
            ptr::read_volatile(
                state
                    .cq
                    .cast::<u8>()
                    .add(8 + ((head + 1) % CQ_ENTRIES) as usize * 8)
                    .cast::<u64>(),
            )
        } as i64;
        fence(Ordering::Release);
        unsafe {
            ptr::write_volatile(
                state.cq.cast::<u32>().add(1),
                (head + 2) % CQ_ENTRIES,
            )
        };
        pr_warn!(
            "pe: npu{} unaddressed firmware completion status={status}\n",
            state.chip
        );
        return Ok(true);
    }
    if count == 0 || count >= CQ_ENTRIES {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(IO);
    }
    if available < count + 1 {
        return Ok(false);
    }
    if opcode != 0x80 {
        if opcode != 0 && opcode != 1 {
            guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
            return Err(IO);
        }
        let slot = &state.pending[id as usize % PENDING_SLOTS];
        let pending = slot.load(Ordering::Acquire);
        if pending.is_null() {
            pr_warn!(
                "pe: npu{} mask={:#x} late IPC id={id} opcode={opcode}\n",
                state.chip,
                state.mask
            );
            unsafe {
                ptr::write_volatile(
                    state.cq.cast::<u32>().add(1),
                    (head + count + 1) % CQ_ENTRIES,
                )
            };
            return Ok(true);
        }
        if unsafe { (*pending).id != id || (*pending).opcode != opcode } {
            guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
            return Err(IO);
        }
        let bytes = count as usize * 8;
        let mut result = if bytes > unsafe { (*pending).capacity } {
            -90
        } else {
            0
        };
        if result == 0 {
            for index in 0..count {
                let entry = (head + 1 + index) % CQ_ENTRIES;
                let value = unsafe {
                    ptr::read_volatile(
                        state
                            .cq
                            .cast::<u8>()
                            .add(8 + entry as usize * 8)
                            .cast::<u64>(),
                    )
                };
                if opcode == 0 && index == 0 && (value as i64) < 0 {
                    result = i32::try_from(value as i64).unwrap_or(IO);
                }
                unsafe {
                    (&mut (*pending).output)
                        [index as usize * 8..index as usize * 8 + 8]
                        .copy_from_slice(&value.to_le_bytes())
                };
            }
        }
        fence(Ordering::Release);
        unsafe {
            ptr::write_volatile(
                state.cq.cast::<u32>().add(1),
                (head + count + 1) % CQ_ENTRIES,
            )
        };
        slot.store(ptr::null_mut(), Ordering::Release);
        state.outstanding.fetch_sub(1, Ordering::AcqRel);
        unsafe { finish_pending(pending, result, bytes) };
        return Ok(true);
    }
    if count != 3 {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(IO);
    }
    let mut words = [0u64; 3];
    for (index, word) in words.iter_mut().enumerate() {
        let entry = (head + 1 + index as u32) % CQ_ENTRIES;
        *word = unsafe {
            ptr::read_volatile(
                state
                    .cq
                    .cast::<u8>()
                    .add(8 + entry as usize * 8)
                    .cast::<u64>(),
            )
        };
    }
    fence(Ordering::Release);
    unsafe {
        ptr::write_volatile(
            state.cq.cast::<u32>().add(1),
            (head + 4) % CQ_ENTRIES,
        )
    };
    let mut task =
        crate::peer_pdma::PendingPeerDma::new(state.chip, state.pe, id, words)?;
    let tasks = unsafe { &mut *state.peer_dma.get() };
    task.next = tasks.take();
    *tasks = Some(task);
    state.peer_dma_count.fetch_add(1, Ordering::Release);
    Ok(true)
}

/// Publishes one PE DMA reply when its SQ has two free entries.
unsafe fn try_peer_reply(
    state: &Running,
    id: u32,
    result: i64,
) -> Result<bool, i32> {
    let Some(guard) = try_take_sq(state.chip, state.pe)? else {
        return Ok(false);
    };
    let tail_reg = 0x800800 + state.queue * 4;
    let head_reg = 0x800900 + state.queue * 4;
    let cached = state.sq_ready.load(Ordering::Acquire);
    let tail = if cached {
        state.sq_tail.load(Ordering::Relaxed)
    } else {
        unsafe { mmio_read32(state, tail_reg) }
    };
    // A cached head lags the PE's and so understates the free entries; the
    // register is read when the cached view lacks two.
    let free = |head: u32| (head + SQ_ENTRIES - tail - 1) % SQ_ENTRIES;
    let head = match cached.then(|| state.sq_head.load(Ordering::Relaxed)) {
        Some(head)
            if head < SQ_ENTRIES && tail < SQ_ENTRIES && free(head) >= 2 =>
        {
            head
        }
        _ => {
            let head = unsafe { mmio_read32(state, head_reg) };
            if head >= SQ_ENTRIES || tail >= SQ_ENTRIES {
                guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
                return Err(IO);
            }
            if cached {
                state.sq_head.store(head, Ordering::Relaxed);
            }
            head
        }
    };
    if free(head) < 2 {
        return Ok(false);
    }
    let sq = 0x400000 + state.queue * 1024;
    let header = u64::from(id) | (1u64 << 48) | (0x80u64 << 56);
    unsafe { mmio_write64(state, sq + tail as usize * 8, header) };
    unsafe {
        mmio_write64(
            state,
            sq + ((tail + 1) % SQ_ENTRIES) as usize * 8,
            result as u64,
        )
    };
    fence(Ordering::Release);
    let next = (tail + 2) % SQ_ENTRIES;
    unsafe { mmio_write32(state, tail_reg, next) };
    if cached {
        state.sq_tail.store(next, Ordering::Relaxed);
    }
    Ok(true)
}

/// A single worker owns the list and advances every PE DMA once per CQ poll.
unsafe fn advance_peer_dma(
    state: &Running,
    guard: &Guard<'_>,
) -> Result<(), i32> {
    let mut link = unsafe { &mut *state.peer_dma.get() };
    loop {
        let complete = match link.as_mut() {
            Some(task) => {
                if let Err(code) = task.advance() {
                    guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
                    return Err(code);
                }
                match task.result() {
                    Some(result) => unsafe {
                        try_peer_reply(state, task.id, result)?
                    },
                    None => false,
                }
            }
            None => break,
        };
        if complete {
            let mut task = link.take().ok_or(IO)?;
            *link = task.next.take();
            state.peer_dma_count.fetch_sub(1, Ordering::AcqRel);
        } else {
            link = &mut link.as_mut().ok_or(IO)?.next;
        }
    }
    Ok(())
}

/// Joins channel ownership before the coherent CQ and peer mappings leave.
unsafe fn drain_peer_dma(state: &Running) -> Result<(), i32> {
    let tasks = unsafe { &mut *state.peer_dma.get() };
    while let Some(task) = tasks.as_mut() {
        task.cancel()?;
        let _sent = unsafe {
            try_peer_reply(state, task.id, task.result().unwrap_or(-125))
        }?;
        let mut finished = tasks.take().ok_or(IO)?;
        *tasks = finished.next.take();
        state.peer_dma_count.fetch_sub(1, Ordering::AcqRel);
    }
    Ok(())
}

unsafe fn finish_pending(pending: *mut Pending, result: i32, bytes: usize) {
    if result == 0 && matches!(unsafe { (*pending).opcode }, 0 | 1) {
        let elapsed = unsafe { ktime_get_mono_fast_ns() }
            .saturating_sub(unsafe { (*pending).started_ns });
        crate::transfer::record_pe_request(elapsed);
        if unsafe { *TRACE_REQUESTS.0.get() } != 0 {
            pr_info!(
                "pe_trace id={} op={} ns={elapsed}\n",
                unsafe { (*pending).id },
                unsafe { (*pending).opcode }
            );
        }
    }
    unsafe {
        (*pending).result = result;
        (*pending).bytes = bytes;
    }
    unsafe { (*pending).done.store(true, Ordering::Release) };
    let command = unsafe { (*pending).command };
    if !command.is_null() {
        // The callback runs in the submitter's task, where its user buffer
        // remains available to copy before the io_uring CQE is posted.
        unsafe {
            __io_uring_cmd_do_in_task(command, Some(uring_done_in_task), 0)
        };
    }
}

/// Linux 7.0's `io_kiocb_to_cmd` overlays `cmd` at byte zero of the request.
unsafe extern "C" fn uring_done_in_task(tw: IoTwReq, _state: IoTwState) {
    let command = tw.request.cast::<bindings::io_uring_cmd>();
    if command.is_null() {
        return;
    }
    let stored = unsafe { command.cast::<u8>().add(24).cast::<usize>() };
    let pending = unsafe { ptr::read_unaligned(stored) as *mut Pending };
    if pending.is_null() {
        return;
    }
    let pending = unsafe { KBox::from_raw(pending) };
    let mut result = pending.result;
    if result == 0 && pending.bytes != 0 {
        let destination =
            ptr::with_exposed_provenance_mut::<c_void>(pending.user as usize);
        if unsafe {
            bindings::copy_to_user(
                destination,
                pending.output.as_ptr().cast(),
                pending.bytes,
            )
        } != 0
        {
            result = -14;
        }
    }
    unsafe { __io_uring_cmd_done(command, result, 0, 1, false) };
}

unsafe fn expire_pending(state: &Running) {
    let now = unsafe { ktime_get_mono_fast_ns() };
    for slot in &state.pending {
        let pending = slot.load(Ordering::Acquire);
        if !pending.is_null() && now >= unsafe { (*pending).deadline } {
            slot.store(ptr::null_mut(), Ordering::Release);
            state.outstanding.fetch_sub(1, Ordering::AcqRel);
            if let Some(group) = SLOTS.get(state.chip) {
                group.uncertain.fetch_or(state.mask, Ordering::AcqRel);
            }
            pr_err!(
                "pe: npu{} mask={:#x} IPC deadline id={}\n",
                state.chip,
                state.mask,
                unsafe { (*pending).id }
            );
            unsafe { finish_pending(pending, TIMEOUT, 0) };
        }
    }
}

/// # Safety
/// `data` and its coherent CQ remain live until `kthread_stop` joins this
/// worker. Admission reads the DMA-published indices; the PE guard owns CQ
/// consumption, pending completion and peer DMA transitions.
unsafe extern "C" fn poll_pe_tasks(data: *mut c_void) -> i32 {
    if data.is_null() {
        return INVALID;
    }
    let state = unsafe { &*data.cast::<Running>() };
    let mut timeout_check = 0;
    loop {
        if unsafe { kthread_should_stop() } {
            return 0;
        }
        // The joined worker owns the coherent CQ's allocation lifetime.
        // Empty admission reads both indices before touching the IPC gate.
        let tail = unsafe { ptr::read_volatile(state.cq.cast::<u32>()) };
        let head = unsafe { ptr::read_volatile(state.cq.cast::<u32>().add(1)) };
        fence(Ordering::Acquire);
        let now = unsafe { ktime_get_mono_fast_ns() };
        let cq_work = tail != head || tail >= CQ_ENTRIES || head >= CQ_ENTRIES;
        let peer_work = state.peer_dma_count.load(Ordering::Acquire) != 0;
        let timeout_due = now.wrapping_sub(timeout_check) >= 1_000_000;
        let result = if cq_work || peer_work || timeout_due {
            let Ok(guard) = take_ipc(state.chip, state.pe) else {
                return BUSY;
            };
            if unsafe { kthread_should_stop() } {
                return 0;
            }
            let result = unsafe { poll_one(state, &guard) };
            if let Err(code) = unsafe { advance_peer_dma(state, &guard) } {
                return code;
            }
            let now = unsafe { ktime_get_mono_fast_ns() };
            if now.wrapping_sub(timeout_check) >= 1_000_000 {
                unsafe { expire_pending(state) };
                timeout_check = now;
            }
            drop(guard);
            result
        } else {
            Ok(false)
        };
        match result {
            Ok(true) => {
                unsafe { __cond_resched() };
                continue;
            }
            // A PE DMA task waiting on a channel keeps the worker polling
            // without pause, as the reference handler's PDMA poll does.
            Ok(false) if state.peer_dma_count.load(Ordering::Acquire) != 0 => {
                unsafe { __cond_resched() };
            }
            // Between completions the worker polls its CQ every one to five
            // microseconds, requests outstanding or none, as the reference
            // driver's PE handler does while its PE stands open: a
            // completion reaches its submitter within one poll, the
            // submitter wakes nobody, and the worker leaves the processor to
            // the serve between polls.
            Ok(false)
                if (state.sq_ready.load(Ordering::Acquire) && !parks())
                    || state.outstanding.load(Ordering::Acquire) != 0 =>
            unsafe {
                usleep_range_state(1, 5, 2);
            },
            Ok(false) => unsafe { usleep_range_state(20, 50, 2) },
            Err(code) => return code,
        }
    }
}

unsafe fn mmio_read32(running: &Running, offset: usize) -> u32 {
    // SAFETY: `running.pe_bar` maps PE_MAP_BYTES and callers bound offsets.
    unsafe { bindings::readl(running.pe_bar.cast::<u8>().add(offset).cast()) }
}

unsafe fn mmio_write32(running: &Running, offset: usize, value: u32) {
    // SAFETY: as for `mmio_read32`.
    unsafe {
        bindings::writel(value, running.pe_bar.cast::<u8>().add(offset).cast())
    };
}

unsafe fn mmio_write64(running: &Running, offset: usize, value: u64) {
    // SAFETY: the offset is eight-byte aligned in the mapped PE submission
    // region. Volatile x86-64 MMIO writes carry the same width as writeq.
    unsafe {
        ptr::write_volatile(
            running.pe_bar.cast::<u8>().add(offset).cast::<u64>(),
            value,
        )
    };
}

fn init_timeout_field(request: &[u8]) -> Option<usize> {
    if request.get(6).copied()? != 0 {
        return None;
    }
    let leaf = match request.get(11).copied()? {
        0 => 11usize,
        1 => 18usize,
        _ => return None,
    };
    let prefix = request.get(leaf..leaf + 6)?;
    if prefix[0] != 0 || prefix[5] != 0x80 {
        return None;
    }
    let size = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]])
        as usize;
    let end = leaf.checked_add(size)?;
    request.get(leaf..end)?;
    if size < 50 {
        return None;
    }
    // Inst::Init ends with the u64 `ipc_timeout_secs`.
    Some(end - 8)
}

/// Writes one PE IPC message, including a reply to a PE-initiated task.
unsafe fn submit(
    running: &Running,
    guard: &Guard<'_>,
    id: u32,
    opcode: u8,
    request: &[u8],
) -> Result<(), i32> {
    let count = request.len().div_ceil(8) as u32;
    let tail_reg = 0x800800 + running.queue * 4;
    let head_reg = 0x800900 + running.queue * 4;
    // Firmware requests DMA at times before NPU_INIT establishes the SQ cache.
    // That initialization phase reads live registers under the same SQ lock.
    let cached = running.sq_ready.load(Ordering::Acquire);
    let tail = if cached {
        running.sq_tail.load(Ordering::Relaxed)
    } else {
        unsafe { mmio_read32(running, tail_reg) }
    };
    if tail >= SQ_ENTRIES {
        guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
        return Err(IO);
    }
    let mut head = if cached {
        running.sq_head.load(Ordering::Relaxed)
    } else {
        unsafe { mmio_read32(running, head_reg) }
    };
    if head >= SQ_ENTRIES {
        guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
        return Err(IO);
    }
    if (head + SQ_ENTRIES - tail - 1) % SQ_ENTRIES < count + 1 {
        let mut ready = false;
        for _ in 0..WAIT_MS {
            head = unsafe { mmio_read32(running, head_reg) };
            if head >= SQ_ENTRIES {
                guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
                return Err(IO);
            }
            if (head + SQ_ENTRIES - tail - 1) % SQ_ENTRIES >= count + 1 {
                ready = true;
                break;
            }
            unsafe { msleep(1) };
        }
        if !ready {
            guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
            return Err(TIMEOUT);
        }
        if cached {
            running.sq_head.store(head, Ordering::Relaxed);
        }
    }
    let header =
        u64::from(id) | (u64::from(count) << 48) | (u64::from(opcode) << 56);
    let sq = 0x400000 + running.queue * 1024;
    let timeout_field =
        if opcode == 1 && IPC_TIMEOUT_CONFIGURED.load(Ordering::Relaxed) {
            init_timeout_field(request)
        } else {
            None
        };
    let timeout_seconds =
        ((u64::from(unsafe { *IPC_TIMEOUT_MS.0.get() }) + 999) / 1000)
            .to_le_bytes();
    unsafe { mmio_write64(running, sq + tail as usize * 8, header) };
    for index in 0..count as usize {
        let mut bytes = [0u8; 8];
        let start = index * 8;
        let end = request.len().min(start + 8);
        bytes[..end - start].copy_from_slice(&request[start..end]);
        if let Some(field) = timeout_field {
            let first = start.max(field);
            let last = end.min(field + 8);
            if first < last {
                bytes[first - start..last - start].copy_from_slice(
                    &timeout_seconds[first - field..last - field],
                );
            }
        }
        let entry = (tail + 1 + index as u32) % SQ_ENTRIES;
        unsafe {
            mmio_write64(
                running,
                sq + entry as usize * 8,
                u64::from_le_bytes(bytes),
            )
        };
    }
    fence(Ordering::Release);
    let next = (tail + count + 1) % SQ_ENTRIES;
    unsafe { mmio_write32(running, tail_reg, next) };
    if cached {
        running.sq_tail.store(next, Ordering::Relaxed);
    }
    Ok(())
}

/// Publishes one request before its completion, allowing further SQ entries
/// from the same PE group while firmware executes an earlier instruction.
unsafe fn enqueue(
    running: *mut Running,
    opcode: u8,
    request: &[u8],
    command: *mut bindings::io_uring_cmd,
    user: u64,
    capacity: usize,
) -> Result<*mut Pending, i32> {
    if running.is_null()
        || request.is_empty()
        || request.len() > 1000
        || opcode > 1
        || capacity > MAX_REPLY_BYTES
    {
        return Err(INVALID);
    }
    let state = unsafe { &*running };
    let id = state.next_ipc_id.fetch_add(1, Ordering::AcqRel);
    if id == 0 || id == u32::MAX {
        return Err(IO);
    }
    let wait_ns = u64::from(unsafe { *IPC_TIMEOUT_MS.0.get() }) * 1_000_000;
    let deadline = unsafe { ktime_get_mono_fast_ns() }.saturating_add(wait_ns);
    let pending = KBox::new(
        Pending {
            id,
            opcode,
            started_ns: unsafe { ktime_get_mono_fast_ns() },
            command,
            user,
            capacity,
            deadline,
            result: 0,
            bytes: 0,
            output: [0u8; MAX_REPLY_BYTES],
            done: AtomicBool::new(false),
        },
        GFP_KERNEL,
    )
    .map_err(|_| -12)?;
    let guard = take_sq(state.chip, state.pe)?;
    if guard.0.uncertain.load(Ordering::Acquire) & state.mask != 0 {
        return Err(IO);
    }
    let slot = &state.pending[id as usize % PENDING_SLOTS];
    if !slot.load(Ordering::Acquire).is_null() {
        return Err(BUSY);
    }
    let raw = KBox::into_raw(pending);
    if !command.is_null() {
        // `struct io_uring_cmd` places its 32-byte PDU at byte 24.
        unsafe {
            ptr::write_unaligned(
                command.cast::<u8>().add(24).cast::<usize>(),
                raw as usize,
            )
        };
    }
    slot.store(raw, Ordering::Release);
    state.outstanding.fetch_add(1, Ordering::AcqRel);
    if id <= 8 {
        pr_info!(
            "pe: npu{} mask={:#x} IPC enqueue id={id} opcode={opcode} in={} cap={}\n",
            state.chip,
            state.mask,
            request.len(),
            capacity
        );
    }
    if let Err(code) = unsafe { submit(state, &guard, id, opcode, request) } {
        slot.store(ptr::null_mut(), Ordering::Release);
        state.outstanding.fetch_sub(1, Ordering::AcqRel);
        if !command.is_null() {
            unsafe {
                ptr::write_unaligned(
                    command.cast::<u8>().add(24).cast::<usize>(),
                    0,
                )
            };
        }
        unsafe { drop(KBox::from_raw(raw)) };
        return Err(code);
    }
    if parks() && !state.worker.is_null() {
        unsafe { wake_up_process(state.worker) };
    }
    Ok(raw)
}

/// Linux io_uring owns the command after `-EIOCBQUEUED`; the PE worker
/// completes it in task context after reading the matching CQ entry.
///
/// # Safety
/// `command` belongs to a live file and `user` addresses its checked
/// output buffer. The kernel keeps the request alive until task completion.
pub(crate) unsafe fn send_uring_async(
    running: *mut Running,
    request: &[u8],
    command: *mut bindings::io_uring_cmd,
    user: u64,
    capacity: usize,
) -> Result<i32, i32> {
    if command.is_null() || user == 0 || capacity < request.len() {
        return Err(INVALID);
    }
    unsafe { enqueue(running, 1, request, command, user, capacity) }?;
    Ok(IO_URING_QUEUED)
}

/// Sends one default IPC message and waits while the worker routes replies.
unsafe fn exchange_default(
    running: *mut Running,
    request: &[u8],
) -> Result<usize, i32> {
    let raw = unsafe { enqueue(running, 0, request, ptr::null_mut(), 0, 8) }?;
    let state = unsafe { &*running };
    loop {
        if unsafe { (*raw).done.load(Ordering::Acquire) } {
            break;
        }
        if unsafe { ktime_get_mono_fast_ns() }
            >= unsafe { (*raw).deadline }.saturating_add(1_000_000_000)
        {
            let guard = take_ipc(state.chip, state.pe)?;
            let slot =
                &state.pending[unsafe { (*raw).id } as usize % PENDING_SLOTS];
            if slot.load(Ordering::Acquire) == raw {
                slot.store(ptr::null_mut(), Ordering::Release);
                state.outstanding.fetch_sub(1, Ordering::AcqRel);
                guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
                unsafe { finish_pending(raw, TIMEOUT, 0) };
            }
        }
        unsafe { usleep_range_state(100, 200, 2) };
    }
    let pending = unsafe { KBox::from_raw(raw) };
    if pending.result < 0 {
        Err(pending.result)
    } else {
        Ok(request.len())
    }
}

/// # Safety
/// `running` belongs to an open PE node and remains live for this call.
pub(crate) unsafe fn send(
    running: *mut Running,
    request: &[u8],
) -> Result<usize, i32> {
    unsafe { exchange_default(running, request) }
}

/// Ends the PE group before releasing the coherent CQ. A failed deinit keeps
/// the CQ mapped so a device still issuing writes targets live pages.
///
/// # Safety
///
/// `running` is the unique pointer returned by `start` and is still live.
pub(crate) unsafe fn stop(running: *mut Running) -> Result<(), i32> {
    if running.is_null() {
        return Err(INVALID);
    }
    // SAFETY: the caller owns this live Running pointer.
    let state = unsafe { &*running };
    let worker = state.worker;
    if let Some(slot) = SLOTS.get(state.chip) {
        if slot
            .profile_bar
            .compare_exchange(
                state.pe_bar,
                ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            slot.profile_lead.store(u32::MAX, Ordering::Release);
        }
    }
    if !worker.is_null() {
        unsafe { kthread_stop(worker) };
        // SAFETY: stop joined the worker, and this pointer is uniquely owned
        // by the PE file being closed.
        unsafe { (*running).worker = ptr::null_mut() };
    }
    if let Err(code) = unsafe { drain_peer_dma(state) } {
        let guard = take(state.chip)?;
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(code);
    }
    let guard = take(state.chip)?;
    let stopped = if state.raw {
        crate::native_boot::stop(state.chip, state.mask)
    } else {
        crate::admin::exchange(state.chip, 103, &[state.mask]).map(|_| ())
    };
    if let Err(code) = stopped {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(code);
    }
    // SAFETY: deinit completed and caller owns the unique allocation.
    unsafe { drop(KBox::from_raw(running)) };
    Ok(())
}

/// Clears stale firmware metadata after a PCI function leaves the driver.
pub(crate) fn forget(chip: u32) {
    if let Ok(guard) = take(chip) {
        for firmware in &guard.0.firmware {
            firmware.address.store(0, Ordering::Release);
            firmware.size.store(0, Ordering::Release);
            firmware.raw.store(false, Ordering::Release);
        }
    }
}
