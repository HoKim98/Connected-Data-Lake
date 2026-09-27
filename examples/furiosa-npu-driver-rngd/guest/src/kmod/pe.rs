// SPDX-License-Identifier: GPL-2.0
//! PE firmware placement and the host completion queue lifecycle.
//!
//! The host-CQ and NPU_INIT payloads follow the installed RNGD 2026.3.1
//! `npu_pe_ncdev.c`. All state belongs to the bound PCI function. Firmware
//! uploads and PE opens share a per-function lock so an open sees either the
//! complete new image and its metadata or the previous image and metadata.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use kernel::bindings;
use kernel::prelude::*;

const FUNCTIONS: usize = 8;
const PES: usize = 8;
const CQ_BYTES: usize = 4096;
const PE_BYTES: usize = 512 * 1024 * 1024;
const PE_MAP_BYTES: usize = 0x801000;
const SQ_ENTRIES: u32 = 127;
const CQ_ENTRIES: u32 = 255;
pub(crate) const MAX_REPLY_BYTES: usize = (CQ_ENTRIES as usize - 1) * 8;
const PE_WINDOW_DISPLACEMENT: u64 = 0x1000_0000;
const WAIT_MS: usize = 60_000;
const BUSY: i32 = -16;
const DEVICE: i32 = -19;
const INVALID: i32 = -22;
const IO: i32 = -5;
const TIMEOUT: i32 = -110;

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
    fn kthread_create_on_node(
        threadfn: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
        data: *mut c_void,
        node: i32,
        namefmt: *const i8,
        ...,
    ) -> *mut bindings::task_struct;
    fn wake_up_process(task: *mut bindings::task_struct) -> i32;
    fn kthread_should_stop() -> bool;
    fn kthread_stop(task: *mut bindings::task_struct) -> i32;
}

struct Firmware {
    address: AtomicU64,
    size: AtomicU32,
}

impl Firmware {
    const fn new() -> Self {
        Self {
            address: AtomicU64::new(0),
            size: AtomicU32::new(0),
        }
    }
}

struct Slot {
    lock: AtomicBool,
    uncertain: AtomicU32,
    firmware: [Firmware; PES],
}

impl Slot {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            uncertain: AtomicU32::new(0),
            firmware: [const { Firmware::new() }; PES],
        }
    }
}

static SLOTS: [Slot; FUNCTIONS] = [const { Slot::new() }; FUNCTIONS];

struct Guard<'a>(&'a Slot);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.lock.store(false, Ordering::Release);
    }
}

fn take(chip: u32) -> Result<Guard<'static>, i32> {
    let slot = SLOTS.get(usize::try_from(chip).map_err(|_| DEVICE)?).ok_or(DEVICE)?;
    for _ in 0..WAIT_MS {
        if slot
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Guard(slot));
        }
        // SAFETY: upload, open and release run in sleepable file-operation
        // context. The kernel exports this scheduler delay.
        unsafe { msleep(1) };
    }
    Err(BUSY)
}

/// Serializes a mapping change with firmware placement and PE IPC. Mapping
/// replacement is refused while any PE on the function remains open.
pub(crate) fn quiescent<T>(chip: u32, operation: impl FnOnce() -> Result<T, i32>) -> Result<T, i32> {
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
        pr_err!("pe: npu{chip} ATU mask={mask:#x} conflicts with held={held:#x}\n");
        return Err(BUSY);
    }
    operation()
}

/// A failed PE completion can leave firmware using a mapped peer IOVA even
/// after the userspace file has closed. Mapping release consults this latch.
pub(crate) fn uncertain(chip: u32) -> bool {
    let Ok(index) = usize::try_from(chip) else { return true; };
    let Some(slot) = SLOTS.get(index) else { return true; };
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
        pr_err!("pe: npu{chip} firmware stage invalid mask={mask:#x} size={size}\n");
        return Err(INVALID);
    }
    let address = pdma_address.checked_add(PE_WINDOW_DISPLACEMENT).ok_or(INVALID)?;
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
    // The write may fail after replacing only part of an older image. Clear
    // every metadata entry that aliases this destination before DMA begins.
    for pe in 0..PES {
        if affected & (1 << pe) != 0 {
            guard.0.firmware[pe].size.store(0, Ordering::Release);
            guard.0.firmware[pe].address.store(0, Ordering::Release);
        }
    }
    let transferred = match copy() {
        Ok(bytes) => bytes,
        Err(code) => {
            pr_err!("pe: npu{chip} firmware stage DMA returned {code} mask={mask:#x} size={size}\n");
            return Err(code);
        }
    };
    if transferred != size as usize {
        pr_err!("pe: npu{chip} firmware stage short DMA mask={mask:#x} expected={size} actual={transferred}\n");
        return Err(IO);
    }
    pr_info!("pe: npu{chip} staged bootloader mask={mask:#x} address={address:#x} size={size}\n");
    for pe in 0..PES {
        if mask & (1 << pe) != 0 {
            guard.0.firmware[pe].address.store(address, Ordering::Release);
            guard.0.firmware[pe].size.store(size, Ordering::Release);
        }
    }
    Ok(transferred)
}

/// A coherent 4 KiB host CQ kept live while firmware may write completions.
pub(crate) struct Running {
    dev: *mut c_void,
    function: *mut bindings::pci_dev,
    cq: *mut c_void,
    pe_bar: *mut c_void,
    bus: u64,
    chip: u32,
    mask: u32,
    pe: usize,
    queue: usize,
    next_ipc_id: AtomicU32,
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
        pr_err!("pe: npu{chip} mask {mask:#x} invalid function config vf={vf_num} physical={physical:#x}\n");
        return Err(DEVICE);
    }
    let pe = mask.trailing_zeros() as usize;
    let address = guard.0.firmware[pe].address.load(Ordering::Acquire);
    let size = guard.0.firmware[pe].size.load(Ordering::Acquire);
    if address == 0 || size == 0 {
        pr_err!("pe: npu{chip} mask {mask:#x} missing staged bootloader pe={pe} address={address:#x} size={size}\n");
        return Err(INVALID);
    }
    for other in 0..PES {
        if mask & (1 << other) != 0
            && (guard.0.firmware[other].address.load(Ordering::Acquire) != address
                || guard.0.firmware[other].size.load(Ordering::Acquire) != size)
        {
            pr_err!("pe: npu{chip} mask {mask:#x} staged bootloader mismatch pe={other}\n");
            return Err(INVALID);
        }
    }
    // ID 1 publishes the CQ IOVA to firmware. Resolve every fallible
    // group precondition before it, so an error cannot free a live CQ.
    let vid = crate::peer::vid(chip)?;
    let queue = usize::try_from(vid).map_err(|_| INVALID)?
        .checked_mul(PES).and_then(|value| value.checked_add(pe)).ok_or(INVALID)?;
    if queue >= 64 {
        pr_err!("pe: npu{chip} mask {mask:#x} queue {queue} is out of range\n");
        return Err(INVALID);
    }
    // SAFETY: the PCI function is live while this node holds its open claim.
    let dev = unsafe { (&raw mut (*function).dev).cast::<c_void>() };
    let mut running = KBox::new(
        Running {
            dev, function, cq: ptr::null_mut(), pe_bar: ptr::null_mut(),
            bus: 0, chip, mask, pe, queue, next_ipc_id: AtomicU32::new(1),
            worker: ptr::null_mut(),
        },
        GFP_KERNEL,
    ).map_err(|_| -12)?;
    let mut bus = 0;
    // SAFETY: the PCI function's coherent DMA mask is established by probe.
    let cq = unsafe { dma_alloc_attrs(dev, CQ_BYTES, &raw mut bus, bindings::GFP_KERNEL as u32, 0) };
    if cq.is_null() || bus == 0 || bus >= (1u64 << 47) {
        if !cq.is_null() {
            // SAFETY: the CQ was just allocated and was never published.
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
    if unsafe { bindings::pci_resource_len(function, 2) } < (offset + PE_MAP_BYTES) as u64 {
        return Err(DEVICE);
    }
    let pe_bar = unsafe { bindings::pci_iomap_range(function, 2, offset as _, PE_MAP_BYTES as _) };
    if pe_bar.is_null() {
        return Err(DEVICE);
    }
    running.pe_bar = pe_bar;
    // Command ID 1 registers PE physical ID, host IOVA and PF function ID.
    if let Err(code) = crate::admin::exchange(
        chip,
        1,
        &[pe as u32, bus as u32, (bus >> 32) as u32, fn_id],
    ) {
        pr_err!("pe: npu{chip} mask {mask:#x} host CQ registration returned {code}\n");
        // A failed or timed-out exchange can still have published the IOVA
        // to firmware. Preserve the backing pages until a confirmed reset.
        guard.0.uncertain.fetch_or(mask, Ordering::AcqRel);
        let _reserved = KBox::into_raw(running);
        return Err(code);
    }
    // The reference starts its PE IPC worker before ID 102. Firmware may
    // request PDMA during initialization, so release the PE lock before the
    // blocking admin exchange and let the worker consume those CQ entries.
    let state = (&mut *running) as *mut Running;
    let worker = unsafe {
        kthread_create_on_node(
            Some(poll_pe_tasks), state.cast(), -1, c"rngd-pe-pdma".as_ptr(),
        )
    };
    if worker.is_null() || worker as usize >= usize::MAX - 4095 {
        let code = if worker.is_null() { -12 } else { worker as isize as i32 };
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
    let started = match crate::admin::exchange(chip, 102, &init) {
        Err(BUSY) => {
            // An earlier owner can leave firmware's PE state active after
            // its host process goes away. One deinit is the observed
            // recovery sequence in the independent 9e VFIO VM.
            match crate::admin::exchange(chip, 103, &[mask]) {
                Ok(_) => crate::admin::exchange(chip, 102, &init),
                Err(code) => Err(code),
            }
        }
        other => other,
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
    let head = unsafe { mmio_read32(&running, 0x800900 + queue * 4) };
    let tail = unsafe { mmio_read32(&running, 0x800800 + queue * 4) };
    if head >= SQ_ENTRIES || tail >= SQ_ENTRIES {
        unsafe { kthread_stop(worker) };
        running.worker = ptr::null_mut();
        slot.uncertain.fetch_or(mask, Ordering::AcqRel);
        let _reserved = KBox::into_raw(running);
        return Err(IO);
    }
    Ok(KBox::into_raw(running))
}

/// Drain only unsolicited PE DMA requests. Host opcode 0/1 replies remain
/// for the matching host exchange to consume under the same PE lock.
unsafe fn poll_one_pdma(state: &Running, guard: &Guard<'_>) -> Result<bool, i32> {
    let tail = unsafe { ptr::read_volatile(state.cq.cast::<u32>()) };
    let head = unsafe { ptr::read_volatile(state.cq.cast::<u32>().add(1)) };
    fence(Ordering::Acquire);
    if tail >= CQ_ENTRIES || head >= CQ_ENTRIES {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(IO);
    }
    let available = (tail + CQ_ENTRIES - head) % CQ_ENTRIES;
    if available == 0 { return Ok(false); }
    let header = unsafe {
        ptr::read_volatile(state.cq.cast::<u8>().add(8 + head as usize * 8).cast::<u64>())
    };
    if (header >> 56) as u8 != 0x80 { return Ok(false); }
    if ((header >> 48) & 0xff) != 3 {
        guard.0.uncertain.fetch_or(state.mask, Ordering::AcqRel);
        return Err(IO);
    }
    if available < 4 { return Ok(false); }
    let mut words = [0u64; 3];
    for (index, word) in words.iter_mut().enumerate() {
        let entry = (head + 1 + index as u32) % CQ_ENTRIES;
        *word = unsafe {
            ptr::read_volatile(state.cq.cast::<u8>().add(8 + entry as usize * 8).cast::<u64>())
        };
    }
    fence(Ordering::Release);
    unsafe { ptr::write_volatile(state.cq.cast::<u32>().add(1), (head + 4) % CQ_ENTRIES) };
    let result = crate::peer::transfer(state.chip, state.pe, &words).to_le_bytes();
    unsafe { submit(state, guard, header as u32, 0x80, &result) }?;
    Ok(true)
}

/// # Safety
/// `data` points at the Running allocation until `kthread_stop` joins this
/// worker. The PE guard protects CQ, SQ and peer group operations.
unsafe extern "C" fn poll_pe_tasks(data: *mut c_void) -> i32 {
    if data.is_null() { return INVALID; }
    let state = unsafe { &*data.cast::<Running>() };
    loop {
        if unsafe { kthread_should_stop() } { return 0; }
        let Ok(guard) = take(state.chip) else { return BUSY; };
        if unsafe { kthread_should_stop() } { return 0; }
        if guard.0.uncertain.load(Ordering::Acquire) & state.mask != 0 {
            return IO;
        }
        let result = unsafe { poll_one_pdma(state, &guard) };
        drop(guard);
        match result {
            Ok(true) => continue,
            Ok(false) => unsafe { msleep(2) },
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
    unsafe { bindings::writel(value, running.pe_bar.cast::<u8>().add(offset).cast()) };
}

unsafe fn mmio_write64(running: &Running, offset: usize, value: u64) {
    // SAFETY: the offset is eight-byte aligned in the mapped PE submission
    // region. Volatile x86-64 MMIO writes carry the same width as writeq.
    unsafe { ptr::write_volatile(running.pe_bar.cast::<u8>().add(offset).cast::<u64>(), value) };
}

/// Writes one PE IPC message, including a reply to a PE-initiated task.
unsafe fn submit(running: &Running, guard: &Guard<'_>, id: u32, opcode: u8, request: &[u8]) -> Result<(), i32> {
    let count = request.len().div_ceil(8) as u32;
    let tail_reg = 0x800800 + running.queue * 4;
    let head_reg = 0x800900 + running.queue * 4;
    let tail = unsafe { mmio_read32(running, tail_reg) };
    if tail >= SQ_ENTRIES {
        guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
        return Err(IO);
    }
    let mut ready = false;
    for _ in 0..WAIT_MS {
        let head = unsafe { mmio_read32(running, head_reg) };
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
    let header = u64::from(id) | (u64::from(count) << 48) | (u64::from(opcode) << 56);
    let sq = 0x400000 + running.queue * 1024;
    unsafe { mmio_write64(running, sq + tail as usize * 8, header) };
    for index in 0..count as usize {
        let mut bytes = [0u8; 8];
        let start = index * 8;
        let end = request.len().min(start + 8);
        bytes[..end - start].copy_from_slice(&request[start..end]);
        let entry = (tail + 1 + index as u32) % SQ_ENTRIES;
        unsafe { mmio_write64(running, sq + entry as usize * 8, u64::from_le_bytes(bytes)) };
    }
    fence(Ordering::Release);
    unsafe { mmio_write32(running, tail_reg, (tail + count + 1) % SQ_ENTRIES) };
    // Read back the posted doorbell before polling coherent completion RAM.
    let _ = unsafe { mmio_read32(running, tail_reg) };
    Ok(())
}

/// Synchronously exchanges a default (0) or io_uring (1) PE IPC message.
/// The per-function guard serializes the SQ/CQ and handles PE PDMA requests
/// that precede this message's completion.
unsafe fn exchange(running: *mut Running, opcode: u8, request: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    if running.is_null() || request.is_empty() || request.len() > 1000 || opcode > 1 {
        pr_err!("pe: IPC invalid pointer={} opcode={opcode} request={} output={}\n", running.is_null(), request.len(), output.len());
        return Err(INVALID);
    }
    let running = unsafe { &*running };
    let guard = take(running.chip)?;
    if guard.0.uncertain.load(Ordering::Acquire) & running.mask != 0 {
        pr_err!("pe: npu{} mask={:#x} IPC blocked by uncertain state\n", running.chip, running.mask);
        return Err(IO);
    }
    let id = running.next_ipc_id.fetch_add(1, Ordering::AcqRel);
    if id == 0 || id == u32::MAX {
        guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
        return Err(IO);
    }
    if opcode == 1 && id <= 8 {
        pr_info!("pe: npu{} mask={:#x} IPC opcode1 submit id={id} in={} out={}\n", running.chip, running.mask, request.len(), output.len());
    }
    if let Err(code) = unsafe { submit(running, &guard, id, opcode, request) } {
        pr_err!("pe: npu{} mask={:#x} IPC submit id={id} opcode={opcode} returned {code}\n", running.chip, running.mask);
        return Err(code);
    }
    for _ in 0..WAIT_MS {
        // SAFETY: these aligned words belong to the coherent 4 KiB CQ.
        let cq_tail = unsafe { ptr::read_volatile(running.cq.cast::<u32>()) };
        let cq_head = unsafe { ptr::read_volatile(running.cq.cast::<u32>().add(1)) };
        fence(Ordering::Acquire);
        if cq_tail >= CQ_ENTRIES || cq_head >= CQ_ENTRIES {
            pr_err!("pe: npu{} IPC invalid CQ indices tail={cq_tail} head={cq_head}\n", running.chip);
            guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
            return Err(IO);
        }
        let available = (cq_tail + CQ_ENTRIES - cq_head) % CQ_ENTRIES;
        if available > 0 {
            // SAFETY: CQ entry index is below 255 and all entries fit in
            // bytes 8..2048 of the coherent allocation.
            let response = unsafe {
                ptr::read_volatile(running.cq.cast::<u8>().add(8 + cq_head as usize * 8).cast::<u64>())
            };
            let response_id = response as u32;
            let response_count = ((response >> 48) & 0xff) as u32;
            let response_opcode = (response >> 56) as u8;
            if response_count == 0 || response_count >= CQ_ENTRIES
                || (response_opcode != 0x80 && (response_id != id || response_opcode != opcode))
            {
                pr_err!("pe: npu{} IPC header mismatch request id={id} opcode={opcode}; response id={response_id} opcode={response_opcode} count={response_count}\n", running.chip);
                guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
                return Err(IO);
            }
            if available >= response_count + 1 {
                if response_opcode == 0x80 {
                    if response_count != 3 {
                        guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
                        return Err(IO);
                    }
                    let mut words = [0u64; 3];
                    for (index, word) in words.iter_mut().enumerate() {
                        let entry = (cq_head + 1 + index as u32) % CQ_ENTRIES;
                        *word = unsafe {
                            ptr::read_volatile(running.cq.cast::<u8>().add(8 + entry as usize * 8).cast::<u64>())
                        };
                    }
                    fence(Ordering::Release);
                    unsafe { ptr::write_volatile(running.cq.cast::<u32>().add(1), (cq_head + 4) % CQ_ENTRIES) };
                    let result = crate::peer::transfer(running.chip, running.pe, &words).to_le_bytes();
                    unsafe { submit(running, &guard, response_id, 0x80, &result) }?;
                    continue;
                }
                if opcode == 0 && response_count != 1 {
                    guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
                    return Err(IO);
                }
                let bytes = response_count as usize * 8;
                if opcode == 1 && bytes > output.len() {
                    pr_err!("pe: npu{} IPC opcode1 reply exceeds buffer id={id} bytes={bytes} capacity={}\n", running.chip, output.len());
                    // The CQ is intact and this is a caller buffer-size
                    // error. Drain its complete message before answering.
                    fence(Ordering::Release);
                    unsafe { ptr::write_volatile(running.cq.cast::<u32>().add(1), (cq_head + response_count + 1) % CQ_ENTRIES) };
                    return Err(-90); // EMSGSIZE
                }
                let mut result = 0i64;
                for index in 0..response_count {
                    let entry = (cq_head + 1 + index) % CQ_ENTRIES;
                    let value = unsafe {
                        ptr::read_volatile(running.cq.cast::<u8>().add(8 + entry as usize * 8).cast::<u64>())
                    };
                    if opcode == 0 {
                        result = value as i64;
                    } else {
                        let start = index as usize * 8;
                        output[start..start + 8].copy_from_slice(&value.to_le_bytes());
                    }
                }
                fence(Ordering::Release);
                // SAFETY: the host owns CQ head and the coherent mapping.
                unsafe { ptr::write_volatile(running.cq.cast::<u32>().add(1), (cq_head + response_count + 1) % CQ_ENTRIES) };
                if opcode == 1 && id <= 8 {
                    let first = u64::from_le_bytes(output[..8].try_into().unwrap_or([0; 8]));
                    pr_info!("pe: npu{} mask={:#x} IPC opcode1 complete id={id} words={response_count} bytes={bytes} first={first:#x}\n", running.chip, running.mask);
                    if bytes == 32 {
                        let second = u64::from_le_bytes(output[8..16].try_into().unwrap_or([0; 8]));
                        let third = u64::from_le_bytes(output[16..24].try_into().unwrap_or([0; 8]));
                        let fourth = u64::from_le_bytes(output[24..32].try_into().unwrap_or([0; 8]));
                        pr_info!("pe: npu{} mask={:#x} IPC opcode1 payload id={id} words=[{first:#018x}, {second:#018x}, {third:#018x}, {fourth:#018x}]\n", running.chip, running.mask);
                    }
                }
                return if opcode == 0 && result < 0 {
                    Err(i32::try_from(result).unwrap_or(IO))
                } else if opcode == 0 {
                    Ok(request.len())
                } else {
                    Ok(bytes)
                };
            }
        }
        unsafe { msleep(1) };
    }
    guard.0.uncertain.fetch_or(running.mask, Ordering::AcqRel);
    pr_err!("pe: npu{} mask={:#x} IPC timeout id={id} opcode={opcode}\n", running.chip, running.mask);
    Err(TIMEOUT)
}

/// # Safety
/// `running` belongs to an open PE node and remains live for this call.
pub(crate) unsafe fn send(running: *mut Running, request: &[u8]) -> Result<usize, i32> {
    unsafe { exchange(running, 0, request, &mut []) }
}

/// # Safety
/// `running` belongs to an open PE node and remains live for this call.
pub(crate) unsafe fn send_uring(running: *mut Running, request: &[u8], output: &mut [u8]) -> Result<usize, i32> {
    unsafe { exchange(running, 1, request, output) }
}

/// Ends the PE group before releasing the coherent CQ. A failed deinit keeps
/// the CQ mapped so a device still issuing writes cannot target freed pages.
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
    if !worker.is_null() {
        unsafe { kthread_stop(worker) };
        // SAFETY: stop joined the worker, and this pointer is uniquely owned
        // by the PE file being closed.
        unsafe { (*running).worker = ptr::null_mut() };
    }
    let guard = take(state.chip)?;
    if let Err(code) = crate::admin::exchange(state.chip, 103, &[state.mask]) {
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
        }
    }
}
