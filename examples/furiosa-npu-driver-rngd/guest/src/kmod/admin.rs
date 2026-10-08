// SPDX-License-Identifier: GPL-2.0
//! BAR0 management queue shared by sysfs and the management character node.
//!
//! The register layout and framing are derived from the installed RNGD
//! 2026.3.1 source; see `REVERSE_ENGINEERING.md`. A slot is published only
//! while its PCI BAR is mapped. The per-slot lock covers management commands
//! and transfer lease acquisition. Removal withdraws the BAR, then waits for
//! every channel lease before unmapping it.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicU32, Ordering};

use kernel::bindings;
use kernel::prelude::*;

const MEMORY: usize = 0x0010_0000;
const CONTROL: usize = 0x0010_0400;
const CQ_TAIL: usize = MEMORY + 0x164;
const CQ_HEAD: usize = MEMORY + 0x168;
const SQE: usize = MEMORY + 0x16c;
const CQE: usize = MEMORY + 0x1ec;
const SQ_TAIL: usize = CONTROL;
const SQ_HEAD: usize = CONTROL + 8;
const HW_ERROR: usize = MEMORY + 0x3fc;
const WORDS: u32 = 32;
pub(crate) const PAYLOAD: usize = 29;
const TIMEOUT_MS: usize = 1000;
const NO_DEVICE: i32 = -19;
const BUSY: i32 = -16;
const INVALID: i32 = -22;
const IO: i32 = -5;
const TIMEOUT: i32 = -110;

unsafe extern "C" {
    /// Exported Linux scheduler sleep; all callers run in process context.
    fn msleep(msecs: u32);
    fn usleep_range_state(min: usize, max: usize, state: u32);
    fn ktime_get_mono_fast_ns() -> u64;
}

/// Completion polls before the wait yields; firmware answers most commands
/// within this span, so a command costs microseconds instead of a jiffy.
const COMPLETION_SPINS: u32 = 256;
/// Bound on one command's completion in monotonic time.
const COMPLETION_NS: u64 = 5_000_000_000;

struct Slot {
    bar: AtomicPtr<c_void>,
    bridge: AtomicPtr<crate::transfer::Bridge>,
    lock: AtomicBool,
    faulted: AtomicBool,
    transfers: AtomicU32,
    channel_locks: [AtomicBool; 8],
}

impl Slot {
    const fn new() -> Self {
        Self {
            bar: AtomicPtr::new(ptr::null_mut()),
            bridge: AtomicPtr::new(ptr::null_mut()),
            lock: AtomicBool::new(false),
            faulted: AtomicBool::new(false),
            transfers: AtomicU32::new(0),
            channel_locks: [const { AtomicBool::new(false) }; 8],
        }
    }
}

/// Every function's management slot, by management index, in pages that
/// stay until module unload.
static SLOTS: crate::table::Table<Slot> = crate::table::Table::new(Slot::new);

struct Guard<'a>(&'a Slot);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.lock.store(false, Ordering::Release);
    }
}

/// Keeps the bridge and BAR0 alive while a DMA command waits or executes.
struct TransferUse<'a>(&'a Slot);

impl Drop for TransferUse<'_> {
    fn drop(&mut self) {
        self.0.transfers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serializes requests for one physical PLDA channel. Distinct channels can
/// progress together, matching the vendor's per-channel `xfer_lock`.
struct ChannelGuard<'a>(&'a AtomicBool);

impl Drop for ChannelGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Owns one channel and the BAR lifetime through an asynchronous transfer.
pub(crate) struct BridgeLease {
    bridge: *mut crate::transfer::Bridge,
    channel: usize,
    _channel: ChannelGuard<'static>,
    _active: TransferUse<'static>,
}

impl BridgeLease {
    pub(crate) fn bridge(&self) -> &crate::transfer::Bridge {
        // The active reference joins PCI removal after this lease drops.
        unsafe { &*self.bridge }
    }

    pub(crate) fn channel(&self) -> usize { self.channel }
}

/// Admits an available DMA channel with one attempt at each short lock.
pub(crate) fn try_bridge(chip: u32) -> Result<Option<BridgeLease>, i32> {
    let slot = slot(chip)?;
    if slot.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return Ok(None);
    }
    let _guard = Guard(slot);
    let bridge = slot.bridge.load(Ordering::Acquire);
    if bridge.is_null() || slot.bar.load(Ordering::Acquire).is_null() {
        return Err(NO_DEVICE);
    }
    if slot.faulted.load(Ordering::Acquire) { return Err(IO); }
    for (channel, lock) in slot.channel_locks.iter().enumerate() {
        if lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            slot.transfers.fetch_add(1, Ordering::AcqRel);
            return Ok(Some(BridgeLease {
                bridge, channel, _channel: ChannelGuard(lock), _active: TransferUse(slot),
            }));
        }
    }
    Ok(None)
}

/// Waits for the first free PLDA channel in sleepable process context.
/// The channels carry identical engines; vendor PE PDMA and DMA-BUF take the
/// first free one (`npu_pdma_try_lock_chan`, npu_pdma_remote.c:122-133).
/// A waiter retries at the completion poll's pace, so a channel passes to
/// the next command within one retry of its release, as a vendor
/// `xfer_lock` waiter wakes at the unlock.
pub(crate) fn lease_channel(chip: u32) -> Result<BridgeLease, i32> {
    loop {
        if let Some(lease) = try_bridge(chip)? { return Ok(lease); }
        crate::transfer::poll_pause();
    }
}

/// Waits for one named channel at the shared admission rate. Vendor
/// `xfer_lock` waits until the channel frees (`npu_pdma.c:414-438`); PCI
/// removal ends the wait.
fn take_channel(slot: &Slot, channel: usize) -> Result<ChannelGuard<'_>, i32> {
    let lock = slot.channel_locks.get(channel).ok_or(INVALID)?;
    loop {
        if slot.bridge.load(Ordering::Acquire).is_null() {
            return Err(NO_DEVICE);
        }
        if lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(ChannelGuard(lock));
        }
        // The wait holds neither the admin queue lock nor another channel.
        crate::transfer::poll_pause();
    }
}

fn take(slot: &Slot) -> Result<Guard<'_>, i32> {
    for _ in 0..TIMEOUT_MS * 2 {
        if slot
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Guard(slot));
        }
        // SAFETY: management requests and PCI probe/remove have sleepable
        // process context, and the symbol is exported by this kernel.
        unsafe { msleep(1) };
    }
    Err(BUSY)
}

fn slot(chip: u32) -> Result<&'static Slot, i32> {
    SLOTS.get(chip).ok_or(NO_DEVICE)
}

/// Frees every slot page at module unload.
pub(crate) fn release() {
    // SAFETY: the module root calls this after every function left, so no
    // command, lease or transfer holds a slot.
    unsafe { SLOTS.release() };
}

unsafe fn read(bar: *mut c_void, offset: usize) -> u32 {
    // SAFETY: caller holds the slot lock and its active BAR0 mapping spans
    // the documented management control and memory windows.
    unsafe { bindings::readl(bar.cast::<u8>().add(offset).cast()) }
}

unsafe fn write(bar: *mut c_void, offset: usize, value: u32) {
    // SAFETY: as for `read`; the caller owns this control queue.
    unsafe { bindings::writel(value, bar.cast::<u8>().add(offset).cast()) };
}

/// One successful completion entry. The count bounds all readable payload.
pub(crate) struct Reply {
    pub(crate) raw: u32,
    pub(crate) count: usize,
    pub(crate) data: [u32; PAYLOAD],
}

/// Publishes BAR0 after validating the idle queue, matching vendor bring-up.
///
/// # Safety
///
/// `bar` is a live BAR0 mapping held until `deactivate` returns.
pub(crate) unsafe fn activate(
    chip: u32,
    bar: *mut c_void,
    bridge: *const crate::transfer::Bridge,
) -> Result<(), i32> {
    if bar.is_null() || bridge.is_null() {
        return Err(NO_DEVICE);
    }
    let slot = SLOTS.ensure(chip)?;
    let _guard = take(slot)?;
    if !slot.bar.load(Ordering::Acquire).is_null()
        || slot.transfers.load(Ordering::Acquire) != 0
    {
        return Err(BUSY);
    }
    // SAFETY: the caller supplies the live BAR0 mapping.
    let head = unsafe { read(bar, SQ_HEAD) };
    let tail = unsafe { read(bar, SQ_TAIL) };
    if head != tail || head >= WORDS {
        return Err(BUSY);
    }
    // Firmware may have left an old completion after a prior driver. The
    // vendor resets both CQ pointers before it accepts new commands.
    // SAFETY: the caller supplies the live BAR0 mapping.
    let cq_head = unsafe { read(bar, CQ_HEAD) };
    // SAFETY: as above.
    let cq_tail = unsafe { read(bar, CQ_TAIL) };
    if cq_head != cq_tail || cq_head >= WORDS {
        // SAFETY: the queue is idle and this function owns its initialization.
        unsafe {
            write(bar, CQ_HEAD, 0);
            write(bar, CQ_TAIL, 0);
        }
    }
    slot.bridge.store(bridge.cast_mut(), Ordering::Release);
    slot.faulted.store(false, Ordering::Release);
    slot.bar.store(bar, Ordering::Release);
    Ok(())
}

/// Withdraws BAR0 and waits for any in-flight sysfs/ioctl user before unmap.
pub(crate) fn deactivate(chip: u32) {
    if let Ok(slot) = slot(chip) {
        loop {
            if let Ok(_guard) = take(slot) {
                slot.bar.store(ptr::null_mut(), Ordering::Release);
                slot.bridge.store(ptr::null_mut(), Ordering::Release);
                slot.faulted.store(false, Ordering::Release);
                break;
            }
        }
        // A transfer acquired its reference while the slot lock was held.
        // After publishing null above, no new reference can enter. Removal
        // waits for every channel owner and queued waiter before unmapping.
        while slot.transfers.load(Ordering::Acquire) != 0 {
            unsafe { msleep(1) };
        }
    }
}

/// Takes a short BAR lifetime reference, then owns only the selected channel.
pub(crate) fn with_bridge<T>(
    chip: u32,
    channel: usize,
    work: impl FnOnce(&crate::transfer::Bridge) -> Result<T, i32>,
) -> Result<T, i32> {
    let slot = slot(chip)?;
    if channel >= slot.channel_locks.len() { return Err(INVALID); }
    let (bridge, _active) = {
        let _guard = match take(slot) {
            Ok(guard) => guard,
            Err(code) => {
                pr_err!("admin: npu{chip} ch{channel} BAR lease admission returned {code}\n");
                return Err(code);
            }
        };
        let bridge = slot.bridge.load(Ordering::Acquire);
        if bridge.is_null() || slot.bar.load(Ordering::Acquire).is_null() {
            return Err(NO_DEVICE);
        }
        if slot.faulted.load(Ordering::Acquire) {
            return Err(IO);
        }
        slot.transfers.fetch_add(1, Ordering::AcqRel);
        (bridge, TransferUse(slot))
    };
    let _channel = match take_channel(slot, channel) {
        Ok(guard) => guard,
        Err(code) => {
            pr_err!("admin: npu{chip} ch{channel} channel lease returned {code}\n");
            return Err(code);
        }
    };
    if slot.bridge.load(Ordering::Acquire) != bridge
        || slot.bar.load(Ordering::Acquire).is_null()
    {
        return Err(NO_DEVICE);
    }
    // SAFETY: the active transfer reference keeps PCI removal from unmapping
    // this bridge. The channel guard excludes another request on its PLDA
    // register block while independent channels proceed concurrently.
    work(unsafe { &*bridge })
}

/// Reads one 32-bit word in the management memory window.
pub(crate) fn memory_word(chip: u32, offset: usize) -> Result<u32, i32> {
    if offset > 0x3fc || offset % 4 != 0 {
        return Err(INVALID);
    }
    let slot = slot(chip)?;
    let _guard = take(slot)?;
    let bar = slot.bar.load(Ordering::Acquire);
    if bar.is_null() {
        return Err(NO_DEVICE);
    }
    // SAFETY: this holds the slot lock across the read and unmap waits for it.
    Ok(unsafe { read(bar, MEMORY + offset) })
}

/// The elements the function's configuration word in doorbell memory
/// assigns it, as a mask (`npu_fn_hw_config.pe_id_bitmap`, word 1).
pub(crate) fn function_elements(chip: u32) -> Result<u32, i32> {
    memory_word(chip, 4)
}

/// The DMA channels the function's configuration word assigns it, as a mask
/// (`npu_fn_hw_config.dma_ch_bitmap`, word 2).
pub(crate) fn function_channels(chip: u32) -> Result<u32, i32> {
    memory_word(chip, 8)
}

/// The doorbell word the firmware publishes the card's HBM size in, in MiB:
/// the word after the eight function data words (`INFO_HBM_SZ_MB_ADDR`).
const HBM_MIB_WORD: usize = 0x40;

/// HBM as the elements address it (`PE_HBM_ADDR_BASE`).
const ELEMENT_MEMORY_BASE: u64 = 0xc0_0000_0000;

/// The span the firmware keeps for itself at the bottom of HBM
/// (`NPU_FW_SIZE`), which element addresses skip.
const FIRMWARE_RESERVATION: u64 = 512 << 20;

/// The device memory the elements address: its base and the bytes the
/// firmware's own reservation leaves of the HBM size the card publishes.
pub(crate) fn element_memory(chip: u32) -> Result<(u64, u64), i32> {
    let mib = u64::from(memory_word(chip, HBM_MIB_WORD)?);
    let bytes = (mib << 20).checked_sub(FIRMWARE_RESERVATION).ok_or(NO_DEVICE)?;
    Ok((ELEMENT_MEMORY_BASE, bytes))
}

/// Sends one serialized admin command and reads its bounded completion.
pub(crate) fn exchange(chip: u32, command: u16, payload: &[u32]) -> Result<Reply, i32> {
    exchange_raw(chip, u32::from(command), payload)
}

/// Sends the full four-byte command word supplied by the management ioctl.
pub(crate) fn exchange_raw(chip: u32, raw: u32, payload: &[u32]) -> Result<Reply, i32> {
    if payload.len() > PAYLOAD {
        return Err(INVALID);
    }
    let slot = slot(chip)?;
    let _guard = take(slot)?;
    let bar = slot.bar.load(Ordering::Acquire);
    if bar.is_null() {
        return Err(NO_DEVICE);
    }
    if slot.faulted.load(Ordering::Acquire) {
        return Err(IO);
    }
    // SAFETY: the lock keeps the mapping live and exclusive until completion.
    unsafe {
        // The reference admin gate uses its software dev_error counter
        // (`npu_trace.h:npu_hw_is_err`), not this raw doorbell word. Probe
        // rejects fatal PLL/HBM bits; power-sense bit 2 is diagnostic and
        // leaves admin commands usable. `slot.faulted` above carries this
        // implementation's unresolved queue errors.
        let mut head = read(bar, SQ_HEAD);
        let mut tail = read(bar, SQ_TAIL);
        let mut cq_head = read(bar, CQ_HEAD);
        let mut cq_tail = read(bar, CQ_TAIL);
        for _ in 0..TIMEOUT_MS {
            if head == tail && head < WORDS && cq_head == cq_tail {
                break;
            }
            msleep(1);
            head = read(bar, SQ_HEAD);
            tail = read(bar, SQ_TAIL);
            cq_head = read(bar, CQ_HEAD);
            cq_tail = read(bar, CQ_TAIL);
        }
        if head != tail || head >= WORDS || cq_head != cq_tail {
            pr_err!("admin: npu{chip} command {raw:#x} occupied SQ={head}/{tail} CQ={cq_head}/{cq_tail}\n");
            return Err(BUSY);
        }
        write(bar, SQE, raw);
        write(bar, SQE + 4, payload.len() as u32);
        for (index, word) in payload.iter().enumerate() {
            write(bar, SQE + 8 + index * 4, *word);
        }
        fence(Ordering::SeqCst);
        write(bar, SQ_TAIL, (tail + 2 + payload.len() as u32) % WORDS);
        let deadline = ktime_get_mono_fast_ns().saturating_add(COMPLETION_NS);
        let mut spins = 0u32;
        loop {
            if read(bar, CQ_HEAD) != read(bar, CQ_TAIL) {
                let answer_raw = read(bar, CQE);
                let count = read(bar, CQE + 4) as usize;
                if count > PAYLOAD {
                    slot.faulted.store(true, Ordering::Release);
                    return Err(INVALID);
                }
                let mut data = [0u32; PAYLOAD];
                for (index, word) in data[..count].iter_mut().enumerate() {
                    *word = read(bar, CQE + 8 + index * 4);
                }
                let cq_head = read(bar, CQ_HEAD);
                fence(Ordering::SeqCst);
                write(bar, CQ_HEAD, (cq_head + 2 + count as u32) % WORDS);
                if answer_raw as u16 != raw as u16 {
                    slot.faulted.store(true, Ordering::Release);
                    return Err(IO);
                }
                let status = (answer_raw >> 16) as i16;
                if status != 0 {
                    return Err(i32::from(status));
                }
                return Ok(Reply { raw: answer_raw, count, data });
            }
            if ktime_get_mono_fast_ns() >= deadline { break; }
            if spins < COMPLETION_SPINS {
                spins += 1;
                core::hint::spin_loop();
            } else {
                // TASK_UNINTERRUPTIBLE, as msleep.
                usleep_range_state(10, 20, 2);
            }
        }
        let sq_head = read(bar, SQ_HEAD);
        let sq_tail = read(bar, SQ_TAIL);
        let cq_head = read(bar, CQ_HEAD);
        let cq_tail = read(bar, CQ_TAIL);
        let hw_error = read(bar, HW_ERROR);
        slot.faulted.store(true, Ordering::Release);
        pr_err!("admin: npu{chip} command {raw:#x} timeout; SQ head={sq_head} tail={sq_tail}, CQ head={cq_head} tail={cq_tail}, HW error={hw_error:#x}\n");
    }
    Err(TIMEOUT)
}
