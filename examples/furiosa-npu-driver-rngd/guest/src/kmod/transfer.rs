// SPDX-License-Identifier: GPL-2.0
//! The kernel half of the transfer stream.
//!
//! This stream owns the PLDA bridge at offset `0x4000_0000` inside BAR0, its
//! MSI-X block at `0x4002_0000`, the eight channels at a stride of `0x40`,
//! the thirty-two-byte descriptors and the thirty-two interrupt vectors. It
//! owns the submission doorbell, the completion path and the interrupt
//! handlers the vendor's eight PDMA, eight element and sixteen management
//! sources need.
//!
//! Every register offset, every descriptor byte and every vector number comes
//! from the freestanding half through the C boundary, so this file holds no
//! second copy of the contract: it maps a BAR, publishes the words the
//! freestanding half computes, and carries the interrupts back.
//!
//! A function this stream serves prints `FUNCTION <name> OK` once it works
//! inside the guest, and the runner's report reads that marker. A function
//! whose contract needs a mapped RNGD function prints no marker here, because
//! no such function binds in this build.
use core::ffi::c_void;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use kernel::bindings;
use kernel::alloc::KVVec;
use kernel::prelude::*;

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
    fn ktime_get_mono_fast_ns() -> u64;
    fn __cond_resched() -> i32;
    fn furiosa_user_map_create(
        dev: *mut c_void,
        user: usize,
        length: usize,
        direction: u32,
        answer: *mut *mut c_void,
    ) -> i32;
    fn furiosa_user_map_create_request(
        dev: *mut c_void,
        user: usize,
        length: usize,
        direction: u32,
        answer: *mut *mut c_void,
    ) -> i32;
    fn furiosa_user_map_segment(
        map: *mut c_void,
        index: u32,
        address: *mut u64,
        length: *mut u32,
    ) -> i32;
    fn furiosa_user_map_destroy(map: *mut c_void);
    fn furiosa_user_map_matches(map: *mut c_void) -> i32;
    fn furiosa_user_map_sync_for_device(map: *mut c_void) -> i32;
    fn furiosa_user_map_sync_for_cpu(map: *mut c_void) -> i32;
    fn furiosa_user_map_copy(map: *mut c_void, offset: usize, target: *mut c_void, length: usize) -> i32;
}

const DMA_CHUNK: usize = 1024 * 1024;
const USER_BOUNCE_CHUNK: usize = 4 * 1024 * 1024;
// The PLDA descriptor chain carries a full inference scatter transfer in one
// start. Each descriptor still observes the controller's 24-bit length cap.
const DIRECT_DMA_CHUNK: usize = 32 * 1024 * 1024;
const DIRECT_DMA_MINIMUM: usize = 16 * 1024 * 1024;
const DIRECT_DOWNLOAD_MINIMUM: usize = 256 * 1024;
const DMA_TIMEOUT_MS: usize = 1000;
const DMA_TIMEOUT_NS: u64 = 1_000_000_000;
static DIRECT_DMA_LOGS: AtomicU32 = AtomicU32::new(0);

/// Paces one completion poll as the reference driver's
/// `npu_dma_completion_poll` does: the next status read follows at once, and
/// the processor passes to another task only when the scheduler asks for it,
/// so a completion is observed within one register read of its arrival.
pub(crate) fn poll_pause() {
    core::hint::spin_loop();
    // SAFETY: every completion wait runs in sleepable process context.
    unsafe { __cond_resched() };
}
static DIRECT_DMA_HIT_LOGS: AtomicU32 = AtomicU32::new(0);

// Both the SDK channel path and the resident channel path enter this SG
// stream. One read exposes the same device-facing intervals for either arm.
static IO_COUNTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static IO_BYTES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static IO_NS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

pub(crate) fn record_pe_request(duration_ns: u64) {
    IO_NS[2].fetch_add(duration_ns, Ordering::Relaxed);
    IO_COUNTS[2].fetch_add(1, Ordering::Relaxed);
}

fn append_decimal(target: *mut u8, offset: &mut usize, mut number: u64) {
    let mut digits = [0u8; 20];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (number % 10) as u8;
        count += 1;
        number /= 10;
        if number == 0 { break; }
    }
    while count != 0 {
        count -= 1;
        unsafe { ptr::write(target.add(*offset), digits[count]) };
        *offset += 1;
    }
}

fn append_field(target: *mut u8, offset: &mut usize, label: &[u8], number: u64) {
    unsafe { ptr::copy_nonoverlapping(label.as_ptr(), target.add(*offset), label.len()) };
    *offset += label.len();
    append_decimal(target, offset, number);
}

unsafe extern "C" fn read_io_metrics(
    target: *mut kernel::ffi::c_char,
    _parameter: *const bindings::kernel_param,
) -> core::ffi::c_int {
    let target = target.cast::<u8>();
    let mut offset = 0;
    append_field(target, &mut offset, b"h2d_count=", IO_COUNTS[0].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" h2d_bytes=", IO_BYTES[0].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" h2d_ns=", IO_NS[0].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" d2h_count=", IO_COUNTS[1].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" d2h_bytes=", IO_BYTES[1].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" d2h_ns=", IO_NS[1].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" pe_count=", IO_COUNTS[2].load(Ordering::Relaxed));
    append_field(target, &mut offset, b" pe_ns=", IO_NS[2].load(Ordering::Relaxed));
    unsafe {
        ptr::write(target.add(offset), b'\n');
        ptr::write(target.add(offset + 1), 0);
    }
    (offset + 1) as core::ffi::c_int
}

static IO_METRICS_OPS: bindings::kernel_param_ops = bindings::kernel_param_ops {
    flags: 0,
    set: None,
    get: Some(read_io_metrics),
    free: None,
};

#[repr(transparent)]
struct IoMetricsParameter(bindings::kernel_param);

unsafe impl Sync for IoMetricsParameter {}

#[used]
#[link_section = "__param"]
static IO_METRICS_PARAMETER: IoMetricsParameter = IoMetricsParameter(bindings::kernel_param {
    name: b"io_metrics\0".as_ptr().cast(),
    mod_: ptr::null_mut(),
    ops: &IO_METRICS_OPS,
    perm: 0o444,
    level: -1,
    flags: 0,
    __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 { arg: ptr::null_mut() },
});

/// One allocation mapped for this PCI function until its transfer settles.
pub(crate) struct Coherent {
    dev: *mut c_void,
    address: *mut c_void,
    bus: u64,
    size: usize,
}

impl Coherent {
    /// The allocation's bus address.
    pub(crate) fn bus(&self) -> u64 { self.bus }

    /// # Safety
    ///
    /// `dev` is a live PCI device's `struct device` with a 47-bit DMA mask.
    pub(crate) unsafe fn allocate(dev: *mut c_void, size: usize) -> Result<Self, i32> {
        let mut bus = 0;
        // SAFETY: the caller holds a live PCI device with a 47-bit DMA mask.
        let address = unsafe {
            dma_alloc_attrs(dev, size, &raw mut bus, bindings::GFP_KERNEL as u32, 0)
        };
        if address.is_null() { return Err(-12); }
        let allocation = Self { dev, address, bus, size };
        if bus.checked_add(size as u64).is_none_or(|end| end > (1u64 << 47)) {
            return Err(-34);
        }
        Ok(allocation)
    }
}

impl Drop for Coherent {
    fn drop(&mut self) {
        // SAFETY: this allocation was made for this PCI device, and callers
        // release it only after the channel is idle.
        unsafe { dma_free_attrs(self.dev, self.size, self.address, self.bus, 0) };
    }
}

/// A userspace region pinned and mapped to this PCI function's DMA domain.
struct MappedUser(*mut c_void);

impl Drop for MappedUser {
    fn drop(&mut self) {
        // SAFETY: the C helper owns the pages, SG table and DMA mapping.
        unsafe { furiosa_user_map_destroy(self.0) };
    }
}

/// One process-owned DMA mapping and descriptor allocation retained across
/// inference requests. The channel lease protects the entry and its reuse.
struct DirectCache {
    user: u64,
    length: usize,
    direction: u32,
    map: MappedUser,
    descriptors: Option<Coherent>,
    segments: usize,
}

/// One DMA segment in an immutable request-wide PLDA chain.
pub(crate) struct SgPart {
    pub(crate) host: u64,
    pub(crate) device: u64,
    pub(crate) length: u32,
}

pub(crate) struct SgChain {
    descriptors: DescriptorPages,
    count: usize,
    total: u32,
}

/// PLDA follows NEXT across independently owned coherent descriptor pages.
struct DescriptorPages {
    pages: KVVec<Coherent>,
    count: usize,
}

impl DescriptorPages {
    fn new() -> Self { Self { pages: KVVec::new(), count: 0 } }

    unsafe fn prepare(&mut self, dev: *mut c_void, count: usize, stage: &mut &'static str) -> Result<(), i32> {
        if count == 0 { return Err(-22); }
        let blocks = count.checked_add(127).ok_or(-7)? / 128;
        *stage = "sg_page_metadata";
        if self.pages.len() < blocks {
            self.pages.reserve(blocks - self.pages.len(), GFP_KERNEL).map_err(|_| -12)?;
        }
        while self.pages.len() < blocks {
            *stage = "sg_page_alloc";
            let page = unsafe { Coherent::allocate(dev, 4096)? };
            self.pages.push(page, GFP_KERNEL).map_err(|_| -12)?;
        }
        self.count = count;
        Ok(())
    }

    fn bus(&self, index: usize) -> Result<u64, i32> {
        if index >= self.count { return Err(-22); }
        self.pages[index / 128].bus.checked_add(((index % 128) * 32) as u64).ok_or(-34)
    }

    unsafe fn address(&self, index: usize) -> Result<*mut u8, i32> {
        if index >= self.count { return Err(-22); }
        Ok(unsafe { self.pages[index / 128].address.cast::<u8>().add((index % 128) * 32) })
    }
}

/// A request owns one short-term pin until DMA completion and STOP.
pub(crate) struct UserRegion {
    map: MappedUser,
    segments: usize,
}

impl UserRegion {
    pub(crate) fn count(&self) -> usize { self.segments }

    /// Copies `target.len()` bytes from `offset` of the pinned region.
    pub(crate) fn copy(&self, offset: usize, target: &mut [u8]) -> Result<(), i32> {
        // SAFETY: the map pins its pages until this region drops, and the
        // helper writes `target.len()` bytes at most.
        let code = unsafe { furiosa_user_map_copy(self.map.0, offset, target.as_mut_ptr().cast(), target.len()) };
        if code != 0 { return Err(code); }
        Ok(())
    }

    pub(crate) fn segment(&self, index: usize) -> Result<(u64, u32), i32> {
        let mut address = 0;
        let mut length = 0;
        let code = unsafe {
            furiosa_user_map_segment(self.map.0, index as u32, &raw mut address, &raw mut length)
        };
        if code != 0 { return Err(code); }
        Ok((address, length))
    }
}

extern "C" {
    fn rngd_transfer_channels() -> i32;
    fn rngd_transfer_channel_offset(channel: usize) -> i64;
    fn rngd_transfer_register(channel: usize, register: usize) -> i64;
    fn rngd_transfer_descriptor_bytes() -> i32;
    fn rngd_transfer_descriptor_alignment() -> i32;
    fn rngd_transfer_address_bits() -> i32;
    fn rngd_transfer_ring_descriptors() -> i32;
    fn rngd_transfer_ring_bytes() -> usize;
    fn rngd_transfer_ring_alignment() -> usize;
    fn rngd_transfer_describe(
        channel: usize,
        direction: u32,
        host: u64,
        device: u64,
        length: u32,
        next: u64,
        descriptor: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_transfer_written_back(
        descriptor: *const u8,
        capacity: usize,
    ) -> i64;
    fn rngd_transfer_start_value(
        channel: usize,
        direction: u32,
        list: u64,
        length: u32,
        step: usize,
    ) -> i64;
    fn rngd_transfer_start_offset(channel: usize, step: usize) -> i64;
    fn rngd_transfer_start_steps() -> i32;
    fn rngd_transfer_start_step() -> i32;
    fn rngd_transfer_submit(channel: usize, descriptors: usize) -> i32;
    fn rngd_transfer_idle(channel: usize, control: u32) -> i32;
    fn rngd_transfer_complete(
        channel: usize,
        status: u32,
        submitted: usize,
    ) -> i32;
    fn rngd_transfer_expired(attempts: usize, limit: usize) -> i32;
    fn rngd_transfer_vector(source: u32, index: usize) -> i32;
    fn rngd_transfer_vector_source(vector: usize) -> i32;
    fn rngd_transfer_vector_index(vector: usize) -> i32;
    fn rngd_transfer_acknowledge(vector: usize) -> i64;
    fn rngd_transfer_acknowledge_offset(vector: usize) -> i64;
    fn rngd_transfer_interrupt_mask(
        channel: usize,
        observed: u32,
        end_enabled: i32,
        error_enabled: i32,
    ) -> i64;
    fn rngd_transfer_uncontracted(status: u32) -> i64;
    fn rngd_transfer_dma_requests(host: u32) -> i64;
    fn rngd_transfer_ended_channels(host: u32) -> i64;
    fn rngd_transfer_errored_channels(host: u32) -> i64;
    fn rngd_transfer_element_sources(status: u32) -> i64;
    fn rngd_transfer_doorbell_sources(status: u32) -> i64;
    fn rngd_transfer_recognized(version: u32) -> i32;
    fn rngd_transfer_host_status_offset() -> i64;
    fn rngd_transfer_host_mask_offset() -> i64;
    fn rngd_transfer_local_mask_offset() -> i64;
    fn rngd_transfer_local_status_offset() -> i64;
    fn rngd_transfer_link_offset() -> i64;
    fn rngd_transfer_management_status_offset() -> i64;
    fn rngd_transfer_management_clear_offset() -> i64;
    fn rngd_transfer_bridge_offset() -> i64;
    fn rngd_transfer_ring_new(
        control: *mut u8,
        bytes: usize,
        slots: *mut u8,
        capacity: usize,
        device: u64,
    ) -> i32;
    fn rngd_transfer_ring_push(
        control: *mut u8,
        channel: usize,
        direction: u32,
        host: u64,
        device: u64,
        length: u32,
        next: u64,
    ) -> i32;
    fn rngd_transfer_ring_slot(control: *const u8, index: usize) -> i64;
    fn rngd_transfer_ring_outstanding(control: *const u8) -> i32;
    fn rngd_transfer_ring_drain(control: *mut u8) -> i32;
    fn rngd_transfer_ring_clear(control: *mut u8, index: usize) -> i32;
    fn rngd_transfer_refusal(
        code: i32,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
}

/// The vectors the bridge requests, which the freestanding half also states.
const VECTORS: u32 = 32;

/// The register number the start plan gives the control word, which is the
/// last step of the plan.
const CONTROL_REGISTER: usize = 7;

/// The register number the status word occupies.
const STATUS_REGISTER: usize = 8;

/// Storage a ring's control block stands in, aligned for it.
#[repr(align(8))]
struct Control([u8; 64]);

/// Storage a ring's slots stand in, aligned to a descriptor.
#[repr(align(32))]
struct Slots([u8; 256]);

/// A mapped RNGD function's PLDA bridge and the interrupts it raises.
///
/// The BAR0 mapping, MSI-X vectors and installed handlers belong to one
/// bound function. The identity stream gives this object a stable address
/// before calling [`install`], since that address is the IRQ cookie.
pub(crate) struct Bridge {
    device: *mut bindings::pci_dev,
    bar0: *mut core::ffi::c_void,
    vectors: i32,
    installed: AtomicU32,
    // admin::with_bridge holds one exclusive lease per channel. That lease
    // also protects each channel's reusable coherent DMA allocation.
    bounce: [UnsafeCell<Option<Coherent>>; 8],
    // Channel ownership loans descriptor pages through its confirmed STOP.
    sg_pages: [UnsafeCell<Option<DescriptorPages>>; 8],
    direct: [UnsafeCell<[*mut DirectCache; 8]>; 8],
    direct_next: [UnsafeCell<usize>; 8],
    sg_started_ns: [AtomicU64; 8],
    sg_bytes: [AtomicU64; 8],
    sg_direction: [AtomicU32; 8],
}

impl Drop for Bridge {
    fn drop(&mut self) {
        for channel in &mut self.sg_pages {
            drop(unsafe { &mut *channel.get() }.take());
        }
        for channel in &mut self.direct {
            for slot in unsafe { &mut *channel.get() } {
                let raw = core::mem::replace(slot, ptr::null_mut());
                if !raw.is_null() {
                    // SAFETY: the slot owns a boxed entry, and PCI teardown
                    // waits until every channel lease has ended.
                    unsafe { drop(KBox::from_raw(raw)) };
                }
            }
        }
    }
}

impl Bridge {
    /// Pins one region for this asynchronous request's channel ownership.
    pub(crate) unsafe fn acquire_user_region(
        &self, channel: usize, direction: u32, user: u64, length: usize,
        stage: &mut &'static str,
    ) -> Result<UserRegion, i32> {
        *stage = "user_bounds";
        if channel >= 8 || direction > 1 || length == 0 || length > DIRECT_DMA_CHUNK {
            return Err(-22);
        }
        *stage = "user_request_pin";
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut map = ptr::null_mut();
        let count = unsafe {
            furiosa_user_map_create_request(dev, user as usize, length, direction, &raw mut map)
        };
        if count <= 0 { return Err(if count == 0 { -5 } else { count }); }
        let map = MappedUser(map);
        *stage = "user_request_sync";
        let synced = unsafe { furiosa_user_map_sync_for_device(map.0) };
        if synced != 0 { return Err(synced); }
        Ok(UserRegion { map, segments: count as usize })
    }

    /// Releases a quiescent request pin after device writes reach its CPU map.
    /// `seen` reads the region's bytes after they reach the CPU's view.
    pub(crate) unsafe fn release_user_region(
        &self, _channel: usize, region: UserRegion, seen: impl FnOnce(&UserRegion),
    ) -> Result<(), i32> {
        let synced = unsafe { furiosa_user_map_sync_for_cpu(region.map.0) };
        if synced != 0 { return Err(synced); }
        seen(&region);
        drop(region);
        Ok(())
    }

    /// Encodes the complete scatter request before its single START.
    pub(crate) unsafe fn prepare_sg_chain(
        &self, channel: usize, direction: u32, parts: &[SgPart],
        stage: &mut &'static str,
    ) -> Result<SgChain, i32> {
        *stage = "sg_chain_bounds";
        if channel >= 8 || direction > 1 || parts.is_empty() { return Err(-22); }
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut descriptors = unsafe { &mut *self.sg_pages[channel].get() }
            .take().unwrap_or_else(DescriptorPages::new);
        unsafe { descriptors.prepare(dev, parts.len(), stage)? };
        let mut total = 0u64;
        for (index, part) in parts.iter().enumerate() {
            *stage = "sg_part_bounds";
            if part.length == 0 || part.length > 0x00ff_ffff
                || part.host.checked_add(u64::from(part.length)).is_none_or(|end| end > (1u64 << 47))
                || part.device < 0xc0_0000_0000
                || part.device.checked_add(u64::from(part.length)).is_none_or(|end| end > 0xcc_0000_0000)
            { return Err(-22); }
            total = total.checked_add(u64::from(part.length)).ok_or(-7)?;
            if total >= (1u64 << 32) { return Err(-7); }
            let next = if index + 1 == parts.len() { 0 } else {
                descriptors.bus(index + 1)?
            };
            *stage = "sg_describe";
            let described = unsafe {
                rngd_transfer_describe(channel, direction, part.host, part.device, part.length, next,
                    descriptors.address(index)?, 32)
            };
            if described != 32 { return Err(if described < 0 { described } else { -22 }); }
        }
        Ok(SgChain { descriptors, count: parts.len(), total: total as u32 })
    }

    /// Returns a request's pages after the owning channel has reached STOP.
    pub(crate) unsafe fn release_sg_chain(&self, channel: usize, chain: SgChain) {
        // The caller retains its channel lease through this reserve update.
        let reserve = unsafe { &mut *self.sg_pages[channel].get() };
        *reserve = Some(chain.descriptors);
    }

    pub(crate) unsafe fn start_sg_chain(&self, channel: usize, direction: u32, chain: &SgChain) -> Result<(), i32> {
        unsafe { self.start_sg_chain_as(channel, direction, chain, false, direction) }
    }

    /// Starts one request-wide chain. `ats` selects translated PCIe requests
    /// for a peer IOVA; `class` 2 keeps peer bytes in their own column, apart
    /// from the host H2D/D2H counters that `io_metrics` publishes.
    pub(crate) unsafe fn start_sg_chain_as(
        &self, channel: usize, direction: u32, chain: &SgChain, ats: bool, class: u32,
    ) -> Result<(), i32> {
        self.sg_started_ns[channel].store(0, Ordering::Relaxed);
        let observed = unsafe { self.read(rngd_transfer_host_status_offset())? };
        let owned = observed & ((1u32 << channel) | (1u32 << (channel + 8)));
        if owned != 0 {
            unsafe { self.write(rngd_transfer_host_status_offset(), owned)? };
            unsafe { self.read(rngd_transfer_host_status_offset())? };
        }
        let started = unsafe { ktime_get_mono_fast_ns() };
        unsafe { self.start_with_ats(channel, direction, chain.descriptors.bus(0)?, chain.total, ats)? };
        self.sg_bytes[channel].store(u64::from(chain.total), Ordering::Relaxed);
        self.sg_direction[channel].store(class, Ordering::Relaxed);
        self.sg_started_ns[channel].store(started, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) unsafe fn wait_sg_chain(&self, channel: usize, chain: &SgChain) -> Result<(), i32> {
        let started = unsafe { ktime_get_mono_fast_ns() };
        let deadline = started.saturating_add(DMA_TIMEOUT_NS);
        loop {
            let status = unsafe { self.status(channel)? };
            // STATUS holds terminal/error flags for one channel operation.
            // The request-owned SG allocation carries its own descriptor bound.
            let terminal = unsafe { rngd_transfer_complete(channel, status, 1) };
            if terminal < 0 { return Err(terminal); }
            let processed = unsafe { self.read(rngd_transfer_register(channel, 9))? };
            if terminal == 1 {
                if processed == chain.total { return Ok(()); }
                pr_err!("transfer: ch{channel} SG terminal status={status:#010x} bytes={processed}/{} descriptors={}\n",
                    chain.total, chain.count);
                return Err(-5);
            }
            if unsafe { ktime_get_mono_fast_ns() } >= deadline { return Err(-110); }
            poll_pause();
        }
    }

    pub(crate) unsafe fn finish_sg_chain(&self, channel: usize) -> Result<(), i32> {
        let result = unsafe { self.finish_peer_linear(channel) };
        let started = self.sg_started_ns[channel].swap(0, Ordering::Relaxed);
        if result.is_ok() && started != 0 {
            let direction = self.sg_direction[channel].load(Ordering::Relaxed) as usize;
            if direction < 2 {
                let elapsed = unsafe { ktime_get_mono_fast_ns() }.saturating_sub(started);
                IO_NS[direction].fetch_add(elapsed, Ordering::Relaxed);
                IO_BYTES[direction].fetch_add(self.sg_bytes[channel].load(Ordering::Relaxed), Ordering::Relaxed);
                IO_COUNTS[direction].fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }
}

impl Bridge {
    /// Waits for one programmed descriptor with a one-second wall-clock bound.
    unsafe fn wait_complete(&self, channel: usize) -> Result<(), i32> {
        unsafe { self.wait_complete_n(channel, 1) }
    }

    /// Waits until the PLDA engine reaches the end of a descriptor chain.
    unsafe fn wait_complete_n(&self, channel: usize, descriptors: usize) -> Result<(), i32> {
        let register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
        let started = unsafe { ktime_get_mono_fast_ns() };
        let deadline = started.saturating_add(DMA_TIMEOUT_NS);
        loop {
            let control = unsafe { self.read(register)? };
            let status = unsafe { self.status(channel)? };
            let completed = unsafe { rngd_transfer_complete(channel, status, descriptors) };
            if completed < 0 { return Err(completed); }
            if control & 1 == 0 && completed == descriptors as i32 { return Ok(()); }
            if unsafe { ktime_get_mono_fast_ns() } >= deadline {
                return Err(-110);
            }
            poll_pause();
        }
    }

    /// Copies between two local HBM ranges using one pinned coherent page
    /// sequence. The read completes before the write starts, so even
    /// overlapping ranges have memmove semantics. This uses the same PLDA
    /// descriptor and completion contract as the local scatter read/write
    /// commands; no kernel virtual address is passed as a DMA address.
    pub(crate) unsafe fn copy_local(
        &self,
        channel: usize,
        source: u64,
        destination: u64,
        length: usize,
    ) -> Result<usize, i32> {
        if channel >= 8 || length == 0 || length >= (1usize << 32) {
            return Err(-22);
        }
        let source_end = source.checked_add(length as u64).ok_or(-22)?;
        let destination_end = destination.checked_add(length as u64).ok_or(-22)?;
        if source < 0xc0_0000_0000 || source_end > 0xcc_0000_0000
            || destination < 0xc0_0000_0000 || destination_end > 0xcc_0000_0000
        {
            return Err(-22);
        }
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let backwards = destination > source && destination < source_end;
        let mut done = 0usize;
        while done < length {
            let mut count = (length - done).min(DMA_CHUNK);
            let offset = if backwards { length - done - count } else { done };
            let data = loop {
                match unsafe { Coherent::allocate(dev, count) } {
                    Ok(data) => break data,
                    Err(-12) if count > 64 * 1024 => {
                        count = (count / 2).max(64 * 1024)
                    }
                    Err(code) => return Err(code),
                }
            };
            let offset = if backwards { length - done - count } else { offset };
            let descriptor = unsafe { Coherent::allocate(dev, 32)? };
            for (direction, device_address) in [
                (1u32, source.checked_add(offset as u64).ok_or(-22)?),
                (0u32, destination.checked_add(offset as u64).ok_or(-22)?),
            ] {
                let described = unsafe {
                    rngd_transfer_describe(
                        channel, direction, data.bus, device_address,
                        count as u32, 0, descriptor.address.cast::<u8>(), 32,
                    )
                };
                if described != 32 {
                    return Err(if described < 0 { described } else { -22 });
                }
                if let Err(code) = unsafe {
                    self.start(channel, direction, descriptor.bus, count as u32)
                } {
                    if unsafe { self.quiesce(channel) }.is_err() {
                        core::mem::forget(data);
                        core::mem::forget(descriptor);
                        return Err(-5);
                    }
                    return Err(code);
                }
                let outcome = unsafe { self.wait_complete(channel) };
                if outcome.is_err() {
                    if unsafe { self.quiesce(channel) }.is_err() {
                        core::mem::forget(data);
                        core::mem::forget(descriptor);
                        return Err(-5);
                    }
                    outcome?;
                }
            }
            done += count;
        }
        Ok(done)
    }

    /// Starts the linear HBM-to-peer command used by PE-triggered PDMA.
    pub(crate) unsafe fn start_peer_linear(
        &self, channel: usize, source: u64, destination: u64, length: u32,
    ) -> Result<(), i32> {
        if channel >= 8 || length == 0 || source < 0xc0_0000_0000
            || source.checked_add(u64::from(length)).is_none_or(|end| end > 0xcc_0000_0000)
            || destination.checked_add(u64::from(length)).is_none_or(|end| end > (1u64 << 47))
        { return Err(-22); }
        let control_register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
        let control = unsafe { self.read(control_register)? };
        let idle = unsafe { rngd_transfer_idle(channel, control) };
        if idle != 0 { return Err(idle); }
        let owned = (1u32 << channel) | (1u32 << (channel + 8));
        let prior = unsafe { self.read(rngd_transfer_host_status_offset())? } & owned;
        if prior != 0 {
            unsafe { self.write(rngd_transfer_host_status_offset(), prior)? };
            unsafe { self.read(rngd_transfer_host_status_offset())? };
        }
        // Source/destination interfaces share the established transfer plan.
        for step in 0..2 {
            let value = unsafe { rngd_transfer_start_value(channel, 1, source, length, step) };
            if value < 0 { return Err(value as i32); }
            let offset = unsafe { rngd_transfer_start_offset(channel, step) };
            unsafe { self.write(offset, value as u32)? };
        }
        for (offset, value) in [
            (2, source as u32), (3, (source >> 32) as u32),
            (4, destination as u32), (5, (destination >> 32) as u32),
            (6, length),
        ] {
            unsafe { self.write(rngd_transfer_register(channel, offset), value)? };
        }
        // Linear mode: start1, stop length/error, end/error IRQ on PCI.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        unsafe { self.write(control_register, 0x0000_23a1)? };
        unsafe { self.read(control_register)? };
        Ok(())
    }

    /// Reads one linear completion while its channel lease remains owned:
    /// the HOST latch first, and the channel status once its end bit is up,
    /// so a running transfer costs one register read a poll.
    pub(crate) unsafe fn poll_peer_linear(&self, channel: usize) -> Result<bool, i32> {
        let host = unsafe { self.read(rngd_transfer_host_status_offset())? };
        if host & (1u32 << (channel + 8)) != 0 { return Err(-5); }
        if host & (1u32 << channel) == 0 { return Ok(false); }
        let status = unsafe { self.status(channel)? };
        let completed = unsafe { rngd_transfer_complete(channel, status, 1) };
        if completed < 0 { return Err(completed); }
        Ok(completed == 1)
    }

    /// Stops the command and consumes only its channel's HOST latch bits.
    /// The next command on the channel reads its control register before
    /// it starts, and that read follows the acknowledging write.
    pub(crate) unsafe fn finish_peer_linear(&self, channel: usize) -> Result<(), i32> {
        unsafe { self.quiesce(channel)? };
        let observed = unsafe { self.read(rngd_transfer_host_status_offset())? };
        let owned = (1u32 << channel) | (1u32 << (channel + 8));
        let acknowledged = observed & owned;
        if acknowledged != 0 {
            unsafe { self.write(rngd_transfer_host_status_offset(), acknowledged)? };
        }
        Ok(())
    }

    /// Transfers between local HBM and one registered peer BAR IOVA.
    /// Direction zero reads PCIe into local HBM; one reads local HBM to PCIe.
    pub(crate) unsafe fn copy_remote_device(
        &self,
        channel: usize,
        direction: u32,
        source: u64,
        destination: u64,
        length: usize,
        ats: bool,
    ) -> Result<usize, i32> {
        if channel >= 8 || length == 0 || length >= (1usize << 32) {
            return Err(-22);
        }
        if direction > 1 { return Err(-22); }
        let (local, remote) = if direction == 1 {
            (source, destination)
        } else {
            (destination, source)
        };
        let end = local.checked_add(length as u64).ok_or(-22)?;
        if local < 0xc0_0000_0000 || end > 0xcc_0000_0000
            || remote.checked_add(length as u64).is_none_or(|end| end > (1u64 << 47))
        {
            return Err(-22);
        }
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut done = 0;
        while done < length {
            let count = (length - done).min(0x00ff_ffff);
            let descriptor = unsafe { Coherent::allocate(dev, 32)? };
            let peer_at = remote.checked_add(done as u64).ok_or(-22)?;
            let local_at = local.checked_add(done as u64).ok_or(-22)?;
            let described = unsafe {
                rngd_transfer_describe(
                    channel, direction, peer_at, local_at, count as u32, 0,
                    descriptor.address.cast::<u8>(), 32,
                )
            };
            if described != 32 { return Err(if described < 0 { described } else { -22 }); }
            if let Err(code) = unsafe { self.start_with_ats(channel, direction, descriptor.bus, count as u32, ats) } {
                // `start` reads CONTROL after publishing START. A failed
                // readback leaves DMA ownership ambiguous until STOP clears.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(descriptor);
                    return Err(-117); // EUCLEAN: caller retains mapped DMA memory.
                }
                return Err(code);
            }
            let outcome = unsafe { self.wait_complete(channel) };
            if outcome.is_err() {
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(descriptor);
                    return Err(-117); // EUCLEAN: caller retains mapped DMA memory.
                }
                outcome?;
            }
            done += count;
        }
        Ok(done)
    }

    /// Pins and maps a large userspace region directly into the PCI DMA domain.
    /// A resource refusal lets the caller use its coherent bounce path.
    unsafe fn copy_user_direct(
        &self,
        channel: usize,
        direction: u32,
        user: u64,
        device: u64,
        length: usize,
    ) -> Result<bool, i32> {
        // admin::with_bridge grants exclusive use of this channel. Each
        // cached map also retains its mm identity, so another process cannot
        // reuse an identical virtual address as a DMA cache hit.
        let cache = unsafe { &mut *self.direct[channel].get() };
        let hit = cache.iter().position(|item| {
            let Some(entry) = (unsafe { (*item).as_ref() }) else { return false; };
            entry.user == user && entry.length == length && entry.direction == direction
                && unsafe { furiosa_user_map_matches(entry.map.0) } != 0
        });
        if hit.is_some() && DIRECT_DMA_HIT_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
            pr_info!("transfer: ch{channel} direct SG cached bytes={length}\n");
        }
        let mut entry = if let Some(slot) = hit {
            let raw = core::mem::replace(&mut cache[slot], ptr::null_mut());
            // SAFETY: this pointer came from one KBox::into_raw in this cache.
            unsafe { KBox::from_raw(raw) }
        } else {
            let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
            let mut raw = ptr::null_mut();
            let segments = unsafe {
                furiosa_user_map_create(dev, user as usize, length, direction, &raw mut raw)
            };
            if segments <= 0 {
                if DIRECT_DMA_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                    pr_info!("transfer: ch{channel} direct SG fallback bytes={length} code={segments}\n");
                }
                return Ok(false);
            }
            let map = MappedUser(raw);
            let segments = segments as usize;
            // Huge-page scratch normally maps to one IOVA span. Fragmented
            // short output stays on the reusable coherent bounce path.
            if direction == 1 && length < DIRECT_DMA_MINIMUM && segments > 4 {
                if DIRECT_DMA_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                    pr_info!("transfer: ch{channel} direct download fragmented bytes={length} segments={segments}\n");
                }
                return Ok(false);
            }
            let descriptors = match unsafe { Coherent::allocate(dev, segments * 32) } {
                Ok(allocation) => allocation,
                Err(-12) => return Ok(false),
                Err(code) => return Err(code),
            };
            match KBox::new(
                DirectCache { user, length, direction, map, descriptors: Some(descriptors), segments },
                GFP_KERNEL,
            ) {
                Ok(entry) => entry,
                Err(_) => return Ok(false),
            }
        };
        if entry.descriptors.is_none() {
            let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
            entry.descriptors = match unsafe { Coherent::allocate(dev, entry.segments * 32) } {
                Ok(allocation) => Some(allocation),
                Err(-12) => return Ok(false),
                Err(code) => return Err(code),
            };
        }
        let descriptors = entry.descriptors.as_ref().unwrap();
        let mut offset = 0usize;
        for index in 0..entry.segments {
            let mut address = 0u64;
            let mut count = 0u32;
            let result = unsafe {
                furiosa_user_map_segment(entry.map.0, index as u32, &raw mut address, &raw mut count)
            };
            if result != 0 { return Err(result); }
            let at = device.checked_add(offset as u64).ok_or(-22)?;
            let next = if index + 1 == entry.segments {
                0
            } else {
                descriptors.bus.checked_add(((index + 1) * 32) as u64).ok_or(-22)?
            };
            let described = unsafe {
                rngd_transfer_describe(
                    channel, direction, address, at, count, next,
                    descriptors.address.cast::<u8>().add(index * 32), 32,
                )
            };
            if described != 32 {
                return Err(if described < 0 { described } else { -22 });
            }
            offset = offset.checked_add(count as usize).ok_or(-22)?;
        }
        if offset != length { return Err(-5); }
        let sync = unsafe { furiosa_user_map_sync_for_device(entry.map.0) };
        if sync != 0 { return Ok(false); }
        if let Err(code) = unsafe {
            self.start(channel, direction, descriptors.bus, length as u32)
        } {
            if unsafe { self.quiesce(channel) }.is_err() {
                let _ = KBox::into_raw(entry);
                return Err(-117);
            }
            return Err(code);
        }
        let outcome = unsafe { self.wait_complete_n(channel, entry.segments) };
        if outcome.is_err() {
            if unsafe { self.quiesce(channel) }.is_err() {
                let _ = KBox::into_raw(entry);
                return Err(-117);
            }
            outcome?;
        }
        let sync = unsafe { furiosa_user_map_sync_for_cpu(entry.map.0) };
        if sync != 0 { return Err(sync); }
        if unsafe { furiosa_user_map_matches(entry.map.0) } == 0 {
            return Ok(false);
        }
        if DIRECT_DMA_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
            pr_info!("transfer: ch{channel} direct SG bytes={length} segments={} cache={}\n", entry.segments, hit.is_some());
        }
        let slot = hit.unwrap_or_else(|| {
            let next = unsafe { &mut *self.direct_next[channel].get() };
            let slot = *next;
            *next = (slot + 1) % cache.len();
            slot
        });
        let old = core::mem::replace(&mut cache[slot], KBox::into_raw(entry));
        if !old.is_null() {
            // SAFETY: every occupied slot owns one boxed cache entry.
            unsafe { drop(KBox::from_raw(old)) };
        }
        Ok(true)
    }

    /// Copies one userspace region through direct SG DMA or a coherent buffer.
    ///
    /// `admin::with_bridge` owns one channel lease and a PCI removal barrier.
    /// Each hardware request is bounded by the vendor's 1000 ms
    /// poll timeout. If the controller cannot be stopped, its DMA allocations
    /// remain pinned so no DMA can target freed pages.
    pub(crate) unsafe fn copy_user(
        &self,
        channel: usize,
        direction: u32,
        user: u64,
        device: u64,
        length: usize,
    ) -> Result<usize, i32> {
        unsafe { self.copy_user_inner(channel, direction, user, device, length) }
    }

    unsafe fn copy_user_inner(
        &self,
        channel: usize,
        direction: u32,
        user: u64,
        device: u64,
        length: usize,
    ) -> Result<usize, i32> {
        if channel >= 8 || direction > 1 || length >= (1usize << 32) {
            return Err(-22);
        }
        let end = device.checked_add(length as u64).ok_or(-22)?;
        if device < 0xc0_0000_0000 || end > 0xcc_0000_0000 {
            return Err(-22);
        }
        // SAFETY: the bridge keeps the PCI function live until removal.
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        // SAFETY: admin::with_bridge holds the exclusive lease for `channel`
        // through this call and removal waits for its transfer reference.
        let cache = unsafe { &mut *self.bounce[channel].get() };
        let mut done = 0;
        let mut direct_available = true;
        while done < length {
            if direct_available && (length >= DIRECT_DMA_MINIMUM
                || direction == 1 && length >= DIRECT_DOWNLOAD_MINIMUM) {
                let count = (length - done).min(DIRECT_DMA_CHUNK);
                let user_at = user.checked_add(done as u64).ok_or(-22)?;
                let device_at = device.checked_add(done as u64).ok_or(-22)?;
                if unsafe {
                    self.copy_user_direct(channel, direction, user_at, device_at, count)
                }? {
                    done += count;
                    continue;
                }
                direct_available = false;
            }
            let mut count = (length - done).min(USER_BOUNCE_CHUNK);
            if let Some(stored) = cache.as_ref() {
                let capacity = stored.size.saturating_sub(64) & !31;
                if capacity >= 64 * 1024 {
                    count = count.min(capacity);
                }
            }
            let user_at = user.checked_add(done as u64).ok_or(-22)?;
            let device_at = device.checked_add(done as u64).ok_or(-22)?;
            // SAFETY: the PCI function and its 47-bit DMA mask stand for the
            // duration of this call under the bridge lock.
            let data = loop {
                let descriptor_offset = (count + 31) & !31;
                let required = descriptor_offset + 32;
                if cache.as_ref().is_some_and(|stored| stored.size >= required) {
                    break cache.take().expect("coherent cache capacity checked");
                }
                *cache = None;
                match unsafe { Coherent::allocate(dev, required) } {
                    Ok(data) => break data,
                    Err(-12) if count > 64 * 1024 => count = (count / 2).max(64 * 1024),
                    Err(code) => return Err(code),
                }
            };
            // The descriptor shares the coherent allocation with data. Its
            // offset preserves the PLDA 32-byte descriptor alignment.
            let descriptor_offset = (count + 31) & !31;
            let descriptor_address = unsafe { data.address.cast::<u8>().add(descriptor_offset) };
            let descriptor_bus = data.bus + descriptor_offset as u64;
            if direction == 0 {
                // SAFETY: copy_from_user validates the caller's pointer.
                let left = unsafe {
                    bindings::copy_from_user(
                        data.address,
                        ptr::with_exposed_provenance::<c_void>(user_at as usize),
                        count,
                    )
                };
                if left != 0 { return Err(-14); }
            }
            // SAFETY: the descriptor occupies the aligned tail of this
            // exclusively owned coherent allocation.
            let described = unsafe {
                rngd_transfer_describe(
                    channel,
                    direction,
                    data.bus,
                    device_at,
                    count as u32,
                    0,
                    descriptor_address,
                    32,
                )
            };
            if described != 32 { return Err(if described < 0 { described } else { -22 }); }
            // SAFETY: the combined descriptor and data allocation remains
            // coherent and pinned until completion or a successful stop.
            if let Err(code) = unsafe {
                self.start(channel, direction, descriptor_bus, count as u32)
            } {
                // The final readback can fail after START reached hardware.
                // Keep the coherent allocation pinned if STOP is uncertain.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    return Err(-5);
                }
                return Err(code);
            }
            let outcome = unsafe { self.wait_complete(channel) };
            if outcome.is_err() {
                // SAFETY: this bridge owns the channel under the slot lock.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    return Err(-5);
                }
                outcome?;
            }
            if direction == 1 {
                // SAFETY: copy_to_user validates the caller's pointer.
                let left = unsafe {
                    bindings::copy_to_user(
                        ptr::with_exposed_provenance_mut::<c_void>(user_at as usize),
                        data.address,
                        count,
                    )
                };
                if left != 0 { return Err(-14); }
            }
            done += count;
            *cache = Some(data);
        }
        Ok(done)
    }

    /// Transfers one user-backed VFS iterator at its file's HBM offset.
    /// The iterator is advanced only by the kernel copy helpers; the coherent
    /// pages and PLDA descriptor stay pinned through DMA completion or STOP.
    pub(crate) unsafe fn copy_iter(
        &self,
        channel: usize,
        direction: u32,
        iter: *mut bindings::iov_iter,
        device: u64,
        length: usize,
    ) -> Result<usize, i32> {
        if channel >= 8 || direction > 1 || iter.is_null()
            || length >= (1usize << 32)
        {
            return Err(-22);
        }
        let end = device.checked_add(length as u64).ok_or(-22)?;
        if device < 0xc0_0000_0000 || end > 0xcc_0000_0000 {
            return Err(-22);
        }
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut done = 0;
        while done < length {
            let mut count = (length - done).min(DMA_CHUNK);
            let at = device.checked_add(done as u64).ok_or(-22)?;
            let data = loop {
                match unsafe { Coherent::allocate(dev, count) } {
                    Ok(data) => break data,
                    Err(-12) if count > 64 * 1024 => {
                        count = (count / 2).max(64 * 1024)
                    }
                    Err(code) => return Err(code),
                }
            };
            let descriptor = unsafe { Coherent::allocate(dev, 32)? };
            if direction == 0
                && unsafe { bindings::_copy_from_iter(data.address, count, iter) } != count
            {
                return Err(-14);
            }
            let described = unsafe {
                rngd_transfer_describe(
                    channel, direction, data.bus, at, count as u32, 0,
                    descriptor.address.cast::<u8>(), 32,
                )
            };
            if described != 32 {
                return Err(if described < 0 { described } else { -22 });
            }
            if let Err(code) = unsafe {
                self.start(channel, direction, descriptor.bus, count as u32)
            } {
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    core::mem::forget(descriptor);
                    return Err(-5);
                }
                return Err(code);
            }
            let outcome = unsafe { self.wait_complete(channel) };
            if outcome.is_err() {
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    core::mem::forget(descriptor);
                    return Err(-5);
                }
                outcome?;
            }
            if direction == 1
                && unsafe { bindings::_copy_to_iter(data.address, count, iter) } != count
            {
                return Err(-14);
            }
            done += count;
        }
        Ok(done)
    }

    /// Stops one channel and waits for its START bit to clear.
    unsafe fn quiesce(&self, channel: usize) -> Result<(), i32> {
        let register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
        // SAFETY: this bridge owns the BAR0 mapping and channel.
        let control = unsafe { self.read(register)? };
        if control & 1 != 0 {
            // SAFETY: clearing START is the vendor controller's stop request.
            unsafe { self.write(register, control & !1)? };
        }
        for _ in 0..DMA_TIMEOUT_MS {
            // SAFETY: this bridge owns the BAR0 mapping.
            if unsafe { self.read(register)? } & 1 == 0 { return Ok(()); }
            // SAFETY: this ioctl runs in sleepable process context.
            unsafe { msleep(1) };
        }
        Err(-110)
    }

    /// Clears the end and error latches a function reset leaves in the HOST
    /// status word, once every channel stands idle; a running channel
    /// refuses the function with `-EBUSY`. Attach and release both run it:
    /// the vendor module reads a set end latch as the completion of its own
    /// first transfer (`npu_pdma_copy_pe_fw`), so the bridge goes back with
    /// the latches it was found with.
    ///
    /// # Safety
    ///
    /// This bridge holds the BAR0 mapping and no transfer of it runs.
    unsafe fn quiesce_latches(&self) -> Result<(), i32> {
        // SAFETY: the freestanding half reads a plain integer.
        let channels = unsafe { rngd_transfer_channels() };
        let channels = usize::try_from(channels).map_err(|_| channels)?;
        let mut owned = 0_u32;
        for channel in 0..channels {
            let register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
            // SAFETY: this bridge owns the BAR0 mapping.
            if unsafe { self.read(register)? } & 1 != 0 {
                pr_err!("transfer: ch{channel} runs\n");
                return Err(-16);
            }
            owned |= (1_u32 << channel) | (1_u32 << (channel + 8));
        }
        // SAFETY: as above; the HOST status latches clear on a one written back.
        let latched = unsafe { self.read(rngd_transfer_host_status_offset())? } & owned;
        if latched != 0 {
            // SAFETY: as above.
            unsafe { self.write(rngd_transfer_host_status_offset(), latched)? };
            // SAFETY: as above.
            unsafe { self.read(rngd_transfer_host_status_offset())? };
        }
        Ok(())
    }

    /// Maps BAR0, recognizes the bridge and allocates its MSI-X vectors.
    ///
    /// The bridge is recognized from the product identity its version word
    /// carries, which the freestanding half decodes. A function whose version
    /// word names another bridge is refused rather than programmed.
    ///
    /// # Safety
    ///
    /// `device` addresses a PCI function this driver has enabled and set
    /// bus-mastering on, and no other caller holds its BAR0 mapping.
    pub(crate) unsafe fn attach(
        device: *mut bindings::pci_dev,
    ) -> core::result::Result<Self, i32> {
        if device.is_null() {
            return Err(-14);
        }
        // SAFETY: the caller states that `device` addresses an enabled PCI
        // function, which is what `pci_iomap` requires of it.
        let bar0 = unsafe { bindings::pci_iomap(device, 0, 0) };
        if bar0.is_null() {
            return Err(-12);
        }
        let mut bridge = Self {
            device,
            bar0,
            vectors: 0,
            installed: AtomicU32::new(0),
            bounce: [const { UnsafeCell::new(None) }; 8],
            sg_pages: [const { UnsafeCell::new(None) }; 8],
            direct: [const { UnsafeCell::new([ptr::null_mut(); 8]) }; 8],
            direct_next: [const { UnsafeCell::new(0) }; 8],
            sg_started_ns: [const { AtomicU64::new(0) }; 8],
            sg_bytes: [const { AtomicU64::new(0) }; 8],
            sg_direction: [const { AtomicU32::new(0) }; 8],
        };
        // SAFETY: the mapping above covers BAR0, and the offset comes from
        // the freestanding half's own contract.
        let version =
            match unsafe { bridge.read(rngd_transfer_bridge_offset()) } {
                Ok(word) => word,
                Err(code) => {
                    // SAFETY: `bar0` is the mapping `pci_iomap` answered.
                    unsafe { bindings::pci_iounmap(device, bar0) };
                    return Err(code);
                }
            };
        // SAFETY: the freestanding half reads a plain word and owns no memory.
        if unsafe { rngd_transfer_recognized(version) } == 0 {
            pr_err!(
                "transfer: bridge version {version:#x} is not a PLDA bridge\n"
            );
            // SAFETY: `bar0` is the mapping `pci_iomap` answered.
            unsafe { bindings::pci_iounmap(device, bar0) };
            return Err(-19);
        }
        // SAFETY: the mapping covers BAR0 and the offsets are the contract's.
        if let Err(code) = unsafe { bridge.quiesce_latches() } {
            // SAFETY: `bar0` is the mapping `pci_iomap` answered.
            unsafe { bindings::pci_iounmap(device, bar0) };
            return Err(code);
        }
        // SAFETY: the caller states that `device` addresses an enabled PCI
        // function; the call allocates exactly the vectors the contract names
        // and answers a negative errno when it cannot.
        let vectors = unsafe {
            bindings::pci_alloc_irq_vectors(
                device,
                VECTORS,
                VECTORS,
                bindings::PCI_IRQ_MSIX,
            )
        };
        if vectors < 0 {
            // SAFETY: `bar0` is the mapping `pci_iomap` answered.
            unsafe { bindings::pci_iounmap(device, bar0) };
            return Err(vectors);
        }
        bridge.vectors = vectors;
        // Every channel interrupt stays masked until a transfer asks for it,
        // which is the state the contract names after setup.
        // SAFETY: the mapping covers BAR0 and the offset is the contract's.
        if let Err(code) =
            unsafe { bridge.write(rngd_transfer_host_mask_offset(), 0) }
        {
            // SAFETY: the vectors and the mapping are this object's.
            unsafe { bridge.release() };
            return Err(code);
        }
        // SAFETY: as above.
        if let Err(code) =
            unsafe { bridge.write(rngd_transfer_local_mask_offset(), 0) }
        {
            // SAFETY: the vectors and the mapping are this object's.
            unsafe { bridge.release() };
            return Err(code);
        }
        Ok(bridge)
    }

    /// Installs one handler per DMA channel vector.
    ///
    /// The vector each channel occupies comes from the freestanding half, so
    /// the partition this driver uses is stated once and read here.
    ///
    /// # Safety
    ///
    /// This object holds the vectors `attach` allocated, has a stable address,
    /// and no handler of this object is installed yet.
    pub(crate) unsafe fn install(&self) -> core::result::Result<(), i32> {
        // SAFETY: the freestanding half reads a plain integer.
        let channels = unsafe { rngd_transfer_channels() };
        if channels < 0 {
            return Err(channels);
        }
        let mut channel = 0;
        while i32::try_from(channel).unwrap_or(i32::MAX) < channels {
            // SAFETY: the freestanding half reads plain integers.
            let vector = unsafe { rngd_transfer_vector(0, channel) };
            if vector < 0 {
                // SAFETY: the handlers installed so far are this object's.
                unsafe { self.uninstall() };
                return Err(vector);
            }
            let Ok(vector) = u32::try_from(vector) else {
                // SAFETY: as above.
                unsafe { self.uninstall() };
                return Err(-22);
            };
            // SAFETY: this object holds the vectors `attach` allocated, and
            // `vector` stands inside them.
            let irq = unsafe { bindings::pci_irq_vector(self.device, vector) };
            if irq < 0 {
                // SAFETY: as above.
                unsafe { self.uninstall() };
                return Err(irq);
            }
            let Ok(irq) = u32::try_from(irq) else {
                // SAFETY: as above.
                unsafe { self.uninstall() };
                return Err(-22);
            };
            // SAFETY: `handler` is an `extern "C"` function of the interrupt
            // handler shape, the name is a static nul-terminated string, and
            // the cookie is this object, which outlives the handler because
            // `uninstall` frees every vector before it drops.
            let installed = unsafe {
                bindings::request_threaded_irq(
                    irq,
                    Some(handler),
                    None,
                    0,
                    c"furiosa_rngd".as_ptr().cast(),
                    core::ptr::from_ref(self).cast_mut().cast(),
                )
            };
            if installed < 0 {
                // SAFETY: as above.
                unsafe { self.uninstall() };
                return Err(installed);
            }
            self.installed.fetch_add(1, Ordering::Release);
            channel += 1;
        }
        Ok(())
    }

    /// Frees every handler this object installed.
    ///
    /// # Safety
    ///
    /// This object holds the vectors `attach` allocated.
    pub(crate) unsafe fn uninstall(&self) {
        let mut installed = self.installed.swap(0, Ordering::AcqRel);
        while installed > 0 {
            installed -= 1;
            // SAFETY: the freestanding half reads plain integers.
            let vector = unsafe {
                rngd_transfer_vector(0, usize::try_from(installed).unwrap_or(0))
            };
            let Ok(vector) = u32::try_from(vector) else {
                continue;
            };
            // SAFETY: this object holds the vectors `attach` allocated.
            let irq = unsafe { bindings::pci_irq_vector(self.device, vector) };
            let Ok(irq) = u32::try_from(irq) else {
                continue;
            };
            // SAFETY: the cookie is the same one `install` registered.
            unsafe {
                bindings::free_irq(
                    irq,
                    core::ptr::from_ref(self).cast_mut().cast(),
                )
            };
        }
    }

    /// Frees the vectors and unmaps BAR0.
    ///
    /// # Safety
    ///
    /// No handler of this object is installed.
    pub(crate) unsafe fn release(&mut self) {
        // SAFETY: this object holds the vectors `attach` allocated.
        unsafe { bindings::pci_free_irq_vectors(self.device) };
        if !self.bar0.is_null() {
            // SAFETY: the BAR0 mapping is still held and no transfer runs.
            if let Err(code) = unsafe { self.quiesce_latches() } {
                pr_err!("transfer: release leaves the HOST latches ({code})\n");
            }
            // SAFETY: `bar0` is the mapping `pci_iomap` answered.
            unsafe { bindings::pci_iounmap(self.device, self.bar0) };
            self.bar0 = core::ptr::null_mut();
        }
    }

    /// Publishes one channel's start plan, `START` last.
    ///
    /// The plan's every offset and every value comes from the freestanding
    /// half. A barrier stands between the seven parameter writes and the
    /// control write, and a read of the control register drains the posted
    /// writes, which is the ordering the contract names.
    ///
    /// # Safety
    ///
    /// The descriptor list stands at `list` as a bus address of this device,
    /// its memory is pinned and coherent for the whole transfer, and no other
    /// caller programs this channel.
    pub(crate) unsafe fn start(
        &self,
        channel: usize,
        direction: u32,
        list: u64,
        length: u32,
    ) -> core::result::Result<(), i32> {
        unsafe { self.start_with_ats(channel, direction, list, length, false) }
    }

    /// Remote PDMA uses a translated PCIe memory request when its channel
    /// receives `_IOWR('R', 1, unsigned long)` with value one. The PLDA
    /// source/destination parameter encodes TLP type at bits 18:16.
    pub(crate) unsafe fn start_with_ats(
        &self,
        channel: usize,
        direction: u32,
        list: u64,
        length: u32,
        ats: bool,
    ) -> core::result::Result<(), i32> {
        // SAFETY: the mapping covers BAR0 and the offset is the contract's.
        let control = unsafe {
            self.read(rngd_transfer_register(channel, CONTROL_REGISTER))?
        };
        // SAFETY: the freestanding half reads plain integers.
        let idle = unsafe { rngd_transfer_idle(channel, control) };
        if idle != 0 {
            let status = unsafe { self.status(channel) }.unwrap_or(0xffff_ffff);
            pr_err!(
                "transfer: ch{channel} start busy control={control:#010x} status={status:#010x} code={idle}\n"
            );
            return Err(idle);
        }
        // SAFETY: the freestanding half reads plain integers.
        let steps = unsafe { rngd_transfer_start_steps() };
        if steps < 0 {
            return Err(steps);
        }
        // SAFETY: as above.
        let last = unsafe { rngd_transfer_start_step() };
        if last < 0 {
            return Err(last);
        }
        let Ok(steps) = usize::try_from(steps) else {
            return Err(-22);
        };
        let Ok(last) = usize::try_from(last) else {
            return Err(-22);
        };
        let mut step = 0;
        while step < steps {
            // SAFETY: the freestanding half reads plain integers.
            let value = unsafe {
                rngd_transfer_start_value(
                    channel, direction, list, length, step,
                )
            };
            if value < 0 {
                return Err(i32::try_from(value).unwrap_or(-22));
            }
            let Ok(mut value) = u32::try_from(value) else {
                return Err(-22);
            };
            if ats && ((direction == 0 && step == 0) || (direction == 1 && step == 1)) {
                value |= 5 << 16;
            }
            // SAFETY: as above.
            let offset = unsafe { rngd_transfer_start_offset(channel, step) };
            if step == last {
                // Every parameter write stands before the start bit reaches
                // the controller.
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            }
            // SAFETY: the mapping covers BAR0 and the offset is the
            // contract's, and the caller states this channel is this
            // caller's.
            unsafe { self.write(offset, value)? };
            step += 1;
        }
        // A read of the same controller drains the posted writes.
        // SAFETY: the mapping covers BAR0 and the offset is the contract's.
        unsafe {
            self.read(rngd_transfer_register(channel, CONTROL_REGISTER))?
        };
        Ok(())
    }

    /// Answers one channel's status word.
    ///
    /// # Safety
    ///
    /// This object holds the BAR0 mapping `attach` made.
    pub(crate) unsafe fn status(
        &self,
        channel: usize,
    ) -> core::result::Result<u32, i32> {
        // SAFETY: the mapping covers BAR0 and the offset is the contract's.
        unsafe { self.read(rngd_transfer_register(channel, STATUS_REGISTER)) }
    }

    /// Reads one BAR0 offset the freestanding half answered.
    ///
    /// # Safety
    ///
    /// This object holds the BAR0 mapping `attach` made.
    unsafe fn read(&self, offset: i64) -> core::result::Result<u32, i32> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(i32::try_from(offset).unwrap_or(-22));
        };
        // SAFETY: the offset came from the freestanding half's own contract,
        // which keeps it inside BAR0, and the caller states this object holds
        // that mapping.
        Ok(unsafe {
            bindings::readl(self.bar0.cast::<u8>().add(offset).cast())
        })
    }

    /// Writes one BAR0 offset the freestanding half answered.
    ///
    /// # Safety
    ///
    /// This object holds the BAR0 mapping `attach` made, and the caller owns
    /// the register the offset names.
    unsafe fn write(
        &self,
        offset: i64,
        value: u32,
    ) -> core::result::Result<(), i32> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(i32::try_from(offset).unwrap_or(-22));
        };
        // SAFETY: as `read`, and the caller states it owns the register.
        unsafe {
            bindings::writel(value, self.bar0.cast::<u8>().add(offset).cast())
        };
        Ok(())
    }
}

/// Serves one DMA interrupt.
///
/// The handler reads the host interrupt status word, asks the freestanding
/// half which channels ended and which errored, and acknowledges exactly the
/// bits those channels own. A word carrying no DMA request is left to the
/// next handler on the line.
///
/// # Safety
///
/// `cookie` is the [`Bridge`] the matching `request_threaded_irq` registered,
/// and that bridge outlives every handler it installed.
unsafe extern "C" fn handler(
    _irq: i32,
    cookie: *mut core::ffi::c_void,
) -> bindings::irqreturn_t {
    if cookie.is_null() {
        return bindings::irqreturn_IRQ_NONE;
    }
    // SAFETY: the caller states the cookie is the registered bridge, which
    // outlives this handler.
    let bridge = unsafe { &*cookie.cast::<Bridge>() };
    // SAFETY: the bridge holds the BAR0 mapping for as long as a handler of
    // it is installed.
    let Ok(observed) =
        (unsafe { bridge.read(rngd_transfer_host_status_offset()) })
    else {
        return bindings::irqreturn_IRQ_NONE;
    };
    // SAFETY: the freestanding half reads a plain word.
    let requests = unsafe { rngd_transfer_dma_requests(observed) };
    if requests <= 0 {
        return bindings::irqreturn_IRQ_NONE;
    }
    // SAFETY: the freestanding half reads plain words.
    let ended = unsafe { rngd_transfer_ended_channels(observed) };
    // SAFETY: as above.
    let errored = unsafe { rngd_transfer_errored_channels(observed) };
    let mut cleared = 0_u32;
    let mut channel = 0_usize;
    while channel < 8 {
        let bit = 1_i64 << channel;
        if ended & bit != 0 || errored & bit != 0 {
            // SAFETY: the freestanding half reads plain integers.
            let vector = unsafe { rngd_transfer_vector(0, channel) };
            if vector >= 0 {
                // SAFETY: as above.
                let mask = unsafe {
                    rngd_transfer_acknowledge(
                        usize::try_from(vector).unwrap_or(0),
                    )
                };
                if mask > 0 {
                    cleared |= u32::try_from(mask).unwrap_or(0);
                }
            }
        }
        channel += 1;
    }
    if cleared == 0 {
        return bindings::irqreturn_IRQ_NONE;
    }
    // SAFETY: the bridge holds the BAR0 mapping, and the mask covers only the
    // bits the channels this driver owns carry.
    let written = unsafe {
        bridge.write(rngd_transfer_host_status_offset(), cleared & observed)
    };
    if written.is_err() {
        return bindings::irqreturn_IRQ_NONE;
    }
    bindings::irqreturn_IRQ_HANDLED
}

/// Prints the marker one function owns when its check passed.
fn mark(name: &str, passed: bool) -> bool {
    if passed {
        pr_info!("FUNCTION {name} OK\n");
    } else {
        pr_info!("FUNCTION {name} MISMATCH\n");
    }
    passed
}

/// Reports what the freestanding half answers for this stream.
///
/// Every check below compares the freestanding half's answer against the
/// value the RNGD 2026.3.1 record states, so a marker says that the object
/// `cargo` built for `x86_64-unknown-none` and `ld -r` folded computes the
/// vendor answer while the kernel runs it. No check here touches a device:
/// the register offsets are arithmetic and the ring is a memory protocol.
/// The functions that need a mapped RNGD function print no marker.
pub(crate) fn report() {
    // SAFETY: every symbol below is defined by the relocatable object kbuild
    // links beside this file; each takes and answers plain integers, and the
    // ones taking a pointer receive storage this function owns for the whole
    // call. This block states that once for the whole report.
    unsafe {
        let channels = rngd_transfer_channels();
        let descriptor = rngd_transfer_descriptor_bytes();
        let alignment = rngd_transfer_descriptor_alignment();
        let bits = rngd_transfer_address_bits();
        let ring = rngd_transfer_ring_descriptors();
        pr_info!(
            "transfer: channels={channels} descriptor_bytes={descriptor} \
alignment={alignment} address_bits={bits} ring={ring}\n"
        );
        mark("rngd_transfer_channels", channels == 8);
        mark("rngd_transfer_descriptor_bytes", descriptor == 32);
        mark("rngd_transfer_descriptor_alignment", alignment == 32);
        mark("rngd_transfer_address_bits", bits == 47);
        mark("rngd_transfer_ring_descriptors", ring > 0);

        // The channel block of channel zero starts at the PLDA DMA block and
        // each later one stands a stride above it. A channel outside the
        // bridge refuses with `-EINVAL`.
        let first = rngd_transfer_channel_offset(0);
        let last = rngd_transfer_channel_offset(7);
        let beyond = rngd_transfer_channel_offset(8);
        pr_info!(
            "transfer: channel_offset 0={first:#x} 7={last:#x} 8={beyond}\n"
        );
        mark(
            "rngd_transfer_channel_offset",
            first == 0x4000_0400 && last == 0x4000_05c0 && beyond == -22,
        );

        // The control register of channel three stands at the bridge base
        // plus the control offset plus three strides.
        let control = rngd_transfer_register(3, CONTROL_REGISTER);
        let status = rngd_transfer_register(3, STATUS_REGISTER);
        pr_info!(
            "transfer: register control={control:#x} status={status:#x}\n"
        );
        mark(
            "rngd_transfer_register",
            control == 0x4000_04dc && status == 0x4000_04e0,
        );

        // The interrupt registers of the physical function.
        let host_status = rngd_transfer_host_status_offset();
        let host_mask = rngd_transfer_host_mask_offset();
        let source = rngd_transfer_management_status_offset();
        let clear = rngd_transfer_management_clear_offset();
        pr_info!(
            "transfer: host_status={host_status:#x} host_mask={host_mask:#x} \
source={source:#x} clear={clear:#x}\n"
        );
        mark(
            "rngd_transfer_host_status_offset",
            host_status == 0x4000_018c,
        );
        mark("rngd_transfer_host_mask_offset", host_mask == 0x4000_0188);
        mark(
            "rngd_transfer_management_status_offset",
            source == 0x4002_2000,
        );
        mark(
            "rngd_transfer_management_clear_offset",
            clear == 0x4002_2010,
        );
        mark(
            "rngd_transfer_bridge_offset",
            rngd_transfer_bridge_offset() == 0x4000_0000,
        );
        mark(
            "rngd_transfer_local_mask_offset",
            rngd_transfer_local_mask_offset() == 0x4000_0180,
        );
        mark(
            "rngd_transfer_local_status_offset",
            rngd_transfer_local_status_offset() == 0x4000_0184,
        );
        mark(
            "rngd_transfer_link_offset",
            rngd_transfer_link_offset() == 0x4000_0018,
        );

        // The vector partition: eight elements, sixteen doorbells, eight
        // channels, filling the thirty-two vectors exactly.
        let element = rngd_transfer_vector(1, 0);
        let doorbell = rngd_transfer_vector(2, 0);
        let channel = rngd_transfer_vector(0, 0);
        let highest = rngd_transfer_vector(0, 7);
        let outside = rngd_transfer_vector(0, 8);
        pr_info!(
            "transfer: vector element={element} doorbell={doorbell} \
channel={channel} highest={highest} outside={outside}\n"
        );
        mark(
            "rngd_transfer_vector",
            element == 0
                && doorbell == 8
                && channel == 24
                && highest == 31
                && outside == -22,
        );
        mark(
            "rngd_transfer_vector_source",
            rngd_transfer_vector_source(0) == 1
                && rngd_transfer_vector_source(8) == 2
                && rngd_transfer_vector_source(31) == 0
                && rngd_transfer_vector_source(32) == -6,
        );
        mark(
            "rngd_transfer_vector_index",
            rngd_transfer_vector_index(31) == 7
                && rngd_transfer_vector_index(23) == 15
                && rngd_transfer_vector_index(32) == -6,
        );

        // A channel clears its end bit and its error bit of the PLDA host
        // word; an element and a doorbell clear one bit of the MSI-X source
        // word, which stands at a different offset.
        mark(
            "rngd_transfer_acknowledge",
            rngd_transfer_acknowledge(24) == 0x101
                && rngd_transfer_acknowledge(31) == 0x8080
                && rngd_transfer_acknowledge(0) == 1
                && rngd_transfer_acknowledge(23) == 0x0080_0000
                && rngd_transfer_acknowledge(32) == -6,
        );
        mark(
            "rngd_transfer_acknowledge_offset",
            rngd_transfer_acknowledge_offset(24) == 0x4000_018c
                && rngd_transfer_acknowledge_offset(0) == 0x4002_2010
                && rngd_transfer_acknowledge_offset(32) == -6,
        );
        mark(
            "rngd_transfer_interrupt_mask",
            rngd_transfer_interrupt_mask(0, 0, 1, 1) == 0x101
                && rngd_transfer_interrupt_mask(0, 0x101, 0, 0) == 0
                && rngd_transfer_interrupt_mask(8, 0, 1, 1) == -22,
        );
        mark(
            "rngd_transfer_uncontracted",
            rngd_transfer_uncontracted(0xff00_0000) == 0xff
                && rngd_transfer_uncontracted(0x00ff_ffff) == 0,
        );
        mark(
            "rngd_transfer_dma_requests",
            rngd_transfer_dma_requests(0xffff_ffff) == 0xffff,
        );
        mark(
            "rngd_transfer_ended_channels",
            rngd_transfer_ended_channels(0x0000_ff0f) == 0x0f,
        );
        mark(
            "rngd_transfer_errored_channels",
            rngd_transfer_errored_channels(0x0000_ff0f) == 0xff,
        );
        mark(
            "rngd_transfer_element_sources",
            rngd_transfer_element_sources(0x00ff_ff0f) == 0x0f,
        );
        mark(
            "rngd_transfer_doorbell_sources",
            rngd_transfer_doorbell_sources(0x00ff_ff0f) == 0xffff,
        );
        mark(
            "rngd_transfer_recognized",
            rngd_transfer_recognized(0x511 << 12) == 1
                && rngd_transfer_recognized(0x512 << 12) == 0,
        );

        // The admission and completion refusals.
        mark(
            "rngd_transfer_submit",
            rngd_transfer_submit(0, 1) == 0
                && rngd_transfer_submit(0, 0) == -22
                && rngd_transfer_submit(8, 1) == -22
                && rngd_transfer_submit(0, 1_000_000) == -28,
        );
        mark(
            "rngd_transfer_idle",
            rngd_transfer_idle(0, 0) == 0
                && rngd_transfer_idle(0, 1) == -16
                && rngd_transfer_idle(8, 0) == -22,
        );
        mark(
            "rngd_transfer_complete",
            rngd_transfer_complete(0, 0, 1) == 0
                && rngd_transfer_complete(0, 1, 1) == 1
                && rngd_transfer_complete(0, 4, 4) == 4
                && rngd_transfer_complete(0, 8, 1) == -5
                && rngd_transfer_complete(0, 0x40, 1) == -125,
        );
        mark(
            "rngd_transfer_expired",
            rngd_transfer_expired(0, 0) == 0
                && rngd_transfer_expired(4, 5) == 0
                && rngd_transfer_expired(5, 5) == -110,
        );

        // The start plan: eight steps, the control word last, carrying the
        // combined scatter/gather word the contract states.
        let steps = rngd_transfer_start_steps();
        let last_step = rngd_transfer_start_step();
        let source_parameter = rngd_transfer_start_value(0, 0, 0x40, 0x1000, 0);
        let destination_parameter =
            rngd_transfer_start_value(0, 0, 0x40, 0x1000, 1);
        let start_word = rngd_transfer_start_value(0, 0, 0x40, 0x1000, 7);
        pr_info!(
            "transfer: start steps={steps} last={last_step} \
srcparam={source_parameter} destparam={destination_parameter} \
control={start_word:#x}\n"
        );
        mark("rngd_transfer_start_steps", steps == 8 && last_step == 7);
        mark("rngd_transfer_start_step", last_step == 7);
        mark(
            "rngd_transfer_start_value",
            source_parameter == 0
                && destination_parameter == 4
                && start_word == 0x0300_23a9
                && rngd_transfer_start_value(1, 1, 0x40, 0x1000, 0) == 4
                && rngd_transfer_start_value(0, 0, 0x41, 0x1000, 0) == -22
                && rngd_transfer_start_value(0, 0, 0x40, 0, 0) == -22,
        );
        mark(
            "rngd_transfer_start_offset",
            rngd_transfer_start_offset(0, 0) == 0x4000_0400
                && rngd_transfer_start_offset(0, 7) == 0x4000_041c
                && rngd_transfer_start_offset(1, 7) == 0x4000_045c
                && rngd_transfer_start_offset(0, 8) == -22,
        );

        // The descriptor, byte by byte. A transfer to the device reads host
        // memory at bytes 16-23 and writes device memory at bytes 24-31, its
        // control word carries the length above the two condition nibbles,
        // and its link word carries the stop condition of a chain's end.
        let mut packed = [0_u8; 64];
        let written = rngd_transfer_describe(
            0,
            0,
            0x1000,
            0x2000,
            0x100,
            0,
            packed.as_mut_ptr(),
            packed.len(),
        );
        let control_word =
            u32::from_le_bytes([packed[4], packed[5], packed[6], packed[7]]);
        let link_word = u64::from_le_bytes([
            packed[8], packed[9], packed[10], packed[11], packed[12],
            packed[13], packed[14], packed[15],
        ]);
        let source_field = u64::from_le_bytes([
            packed[16], packed[17], packed[18], packed[19], packed[20],
            packed[21], packed[22], packed[23],
        ]);
        let destination_field = u64::from_le_bytes([
            packed[24], packed[25], packed[26], packed[27], packed[28],
            packed[29], packed[30], packed[31],
        ]);
        pr_info!(
            "transfer: descriptor written={written} control={control_word:#x} \
link={link_word:#x} source={source_field:#x} destination={destination_field:#x}\n"
        );
        mark(
            "rngd_transfer_describe",
            written == 32
                && packed[0] == 0
                && packed[1] == 0
                && packed[2] == 0
                && packed[3] == 0
                && control_word == 0x0001_0031
                && link_word == 0x0a
                && source_field == 0x1000
                && destination_field == 0x2000
                && rngd_transfer_describe(
                    0,
                    0,
                    0x1000,
                    0x2000,
                    0x100,
                    0,
                    packed.as_mut_ptr(),
                    16,
                ) == -28
                && rngd_transfer_describe(
                    0,
                    0,
                    1 << 47,
                    0x2000,
                    0x100,
                    0,
                    packed.as_mut_ptr(),
                    packed.len(),
                ) == -75
                && rngd_transfer_describe(
                    8,
                    0,
                    0x1000,
                    0x2000,
                    0x100,
                    0,
                    packed.as_mut_ptr(),
                    packed.len(),
                ) == -22
                && rngd_transfer_describe(
                    0,
                    2,
                    0x1000,
                    0x2000,
                    0x100,
                    0,
                    packed.as_mut_ptr(),
                    packed.len(),
                ) == -22,
        );
        mark(
            "rngd_transfer_written_back",
            rngd_transfer_written_back(packed.as_ptr(), packed.len()) == 0,
        );

        // The ring. This is a memory protocol and needs no device: a push
        // writes a descriptor into a slot, the outstanding count follows the
        // tail, a drain consumes exactly the slots whose status word the
        // controller would have written back, and a clear restores one slot.
        // The status word this check writes stands for a controller that
        // finished the descriptor; it proves the ring's bookkeeping and makes
        // no claim about a hardware transfer.
        let mut control_block = Control([0_u8; 64]);
        let mut slots = Slots([0_u8; 256]);
        let bytes = rngd_transfer_ring_bytes();
        let align = rngd_transfer_ring_alignment();
        let built = rngd_transfer_ring_new(
            control_block.0.as_mut_ptr(),
            control_block.0.len(),
            slots.0.as_mut_ptr(),
            8,
            0x4000,
        );
        pr_info!("transfer: ring bytes={bytes} align={align} built={built}\n");
        mark(
            "rngd_transfer_ring_new",
            built == 0
                && bytes <= control_block.0.len()
                && align <= 8
                && rngd_transfer_ring_new(
                    control_block.0.as_mut_ptr(),
                    control_block.0.len(),
                    slots.0.as_mut_ptr(),
                    7,
                    0x4000,
                ) == -22
                && rngd_transfer_ring_new(
                    control_block.0.as_mut_ptr(),
                    4,
                    slots.0.as_mut_ptr(),
                    8,
                    0x4000,
                ) == -28
                && rngd_transfer_ring_new(
                    control_block.0.as_mut_ptr(),
                    control_block.0.len(),
                    core::ptr::null_mut(),
                    8,
                    0x4000,
                ) == -14,
        );
        mark(
            "rngd_transfer_ring_slot",
            rngd_transfer_ring_slot(control_block.0.as_ptr(), 0) == 0x4000
                && rngd_transfer_ring_slot(control_block.0.as_ptr(), 7)
                    == 0x40e0
                && rngd_transfer_ring_slot(control_block.0.as_ptr(), 8) == -28,
        );
        let before = rngd_transfer_ring_outstanding(control_block.0.as_ptr());
        let pushed = rngd_transfer_ring_push(
            control_block.0.as_mut_ptr(),
            0,
            0,
            0x1000,
            0x2000,
            0x100,
            0,
        );
        let after = rngd_transfer_ring_outstanding(control_block.0.as_ptr());
        let empty = rngd_transfer_ring_drain(control_block.0.as_mut_ptr());
        pr_info!(
            "transfer: ring before={before} pushed={pushed} after={after} \
drained_empty={empty}\n"
        );
        mark("rngd_transfer_ring_push", pushed == 0 && after == 1);
        mark("rngd_transfer_ring_outstanding", before == 0 && after == 1);
        // A controller that finished the descriptor would leave a nonzero
        // status word in the slot it owns.
        slots.0[0] = 1;
        let drained = rngd_transfer_ring_drain(control_block.0.as_mut_ptr());
        let settled = rngd_transfer_ring_outstanding(control_block.0.as_ptr());
        pr_info!("transfer: ring drained={drained} settled={settled}\n");
        mark(
            "rngd_transfer_ring_drain",
            empty == 0 && drained == 1 && settled == 0,
        );
        let cleared = rngd_transfer_ring_clear(control_block.0.as_mut_ptr(), 0);
        mark(
            "rngd_transfer_ring_clear",
            cleared == 0
                && slots.0[0] == 0
                && rngd_transfer_ring_clear(control_block.0.as_mut_ptr(), 8)
                    == -28,
        );
        mark(
            "rngd_transfer_ring_bytes",
            bytes >= 8 && bytes <= control_block.0.len(),
        );
        mark("rngd_transfer_ring_alignment", align == 8);

        // The refusal vocabulary: every errno this stream states names its
        // own condition.
        let mut text = [0_u8; 64];
        let named = rngd_transfer_refusal(-16, text.as_mut_ptr(), text.len());
        let unknown = rngd_transfer_refusal(-1, text.as_mut_ptr(), text.len());
        let cramped = rngd_transfer_refusal(-16, text.as_mut_ptr(), 4);
        pr_info!(
            "transfer: refusal named={named} unknown={unknown} cramped={cramped}\n"
        );
        mark(
            "rngd_transfer_refusal",
            named > 0 && unknown == -38 && cramped == -28,
        );
    }
    pr_info!(
        "transfer: the bridge mapping, the MSI-X vectors and the interrupt \
handlers compile and bind no function in this build\n"
    );
}
