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
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use kernel::bindings;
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
}

const DMA_CHUNK: usize = 1024 * 1024;
const DMA_TIMEOUT_MS: usize = 1000;

/// One allocation mapped for this PCI function until its transfer settles.
struct Coherent {
    dev: *mut c_void,
    address: *mut c_void,
    bus: u64,
    size: usize,
}

impl Coherent {
    unsafe fn allocate(dev: *mut c_void, size: usize) -> Result<Self, i32> {
        let mut bus = 0;
        // SAFETY: the caller holds a live PCI device with a 47-bit DMA mask.
        let address = unsafe {
            dma_alloc_attrs(dev, size, &raw mut bus, bindings::GFP_KERNEL as u32, 0)
        };
        if address.is_null() { return Err(-12); }
        Ok(Self { dev, address, bus, size })
    }
}

impl Drop for Coherent {
    fn drop(&mut self) {
        // SAFETY: this allocation was made for this PCI device, and callers
        // release it only after the channel is idle.
        unsafe { dma_free_attrs(self.dev, self.size, self.address, self.bus, 0) };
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
}

impl Bridge {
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
                let register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
                let mut outcome = Err(-110);
                for _ in 0..DMA_TIMEOUT_MS {
                    let control = match unsafe { self.read(register) } {
                        Ok(word) => word,
                        Err(code) => { outcome = Err(code); break; }
                    };
                    let status = match unsafe { self.status(channel) } {
                        Ok(word) => word,
                        Err(code) => { outcome = Err(code); break; }
                    };
                    let complete = unsafe { rngd_transfer_complete(channel, status, 1) };
                    if complete < 0 { outcome = Err(complete); break; }
                    if control & 1 == 0 && complete == 1 {
                        outcome = Ok(());
                        break;
                    }
                    unsafe { msleep(1) };
                }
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

    /// Moves HBM bytes to a peer BAR4 IOVA registered by the mapping node.
    /// The PLDA descriptor's `host` field is the remote IOVA and the
    /// `FromDevice` direction reads local HBM. No userspace bounce buffer is
    /// involved; only the 32-byte descriptor is coherent host memory.
    pub(crate) unsafe fn copy_device(
        &self,
        channel: usize,
        source: u64,
        destination: u64,
        length: usize,
    ) -> Result<usize, i32> {
        if channel >= 8 || length == 0 || length >= (1usize << 32) {
            return Err(-22);
        }
        let end = source.checked_add(length as u64).ok_or(-22)?;
        if source < 0xc0_0000_0000 || end > 0xcc_0000_0000
            || destination.checked_add(length as u64).is_none_or(|end| end > (1u64 << 47))
        {
            return Err(-22);
        }
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut done = 0;
        while done < length {
            let count = (length - done).min(0x00ff_ffff);
            let descriptor = unsafe { Coherent::allocate(dev, 32)? };
            let from = source.checked_add(done as u64).ok_or(-22)?;
            let to = destination.checked_add(done as u64).ok_or(-22)?;
            let described = unsafe {
                rngd_transfer_describe(
                    channel, 1, to, from, count as u32, 0,
                    descriptor.address.cast::<u8>(), 32,
                )
            };
            if described != 32 { return Err(if described < 0 { described } else { -22 }); }
            if let Err(code) = unsafe { self.start(channel, 1, descriptor.bus, count as u32) } {
                // `start` reads CONTROL after publishing START. A failed
                // readback leaves DMA ownership ambiguous until STOP clears.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(descriptor);
                    return Err(-5);
                }
                return Err(code);
            }
            let mut outcome = Err(-110);
            let control_register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
            for _ in 0..DMA_TIMEOUT_MS {
                let control = match unsafe { self.read(control_register) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                let status = match unsafe { self.status(channel) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                let completed = unsafe { rngd_transfer_complete(channel, status, 1) };
                if completed < 0 { outcome = Err(completed); break; }
                if control & 1 == 0 && completed == 1 {
                    outcome = Ok(());
                    break;
                }
                unsafe { msleep(1) };
            }
            if outcome.is_err() {
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(descriptor);
                    return Err(-5);
                }
                outcome?;
            }
            done += count;
        }
        Ok(done)
    }

    /// Copies one userspace region through a coherent bounce buffer.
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
        if channel >= 8 || direction > 1 || length >= (1usize << 32) {
            return Err(-22);
        }
        let end = device.checked_add(length as u64).ok_or(-22)?;
        if device < 0xc0_0000_0000 || end > 0xcc_0000_0000 {
            return Err(-22);
        }
        // SAFETY: the bridge keeps the PCI function live until removal.
        let dev = unsafe { (&raw mut (*self.device).dev).cast::<c_void>() };
        let mut done = 0;
        while done < length {
            let mut count = (length - done).min(DMA_CHUNK);
            let user_at = user.checked_add(done as u64).ok_or(-22)?;
            let device_at = device.checked_add(done as u64).ok_or(-22)?;
            // SAFETY: the PCI function and its 47-bit DMA mask stand for the
            // duration of this call under the bridge lock.
            let data = loop {
                match unsafe { Coherent::allocate(dev, count) } {
                    Ok(data) => break data,
                    Err(-12) if count > 64 * 1024 => count = (count / 2).max(64 * 1024),
                    Err(code) => return Err(code),
                }
            };
            // SAFETY: as above; one descriptor occupies exactly 32 bytes.
            let descriptor = unsafe { Coherent::allocate(dev, 32)? };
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
            // SAFETY: the 32-byte coherent allocation is exclusively ours.
            let described = unsafe {
                rngd_transfer_describe(
                    channel,
                    direction,
                    data.bus,
                    device_at,
                    count as u32,
                    0,
                    descriptor.address.cast::<u8>(),
                    32,
                )
            };
            if described != 32 { return Err(if described < 0 { described } else { -22 }); }
            // SAFETY: the descriptor and data allocations remain coherent and
            // pinned until completion or a successful stop below.
            if let Err(code) = unsafe {
                self.start(channel, direction, descriptor.bus, count as u32)
            } {
                // The final readback can fail after START reached hardware.
                // Keep both coherent allocations pinned if STOP is uncertain.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    core::mem::forget(descriptor);
                    return Err(-5);
                }
                return Err(code);
            }
            let mut outcome = Err(-110);
            // SAFETY: the freestanding contract defines this channel offset.
            let control_register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
            for _ in 0..DMA_TIMEOUT_MS {
                // SAFETY: the bridge owns this BAR0 mapping.
                let control = match unsafe { self.read(control_register) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                // SAFETY: as above.
                let status = match unsafe { self.status(channel) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                // SAFETY: the freestanding decoder owns the status vocabulary.
                let completed = unsafe { rngd_transfer_complete(channel, status, 1) };
                if completed < 0 {
                    outcome = Err(completed);
                    break;
                }
                if control & 1 == 0 && completed == 1 {
                    outcome = Ok(());
                    break;
                }
                // SAFETY: this ioctl runs in sleepable process context.
                unsafe { msleep(1) };
            }
            if outcome.is_err() {
                // SAFETY: this bridge owns the channel under the slot lock.
                if unsafe { self.quiesce(channel) }.is_err() {
                    core::mem::forget(data);
                    core::mem::forget(descriptor);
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
            let register = unsafe { rngd_transfer_register(channel, CONTROL_REGISTER) };
            let mut outcome = Err(-110);
            for _ in 0..DMA_TIMEOUT_MS {
                let control = match unsafe { self.read(register) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                let status = match unsafe { self.status(channel) } {
                    Ok(word) => word,
                    Err(code) => { outcome = Err(code); break; }
                };
                let completed = unsafe { rngd_transfer_complete(channel, status, 1) };
                if completed < 0 { outcome = Err(completed); break; }
                if control & 1 == 0 && completed == 1 {
                    outcome = Ok(());
                    break;
                }
                unsafe { msleep(1) };
            }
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
            let Ok(value) = u32::try_from(value) else {
                return Err(-22);
            };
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
