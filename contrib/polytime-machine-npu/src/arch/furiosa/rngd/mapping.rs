//! Live driver queue mappings using `wasm-direct-core`'s mmap ownership.
//! This module transports words; it does not boot firmware or encode tensor
//! ISA.

use std::{fs::File, os::fd::AsRawFd};
use wasm_direct_core::{buf::Buf, mmap::Mmap, sys::bus::RegisterMap};

use super::{
    queue::*,
    transport::{COMPLETION_RING, Entry, MAX_PAYLOAD_WORDS, SUBMISSION_RING},
};
use crate::{Error, Result};

pub struct Rings {
    bar: Mmap,
    completion: Mmap,
    // The cluster descriptor retains the driver's exclusive PE reservation.
    _bar_file: File,
    _cluster_file: File,
    registers: Registers,
    tail: usize,
    head: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub id: u32,
    pub words: [u64; 3],
}

impl Rings {
    /// Maps an already reserved and bootstrapped cluster's queues.
    /// No sysfs rebinding, firmware replacement, or driver ioctl is performed.
    ///
    /// # Safety
    /// `bar_file` must be the RNGD BAR2 node and `cluster_file` the matching
    /// exclusively reserved PE node (or compatible shared-memory test files).
    /// Their mapped regions must implement the published RNGD queue ABI, stay
    /// accessible, and have no second host producer/consumer until drop.
    /// The device may access entries only as the ring ownership protocol
    /// allows.
    pub unsafe fn map(
        bar_file: File,
        cluster_file: File,
        range: PeRange,
        rank: u8,
    ) -> Result<Self> {
        let registers = range.registers(rank)?;
        let bar = Mmap::with_capacity(BAR_BYTES)
            .exact_capacity()
            .fd(bar_file.as_raw_fd())
            .offset(range.bar_offset())
            .shared()
            .build()
            .map_err(Error::Mapping)?;
        let completion = Mmap::with_capacity(COMPLETION_BYTES)
            .exact_capacity()
            .fd(cluster_file.as_raw_fd())
            .offset(COMPLETION_OFFSET)
            .shared()
            .build()
            .map_err(Error::Mapping)?;
        let tail = index(read32(&bar, registers.tail), SUBMISSION_RING)?;
        let head = index(read32(&completion, 4), COMPLETION_RING)?;
        index(read32(&bar, registers.head), SUBMISSION_RING)?;
        index(read32(&completion, 0), COMPLETION_RING)?;
        Ok(Self {
            bar,
            completion,
            _bar_file: bar_file,
            _cluster_file: cluster_file,
            registers,
            tail,
            head,
        })
    }

    /// Publishes the whole frame once. `false` means full, with no writes made.
    pub fn submit(&mut self, id: u32, payload: &[u64]) -> Result<bool> {
        if payload.len() > usize::from(MAX_PAYLOAD_WORDS) {
            return Err(Error::Invalid(
                "RNGD submission exceeds 125 payload words",
            ));
        }
        let head =
            index(read32(&self.bar, self.registers.head), SUBMISSION_RING)?;
        acquire();
        let used = (self.tail + SUBMISSION_RING - head) % SUBMISSION_RING;
        let words = payload.len() + 1;
        if words > SUBMISSION_RING - used - 1 {
            return Ok(false);
        }
        let header = u64::from_le_bytes(
            Entry {
                id,
                words: u8::try_from(payload.len())
                    .expect("payload length checked"),
            }
            .submission()?,
        );
        for (step, word) in core::iter::once(header)
            .chain(payload.iter().copied())
            .enumerate()
        {
            let slot = (self.tail + step) % SUBMISSION_RING;
            write64(&self.bar, self.registers.entries + 8 * slot, word);
        }
        release();
        self.tail = (self.tail + words) % SUBMISSION_RING;
        write32(
            &self.bar,
            self.registers.tail,
            u32::try_from(self.tail).expect("ring index below 127"),
        );
        Ok(true)
    }

    /// Takes one complete transport reply. Partial replies leave the head
    /// alone.
    pub fn take(&mut self) -> Result<Option<Completion>> {
        let tail = index(read32(&self.completion, 0), COMPLETION_RING)?;
        acquire();
        let available = (tail + COMPLETION_RING - self.head) % COMPLETION_RING;
        if available < 4 {
            return Ok(None);
        }
        let mut frame = [0; 4];
        for (step, word) in frame.iter_mut().enumerate() {
            let slot = (self.head + step) % COMPLETION_RING;
            *word = read64(&self.completion, 8 + 8 * slot);
        }
        let id =
            u32::try_from(frame[0] & u64::from(u32::MAX)).expect("masked ID");
        Entry::completion(frame[0].to_le_bytes(), id)?;
        consumed();
        self.head = (self.head + 4) % COMPLETION_RING;
        write32(
            &self.completion,
            4,
            u32::try_from(self.head).expect("ring index below 255"),
        );
        Ok(Some(Completion {
            id,
            words: [frame[1], frame[2], frame[3]],
        }))
    }
}

fn index(raw: u32, capacity: usize) -> Result<usize> {
    let index = usize::try_from(raw)
        .map_err(|_| Error::Invalid("RNGD queue index exceeds usize"))?;
    if index >= capacity {
        Err(Error::Invalid("RNGD queue index is outside its ring"))
    } else {
        Ok(index)
    }
}

// The core owns volatile register access. Temporary views never outlive Mmap;
// topology and index checks establish aligned, in-bounds register offsets.
fn registers(map: &Mmap) -> RegisterMap {
    // SAFETY: Rings retains the device mapping for every access below.
    unsafe {
        RegisterMap::from_raw_parts(map.as_ptr().cast_mut(), map.capacity())
    }
}
fn read32(map: &Mmap, offset: usize) -> u32 {
    // SAFETY: checked aligned register offset within the retained mapping.
    unsafe { registers(map).read(offset) }
}
fn read64(map: &Mmap, offset: usize) -> u64 {
    // SAFETY: checked aligned ring slot within the retained mapping.
    unsafe { registers(map).read(offset) }
}
fn write32(map: &Mmap, offset: usize, value: u32) {
    // SAFETY: checked register offset; the host owns this writable register.
    unsafe { registers(map).write(offset, value) };
}
fn write64(map: &Mmap, offset: usize, value: u64) {
    // SAFETY: checked slot offset; the host owns this writable ring slot.
    unsafe { registers(map).write(offset, value) };
}

fn acquire() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: orders reads of outer-shareable device memory.
    unsafe {
        core::arch::asm!("dmb oshld", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
}
fn release() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: publishes data writes before ringing the doorbell.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
fn consumed() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: finishes entry reads before releasing slots to the device.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
