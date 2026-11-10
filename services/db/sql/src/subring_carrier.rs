use alloc::rc::Rc;
use core::cell::Cell;

use portable_atomic::{AtomicU64, Ordering};
use wasm_direct_core::primitive::U64Primitive;

use crate::{
    consts::subring_carrier::{CLOSING, DATA, FORMAT, PREFIX, STRIDE},
    subring::{Arena, DeviceBuffer, RingError},
};

/// Answers the atomic word `offset` bytes past `base`, in the byte order
/// the shared mapping holds.
pub(crate) unsafe fn word<'a>(base: *mut u8, offset: usize) -> &'a AtomicU64 {
    let address = unsafe { base.add(offset) };
    let address = cfg_select! {
        target_abi = "polyasm" => unsafe {
            core::polyasm::little_endian_pointer_mut::<u8, AtomicU64>(address)
        },
        _ => address.cast::<AtomicU64>(),
    };
    unsafe { &*address }
}

fn retain(base: *mut u8, slot: usize) -> Result<(), RingError> {
    let holds = unsafe { word(base, PREFIX + slot * STRIDE) };
    holds
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            if count > 0 && count < CLOSING - 1 {
                Some(count + 1)
            } else {
                None
            }
        })
        .map(|_| ())
        .map_err(|_| RingError::Exhausted)
}

fn release(base: *mut u8, slot: usize) {
    let holds = unsafe { word(base, PREFIX + slot * STRIDE) };
    let mut count = holds.load(Ordering::Acquire);
    loop {
        assert!(count > 0 && count < CLOSING);
        let next = if count == 1 { CLOSING } else { count - 1 };
        match holds.compare_exchange_weak(
            count,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                if count == 1 {
                    unsafe { word(base, 16) }.fetch_sub(1, Ordering::AcqRel);
                    holds.store(0, Ordering::Release);
                }
                return;
            }
            Err(current) => count = current,
        }
    }
}

pub(crate) struct Pool {
    buffer: DeviceBuffer,
    offset: usize,
    capacity: usize,
    used: usize,
    cursor: Cell<usize>,
}

impl Pool {
    pub(crate) fn new(
        arena: &Arena,
        capacity: usize,
    ) -> Result<Rc<Self>, RingError> {
        let writer = arena.allocate()?;
        let length = writer.capacity();
        let buffer = writer.zeroed_device(length)?;
        unsafe { Self::from_buffer(buffer, capacity) }
    }

    /// # Safety
    /// All preceding native accesses and semantic readers have retired. This
    /// owner retains the root throughout the change to the carrier layout.
    pub(crate) unsafe fn from_buffer(
        buffer: DeviceBuffer,
        capacity: usize,
    ) -> Result<Rc<Self>, RingError> {
        if capacity == 0 {
            return Err(RingError::Geometry);
        }
        let length = capacity
            .checked_mul(STRIDE)
            .and_then(|bytes| bytes.checked_add(PREFIX))
            .ok_or(RingError::Geometry)?;
        let offset = buffer.pointer().align_offset(STRIDE);
        let used = offset
            .checked_add(length)
            .filter(|end| *end <= buffer.len())
            .ok_or(RingError::Geometry)?;
        let base = unsafe { buffer.pointer().add(offset) };
        unsafe {
            base.write_bytes(0, length);
            word(base, 0).store(FORMAT, Ordering::Relaxed);
            word(base, 8).store(capacity.to_u64(), Ordering::Relaxed);
        }
        Ok(Rc::new(Self {
            buffer,
            offset,
            capacity,
            used,
            cursor: Cell::new(0),
        }))
    }

    pub(crate) fn index(&self) -> u64 {
        self.buffer.index()
    }

    pub(crate) fn into_buffer(self) -> DeviceBuffer {
        self.buffer
    }

    fn pointer(&self) -> *mut u8 {
        unsafe { self.buffer.pointer().add(self.offset) }
    }

    pub(crate) fn acquire(
        self: &Rc<Self>,
        operand: u64,
        wide: bool,
        request: u64,
    ) -> Result<Carrier, RingError> {
        let base = self.pointer();
        for distance in 0..self.capacity {
            let slot = (self.cursor.get() + distance) % self.capacity;
            let offset = PREFIX + slot * STRIDE;
            if unsafe { word(base, offset) }
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            self.cursor.set((slot + 1) % self.capacity);
            let occupied =
                unsafe { word(base, 16) }.fetch_add(1, Ordering::AcqRel) + 1;
            unsafe {
                word(base, 24).fetch_max(occupied, Ordering::Relaxed);
                word(base, 32).fetch_add(1, Ordering::Relaxed);
                word(base, offset + 8).store(request, Ordering::Relaxed);
                // The state-word write initializes the false result byte.
                // Wide comparisons retain the full input for the second stage.
                let initial = if wide {
                    operand & ((1 << 55) - 1)
                } else {
                    operand
                };
                base.add(offset + DATA).copy_from_nonoverlapping(
                    initial.to_le_bytes().as_ptr(),
                    8,
                );
                if wide {
                    base.add(offset + DATA + 40).copy_from_nonoverlapping(
                        operand.to_le_bytes().as_ptr(),
                        8,
                    );
                }
            }
            return Ok(Carrier {
                pool: self.clone(),
                slot,
            });
        }
        Err(RingError::Exhausted)
    }

    pub(crate) fn stats(&self) -> [u64; 5] {
        unsafe {
            [
                word(self.pointer(), 24).load(Ordering::Acquire),
                self.buffer.reserved_bytes().to_u64(),
                self.used.to_u64(),
                word(self.pointer(), 16).load(Ordering::Acquire),
                word(self.pointer(), 32).load(Ordering::Acquire),
            ]
        }
    }
}

pub(crate) struct Carrier {
    pool: Rc<Pool>,
    slot: usize,
}

impl Carrier {
    fn pointer(&self) -> *mut u8 {
        unsafe { self.pool.pointer().add(PREFIX + self.slot * STRIDE + DATA) }
    }

    pub(crate) fn read(&self, offset: usize) -> [u8; 8] {
        assert!(offset <= 40);
        core::array::from_fn(|index| unsafe {
            self.pointer().add(offset + index).read_volatile()
        })
    }

    pub(crate) fn result_byte(&self) -> u8 {
        unsafe { self.pointer().add(7).read_volatile() }
    }

    pub(crate) fn duplicate(&self) -> Result<Self, RingError> {
        retain(self.pool.pointer(), self.slot)?;
        Ok(Self {
            pool: self.pool.clone(),
            slot: self.slot,
        })
    }

    /// # Safety
    /// A single native mutator consumes the transfer through `Remote::attach`.
    /// The caller reads after that mutator's final completion publication.
    pub(crate) unsafe fn handoff(&self) -> Result<[u64; 3], RingError> {
        retain(self.pool.pointer(), self.slot)?;
        match unsafe { self.pool.buffer.handoff() } {
            Ok((index, length)) => Ok([index, length, self.slot.to_u64()]),
            Err(error) => {
                release(self.pool.pointer(), self.slot);
                Err(error)
            }
        }
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        release(self.pool.pointer(), self.slot);
    }
}

pub(crate) struct Remote {
    buffer: DeviceBuffer,
    offset: usize,
    slot: usize,
}

impl Remote {
    /// # Safety
    /// The transfer contains one live ePipe reference and one carrier
    /// reference. Its sole mutator preserves exclusive access until native
    /// retirement.
    pub(crate) unsafe fn attach(
        arena: &Arena,
        transfer: [u64; 3],
        request: u64,
    ) -> Result<Self, RingError> {
        let buffer = unsafe { arena.attach_device(transfer[0], transfer[1]) }?;
        let offset = buffer.pointer().align_offset(STRIDE);
        let slot =
            usize::try_from(transfer[2]).map_err(|_| RingError::Geometry)?;
        let end = slot
            .checked_add(1)
            .and_then(|slots| slots.checked_mul(STRIDE))
            .and_then(|bytes| bytes.checked_add(PREFIX))
            .and_then(|bytes| bytes.checked_add(offset))
            .ok_or(RingError::Geometry)?;
        if end > buffer.len() {
            return Err(RingError::Geometry);
        }
        let base = unsafe { buffer.pointer().add(offset) };
        if unsafe { word(base, 0) }.load(Ordering::Acquire) != FORMAT
            || transfer[2] >= unsafe { word(base, 8) }.load(Ordering::Relaxed)
            || unsafe { word(base, PREFIX + slot * STRIDE + 8) }
                .load(Ordering::Acquire)
                != request
        {
            return Err(RingError::Format);
        }
        let holds = unsafe { word(base, PREFIX + slot * STRIDE) }
            .load(Ordering::Acquire);
        if holds == 0 || holds == CLOSING {
            return Err(RingError::Format);
        }
        Ok(Self {
            buffer,
            offset,
            slot,
        })
    }

    #[cfg(all(feature = "subring-rdma", target_os = "linux"))]
    pub(crate) fn pointer(&self) -> *mut u8 {
        unsafe {
            self.buffer
                .pointer()
                .add(self.offset + PREFIX + self.slot * STRIDE + DATA)
        }
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        release(unsafe { self.buffer.pointer().add(self.offset) }, self.slot);
    }
}
