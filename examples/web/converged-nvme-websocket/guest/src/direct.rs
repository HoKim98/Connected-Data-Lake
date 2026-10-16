//! Aligned packet storage and eight-device eDMA block access.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::{ptr::NonNull, slice};

use wasm_direct_core::{
    builtins::{fs, pipe},
    error::{ErrorKind, bail},
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::protocol::*;

/// A fixed allocation with the block payload aligned to 4096 bytes.
pub(crate) struct Packet {
    pointer: NonNull<u8>,
    layout: Layout,
}

impl Packet {
    pub(crate) fn new() -> Result<Self> {
        let layout =
            Layout::from_size_align(MAX_DATA + IO_ALIGNMENT, IO_ALIGNMENT)
                .map_err(|_| ErrorKind::InvalidInput)?;
        let pointer = NonNull::new(unsafe { alloc_zeroed(layout) })
            .ok_or(ErrorKind::OutOfMemory)?;
        Ok(Self { pointer, layout })
    }

    /// The allocation and the host's Wasmtime base retain their addresses.
    pub(crate) fn message_mut(&mut self, length: usize) -> &mut [u8] {
        assert!(length <= MAX_MESSAGE);
        unsafe {
            slice::from_raw_parts_mut(
                self.pointer.as_ptr().add(IO_ALIGNMENT - HEADER),
                length,
            )
        }
    }

    pub(crate) fn message(&self, length: usize) -> &[u8] {
        assert!(length <= MAX_MESSAGE);
        unsafe {
            slice::from_raw_parts(
                self.pointer.as_ptr().add(IO_ALIGNMENT - HEADER),
                length,
            )
        }
    }

    fn payload(&mut self, offset: usize) -> *mut u8 {
        assert!(offset <= MAX_DATA);
        unsafe { self.pointer.as_ptr().add(IO_ALIGNMENT + offset) }
    }

    pub(crate) fn completion(&mut self, r: Request, status: u8, length: usize) {
        let header = self.message_mut(HEADER);
        header.fill(0);
        header[..4].copy_from_slice(b"CNV1");
        header[4] = r.op;
        header[5] = status;
        header[8..12].copy_from_slice(&r.id.to_le_bytes());
        header[12..16].copy_from_slice(&r.nsid.to_le_bytes());
        header[16..24].copy_from_slice(&r.lba.to_le_bytes());
        header[24..28].copy_from_slice(&r.blocks.to_le_bytes());
        header[28..32].copy_from_slice(&(length as u32).to_le_bytes());
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
    }
}

/// Host-owned descriptors and capacities in stripe order.
pub(crate) struct Direct {
    descriptors: [i32; DIRECT_DEVICE_COUNT],
    capacities: [u64; DIRECT_DEVICE_COUNT],
    stripe: u64,
}

impl Direct {
    pub(crate) fn new(
        bytes: &[u8; DIRECT_GEOMETRY],
        capacity: u64,
    ) -> Result<Self> {
        let stripe = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let mut descriptors = [0; DIRECT_DEVICE_COUNT];
        let mut capacities = [0; DIRECT_DEVICE_COUNT];
        let mut total = 0u64;
        for index in 0..DIRECT_DEVICE_COUNT {
            let start = 8 + 16 * index;
            descriptors[index] =
                i32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
            capacities[index] = u64::from_le_bytes(
                bytes[start + 8..start + 16].try_into().unwrap(),
            );
            if descriptors[index] < 0
                || capacities[index] == 0
                || capacities[index] % IO_ALIGNMENT as u64 != 0
            {
                bail!(
                    InvalidData,
                    "direct geometry requires aligned device capacities"
                );
            }
            total = total
                .checked_add(capacities[index])
                .ok_or(ErrorKind::InvalidData)?;
        }
        if stripe != STRIPE_BYTES || total != capacity {
            bail!(
                InvalidData,
                "direct geometry requires the complete striped capacity"
            );
        }
        Ok(Self {
            descriptors,
            capacities,
            stripe,
        })
    }

    /// Maps stripes and each device's final partial stripe into one complete
    /// virtual address space, including capacities with unequal tail lengths.
    fn segment(&self, mut offset: u64) -> Result<(i32, u64, u64)> {
        let mut base = 0u64;
        loop {
            let mut active = [0; DIRECT_DEVICE_COUNT];
            let mut count = 0;
            let mut rows = u64::MAX;
            for (index, capacity) in self.capacities.iter().copied().enumerate()
            {
                if capacity > base {
                    active[count] = index;
                    count += 1;
                    rows = rows.min((capacity - base) / self.stripe);
                }
            }
            if count == 0 {
                bail!(InvalidInput, "request offset exceeds device capacities");
            }
            if rows > 0 {
                let row_bytes = count as u64 * self.stripe;
                let span = rows * row_bytes;
                if offset < span {
                    let index = active
                        [((offset / self.stripe) % count as u64) as usize];
                    let within = offset % self.stripe;
                    return Ok((
                        self.descriptors[index],
                        base + (offset / row_bytes) * self.stripe + within,
                        self.stripe - within,
                    ));
                }
                offset -= span;
                base += rows * self.stripe;
            } else {
                for index in active[..count].iter().copied() {
                    let length =
                        (self.capacities[index] - base).min(self.stripe);
                    if offset < length {
                        return Ok((
                            self.descriptors[index],
                            base + offset,
                            length - offset,
                        ));
                    }
                    offset -= length;
                }
                base += self.stripe;
            }
        }
    }

    /// Keeps the borrowed packet allocation in place through every eDMA await.
    pub(crate) async fn execute(
        &self,
        request: Request,
        count: usize,
        packet: &mut Packet,
    ) -> Result<usize> {
        if request.op == FLUSH {
            for descriptor in self.descriptors {
                fs::fsync(descriptor).await?;
            }
            return Ok(0);
        }
        let mut moved = 0usize;
        let offset = request.lba * IO_ALIGNMENT as u64;
        while moved < count {
            let (descriptor, position, available) =
                self.segment(offset + moved as u64)?;
            let length = available.min((count - moved) as u64);
            let pointer = packet.payload(moved);
            let position =
                i64::try_from(position).map_err(|_| ErrorKind::InvalidInput)?;
            let transferred = unsafe {
                if request.op == READ {
                    pipe::pread_raw(
                        descriptor,
                        position,
                        pointer.cast(),
                        length,
                        false,
                    )
                    .await?
                } else {
                    pipe::pwrite_raw(
                        pointer.cast(),
                        descriptor,
                        position,
                        length,
                        false,
                    )
                    .await?
                }
            }
            .to_usize_or_max();
            if transferred == 0
                || transferred.to_u64() > length
                || transferred % IO_ALIGNMENT != 0
            {
                bail!(
                    InvalidData,
                    "direct I/O requires aligned forward progress"
                );
            }
            moved += transferred;
        }
        Ok(if request.op == READ { count } else { 0 })
    }
}
