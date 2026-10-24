//! Aligned packet storage and eight-device eDMA block access.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::{future::poll_fn, pin::Pin, ptr::NonNull, slice, task::Poll};

use wasm_direct_core::{
    builtins::{fs, pipe},
    error::{ErrorKind, bail},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

use crate::protocol::*;

/// A fixed allocation with the block payload aligned to 4096 bytes.
pub(crate) struct Packet {
    pointer: NonNull<u8>,
    layout: Option<Layout>,
}

impl Packet {
    pub(crate) fn new() -> Result<Self> {
        let layout =
            Layout::from_size_align(MAX_DATA + IO_ALIGNMENT, IO_ALIGNMENT)
                .map_err(|_| ErrorKind::InvalidInput)?;
        let pointer = NonNull::new(unsafe { alloc_zeroed(layout) })
            .ok_or(ErrorKind::OutOfMemory)?;
        Ok(Self {
            pointer,
            layout: Some(layout),
        })
    }

    /// Creates packet views in an arena owned by the enclosing guest instance.
    /// A zero base selects individual guest allocations.
    ///
    /// # Safety
    /// A populated arena remains writable and allocated through every packet's
    /// socket and device completion.
    pub(crate) unsafe fn pool(
        depth: usize,
        base: u32,
        length: u32,
    ) -> Result<Vec<Self>> {
        let mut packets = Vec::with_capacity(depth);
        if base == 0 {
            for _ in 0..depth {
                packets.push(Self::new()?);
            }
            return Ok(packets);
        }
        let stride = MAX_DATA + IO_ALIGNMENT;
        let bytes = depth.checked_mul(stride).ok_or(ErrorKind::InvalidInput)?;
        if !base.to_usize().is_multiple_of(IO_ALIGNMENT)
            || bytes > length.to_usize()
            || u64::from(base) + u64::from(length) > u64::from(u32::MAX)
        {
            bail!(InvalidInput, "guest packet arena requires aligned capacity");
        }
        for index in 0..depth {
            let pointer =
                NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(
                    base.to_usize() + index * stride,
                ))
                .ok_or(ErrorKind::InvalidInput)?;
            packets.push(Self {
                pointer,
                layout: None,
            });
        }
        Ok(packets)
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

    /// Receives the six-byte frame prefix and CNV1 header at their final
    /// address.
    pub(crate) fn request_header_mut(&mut self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(
                self.pointer.as_ptr().add(IO_ALIGNMENT - HEADER - 6),
                HEADER + 6,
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

    /// Prepends a binary WebSocket header inside the reserved packet prefix.
    pub(crate) fn response_frame(&mut self, length: usize) -> &[u8] {
        assert!(length <= MAX_MESSAGE);
        let mut header = [0; 10];
        header[0] = 0x82;
        let used = if let Ok(n) = u8::try_from(length)
            && n < 126
        {
            header[1] = n;
            2
        } else if let Ok(n) = u16::try_from(length) {
            header[1] = 126;
            header[2..4].copy_from_slice(&n.to_be_bytes());
            4
        } else {
            header[1] = 127;
            header[2..10].copy_from_slice(&length.to_u64().to_be_bytes());
            10
        };
        // SAFETY: The reserved prefix holds the header, and the complete
        // message stays inside this allocation through the socket await.
        let frame = unsafe {
            slice::from_raw_parts_mut(
                self.pointer.as_ptr().add(IO_ALIGNMENT - HEADER - used),
                used + length,
            )
        };
        frame[..used].copy_from_slice(&header[..used]);
        frame
    }

    pub(crate) fn payload_mut(&mut self, length: usize) -> &mut [u8] {
        assert!(length <= MAX_DATA);
        unsafe {
            slice::from_raw_parts_mut(
                self.pointer.as_ptr().add(IO_ALIGNMENT),
                length,
            )
        }
    }

    /// Borrows the completed frame prefix and its separate payload region.
    pub(crate) fn response_parts(
        &mut self,
        payload_length: usize,
    ) -> (&[u8], &mut [u8]) {
        let frame_length = self.response_frame(HEADER + payload_length).len();
        let prefix_length = frame_length - payload_length;
        // SAFETY: The prefix ends where the payload begins. Both ranges stay
        // in this allocation and inherit this packet's exclusive borrow.
        unsafe {
            let payload = self.pointer.as_ptr().add(IO_ALIGNMENT);
            (
                slice::from_raw_parts(
                    payload.sub(prefix_length),
                    prefix_length,
                ),
                slice::from_raw_parts_mut(payload, payload_length),
            )
        }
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
        header[28..32]
            .copy_from_slice(&u32::from_usize_or_max(length).to_le_bytes());
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        if let Some(layout) = self.layout {
            unsafe { dealloc(self.pointer.as_ptr(), layout) };
        }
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
                || !capacities[index].is_multiple_of(IO_ALIGNMENT.to_u64())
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
        if !matches!(stripe, 65536 | STRIPE_BYTES) || total != capacity {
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
                let row_bytes = count.to_u64() * self.stripe;
                let span = rows * row_bytes;
                if offset < span {
                    let index = active[((offset / self.stripe)
                        % count.to_u64())
                    .to_usize_or_max()];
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
        self.transfer(request, packet.payload_mut(count)).await?;
        Ok(if request.op == READ { count } else { 0 })
    }

    /// Transfers a complete aligned range at its final guest address.
    pub(crate) async fn transfer(
        &self,
        request: Request,
        data: &mut [u8],
    ) -> Result<()> {
        if data.len() <= self.stripe.to_usize_or_max() {
            return self.transfer_segments(request, data).await;
        }
        type Operation<'a> = Pin<Box<dyn Future<Output = Result<()>> + 'a>>;
        let mut operations: Vec<Option<Operation<'_>>> = Vec::new();
        for (index, part) in
            data.chunks_mut(self.stripe.to_usize_or_max()).enumerate()
        {
            let mut next = request;
            next.lba += index.to_u64() * self.stripe / IO_ALIGNMENT.to_u64();
            next.blocks = u32::from_usize_or_max(part.len() / IO_ALIGNMENT);
            operations.push(Some(Box::pin(self.transfer_segments(next, part))));
        }
        let mut failure = None;
        poll_fn(|cx| {
            let mut waiting = false;
            for operation in &mut operations {
                if let Some(work) = operation {
                    match work.as_mut().poll(cx) {
                        Poll::Ready(result) => {
                            *operation = None;
                            if let Err(error) = result {
                                failure = Some(error);
                            }
                        }
                        Poll::Pending => waiting = true,
                    }
                }
            }
            if waiting {
                Poll::Pending
            } else {
                Poll::Ready(failure.take().map_or(Ok(()), Err))
            }
        })
        .await
    }

    async fn transfer_segments(
        &self,
        request: Request,
        data: &mut [u8],
    ) -> Result<()> {
        let mut moved = 0usize;
        let offset = request.lba * IO_ALIGNMENT.to_u64();
        while moved < data.len() {
            let (descriptor, position, available) =
                self.segment(offset + moved.to_u64())?;
            let length = available.min((data.len() - moved).to_u64());
            let pointer = unsafe { data.as_mut_ptr().add(moved) };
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
        Ok(())
    }
}
