use core::slice;

use wasm_direct_core::{
    primitive::{SplitPrimitive, U64Primitive, UnsignedPrimitive},
    subring::{Arena, DeviceBuffer, Entry, RingError, SubRing},
};

use crate::consts::subring::HEADER;

/// One exclusively owned command and payload allocation.
pub struct Frame {
    pub(crate) buffer: DeviceBuffer,
    pub(crate) arena: u64,
}

impl Frame {
    /// Keep data and separate NVMe metadata in one owned allocation. The
    /// command's metadata field carries an allocation-relative offset.
    pub fn with_metadata(
        arena: &Arena,
        command: &[u32; 16],
        data_length: usize,
        metadata_length: usize,
    ) -> Result<Self, RingError> {
        if command[4] != 0 || command[5] != 0 || data_length & 3 != 0 {
            return Err(RingError::Geometry);
        }
        let mut command = *command;
        let total = data_length
            .checked_add(metadata_length)
            .ok_or(RingError::Geometry)?;
        if metadata_length != 0 {
            let offset = HEADER
                .checked_add(data_length)
                .ok_or(RingError::Geometry)?
                .to_u64();
            command[4] = offset as u32;
            command[5] = (offset >> 32) as u32;
        }
        Self::new(arena, &command, total)
    }

    pub fn new(
        arena: &Arena,
        command: &[u32; 16],
        length: usize,
    ) -> Result<Self, RingError> {
        let length = HEADER.checked_add(length).ok_or(RingError::Geometry)?;
        let buffer = arena.allocate()?.zeroed_device(length)?;
        let mut frame = Self {
            buffer,
            arena: arena.id(),
        };
        frame.retarget(command);
        Ok(frame)
    }

    pub fn index(&self) -> u64 {
        self.buffer.index()
    }

    pub fn payload(&self) -> &[u8] {
        // SAFETY: A frame exists only while its allocation is exclusively
        // owned by this endpoint, before submission or after completion.
        unsafe {
            slice::from_raw_parts(
                self.buffer.pointer().add(HEADER),
                self.buffer.len() - HEADER,
            )
        }
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        // SAFETY: The exclusive frame owner also owns every payload byte.
        unsafe {
            slice::from_raw_parts_mut(
                self.buffer.pointer().add(HEADER),
                self.buffer.len() - HEADER,
            )
        }
    }

    pub fn parts(&self) -> Result<(&[u8], &[u8]), RingError> {
        let split = self.metadata_offset()?;
        Ok(self.payload().split_at(split))
    }

    pub fn parts_mut(&mut self) -> Result<(&mut [u8], &mut [u8]), RingError> {
        let split = self.metadata_offset()?;
        Ok(self.payload_mut().split_at_mut(split))
    }

    pub(crate) fn dma_length(&self, extent: u64) -> Result<usize, RingError> {
        let (data, metadata) = self.parts()?;
        if extent == 0 {
            return Ok(data.len());
        }
        let length = usize::try_from(extent).map_err(|_| RingError::Geometry)?;
        if length < data.len()
            || (!metadata.is_empty() && length != data.len())
            || HEADER.checked_add(length).is_none_or(|end| {
                end > self.buffer.reserved_bytes()
            })
        {
            return Err(RingError::Geometry);
        }
        Ok(length)
    }

    fn metadata_offset(&self) -> Result<usize, RingError> {
        let words = self.command();
        let offset = u64::from(words[4]) | (u64::from(words[5]) << 32);
        if offset == 0 {
            return Ok(self.payload().len());
        }
        let offset =
            usize::try_from(offset).map_err(|_| RingError::Geometry)?;
        if offset < HEADER || offset >= self.buffer.len() || offset & 3 != 0 {
            return Err(RingError::Geometry);
        }
        Ok(offset - HEADER)
    }

    pub fn command(&self) -> [u32; 16] {
        let bytes =
            unsafe { slice::from_raw_parts(self.buffer.pointer(), HEADER) };
        core::array::from_fn(|i| {
            u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
        })
    }

    fn retarget(&mut self, command: &[u32; 16]) {
        // SAFETY: The exclusive owner holds a new or fully completed buffer.
        // This update touches only its command header, preserving payload
        // bytes.
        let bytes =
            unsafe { slice::from_raw_parts_mut(self.buffer.pointer(), HEADER) };
        for (word, bytes) in command.iter().zip(bytes.as_chunks_mut::<4>().0) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
    }
}

pub struct Reply {
    pub request: u64,
    pub status: i32,
    pub result: u64,
    pub frame: Frame,
}

pub struct Client {
    arena: Arena,
    ring: SubRing,
}

impl Client {
    /// # Safety
    /// Both peers retain mappings of the same arena and use this exclusive
    /// frame protocol. Each published allocation reference is consumed once.
    /// Peers preserve the immutable queue header and ePipe allocator metadata.
    pub unsafe fn new(arena: Arena, ring: SubRing) -> Result<Self, RingError> {
        if arena.id() != ring.arena() {
            return Err(RingError::Format);
        }
        Ok(Self { arena, ring })
    }

    pub fn submit(&self, frame: Frame, request: u64) -> Result<(), Frame> {
        self.submit_extent(frame, request, 0)
    }

    /// Map a native NVMe DMA extent within the frame's existing reservation.
    /// The payload view keeps its logical length. Additional DMA bytes remain
    /// private to the reservation and are initialized before native submission.
    pub fn submit_with_dma_extent(
        &self,
        frame: Frame,
        request: u64,
        dma_bytes: usize,
    ) -> Result<(), Frame> {
        if dma_bytes == 0 && !frame.payload().is_empty() {
            return Err(frame);
        }
        let Ok(extent) = u64::try_from(dma_bytes) else {
            return Err(frame);
        };
        self.submit_extent(frame, request, extent)
    }

    fn submit_extent(
        &self,
        frame: Frame,
        request: u64,
        extent: u64,
    ) -> Result<(), Frame> {
        if frame.arena != self.arena.id()
            || !frame.buffer.belongs_to(&self.arena)
            || (extent != 0 && frame.dma_length(extent).is_err())
        {
            return Err(frame);
        }
        let command = frame.command();
        let (index, length) = frame.buffer.into_transfer();
        let entry = Entry {
            request,
            device: u64::from(command[1]),
            command: u64::from(command[0] & 0xff),
            arguments: [index, length, extent, self.arena.id()],
        };
        if self.ring.submit(entry).is_ok() {
            return Ok(());
        }
        // SAFETY: Publication failed; this endpoint still owns the reference.
        let buffer =
            unsafe { self.arena.attach_device(index, length) }.unwrap();
        Err(Frame {
            buffer,
            arena: self.arena.id(),
        })
    }

    pub fn completion(&self) -> Result<Option<Reply>, RingError> {
        let Some(entry) = self.ring.take_completion() else {
            return Ok(None);
        };
        let frame = unsafe { receive(&self.arena, entry)? };
        Ok(Some(Reply {
            request: entry.request,
            status: entry.command.low_half().to_signed(),
            result: entry.arguments[2],
            frame,
        }))
    }

    /// Forward a successful completion to this endpoint in the same arena.
    /// Only the command header changes; the allocation, extent and payload stay
    /// in place. Failure returns the complete original reply, including its
    /// command, so callers retain ownership while awaiting SQ capacity.
    pub fn forward(
        &self,
        reply: Reply,
        command: &[u32; 16],
        request: u64,
    ) -> Result<(), Reply> {
        self.forward_extent(reply, command, request, 0)
    }

    /// Forward the same logical payload with a destination NVMe DMA extent.
    pub fn forward_with_dma_extent(
        &self,
        reply: Reply,
        command: &[u32; 16],
        request: u64,
        dma_bytes: usize,
    ) -> Result<(), Reply> {
        if dma_bytes == 0 && !reply.frame.payload().is_empty() {
            return Err(reply);
        }
        let Ok(extent) = u64::try_from(dma_bytes) else {
            return Err(reply);
        };
        self.forward_extent(reply, command, request, extent)
    }

    fn forward_extent(
        &self,
        mut reply: Reply,
        command: &[u32; 16],
        request: u64,
        extent: u64,
    ) -> Result<(), Reply> {
        if reply.status != 0 {
            return Err(reply);
        }
        let original = reply.frame.command();
        reply.frame.retarget(command);
        let Reply {
            request: prior,
            status,
            result,
            frame,
        } = reply;
        match self.submit_extent(frame, request, extent) {
            Ok(()) => Ok(()),
            Err(mut frame) => {
                frame.retarget(&original);
                Err(Reply {
                    request: prior,
                    status,
                    result,
                    frame,
                })
            }
        }
    }
}

pub(crate) unsafe fn receive(
    arena: &Arena,
    entry: Entry,
) -> Result<Frame, RingError> {
    if entry.arguments[3] != arena.id() || entry.arguments[1] < HEADER.to_u64()
    {
        return Err(RingError::Format);
    }
    // SAFETY: The endpoint constructor establishes one exclusive reference
    // transferred by this entry. Bounds remain checked by the arena.
    let buffer =
        unsafe { arena.attach_device(entry.arguments[0], entry.arguments[1])? };
    Ok(Frame {
        buffer,
        arena: arena.id(),
    })
}
