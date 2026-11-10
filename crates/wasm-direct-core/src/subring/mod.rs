//! Bounded submission and completion queues in an ePipe buffer reservation.

extern crate alloc;

mod lease;

use alloc::rc::Rc;
use core::{alloc::Layout, any::Any, fmt, mem, ptr::NonNull};

use portable_atomic::{AtomicU64, Ordering};

use crate::{
    alloc::get_capacity_for_slab_alloc,
    buf::{Buf, BufDyn, BufMut, DMABuf},
    epipe::{EPipeBuf, EPipeBufMut, EPipeBufQueue, RawEPipeBufQueue},
};

const FORMAT: u64 = 0x3151_4244_5242_5553;
const ALIGN: usize = 64;
pub const PADDING: u64 = 6;

pub use self::lease::{Lease, LeaseTransfer};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RingError {
    Geometry,
    Exhausted,
    Format,
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Geometry => {
                "Sub-ring requires aligned, bounded queue storage"
            }
            Self::Exhausted => "Sub-ring arena has all reservations occupied",
            Self::Format => {
                "Sub-ring attachment requires matching queue geometry"
            }
        })
    }
}

#[cfg(feature = "std")]
impl From<RingError> for std::io::Error {
    fn from(error: RingError) -> Self {
        Self::other(alloc::format!("{error}"))
    }
}

/// Device identities and request identities occupy separate words.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub request: u64,
    pub device: u64,
    pub command: u64,
    pub arguments: [u64; 4],
}

#[repr(C)]
#[derive(Debug)]
pub struct Transfer {
    pub arena: u64,
    pub ring: u64,
    pub index: u64,
    pub offset: u64,
    pub length: u64,
}

impl Entry {
    fn words(self) -> [u64; 7] {
        [
            self.request,
            self.device,
            self.command,
            self.arguments[0],
            self.arguments[1],
            self.arguments[2],
            self.arguments[3],
        ]
    }

    fn from_words(words: [u64; 7]) -> Self {
        Self {
            request: words[0],
            device: words[1],
            command: words[2],
            arguments: [words[3], words[4], words[5], words[6]],
        }
    }
}

#[repr(C, align(64))]
struct Cursor {
    value: AtomicU64,
    padding: [u64; 7],
}

impl Cursor {
    fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
            padding: [0; 7],
        }
    }
}

#[repr(C, align(64))]
struct Header {
    format: u64,
    capacity: u64,
    arena: u64,
    ring: u64,
    padding: [u64; 4],
    sq_write: Cursor,
    sq_read: Cursor,
    cq_write: Cursor,
    cq_read: Cursor,
}

#[repr(C)]
struct Slot {
    sequence: AtomicU64,
    words: [AtomicU64; 7],
}

fn bytes(capacity: usize) -> Result<usize, RingError> {
    if capacity < 2
        || !capacity.is_power_of_two()
        || capacity as u128 >= (1u128 << 62)
    {
        return Err(RingError::Geometry);
    }
    capacity
        .checked_mul(2 * mem::size_of::<Slot>())
        .and_then(|slots| slots.checked_add(mem::size_of::<Header>()))
        .filter(|size| *size <= isize::MAX as usize)
        .ok_or(RingError::Geometry)
}

unsafe fn typed<T>(address: *mut u8) -> *mut T {
    cfg_select! {
        target_abi = "polyasm" => unsafe {
            core::polyasm::little_endian_pointer_mut::<u8, T>(address)
        },
        _ => address.cast::<T>(),
    }
}

/// A caller may register separate ePipe pools for NUMA and device memory.
#[derive(Clone)]
pub struct Arena {
    id: u64,
    pool: EPipeBufQueue,
    _backing: Option<Rc<dyn Any>>,
    region: Option<(*mut u8, usize)>,
}

impl Arena {
    pub fn chunk_bytes(capacity: usize) -> Result<usize, RingError> {
        bytes(capacity)?
            .checked_add(ALIGN - 1)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(RingError::Geometry)
    }

    pub fn new(
        id: u64,
        capacity: usize,
        reservations: usize,
    ) -> Result<Self, RingError> {
        if !reservations.is_power_of_two() {
            return Err(RingError::Geometry);
        }
        let chunk = Self::chunk_bytes(capacity)?;
        let data = get_capacity_for_slab_alloc(chunk, reservations)
            .ok_or(RingError::Geometry)?;
        let prefix = mem::size_of::<RawEPipeBufQueue>()
            .checked_next_multiple_of(chunk)
            .ok_or(RingError::Geometry)?;
        let size = prefix.checked_add(data).ok_or(RingError::Geometry)?;
        let layout = Layout::from_size_align(size, chunk)
            .map_err(|_| RingError::Geometry)?;
        let mut backing = DMABuf::new_heap(layout);
        let pool = unsafe {
            EPipeBufQueue::create_in(
                backing.as_mut_ptr(),
                backing.len(),
                chunk,
                reservations,
            )
        }
        .map_err(|_| RingError::Geometry)?;
        let region = Some((backing.as_mut_ptr().cast(), backing.len()));
        Ok(Self {
            id,
            pool,
            _backing: Some(Rc::new(backing)),
            region,
        })
    }

    pub fn from_pool(id: u64, pool: EPipeBufQueue) -> Self {
        Self {
            id,
            pool,
            _backing: None,
            region: None,
        }
    }

    /// Formats an arena in a caller-selected coherent memory mapping.
    ///
    /// # Safety
    /// `owner` retains `region` and its full writable extent. The caller grants
    /// exclusive formatting access and publishes completion to all attachers.
    /// All accessors use the ePipe layout and coherent 64-bit atomic
    /// operations.
    pub unsafe fn format_region(
        id: u64,
        region: *mut core::mem::MaybeUninit<u8>,
        length: usize,
        capacity: usize,
        reservations: usize,
        owner: Rc<dyn Any>,
    ) -> Result<Self, RingError> {
        let chunk = Self::chunk_bytes(capacity)?;
        let pool = unsafe {
            EPipeBufQueue::create_in(region, length, chunk, reservations)
        }
        .map_err(|_| RingError::Geometry)?;
        Ok(Self {
            id,
            pool,
            _backing: Some(owner),
            region: Some((region.cast(), length)),
        })
    }

    /// Attaches a distinct mapping of an existing arena.
    ///
    /// # Safety
    /// `owner` retains the complete mapping. The creator has published a fully
    /// formatted arena of the supplied geometry. All peers preserve the ePipe
    /// allocation and ownership protocol and coherent 64-bit atomic operations.
    pub unsafe fn attach_region(
        id: u64,
        region: *mut core::mem::MaybeUninit<u8>,
        length: usize,
        capacity: usize,
        reservations: usize,
        owner: Rc<dyn Any>,
    ) -> Result<Self, RingError> {
        let chunk = Self::chunk_bytes(capacity)?;
        let pool = unsafe {
            EPipeBufQueue::attach(region, length, chunk, reservations)
        }
        .map_err(|_| RingError::Geometry)?;
        Ok(Self {
            id,
            pool,
            _backing: Some(owner),
            region: Some((region.cast(), length)),
        })
    }

    pub fn allocate(&self) -> Result<PayloadWriter, RingError> {
        let buffer = self
            .pool
            .clone()
            .try_alloc()
            .map_err(|_| RingError::Exhausted)?;
        let index = buffer.index();
        Ok(PayloadWriter {
            buffer,
            index,
            arena: self.clone(),
        })
    }

    /// Consumes one transferred reference to immutable payload bytes.
    ///
    /// # Safety
    /// The peer transfers one live reference and publishes all payload writes
    /// before this call. Every peer preserves the immutable bytes until every
    /// reader releases its reference. The arena mapping outlives all readers.
    pub unsafe fn attach_payload(
        &self,
        index: u64,
        length: u64,
    ) -> Result<Payload, RingError> {
        if length > self.pool.chunk_size() as u64 {
            return Err(RingError::Geometry);
        }
        let buffer = unsafe { self.pool.get_raw(index, length) }
            .ok_or(RingError::Geometry)?;
        Ok(Payload {
            buffer,
            index,
            _arena: self.clone(),
        })
    }

    /// Takes one retained device reference after its producer publishes writes.
    ///
    /// # Safety
    /// The peers grant the device exclusive access to this range until native
    /// completion. Every CPU access follows that completion publication.
    pub unsafe fn attach_device(
        &self,
        index: u64,
        length: u64,
    ) -> Result<DeviceBuffer, RingError> {
        if length > self.pool.chunk_size() as u64 {
            return Err(RingError::Geometry);
        }
        let buffer = unsafe { self.pool.get_raw(index, length) }
            .ok_or(RingError::Geometry)?;
        Ok(DeviceBuffer {
            buffer,
            index,
            _arena: self.clone(),
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// The complete retained mapping, suitable for native page registration.
    /// The arena keeps this interval alive. Access to its contents continues
    /// to require the allocation and exclusive payload ownership protocol.
    pub fn region(&self) -> Option<(*mut u8, usize)> {
        self.region
    }

    pub fn reservation_bytes(&self) -> usize {
        self.pool.chunk_size()
    }

    pub fn reserve(
        &self,
        ring: u64,
        capacity: usize,
    ) -> Result<SubRing, RingError> {
        let size = bytes(capacity)?;
        let mut buffer = self
            .pool
            .clone()
            .try_alloc()
            .map_err(|_| RingError::Exhausted)?;
        let reserved = buffer.capacity();
        let base = buffer.as_mut_ptr();
        let offset = base.align_offset(ALIGN);
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= reserved)
            .ok_or(RingError::Geometry)?;
        let index = buffer.index();
        // The exclusive allocation is formatted before any queue handle exists.
        let header = unsafe {
            base.write_bytes(0, end);
            let header = typed::<Header>(base.add(offset));
            header.write(Header {
                format: FORMAT,
                capacity: capacity as u64,
                arena: self.id,
                ring,
                padding: [0; 4],
                sq_write: Cursor::new(),
                sq_read: Cursor::new(),
                cq_write: Cursor::new(),
                cq_read: Cursor::new(),
            });
            let slots =
                typed::<Slot>(base.add(offset + mem::size_of::<Header>()));
            for position in 0..capacity * 2 {
                slots.add(position).write(Slot {
                    sequence: AtomicU64::new((position % capacity) as u64),
                    words: core::array::from_fn(|_| AtomicU64::new(0)),
                });
            }
            buffer.set_len(end);
            NonNull::new_unchecked(header)
        };
        Ok(SubRing(Rc::new(Reservation {
            buffer: buffer.freeze(),
            header,
            offset,
            index,
            reserved,
            capacity,
            arena: self.id,
            ring,
            _arena: self.clone(),
        })))
    }
}

pub struct PayloadWriter {
    buffer: EPipeBufMut,
    index: u64,
    arena: Arena,
}

impl PayloadWriter {
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<(), RingError> {
        let start = self.buffer.len();
        let end = start
            .checked_add(bytes.len())
            .filter(|end| *end <= self.buffer.capacity())
            .ok_or(RingError::Exhausted)?;
        unsafe {
            self.buffer
                .as_mut_ptr()
                .add(start)
                .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
            self.buffer.set_len(end);
        }
        Ok(())
    }

    pub fn freeze(self) -> Payload {
        Payload {
            buffer: self.buffer.freeze(),
            index: self.index,
            _arena: self.arena,
        }
    }

    pub fn device(self) -> DeviceBuffer {
        DeviceBuffer {
            buffer: self.buffer.freeze(),
            index: self.index,
            _arena: self.arena,
        }
    }

    pub fn zeroed_device(
        mut self,
        length: usize,
    ) -> Result<DeviceBuffer, RingError> {
        if length > self.capacity() {
            return Err(RingError::Geometry);
        }
        unsafe {
            self.buffer.as_mut_ptr().write_bytes(0, length);
            self.buffer.set_len(length);
        }
        Ok(self.device())
    }
}

/// Retains the allocation across exclusive native access and completion.
pub struct DeviceBuffer {
    buffer: EPipeBuf,
    index: u64,
    _arena: Arena,
}

impl DeviceBuffer {
    pub fn pointer(&self) -> *mut u8 {
        self.buffer.as_ptr().cast_mut()
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.len() == 0
    }

    pub fn index(&self) -> u64 {
        self.index
    }

    pub fn reserved_bytes(&self) -> usize {
        self._arena.pool.chunk_size()
    }

    pub fn belongs_to(&self, arena: &Arena) -> bool {
        self._arena.id == arena.id
            && core::ptr::eq(self._arena.pool.as_raw(), arena.pool.as_raw())
    }

    /// Moves this ownership reference to a peer in the same arena.
    /// The receiver consumes the reference through `Arena::attach_device`.
    pub fn into_transfer(self) -> (u64, u64) {
        let length = self.buffer.len() as u64;
        (self.buffer.leak(), length)
    }

    /// # Safety
    /// The receiver consumes this reference once and keeps it through its
    /// final native access. The caller waits for that publication before reads.
    pub unsafe fn handoff(&self) -> Result<(u64, u64), RingError> {
        unsafe { self.handoff_range(self.len()) }
    }

    /// # Safety
    /// The receiver exclusively accesses this initialized prefix through its
    /// final native completion. The retained root covers the full range.
    pub unsafe fn handoff_range(
        &self,
        length: usize,
    ) -> Result<(u64, u64), RingError> {
        if length > self.len() {
            return Err(RingError::Geometry);
        }
        let buffer = self.buffer.try_clone().ok_or(RingError::Exhausted)?;
        Ok((buffer.leak(), length as u64))
    }
}

#[cfg(feature = "std")]
impl std::io::Write for PayloadWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.append(bytes).map_err(|error| {
            std::io::Error::other(alloc::format!("{error}"))
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct Payload {
    buffer: EPipeBuf,
    index: u64,
    _arena: Arena,
}

impl Payload {
    pub fn bytes(&self) -> &[u8] {
        self.buffer.as_slice()
    }

    pub fn index(&self) -> u64 {
        self.index
    }

    /// Gives a receiver one retained reference to these immutable bytes.
    ///
    /// # Safety
    /// The receiver consumes the reference through `Arena::attach_payload`.
    /// The caller retains the arena mapping through the receiver's final
    /// access.
    pub unsafe fn handoff(&self) -> Result<(u64, u64), RingError> {
        let buffer = self.buffer.try_clone().ok_or(RingError::Exhausted)?;
        let length = buffer.len() as u64;
        Ok((buffer.leak(), length))
    }
}

struct Reservation {
    buffer: EPipeBuf,
    header: NonNull<Header>,
    offset: usize,
    index: u64,
    reserved: usize,
    capacity: usize,
    arena: u64,
    ring: u64,
    _arena: Arena,
}

/// Each handle retains the ePipe allocation. Queue contents are atomic words.
/// Payload owners and native device accesses retain their own resource handles.
#[derive(Clone)]
pub struct SubRing(Rc<Reservation>);

pub struct SubmissionInterval {
    ring: SubRing,
    position: u64,
    remaining: usize,
}

impl SubmissionInterval {
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    pub fn push(&mut self, entry: Entry) -> Result<(), Entry> {
        if self.remaining == 0 {
            return Err(entry);
        }
        let (_, _, slots) = self.ring.queue(false);
        let slot = unsafe {
            &*slots.add(
                (self.position & (self.ring.capacity() as u64 - 1)) as usize,
            )
        };
        for (word, value) in slot.words.iter().zip(entry.words()) {
            word.store(value, Ordering::Relaxed);
        }
        slot.sequence
            .store(self.position.wrapping_add(1), Ordering::Release);
        self.position = self.position.wrapping_add(1);
        self.remaining -= 1;
        Ok(())
    }
}

impl Drop for SubmissionInterval {
    fn drop(&mut self) {
        while self.remaining > 0 {
            if let Err(entry) = self.push(Entry {
                request: 0,
                device: 0,
                command: PADDING,
                arguments: [0; 4],
            }) {
                crate::tracing::warn!(
                    "failed to pad a submission interval: {entry:?}"
                );
            }
        }
    }
}

impl SubRing {
    pub fn capacity(&self) -> usize {
        self.0.capacity
    }

    pub fn reserved_bytes(&self) -> usize {
        self.0.reserved
    }

    pub fn arena(&self) -> u64 {
        self.0.arena
    }

    pub fn id(&self) -> u64 {
        self.0.ring
    }

    pub fn buffer_index(&self) -> u64 {
        self.0.index
    }

    pub fn buffer_offset(&self) -> usize {
        self.0.offset
    }

    /// Opens an endpoint with its own retained ePipe ownership reference.
    pub fn endpoint(&self) -> Result<Self, RingError> {
        // Both sides retain the actual arena and use the same atomic layout.
        let transfer = unsafe { self.handoff()? };
        unsafe { Self::attach(&self.0._arena, transfer) }
    }

    /// Attaches a retained ePipe allocation carrying this queue format.
    /// A different arena identifier is rejected before consuming a reference.
    ///
    /// # Safety
    /// When the arena identifiers match, the caller supplies a transfer
    /// carrying one retained ownership reference in this arena. The header is
    /// immutable; all queue accesses use
    /// this atomic layout. External producers and consumers hold the allocation
    /// through their final access. The mapping supports coherent 64-bit
    /// atomics. The buffer bytes remain exclusively accessible through queue
    /// operations.
    pub unsafe fn attach(
        arena: &Arena,
        transfer: Transfer,
    ) -> Result<Self, RingError> {
        let Transfer {
            arena: arena_id,
            ring,
            index,
            offset,
            length,
        } = transfer;
        if arena_id != arena.id {
            return Err(RingError::Format);
        }
        let offset =
            usize::try_from(offset).map_err(|_| RingError::Geometry)?;
        let buffer = unsafe { arena.pool.clone().get_raw(index, length) }
            .ok_or(RingError::Geometry)?;
        if offset
            .checked_add(mem::size_of::<Header>())
            .filter(|end| *end <= buffer.len())
            .is_none()
        {
            return Err(RingError::Geometry);
        }
        let address = unsafe { buffer.as_ptr().cast_mut().add(offset) };
        if address.align_offset(ALIGN) != 0 {
            return Err(RingError::Geometry);
        }
        let pointer = unsafe { typed::<Header>(address) };
        let header = unsafe { &*pointer };
        if header.format != FORMAT
            || header.arena != arena_id
            || header.ring != ring
        {
            return Err(RingError::Format);
        }
        let capacity = usize::try_from(header.capacity)
            .map_err(|_| RingError::Geometry)?;
        let end = bytes(capacity)?
            .checked_add(offset)
            .ok_or(RingError::Geometry)?;
        if end > buffer.len() {
            return Err(RingError::Geometry);
        }
        let reserved = arena.pool.chunk_size();
        Ok(Self(Rc::new(Reservation {
            buffer,
            header: unsafe { NonNull::new_unchecked(pointer) },
            offset,
            index,
            reserved,
            capacity,
            arena: arena_id,
            ring,
            _arena: arena.clone(),
        })))
    }

    /// Creates one ePipe ownership reference for a receiver.
    ///
    /// # Safety
    /// The receiver consumes the returned buffer reference exactly once through
    /// `SubRing::attach`, retaining the root pool
    /// and its mappings throughout the transfer. The receiver accesses the
    /// bytes using this queue layout and preserves the native source ownership
    /// rules.
    pub unsafe fn handoff(&self) -> Result<Transfer, RingError> {
        let buffer = self.0.buffer.try_clone().ok_or(RingError::Exhausted)?;
        let length = buffer.len() as u64;
        Ok(Transfer {
            arena: self.0.arena,
            ring: self.0.ring,
            index: buffer.leak(),
            length,
            offset: self.0.offset as u64,
        })
    }

    pub fn submit(&self, entry: Entry) -> Result<(), Entry> {
        self.push(false, entry)
    }

    pub fn reserve_submissions(
        &self,
        limit: usize,
    ) -> Result<SubmissionInterval, RingError> {
        if limit == 0 || limit > self.0.capacity {
            return Err(RingError::Geometry);
        }
        let (write, _, slots) = self.queue(false);
        let mask = self.0.capacity as u64 - 1;
        let mut position = write.load(Ordering::Relaxed);
        'reserve: loop {
            let mut count = 0;
            for index in 0..limit {
                let ticket = position.wrapping_add(index as u64);
                let slot = unsafe { &*slots.add((ticket & mask) as usize) };
                let distance =
                    slot.sequence.load(Ordering::Acquire).wrapping_sub(ticket)
                        as i64;
                if distance < 0 {
                    break;
                }
                if distance > 0 {
                    position = write.load(Ordering::Relaxed);
                    core::hint::spin_loop();
                    continue 'reserve;
                }
                count += 1;
            }
            if count == 0 {
                return Err(RingError::Exhausted);
            }
            match write.compare_exchange_weak(
                position,
                position.wrapping_add(count as u64),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(SubmissionInterval {
                        ring: self.clone(),
                        position,
                        remaining: count,
                    });
                }
                Err(current) => position = current,
            }
            core::hint::spin_loop();
        }
    }

    pub fn take_submission(&self) -> Option<Entry> {
        self.pop(false)
    }

    pub fn complete(&self, entry: Entry) -> Result<(), Entry> {
        self.push(true, entry)
    }

    pub fn take_completion(&self) -> Option<Entry> {
        self.pop(true)
    }

    fn queue(&self, completion: bool) -> (&AtomicU64, &AtomicU64, *mut Slot) {
        let header = unsafe { self.0.header.as_ref() };
        let offset = mem::size_of::<Header>()
            + if completion {
                self.0.capacity * mem::size_of::<Slot>()
            } else {
                0
            };
        let slots = unsafe {
            typed::<Slot>(self.0.header.as_ptr().cast::<u8>().add(offset))
        };
        if completion {
            (&header.cq_write.value, &header.cq_read.value, slots)
        } else {
            (&header.sq_write.value, &header.sq_read.value, slots)
        }
    }

    fn push(&self, completion: bool, entry: Entry) -> Result<(), Entry> {
        let (write, _, slots) = self.queue(completion);
        let mut position = write.load(Ordering::Relaxed);
        loop {
            let slot = unsafe {
                &*slots.add((position & (self.0.capacity as u64 - 1)) as usize)
            };
            let distance =
                slot.sequence.load(Ordering::Acquire).wrapping_sub(position)
                    as i64;
            if distance == 0 {
                match write.compare_exchange_weak(
                    position,
                    position.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        for (word, value) in
                            slot.words.iter().zip(entry.words())
                        {
                            word.store(value, Ordering::Relaxed);
                        }
                        slot.sequence
                            .store(position.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(current) => position = current,
                }
            } else if distance < 0 {
                return Err(entry);
            } else {
                position = write.load(Ordering::Relaxed);
            }
            core::hint::spin_loop();
        }
    }

    fn pop(&self, completion: bool) -> Option<Entry> {
        let (_, read, slots) = self.queue(completion);
        let mut position = read.load(Ordering::Relaxed);
        loop {
            let slot = unsafe {
                &*slots.add((position & (self.0.capacity as u64 - 1)) as usize)
            };
            let distance = slot
                .sequence
                .load(Ordering::Acquire)
                .wrapping_sub(position.wrapping_add(1))
                as i64;
            if distance == 0 {
                match read.compare_exchange_weak(
                    position,
                    position.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let words = core::array::from_fn(|index| {
                            slot.words[index].load(Ordering::Relaxed)
                        });
                        slot.sequence.store(
                            position.wrapping_add(self.0.capacity as u64),
                            Ordering::Release,
                        );
                        return Some(Entry::from_words(words));
                    }
                    Err(current) => position = current,
                }
            } else if distance < 0 {
                return None;
            } else {
                position = read.load(Ordering::Relaxed);
            }
            core::hint::spin_loop();
        }
    }
}
