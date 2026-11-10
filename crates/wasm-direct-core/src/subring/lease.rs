//! Independently reclaimable connection arenas in a shared parent pool.

extern crate alloc;

use alloc::rc::Rc;
use core::mem;

use portable_atomic::{AtomicU64, Ordering};

use super::{Arena, DeviceBuffer, RingError, typed};

const FORMAT: u64 = 0x3145_5341_454c_4253;
const PREFIX: usize = 64;

/// A borrowed connection description. The supervisor retains the parent
/// reservation until every remote user has detached and native access ends.
#[derive(Copy, Clone, Debug)]
pub struct LeaseTransfer {
    pub parent: u64,
    pub index: u64,
    pub arena: u64,
    pub capacity: usize,
    pub reservations: usize,
}

/// One dynamically allocated parent reservation containing a connection's
/// allocator, queues and payloads. Local child handles retain this reservation.
pub struct Lease {
    region: Rc<DeviceBuffer>,
    generation: Option<u64>,
}

impl Arena {
    pub fn lease(&self) -> Result<Lease, RingError> {
        let region =
            self.allocate()?.zeroed_device(self.reservation_bytes())?;
        Ok(Lease {
            region: Rc::new(region),
            generation: None,
        })
    }

    /// Attach a borrowed connection arena while retaining this local mapping.
    /// The parent reservation's sole allocator reference stays at its owner.
    ///
    /// # Safety
    /// The supervisor retains the referenced lease through all local and
    /// native accesses, and publishes its formatting before this call. Peers
    /// preserve parent allocator metadata and the lease header. The supervisor
    /// joins every borrowed user before reclaiming or reformatting that lease.
    pub unsafe fn attach_lease(
        &self,
        transfer: LeaseTransfer,
    ) -> Result<Arena, RingError> {
        if transfer.parent != self.id || self.reservation_bytes() <= PREFIX {
            return Err(RingError::Format);
        }
        let buffer = unsafe {
            self.pool
                .get_raw(transfer.index, self.reservation_bytes() as u64)
        }
        .ok_or(RingError::Format)?;
        use crate::buf::Buf;
        let pointer = buffer.as_ptr().cast_mut();
        let length = buffer.len();
        // This is a borrowed view of the supervisor's reference. Release the
        // temporary local wrapper while preserving the parent reference count.
        buffer.leak();
        let header = unsafe { &*typed::<[AtomicU64; 8]>(pointer) };
        let expected = [
            FORMAT,
            transfer.arena,
            transfer.capacity as u64,
            transfer.reservations as u64,
            self.id,
            transfer.index,
            length as u64,
        ];
        if header
            .iter()
            .zip(expected)
            .any(|(word, value)| word.load(Ordering::Acquire) != value)
        {
            return Err(RingError::Format);
        }
        let extent = usize::try_from(header[7].load(Ordering::Acquire))
            .map_err(|_| RingError::Geometry)?;
        if extent > length - PREFIX {
            return Err(RingError::Geometry);
        }
        unsafe {
            Arena::attach_region(
                transfer.arena,
                pointer.add(PREFIX).cast(),
                extent,
                transfer.capacity,
                transfer.reservations,
                Rc::new(self.clone()),
            )
        }
    }
}

impl Lease {
    pub fn index(&self) -> u64 {
        self.region.index()
    }

    pub fn reserved_bytes(&self) -> usize {
        self.region.len()
    }

    /// Format this connection's reservation, preserving every sibling lease.
    /// Returning the lease to the parent requires dropping its last local
    /// child handle as well as this owner.
    ///
    /// # Safety
    /// Every borrowed user of the preceding generation has detached. All native
    /// operations borrowing that generation's payloads have completed. This
    /// owner exclusively reformats this lease; sibling leases may stay active.
    /// Each incarnation receives a fresh identifier within the parent arena,
    /// including after a released parent slot is allocated again. Identifiers
    /// increase on reuse of this lease.
    pub unsafe fn format(
        &mut self,
        arena: u64,
        capacity: usize,
        reservations: usize,
    ) -> Result<(Arena, LeaseTransfer), RingError> {
        if Rc::strong_count(&self.region) != 1 {
            return Err(RingError::Exhausted);
        }
        if self.generation.is_some_and(|previous| arena <= previous) {
            return Err(RingError::Format);
        }
        if !reservations.is_power_of_two() {
            return Err(RingError::Geometry);
        }
        let chunk = Arena::chunk_bytes(capacity)?;
        let data =
            crate::alloc::get_capacity_for_slab_alloc(chunk, reservations)
                .ok_or(RingError::Geometry)?;
        let pointer = self.region.pointer();
        let length = self.region.len();
        let header_size = mem::size_of::<crate::epipe::RawEPipeBufQueue>();
        let pool_start = (pointer as usize)
            .checked_add(PREFIX)
            .and_then(|address| address.checked_add(header_size))
            .ok_or(RingError::Geometry)?;
        let aligned = pool_start
            .checked_next_multiple_of(chunk)
            .ok_or(RingError::Geometry)?;
        let required = aligned
            .checked_sub(pointer as usize)
            .and_then(|prefix| prefix.checked_add(data))
            .ok_or(RingError::Geometry)?;
        if required > length {
            return Err(RingError::Geometry);
        }
        // The sole local owner and the caller's detached remote users grant
        // exclusive access to this reservation, including stranded references.
        unsafe {
            pointer.write_bytes(0, length);
        }
        let child = unsafe {
            Arena::format_region(
                arena,
                pointer.add(PREFIX).cast(),
                required - PREFIX,
                capacity,
                reservations,
                self.region.clone(),
            )
        }?;
        let transfer = LeaseTransfer {
            parent: self.region._arena.id(),
            index: self.index(),
            arena,
            capacity,
            reservations,
        };
        let values = [
            FORMAT,
            arena,
            capacity as u64,
            reservations as u64,
            transfer.parent,
            transfer.index,
            length as u64,
            (required - PREFIX) as u64,
        ];
        let header = unsafe { typed::<[AtomicU64; 8]>(pointer) };
        unsafe {
            header.write(values.map(AtomicU64::new));
        }
        self.generation = Some(arena);
        Ok((child, transfer))
    }
}
