use std::{cell::UnsafeCell, io, sync::atomic};

use io_uring::{Submitter, types};

use crate::{
    buf::Ring,
    dma::io_uring::buf_ring::pool::{PoolEntry, PoolIndex},
    mmap::TypedMmap,
    seed::{BTreeSeed, PartialSeed},
};

/// An `io_uring` buffer group ID.
#[derive(Copy, Clone, Debug)]
pub(in super::super) struct BufGroupId(u16);

/// An `io_uring` buffer group's information.
///
#[derive(Copy, Clone, Debug)]
pub(in super::super) struct BufGroup {
    pub(super) id: BufGroupId,
}

impl BufGroup {
    /// Return the buffer group ID.
    ///
    pub(in super::super) const fn id(&self) -> u16 {
        self.id.0
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub(super) struct BufRingIndex(u16);

impl BufRingIndex {
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [super::BufPoolInner::fill]
    ///
    #[inline]
    pub(super) const unsafe fn from_pool_index(index: PoolIndex) -> Self {
        Self(index.into_inner())
    }
}

#[derive(Debug)]
pub(super) struct BufRing {
    group: BufGroup,
    mmap: UnsafeCell<TypedMmap<types::BufRingEntry>>,
}

/// # Safety
///
/// The buffer ring is thread-safe.
///
unsafe impl Send for BufRing {}

impl Ring for BufRing {
    type Size = u16;

    #[inline]
    fn len(&self) -> Self::Size {
        // SAFETY: Length is immutable
        unsafe { self.mmap.as_ref_unchecked().len() as _ }
    }

    #[inline]
    unsafe fn tail_ptr(&self) -> *mut Self::Size {
        // SAFETY: Valid mmap
        unsafe { types::BufRingEntry::tail(self.mmap.as_ref_unchecked().as_ptr()).cast_mut() }
    }
}

impl BufRing {
    pub(super) fn new(state: &mut State, submitter: &Submitter, capacity: u16) -> io::Result<Self> {
        // Validate buffers: 1 < len < { u16::MAX }
        if capacity <= 1 {
            let kind = io::ErrorKind::InvalidInput;
            let error = "The ring size should be greater than 1";
            return Err(io::Error::new(kind, error));
        }

        // Calculate the buffer capacity size: 2^x
        let capacity = capacity.next_power_of_two();

        // Create a new mmap
        let mmap = TypedMmap::new_rw(capacity as _)?;

        // Allocate a new buffer group ID
        let group = match state.buf_groups.try_generate() {
            Some(id) => BufGroup { id: BufGroupId(id) },
            None => {
                let kind = io::ErrorKind::InvalidInput;
                let error = "Buffers are full";
                return Err(io::Error::new(kind, error));
            }
        };

        // Register the buffer ring
        {
            let slice = mmap.as_slice();
            let ring_addr = slice.as_ptr() as _;
            let ring_entries = slice.len() as _;
            let bgid = group.id.0;
            let flag = 0;
            // SAFETY: Valid ring_entries
            unsafe { submitter.register_buf_ring_with_flags(ring_addr, ring_entries, bgid, flag)? }
        }

        // Fill the ring's offset with `0`
        // SAFETY: Fresh mmap
        unsafe {
            let ring_base = mmap.as_ptr();
            *types::BufRingEntry::tail(ring_base).cast_mut() = 0;
        }

        // Create a new ring
        Ok(Self {
            group,
            mmap: UnsafeCell::new(mmap),
        })
    }

    /// Reserve a tail slot.
    ///
    /// # Safety
    ///
    /// The reserved slot should be used.
    ///
    unsafe fn atomic_push_back(&self, mask: u16) -> BufRingIndex {
        if mask == 0 {
            let val = 0;
            BufRingIndex(val)
        } else {
            unsafe {
                let ptr = atomic::AtomicU16::from_ptr(self.tail_ptr());
                let val = ptr.fetch_add(1, atomic::Ordering::Release);
                BufRingIndex(val % mask)
            }
        }
    }

    /// Return the buffer group information.
    ///
    pub(super) const fn group(&self) -> BufGroup {
        self.group
    }

    /// Insert the buffer into the specific slot.
    ///
    /// # Safety
    ///
    /// - The bid should not be registered yet in the buffer ring.
    /// - The buffer's length should be in `(0, u32::MAX)`.
    /// - The indexed entry should be empty (unused; freed).
    /// - The ring should not be full.
    /// - The tail should be changed.
    ///
    pub(super) unsafe fn insert_unchecked(&self, index: BufRingIndex, entry: PoolEntry) {
        let PoolEntry {
            ptr,
            len,
            index: bid,
        } = entry;

        // SAFETY: Unused buffer entry => Writeable entry
        let entry = unsafe {
            let index = index.0 as usize;
            self.mmap.as_mut_unchecked().as_mut_slice()[index].assume_init_mut()
        };
        entry.set_addr(ptr as _);
        entry.set_bid(bid.into_inner());
        entry.set_len(len);
    }

    /// Insert the buffer to the last.
    ///
    /// # Safety
    ///
    /// - The bid should not be registered yet in the buffer ring.
    /// - The buffer's length should be in `(0, u32::MAX)`.
    /// - The ring should not be full.
    ///
    #[inline]
    pub(super) unsafe fn push_back(&self, entry: PoolEntry, mask: u16) -> BufRingIndex {
        // Reserve a tail slot
        // SAFETY: The allocated slot will be used.
        let index = unsafe { self.atomic_push_back(mask) };

        // SAFETY: The caller ensures that the buffer index is not used yet.
        unsafe { self.insert_unchecked(index, entry) };
        index
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    buf_groups: BTreeSeed<u16>,
}
