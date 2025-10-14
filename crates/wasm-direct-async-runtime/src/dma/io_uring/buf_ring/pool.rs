use std::{cell::UnsafeCell, slice};

use io_uring::cqueue;

use crate::{
    buf::{Buf, BufIter, BufIterMut, BufMut},
    seed::{BTreeSeed, PartialSeed, Seed, UniqueSeed},
};

#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub(in super::super) struct PoolIndex(u16);

impl PoolIndex {
    /// Get a selected buffer index from a [cqueue::Entry].
    ///
    /// # Safety
    ///
    /// The entry should contain a buffer.
    ///
    #[inline]
    pub(super) unsafe fn from_cq(entry: &cqueue::Entry) -> Self {
        // SAFETY: The caller should take care of the safety.
        unsafe { Self(cqueue::buffer_select(entry.flags()).unwrap_unchecked()) }
    }

    /// Return the inner value.
    ///
    #[inline]
    pub(in super::super) const fn into_inner(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Default)]
#[repr(transparent)]
pub(super) struct PoolSeed(BTreeSeed<u16>);

impl PartialSeed<PoolIndex> for PoolSeed {
    #[inline]
    fn try_generate(&mut self) -> Option<PoolIndex> {
        self.0.try_generate().map(PoolIndex)
    }
}

impl Seed<PoolIndex> for PoolSeed {
    #[inline]
    fn generate(&mut self) -> PoolIndex {
        self.try_generate().expect("Buffer pool overflow")
    }
}

impl UniqueSeed<PoolIndex> for PoolSeed {
    #[inline]
    fn free(&mut self, value: PoolIndex) {
        self.0.free(value.0)
    }
}

#[derive(Copy, Clone, Debug)]
#[must_use]
pub(in super::super) struct PoolEntry {
    pub(in super::super) ptr: *mut u8,
    pub(in super::super) len: u32,
    pub(in super::super) index: PoolIndex,
}

pub(in super::super) trait Pool {
    /// Return the maximum size of a buffer chunk.
    ///
    fn chunk_size(&self) -> u32;

    /// Return the buffer pointer with given `index`.
    ///
    /// # Safety
    ///
    /// - The buffer's length should be in `(0, u32::MAX)`.
    /// - The indexed entry should be empty (unused; freed).
    ///
    unsafe fn get(&self, index: PoolIndex) -> *mut u8;

    /// Return the number of buffers.
    ///
    fn len(&self) -> u16;
}

#[allow(dead_code, reason = "To be used by: Buffered I/O")]
pub(super) trait PoolExt
where
    Self: Pool,
{
    /// Return the available buffer ID map.
    ///
    fn mask(&self) -> u16 {
        self.len().wrapping_sub(1)
    }
}

impl<T> PoolExt for T where Self: Pool {}

pub(super) trait PoolMut {
    /// Allocate a new buffer.
    ///
    /// # Safety
    ///
    /// - The buffer's length should be in `(0, u32::MAX)`.
    /// - The buffer pool should not be full.
    ///
    unsafe fn alloc(&self, len: u32) -> PoolEntry;

    /// Deallocate a buffer.
    ///
    /// # Safety
    ///
    /// - The buffer should be valid.
    /// - The buffer pool should not be empty.
    ///
    #[allow(dead_code, reason = "To be used by: Buffered I/O")]
    unsafe fn free(&self, entry: PoolEntry);
}

/// A contiguous buffer pool.
///
#[derive(Debug)]
pub(in super::super) struct DensePool<B = Box<[u8]>> {
    pub(super) chunk_size: u32,
    pub(super) entries: UnsafeCell<B>,
    pub(super) len: u16,
}

impl<'a, B> BufIter<'a> for DensePool<B>
where
    B: Buf + 'a,
{
    type Item = [u8];
    type Iter = slice::ChunksExact<'a, u8>;

    fn iter(&'a self) -> Self::Iter {
        let chunk_size = self.chunk_size as _;

        // SAFETY: The caller should take care of the safety.
        let entries = unsafe { self.entries.as_ref_unchecked() };
        entries.as_slice().chunks_exact(chunk_size)
    }
}

impl<'a, B> BufIterMut<'a> for DensePool<B>
where
    B: BufMut + 'a,
{
    type IterMut = slice::ChunksExactMut<'a, u8>;

    fn iter_mut(&'a mut self) -> Self::IterMut {
        let chunk_size = self.chunk_size as _;

        // SAFETY: The caller should take care of the safety.
        let entries = unsafe { self.entries.as_mut_unchecked() };
        entries.as_mut_slice().chunks_exact_mut(chunk_size)
    }
}

impl<B> Pool for DensePool<B>
where
    B: BufMut,
{
    /// Return the maximum size of a buffer chunk.
    ///
    #[inline]
    fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    unsafe fn get(&self, index: PoolIndex) -> *mut u8 {
        let chunk_size = self.chunk_size as _;
        let index = index.0 as usize;

        // SAFETY: The caller should take care of the safety.
        let entries = unsafe { self.entries.as_mut_unchecked() };

        // SAFETY: The ring has dropped the ownership of this buffer.
        let entry = unsafe {
            entries
                .as_mut_slice()
                .chunks_exact_mut(chunk_size)
                .nth(index)
                .unwrap_unchecked()
        };
        entry.as_mut_ptr()
    }

    #[inline]
    fn len(&self) -> u16 {
        self.len
    }
}

impl DensePool {
    pub(super) fn new(chunk_size: u32, len: u16) -> Self {
        // Validate the chunk_size
        debug_assert_ne!(chunk_size, 0, "The chunk size should be positive");

        // Validate the length: 2^x
        let len = len.next_power_of_two();

        let capacity = (chunk_size as usize) * (len as usize);
        // SAFETY: The data cannot be accessed before allocating.
        let entries = unsafe { Box::new_uninit_slice(capacity).assume_init() };
        Self {
            chunk_size,
            entries: UnsafeCell::new(entries),
            len,
        }
    }
}

/// A sparse buffer pool.
///
#[allow(dead_code, reason = "To be used by: Buffered I/O")]
#[derive(Debug)]
pub(in super::super) struct SparsePool<B = Box<[u8]>> {
    chunk_size: u32,
    pub(super) entries: UnsafeCell<Box<[B]>>,
}

impl<B> Pool for SparsePool<B>
where
    B: BufMut,
{
    /// Return the maximum size of a buffer chunk.
    ///
    #[inline]
    fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    unsafe fn get(&self, index: PoolIndex) -> *mut u8 {
        let index = index.0 as usize;

        // SAFETY: The caller should take care of the safety.
        let entries = unsafe { self.entries.as_mut_unchecked() };

        // SAFETY: The ring has dropped the ownership of this buffer.
        let entry = unsafe { entries.get_unchecked_mut(index).as_mut_slice() };
        entry.as_mut_ptr()
    }

    #[inline]
    fn len(&self) -> u16 {
        // SAFETY: The length is immutable.
        unsafe { self.entries.as_ref_unchecked().len() as _ }
    }
}
