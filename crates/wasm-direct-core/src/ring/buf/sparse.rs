extern crate alloc;

use alloc::vec::Vec;
use core::{fmt, mem};

use crate::{
    buf::{Buf, BufMut, Chunk, ChunkedBuf, ChunkedBufMut, ChunkedBufRef},
    primitive::{Primitive, ShortPrimitive, UnsignedPrimitive},
};

pub struct SparseBufChunk {
    ptr: *mut mem::MaybeUninit<u8>,
    len: usize,
}

impl fmt::Debug for SparseBufChunk {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparseBufChunk")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

const impl Buf for SparseBufChunk {
    type Item = mem::MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.ptr.cast_const()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

const impl BufMut for SparseBufChunk {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.ptr
    }
}

impl Chunk for SparseBufChunk {
    type Value = Self;

    #[inline]
    unsafe fn assume_init_mut(&mut self) -> &mut Self::Value {
        self
    }

    #[inline]
    fn write(&mut self, value: Self::Value) -> &mut Self::Value {
        *self = value;
        self
    }
}

impl Drop for SparseBufChunk {
    fn drop(&mut self) {
        let &mut Self { ptr, len } = self;

        let size = len.to_usize();
        let align = len.to_usize();

        debug_assert!(size >= align);
        debug_assert!(align.is_power_of_two());
        debug_assert!(align.try_to_isize().is_some());

        // SAFETY: size >= align && align.is_power_of_two()
        let layout = unsafe {
            alloc::alloc::Layout::from_size_align_unchecked(size, align)
        };

        // SAFETY: Valid layout
        unsafe { alloc::alloc::dealloc(ptr.cast(), layout) }
    }
}

pub struct SparseBufPool<U> {
    bufs: Vec<SparseBufChunk>,
    capacity: U,
}

impl<U> ChunkedBuf<U> for SparseBufPool<U>
where
    U: ShortPrimitive + UnsignedPrimitive,
{
    fn with_capacity(capacity: U, chunk_size: U) -> Self {
        let capacity = Ord::max(capacity, U::ONE).next_power_of_two();
        let capacity_usize = capacity.to_usize();
        debug_assert!(capacity_usize >= 1);

        let chunk_size = Ord::min(
            Ord::max(chunk_size, U::ONE).next_power_of_two(),
            U::MAX_POWER_OF_TWO_SIGNED,
        );
        let chunk_usize = chunk_size.to_usize();
        debug_assert!(chunk_usize >= 1);

        let mut bufs = Vec::with_capacity(capacity_usize);
        for _ in 0..capacity_usize {
            let size = chunk_usize;
            let align = chunk_usize;

            debug_assert!(size >= align);
            debug_assert!(align.is_power_of_two());
            debug_assert!(align.try_to_isize().is_some());

            // SAFETY: size >= align && align.is_power_of_two()
            let layout = unsafe {
                alloc::alloc::Layout::from_size_align_unchecked(size, align)
            };

            // SAFETY: Valid layout
            let ptr = unsafe { alloc::alloc::alloc(layout).cast() };
            bufs.push(SparseBufChunk { ptr, len: size })
        }

        Self { bufs, capacity }
    }
}

impl<U> ChunkedBufRef<U> for SparseBufPool<U>
where
    U: ShortPrimitive,
{
    type Chunk = SparseBufChunk;

    #[inline]
    fn capacity(&self) -> U {
        self.capacity
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        &self.bufs[index.to_usize()]
    }
}

impl<U> ChunkedBufMut<U> for SparseBufPool<U>
where
    U: ShortPrimitive,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        &mut self.bufs[index.to_usize()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sparse_buf_pool() {
        // Create a new buffer ring
        let capacity = 4;
        let chunk_size = 8;
        let mut ring =
            super::super::BufRing::<SparseBufPool<_>, usize>::with_capacity(
                capacity, chunk_size,
            );

        // Write
        {
            let data = b"12345678";
            assert_eq!(data.len(), chunk_size);

            unsafe {
                let chunk = ring.chunk_mut(0);
                chunk.as_mut_slice().write_copy_of_slice(data);
            }
            unsafe {
                let chunk = ring.chunk_ref(0);
                assert_eq!(chunk.as_slice().assume_init_ref(), data);
            }
        }
    }
}
