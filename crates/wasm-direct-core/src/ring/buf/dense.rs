extern crate alloc;

use alloc::vec::Vec;
use core::{fmt, mem};

use crate::{
    buf::{Buf, BufMut, Chunk, ChunkedBuf, ChunkedBufMut, ChunkedBufRef},
    primitive::{Primitive, ShortPrimitive, UnsignedPrimitive},
};

pub struct DenseBufChunk {
    ptr: *mut mem::MaybeUninit<u8>,
    len: usize,
}

impl fmt::Debug for DenseBufChunk {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DenseBufChunk")
            .field("ptr", &self.ptr)
            .field("len", &self.len)
            .finish()
    }
}

const impl Buf for DenseBufChunk {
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

const impl BufMut for DenseBufChunk {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.ptr
    }
}

impl Chunk for DenseBufChunk {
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

pub struct DenseBufPool<U>
where
    U: ShortPrimitive,
{
    ptr: *mut u8,
    indices: Vec<DenseBufChunk>,
    capacity: U,
    chunk_size: U,
}

impl<U> ChunkedBuf<U> for DenseBufPool<U>
where
    U: ShortPrimitive + UnsignedPrimitive,
{
    fn with_capacity(capacity: U, chunk_size: U) -> Self {
        let capacity_usize = capacity.to_usize();
        debug_assert!(capacity_usize >= 1);
        debug_assert!(capacity_usize.is_power_of_two());

        let chunk_usize = chunk_size.to_usize();
        debug_assert!(chunk_usize >= 1);
        debug_assert!(chunk_usize.is_power_of_two());
        debug_assert!(chunk_usize.try_to_isize().is_some());

        let ptr = {
            let size = capacity_usize.strict_mul(chunk_usize);
            let align = chunk_usize;

            debug_assert!(size >= align);
            debug_assert!(align.is_power_of_two());
            debug_assert!(align.try_to_isize().is_some());

            // SAFETY: size >= align && align.is_power_of_two()
            let layout = unsafe {
                alloc::alloc::Layout::from_size_align_unchecked(size, align)
            };

            // SAFETY: Valid layout
            unsafe { alloc::alloc::alloc(layout) }
        };

        let mut indices = Vec::with_capacity(capacity_usize);
        for index in 0..capacity_usize {
            // SAFETY: The capacity is validated on `len`
            let offset = unsafe { chunk_usize.unchecked_mul(index) };
            // SAFETY: Valid slice
            let ptr = unsafe { ptr.byte_add(offset).cast() };
            indices.push(DenseBufChunk {
                ptr,
                len: chunk_usize,
            })
        }

        Self {
            ptr,
            indices,
            capacity,
            chunk_size,
        }
    }
}

impl<U> ChunkedBufRef<U> for DenseBufPool<U>
where
    U: ShortPrimitive,
{
    type Chunk = DenseBufChunk;

    #[inline]
    fn capacity(&self) -> U {
        self.capacity
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        &self.indices[index.to_usize()]
    }
}

impl<U> ChunkedBufMut<U> for DenseBufPool<U>
where
    U: ShortPrimitive,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        &mut self.indices[index.to_usize()]
    }
}

impl<U> Drop for DenseBufPool<U>
where
    U: ShortPrimitive,
{
    fn drop(&mut self) {
        let &mut Self {
            ptr,
            indices: _,
            capacity,
            chunk_size,
        } = self;

        let capacity_usize = capacity.to_usize();
        debug_assert!(capacity_usize >= 1);
        debug_assert!(capacity_usize.is_power_of_two());

        let chunk_usize = chunk_size.to_usize();
        debug_assert!(chunk_usize >= 1);
        debug_assert!(chunk_usize.is_power_of_two());
        debug_assert!(chunk_usize.try_to_isize().is_some());

        let size = capacity_usize.strict_mul(chunk_usize);
        let align = chunk_usize;

        debug_assert!(size >= align);
        debug_assert!(align.is_power_of_two());
        debug_assert!(align.try_to_isize().is_some());

        // SAFETY: size >= align && align.is_power_of_two()
        let layout = unsafe {
            alloc::alloc::Layout::from_size_align_unchecked(size, align)
        };

        // SAFETY: Valid layout
        unsafe { alloc::alloc::dealloc(ptr, layout) }
    }
}

#[cfg(test)]
mod tests {
    use core::task::Poll;

    use crate::ring::{CompletionQueueRef, CompletionQueueRxExt};

    use super::*;

    #[test]
    fn test_dense_buf_pool() {
        // Create a new buffer ring
        let capacity = 4;
        let chunk_size = 8;
        let mut ring =
            super::super::BufRing::<DenseBufPool<_>, usize>::with_capacity(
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

        // Client RX
        for index in 0..(capacity - 1) {
            let cqe = match ring.cq_next().try_poll() {
                Poll::Pending => panic!("Ring must not be empty"),
                Poll::Ready(entry) => entry,
            };
            assert_eq!(cqe.index, index);
            assert_eq!(ring.head(), index + 1);
        }

        if ring.cq_next().try_poll().is_ready() {
            panic!("Ring must be empty")
        }
        assert_eq!(ring.head(), capacity - 1);
    }
}
