#[cfg(feature = "alloc")]
mod dense;
#[cfg(feature = "alloc")]
mod sparse;

use core::{cell::UnsafeCell, pin::Pin};

use crate::{
    buf::{ChunkedBuf, ChunkedBufMut, ChunkedBufRef},
    primitive::{Primitive, ShortPrimitive, UnsignedPrimitive},
};

#[cfg(feature = "alloc")]
pub use self::{
    dense::{DenseBufChunk, DenseBufPool},
    sparse::{SparseBufChunk, SparseBufPool},
};

/// A buffered ring.
///
/// It can be used in both the upper ring and lower ring.
#[derive(Debug)]
pub struct BufRing<B, U> {
    head: UnsafeCell<U>,
    tail: UnsafeCell<U>,
    pool: B,
}

const impl<B, U> ChunkedBufRef<U> for BufRing<B, U>
where
    B: [const] ChunkedBufRef<U>,
{
    type Chunk = B::Chunk;

    #[inline]
    fn capacity(&self) -> U {
        self.pool.capacity()
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        unsafe { self.pool.chunk_ref(index) }
    }
}

const impl<B, U> ChunkedBufMut<U> for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        unsafe { self.pool.chunk_mut(index) }
    }
}

const impl<B, U> ChunkedBuf<U> for BufRing<B, U>
where
    B: [const] ChunkedBuf<U>,
    U: [const] ShortPrimitive + [const] UnsignedPrimitive,
{
    fn with_capacity(capacity: U, chunk_size: U) -> Self {
        let capacity = Ord::max(capacity, U::ONE).next_power_of_two();
        let capacity_usize = capacity.to_usize();
        debug_assert!(capacity_usize >= 1);
        debug_assert!(capacity_usize.is_power_of_two());

        let chunk_size = Ord::min(
            Ord::max(chunk_size, U::ONE).next_power_of_two(),
            U::MAX_POWER_OF_TWO_SIGNED,
        );
        let chunk_usize = chunk_size.to_usize();
        debug_assert!(chunk_usize >= 1);
        debug_assert!(chunk_usize.is_power_of_two());
        debug_assert!(chunk_usize.try_to_isize().is_some());

        let pool = B::with_capacity(capacity, chunk_size);

        Self {
            head: UnsafeCell::new(Primitive::ZERO),
            // SAFETY: The capacity should be equal or larger than `1`
            tail: UnsafeCell::new(unsafe { capacity.unchecked_sub(U::ONE) }),
            pool,
        }
    }
}

const unsafe impl<B, U> super::SubmissionQueueRef for BufRing<B, U>
where
    B: [const] ChunkedBufRef<U>,
    U: [const] ShortPrimitive,
{
    type SQTail = U;

    #[inline]
    fn capacity_tail(&self) -> Self::SQTail {
        self.capacity()
    }

    #[inline]
    fn tail_raw(&self) -> &UnsafeCell<Self::SQTail> {
        &self.tail
    }
}

const unsafe impl<B, U> super::SubmissionQueueTxRef for BufRing<B, U>
where
    B: [const] ChunkedBufRef<U>,
    U: [const] ShortPrimitive,
{
}

const unsafe impl<B, U> super::SubmissionQueue for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
    type SQBuf = B;

    #[inline]
    fn sq_buf(&self) -> &Self::SQBuf {
        &self.pool
    }

    #[inline]
    fn sq_buf_mut(&mut self) -> &mut Self::SQBuf {
        &mut self.pool
    }
}

const unsafe impl<B, U> super::SubmissionQueueTx for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
}

const unsafe impl<B, U> super::CompletionQueueRef for BufRing<B, U>
where
    B: [const] ChunkedBufRef<U>,
    U: [const] ShortPrimitive,
{
    type CQHead = U;

    #[inline]
    fn capacity_head(&self) -> Self::CQHead {
        self.capacity()
    }

    #[inline]
    fn head_raw(&self) -> &UnsafeCell<Self::CQHead> {
        &self.head
    }
}

const unsafe impl<B, U> super::CompletionQueueRxRef for BufRing<B, U>
where
    B: [const] ChunkedBufRef<U>,
    U: [const] ShortPrimitive,
{
}

const unsafe impl<B, U> super::CompletionQueue for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
    type CQBuf = B;

    #[inline]
    fn cq_buf(&self) -> &Self::CQBuf {
        &self.pool
    }

    #[inline]
    fn cq_buf_mut(&mut self) -> &mut Self::CQBuf {
        &mut self.pool
    }
}

const unsafe impl<B, U> super::CompletionQueueRx for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
    #[inline]
    fn cq_ready(
        &self,
        head: Self::CQHead,
        _: Pin<&crate::ring::CQEntry<Self>>,
    ) -> bool {
        head != super::SubmissionQueueRef::tail(self)
    }
}

const unsafe impl<B, U> super::LowerRing for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
    type Upper = Self;

    #[inline]
    fn upper(&mut self) -> &mut Self::Upper {
        self
    }
}

const unsafe impl<B, U> super::UpperRing for BufRing<B, U>
where
    B: [const] ChunkedBufMut<U>,
    U: [const] ShortPrimitive,
{
    #[inline]
    fn capacity(&self) -> Self::SQTail {
        <Self as ChunkedBufRef<U>>::capacity(self)
    }
}
