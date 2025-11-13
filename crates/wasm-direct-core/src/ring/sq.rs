use core::cell::UnsafeCell;

use crate::{
    buf::{Chunk, ChunkedBufMut, ChunkedBufRef},
    primitive::Primitive,
};

/// Submission queue entry type.
pub type SQEntry<B> = <<B as SubmissionQueue>::SQBuf as ChunkedBufRef<
    <B as SubmissionQueueRef>::SQTail,
>>::Chunk;

/// Submission queue entry value type.
pub type SQValue<B> = <SQEntry<B> as Chunk>::Value;

/// Submission queue reference trait.
///
/// # Safety
///
/// - The `tail` pointer should be valid.
pub const unsafe trait SubmissionQueueRef {
    /// Submission queue tail index type.
    type SQTail: [const] Primitive;

    /// Returns the capacity of the submission queue.
    fn capacity_tail(&self) -> Self::SQTail;

    /// Returns the mask of `tail`.
    #[inline]
    #[must_use]
    fn mask_tail(&self) -> Self::SQTail {
        self.capacity_tail().saturating_sub(Self::SQTail::ONE)
    }

    /// Returns the index of `tail`.
    #[inline]
    #[must_use]
    fn tail(&self) -> Self::SQTail {
        *self.tail_ref() & self.mask_tail()
    }

    /// Returns the mutable reference of the `tail` pointer.
    #[inline]
    #[must_use]
    fn tail_mut(&mut self) -> &mut Self::SQTail {
        // SAFETY: Mutable reference
        unsafe { self.tail_raw().as_mut_unchecked() }
    }

    /// Returns the raw mutable pointer of the `tail`.
    #[inline]
    #[must_use]
    fn tail_mut_ptr(&mut self) -> *mut Self::SQTail {
        self.tail_mut()
    }

    /// Returns the raw pointer of the `tail`.
    #[inline]
    #[must_use]
    fn tail_ptr(&self) -> *const Self::SQTail {
        self.tail_ref()
    }

    /// Returns the raw reference of the `tail` pointer.
    #[must_use]
    fn tail_raw(&self) -> &UnsafeCell<Self::SQTail>;

    /// Returns the reference of the `tail` pointer.
    #[inline]
    #[must_use]
    fn tail_ref(&self) -> &Self::SQTail {
        // SAFETY: Immutable reference
        unsafe { self.tail_raw().as_ref_unchecked() }
    }
}

const unsafe impl<T> SubmissionQueueRef for &'_ mut T
where
    T: [const] SubmissionQueueRef,
{
    type SQTail = T::SQTail;

    #[inline]
    fn capacity_tail(&self) -> Self::SQTail {
        (**self).capacity_tail()
    }

    #[inline]
    fn mask_tail(&self) -> Self::SQTail {
        (**self).mask_tail()
    }

    #[inline]
    fn tail(&self) -> Self::SQTail {
        (**self).tail()
    }

    #[inline]
    fn tail_mut(&mut self) -> &mut Self::SQTail {
        (**self).tail_mut()
    }

    #[inline]
    fn tail_mut_ptr(&mut self) -> *mut Self::SQTail {
        (**self).tail_mut_ptr()
    }

    #[inline]
    fn tail_ptr(&self) -> *const Self::SQTail {
        (**self).tail_ptr()
    }

    #[inline]
    fn tail_raw(&self) -> &UnsafeCell<Self::SQTail> {
        (**self).tail_raw()
    }

    #[inline]
    fn tail_ref(&self) -> &Self::SQTail {
        (**self).tail_ref()
    }
}

/// Submission queue client reference trait.
///
/// # Safety
///
/// - The [SubmissionQueueRef] trait should be valid.
pub const unsafe trait SubmissionQueueTxRef
where
    Self: [const] SubmissionQueueRef,
{
    /// Appends the index of `tail`.
    /// Returns the last submission queue entry's `tail`.
    ///
    /// # Safety
    ///
    /// - The queue should not be full.
    /// - The `count` and should be valid.
    #[inline]
    unsafe fn advance_tail(&mut self, count: Self::SQTail) -> Self::SQTail {
        let ptr = self.tail_mut();
        let last = *ptr;
        let next = <Self::SQTail as Primitive>::wrapping_add(last, count);
        *ptr = next;
        last & self.mask_tail()
    }
}

const unsafe impl<T> SubmissionQueueTxRef for &'_ mut T
where
    T: [const] SubmissionQueueTxRef,
{
    #[inline]
    unsafe fn advance_tail(&mut self, count: Self::SQTail) -> Self::SQTail {
        unsafe { (**self).advance_tail(count) }
    }
}

/// Submission queue trait.
///
/// # Safety
///
/// - The submission queue buffer should be valid.
pub const unsafe trait SubmissionQueue
where
    Self: [const] SubmissionQueueRef,
{
    /// Submission queue buffer type.
    type SQBuf: [const] ChunkedBufMut<Self::SQTail>;

    /// Returns a reference to an uninitialized submission queue buffer.
    fn sq_buf(&self) -> &Self::SQBuf;

    /// Returns a mutable reference to an uninitialized submission queue buffer.
    fn sq_buf_mut(&mut self) -> &mut Self::SQBuf;
}

const unsafe impl<T> SubmissionQueue for &'_ mut T
where
    T: [const] SubmissionQueue,
{
    type SQBuf = T::SQBuf;

    #[inline]
    fn sq_buf(&self) -> &Self::SQBuf {
        (**self).sq_buf()
    }

    #[inline]
    fn sq_buf_mut(&mut self) -> &mut Self::SQBuf {
        (**self).sq_buf_mut()
    }
}

/// Submission queue client trait.
///
/// # Safety
///
/// - The [SubmissionQueue] trait should be valid.
/// - The [SubmissionQueueTxRef] trait should be valid.
pub const unsafe trait SubmissionQueueTx
where
    Self: [const] SubmissionQueue + [const] SubmissionQueueTxRef,
{
    /// Prepares a submission queue entry to be enqueued.
    #[inline]
    fn sq_prepare(&mut self, entry: SQValue<Self>) -> SQValue<Self>
    where
        SQValue<Self>: Sized,
    {
        entry
    }

    /// Submits some submission entries and notify to the lower ring.
    ///
    /// # Safety
    ///
    /// The queue may not be empty.
    #[inline]
    unsafe fn sq_sync(&mut self) {}
}

const unsafe impl<T> SubmissionQueueTx for &'_ mut T
where
    T: [const] SubmissionQueueTx,
{
    #[inline]
    fn sq_prepare(&mut self, entry: SQValue<Self>) -> SQValue<Self>
    where
        SQValue<Self>: Sized,
    {
        (**self).sq_prepare(entry)
    }

    #[inline]
    unsafe fn sq_sync(&mut self) {
        unsafe { (**self).sq_sync() }
    }
}

/// Auto-derived trait of completion queue client.
pub const trait SubmissionQueueTxExt
where
    Self: [const] SubmissionQueueTx,
{
    /// Enqueues a submission queue entry
    /// without checking the submission queue's `head`.
    /// Returns the last submission queue entry's `tail`.
    ///
    /// # Safety
    ///
    /// The queue should not be full.
    #[inline]
    unsafe fn sq_push(&mut self, entry: SQValue<Self>) -> Self::SQTail
    where
        SQValue<Self>: Sized,
    {
        let tail = self.tail();
        unsafe {
            self.sq_buf_mut().chunk_mut(tail).write(entry);
            self.advance_tail(Self::SQTail::ONE)
        }
    }
}

const impl<T> SubmissionQueueTxExt for T where
    T: [const] SubmissionQueueTx + ?Sized
{
}
