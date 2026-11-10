mod guest;

use crate::{primitive::Primitive, ring::SQValue};

pub use self::guest::{GuestRing, RawGuestRing};

/// Upper ring trait.
///
/// # Safety
///
/// - The [super::SubmissionQueueTx] trait should be valid.
/// - The [super::CompletionQueueRx] trait should be valid.
/// - The capacity of submission queue should be equal or less than the
///   completion queue's one.
pub const unsafe trait UpperRing
where
    Self: [const] super::SubmissionQueueTx
        + [const] super::CompletionQueueRx<CQHead = Self::SQTail>,
{
    /// Returns the capacity of the ring.
    #[inline]
    fn capacity(&self) -> Self::SQTail {
        self.capacity_tail()
    }

    /// Returns `true` if the ring is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.head() == self.tail()
    }

    /// Returns `true` if the ring is full.
    #[inline]
    fn is_full(&self) -> bool {
        self.head() == self.tail().wrapping_add(Self::SQTail::ONE) & self.mask()
    }

    /// Returns the number of entries.
    #[inline]
    fn len(&self) -> Self::SQTail {
        let head = self.head();
        let tail = self.tail();
        if head <= tail {
            tail - head
        } else {
            self.capacity() - (tail - head)
        }
    }

    /// Returns the mask of the ring.
    #[inline]
    fn mask(&self) -> Self::SQTail {
        self.mask_tail()
    }
}

const unsafe impl<T> UpperRing for &'_ mut T
where
    T: [const] UpperRing,
{
    #[inline]
    fn capacity(&self) -> Self::SQTail {
        (**self).capacity()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        (**self).is_empty()
    }

    #[inline]
    fn is_full(&self) -> bool {
        (**self).is_full()
    }
}

/// Auto-derived trait of upper ring client.
pub const trait UpperRingExt
where
    Self: [const] UpperRing,
{
    /// Enqueues the submission queue entry and wait for a completion queue
    /// entry. Returns the original submission queue entry if the ring is
    /// full.
    #[inline]
    fn push_and_submit_and_wait_one(
        &mut self,
        entry: SQValue<Self>,
    ) -> Result<super::CompletionQueueRxNext<'_, Self>, SQValue<Self>>
    where
        SQValue<Self>: Sized,
    {
        // Do nothing if the ring is full.
        if self.is_full() {
            return Err(entry);
        }

        // SAFETY: The submission queue is not full.
        unsafe { super::SubmissionQueueTxExt::sq_push(self, entry) };

        // SAFETY: The submission queue is not empty.
        unsafe { self.sq_sync() };

        // Wait for a completion queue entry
        Ok(super::CompletionQueueRxExt::cq_next(self))
    }
}

const impl<T> UpperRingExt for T where T: [const] UpperRing {}
