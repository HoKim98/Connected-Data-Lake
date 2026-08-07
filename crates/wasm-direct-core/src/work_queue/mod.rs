#[cfg(feature = "alloc")]
mod fifo;
#[cfg(feature = "alloc")]
pub use self::fifo::FIFOWorkQueue;

mod guest;
pub use self::guest::GuestWorkQueue;

#[cfg(feature = "alloc")]
mod local;
#[cfg(all(feature = "alloc", feature = "epipe"))]
pub(crate) use self::local::local_work_table_bytes;
#[cfg(feature = "alloc")]
pub use self::local::{LocalWorkQueue, LocalWorkTable, LocalWorkTableContext};

use core::pin::Pin;

use crate::primitive::Primitive;

/// A generic work queue entry.
pub const trait WorkQueueEntry<U> {
    /// Returns a corresponding work identifier.
    #[must_use]
    fn work_id(&self) -> U;
}

const impl<T> WorkQueueEntry<T> for T
where
    T: Copy,
{
    #[inline]
    fn work_id(&self) -> T {
        *self
    }
}

/// A generic work queue without wakers.
pub const trait WorkQueue<T, U>
where
    U: [const] Primitive,
{
    /// Returns the capacity of the work queue.
    #[must_use]
    fn capacity(&self) -> U;

    /// Dequeues a work entry if ready.
    #[must_use]
    fn dequeue(self: Pin<&mut Self>) -> Option<T>;

    /// Enqueues a work entry if not full.
    #[must_use]
    fn enqueue(self: Pin<&mut Self>, entry: T) -> Option<T> {
        // do nothing if the queue is full
        if self.is_full() {
            return Some(entry);
        }

        // SAFETY: the queue is not full
        unsafe { self.enqueue_unchecked(entry) };
        None
    }

    /// Enqueues a work entry without validating the size.
    ///
    /// # Safety
    ///
    /// The queue must not be full.
    unsafe fn enqueue_unchecked(self: Pin<&mut Self>, entry: T);

    /// Returns `true` if the work queue is empty.
    #[inline]
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == U::ZERO
    }

    /// Returns `true` if the work queue is full.
    #[inline]
    #[must_use]
    fn is_full(&self) -> bool {
        self.capacity() == self.len()
    }

    /// Returns the size of the work queue.
    #[must_use]
    fn len(&self) -> U;
}

/// A generic work table.
pub const trait WorkTable<T, U>
where
    U: [const] Primitive,
{
    type Context<'a>: WorkQueue<T, U>
    where
        Self: 'a;

    /// Returns the capacity of the work queue.
    #[must_use]
    fn capacity(&self) -> U;

    /// Dequeues a work entry if ready.
    #[must_use]
    fn dequeue(self: Pin<&mut Self>) -> Option<T>;

    /// Enters to the inner context.
    #[must_use]
    fn enter<'a>(self: Pin<&'a mut Self>) -> Self::Context<'a>;

    /// Returns `true` if the work queue is empty.
    #[inline]
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == U::ZERO
    }

    /// Returns `true` if the work queue is full.
    #[inline]
    #[must_use]
    fn is_full(&self) -> bool {
        self.capacity() == self.len()
    }

    /// Returns the size of the work queue.
    #[must_use]
    fn len(&self) -> U;
}
