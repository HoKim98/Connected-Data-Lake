use core::{cell::UnsafeCell, fmt, pin::Pin, task::Poll};

use pin_project::pin_project;

use crate::{
    primitive::UnsignedPrimitive,
    ring::{
        CompletionQueueRxExt, GuestRing, RawGuestRing, SubmissionQueueTxExt,
        UpperRing,
    },
};

/// A single-threaded pinned guest work queue.
#[pin_project]
pub struct GuestWorkQueue<'a, T, U>(GuestRing<'a, T, U>);

impl<'a, T, U> GuestWorkQueue<'a, T, U> {
    /// Creates a new [`GuestWorkQueue`] with given `ring`.
    #[inline]
    pub const fn new(ring: GuestRing<'a, T, U>) -> Self {
        Self(ring)
    }

    /// Returns a raw ring pointer.
    #[inline]
    pub const fn as_guest(&self) -> *const UnsafeCell<RawGuestRing<T, U>> {
        self.0.as_raw()
    }
}

impl<T, U> fmt::Debug for GuestWorkQueue<'_, T, U>
where
    T: fmt::Debug,
    U: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'a, T, U> super::WorkQueue<T, U> for GuestWorkQueue<'a, T, U>
where
    T: Copy + super::WorkQueueEntry<U> + 'static,
    U: UnsignedPrimitive + 'static,
{
    #[inline]
    fn capacity(&self) -> U {
        self.0.capacity()
    }

    #[inline]
    fn dequeue(self: Pin<&mut Self>) -> Option<T> {
        // do nothing if there is no entry available
        let this = self.project();
        if this.0.is_empty() {
            return None;
        }

        // poll next
        match this.0.cq_next().try_poll() {
            Poll::Pending => None,
            Poll::Ready(entry) => {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("dequeue = {}", entry.value.work_id());
                Some(*entry.value)
            }
        }
    }

    #[inline]
    unsafe fn enqueue_unchecked(self: Pin<&mut Self>, entry: T) {
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("enqueue = {}", entry.work_id());

        // SAFETY: the queue is not full
        unsafe { self.project().0.sq_push(entry) };
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.0.is_full()
    }

    #[inline]
    fn len(&self) -> U {
        self.0.len()
    }
}
