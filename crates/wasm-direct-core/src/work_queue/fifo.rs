extern crate alloc;

use alloc::collections::VecDeque;
use core::{fmt, marker::PhantomData, pin::Pin};

use pin_project::pin_project;

use crate::{error::bail, primitive::Primitive, result::Result};

/// A single-threaded `First-In-First-Out (FIFO)` work queue.
#[derive(Default)]
#[pin_project]
pub struct FIFOWorkQueue<T, U> {
    capacity: PhantomData<U>,
    queue: VecDeque<T>,
}

impl<T, U> FIFOWorkQueue<T, U>
where
    U: Primitive,
{
    /// Creates a new [`FIFOWorkQueue`] with given capacity.
    #[inline]
    pub fn with_capacity(capacity: U) -> Self {
        Self {
            capacity: PhantomData,
            queue: VecDeque::with_capacity(capacity.to_usize_or_max()),
        }
    }

    /// Attempts to create a queue with the requested capacity.
    #[inline]
    pub fn try_with_capacity(capacity: U) -> Result<Self> {
        let mut queue = VecDeque::new();
        if queue.try_reserve_exact(capacity.to_usize_or_max()).is_err() {
            bail!(OutOfMemory, "cannot allocate FIFO work queue")
        }
        Ok(Self {
            capacity: PhantomData,
            queue,
        })
    }
}

impl<T, U> fmt::Debug for FIFOWorkQueue<T, U>
where
    T: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.queue.fmt(f)
    }
}

impl<T, U> super::WorkQueue<T, U> for FIFOWorkQueue<T, U>
where
    T: super::WorkQueueEntry<U>,
    U: Primitive,
{
    #[inline]
    fn capacity(&self) -> U {
        U::MAX
    }

    #[inline]
    fn dequeue(self: Pin<&mut Self>) -> Option<T> {
        self.project().queue.pop_front()
    }

    #[inline]
    unsafe fn enqueue_unchecked(self: Pin<&mut Self>, entry: T) {
        self.project().queue.push_back(entry)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.len() == U::MAX
    }

    #[inline]
    fn len(&self) -> U {
        // SAFETY: valid size
        unsafe { U::from_usize_unchecked(self.queue.len()) }
    }
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;

    use super::FIFOWorkQueue;

    #[test]
    fn huge_capacity_is_a_typed_error() {
        let error =
            FIFOWorkQueue::<usize, usize>::try_with_capacity(usize::MAX)
                .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::OutOfMemory);
    }
}
