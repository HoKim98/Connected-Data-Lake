use core::{
    cell::UnsafeCell,
    pin::Pin,
    task::{Context, Poll},
};

use futures::Stream;

use crate::{
    buf::{Chunk, ChunkedBufMut, ChunkedBufRef},
    primitive::Primitive,
};

/// Completion queue entry type.
pub type CQEntry<B> = <<B as CompletionQueue>::CQBuf as ChunkedBufRef<
    <B as CompletionQueueRef>::CQHead,
>>::Chunk;

/// Completion queue entry value type.
pub type CQValue<B> = <CQEntry<B> as Chunk>::Value;

/// Completion queue reference trait.
///
/// # Safety
///
/// - The `head` pointer should be valid.
pub const unsafe trait CompletionQueueRef {
    /// Completion queue head index type.
    type CQHead: [const] Primitive;

    /// Returns the capacity of the completion queue.
    fn capacity_head(&self) -> Self::CQHead;

    /// Returns the index of `head`.
    #[inline]
    #[must_use]
    fn head(&self) -> Self::CQHead {
        *self.head_ref() & self.mask_head()
    }

    /// Returns the mutable reference of the `head` pointer.
    #[inline]
    #[must_use]
    fn head_mut(&mut self) -> &mut Self::CQHead {
        // SAFETY: Mutable reference
        unsafe { self.head_raw().as_mut_unchecked() }
    }

    /// Returns the raw mutable pointer of the `head`.
    #[inline]
    #[must_use]
    fn head_mut_ptr(&mut self) -> *mut Self::CQHead {
        self.head_mut()
    }

    /// Returns the raw mutable pointer of the `head`.
    #[inline]
    #[must_use]
    fn head_ptr(&self) -> *const Self::CQHead {
        self.head_ref()
    }

    /// Returns the raw reference of the `head` pointer.
    #[must_use]
    fn head_raw(&self) -> &UnsafeCell<Self::CQHead>;

    /// Returns the reference of the `head` pointer.
    #[inline]
    #[must_use]
    fn head_ref(&self) -> &Self::CQHead {
        // SAFETY: Immutable reference
        unsafe { self.head_raw().as_ref_unchecked() }
    }

    /// Returns the mask of `head`.
    #[inline]
    #[must_use]
    fn mask_head(&self) -> Self::CQHead {
        self.capacity_head().saturating_sub(Self::CQHead::ONE)
    }
}

const unsafe impl<T> CompletionQueueRef for &'_ mut T
where
    T: [const] CompletionQueueRef,
{
    type CQHead = T::CQHead;

    #[inline]
    fn capacity_head(&self) -> Self::CQHead {
        (**self).capacity_head()
    }

    #[inline]
    fn head(&self) -> Self::CQHead {
        (**self).head()
    }

    #[inline]
    fn head_mut(&mut self) -> &mut Self::CQHead {
        (**self).head_mut()
    }

    #[inline]
    fn head_mut_ptr(&mut self) -> *mut Self::CQHead {
        (**self).head_mut_ptr()
    }

    #[inline]
    fn head_ptr(&self) -> *const Self::CQHead {
        (**self).head_ptr()
    }

    #[inline]
    fn head_raw(&self) -> &UnsafeCell<Self::CQHead> {
        (**self).head_raw()
    }

    #[inline]
    fn head_ref(&self) -> &Self::CQHead {
        (**self).head_ref()
    }

    #[inline]
    fn mask_head(&self) -> Self::CQHead {
        (**self).mask_head()
    }
}

/// Completion queue client reference trait.
///
/// # Safety
///
/// - The [CompletionQueueRef] trait should be valid.
pub const unsafe trait CompletionQueueRxRef
where
    Self: [const] CompletionQueueRef,
{
    /// Appends the index of `head`.
    /// Returns the last completion queue entry's `head`.
    ///
    /// # Safety
    ///
    /// - The queue should not be empty.
    /// - The `count` should be valid.
    #[inline]
    unsafe fn advance_head(&mut self, count: Self::CQHead) -> Self::CQHead {
        let ptr = self.head_mut();
        let last = *ptr;
        let next = <Self::CQHead as Primitive>::wrapping_add(last, count);
        *ptr = next;
        last & self.mask_head()
    }
}

const unsafe impl<T> CompletionQueueRxRef for &'_ mut T
where
    T: [const] CompletionQueueRxRef,
{
    #[inline]
    unsafe fn advance_head(&mut self, count: Self::CQHead) -> Self::CQHead {
        unsafe { (**self).advance_head(count) }
    }
}

/// Completion queue trait.
///
/// # Safety
///
/// - The completion queue buffer should be valid.
pub const unsafe trait CompletionQueue
where
    Self: [const] CompletionQueueRef,
{
    /// Completion queue buffer type.
    type CQBuf: [const] ChunkedBufMut<Self::CQHead>;

    /// Returns a reference to an uninitialized completion queue buffer.
    fn cq_buf(&self) -> &Self::CQBuf;

    /// Returns a mutable reference to an uninitialized completion queue buffer.
    fn cq_buf_mut(&mut self) -> &mut Self::CQBuf;
}

const unsafe impl<T> CompletionQueue for &'_ mut T
where
    T: [const] CompletionQueue,
{
    type CQBuf = T::CQBuf;

    #[inline]
    fn cq_buf(&self) -> &Self::CQBuf {
        (**self).cq_buf()
    }

    #[inline]
    fn cq_buf_mut(&mut self) -> &mut Self::CQBuf {
        (**self).cq_buf_mut()
    }
}

/// Completion queue client trait.
///
/// # Safety
///
/// - The [CompletionQueue] trait should be valid.
/// - The [CompletionQueueRxRef] trait should be valid.
pub const unsafe trait CompletionQueueRx
where
    Self: [const] CompletionQueue + [const] CompletionQueueRxRef,
{
    /// Returns `true` if the completion queue entry is ready.
    #[inline]
    fn cq_ready(&self, head: Self::CQHead, entry: Pin<&CQEntry<Self>>) -> bool {
        let _ = (head, entry);
        true
    }

    /// Consumes some completion entries and notify to the lower ring.
    ///
    /// # Safety
    ///
    /// The queue should not be empty.
    #[inline]
    unsafe fn cq_sync(&mut self) {}
}

const unsafe impl<T> CompletionQueueRx for &'_ mut T
where
    T: [const] CompletionQueueRx,
{
    #[inline]
    fn cq_ready(&self, head: Self::CQHead, entry: Pin<&CQEntry<Self>>) -> bool {
        (**self).cq_ready(head, entry)
    }

    #[inline]
    unsafe fn cq_sync(&mut self) {
        unsafe { (**self).cq_sync() }
    }
}

/// Auto-derived trait of completion queue client.
pub const trait CompletionQueueRxExt
where
    Self: [const] CompletionQueueRx,
{
    /// Tries polling a next completion queue entry
    /// without checking the completion queue's `tail`.
    #[inline]
    fn cq_next(&mut self) -> CompletionQueueRxNext<'_, Self> {
        CompletionQueueRxNext {
            head: self.head(),
            queue: self,
        }
    }
}

const impl<T> CompletionQueueRxExt for T where
    T: [const] CompletionQueueRx + ?Sized
{
}

#[derive(Copy, Clone, Debug)]
#[must_use = "Please use the inner value"]
pub struct CompletionQueueEntry<K, V> {
    /// Completion queue's index.
    pub index: K,

    /// Completion queue's entry.
    pub value: V,
}

#[must_use = "Do nothing unless you `.await` or poll it"]
pub struct CompletionQueueRxNext<'a, Q>
where
    Q: CompletionQueueRef + ?Sized,
{
    head: Q::CQHead,
    queue: &'a mut Q,
}

impl<'a, Q> CompletionQueueRxNext<'a, Q>
where
    Q: CompletionQueueRef,
{
    /// Tries polling a next completion queue entry
    /// without checking the completion queue's `tail`.
    #[inline]
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<CompletionQueueEntry<Q::CQHead, Pin<&'a mut CQValue<Q>>>>
    where
        Q: CompletionQueueRx,
    {
        match self.try_poll() {
            Poll::Ready(entry) => Poll::Ready(entry),
            Poll::Pending => {
                // Busy-poll
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// Tries polling a next completion queue entry
    /// without checking the completion queue's `tail`.
    #[inline]
    pub const fn try_poll(
        &mut self,
    ) -> Poll<CompletionQueueEntry<Q::CQHead, Pin<&'a mut CQValue<Q>>>>
    where
        Q: [const] CompletionQueueRx,
    {
        let head = self.head;
        let buf = self.queue.cq_buf_mut();

        // SAFETY: The inner data must not be moved nor invalidated.
        // SAFETY: The completion queue's head must not be changed until it is
        // ready.
        unsafe {
            let pinned = super::erase_lifetime_ref(buf.chunk_mut(head));
            if self.queue.cq_ready(head, pinned) {
                // Update CQ head
                let index = self.queue.advance_head(Q::CQHead::ONE);
                self.queue.cq_sync();

                let value =
                    self.queue.cq_buf_mut().chunk_mut(head).assume_init_mut();
                Poll::Ready(CompletionQueueEntry {
                    index,
                    value: super::erase_lifetime_mut(value),
                })
            } else {
                Poll::Pending
            }
        }
    }
}

impl<'a, Q> Future for CompletionQueueRxNext<'a, Q>
where
    Q: CompletionQueueRx,
{
    type Output = CompletionQueueEntry<Q::CQHead, Pin<&'a mut CQValue<Q>>>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Self::poll(unsafe { self.get_unchecked_mut() }, cx)
    }
}

impl<'a, Q> Stream for CompletionQueueRxNext<'a, Q>
where
    Q: CompletionQueueRx,
{
    type Item = CompletionQueueEntry<Q::CQHead, Pin<&'a mut CQValue<Q>>>;

    #[inline]
    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = unsafe { self.get_unchecked_mut() };
        match Self::poll(&mut *this, cx) {
            Poll::Ready(entry) => {
                this.head = this.head.wrapping_add(Q::CQHead::ONE)
                    & this.queue.mask_head();
                Poll::Ready(Some(entry))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
