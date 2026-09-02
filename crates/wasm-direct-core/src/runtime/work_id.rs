use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use futures::future::FusedFuture;
use pin_project::pin_project;
use zerocopy::{Immutable, KnownLayout};

use crate::{primitive::Primitive, work_queue::WorkQueueEntry};

pub type RawWorkId = i32;

#[derive(Copy, Hash, KnownLayout, Immutable)]
#[derive_const(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct WorkId(pub(crate) RawWorkId);

impl fmt::Debug for WorkId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for WorkId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

const impl WorkQueueEntry<RawWorkId> for WorkId {
    #[inline]
    fn work_id(&self) -> RawWorkId {
        self.0
    }
}

impl WorkId {
    /// A null work ID.
    pub const NIL: Self = Self(RawWorkId::ZERO);

    /// Returns the current [`WorkId`].
    #[inline]
    pub fn current() -> Self {
        Self(super::abi::id())
    }

    /// Aborts the target work.
    #[inline]
    pub fn abort(&self) {
        super::abi::abort(self.0)
    }

    /// Waits for the work to complete. Unlike awaiting the handle,
    /// this method always tries to wake up the work.
    #[inline]
    pub async fn busy_join(self) {
        #[pin_project]
        struct Join(#[pin] WorkId);

        impl Future for Join {
            type Output = ();

            #[inline]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let mut this = self.project();
                match this.0.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.0.wake();
                        Poll::Pending
                    }
                    Poll::Ready(()) => Poll::Ready(()),
                }
            }
        }

        Join(self).await
    }

    /// Returns the inner data.
    #[inline]
    pub const fn into_inner(&self) -> RawWorkId {
        self.0
    }

    /// Returns `true` if the work has no value.
    #[inline]
    pub const fn is_nil(&self) -> bool {
        self.0 == RawWorkId::ZERO
    }

    /// Wakes the target work.
    #[inline]
    pub fn wake(&self) {
        super::abi::wake(self.0)
    }
}

impl Future for WorkId {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Do nothing if the task is still running.
        if !self.is_terminated() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        // When the child is terminated, the parent must wake up.
        Poll::Ready(())
    }
}

impl FusedFuture for WorkId {
    #[inline]
    fn is_terminated(&self) -> bool {
        super::abi::is_terminated(self.0)
    }
}
