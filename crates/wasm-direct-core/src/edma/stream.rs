extern crate alloc;

use alloc::boxed::Box;
use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use futures::stream::FusedStream;
use pin_project::{pin_project, pinned_drop};

use crate::{error::error, runtime::WorkId};

use super::result::{Result, Return};

#[derive(Debug)]
#[repr(C)]
pub struct StreamReturn<T>(*mut Return<T>);

impl<T> Unpin for StreamReturn<T> {}

impl<T> Drop for StreamReturn<T> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: owned lifetime
        let _ = unsafe { Box::from_raw(self.0) };
    }
}

impl<T> StreamReturn<T> {
    /// Creates an uninitialized [`StreamReturn<T>`].
    #[inline]
    pub fn uninit() -> Self {
        Self(Box::leak(Box::new(Return::uninit())))
    }

    /// Gets a mutable pointer to the contained value.
    #[inline]
    pub fn as_ptr(&mut self) -> *const Return<T> {
        self.0
    }

    /// # Safety
    ///
    /// The value must be initialized.
    #[inline]
    pub(super) unsafe fn assume_init_drop(&mut self) {
        unsafe { self.with(|inner| inner.assume_init_drop()) }
    }

    /// # Safety
    ///
    /// The value must be initialized.
    #[inline]
    pub unsafe fn assume_init_error<U>(&mut self) -> crate::result::Result<U> {
        match unsafe { self.with(|inner| inner.assume_init_read()) } {
            Result::Err(error) => Err(error.into()),
            _ => Err(error!(BrokenPipe, "invalid stream")),
        }
    }

    /// Returns `true` if the work stream has been closed.
    ///
    /// # Safety
    ///
    /// The value must be valid.
    #[inline]
    pub(super) fn is_closed(&self) -> bool {
        matches!(
            unsafe { self.with(|inner| inner.assume_init_ref()) },
            Result::Closed
        )
    }

    /// Takes an item.
    ///
    /// # Safety
    ///
    /// The value must be valid.
    #[inline]
    pub(super) unsafe fn take(&mut self) -> Result<T> {
        self.with(|inner| unsafe {
            match inner.assume_init_read() {
                Result::Pending => Result::Pending,
                Result::Closed => Result::Closed,
                Result::Ok(value) => {
                    // take
                    inner.write_raw(Result::Pending);
                    Result::Ok(value)
                }
                Result::Err(error) => {
                    // take
                    inner.write_raw(Result::Pending);
                    Result::Err(error)
                }
            }
        })
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&'a Return<T>) -> R,
        R: 'a,
    {
        // SAFETY: This memory slot is thread-local.
        let this = unsafe { self.0.as_ref_unchecked() };
        f(this)
    }
}

#[pin_project(PinnedDrop)]
#[repr(C)]
pub struct WorkStream<T> {
    ret: StreamReturn<T>,
    work_id: WorkId,
}

impl<T> WorkStream<T> {
    /// Creates a new [`WorkStream`].
    #[inline]
    pub const fn new(work_id: WorkId, ret: StreamReturn<T>) -> Self {
        Self { ret, work_id }
    }

    /// Wakes the work.
    #[inline]
    pub fn wake(&self) {
        self.work_id.wake()
    }
}

impl<T> fmt::Debug for WorkStream<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.work_id.fmt(f)
    }
}

impl<T> ::futures::stream::Stream for WorkStream<T> {
    type Item = crate::result::Result<T>;

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(self, cx),
        fields(self.work_id),
    ))]
    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.project();

        // Take
        let output = match unsafe { this.ret.take() } {
            // still generating
            Result::Pending => {
                // wake the foreign waker
                let waker = cx.waker();
                if !crate::runtime::is_local_waker(waker) {
                    waker.wake_by_ref();
                }
                return Poll::Pending;
            }
            // closed
            Result::Closed => return Poll::Ready(None),
            // ready
            Result::Ok(output) => Ok(output),
            Result::Err(error) => Err(error.into()),
        };

        // Poll next
        this.work_id.wake();

        // SAFETY: The item has been initialized.
        Poll::Ready(Some(output))
    }
}

impl<T> ::futures::stream::FusedStream for WorkStream<T> {
    #[inline]
    fn is_terminated(&self) -> bool {
        self.ret.is_closed()
    }
}

#[pinned_drop]
impl<T> PinnedDrop for WorkStream<T> {
    #[inline]
    fn drop(self: Pin<&mut Self>) {
        // Do nothing if the stream was already closed.
        if self.is_terminated() {
            return;
        }

        // Abort
        let this = self.project();
        this.work_id.abort();

        // Drop the remaining item
        unsafe { this.ret.assume_init_drop() }
    }
}
