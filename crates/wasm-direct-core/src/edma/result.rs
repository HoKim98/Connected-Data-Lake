use core::{
    cell::UnsafeCell,
    pin::Pin,
    task::{Context, Poll},
};

use futures::future::FusedFuture;
use zerocopy::{Immutable, KnownLayout, TryFromBytes};

use crate::{
    error::{ErrorKind, error},
    runtime::WorkId,
};

mod sealed {
    #[doc(hidden)]
    pub trait Result {
        type Ok: Copy;

        fn into_result(self) -> super::Result<<Self as Result>::Ok>;
    }

    impl<T: Copy> Result for crate::result::Result<T> {
        type Ok = T;

        #[inline]
        fn into_result(self) -> super::Result<<Self as Result>::Ok> {
            match self {
                crate::result::Result::Ok(value) => super::Result::Ok(value),
                crate::result::Result::Err(error) => {
                    #[cfg(feature = "tracing")]
                    ::tracing::debug!("{error}");
                    super::Result::Err(*error.kind())
                }
            }
        }
    }
}

pub type IntoReturn<T> = Return<<T as self::sealed::Result>::Ok>;

#[derive(Debug, KnownLayout, Immutable, TryFromBytes)]
#[repr(C)]
pub struct Return<T>(UnsafeCell<Result<T>>);

unsafe impl<T> Sync for Return<T> where T: Sync {}

impl<T> Return<T> {
    /// Creates an uninitialized [`Result<T>`].
    #[inline]
    pub const fn uninit() -> Self {
        Self(UnsafeCell::new(Result::Pending))
    }

    /// # Safety
    ///
    /// The value must be initialized.
    #[cfg(feature = "alloc")]
    #[inline]
    pub(super) unsafe fn assume_init_drop(&self) {
        unsafe { ::core::ptr::drop_in_place(self.0.get()) }
    }

    /// # Safety
    ///
    /// The value must be valid.
    #[cfg(feature = "alloc")]
    #[inline]
    pub(super) unsafe fn assume_init_read(&self) -> Result<T> {
        unsafe { self.0.get().read() }
    }

    /// # Safety
    ///
    /// The value must be valid.
    #[inline]
    pub(super) unsafe fn assume_init_ref(&self) -> &Result<T> {
        self.with(::core::convert::identity)
    }

    /// Returns `true` if the future is completed.
    #[inline]
    fn is_closed(&self) -> bool {
        self.with(|inner| matches!(inner, Result::Closed))
    }

    /// Returns `true` if an item is ready.
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.with(|inner| matches!(inner, Result::Ok(_) | Result::Err(_)))
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&'a Result<T>) -> R,
        R: 'a,
    {
        // SAFETY: This memory slot is thread-local.
        let this = unsafe { self.0.as_ref_unchecked() };
        f(this)
    }

    /// Sets the value of the [`Result<T>`].
    #[inline]
    pub(super) fn write_raw(&self, result: Result<T>) {
        unsafe { self.0.get().write(result) }
    }
}

impl<T> Return<T>
where
    T: Copy,
{
    /// Closes the work stream.
    #[inline]
    pub fn close(&self) {
        self.write_raw(Result::Closed)
    }

    /// # Safety
    ///
    /// The value must be valid.
    #[inline]
    pub unsafe fn take(&self) -> crate::result::Result<T> {
        self.with(|inner| match inner {
            Result::Pending => Err(error!(NotFound, "not ready")),
            Result::Closed => Err(error!(BrokenPipe, "closed")),
            Result::Ok(value) => Ok(*value),
            Result::Err(error) => Err((*error).into()),
        })
    }

    /// Waits until the task with the corresponding `work_id` is completed, and
    /// receives the result.
    #[inline]
    pub fn wait(
        &self,
        work_id: WorkId,
    ) -> impl Future<Output = crate::result::Result<T>> + '_ {
        struct JoinHandle<'a, T>
        where
            T: Copy,
        {
            ret: &'a Return<T>,
            work_id: WorkId,
        }

        impl<T> Future for JoinHandle<'_, T>
        where
            T: Copy,
        {
            type Output = crate::result::Result<T>;

            #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
                level = tracing::Level::INFO,
                skip(self, cx),
                fields(self.work_id),
            ))]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                // SAFETY: the lifetime is bound to the closure.
                let result = match unsafe { self.ret.assume_init_ref() } {
                    Result::Pending => {
                        // wake the foreign waker
                        let waker = cx.waker();
                        if !crate::runtime::is_local_waker(waker) {
                            waker.wake_by_ref();
                        }
                        return Poll::Pending;
                    }
                    Result::Closed => {
                        return Poll::Ready(Err(error!(BrokenPipe, "closed")));
                    }
                    Result::Ok(value) => Ok(*value),
                    Result::Err(error) => Err((*error).into()),
                };

                self.ret.close();
                Poll::Ready(result)
            }
        }

        impl<T> FusedFuture for JoinHandle<'_, T>
        where
            T: Copy,
        {
            #[inline]
            fn is_terminated(&self) -> bool {
                self.ret.is_closed()
            }
        }

        impl<T> Drop for JoinHandle<'_, T>
        where
            T: Copy,
        {
            #[inline]
            fn drop(&mut self) {
                // Do nothing if the future is closed.
                if self.is_terminated() {
                    return;
                }

                // Abort
                self.work_id.abort()
            }
        }

        JoinHandle { ret: self, work_id }
    }

    /// Sets the value of the [`Result<T>`].
    #[inline]
    pub fn write(&self, result: impl self::sealed::Result<Ok = T>) {
        self.write_raw(Result::simplify(result))
    }

    /// Sets the value of the [`Result<T>`] to the given `error`.
    #[inline]
    pub fn write_err(&self, error: ErrorKind) {
        self.write_raw(Result::Err(error))
    }
}

#[derive(Copy, Debug, KnownLayout, Immutable, TryFromBytes)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Result<T> {
    Pending,
    Closed,
    Ok(T),
    Err(ErrorKind),
}

impl<T> Result<T> {
    #[inline]
    pub(crate) fn simplify(result: impl self::sealed::Result<Ok = T>) -> Self {
        result.into_result()
    }
}
