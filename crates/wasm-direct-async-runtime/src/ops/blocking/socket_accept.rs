use std::{
    io,
    marker::PhantomData,
    os::fd::{FromRawFd, RawFd},
    pin::Pin,
    ptr,
    task::{Context, Poll},
};

use futures::{Stream, future::FusedFuture, stream::FusedStream};
use pin_project::pin_project;

use crate::{fd, ops::OpcodeInput};

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn socket_accept(
    fd: RawFd,
) -> impl FusedFuture<Output = io::Result<fd::OwnedAnyFd>> + Send {
    #[pin_project]
    struct FutureImpl<'a> {
        is_terminated: bool,
        lifetime: PhantomData<&'a ()>,
        fd: RawFd,
    }

    unsafe impl Send for FutureImpl<'_> {}

    impl<'a> Future for FutureImpl<'a> {
        type Output = io::Result<fd::OwnedAnyFd>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
            let this = self.project();
            debug_assert!(!*this.is_terminated);

            match unsafe { try_socket_accept(this.fd.as_input()) } {
                Some(output) => {
                    *this.is_terminated = true;
                    Poll::Ready(output)
                }
                None => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }

    impl<'a> FusedFuture for FutureImpl<'a> {
        #[inline]
        fn is_terminated(&self) -> bool {
            self.is_terminated
        }
    }

    FutureImpl {
        is_terminated: false,
        lifetime: PhantomData,
        fd,
    }
}

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn socket_accept_multishot(
    fd: RawFd,
) -> impl FusedStream<Item = io::Result<fd::OwnedAnyFd>> + Send {
    #[pin_project]
    struct StreamImpl<'a> {
        is_terminated: bool,
        lifetime: PhantomData<&'a ()>,
        fd: RawFd,
    }

    unsafe impl Send for StreamImpl<'_> {}

    impl<'a> Stream for StreamImpl<'a> {
        type Item = io::Result<fd::OwnedAnyFd>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
            let this = self.project();
            debug_assert!(!*this.is_terminated);

            match unsafe { try_socket_accept(this.fd.as_input()) } {
                Some(output) => {
                    *this.is_terminated |= output.is_err();
                    Poll::Ready(Some(output))
                }
                None => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }

    impl<'a> FusedStream for StreamImpl<'a> {
        #[inline]
        fn is_terminated(&self) -> bool {
            self.is_terminated
        }
    }

    StreamImpl {
        is_terminated: false,
        lifetime: PhantomData,
        fd,
    }
}

/// # Safety
///
/// - The `fd` should be valid.
///
pub unsafe fn try_socket_accept(fd: RawFd) -> Option<io::Result<fd::OwnedAnyFd>> {
    let addr = ptr::null_mut();
    let len = ptr::null_mut();
    let flg = ::libc::SOCK_CLOEXEC | ::libc::SOCK_NONBLOCK;

    // SAFETY: Valid inputs
    let ret = unsafe { ::libc::accept4(fd, addr, len, flg) };
    if ret < 0 {
        // Store the error.
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::WouldBlock => None,
            _ => Some(Err(error)),
        };
    }

    // Store the return data
    // SAFETY: The socket is open.
    let fd = unsafe { FromRawFd::from_raw_fd(ret) };
    Some(Ok(fd))
}
