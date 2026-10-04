use core::{
    pin::Pin,
    task::{Context, Poll},
};

use io_uring::squeue;

use crate::{
    error::Error,
    primitive::{ShortPrimitive, U64Primitive},
    result::Result,
};

#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
pub(super) struct AsyncPipeState {
    done: usize,
    total: usize,
    nonblock: bool,
}

impl AsyncPipeState {
    #[inline]
    pub(super) const fn done(&self) -> usize {
        self.done
    }

    #[inline]
    pub(super) const fn remaining(&self) -> usize {
        self.total().saturating_sub(self.done())
    }

    #[inline]
    pub(super) const fn total(&self) -> usize {
        self.total
    }
}

#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
pub(super) struct AsyncPipeBuilder {
    options: AsyncPipeState,
}

impl AsyncPipeBuilder {
    #[inline]
    pub(super) const fn nonblock(mut self, nonblock: bool) -> Self {
        self.options.nonblock = nonblock;
        self
    }

    #[inline]
    pub(super) const fn total_bytes<T>(mut self, total: T) -> Self
    where
        T: [const] ShortPrimitive,
    {
        self.options.total = total.to_usize();
        self
    }

    #[inline]
    pub(super) fn repeat<F>(self, handle: F) -> AsyncPipe<F>
    where
        F: Fn(&AsyncPipeState) -> squeue::Entry + Copy + Unpin,
    {
        let Self { options } = self;
        AsyncPipe {
            handle,
            state: options,
            task: None,
        }
    }
}

#[derive(Debug)]
pub(super) struct AsyncPipe<F> {
    handle: F,
    state: AsyncPipeState,
    task: Option<super::State>,
}

impl<F> AsyncPipe<F>
where
    F: Fn(&AsyncPipeState) -> squeue::Entry + Unpin,
{
    #[inline]
    fn submit(&mut self) -> &mut super::State {
        if self.task.is_none() {
            let entry = (self.handle)(&self.state);
            let state = super::block_on(entry);
            self.task = Some(state);
        }
        self.task.as_mut().unwrap()
    }
}

impl<F> Future for AsyncPipe<F>
where
    F: Fn(&AsyncPipeState) -> squeue::Entry + Unpin,
{
    type Output = Result<u64>;

    #[inline]
    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // Validate
        #[cfg(debug_assertions)]
        if self.state.done() > 0 && self.state.remaining() == 0 {
            panic!("double poll")
        }

        // Asyncify
        let task = self.submit();

        // Call
        let ret = match Pin::new(task).poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(ret) => {
                self.task.take(); // drop
                ret
            }
        };

        // Handle an error
        let progress = match ret {
            -9 => {
                const {
                    assert!(9 == ::libc::EBADF);
                }

                // bad file descriptor
                return Poll::Ready(Ok(self.state.done.to_u64()));
            }
            -11 => {
                const {
                    assert!(11 == ::libc::EAGAIN);
                    assert!(11 == ::libc::EWOULDBLOCK);
                }

                // busy-poll
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("again = {}", self.state.done());
                self.submit();
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            // unknown errors
            ..=-1 => return Poll::Ready(Err(Error::from_raw_os_error(-ret))),
            ret => ret,
        };

        // Break
        if progress == 0 {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("break = {}", self.state.done());
            return Poll::Ready(Ok(self.state.done.to_u64()));
        }

        // Update
        self.state.done = self.state.done.saturating_add(progress.to_usize());

        // Complete
        if self.state.nonblock || self.state.done >= self.state.total {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("complete = {}", self.state.done());
            return Poll::Ready(Ok(self.state.done.to_u64()));
        }

        // Continue
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("continue = {}", self.state.done());
        self.submit();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
