use core::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

use crate::{
    primitive::{ShortPrimitive, SignedPrimitive, U64Primitive},
    result::Result,
};

use super::asyncify::AsyncifyBuilder;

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
    asyncify: AsyncifyBuilder,
    options: AsyncPipeState,
}

impl AsyncPipeBuilder {
    #[inline]
    pub(super) const fn nonblock(mut self, nonblock: bool) -> Self {
        self.options.nonblock = nonblock;
        self
    }

    #[inline]
    pub(super) const fn readiness(
        mut self,
        fd: crate::fd::RawFd,
        events: i16,
    ) -> Self {
        self.asyncify = self.asyncify.readiness(fd, events);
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
    pub(super) fn repeat<F, FR>(self, handle: F) -> AsyncPipe<F, FR>
    where
        F: Fn(&AsyncPipeState) -> FR + Copy + Unpin,
        FR: SignedPrimitive + ShortPrimitive + Unpin,
    {
        let Self { asyncify, options } = self;
        AsyncPipe {
            asyncify,
            handle,
            output: PhantomData,
            state: options,
        }
    }
}

#[derive(Debug)]
pub(super) struct AsyncPipe<F, FR> {
    asyncify: AsyncifyBuilder,
    handle: F,
    output: PhantomData<FR>,
    state: AsyncPipeState,
}

impl<F, FR> Future for AsyncPipe<F, FR>
where
    F: Fn(&AsyncPipeState) -> FR + Copy + Unpin,
    FR: SignedPrimitive + ShortPrimitive + Unpin,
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
        let handle = || (self.handle)(&self.state);
        let mut asyncify = self.asyncify.repeat(handle);

        // Call
        let poll = Pin::new(&mut asyncify).poll(cx);
        let progress = match poll {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(progress)) => progress,
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(error));
            }
        };
        drop(asyncify);

        // Break
        if progress == FR::ZERO {
            return Poll::Ready(Ok(self.state.done.to_u64()));
        }

        // Update
        self.state.done = self.state.done.saturating_add(progress.to_usize());

        // Complete
        if self.state.nonblock || self.state.done >= self.state.total {
            return Poll::Ready(Ok(self.state.done.to_u64()));
        }

        // Continue
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
