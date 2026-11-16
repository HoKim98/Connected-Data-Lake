//! Futures awaited side by side inside the one task that awaits them.
//!
//! Every future runs under that task's own waker: a pending host
//! operation parks the task, and the host wakes it when one of the
//! operations completes. The combinators of `futures` hand each future a
//! waker of their own, and a pending host operation answers such a waker
//! by waking it at once, so the task turns over and over while the host
//! works; here the task stays parked instead.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use wasm_direct_core::futures::Stream;

/// The outputs of a sequence of futures in their order, with at most
/// `width` started and unanswered futures at once: the `buffered`
/// of `futures`, run under the awaiting task's own waker.
pub struct Ordered<I: Iterator>
where
    I::Item: Future,
{
    queue: I,
    width: usize,
    drained: bool,
    /// Started futures that run, each with its position.
    flight: Vec<(usize, Pin<Box<I::Item>>)>,
    /// Outputs from position `next` on, `None` while running.
    window: VecDeque<Option<<I::Item as Future>::Output>>,
    next: usize,
}

impl<I: Iterator> Ordered<I>
where
    I::Item: Future,
{
    pub(crate) fn new(queue: I, width: usize) -> Self {
        let width = width.max(1);
        Self {
            queue,
            width,
            drained: false,
            flight: Vec::with_capacity(width),
            window: VecDeque::new(),
            next: 0,
        }
    }
}

/// The futures sit pinned in their own boxes, and the queue moves only
/// when it moves freely.
impl<I: Iterator + Unpin> Unpin for Ordered<I> where I::Item: Future {}

impl<I: Iterator + Unpin> Stream for Ordered<I>
where
    I::Item: Future,
{
    type Item = <I::Item as Future>::Output;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            while !this.drained && this.window.len() < this.width {
                match this.queue.next() {
                    Some(future) => {
                        this.flight.push((
                            this.next + this.window.len(),
                            Box::pin(future),
                        ));
                        this.window.push_back(None);
                    }
                    None => this.drained = true,
                }
            }
            if this.window.front().is_some_and(Option::is_some) {
                this.next += 1;
                return Poll::Ready(this.window.pop_front().flatten());
            }
            let before = this.flight.len();
            let mut index = 0;
            while index < this.flight.len() {
                let (position, future) = &mut this.flight[index];
                match future.as_mut().poll(cx) {
                    Poll::Ready(output) => {
                        this.window[*position - this.next] = Some(output);
                        this.flight.swap_remove(index);
                    }
                    Poll::Pending => index += 1,
                }
            }
            if this.drained && this.window.is_empty() {
                return Poll::Ready(None);
            }
            if this.flight.len() == before {
                return Poll::Pending;
            }
        }
    }
}
