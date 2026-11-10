use core::{
    future::Future,
    pin::{Pin, pin},
    ptr,
    task::{Context, Poll},
};

use futures::Stream;
use pin_project::pin_project;

use crate::{
    buf::Buf,
    edma::stream::WorkStream,
    primitive::{Primitive, U64Primitive},
    result::Result,
    work_queue::{
        FIFOWorkQueue, GuestWorkQueue, LocalWorkQueue, LocalWorkTable,
        WorkQueue, WorkTable,
    },
};

use super::{
    abi::{EPipeEntry, EPipeSize},
    buf::EPipeBufQueue,
    element::{Element, ElementFeedResult, ElementList, ElementResult},
    graph::{AsGraph, LazyGraph, RawLazyGraph},
};

/// An `ePipe` handle.
#[pin_project]
pub struct EPipeHandle<'a, T = &'a mut [Pin<&'a mut dyn Element<EPipeSize>>]> {
    #[pin]
    stream: WorkStream<()>,
    bufs: &'a mut [EPipeBufQueue],
    graph: &'a LazyGraph<EPipeSize>,
    #[pin]
    elements: T,
    #[pin]
    cq: LocalWorkTable<GuestWorkQueue<'a, EPipeEntry, EPipeSize>>,
    #[pin]
    sq: LocalWorkQueue<GuestWorkQueue<'a, EPipeEntry, EPipeSize>>,
    #[pin]
    wq: LocalWorkTable<FIFOWorkQueue<EPipeSize, EPipeSize>>,
    pending: Option<EPipeEntry>,
}

impl<'a, T> Future for EPipeHandle<'a, T>
where
    T: ElementList<EPipeSize> + Unpin + 'a,
{
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("entered");

        let mut this = self.project();
        let mut elements = this.elements;

        // handle work
        match this.stream.as_mut().poll_next(cx) {
            Poll::Pending => { /* no events yet */ }
            Poll::Ready(Some(Err(error))) => {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("failed");
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Some(Ok(()))) | Poll::Ready(None) => {
                #[cfg(feature = "tracing-debug")]
                ::tracing::debug!("completed");
                return Poll::Ready(Ok(()));
            }
        }

        // A command made entirely of host elements has no guest completion
        // or submission work to service. Its stream is the sole completion
        // signal, and the graph/element cardinality invariant established by
        // `spawn_unchecked` guarantees that an empty element list has no
        // guest node whose queue could require progress here.
        if elements.num_elements() == EPipeSize::ZERO {
            return Poll::Pending;
        }

        // enter
        let mut cq = pin!(this.cq.enter());
        let mut sq = this.sq;
        let mut wq = pin!(this.wq.enter());

        // receive
        let last_entry = this.pending.take();
        let mut receive = |cqe: EPipeEntry| {
            // next entry
            let id = cqe.handler_id();

            // feed
            // SAFETY: the `id` from the completion queue must be valid
            let mut element = unsafe { elements.as_mut().get_element_mut(id) };
            if let Some(buf_id) = cqe.index()
                && let Some(buf) = this
                    .bufs
                    .get_mut(unsafe { buf_id.to_usize_unchecked() })
                    .and_then(|buf| unsafe {
                        buf.get_raw(cqe.buf_index(), cqe.buf_size())
                    })
            {
                match element.as_mut().feed(buf_id, buf) {
                    ElementFeedResult::Continue => {}
                    ElementFeedResult::Retry(buf) => {
                        // requeue
                        let cqe = EPipeEntry::with_buf(id, buf_id, buf);
                        *this.pending = Some(cqe);
                        return false;
                    }
                }
            }

            // wake
            // SAFETY: The entry is not in the queue yet. This means that there
            // is at least one free space.
            unsafe { wq.as_mut().enqueue_unchecked(id) };
            true
        };
        if last_entry.is_none_or(|cqe| receive(cqe)) {
            while let Some(cqe) = cq.as_mut().dequeue() {
                if !receive(cqe) {
                    break;
                }
            }
        }

        // batch poll
        let mut will_wake = false;
        let mut will_wake_current = false;
        for _ in 0..wq.len() {
            // do nothing if the submission queue is full
            if sq.is_full() {
                break;
            }

            // next entry
            let id = match wq.as_mut().dequeue() {
                Some(id) => id,
                None => return Poll::Ready(Ok(())),
            };

            // enter tracing
            // SAFETY: the `id` from the completion queue must be valid
            #[cfg(feature = "tracing-debug")]
            let span = ::tracing::span!(
                ::tracing::Level::DEBUG,
                "handle",
                id,
                name = unsafe { elements.get_element(id).name() },
            );

            #[cfg(feature = "tracing-debug")]
            let enter = span.enter();

            // try polling
            // SAFETY: the `id` from the work queue is always valid
            let element = unsafe { elements.as_mut().get_element_mut(id) };
            match {
                let waker = wq.create_waker(id);
                let mut cx = Context::from_waker(&waker);
                element.poll(&mut cx)
            } {
                // being registered in `cq` by waker
                Poll::Pending => {
                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("retry");
                        will_wake_current = true;
                    } else {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("pending");
                    }
                }
                Poll::Ready(Ok(ElementResult::Ready(buf))) => {
                    // submit
                    // SAFETY: the queue must not not full
                    let sink = 0;
                    let entry = EPipeEntry::with_buf(id, sink, buf);
                    unsafe { sq.as_mut().enqueue_unchecked(entry) };

                    // wake current
                    will_wake = true;

                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("continue-busy");
                        will_wake_current = true;
                    } else {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("continue");
                    }
                }
                Poll::Ready(Ok(ElementResult::Fuse)) => {
                    // submit
                    // SAFETY: the queue must not not full
                    let entry = EPipeEntry::without_buf(id);
                    unsafe { sq.as_mut().enqueue_unchecked(entry) };

                    // wake current
                    will_wake = true;

                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("fuse-busy");
                        will_wake_current = true;
                    } else {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("fuse");
                    }
                }
                Poll::Ready(Ok(ElementResult::Consumed)) => {
                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("consume-busy");
                        will_wake_current = true;
                    } else {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("consume");
                    }
                }
                Poll::Ready(Ok(ElementResult::Terminate)) => {
                    #[cfg(feature = "tracing-debug")]
                    ::tracing::debug!("terminate");
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    #[cfg(feature = "tracing")]
                    ::tracing::warn!("failed to poll a handle[{id}]: {error}");
                    return Poll::Ready(Err(error));
                }
            }

            // exit tracing
            #[cfg(feature = "tracing-debug")]
            drop(enter)
        }

        // submit
        if will_wake {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("yield");
            this.stream.wake();
            will_wake_current |= wq.is_empty();
        } else {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("pending");
        }

        // wake current
        if will_wake_current {
            cx.waker().wake_by_ref()
        }

        // yield
        Poll::Pending
    }
}

/// Spawns an `ePipe`.
///
/// # Safety
///
/// The handles' position, alignment, and size must be valid. Otherwise, it
/// will be trapped in an isolated environment. In a non-isolated
/// environment, unexpected behavior will occur.
#[inline]
pub unsafe fn spawn_unchecked<'a, T>(
    command: &'a str,
    bufs_guest: &'a mut [u64],
    bufs_host: &'a mut [EPipeBufQueue],
    graph_guest: &'a RawLazyGraph<EPipeSize>,
    graph_host: &'a LazyGraph<EPipeSize>,
    elements: T,
    cq: LocalWorkTable<GuestWorkQueue<'a, EPipeEntry, EPipeSize>>,
    sq: LocalWorkQueue<GuestWorkQueue<'a, EPipeEntry, EPipeSize>>,
    wq: LocalWorkTable<FIFOWorkQueue<EPipeSize, EPipeSize>>,
) -> Result<EPipeHandle<'a, T>>
where
    T: ElementList<EPipeSize> + Unpin + 'a,
{
    let command_ptr = command.as_bytes().as_ptr();
    let command_len = command.len().to_u64();
    let bufs_ptr = bufs_guest.as_mut_ptr();
    let bufs_len = bufs_guest.len().to_u64();
    let graph_ptr = ptr::from_ref(graph_guest);

    // validate the number of buffers
    debug_assert_eq!(bufs_guest.len(), bufs_host.len());

    // validate the number of graph
    debug_assert_eq!(graph_guest.num_edges(), graph_host.num_edges());
    debug_assert_eq!(graph_guest.num_nodes(), graph_host.num_nodes());

    // validate the number of nodes and elements
    debug_assert_eq!(
        graph_host.num_nodes(),
        elements.num_elements(),
        "the number of nodes must be equal with the number of elements"
    );

    // swap the queue pair
    let host_cq_ptr = sq.as_guest();
    let host_sq_ptr = cq.as_guest();

    // Call
    // SAFETY: Valid parameters
    let mut ret = crate::edma::stream::StreamReturn::<()>::uninit();
    let id = unsafe {
        crate::builtins::epipe::__spawn_raw(
            ret.as_ptr(),
            command_ptr,
            command_len,
            bufs_ptr,
            bufs_len,
            graph_ptr,
            host_cq_ptr,
            host_sq_ptr,
        )
    };

    // Detect if the work is completed.
    if id.is_nil() {
        // SAFETY: The work is completed.
        return unsafe { ret.assume_init_error() };
    }

    // Cast
    let stream = crate::edma::stream::WorkStream::new(id, ret);

    // Return
    Ok(EPipeHandle {
        stream,
        bufs: bufs_host,
        graph: graph_host,
        elements,
        cq,
        sq,
        wq,
        pending: None,
    })
}

/// A host-owned `ePipe` command request.
pub struct EPipeCommand;

impl EPipeCommand {
    /// Creates a new [`EPipeCommand`].
    #[inline]
    pub const fn new() -> Self {
        Self
    }

    /// Runs an `ePipe` with the given host-owned `command`.
    #[inline]
    pub fn eval<'a>(
        self,
        command: &'a str,
    ) -> impl Future<Output = Result<()>> + 'a {
        unsafe {
            crate::builtins::epipe::run_host_raw(
                command.as_ptr(),
                command.len().to_u64(),
            )
        }
    }
}
