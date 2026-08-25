#[cfg(feature = "epipe-parser")]
extern crate alloc;

use core::{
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

/// Completion handle for a graph whose elements and scheduler are all carried
/// by the linked host ePipe runtime.
#[pin_project]
pub struct HostEPipeHandle {
    #[pin]
    stream: WorkStream<()>,
}

impl Future for HostEPipeHandle {
    type Output = Result<()>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project().stream.poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(result)) => Poll::Ready(result),
            Poll::Ready(None) => Poll::Ready(Ok(())),
        }
    }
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

    // Detect if the work has been completed.
    if id.is_nil() {
        // SAFETY: The work was completed.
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

/// A lazy `ePipe` command.
#[cfg(feature = "epipe-parser")]
pub struct EPipeCommand {
    elements: super::element::DynElementList<EPipeSize>,
    graph: LazyGraph<EPipeSize>,
    interpreter: super::runtime::EPipeInterpreter<EPipeSize>,
    state: super::element::ElementState<EPipeSize>,
}

#[cfg(feature = "epipe-parser")]
impl ::core::ops::Deref for EPipeCommand {
    type Target = super::runtime::EPipeInterpreter<EPipeSize>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.interpreter
    }
}

#[cfg(feature = "epipe-parser")]
impl ::core::ops::DerefMut for EPipeCommand {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.interpreter
    }
}

#[cfg(feature = "epipe-parser")]
impl EPipeCommand {
    /// Creates a new [`EPipeCommand`].
    #[inline]
    pub fn new() -> Result<Self> {
        let interpreter: super::runtime::EPipeInterpreter<EPipeSize> =
            crate::default::TryDefault::try_default()?;
        Ok(Self {
            elements: Default::default(),
            graph: Default::default(),
            interpreter,
            state: Default::default(),
        })
    }

    /// Registers a new [`Element`].
    #[inline]
    pub fn add_element(
        self,
        element: impl Element<EPipeSize> + 'static,
    ) -> Self {
        let element = alloc::boxed::Box::pin(element);
        self.add_element_dyn(element)
    }

    /// Registers a new [`super::element::DynElement`].
    #[inline]
    pub fn add_element_dyn(
        mut self,
        element: super::element::DynElement<EPipeSize>,
    ) -> Self {
        self.elements.push(element);
        self
    }

    /// Spawns an `ePipe` with given `command`.
    #[inline]
    pub async fn eval(self, command: &str) -> Result<()> {
        use alloc::{boxed::Box, vec::Vec};
        use core::cell::UnsafeCell;

        use crate::ring::{GuestRing, RawGuestRing};

        // unpack
        let Self {
            elements,
            graph: graph_host,
            interpreter,
            state,
        } = self;

        let command_nodes =
            match interpreter.calculate_links(command).checked_add(1) {
                Some(capacity) => capacity,
                None => {
                    crate::error::bail!(
                        OutOfMemory,
                        "ePipe graph exceeds the host address space"
                    )
                }
            };
        let graph_nodes = match graph_host.num_nodes().try_to_usize() {
            Some(capacity) => capacity,
            None => {
                crate::error::bail!(
                    OutOfMemory,
                    "ePipe graph exceeds the host address space"
                )
            }
        };
        let active_nodes = ::core::cmp::max(command_nodes, graph_nodes);
        if active_nodes == 0 {
            crate::error::bail!(
                InvalidInput,
                "ePipe queue requires at least one command or graph node"
            )
        }

        let queue_capacity = match active_nodes
            .checked_add(1)
            .and_then(usize::checked_next_power_of_two)
        {
            Some(capacity) => capacity,
            None => crate::error::bail!(
                OutOfMemory,
                "ePipe queue capacity overflow for {active_nodes} nodes"
            ),
        };
        let capacity = match EPipeSize::try_from(queue_capacity) {
            Ok(capacity) => capacity,
            Err(_) => crate::error::bail!(
                OutOfMemory,
                "ePipe queue capacity exceeds the ABI size"
            ),
        };

        // create a queue buffer
        let mut cq =
            match Box::<[EPipeEntry]>::try_new_zeroed_slice(queue_capacity) {
                Ok(cq) => cq,
                Err(_) => crate::error::bail!(
                    OutOfMemory,
                    "cannot allocate ePipe completion queue"
                ),
            };
        let mut sq =
            match Box::<[EPipeEntry]>::try_new_zeroed_slice(queue_capacity) {
                Ok(sq) => sq,
                Err(_) => crate::error::bail!(
                    OutOfMemory,
                    "cannot allocate ePipe submission queue"
                ),
            };
        let wq = FIFOWorkQueue::try_with_capacity(capacity)?;

        // create a queue ring
        let mut cq = unsafe {
            let raw = match RawGuestRing::from_raw_slice(&mut cq) {
                Some(raw) => raw,
                None => crate::error::bail!(
                    InvalidInput,
                    "invalid ePipe completion queue"
                ),
            };
            UnsafeCell::new(raw)
        };
        let mut sq = unsafe {
            let raw = match RawGuestRing::from_raw_slice(&mut sq) {
                Some(raw) => raw,
                None => crate::error::bail!(
                    InvalidInput,
                    "invalid ePipe submission queue"
                ),
            };
            UnsafeCell::new(raw)
        };

        // create a queue pair buffers
        let cq = GuestRing::from_host(&mut cq)?;
        let sq = GuestRing::from_host(&mut sq)?;
        let wq = LocalWorkTable::try_with_capacity(wq, capacity)?;

        // create a queue pair
        let cq = {
            // create a work completion queue
            let queue = GuestWorkQueue::new(cq);
            LocalWorkTable::try_with_capacity(queue, capacity)?
        };
        let sq = {
            // create a work submission queue
            let queue = GuestWorkQueue::new(sq);
            LocalWorkQueue::new(queue)
        };

        // build guest buffers
        let mut bufs_host = state.into_bufs();
        let mut bufs_guest = Vec::new();
        if bufs_guest.try_reserve_exact(bufs_host.len()).is_err() {
            crate::error::bail!(
                OutOfMemory,
                "cannot allocate ePipe guest buffer table"
            )
        }
        bufs_guest.extend(
            bufs_host
                .iter()
                .map(|buf| buf.as_raw().expose_provenance().to_u64()),
        );
        let mut bufs_guest: Box<[_]> = bufs_guest.into();

        // spawn
        let graph_guest = unsafe { graph_host.to_guest() };
        let epipe = unsafe {
            spawn_unchecked(
                command,
                &mut bufs_guest,
                &mut bufs_host,
                &graph_guest,
                &graph_host,
                elements,
                cq,
                sq,
                wq,
            )?
        };

        // wait
        epipe.await
    }
}
