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
// Only the parser-gated `EPipeCommand::eval` sizes the scheduler table.
#[cfg(feature = "epipe-parser")]
use crate::work_queue::local_work_table_bytes;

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

/// Submits one command to the linked host interpreter without constructing a
/// guest-side mirror graph.  The command is control metadata; payload-bearing
/// elements remain in the host runtime.
#[inline]
pub fn run_host(command: &str) -> Result<HostEPipeHandle> {
    let command_len = match EPipeSize::try_from(command.len()) {
        Ok(len) => len,
        Err(_) => crate::error::bail!(
            InvalidInput,
            "ePipe command length exceeds the guest ABI"
        ),
    };
    let mut ret = crate::edma::stream::StreamReturn::<()>::uninit();
    // SAFETY: `command` remains borrowed by the returned asynchronous call;
    // the host copies no payload and parses these bytes before returning the
    // work identifier.
    let id = unsafe {
        crate::builtins::epipe::__run_host_raw(
            ret.as_ptr(),
            command.as_ptr(),
            command_len,
        )
    };
    if id.is_nil() {
        // SAFETY: a nil identifier means the linked module wrote an error.
        return unsafe { ret.assume_init_error() };
    }
    Ok(HostEPipeHandle {
        stream: WorkStream::new(id, ret),
    })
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
        Self::new_with_policy(Default::default())
    }

    /// Creates a new [`EPipeCommand`] with an explicit admission policy.
    #[inline]
    pub fn new_with_policy(policy: super::EPipeResourcePolicy) -> Result<Self> {
        let interpreter: super::runtime::EPipeInterpreter<EPipeSize> =
            crate::default::TryDefault::try_default()?;
        let interpreter = interpreter.with_resource_policy(policy);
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

    // // build guest elements
    // let mut state = ElementState::default();
    // let elements = [
    //     interpreter.build_node("once", "", &mut state).unwrap(),
    //     interpreter.build_node("count", "", &mut state).unwrap(),
    // ];
    // drop(interpreter);

    // // build guest buffer graph
    // let mut graph_host = LazyGraph::default();
    // graph_host
    //     .push_lazy(LazyNode {
    //         srcs: &[],
    //         sinks: &[0],
    //     })
    //     .unwrap();
    // graph_host
    //     .push_lazy(LazyNode {
    //         srcs: &[0],
    //         sinks: &[0],
    //     })
    //     .unwrap();

    /// Spawns an `ePipe` with given `command`.
    #[inline]
    pub async fn eval(self, command: &str) -> Result<()> {
        use alloc::{boxed::Box, vec::Vec};
        use core::{cell::UnsafeCell, mem};

        use crate::ring::{GuestRing, RawGuestRing};

        // unpack
        let Self {
            elements,
            graph: graph_host,
            interpreter,
            state,
        } = self;
        let policy = *interpreter.resource_policy();
        policy.admit_command(command.len())?;

        // Size queues from the parsed command and the host graph. Parsing is
        // intentional: a `!` inside a quoted argument is data, not a link.
        let command_nodes = match super::parser::SeqParser::new().parse(command)
        {
            Ok(plans) => plans.len(),
            Err(error) => {
                crate::error::bail!(
                    InvalidInput,
                    "invalid ePipe command: {error}"
                )
            }
        };
        policy.admit_parsed_nodes(command_nodes)?;
        let graph_nodes = match graph_host.num_nodes().try_to_usize() {
            Some(capacity) => capacity,
            None => {
                crate::error::bail!(
                    OutOfMemory,
                    "ePipe graph exceeds the host address space"
                )
            }
        };
        let graph_edges = match graph_host.num_edges().try_to_usize() {
            Some(edges) => edges,
            None => {
                crate::error::bail!(
                    InvalidInput,
                    "ePipe graph edge count exceeds the host address space"
                )
            }
        };
        policy.admit_graph(graph_nodes, graph_edges)?;
        policy.admit_buffer_pools(state.num_buffer_pools())?;
        let queue_capacity =
            checked_queue_capacity(command_nodes, graph_nodes)?;
        let capacity = match EPipeSize::try_from(queue_capacity) {
            Ok(capacity) => capacity,
            Err(_) => {
                crate::error::bail!(
                    OutOfMemory,
                    "ePipe queue capacity exceeds the ABI size"
                )
            }
        };

        // Admit the aggregate queue and scheduler storage before making the
        // first large allocation.
        let table_bytes = match local_work_table_bytes(queue_capacity) {
            Some(bytes) => bytes,
            None => {
                crate::error::bail!(
                    OutOfMemory,
                    "ePipe work-table allocation overflow"
                )
            }
        };
        policy.admit_queue_allocations(&[
            (queue_capacity, mem::size_of::<EPipeEntry>()),
            (queue_capacity, mem::size_of::<EPipeEntry>()),
            (queue_capacity, mem::size_of::<EPipeSize>()),
            (1, table_bytes),
            (1, table_bytes),
        ])?;

        // create a queue buffer
        let mut cq =
            match Box::<[EPipeEntry]>::try_new_zeroed_slice(queue_capacity) {
                Ok(cq) => cq,
                Err(_) => {
                    crate::error::bail!(
                        OutOfMemory,
                        "cannot allocate ePipe completion queue"
                    )
                }
            };
        let mut sq =
            match Box::<[EPipeEntry]>::try_new_zeroed_slice(queue_capacity) {
                Ok(sq) => sq,
                Err(_) => {
                    crate::error::bail!(
                        OutOfMemory,
                        "cannot allocate ePipe submission queue"
                    )
                }
            };
        let wq = FIFOWorkQueue::try_with_capacity(capacity)?;

        // create a queue ring
        let mut cq = unsafe {
            let raw = match RawGuestRing::from_raw_slice(&mut cq) {
                Some(raw) => raw,
                None => {
                    crate::error::bail!(
                        InvalidInput,
                        "invalid ePipe completion queue"
                    )
                }
            };
            UnsafeCell::new(raw)
        };
        let mut sq = unsafe {
            let raw = match RawGuestRing::from_raw_slice(&mut sq) {
                Some(raw) => raw,
                None => {
                    crate::error::bail!(
                        InvalidInput,
                        "invalid ePipe submission queue"
                    )
                }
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

    /// Submits a guest-materialized command to the linked host interpreter.
    ///
    /// This path intentionally bypasses the guest mirror graph used by
    /// [`Self::eval`].  It is appropriate when every admitted element is
    /// host-carried and the guest's responsibility ends after policy
    /// materialization.
    #[inline]
    pub async fn eval_host(self, command: &str) -> Result<()> {
        let policy = *self.interpreter.resource_policy();
        policy.admit_command(command.len())?;
        run_host(command)?.await
    }
}

/// Returns a power-of-two ring length that can hold every active command or
/// graph node. Upper rings reserve one entry to distinguish full from empty.
#[cfg(feature = "epipe-parser")]
fn checked_queue_capacity(
    command_nodes: usize,
    graph_nodes: usize,
) -> Result<usize> {
    let active_nodes = ::core::cmp::max(command_nodes, graph_nodes);
    if active_nodes == 0 {
        crate::error::bail!(
            InvalidInput,
            "ePipe queue requires at least one command or graph node"
        )
    }

    match active_nodes
        .checked_add(1)
        .and_then(usize::checked_next_power_of_two)
    {
        Some(capacity) => Ok(capacity),
        None => crate::error::bail!(
            OutOfMemory,
            "ePipe queue capacity overflow for {active_nodes} nodes"
        ),
    }
}

#[cfg(all(test, feature = "epipe-parser"))]
mod tests {
    use crate::error::ErrorKind;

    use super::{EPipeCommand, checked_queue_capacity};

    #[test]
    fn command_exposes_runtime_configured_policy() {
        let policy = super::super::EPipeResourcePolicy::default()
            .with_max_command_bytes(128)
            .with_max_parsed_nodes(4)
            .with_max_queue_entries(8);
        let command = EPipeCommand::new_with_policy(policy).unwrap();
        assert_eq!(command.resource_policy(), &policy);
    }

    #[test]
    fn queue_capacity_reserves_the_full_empty_slot() {
        assert_eq!(checked_queue_capacity(1, 0).unwrap(), 2);
        assert_eq!(checked_queue_capacity(2, 0).unwrap(), 4);
        assert_eq!(checked_queue_capacity(2, 5).unwrap(), 8);
        assert_eq!(checked_queue_capacity(9, 5).unwrap(), 16);
    }

    #[test]
    fn queue_capacity_rejects_zero_and_overflow() {
        let error = checked_queue_capacity(0, 0).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);

        let error = checked_queue_capacity(usize::MAX, 0).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::OutOfMemory);

        let error = checked_queue_capacity(usize::MAX / 2 + 1, 0).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::OutOfMemory);
    }
}
