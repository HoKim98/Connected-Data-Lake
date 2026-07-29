extern crate alloc;

use alloc::{boxed::Box, collections::VecDeque, rc::Rc, vec::Vec};
use core::{
    cell::UnsafeCell,
    mem,
    pin::Pin,
    ptr,
    task::{Context, Poll},
};
use pin_project::pin_project;

use crate::{
    default::TryDefault,
    dylib::abi::CURRENT_GUEST,
    edma::{link::LinkGuard, result::IntoReturn},
    error::bail,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
    ring::{GuestRing, RawGuestRing, UpperRing},
    runtime::{WorkHandle, WorkId},
    work_queue::{GuestWorkQueue, WorkQueue},
};

use super::{
    abi::{EPipeEntry, EPipeSize},
    buf::{EPipeBuf, EPipeBufQueue, RawEPipeBufQueue},
    element::{
        DynElement, EPipeHandler, Element, ElementContext, ElementFeedResult,
        ElementList, ElementResult, ElementState,
    },
    graph::{
        AsGraph, ElementGraph, ElementSink, ElementSrc, LazyGraph, LazyNode,
        RawLazyGraph,
    },
    runtime::{DynEPipe, EPipeInterpreter, EPipeState},
};

type EPipe<'a> = super::runtime::EPipe<
    'a,
    EPipeSize,
    EPipeWorkHandler,
    ElementGraph<EPipeSize>,
    Box<[DynElement<EPipeSize>]>,
>;

#[derive(Debug)]
#[pin_project]
struct CallTableInner {
    parent: WorkId,
    #[pin]
    cq: GuestWorkQueue<'static, EPipeEntry, EPipeSize>,
    #[pin]
    sq: GuestWorkQueue<'static, EPipeEntry, EPipeSize>,
    graph: LazyGraph<EPipeSize>,
    pending: VecDeque<EPipeEntry>,
    elements: Box<[EPipeSize]>,
    is_submitted: bool,
}

#[derive(Clone, Debug)]
#[pin_project]
struct CallTable(Rc<UnsafeCell<CallTableInner>>);

impl CallTable {
    #[inline]
    fn capacity(&self) -> EPipeSize {
        self.with(|inner| inner.graph.num_nodes())
    }

    #[inline]
    fn enqueue(&self, entry: EPipeEntry) {
        // validate event identifier
        let id = entry.handler_id();
        debug_assert!(id < self.capacity());

        // enqueue
        self.with_mut(|inner| {
            let this = inner.project();

            // submit
            if let Some(entry) = this.sq.enqueue(entry) {
                this.pending.push_back(entry);
                return;
            }

            // set
            *this.is_submitted = true;

            // wake
            this.parent.wake()
        })
    }

    /// # Safety
    ///
    /// The `index` must be valid.
    #[inline]
    unsafe fn get(&self, index: EPipeSize) -> LazyNode<'_, EPipeSize> {
        self.with(|inner| unsafe { inner.graph.get(index) })
    }

    #[inline]
    fn is_busy(&self) -> bool {
        self.with(|inner| inner.is_submitted)
    }

    #[inline]
    fn poll<G, E>(
        self: Pin<&mut Self>,
        state: &mut EPipeState<'_, EPipeSize, G, E>,
    ) -> Result<()>
    where
        G: AsGraph<ElementSrc<EPipeSize>, ElementSink<EPipeSize>, EPipeSize>,
        E: ElementList<EPipeSize>,
    {
        // unset
        self.with_mut(|mut inner| inner.is_submitted = false);

        // batch poll
        while let Some(entry) = self.with_mut(|inner| {
            let mut this = inner.project();
            this.cq.as_mut().dequeue()
        }) {
            // validate handler `id`
            let id = entry.handler_id();
            if id >= self.capacity() {
                bail!(NotFound, "no such handler: {id}")
            }

            // SAFETY: valid handler `id`
            let handler = unsafe { self.get(id) };

            // get buffer
            let buf = if let Some(sink) = entry.index() {
                // validate buffer sink
                let buf_id = match handler.sinks.get(sink.to_usize()) {
                    Some(&buf_id) => buf_id,
                    None => {
                        bail!(NotFound, "no such handler sink: {id}/{sink}")
                    }
                };

                // take buffer
                let buf_index = entry.buf_index();
                let buf_size = entry.buf_size();
                Some(state.take_buf(buf_id, buf_index, buf_size)?)
            } else {
                None
            };

            // get element id
            let element_id = self.with(|inner| inner.elements[id.to_usize()]);

            // feed
            // SAFETY: valid `element_id`
            unsafe { state.feed_next(element_id, buf)? }
        }

        // submit pending entries
        self.with_mut(|inner| {
            let this = inner.project();
            let mut sq = this.sq;
            for _ in 0..(sq.capacity() - sq.len()) {
                match this.pending.pop_front() {
                    // SAFETY: valid capacity
                    Some(entry) => unsafe {
                        sq.as_mut().enqueue_unchecked(entry)
                    },
                    None => break,
                }
            }
        });
        Ok(())
    }

    #[inline]
    fn register_element(&self, element_id: EPipeSize, handler_id: EPipeSize) {
        // link
        self.with_mut(|inner| {
            let this = inner.project();
            this.elements[handler_id.to_usize()] = element_id
        })
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&'a CallTableInner) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        f(this)
    }

    #[inline]
    fn with_mut<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(Pin<&'a mut CallTableInner>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { Pin::new_unchecked(self.0.as_mut_unchecked()) };
        f(this)
    }
}

#[pin_project]
struct CallElement {
    id: EPipeSize,
    #[pin]
    table: CallTable,
    entry: Option<EPipeEntry>,
}

impl Element<EPipeSize> for CallElement {
    #[inline]
    fn feed(
        self: Pin<&mut Self>,
        index: EPipeSize,
        src: EPipeBuf,
    ) -> ElementFeedResult {
        let this = self.project();

        // do nothing if another buffer was already queued
        if this.entry.is_some() {
            return ElementFeedResult::Retry(src);
        }

        // validate index
        // SAFETY: the inner `id` must be valid
        let id = *this.id;
        debug_assert!(unsafe {
            index.to_usize() < this.table.get(id).srcs.len()
        });

        // enqueue
        let entry = EPipeEntry::with_buf(id, index, src);
        *this.entry = Some(entry);

        // regard as enqueued
        ElementFeedResult::Continue
    }

    #[inline]
    fn name(&self) -> &str {
        "call"
    }
}

impl Future for CallElement {
    type Output = Result<ElementResult>;

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let entry = match this.entry.take() {
            Some(entry) => entry,
            None => {
                let id = *this.id;
                EPipeEntry::without_buf(id)
            }
        };

        // enqueue
        this.table.enqueue(entry);

        // wait
        Poll::Pending
    }
}

#[pin_project]
struct EPipeWorkHandler {
    #[pin]
    table: CallTable,
}

impl EPipeHandler<EPipeSize> for EPipeWorkHandler {
    #[inline]
    fn build(&self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn capacity(&self) -> EPipeSize {
        self.table.capacity()
    }

    fn instantiate(
        &mut self,
        element_id: EPipeSize,
        handler_id: EPipeSize,
        ctx: &mut ElementContext<EPipeSize>,
    ) -> Result<DynElement<EPipeSize>> {
        let Self { table } = self;

        // do nothing if the `id` is out of handler graph
        if handler_id >= table.capacity() {
            bail!(NotFound, "no such handler: {handler_id}")
        }

        // get handler node
        // SAFETY: valid handler `id`
        let handler = unsafe { table.get(handler_id) };

        // validate the sources
        let min_srcs = handler.srcs.len();
        let last_sinks = ctx.last_buf_sinks().len();
        if min_srcs > last_sinks {
            bail!(
                InvalidInput,
                "insufficient call({handler_id:?}) source buffers: expected {min_srcs} buffers, but given {last_sinks}"
            )
        }

        // link buffers
        for &buf_id in handler.sinks {
            ctx.link_buffer_pool(buf_id)?
        }

        // register element id
        table.register_element(element_id, handler_id);

        // build a node
        let node = CallElement {
            id: handler_id,
            table: table.clone(),
            entry: None,
        };
        Ok(Box::pin(node))
    }

    #[inline]
    fn is_busy(&self) -> bool {
        self.table.is_busy()
    }

    #[inline]
    fn poll<G, E>(
        self: Pin<&mut Self>,
        state: &mut EPipeState<'_, EPipeSize, G, E>,
    ) -> Result<()>
    where
        G: AsGraph<ElementSrc<EPipeSize>, ElementSink<EPipeSize>, EPipeSize>,
        E: ElementList<EPipeSize>,
    {
        self.project().table.poll(state)
    }
}

#[pin_project]
struct EPipeWorkHandle<'a> {
    ret: &'static IntoReturn<Result<()>>,
    #[pin]
    epipe: EPipe<'a>,
}

impl Future for EPipeWorkHandle<'_> {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.epipe.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.ret.write(result);
                Poll::Ready(())
            }
        }
    }
}

impl WorkHandle for EPipeWorkHandle<'_> {}

/// A host-carried graph submitted by a guest.  Unlike [`EPipeWorkHandle`],
/// this handle has no guest-side graph, queue pair, or per-buffer callback.
#[pin_project]
struct HostEPipeWorkHandle {
    ret: &'static IntoReturn<Result<()>>,
    #[pin]
    epipe: DynEPipe<EPipeSize>,
}

impl Future for HostEPipeWorkHandle {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.epipe.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.ret.write(result);
                Poll::Ready(())
            }
        }
    }
}

impl WorkHandle for HostEPipeWorkHandle {}

/// A standalone [`EPipe`] module.
#[derive(::wasm_direct_bindgen::TryDefault)]
pub struct EPipeModule {
    interpreter: EPipeInterpreter<EPipeSize>,
    guard: Option<LinkGuard<dyn crate::builtins::epipe::EPipeModule>>,
}

impl Future for EPipeModule {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending // no-op
    }
}

impl WorkHandle for EPipeModule {}

impl crate::builtins::epipe::EPipeModule for EPipeModule {
    #[inline]
    unsafe fn __run_host_raw(
        &self,
        ret: &'static IntoReturn<Result<()>>,
        command_ptr: *const u8,
        command_len: EPipeSize,
    ) -> crate::runtime::WorkId {
        match unsafe { self.try_run_host_raw(ret, command_ptr, command_len) } {
            Ok(id) => id,
            Err(error) => {
                ret.write(Err(error));
                crate::runtime::WorkId::NIL
            }
        }
    }

    #[inline]
    unsafe fn __spawn_raw(
        &self,
        ret: &'static IntoReturn<Result<()>>,
        command_ptr: *const u8,
        command_len: EPipeSize,
        bufs_ptr: *mut u64,
        bufs_len: EPipeSize,
        graph_ptr: *const RawLazyGraph<EPipeSize>,
        cq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
        sq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
    ) -> crate::runtime::WorkId {
        match unsafe {
            self.try_spawn_raw(
                ret,
                command_ptr,
                command_len,
                bufs_ptr,
                bufs_len,
                graph_ptr,
                cq_ptr,
                sq_ptr,
            )
        } {
            Ok(id) => id,
            Err(error) => {
                ret.write(Err(error));
                crate::runtime::WorkId::NIL
            }
        }
    }
}

impl EPipeModule {
    /// Creates an [`EPipeModule`] backed by the supplied interpreter.
    ///
    /// The module exposes exactly the element builders registered on
    /// `interpreter`; it does not add the default builtin element set.
    #[inline]
    pub fn new(interpreter: EPipeInterpreter<EPipeSize>) -> Self {
        Self {
            interpreter,
            guard: None,
        }
    }

    /// Validates guest command bytes, builds the graph with the injected
    /// interpreter, and schedules the resulting host-only graph.
    #[inline]
    unsafe fn try_run_host_raw(
        &self,
        ret: &'static IntoReturn<Result<()>>,
        command_ptr: *const u8,
        command_len: EPipeSize,
    ) -> Result<crate::runtime::WorkId> {
        let command_bytes = match command_len.try_to_usize() {
            Some(bytes) => bytes,
            None => bail!(InvalidInput, "ePipe command length is too large"),
        };
        self.interpreter
            .resource_policy()
            .admit_command(command_bytes)?;

        // SAFETY: the caller promises a guest-memory range.  Parsing and graph
        // construction finish before this function returns; the host graph
        // retains no reference to the command bytes.
        let bytes = unsafe {
            CURRENT_GUEST.map_slice_with_ptr(command_ptr, command_len)?
        };
        let command = match str::from_utf8(bytes) {
            Ok(command) => command,
            Err(_) => bail!(InvalidData, "command is not valid UTF-8"),
        };
        // The detached path has no guest queue pair, but its host scheduler
        // still allocates one work queue, one deferred-sink queue, and one
        // waker slot per parsed element.  Charge a conservative
        // EPipeEntry-sized unit for each so the same invocation policy
        // bounds both execution modes before graph construction
        // allocates them.
        let parsed_nodes = match super::parser::SeqParser::new().parse(command)
        {
            Ok(plans) => plans.len(),
            Err(error) => {
                super::record_epipe_rejection(
                    super::EPipeRejection::MalformedCommand,
                );
                bail!(InvalidInput, "invalid ePipe command: {error}")
            }
        };
        self.interpreter
            .resource_policy()
            .admit_queue_allocations(&[
                (parsed_nodes, mem::size_of::<EPipeEntry>()),
                (parsed_nodes, mem::size_of::<EPipeEntry>()),
                (parsed_nodes, mem::size_of::<EPipeEntry>()),
            ])?;
        let epipe = self.interpreter.eval(command)?;
        let work = HostEPipeWorkHandle { ret, epipe };
        Ok(crate::runtime::spawn_local_work(work))
    }

    #[inline]
    unsafe fn try_spawn_raw(
        &self,
        ret: &'static IntoReturn<Result<()>>,
        command_ptr: *const u8,
        command_len: EPipeSize,
        bufs_ptr: *mut u64,
        bufs_len: EPipeSize,
        graph_ptr: *const RawLazyGraph<EPipeSize>,
        cq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
        sq_ptr: *const UnsafeCell<RawGuestRing<EPipeEntry, EPipeSize>>,
    ) -> Result<crate::runtime::WorkId> {
        let policy = *self.interpreter.resource_policy();

        // Validate command
        let command = {
            let command_bytes = match command_len.try_to_usize() {
                Some(bytes) => bytes,
                None => {
                    bail!(InvalidInput, "ePipe command length is too large")
                }
            };
            policy.admit_command(command_bytes)?;

            // validate the slice
            // SAFETY: impl u8: Copy
            let data = command_ptr;
            let len = command_len;
            let v = unsafe { CURRENT_GUEST.map_slice_with_ptr(data, len)? };

            // validate the string
            match str::from_utf8(v) {
                Ok(s) => s,
                Err(_) => bail!(InvalidData, "command is not a valid UTF-8"),
            }
        };

        // Validate buffers
        let state = {
            let num_buffers = match bufs_len.try_to_usize() {
                Some(buffers) => buffers,
                None => bail!(InvalidInput, "ePipe buffer count is too large"),
            };
            policy.admit_buffer_pools(num_buffers)?;

            // validate the range
            // SAFETY: impl u8: Copy
            let data = bufs_ptr;
            let len = bufs_len;
            let bufs = unsafe { CURRENT_GUEST.map_slice_with_ptr(data, len)? };

            // register buffers
            // SAFETY: valid memory range
            let mut state = ElementState::try_with_capacity(num_buffers)?;
            for &ptr in bufs {
                let data = ptr.to_usize();
                let raw = ptr::from_ref(unsafe {
                    CURRENT_GUEST.map::<RawEPipeBufQueue, _>(data)?
                })
                .cast_mut();
                let buf = unsafe { EPipeBufQueue::from_guest(raw)? };
                state.register_buffer_pool(buf)?
            }
            state
        };

        // Validate graph
        let graph = {
            // validate memory layout
            let data = graph_ptr;
            let guest = unsafe { *CURRENT_GUEST.map_with_ptr(data)? };
            let graph_nodes = match guest.num_nodes().try_to_usize() {
                Some(nodes) => nodes,
                None => {
                    bail!(InvalidInput, "ePipe graph node count is too large")
                }
            };
            let graph_edges = match guest.num_edges().try_to_usize() {
                Some(edges) => edges,
                None => {
                    bail!(InvalidInput, "ePipe graph edge count is too large")
                }
            };
            policy.admit_graph(graph_nodes, graph_edges)?;
            LazyGraph::from_guest(guest, bufs_len)?
        };
        let num_handlers = graph.num_nodes().to_usize();

        // Validate queue pair
        let cq = unsafe { GuestRing::from_guest(cq_ptr)? };
        let sq = unsafe { GuestRing::from_guest(sq_ptr)? };
        let cq_capacity = match cq.capacity().try_to_usize() {
            Some(entries) => entries,
            None => bail!(InvalidInput, "ePipe completion queue is too large"),
        };
        let sq_capacity = match sq.capacity().try_to_usize() {
            Some(entries) => entries,
            None => bail!(InvalidInput, "ePipe submission queue is too large"),
        };
        policy.admit_queue_allocations(&[
            (cq_capacity, mem::size_of::<EPipeEntry>()),
            (sq_capacity, mem::size_of::<EPipeEntry>()),
            (num_handlers, mem::size_of::<EPipeEntry>()),
        ])?;

        let mut pending = VecDeque::new();
        if pending.try_reserve_exact(num_handlers).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe pending queue")
        }
        let mut handler_elements = Vec::new();
        if handler_elements.try_reserve_exact(num_handlers).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe handler table")
        }
        handler_elements.resize(num_handlers, 0);

        // Build work table
        let table = CallTable(Rc::new(UnsafeCell::new(CallTableInner {
            parent: WorkId::current(),
            cq: GuestWorkQueue::new(cq),
            sq: GuestWorkQueue::new(sq),
            graph,
            pending,
            elements: handler_elements.into(),
            is_submitted: false,
        })));

        // Build handler
        let handler = EPipeWorkHandler { table };

        // Parse the command
        let interpreter = &self.interpreter;
        let epipe = interpreter.eval_with(command, handler, state)?;

        // Spawn
        let work = EPipeWorkHandle { ret, epipe };
        Ok(crate::runtime::spawn_local_work(work))
    }
}

impl crate::runtime::WorkModule for EPipeModule {
    fn start(&mut self, id: crate::runtime::WorkId) -> Result<()> {
        unsafe {
            let guard = crate::builtins::epipe::__link_runtime(id, self)?;
            self.guard = Some(guard)
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::boxed::Box;

    use crate::{
        error::ErrorKind,
        primitive::U64Primitive,
        work_queue::{FIFOWorkQueue, LocalWorkQueue, LocalWorkTable},
    };

    use super::{
        super::runtime::{EPipeInterpreter, tests::*},
        *,
    };

    #[test]
    fn custom_module_keeps_the_interpreter_capability_only() {
        let mut interpreter =
            EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        interpreter.register(super::super::builtins::NoopBuilder::default());

        let mut state = ElementState::default();
        interpreter.build_node("noop", "", &mut state).unwrap();
        let error = match interpreter.build_node("filesrc", "", &mut state) {
            Ok(_) => {
                panic!("an empty interpreter exposed an unregistered builder")
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), &ErrorKind::NotFound);

        let module = EPipeModule::new(interpreter);
        assert!(module.guard.is_none());
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn runtime_builder_injects_a_custom_epipe_module() {
        let interpreter = EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        let runtime = crate::RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(interpreter)
            .unwrap();

        runtime
            .block_on(async { Ok::<_, crate::error::Error>(()) })
            .unwrap();
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn eval_host_completes_without_a_guest_mirror_graph() {
        const COMMAND: &str = "noop";

        let mut host = EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        host.register(super::super::builtins::NoopBuilder::default());
        let runtime = crate::RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(host)
            .unwrap();

        // These zero guest-side budgets would make the mirrored `eval` path
        // reject this one-node graph.  `eval_host` carries only the immutable
        // command across the ABI; the separately configured host policy owns
        // graph, pool, and scheduler admission.
        let guest_policy = super::super::EPipeResourcePolicy::default()
            .with_max_command_bytes(COMMAND.len())
            .with_max_parsed_nodes(0)
            .with_max_graph_nodes(0)
            .with_max_graph_edges(0)
            .with_max_buffer_pools(0)
            .with_max_queue_entries(0)
            .with_max_queue_allocation_bytes(0);

        runtime
            .block_on(async move {
                let command =
                    super::super::handle::EPipeCommand::new_with_policy(
                        guest_policy,
                    )
                    .expect(
                        "guest command construction must stay within policy",
                    );
                assert_eq!(command.resource_policy(), &guest_policy);
                command
                    .eval_host(COMMAND)
                    .await
                    .expect("host-carried graph must complete");
                Ok::<_, crate::error::Error>(())
            })
            .unwrap();
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn eval_host_enforces_host_queue_policy_before_graph_construction() {
        const COMMAND: &str = "once ! count";
        let payload = b"policy probe";
        let policy = super::super::EPipeResourcePolicy::default()
            .with_max_queue_entries(1);

        let mut host = EPipeInterpreter::<EPipeSize>::try_empty()
            .unwrap()
            .with_resource_policy(policy);
        host.register(OnceBuilder {
            data: payload.to_vec(),
        });
        host.register(CountBuilder {
            expected_count: 1,
            expected_bytes: payload.len(),
        });
        let runtime = crate::RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(host)
            .unwrap();

        runtime
            .block_on(async move {
                let error = match super::super::handle::EPipeCommand::new()?
                    .eval_host(COMMAND)
                    .await
                {
                    Ok(()) => panic!("host queue policy unexpectedly passed"),
                    Err(error) => error,
                };
                assert_eq!(error.kind(), &ErrorKind::InvalidInput);
                Ok::<_, crate::error::Error>(())
            })
            .unwrap();
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn eval_host_does_not_fall_back_to_default_element_builders() {
        let host = EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
        let runtime = crate::RuntimeBuilder::try_default()
            .unwrap()
            .build_local_with_epipe(host)
            .unwrap();

        runtime
            .block_on(async move {
                let error = match super::super::handle::EPipeCommand::new()?
                    .eval_host("noop")
                    .await
                {
                    Ok(()) => {
                        panic!("unregistered host element unexpectedly ran")
                    }
                    Err(error) => error,
                };
                assert_eq!(error.kind(), &ErrorKind::NotFound);
                Ok::<_, crate::error::Error>(())
            })
            .unwrap();
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn epipe_with_edma() {
        // spawn
        crate::block_on(async {
            // create an interpreter
            let mut interpreter = EPipeInterpreter::try_empty().unwrap();

            // once
            interpreter.register(OnceBuilder {
                data: b"hello world!".into(),
            });

            // count
            interpreter.register(CountBuilder {
                expected_count: 1,
                expected_bytes: 12,
            });

            // create a queue buffer
            let mut cq = Box::new_zeroed_slice(4096);
            let mut sq = Box::new_zeroed_slice(4096);
            let wq = FIFOWorkQueue::with_capacity(32);

            // create a queue ring
            let mut cq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
            };
            let mut sq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
            };

            // create a queue pair buffers
            let cq = GuestRing::from_host(&mut cq).unwrap();
            let sq = GuestRing::from_host(&mut sq).unwrap();
            let wq = LocalWorkTable::with_capacity(wq, 32);

            // create a queue pair
            let capacity = 2;
            let cq = {
                // create a work completion queue
                let queue = GuestWorkQueue::new(cq);
                LocalWorkTable::with_capacity(queue, capacity)
            };
            let sq = {
                // create a work submission queue
                let queue = GuestWorkQueue::new(sq);
                LocalWorkQueue::new(queue)
            };

            // build guest buffer graph
            let mut graph_host = LazyGraph::default();
            graph_host
                .push_lazy(LazyNode {
                    srcs: &[],
                    sinks: &[0],
                })
                .unwrap();
            graph_host
                .push_lazy(LazyNode {
                    srcs: &[0],
                    sinks: &[0],
                })
                .unwrap();

            // build guest elements
            let mut state = ElementState::default();
            let elements = [
                interpreter.build_node("once", "", &mut state).unwrap(),
                interpreter.build_node("count", "", &mut state).unwrap(),
            ];
            drop(interpreter);

            // build guest buffers
            let mut bufs_host = state.into_bufs();
            let mut bufs_guest: Box<[_]> = bufs_host
                .iter()
                .map(|buf| buf.as_raw().expose_provenance().to_u64())
                .collect();

            let command = "call id=0 ! call id=1";
            let graph_guest = unsafe { graph_host.to_guest() };
            let epipe = unsafe {
                super::super::handle::spawn_unchecked(
                    command,
                    &mut bufs_guest,
                    &mut bufs_host,
                    &graph_guest,
                    &graph_host,
                    elements,
                    cq,
                    sq,
                    wq,
                )
                .unwrap()
            };

            // wait
            epipe.await.unwrap();

            // release
            ::core::mem::drop((command, bufs_host, graph_host));
            Ok(())
        });
    }
}
