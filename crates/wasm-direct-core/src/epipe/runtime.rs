extern crate alloc;

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use futures::future::FusedFuture;
use pin_project::pin_project;
use serde_json::Value;

use crate::{
    default::TryDefault,
    error::{bail, error},
    primitive::{BigPrimitive, ShortPrimitive, U64Primitive},
    result::Result,
    work_queue::{
        FIFOWorkQueue, LocalWorkTable, LocalWorkTableContext, WorkQueue,
        WorkTable,
    },
};

use super::{
    buf::{EPipeBuf, EPipeBufQueue},
    element::{
        DynElement, EPipeHandler, Element, ElementBuilder, ElementFeedResult,
        ElementList, ElementResult, ElementState, NopHandler,
    },
    graph::{AsGraph, ElementGraph, ElementNode, ElementSink, ElementSrc},
};

/// An owned dynamic `ePipe` instance.
pub type DynEPipe<U = usize, H = NopHandler> =
    EPipe<'static, U, H, ElementGraph<U>, Box<[DynElement<U>]>>;

struct EPipeSinkEntry<U> {
    src_id: U,
    sink_id: U,
    buf_id: U,
    buf: EPipeBuf,
    is_suspended: bool,
}

/// An `ePipe` instance state.
#[pin_project]
pub struct EPipeState<'a, U, G: ?Sized, E: ?Sized> {
    graph: &'a mut G,
    #[pin]
    elements: Pin<&'a mut E>,

    // state
    bufs: &'a [EPipeBufQueue],
    sinks: &'a mut VecDeque<EPipeSinkEntry<U>>,
    work_queue: Pin<&'a mut LocalWorkTableContext<'a, FIFOWorkQueue<U, U>>>,
}

impl<U, G, E> EPipeState<'_, U, G, E>
where
    E: ElementList<U>,
    G: AsGraph<ElementSrc<U>, ElementSink<U>, U>,
    U: BigPrimitive + ShortPrimitive + U64Primitive,
{
    /// Feeds the buffer to the next task, assuming the work on the `id` element
    /// is finished.
    ///
    /// # Safety
    ///
    /// The `id` must be valid.
    #[inline]
    pub unsafe fn feed_next(
        &mut self,
        id: U,
        buf: Option<EPipeBuf>,
    ) -> Result<()> {
        // get element
        debug_assert!(id < self.graph.num_nodes());
        let node = unsafe { self.graph.get(id) };

        for sink in node.sinks {
            // feed
            let sink_id = sink.node_id();
            if let Some(buf_id) = sink.buf_id()
                && let Some(ref buf) = buf
            {
                let buf = match buf.try_clone() {
                    Some(buf) => buf,
                    None => bail!(OutOfMemory, "too many buffer replicas"),
                };
                // SAFETY: the `sink_id` from the graph is always valid
                match unsafe {
                    self.elements
                        .as_mut()
                        .get_element_mut(sink_id)
                        .feed(buf_id, buf)
                } {
                    ElementFeedResult::Continue => {}
                    ElementFeedResult::Retry(buf) => unsafe {
                        self.sinks.push_back(EPipeSinkEntry {
                            src_id: id,
                            sink_id,
                            buf_id,
                            buf,
                            is_suspended: self
                                .work_queue
                                .as_mut()
                                .as_mut()
                                .suspend(id),
                        });
                        continue;
                    },
                }
            }

            // wake
            // SAFETY: The entry is not in the queue yet. This means that there
            // is at least one free space.
            unsafe { self.work_queue.as_mut().enqueue_unchecked(sink_id) }
        }
        Ok(())
    }

    /// Access to an existing buffer, keeping the reference count.
    #[inline]
    pub fn take_buf(
        &self,
        buf_id: U,
        buf_index: U,
        buf_size: U,
    ) -> Result<EPipeBuf> {
        // get buffer queue
        let buf_id = buf_id.to_usize();
        debug_assert!(buf_id < self.bufs.len());
        let buf_queue = &self.bufs[buf_id];

        // validate buffer
        // SAFETY: valid buffer queue
        let buf_index = buf_index.to_u64();
        let buf_size = buf_size.to_u64();
        match unsafe { buf_queue.get_raw(buf_index, buf_size) } {
            Some(buf) => Ok(buf),
            None => {
                bail!(NotFound, "no such buffer: {buf_id}[{buf_index}]")
            }
        }
    }
}

/// An `ePipe` instance.
#[pin_project]
pub struct EPipe<
    'a,
    U = usize,
    H = NopHandler,
    G = &'a mut ElementGraph<U>,
    E = &'a mut [Pin<&'a mut dyn Element<U>>],
> {
    _lifetime: PhantomData<&'a ()>,
    graph: G,
    #[pin]
    elements: E,
    #[pin]
    handler: H,

    // state
    bufs: Vec<EPipeBufQueue>,
    sinks: VecDeque<EPipeSinkEntry<U>>,
    /// One cached waker per element. Building a waker allocates a work-queue
    /// entry, and the batch-poll loop is the transport's per-chunk hot path,
    /// so each element's waker is built once and reused for every poll.
    wakers: Vec<Option<Waker>>,
    #[pin]
    work_queue: LocalWorkTable<FIFOWorkQueue<U, U>>,
}

impl<'a, H, U, G, E> EPipe<'a, U, H, G, E>
where
    G: AsGraph<ElementSrc<U>, ElementSink<U>, U>,
    E: ElementList<U>,
    U: ShortPrimitive,
{
    /// Creates a new [`EPipe`] with given `graph` and `elements`.
    ///
    /// # Panics
    ///
    /// Panics if runtime-state allocation fails. Guest-controlled construction
    /// uses [`Self::try_new`], which returns a typed error instead.
    #[inline]
    pub fn new(
        graph: G,
        elements: E,
        handler: H,
        state: ElementState<U>,
    ) -> Self {
        match Self::try_new(graph, elements, handler, state) {
            Ok(epipe) => epipe,
            Err(_) => panic!("cannot allocate ePipe runtime state"),
        }
    }

    /// Attempts to create a new [`EPipe`] with fallible runtime-state
    /// allocation.
    pub fn try_new(
        graph: G,
        elements: E,
        handler: H,
        state: ElementState<U>,
    ) -> Result<Self> {
        // validate
        let num_elements = elements.num_elements();
        debug_assert!(
            num_elements <= graph.num_nodes(),
            "the number of nodes must be equal or greater than the number of elements"
        );

        // create a work queue
        let mut work_queue = FIFOWorkQueue::try_with_capacity(num_elements)?;

        // register entrypoints
        for id in U::ZERO..num_elements {
            // SAFETY: valid `id` range
            let node = unsafe { graph.get(id) };
            if node.srcs.is_empty() {
                // SAFETY: the number of entrypoints must be less or equal than
                // the work queue
                unsafe {
                    let wq = Pin::new_unchecked(&mut work_queue);
                    wq.enqueue_unchecked(id)
                }
            }
        }
        let work_queue =
            LocalWorkTable::try_with_capacity(work_queue, num_elements)?;

        // unpack the state
        let bufs = state.into_bufs();
        let capacity = num_elements.to_usize();
        let mut sinks = VecDeque::new();
        if sinks.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe deferred-sink queue")
        }
        let mut wakers = Vec::new();
        if wakers.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe waker table")
        }
        wakers.resize_with(capacity, || None);

        // initialize
        Ok(Self {
            _lifetime: PhantomData,
            graph,
            elements,
            handler,
            // state
            bufs,
            sinks,
            wakers,
            work_queue,
        })
    }
}

impl<'a, H, U, G, E> Future for EPipe<'a, U, H, G, E>
where
    G: AsGraph<ElementSrc<U>, ElementSink<U>, U>,
    E: ElementList<U>,
    H: EPipeHandler<U>,
    U: ShortPrimitive,
{
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!("entered");

        let this = self.project();
        let wakers = this.wakers;

        // enter
        let wq = this.work_queue.enter();

        // handle
        let mut handler = this.handler;
        let mut state = EPipeState {
            graph: this.graph,
            elements: this.elements,
            bufs: this.bufs,
            sinks: this.sinks,
            work_queue: pin!(wq),
        };
        if let Err(error) = handler.as_mut().poll(&mut state) {
            return Poll::Ready(Err(error));
        }

        let EPipeState {
            graph,
            mut elements,
            bufs: _,
            sinks,
            work_queue: mut wq,
        } = state;

        // feed again
        for _ in 0..sinks.len() {
            let EPipeSinkEntry {
                src_id: id,
                sink_id,
                buf_id,
                buf,
                is_suspended,
            } = unsafe { sinks.pop_front().unwrap_unchecked() };

            // SAFETY: the `sink_id` from the `sinks` is always valid
            match unsafe {
                elements.as_mut().get_element_mut(sink_id).feed(buf_id, buf)
            } {
                ElementFeedResult::Continue => unsafe {
                    // resume
                    if is_suspended {
                        // SAFETY: The entry is not in the queue yet. This means
                        // that there is at least one free space.
                        wq.as_mut().enqueue_unchecked(id)
                    }

                    // wake
                    // SAFETY: The entry is not in the queue yet. This means
                    // that there is at least one free space.
                    wq.as_mut().enqueue_unchecked(sink_id)
                },
                ElementFeedResult::Retry(buf) => {
                    sinks.push_back(EPipeSinkEntry {
                        src_id: id,
                        sink_id,
                        buf_id,
                        buf,
                        is_suspended,
                    })
                }
            }
        }

        // batch poll
        let mut will_wake = false;
        for _ in U::ZERO..wq.len() {
            // next entry
            let id = match wq.as_mut().dequeue() {
                Some(id) => id,
                None => break,
            };

            // enter tracing
            // SAFETY: the `id` from the work queue is always valid
            #[cfg(feature = "tracing-debug")]
            let span = ::tracing::span!(
                ::tracing::Level::DEBUG,
                "element",
                id = id.to_usize(),
                name = unsafe { elements.get_element(id).name() },
            );

            #[cfg(feature = "tracing-debug")]
            let enter = span.enter();

            // try polling
            // SAFETY: the `id` from the work queue is always valid
            let element = unsafe { elements.as_mut().get_element_mut(id) };
            match {
                // one cached waker per element (see the field docs)
                let waker = wakers[id.to_usize()]
                    .get_or_insert_with(|| wq.create_waker(id));
                let mut cx = Context::from_waker(waker);
                element.poll(&mut cx)
            } {
                Poll::Pending => {
                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("retry");
                        will_wake = true;
                    } else {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("pending");
                    }
                }
                Poll::Ready(Ok(ElementResult::Ready(buf))) => {
                    // SAFETY: the `id` from the work queue is always valid
                    let node = unsafe { graph.get(id) };
                    for sink in node.sinks {
                        // feed
                        let sink_id = sink.node_id();
                        if let Some(buf_id) = sink.buf_id() {
                            let buf = match buf.try_clone() {
                                Some(buf) => buf,
                                None => {
                                    return Poll::Ready(Err(error!(
                                        OutOfMemory,
                                        "too many buffer replicas"
                                    )));
                                }
                            };

                            // SAFETY: the `sink_id` from the graph is always
                            // valid
                            match unsafe {
                                elements
                                    .as_mut()
                                    .get_element_mut(sink_id)
                                    .feed(buf_id, buf)
                            } {
                                ElementFeedResult::Continue => {}
                                ElementFeedResult::Retry(buf) => unsafe {
                                    sinks.push_back(EPipeSinkEntry {
                                        src_id: id,
                                        sink_id,
                                        buf_id,
                                        buf,
                                        is_suspended: wq.as_mut().suspend(id),
                                    });
                                    continue;
                                },
                            }
                        }

                        // wake
                        // SAFETY: The entry is not in the queue yet. This means
                        // that there is at least one free space.
                        unsafe { wq.as_mut().enqueue_unchecked(sink_id) }
                    }

                    // wake current
                    will_wake = true;

                    if cfg!(feature = "tracing-debug") {
                        if unsafe { wq.will_wake(id) } {
                            #[cfg(feature = "tracing-debug")]
                            ::tracing::debug!("continue-busy");
                        } else {
                            #[cfg(feature = "tracing-debug")]
                            ::tracing::debug!("continue");
                        }
                    }
                }
                Poll::Ready(Ok(ElementResult::Fuse)) => {
                    // SAFETY: the `id` from the work queue is always valid
                    let node = unsafe { graph.get(id) };
                    for sink in node.sinks {
                        // feed
                        let sink_id = sink.node_id();

                        // wake
                        // SAFETY: The entry is not in the queue yet. This means
                        // that there is at least one free space.
                        unsafe { wq.as_mut().enqueue_unchecked(sink_id) }
                    }

                    // wake current
                    will_wake = true;

                    if cfg!(feature = "tracing-debug") {
                        if unsafe { wq.will_wake(id) } {
                            #[cfg(feature = "tracing-debug")]
                            ::tracing::debug!("fuse-busy");
                        } else {
                            #[cfg(feature = "tracing-debug")]
                            ::tracing::debug!("fuse");
                        }
                    }
                }
                Poll::Ready(Ok(ElementResult::Consumed)) => {
                    if unsafe { wq.will_wake(id) } {
                        #[cfg(feature = "tracing-debug")]
                        ::tracing::debug!("consume-busy");
                        will_wake = true;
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
                    ::tracing::warn!(
                        "failed to poll an element[{id}]: {error}"
                    );
                    return Poll::Ready(Err(error));
                }
            }

            // exit tracing
            #[cfg(feature = "tracing-debug")]
            drop(enter)
        }

        // wake current
        if will_wake {
            cx.waker().wake_by_ref()
        }

        let is_handle_busy = handler.is_busy();
        if wq.is_empty() && !is_handle_busy {
            // break
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("completed");
            Poll::Ready(Ok(()))
        } else if cfg!(feature = "tracing-debug") && is_handle_busy {
            // yield
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("yield-to-handle");
            Poll::Pending
        } else if cfg!(feature = "tracing-debug") && will_wake {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("yield");
            Poll::Pending
        } else {
            #[cfg(feature = "tracing-debug")]
            ::tracing::debug!("pending");
            Poll::Pending
        }
    }
}

impl<H, U, G, E> FusedFuture for EPipe<'_, U, H, G, E>
where
    G: AsGraph<ElementSrc<U>, ElementSink<U>, U>,
    E: ElementList<U>,
    H: EPipeHandler<U>,
    U: ShortPrimitive,
{
    #[inline]
    fn is_terminated(&self) -> bool {
        self.work_queue.is_empty() && !self.handler.is_busy()
    }
}

/// A standalone `ePipe` builder.
pub struct EPipeBuilder<U = usize> {
    builders: Vec<Box<dyn ElementBuilder<U>>>,
}

impl<U> TryDefault for EPipeBuilder<U>
where
    U: BigPrimitive + 'static,
{
    #[inline]
    fn try_default() -> Result<Self> {
        #[cfg_attr(
            not(feature = "epipe-runtime"),
            expect(
                unused_mut,
                reason = "the builtin link step below takes the \
builder by unique reference, and that step reaches a build that turns \
`epipe-runtime` on"
            )
        )]
        let mut this = Self::try_empty()?;
        #[cfg(feature = "epipe-runtime")]
        super::builtins::link(&mut this);
        Ok(this)
    }

    #[inline]
    fn try_empty() -> Result<Self> {
        Ok(Self {
            builders: Default::default(),
        })
    }
}

impl<U> EPipeBuilder<U> {
    /// Creates a new [`DynElement`] with given identifier and decoded
    /// arguments.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "build_node",
        level = tracing::Level::INFO,
        skip(self, state),
    ))]
    pub fn build_node_with(
        &self,
        kind: &str,
        args: Value,
        state: &mut ElementState<U>,
    ) -> Result<DynElement<U>> {
        match self.builders.iter().find(|builder| builder.name() == kind) {
            Some(builder) => {
                // validate the sources
                let min_srcs = builder.num_srcs();
                let last_sinks = state.last_buf_sinks().len();
                if min_srcs > last_sinks {
                    bail!(
                        InvalidInput,
                        "insufficient {kind:?} source buffers: expected {min_srcs} buffers, but given {last_sinks}"
                    )
                }

                // instantiate
                state.with(|ctx| builder.instantiate(args, ctx))
            }
            None => bail!(NotFound, "node kind {kind:?} not found"),
        }
    }

    /// Registers an [`ElementBuilder`].
    ///
    /// A builder that carries the same identifier as a registered one is
    /// replaced.
    #[inline]
    pub fn register<T>(&mut self, builder: T)
    where
        T: ElementBuilder<U> + 'static,
    {
        self.register_dyn(Box::new(builder))
    }

    #[inline]
    fn register_dyn(&mut self, builder: Box<dyn ElementBuilder<U>>) {
        match self
            .builders
            .iter()
            .position(|registered| registered.name() == builder.name())
        {
            Some(index) => self.builders[index] = builder,
            None => self.builders.push(builder),
        }
    }

    #[inline]
    pub(super) fn reserve_exact(&mut self, additional: usize) {
        self.builders.reserve_exact(additional)
    }
}

/// A standalone `ePipe` interpreter.
#[cfg(feature = "epipe-parser")]
pub struct EPipeInterpreter<U = usize> {
    builder: EPipeBuilder<U>,
    // parsers
    parser_args: ::core::cell::OnceCell<super::parser::ArgsParser>,
    parser_seq: ::core::cell::OnceCell<super::parser::SeqParser>,
}

#[cfg(feature = "epipe-parser")]
impl<U> TryDefault for EPipeInterpreter<U>
where
    U: BigPrimitive + 'static,
{
    #[inline]
    fn try_default() -> Result<Self> {
        Ok(Self {
            builder: EPipeBuilder::try_default()?,
            parser_args: Default::default(),
            parser_seq: Default::default(),
        })
    }

    #[inline]
    fn try_empty() -> Result<Self> {
        Ok(Self {
            builder: EPipeBuilder::try_empty()?,
            parser_args: Default::default(),
            parser_seq: Default::default(),
        })
    }

    #[inline]
    fn try_full() -> Result<Self> {
        Ok(Self {
            builder: EPipeBuilder::try_full()?,
            parser_args: Default::default(),
            parser_seq: Default::default(),
        })
    }
}

#[cfg(feature = "epipe-parser")]
const impl<U> ::core::ops::Deref for EPipeInterpreter<U> {
    type Target = EPipeBuilder<U>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.builder
    }
}

#[cfg(feature = "epipe-parser")]
const impl<U> ::core::ops::DerefMut for EPipeInterpreter<U> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.builder
    }
}

#[cfg(feature = "epipe-parser")]
impl<U> EPipeInterpreter<U> {
    /// Creates an empty [`EPipeInterpreter`].
    ///
    /// Unlike [`TryDefault::try_default`], this constructor does not register
    /// any builtin element builders. Callers can therefore expose only the
    /// element capabilities that they explicitly [`EPipeBuilder::register`].
    #[inline]
    pub fn try_empty() -> Result<Self>
    where
        U: BigPrimitive + 'static,
    {
        <Self as TryDefault>::try_empty()
    }

    /// Creates a new [`EPipeInterpreter`] with given `builder`.
    #[inline]
    pub fn new(builder: EPipeBuilder<U>) -> Self {
        Self {
            builder,
            // parsers
            parser_args: Default::default(),
            parser_seq: Default::default(),
        }
    }

    /// Creates a new [`DynElement`] with given identifier and arguments.
    pub fn build_node(
        &self,
        kind: &str,
        args: &str,
        state: &mut ElementState<U>,
    ) -> Result<DynElement<U>> {
        // parse arguments
        let args = if args.is_empty() {
            Value::Object(Default::default())
        } else {
            let parser = self.parser_args.get_or_init(Default::default);
            match parser.parse(args) {
                Ok(object) => object.to_json()?,
                Err(error) => {
                    bail!(InvalidInput, "invalid argument format: {error}")
                }
            }
        };

        // build
        self.builder.build_node_with(kind, args, state)
    }

    /// Returns the count of links.
    #[inline]
    pub fn calculate_links(&self, command: &str) -> usize {
        command.as_bytes().iter().filter(|&&b| b == b'!').count()
    }

    /// Builds a [`DynEPipe`] with given `command`.
    #[inline]
    pub fn eval(&self, command: &str) -> Result<DynEPipe<U>>
    where
        U: BigPrimitive + ShortPrimitive,
    {
        // create a shared context
        let state = ElementState::default();

        let handler = NopHandler::default();
        self.eval_with(command, handler, state)
    }

    /// Builds a [`DynEPipe`] with given `command` and `handler`.
    pub fn eval_with<H>(
        &self,
        command: &str,
        mut handler: H,
        mut state: ElementState<U>,
    ) -> Result<DynEPipe<U, H>>
    where
        H: EPipeHandler<U>,
        U: BigPrimitive + ShortPrimitive,
    {
        use crate::primitive::Primitive;

        // parse the command
        let parser = self.parser_seq.get_or_init(Default::default);
        let plans = match parser.parse(command) {
            Ok(plans) => plans,
            Err(error) => {
                bail!(InvalidInput, "invalid argument format: {error}")
            }
        };

        // prepare heap space
        let mut elements = Vec::new();
        if elements.try_reserve_exact(plans.len()).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe element table")
        }
        let mut graph = ElementGraph::default();

        // build a pipeline
        let mut last_bufs = Vec::with_capacity(1);
        let mut last_src = false;
        let mut last_sink: Option<ElementSrc<U>> = None;
        let mut node_id = U::ZERO;
        for super::parser::Plan { kind, ptr, args } in plans {
            // inspect a node metadata
            if kind.is_empty() {
                bail!(InvalidInput, "missing node kind")
            }

            let element = if ptr {
                // References are part of the grammar but do not yet have
                // runtime semantics. Reject them as typed input errors rather
                // than reaching an unconditional panic in a host process.
                if !args.is_empty() {
                    bail!(InvalidInput, "cannot use arguments on a reference")
                }
                bail!(InvalidInput, "ePipe node references are not supported")
            } else if kind == "call" {
                #[derive(::serde::Deserialize)]
                #[serde(rename_all = "kebab-case")]
                struct Call {
                    id: ::byte_unit::Byte,
                }

                // validate arguments
                let args = args.to_json()?;
                let Call { id } = ::serde_json::from_value(args)?;
                let handler_id = U::from_usize(id.as_u64().to_usize_or_max());
                let element_id = node_id;

                // build a node
                state.with(|ctx| {
                    handler.instantiate(element_id, handler_id, ctx)
                })?
            } else {
                // build a node
                let args = args.to_json()?;
                self.build_node_with(kind, args, &mut state)?
            };

            // get node ID
            let sink = {
                let id = node_id;
                node_id = node_id.add(U::ONE);
                id
            };

            // link: [src] -> sink
            if let Some(src) = last_sink {
                if last_bufs.is_empty() {
                    // another entrypoint
                    let srcs = &mut [];
                    let sinks = &[ElementSink::without_buf(sink)];
                    graph.push_element(ElementNode { srcs, sinks })?
                } else {
                    // link
                    let buf_id = U::ZERO;
                    let srcs: &mut [_] =
                        if last_src { &mut [src] } else { &mut [] };
                    let sinks = &[ElementSink::with_buf(sink, buf_id)];
                    graph.push_element(ElementNode { srcs, sinks })?
                }
            }

            // link: src -> [sink]
            last_bufs.clear();
            let new_bufs = state.last_buf_sinks();
            if last_bufs.try_reserve(new_bufs.len()).is_err() {
                bail!(OutOfMemory, "cannot allocate ePipe link scratch space")
            }
            last_bufs.extend_from_slice(new_bufs);
            last_src = last_sink.is_some();
            last_sink = Some(ElementSrc::new(sink));

            // register
            elements.push(element)
        }

        // fuse
        let srcs = last_sink.as_mut_slice();
        let sinks = &[];
        graph.push_element(ElementNode { srcs, sinks })?;

        // build handlers
        handler.build()?;

        // complete
        let elements = elements.into();
        EPipe::try_new(graph, elements, handler, state)
    }
}

#[cfg(all(feature = "runtime", test))]
pub(super) mod tests {
    extern crate alloc;

    use alloc::vec;
    use core::{
        pin::{Pin, pin},
        task::{Context, Poll},
    };

    use serde_json::Value;

    use crate::{
        buf::{Buf, BufDyn},
        error::ErrorKind,
        primitive::Primitive,
    };

    use super::{
        super::{
            buf::{EPipeBuf, EPipeBufQueue},
            element::ElementContext,
        },
        *,
    };

    pub(crate) struct OnceBuilder {
        pub(crate) data: Vec<u8>,
    }

    impl<U> ElementBuilder<U, OnceElement> for OnceBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        fn instantiate(
            &self,
            _args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<OnceElement> {
            let chunk_size = self.data.len().next_power_of_two();
            let queue_size = 2;
            let sink = ctx.create_buffer_pool(chunk_size, queue_size)?;

            Ok(OnceElement {
                data: Some(self.data.clone()),
                sink,
            })
        }

        #[inline]
        fn name(&self) -> &str {
            "once"
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            0
        }
    }

    impl<U> ElementBuilder<U> for OnceBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        #[inline]
        fn instantiate(
            &self,
            args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<DynElement<U>> {
            let element =
                ElementBuilder::<U, OnceElement>::instantiate(self, args, ctx)?;
            Ok(Box::pin(element))
        }

        #[inline]
        fn name(&self) -> &str {
            ElementBuilder::<U, OnceElement>::name(self)
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            ElementBuilder::<U, OnceElement>::num_srcs(self)
        }
    }

    struct OnceElement {
        data: Option<Vec<u8>>,
        sink: EPipeBufQueue,
    }

    impl<U> Element<U> for OnceElement
    where
        U: Primitive,
    {
        #[inline]
        fn feed(
            self: Pin<&mut Self>,
            index: U,
            src: EPipeBuf,
        ) -> ElementFeedResult {
            let _ = (index, src);
            ElementFeedResult::Continue // consume
        }

        #[inline]
        fn name(&self) -> &str {
            "once"
        }
    }

    impl Future for OnceElement {
        type Output = Result<ElementResult>;

        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            match self.data.take() {
                Some(data) => match self.sink.try_alloc() {
                    Ok(mut sink) => {
                        sink.extend_from_slice(&data).unwrap();
                        cx.waker().wake_by_ref(); // requeue
                        Poll::Ready(Ok(ElementResult::Ready(sink.freeze())))
                    }
                    Err(_) => {
                        // try again
                        self.data = Some(data);
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                },
                None => Poll::Ready(Ok(ElementResult::Fuse)),
            }
        }
    }

    pub(crate) struct RepeatBuilder {
        count: usize,
        data: Vec<u8>,
    }

    impl<U> ElementBuilder<U, RepeatElement> for RepeatBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        fn instantiate(
            &self,
            _args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<RepeatElement> {
            let chunk_size = self.data.len().next_power_of_two();
            let queue_size = 2;
            let sink = ctx.create_buffer_pool(chunk_size, queue_size)?;

            Ok(RepeatElement {
                count: self.count,
                data: self.data.clone(),
                sink,
            })
        }

        #[inline]
        fn name(&self) -> &str {
            "repeat"
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            0
        }
    }

    impl<U> ElementBuilder<U> for RepeatBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        #[inline]
        fn instantiate(
            &self,
            args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<DynElement<U>> {
            let element = ElementBuilder::<U, RepeatElement>::instantiate(
                self, args, ctx,
            )?;
            Ok(Box::pin(element))
        }

        #[inline]
        fn name(&self) -> &str {
            ElementBuilder::<U, RepeatElement>::name(self)
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            ElementBuilder::<U, RepeatElement>::num_srcs(self)
        }
    }

    struct RepeatElement {
        count: usize,
        data: Vec<u8>,
        sink: EPipeBufQueue,
    }

    impl<U> Element<U> for RepeatElement
    where
        U: Primitive,
    {
        #[inline]
        fn feed(
            self: Pin<&mut Self>,
            index: U,
            src: EPipeBuf,
        ) -> ElementFeedResult {
            let _ = (index, src);
            ElementFeedResult::Continue // consume
        }

        #[inline]
        fn name(&self) -> &str {
            "repeat"
        }
    }

    impl Future for RepeatElement {
        type Output = Result<ElementResult>;

        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if self.count == 0 {
                return Poll::Ready(Ok(ElementResult::Fuse));
            }

            match self.sink.try_alloc() {
                Ok(mut sink) => {
                    let data = self.data.clone();
                    sink.extend_from_slice(&data).unwrap();
                    cx.waker().wake_by_ref(); // requeue
                    self.count -= 1;
                    Poll::Ready(Ok(ElementResult::Ready(sink.freeze())))
                }
                Err(_) => {
                    // try again
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }

    pub(crate) struct DelayBuilder {
        count: usize,
    }

    impl<U> ElementBuilder<U, DelayElement> for DelayBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        fn instantiate(
            &self,
            _args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<DelayElement> {
            ctx.link_buffer_pools()?;
            Ok(DelayElement {
                count: self.count,
                elapsed: 0,
                src: None,
            })
        }

        #[inline]
        fn name(&self) -> &str {
            "delay"
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            1
        }
    }

    impl<U> ElementBuilder<U> for DelayBuilder
    where
        U: BigPrimitive + ShortPrimitive,
    {
        #[inline]
        fn instantiate(
            &self,
            args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<DynElement<U>> {
            let element = ElementBuilder::<U, DelayElement>::instantiate(
                self, args, ctx,
            )?;
            Ok(Box::pin(element))
        }

        #[inline]
        fn name(&self) -> &str {
            ElementBuilder::<U, DelayElement>::name(self)
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            ElementBuilder::<U, DelayElement>::num_srcs(self)
        }
    }

    struct DelayElement {
        count: usize,
        elapsed: usize,
        src: Option<EPipeBuf>,
    }

    impl<U> Element<U> for DelayElement
    where
        U: Primitive,
    {
        #[inline]
        fn feed(
            mut self: Pin<&mut Self>,
            index: U,
            src: EPipeBuf,
        ) -> ElementFeedResult {
            if index != U::ZERO {
                return ElementFeedResult::Continue; // consumed
            }

            if self.src.is_some() {
                return ElementFeedResult::Retry(src);
            }

            self.src = Some(src);
            self.elapsed = 0;
            ElementFeedResult::Continue
        }

        #[inline]
        fn name(&self) -> &str {
            "delay"
        }
    }

    impl Future for DelayElement {
        type Output = Result<ElementResult>;

        #[inline]
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if self.count == self.elapsed {
                match self.src.take() {
                    Some(chunk) => {
                        return Poll::Ready(Ok(ElementResult::Ready(chunk)));
                    }
                    None => return Poll::Ready(Ok(ElementResult::Fuse)),
                }
            }
            self.elapsed += 1;

            // try again
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    pub(crate) struct CountBuilder {
        pub(crate) expected_count: usize,
        pub(crate) expected_bytes: usize,
    }

    impl<U> ElementBuilder<U, CountElement> for CountBuilder
    where
        U: Primitive,
    {
        fn instantiate(
            &self,
            _args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<CountElement> {
            ctx.link_buffer_pools()?;
            Ok(CountElement {
                src: None,
                count: 0,
                expected_count: self.expected_count,
                expected_bytes: self.expected_bytes,
                total_bytes: 0,
            })
        }

        #[inline]
        fn name(&self) -> &str {
            "count"
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            1
        }
    }

    impl<U> ElementBuilder<U> for CountBuilder
    where
        U: Primitive,
    {
        #[inline]
        fn instantiate(
            &self,
            args: Value,
            ctx: &mut ElementContext<U>,
        ) -> Result<DynElement<U>> {
            let element = ElementBuilder::<U, CountElement>::instantiate(
                self, args, ctx,
            )?;
            Ok(Box::pin(element))
        }

        #[inline]
        fn name(&self) -> &str {
            ElementBuilder::<U, CountElement>::name(self)
        }

        #[inline]
        fn num_srcs(&self) -> usize {
            ElementBuilder::<U, CountElement>::num_srcs(self)
        }
    }

    struct CountElement {
        src: Option<EPipeBuf>,
        count: usize,
        expected_count: usize,
        total_bytes: usize,
        expected_bytes: usize,
    }

    impl<U> Element<U> for CountElement
    where
        U: Primitive,
    {
        #[inline]
        fn feed(
            mut self: Pin<&mut Self>,
            index: U,
            src: EPipeBuf,
        ) -> ElementFeedResult {
            if index != U::ZERO {
                return ElementFeedResult::Continue; // consumed
            }

            if self.src.is_some() {
                return ElementFeedResult::Retry(src);
            }

            self.src = Some(src);
            ElementFeedResult::Continue
        }

        #[inline]
        fn name(&self) -> &str {
            "count"
        }
    }

    impl Future for CountElement {
        type Output = Result<ElementResult>;

        #[inline]
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            let src = match self.src.take() {
                Some(src) => src,
                None => return Poll::Ready(Ok(ElementResult::Fuse)),
            };

            self.count = self.count.strict_add(1);
            self.total_bytes = self.total_bytes.strict_add(src.len());

            let _ = cx;
            Poll::Ready(Ok(ElementResult::Ready(src)))
        }
    }

    impl Drop for CountElement {
        #[inline]
        fn drop(&mut self) {
            let &mut Self {
                src: _,
                count,
                expected_count,
                total_bytes,
                expected_bytes,
            } = self;

            // validate
            assert_eq!(count, expected_count);
            assert_eq!(total_bytes, expected_bytes);
        }
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn epipe_in_closure() {
        // create a shared context
        let mut state = ElementState::default();

        // once
        let args = Default::default();
        let once: OnceElement = state
            .with(|ctx| {
                OnceBuilder {
                    data: b"hello world!".into(),
                }
                .instantiate(args, ctx)
            })
            .unwrap();

        // count
        let args = Default::default();
        let count: CountElement = state
            .with(|ctx| {
                CountBuilder {
                    expected_count: 1,
                    expected_bytes: 12,
                }
                .instantiate(args, ctx)
            })
            .unwrap();

        // once ! count
        let mut elements: [Pin<&mut dyn Element>; 2] =
            [pin!(once), pin!(count)];

        // collect topology
        let mut graph = ElementGraph::with_capacity(elements.len());
        graph
            .push_element(ElementNode {
                srcs: &mut [], // entrypoint
                sinks: &[ElementSink::with_buf(1, 0)],
            })
            .unwrap();
        graph
            .push_element(ElementNode {
                srcs: &mut [ElementSrc::new(0)],
                sinks: &[], // fuse
            })
            .unwrap();

        // wait
        let handler = NopHandler::default();
        let epipe = EPipe::new(&graph, &mut elements, handler, state);
        crate::block_on(epipe)
    }

    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn epipe_reports_terminated_after_ready() {
        let state = ElementState::default();
        let graph = ElementGraph::<usize>::with_capacity(0);
        let elements: Box<[DynElement<usize>]> = Vec::new().into_boxed_slice();
        let handler = NopHandler::default();
        let mut epipe = pin!(EPipe::new(graph, elements, handler, state));

        let runtime = crate::runtime::LocalRuntime::try_default().unwrap();
        assert!(runtime.block_on(epipe.as_mut()).is_ok());
        assert!(epipe.is_terminated());
    }

    /// Every malformed command is refused as typed input.
    ///
    /// The empty command names no node, `!` parses as none, and `count`
    /// names a node that no source feeds, so all three answer
    /// `ErrorKind::InvalidInput`. Asserting the kind rather than `is_err`
    /// alone is what separates those three refusals from an interpreter that
    /// ran far enough to fail somewhere else.
    #[cfg(feature = "epipe-parser")]
    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn epipe_parser() {
        // mut create an interpreter
        let mut interpreter = EPipeInterpreter::<usize>::try_empty().unwrap();

        // once
        interpreter.register(OnceBuilder {
            data: b"hello world!".into(),
        });

        // count
        interpreter.register(CountBuilder {
            expected_count: 1,
            expected_bytes: 12,
        });

        // validate
        for command in ["", "!", "count"] {
            let error = interpreter
                .eval(command)
                .err()
                .unwrap_or_else(|| panic!("`{command}` must be refused"));
            assert_eq!(
                error.kind(),
                &ErrorKind::InvalidInput,
                "`{command}` answers {:?}",
                error.kind(),
            );
        }
    }

    #[cfg(feature = "epipe-parser")]
    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    #[test]
    fn epipe_with_command() {
        // create an interpreter
        let mut interpreter = EPipeInterpreter::<usize>::try_default().unwrap();

        // repeat
        interpreter.register(RepeatBuilder {
            count: 3,
            data: b"hello world!".into(),
        });

        // delay
        interpreter.register(DelayBuilder { count: 5 });

        // count
        interpreter.register(CountBuilder {
            expected_count: 3,
            expected_bytes: 36,
        });

        // wait
        crate::block_on(async move {
            let epipe =
                interpreter.eval("repeat ! delay ! count ! count").unwrap();
            epipe.await
        })
    }
}
