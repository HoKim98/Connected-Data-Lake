use std::{
    cell::UnsafeCell,
    io,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{StreamExt, future::FusedFuture};
use pin_project::pin_project;
use wasm_direct_async_runtime::{dma::task::JoinHandle, ops, pipe};
use wasm_direct_plugin::sdk::Plugin;
use wasm_direct_runtime_wasmtime::{GlobalRuntime, RuntimeEvent, RuntimeState};

use crate::{
    metrics::{Metrics, Weight},
    proto::{Handler, HandlerFactory},
};

const WORKER_CAPACITY: u16 = 256;

/// A worker event.
///
#[derive(Debug)]
pub(crate) enum WorkerEvent<E, P>
where
    P: Plugin,
{
    Handler(E),
    Runtime(RuntimeEvent<P>),
    Terminate,
}

/// A worker state.
///
#[derive(Debug, Default)]
pub(crate) struct WorkerState {
    is_terminating: UnsafeCell<bool>,
    metrics: Arc<Metrics>,
}

impl WorkerState {
    /// Return `true` if the worker is being terminated.
    ///
    #[inline]
    pub(crate) const fn is_terminating(&self) -> bool {
        // SAFETY: The worker is thread-local.
        unsafe { *self.is_terminating.as_ref_unchecked() }
    }

    /// Start terminating the worker.
    ///
    #[inline]
    const fn terminate(&self) {
        // SAFETY: The worker is thread-local.
        unsafe { *self.is_terminating.as_mut_unchecked() = true }
    }
}

/// A worker handle.
///
struct WorkerHandle<E, P>
where
    P: Plugin,
{
    id: usize,
    state: Rc<WorkerState>,
    task: JoinHandle<()>,
    tx: pipe::TypedTx<WorkerEvent<E, P>>,
}

impl<E, P> WorkerHandle<E, P>
where
    P: Plugin,
{
    /// Spawn a new worker, returning a handler.
    ///
    fn spawn<H, F>(id: usize, handler: F, rt: RuntimeState<P>) -> Self
    where
        E: Send,
        F: HandlerFactory<H, P>,
        H: Handler<Event = E>,
    {
        #[pin_project]
        struct WorkerFuture<T>(#[pin] T);

        /// # Safety
        ///
        /// The future `T` is not sendable after created.
        ///
        unsafe impl<T> Send for WorkerFuture<T> {}

        impl<T> Future for WorkerFuture<T>
        where
            T: Future,
        {
            type Output = T::Output;

            #[inline]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let this = self.project();
                this.0.poll(cx)
            }
        }

        // Create a new pipe
        let size = Some(WORKER_CAPACITY.into());
        let (tx, rx) = pipe::typed_pipe2(size);

        // Create a new thread-local worker handler
        let state = Rc::<WorkerState>::default();
        let handler = handler.build(rt.detach(), state.clone());

        // Create a new worker
        let worker = Worker {
            id,
            handler,
            rt,
            rx,
            state: state.clone(),
        };

        // Spawn the worker
        let future = WorkerFuture(worker.loop_forever());
        let task = ops::spawn(future);

        // Create a worker handler
        Self {
            id,
            state,
            task,
            tx,
        }
    }

    /// Return the weight of the worker.
    ///
    #[inline]
    fn weight(&self) -> Weight {
        self.state.metrics.weight()
    }

    /// Send an event to the worker.
    ///
    fn send(&self, event: WorkerEvent<E, P>) -> impl FusedFuture<Output = io::Result<()>> + Send
    where
        E: Send + Unpin,
    {
        self.state.metrics.enqueue();
        self.tx.send(event)
    }
}

/// A worker pool.
///
pub(crate) struct WorkerPool<E, P>
where
    P: Plugin,
{
    handles: Vec<WorkerHandle<E, P>>,
}

impl<E, P> WorkerPool<E, P>
where
    E: Send + Unpin,
    P: Plugin,
{
    /// Create a new worker pool.
    ///
    pub(crate) fn new<H, F>(len: usize, handler: F, rt: &mut GlobalRuntime<P>) -> Self
    where
        E: Send,
        F: HandlerFactory<H, P>,
        H: Handler<Event = E>,
    {
        let mut handles = Vec::with_capacity(len);
        for id in 0..len {
            let rt = rt.detach();
            let handle = WorkerHandle::spawn(id, handler.clone(), rt);
            handles.push(handle)
        }
        Self { handles }
    }

    /// Broadcast an event to the workers.
    ///
    pub(crate) async fn broadcast(&mut self, event: RuntimeEvent<P>) {
        // Send an event to the target worker
        for handle in &self.handles {
            let event = WorkerEvent::Runtime(event);
            if let Err(error) = handle.tx.send(event).await {
                #[cfg(feature = "tracing")]
                {
                    ::tracing::error!("Failed to send an event: {error}");
                }
                // TODO: Respawn(replace) the broken worker
                let _ = error;
            }
        }
    }

    /// Send an event to one of the workers.
    ///
    pub(crate) async fn send(&self, event: E) {
        // Select a best worker to load-balance
        // TODO: Add support for latency-aware load-balancing over eBPF
        let handle = self
            .handles
            .iter()
            .min_by_key(|&handle| handle.weight())
            .unwrap();

        // Send an event to the target worker
        let event = WorkerEvent::Handler(event);
        if let Err(error) = handle.send(event).await {
            #[cfg(feature = "tracing")]
            if !matches!(error.kind(), io::ErrorKind::BrokenPipe) {
                ::tracing::error!("Failed to watch an event: {error}");
            }
            // TODO: Respawn(replace) the broken worker
            let _ = error;
        }
    }

    /// Terminate all workers
    pub(crate) async fn terminate(self) {
        let Self { handles } = self;

        // Send a termiation event
        for handle in &handles {
            let id = handle.id;
            let event = WorkerEvent::Terminate;
            match handle.tx.send(event).await {
                Ok(()) => {
                    #[cfg(feature = "tracing")]
                    {
                        ::tracing::debug!("Terminating a worker: {id}");
                    }
                }
                Err(error) => {
                    #[cfg(feature = "tracing")]
                    if !matches!(error.kind(), io::ErrorKind::BrokenPipe) {
                        ::tracing::error!("Failed to watch an event: {error}");
                    }
                    let _ = error;
                    continue;
                }
            }
        }

        // Join all workers
        for handle in handles {
            let id = handle.id;
            let _ = handle.task.await;
            #[cfg(feature = "tracing")]
            {
                ::tracing::debug!("Reaped a worker: {id}");
            }
        }
    }
}

/// A thread-local worker instance.
///
struct Worker<H, P>
where
    H: Handler,
    P: Plugin,
{
    id: usize,
    handler: H,
    rt: RuntimeState<P>,
    rx: pipe::TypedRx<WorkerEvent<H::Event, P>>,
    state: Rc<WorkerState>,
}

impl<H, P> Worker<H, P>
where
    H: Handler,
    P: Plugin,
{
    /// Launch a worker daemon.
    ///
    async fn loop_forever(self) {
        let Self {
            id,
            rt,
            rx,
            handler,
            state,
        } = self;

        #[cfg(feature = "tracing")]
        {
            ::tracing::debug!("Created a new worker: {id}");
        }

        // Start handling events
        // TODO: Add support for tracing
        // #[tracing::instrument(skip_all, fields(id = %self.id))]
        let mut stream = rx.to_stream(WORKER_CAPACITY);
        loop {
            match stream.next().await {
                // Handle a worker event
                Some(Ok(WorkerEvent::Handler(event))) => {
                    let handler = handler.clone();
                    let state = state.clone();
                    ops::spawn_local_anonymous(async move {
                        handler.handle(event).await;
                        state.metrics.dequeue();
                    });
                }
                // Handle a runtime event
                Some(Ok(WorkerEvent::Runtime(event))) => rt.handle(event).await,
                // Terminate the worker
                Some(Ok(WorkerEvent::Terminate)) => {
                    state.terminate();
                    break;
                }
                // Failed to watch an event
                Some(Err(error)) => {
                    #[cfg(feature = "tracing")]
                    if !matches!(error.kind(), io::ErrorKind::BrokenPipe) {
                        ::tracing::error!("Failed to watch an event: {error}");
                    }
                    let _ = error;
                    break;
                }
                // Broken pipe
                None => break,
            }
        }
        #[cfg(feature = "tracing")]
        {
            ::tracing::debug!("Gracefully terminated: {id}");
        }
    }
}
