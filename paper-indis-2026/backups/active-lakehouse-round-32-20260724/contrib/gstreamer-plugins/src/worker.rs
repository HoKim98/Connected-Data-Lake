pub(crate) trait Worker<R, S> {
    /// Abort the running task.
    ///
    fn abort(&self);

    /// Initialized the worker with given context.
    ///
    fn init(&self, ctx: S);

    /// Spawn a task if no other tasks are running.
    ///
    /// Skip spawning a task if the function's output is [None].
    ///
    fn spawn_lock<FI, FT, FutI, FutW>(&self, init: FI, task: FT) -> Option<R>
    where
        FI: FnOnce(S) -> FutI,
        FT: FnOnce(S) -> FutW,
        R: Send + 'static,
        S: Clone,
        FutI: Future<Output = ()>,
        FutW: Future<Output = R> + Send + 'static;
}

struct TokioWorkerState<R, S> {
    ctx: Option<S>,
    handle: Option<::tokio::task::JoinHandle<R>>,
}

impl<R, S> Default for TokioWorkerState<R, S> {
    fn default() -> Self {
        Self {
            ctx: Default::default(),
            handle: Default::default(),
        }
    }
}

pub(crate) struct TokioWorker<R, S> {
    rt: ::tokio::runtime::Runtime,
    state: ::tokio::sync::Mutex<TokioWorkerState<R, S>>,
}

impl<R, S> Default for TokioWorker<R, S> {
    fn default() -> Self {
        Self {
            rt: ::tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .build()
                .expect("Failed to create a new tokio runtime"),
            state: Default::default(),
        }
    }
}

impl<R, S> Worker<R, S> for TokioWorker<R, S> {
    fn abort(&self) {
        self.rt.block_on(async {
            let mut state = self.state.lock().await;
            state.ctx.take();
            if let Some(handle) = state.handle.take() {
                handle.abort();
            }
        })
    }

    fn init(&self, ctx: S) {
        self.rt.block_on(async {
            let mut state = self.state.lock().await;
            debug_assert!(state.handle.is_none(), "already initialized");
            state.ctx = Some(ctx);
        })
    }

    fn spawn_lock<FI, FT, FutI, FutW>(&self, init: FI, task: FT) -> Option<R>
    where
        FI: FnOnce(S) -> FutI,
        FT: FnOnce(S) -> FutW,
        R: Send + 'static,
        S: Clone,
        FutI: Future<Output = ()>,
        FutW: Future<Output = R> + Send + 'static,
    {
        self.rt.block_on(async {
            // Take the last task's output if finished
            let mut state = self.state.lock().await;
            let output = if state
                .handle
                .as_ref()
                .is_some_and(|handle| handle.is_finished())
            {
                state.handle.take().unwrap().await.ok()
            } else {
                None
            };

            // Step
            let ctx = state.ctx.clone().expect("not initialized");
            init(ctx.clone()).await;

            // Spawn a new task if possible
            if state.handle.is_none() {
                let future = task(ctx);
                state.handle = Some(self.rt.spawn(future));
            }
            output
        })
    }
}
