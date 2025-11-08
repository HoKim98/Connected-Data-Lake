#[cfg(feature = "tracing")]
use std::time::Instant;
use std::{
    cell::UnsafeCell,
    collections::VecDeque,
    io, mem,
    process::exit,
    task::{Context, Waker},
};

use crate::{
    boxed::DynBox,
    dma::{
        DMA, DynDMA,
        pool::{Pool, PoolBuilder},
        task::{JoinHandle, LocalJoinHandle, Task, TaskPoll, TaskRef},
        worker::Variable,
    },
    signal::{SignalRx, WorkerSignal, pipe2},
};

thread_local! {
    static EXECUTOR: UnsafeCell<Option<Executor>> = UnsafeCell::new(None);
}

#[cfg(debug_assertions)]
#[derive(Debug, Default)]
struct ExecutorDebugInfo {
    is_blocked: bool,
}

trait TaskCollector {
    fn push(&mut self, id: *const (), output: DynBox);
}

pub(crate) struct Executor<D = DynDMA>
where
    D: DMA,
{
    #[cfg(debug_assertions)]
    debug_info: ExecutorDebugInfo,
    dma: D,
    idle: bool,
    is_controller: bool,
    rx: SignalRx<WorkerSignal>,
    queue: VecDeque<Waker>,
}

impl Executor {
    /// Initialize a new [Executor] into the current thread.
    /// Return [Some] if succeeded.
    ///
    /// If the `rx` is [None], the current thread should be a control plane.
    /// Otherwise, the current thread should be spawned by
    /// [crate::worker::ThreadWorker].
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [crate::rt::Runtime::current_or_new] (control thread)
    /// - [crate::rt::Runtime::new] (control thread)
    /// - [crate::worker::ThreadWorker::spawn] (worker thread)
    ///
    pub(crate) fn init(
        dma: DynDMA,
        pool: Option<PoolBuilder>,
        rx: Option<SignalRx<WorkerSignal>>,
    ) -> Option<&'static mut Self> {
        EXECUTOR
            .try_with(|value| {
                // SAFETY: The executor is defined globally.
                let executor: &'static mut Option<Executor> =
                    unsafe { mem::transmute(value.as_mut_unchecked()) };

                // SAFETY: This method is called in the task context.
                match executor.as_mut() {
                    Some(_) => None,
                    None => {
                        let is_controller = rx.is_none();
                        let rx = rx.unwrap_or_else(|| {
                            let builder = pool.unwrap_or_default();
                            let dma = || dma.builder();
                            let (tx, rx) = pipe2();
                            Pool::init(builder, dma, tx);
                            rx
                        });
                        *executor = Some(Executor::new(dma, is_controller, rx));
                        executor.as_mut()
                    }
                }
            })
            .unwrap_or_default()
    }

    /// Return the current thread's [Executor].
    ///
    pub(crate) fn get() -> Option<&'static mut Self> {
        EXECUTOR
            .try_with(|value| {
                // SAFETY: The executor is defined globally.
                let executor: &'static mut Option<Executor> =
                    unsafe { mem::transmute(value.as_mut_unchecked()) };

                executor.as_mut()
            })
            .unwrap_or_default()
    }

    /// Return the current thread's [Executor].
    ///
    /// # Panics
    ///
    /// Panic if the executor is not defined yet.
    ///
    /// # Safety
    ///
    /// This method should be called in the [Task] context.
    ///
    pub(crate) unsafe fn get_unchecked() -> &'static mut Self {
        EXECUTOR.with(|value| {
            // SAFETY: The executor is defined globally.
            let executor: &'static mut Option<Executor> =
                unsafe { mem::transmute(value.as_mut_unchecked()) };

            // SAFETY: This method is called in the task context.
            unsafe { executor.as_mut().unwrap_unchecked() }
        })
    }

    /// Destroy the current thread's [Executor].
    /// If the current thread is a control thread, also destroy the [Pool].
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    /// - [crate::rt::Runtime::destroy] (control thread)
    /// - [crate::worker::ThreadWorker::spawn] (worker thread)
    ///
    pub(crate) unsafe fn destroy() {
        if let Ok(()) = EXECUTOR.try_with(|value| {
            // SAFETY: The executor is defined globally.
            let executor: &'static mut Option<Executor> =
                unsafe { mem::transmute(value.as_mut_unchecked()) };

            // Drop the executor.
            let executor = executor.take();
            let is_controller = executor
                .as_ref()
                .map(|e| e.is_controller)
                .unwrap_or_default();

            #[cfg(debug_assertions)]
            {
                let executor = match executor {
                    Some(executor) => executor,
                    None => panic!("Executor is already destroyed"),
                };
                if executor.debug_info.is_blocked {
                    panic!("Executor is still blocked");
                }
                drop(executor);
            }
            #[cfg(not(debug_assertions))]
            {
                drop(executor);
            }

            // Try destroying the pool.
            if is_controller {
                // SAFETY: Pool is initialized by `Self::init`.
                unsafe { Pool::destroy() }
            }
        }) {}
    }
}

impl<D> Executor<D>
where
    D: DMA,
{
    fn new(dma: D, is_controller: bool, rx: SignalRx<WorkerSignal>) -> Self {
        Self {
            #[cfg(debug_assertions)]
            debug_info: ExecutorDebugInfo::default(),
            dma,
            idle: true,
            is_controller,
            rx,
            queue: VecDeque::default(),
        }
    }

    /// Abort all tasks and unblock the current thread.
    ///
    /// # Safety
    ///
    /// The executor is defined only once per thread.
    ///
    fn abort(&mut self) {
        {
            let mut wakers = Vec::new();
            self.dma.abort(&mut wakers);
        }

        for waker in &self.queue {
            unsafe {
                let task = TaskRef::from_waker_unchecked(waker);
                task.abort();
            }
        }
        self.queue.clear();

        // Unblock the current thread
        #[cfg(debug_assertions)]
        {
            self.debug_info.is_blocked = false;
        }
    }

    /// Return the current thread's [DMA].
    ///
    #[inline]
    const fn dma(&mut self) -> &mut D {
        &mut self.dma
    }

    /// Register a [Waker] to be scheduled.
    ///
    #[inline]
    pub(crate) fn schedule(&mut self, waker: Waker) {
        self.queue.push_back(waker)
    }

    /// Return the current thread's [SignalRx<WorkerSignal>].
    ///
    #[inline]
    pub(crate) fn worker_rx(&self) -> &SignalRx<WorkerSignal> {
        &self.rx
    }

    /// Spawn a future with given black-boxed arguments.
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [crate::offload!]
    /// - [crate::ops::offload]
    /// - [crate::ops::spawn]
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn offload<F>(
        &mut self,
        name: Option<&'static str>,
        args: &[Variable],
        future: F,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send,
    {
        #[cfg(debug_assertions)]
        {
            debug_assert!(self.debug_info.is_blocked, "Unblocked executor");
        }

        // SAFETY: Pool is initialized by `Self::init`.
        let pool = unsafe { Pool::get_unchecked() };
        let handle = pool.offload(name, args, future);
        JoinHandle::new(handle)
    }

    /// Spawn a future with given black-boxed arguments.
    /// It does not return the outputs.
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [crate::ops::spawn_anonymous]
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn offload_anonymous<F>(
        &mut self,
        name: Option<&'static str>,
        args: &[Variable],
        future: F,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        #[cfg(debug_assertions)]
        {
            debug_assert!(self.debug_info.is_blocked, "Unblocked executor");
        }

        // SAFETY: Pool is initialized by `Self::init`.
        let pool = unsafe { Pool::get_unchecked() };
        pool.offload_anonymous(name, args, future)
    }

    /// Spawn a future into the current [Executor].
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [crate::ops::spawn_local]
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn spawn_local<'a, F>(&'a mut self, future: F) -> LocalJoinHandle<F::Output>
    where
        F: Future + 'a,
    {
        let (future, handle) = LocalJoinHandle::spawn(future);
        self.spawn_local_anonymous(future);
        handle
    }

    /// Spawn a future into the current [Executor] and do not receive the outputs.
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [crate::ops::spawn_local_anonymous]
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn spawn_local_anonymous<'a, F>(&'a mut self, future: F)
    where
        F: Future<Output = ()> + 'a,
    {
        #[cfg(debug_assertions)]
        {
            debug_assert!(self.debug_info.is_blocked, "Unblocked executor");
        }

        // Build a task
        let is_sendable = false;
        let task = Task::new(future, is_sendable);
        let waker = task.into_waker();

        // Enqueue the task
        self.schedule(waker);

        // Assert to poll the task at least once
        self.idle = false;
    }

    /// Wait for the future to be completed.
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// This method should only be called by below:
    /// - [crate::rt::LocalRuntime::block_on]
    /// - [crate::rt::Runtime::block_on]
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn block_on(&mut self, task: Task) -> DynBox {
        struct Collector {
            id: *const (),
            ret: Option<DynBox>,
        }

        impl TaskCollector for Collector {
            #[inline]
            fn push(&mut self, id: *const (), output: DynBox) {
                if self.id == id {
                    self.ret = Some(output);
                } else {
                    // SAFETY: The offloaded outputs should be `()`.
                    let () = unsafe { output.into_inner() };
                }
            }
        }

        debug_assert!(self.queue.is_empty(), "Executor still has pending tasks");

        let waker = task.into_waker();
        let id = waker.data();
        self.schedule(waker);

        let collector = Collector { id, ret: None };
        let result = self.run(collector);

        match result {
            Ok(Collector { id: _, mut ret }) => {
                // SAFETY: Successful executor always returns the exact output
                unsafe { ret.take().unwrap_unchecked() }
            }
            // Mute the error and close the process
            Err(_) => exit(1),
        }
    }

    /// Wait for the future to be completed.
    ///
    /// # Panics
    ///
    /// Panic if the internal errors occurs.
    ///
    /// This method should only be called by below:
    /// - [crate::worker::ThreadWorker::spawn]
    ///
    pub(crate) fn start_daemon(&mut self, task: Task) -> io::Result<()> {
        debug_assert!(self.queue.is_empty(), "Executor still has pending tasks");

        struct Collector;

        impl TaskCollector for Collector {
            #[inline]
            fn push(&mut self, _: *const (), output: DynBox) {
                // SAFETY: The daemon's output should be `()`.
                // SAFETY: The offloaded outputs should be `()`.
                let () = unsafe { output.into_inner() };
            }
        }

        self.schedule(task.into_waker());

        let collector = Collector;
        self.run(collector).map(|Collector| ())
    }

    /// Execute all tasks until completed.
    /// Return all completed tasks' outputs.
    ///
    /// If an error has occurred, the remaining tasks are aborted.
    ///
    /// # Safety
    ///
    /// - The executor is defined only once per thread.
    /// - This method should only be called by below:
    ///     - [Self::block_on]
    ///     - [Self::start_daemon]
    ///
    fn run<C>(&mut self, mut collector: C) -> io::Result<C>
    where
        C: TaskCollector,
    {
        // Block the current thread
        #[cfg(debug_assertions)]
        {
            debug_assert!(
                !self.debug_info.is_blocked,
                "This thread is already blocked"
            );
            debug_assert!(self.dma.is_empty(), "DMA still has pending tasks");

            self.debug_info.is_blocked = true;
        }

        let mut queue = VecDeque::new();
        let result = 'main: loop {
            // Show about the executor
            #[cfg(feature = "tracing")]
            let instant = {
                ::tracing::trace!("[poll] start");
                Instant::now()
            };

            // Refill the queue
            mem::swap(&mut self.queue, &mut queue);

            // Execute tasks
            self.idle = true;
            while let Some(waker) = queue.pop_front() {
                let mut cx = Context::from_waker(&waker);

                let task = unsafe { TaskRef::from_waker_unchecked(&waker) };
                if task.is_completed() {
                    continue;
                }

                let (pending, result) = {
                    self.dma.enter(task);
                    let result = unsafe { task.poll(&mut cx) };
                    let pending = self.dma.exit();
                    (pending, result)
                };
                self.idle &= pending;

                // SAFETY: The executor thread is blocked
                match result {
                    TaskPoll::Panic(error) => {
                        break 'main Err(io::Error::other(error));
                    }
                    TaskPoll::Ready(output) => {
                        let id = waker.data();
                        collector.push(id, output)
                    }
                    TaskPoll::Yield => {
                        if !pending {
                            self.schedule(waker)
                        }
                    }
                }
            }

            // Handle DMA
            if !self.dma.is_empty() {
                // If there's no task to execute
                let force = self.idle;

                // Schedule all waken jobs
                match self.dma.poll(&mut self.queue, force) {
                    Ok(()) => {
                        #[cfg(feature = "tracing")]
                        {
                            let elapsed = instant.elapsed();
                            ::tracing::trace!("[poll] CPU+DMA: {elapsed:?}");
                        }
                        continue;
                    }
                    Err(error) => break Err(error),
                }
            }

            // Terminate
            if self.dma.is_empty() && self.queue.is_empty() {
                // There is no tasks in both DMA and queue.
                #[cfg(feature = "tracing")]
                {
                    let elapsed = instant.elapsed();
                    ::tracing::trace!("[poll] Exit: {elapsed:?}");
                }
                break Ok(collector);
            }

            #[cfg(feature = "tracing")]
            {
                let elapsed = instant.elapsed();
                ::tracing::trace!("[poll] CPU: {elapsed:?}");
            }
        };

        // Abort all remaining tasks and unblock the current thread
        self.abort();

        result
    }
}

impl<D> Drop for Executor<D>
where
    D: DMA,
{
    fn drop(&mut self) {
        self.abort()
    }
}

/// # Panics
///
/// Panic if the executor is not running.
///
pub(crate) fn get_default_dma() -> &'static mut impl DMA {
    match try_get_default_dma() {
        Some(dma) => dma,
        None => {
            let name = env!("CARGO_CRATE_NAME");
            panic!("Task is running out of the {name:?} executor")
        }
    }
}

pub(crate) fn try_get_default_dma() -> Option<&'static mut impl DMA> {
    Executor::get().map(|executor| executor.dma())
}
