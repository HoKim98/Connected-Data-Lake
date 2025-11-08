use std::{
    cell::UnsafeCell,
    collections::HashMap,
    io, mem,
    pin::Pin,
    sync::atomic::{self, AtomicBool, Ordering},
    task::{Context, Poll},
};

use crate::{
    affinity::CpuSet,
    boxed::DynBox,
    dma::{
        DMA, DMATask, DynDMABuilder,
        executor::get_default_dma,
        task::Task,
        worker::{ControlThreadWorker, ThreadWorker, Variable, WorkerHandler, WorkerId},
    },
    fd::AsAnyFd,
    ops::DMAClient,
    pipe::get_max_pipe_size,
    seed::{Seed, SerialSeed},
    signal::{self, ControlSignal, SignalRx, SignalTx, WorkerSignal, pipe2},
};

use futures::future::FusedFuture;
use pin_project::{pin_project, pinned_drop};

static INITED: AtomicBool = AtomicBool::new(false);
static POOL: GlobalPool = GlobalPool::new();

struct GlobalPool(UnsafeCell<Option<Pool>>);

unsafe impl Sync for GlobalPool {}

impl GlobalPool {
    const fn new() -> Self {
        Self(UnsafeCell::new(None))
    }
}

#[derive(Debug)]
pub(crate) struct DynJoinHandle {
    completed: bool,
    output: Option<io::Result<DynBox>>,
    rx: SignalRx<DynBox>,
    task: Option<DMATask>,
}

impl DynJoinHandle {
    fn new(rx: SignalRx<DynBox>) -> Self {
        Self {
            completed: false,
            output: None,
            rx,
            task: None,
        }
    }
}

impl Future for DynJoinHandle {
    type Output = io::Result<DynBox>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        debug_assert!(!self.completed);
        if self.task.is_none() {
            let rx = self.rx.as_any_fd();
            let output = &mut self.output;
            self.task = cx.recv_user_signal(rx, output);
            Poll::Pending
        } else {
            match self.output.take() {
                Some(output) => {
                    self.completed = true;
                    Poll::Ready(output)
                }
                None => Poll::Pending,
            }
        }
    }
}

impl FusedFuture for DynJoinHandle {
    #[inline]
    fn is_terminated(&self) -> bool {
        !self.completed
    }
}

impl Drop for DynJoinHandle {
    fn drop(&mut self) {
        // Cancel the submitted task
        if !self.completed
            && let Some(task) = self.task.take()
        {
            let dma = get_default_dma();
            dma.cancel(task).expect("Failed to cancel a future")
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PoolBuilder {
    /// Whether to bind CPU affinity.
    #[cfg_attr(
        feature = "clap",
        arg(long = "pool-cpu-affinity", env = "POOL_CPU_AFFINITY")
    )]
    cpu_affinity: bool,

    /// Maximal local worker threads.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "pool-max-local-threads",
            env = "POOL_MAX_LOCAL_THREADS",
            value_name = "COUNT",
            default_value_t = Self::default_max_local_threads(),
        )
    )]
    max_local_threads: usize,

    /// Maximal unix pipe size (default: max).
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "pool-max-pipe-size",
            env = "POOL_MAX_PIPE_SIZE",
            value_name = "BYTES",
        )
    )]
    max_pipe_size: Option<u32>,

    /// Whether to schedule the current thread (not recommended).
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "pool-schedule-current-thread",
            env = "POOL_SCHEDULE_CURRENT_THREAD",
        )
    )]
    schedule_current_thread: bool,
}

impl Default for PoolBuilder {
    fn default() -> Self {
        Self {
            cpu_affinity: false,
            max_local_threads: Self::default_max_local_threads(),
            max_pipe_size: None,
            schedule_current_thread: false,
        }
    }
}

impl PoolBuilder {
    fn default_max_local_threads() -> usize {
        CpuSet::current()
            .map(|cpuset| cpuset.len())
            .unwrap_or_default()
    }

    /// Return the maximal local worker threads.
    ///
    pub const fn get_max_local_threads(&mut self) -> usize {
        self.max_local_threads
    }

    /// Return `true` if the current thread scheduling is enabled.
    ///
    pub const fn get_schedule_current_thread(&self) -> bool {
        self.schedule_current_thread
    }

    /// Change the maximal local worker threads.
    /// Put `0` to disable it.
    ///
    #[inline]
    pub const fn set_max_local_threads(&mut self, max_local_threads: usize) {
        self.max_local_threads = max_local_threads
    }

    /// Enable scheduling the current (control) thread.
    ///
    pub const fn set_schedule_current_thread(&mut self, enabled: bool) {
        self.schedule_current_thread = enabled
    }
}

#[derive(Debug)]
pub(crate) struct Pool {
    max_pipe_size: u32,
    seed: atomic::AtomicU32,
    tx: SignalTx<ControlSignal>,
    workers: HashMap<WorkerId, WorkerHandler>,
}

impl Pool {
    /// # Safety
    ///
    /// - This method should only be called by [Pool::init].
    /// - There is no [crate::executor::Executor] yet.
    ///
    fn new<D>(builder: PoolBuilder, dma: D, tx: SignalTx<WorkerSignal>) -> Self
    where
        D: Fn() -> DynDMABuilder,
    {
        let &PoolBuilder {
            cpu_affinity,
            max_local_threads,
            max_pipe_size,
            schedule_current_thread,
        } = &builder;

        // Parse arguments
        let max_pipe_size = max_pipe_size.unwrap_or_else(get_max_pipe_size);

        let mut seed = SerialSeed::default();
        let mut workers = HashMap::new();

        // Register the current thread as a control thread
        let worker = ControlThreadWorker::new();
        let name = worker.name();
        if schedule_current_thread {
            let id = WorkerId(seed.generate());
            let handler = WorkerHandler::new(worker, tx);
            workers.insert(id, handler);
        }

        // Load the current thread's CPU affinity.
        let cpuset = CpuSet::current().expect("Cannot load a CPU affinity");

        // TODO: Acquire SMT Alignment information from kernel
        let worker_cpusets = cpuset
            .into_iter()
            .cycle()
            .map(CpuSet::one)
            .take(max_local_threads);

        // Create a local thread pool.
        for cpuset in worker_cpusets {
            // Create a new worker metadata
            let parent_name = &name;
            let id = WorkerId(seed.generate());
            let name = format!("{parent_name}-{id}");

            // Create a new worker
            let (tx, rx) = signal::pipe2();
            let dma = dma();
            let cpuset = if cpu_affinity { Some(cpuset) } else { None };
            let worker = ThreadWorker::spawn(name.clone(), dma, rx, cpuset)
                .expect("Failed to create a new thread worker");

            // Register the new worker
            let handler = WorkerHandler::new(worker, tx);
            workers.insert(id, handler);
        }

        // Create a pool instance
        Self {
            max_pipe_size,
            seed: Default::default(),
            // SAFETY: The current thread is a control thread
            tx: unsafe {
                type Src = SignalTx<WorkerSignal>;
                type Dst = SignalTx<ControlSignal>;
                mem::transmute::<Src, Dst>(tx)
            },
            workers,
        }
    }

    /// Create a new [Pool].
    ///
    /// # Panics
    ///
    /// Panic if the pool is already defined.
    ///
    /// # Safety
    ///
    /// - This method should only be called by [crate::executor::Executor::init].
    /// - There is no [crate::executor::Executor] yet.
    ///
    pub(crate) fn init<D>(builder: PoolBuilder, dma: D, tx: SignalTx<WorkerSignal>)
    where
        D: Fn() -> DynDMABuilder,
    {
        // SAFETY: The pool is defined globally.
        let pool = unsafe { POOL.0.as_mut_unchecked() };

        // Eusure that there is no pool yet.
        #[cfg(debug_assertions)]
        {
            if pool.is_some() {
                panic!("The pool is already defined")
            } else if INITED.swap(true, Ordering::Release) {
                panic!("The pool is already defined but this thread is not operated by the runtime")
            }
        }

        // Create a new pool instance.
        *pool = Some(Self::new(builder, dma, tx));
    }

    /// Return the global [Pool].
    ///
    /// # Panics
    ///
    /// Panic if the pool is not defined yet.
    ///
    /// # Safety
    ///
    /// - This method should only be called by
    ///   [crate::executor::Executor::offload].
    ///
    pub(crate) unsafe fn get_unchecked() -> &'static Self {
        // SAFETY: The pool is defined globally.
        let pool = unsafe { POOL.0.as_ref_unchecked() };

        // SAFETY: This method is defined at the process-level.
        unsafe { pool.as_ref().unwrap_unchecked() }
    }

    /// Destroy the [Pool].
    /// Do nothing if the current thread is not a control thread.
    ///
    /// # Safety
    ///
    /// This method should only be called by
    ///     [crate::executor::Executor::destroy].
    ///
    pub(crate) unsafe fn destroy() {
        // SAFETY: The pool is defined globally.
        let pool = unsafe { POOL.0.as_mut_unchecked() };

        // Drop the pool.
        let pool = pool.take();

        #[cfg(debug_assertions)]
        {
            let pool = match pool {
                Some(pool) => pool,
                None => panic!("Pool is already destroyed"),
            };
            drop(pool);
        }
        #[cfg(not(debug_assertions))]
        {
            drop(pool);
        }
    }

    #[inline]
    pub(crate) const fn max_pipe_size(&self) -> u32 {
        self.max_pipe_size
    }

    /// Spawn a future with given black-boxed arguments.
    ///
    /// # Safety
    ///
    /// - This method should only be called by
    ///   [crate::executor::Executor::offload].
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn offload<F>(
        &self,
        name: Option<&'static str>,
        args: &[Variable],
        future: F,
    ) -> DynJoinHandle
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        #[pin_project(PinnedDrop)]
        struct OffloadTaskFuture<T> {
            #[pin]
            future: T,
            is_terminated: bool,
            ret: Option<io::Result<()>>,
            task: Option<DMATask>,
            tx: SignalTx<DynBox>,
        }

        impl<T> OffloadTaskFuture<T> {
            fn new(future: T, tx: SignalTx<DynBox>) -> Self {
                Self {
                    future,
                    is_terminated: false,
                    ret: None,
                    task: None,
                    tx,
                }
            }
        }

        impl<T> Future for OffloadTaskFuture<T>
        where
            T: Future,
            T::Output: Send,
        {
            type Output = ();

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let mut this = self.project();
                debug_assert!(!*this.is_terminated);

                if this.task.is_none() {
                    match this.future.poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(output) => {
                            let tx = this.tx.as_any_fd();
                            // SAFETY: The output type is known.
                            let output = unsafe { DynBox::new(output) };
                            let ret = &mut this.ret;
                            match cx.send_user_signal(tx, output, ret) {
                                Some(task) => {
                                    *this.task = Some(task);
                                    Poll::Pending
                                }
                                None => {
                                    *this.is_terminated = true;
                                    unsafe { this.tx.destroy() };
                                    // SAFETY: The task output is ready.
                                    let result = unsafe { this.ret.take().unwrap_unchecked() };
                                    match result {
                                        Ok(()) => Poll::Ready(()),
                                        Err(error) => panic!("{error}"),
                                    }
                                }
                            }
                        }
                    }
                } else {
                    match this.ret.take() {
                        Some(result) => {
                            *this.is_terminated = true;
                            unsafe { this.tx.destroy() };
                            match result {
                                Ok(()) => Poll::Ready(()),
                                Err(error) if matches!(error.kind(), io::ErrorKind::BrokenPipe) => {
                                    Poll::Ready(())
                                }
                                Err(error) => panic!("{error}"),
                            }
                        }
                        None => Poll::Pending,
                    }
                }
            }
        }

        #[pinned_drop]
        impl<T> PinnedDrop for OffloadTaskFuture<T> {
            fn drop(self: Pin<&mut Self>) {
                let this = self.project();
                // Cancel the submitted task
                if !*this.is_terminated {
                    unsafe { this.tx.destroy() };
                    if let Some(task) = this.task.take() {
                        let dma = get_default_dma();
                        dma.cancel(task)
                            .expect("Failed to cancel an offloaded task")
                    }
                }
            }
        }

        // Create a channel
        let (tx, rx) = pipe2();
        let handle = DynJoinHandle::new(rx);

        // Build a task future
        let future = OffloadTaskFuture::new(future, tx);

        // Build a task
        let is_sendable = true;
        let task = Task::new(future, is_sendable);
        let waker = task.into_waker();

        // Offload the task
        let tx = self.schedule(name, args);
        let signal = WorkerSignal::Schedule(waker);
        tx.send(signal);
        handle
    }

    /// Spawn a future with given black-boxed arguments.
    /// It does not return the outputs.
    ///
    /// # Safety
    ///
    /// - This method should only be called by
    ///   [crate::executor::Executor::offload_anonymous].
    ///
    #[inline]
    #[track_caller]
    pub(crate) fn offload_anonymous<F>(
        &self,
        name: Option<&'static str>,
        args: &[Variable],
        future: F,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        // Build a task
        let is_sendable = true;
        let task = Task::new(future, is_sendable);
        let waker = task.into_waker();

        // Offload the task
        let tx = self.schedule(name, args);
        let signal = WorkerSignal::Schedule(waker);
        tx.send(signal)
    }

    /// Find a best worker's [SignalTx] with given black-boxed arguments.
    /// It may spawns a new [ThreadWorker] if there are no idle workers and
    /// it has sufficient thread quota.
    ///
    /// # Safety
    ///
    /// - This method should only be called by [Self::offload].
    ///
    #[track_caller]
    fn schedule(&self, name: Option<&'static str>, args: &[Variable]) -> SignalTx<WorkerSignal> {
        // Validate the worker pool
        let workers = &self.workers;
        if workers.is_empty() {
            panic!("No workers are available; Local worker threads are disabled")
        }

        #[cfg(feature = "tracing")]
        ::tracing::trace!("not implemented: load-balancing workers with metrics");

        // Select a best idle worker
        let id = {
            // TODO: to be implemented
            let _ = (name, args);

            let next = self.seed.fetch_add(1, atomic::Ordering::Release);
            let len = workers.len() as u32;
            WorkerId(next % len)
        };

        // Fetch the worker
        let worker = workers.get(&id).unwrap();

        // Return the worker signal
        worker.tx()
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Finalize the flag
        INITED.store(false, Ordering::Release);

        // Destroy the socket
        // SAFETY: This pool is safely destroyed
        unsafe { self.tx.destroy() }
    }
}
