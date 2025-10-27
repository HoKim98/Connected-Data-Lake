use std::{
    io, mem,
    pin::Pin,
    task::{Context, Poll},
    thread,
};

use crate::{
    affinity::CpuSet,
    dma::{DMA, DMATask, DynDMABuilder},
    dma::{
        executor::{Executor, try_get_default_dma},
        task::Task,
    },
    fd::AsAnyFd,
    ops::DMAClient,
    signal::{SignalRx, WorkerSignal},
};

pub const NAME_PREFIX: &str = "pool";

pub(crate) struct ThreadWorker {
    handle: mem::MaybeUninit<thread::JoinHandle<()>>,
}

impl ThreadWorker {
    pub(crate) fn spawn(
        name: String,
        dma: DynDMABuilder,
        rx: SignalRx<WorkerSignal>,
        cpuset: Option<CpuSet>,
    ) -> io::Result<Self> {
        let entrypoint = {
            #[cfg(feature = "tracing")]
            let name = name.clone();
            move || {
                entrypoint(
                    #[cfg(feature = "tracing")]
                    name,
                    dma,
                    rx,
                    cpuset,
                )
            }
        };

        Ok(Self {
            handle: mem::MaybeUninit::new(
                thread::Builder::new()
                    .name(name)
                    .no_hooks()
                    .spawn(entrypoint)?,
            ),
        })
    }
}

impl super::Worker for ThreadWorker {
    #[inline]
    fn is_terminated(&self) -> bool {
        unsafe { self.handle.assume_init_ref().is_finished() }
    }

    fn set_cpu_affinity(&self, cpuset: &CpuSet) -> io::Result<()> {
        // SAFETY: The handle is not dropped yet
        let handle = unsafe { self.handle.assume_init_ref() };
        let pid = u64::from(handle.thread().id().as_u64()) as _;
        cpuset.apply_to(pid)
    }
}

impl Drop for ThreadWorker {
    fn drop(&mut self) {
        let mut handle = mem::MaybeUninit::uninit();
        mem::swap(&mut self.handle, &mut handle);

        // SAFETY: The handle is taken now
        let handle = unsafe { handle.assume_init() };
        handle.join().expect("Failed to destroy thread worker")
    }
}

pub(crate) struct ControlThreadWorker {
    thread: thread::Thread,
}

impl ControlThreadWorker {
    /// # Safety
    ///
    /// - This method should only be called by [crate::pool::Pool::new].
    /// - There is no [crate::executor::Executor] yet.
    /// - There is no [crate::pool::Pool] yet.
    ///
    pub(crate) fn new() -> Self {
        #[cfg(debug_assertions)]
        {
            debug_assert!(Executor::get().is_none(), "Executor is already initialized")
        }

        Self {
            thread: thread::current(),
        }
    }

    /// Return the current thread's name.
    ///
    /// # Safety
    ///
    /// - This method should only be called by [crate::pool::Pool::new].
    /// - There is no [crate::executor::Executor] yet.
    /// - There is no [crate::pool::Pool] yet.
    ///
    pub(crate) fn name(&self) -> String {
        NAME_PREFIX.into()
    }
}

impl super::Worker for ControlThreadWorker {
    #[inline]
    fn is_terminated(&self) -> bool {
        // The control thread worker cannot stop by itself.
        false
    }

    fn set_cpu_affinity(&self, cpuset: &CpuSet) -> io::Result<()> {
        let pid = u64::from(self.thread.id().as_u64()) as _;
        cpuset.apply_to(pid)
    }
}

fn entrypoint(
    #[cfg(feature = "tracing")] name: String,
    dma: DynDMABuilder,
    rx: SignalRx<WorkerSignal>,
    cpuset: Option<CpuSet>,
) {
    /// # Safety
    ///
    /// This task is **not thread-safe**, but the thread safety is handled by
    /// [ThreadWorker::spawn].
    ///
    struct ThreadTaskFuture {
        completed: bool,
        signal: Option<io::Result<WorkerSignal>>,
        task: Option<DMATask>,
    }

    unsafe impl Send for ThreadTaskFuture {}

    impl ThreadTaskFuture {
        fn new() -> Self {
            Self {
                completed: false,
                signal: None,
                task: None,
            }
        }
    }

    impl Future for ThreadTaskFuture {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            debug_assert!(!self.completed);
            if self.task.is_none() {
                self.recv(cx)
            } else {
                // Catch the signal
                match self.signal.take() {
                    Some(Ok(WorkerSignal::Schedule(waker))) => {
                        // SAFETY: The executor is polling this task.
                        let executor = unsafe { Executor::get_unchecked() };
                        executor.schedule(waker);

                        // Yield now
                        let _ = self.task.take();
                        Poll::Pending
                    }
                    Some(Ok(WorkerSignal::Terminate)) => {
                        self.completed = true;
                        Poll::Ready(())
                    }
                    Some(Err(error)) => panic!("Broken thread worker: {error}"),
                    None => Poll::Pending,
                }
            }
        }
    }

    impl ThreadTaskFuture {
        fn recv(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            // SAFETY: The executor is polling this task.
            let executor = unsafe { Executor::get_unchecked() };

            let rx = executor.worker_rx().as_any_fd();
            let signal = &mut self.signal;
            self.task = cx.recv_worker_signal(rx, signal);
            Poll::Pending
        }
    }

    impl Drop for ThreadTaskFuture {
        fn drop(&mut self) {
            // Cancel the submitted task
            if !self.completed
                && let Some(task) = self.task.take()
                && let Some(dma) = try_get_default_dma()
            {
                dma.cancel(task)
                    .expect("Failed to cancel an offloaded task")
            }
        }
    }

    // Update the CPU affinity
    if let Some(cpuset) = cpuset {
        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        if let Err(error) = cpuset.apply() {
            #[cfg(feature = "tracing")]
            ::tracing::error!(
                "Failed to pin the local worker thread {name} into the CPU {cpuset:?}: {error}"
            );
            let _ = error;
        }
        #[cfg(feature = "tracing")]
        let _ = name;
    }

    let dma = dma
        .build()
        .expect("Failed to create a new DMA in a new worker thread");

    // SAFETY: The executor is not defined yet.
    let pool = None;
    let rx = Some(rx);
    let executor = unsafe { Executor::init(dma, pool, rx).unwrap_unchecked() };

    // Define a daemon task
    let future = ThreadTaskFuture::new();
    let is_sendable = false;
    let task = Task::new(future, is_sendable);

    // Execute until the executor is terminated
    let result = executor.start_daemon(task);

    match result {
        // SAFETY: The executor is destroyed.
        Ok(()) => unsafe { Executor::destroy() },
        Err(error) => {
            if !matches!(error.kind(), io::ErrorKind::Interrupted) {
                panic!("Broken worker thread: {error}")
            }
        }
    }
}
