extern crate alloc;
extern crate std;

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::{rc::Rc, vec::Vec};
use core::{cell::UnsafeCell, fmt};

use crate::{
    RuntimeBuilder,
    cpu::CpuSet,
    default::TryDefault,
    pipe::{TypedRx, TypedTx},
    result::Result,
    seed::{Seed, SerialSeed},
};

const MSG_BUF_SIZE: i32 = 64;

/// A thread ID.
#[derive(Copy, Hash)]
#[derive_const(Clone, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct ThreadId(u32);

impl fmt::Debug for ThreadId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for ThreadId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug)]
struct ThreadHandle<T> {
    join_handle: std::thread::JoinHandle<()>,
    tx: TypedTx<T>,
}

/// A thread pool builder.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PoolBuilder {
    /// Whether to bind CPU affinity.
    #[cfg_attr(
        feature = "clap",
        arg(
            env = "WASM_DIRECT_CPU_AFFINITY",
            long = "cpu-affinity",
            global = true,
        )
    )]
    pub cpu_affinity: bool,

    /// Maximal local worker threads.
    #[cfg_attr(
        feature = "clap",
        arg(
            env = "WASM_DIRECT_MAX_LOCAL_THREADS",
            long = "max-local-threads",
            value_name = "COUNT",
            default_value_t = Self::default_max_local_threads(),
            global = true,
        )
    )]
    pub max_local_threads: usize,

    /// A common wasm-direct runtime builder.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub rt: RuntimeBuilder,
}

impl TryDefault for PoolBuilder {
    #[inline]
    fn try_default() -> Result<Self> {
        Ok(Self {
            cpu_affinity: false,
            max_local_threads: Self::default_max_local_threads(),
            rt: TryDefault::try_default()?,
        })
    }

    #[inline]
    fn try_empty() -> Result<Self> {
        Ok(Self {
            cpu_affinity: false,
            max_local_threads: Self::default_max_local_threads(),
            rt: TryDefault::try_empty()?,
        })
    }

    #[inline]
    fn try_full() -> Result<Self> {
        Ok(Self {
            cpu_affinity: false,
            max_local_threads: Self::default_max_local_threads(),
            rt: TryDefault::try_full()?,
        })
    }
}

impl PoolBuilder {
    #[inline]
    fn default_max_local_threads() -> usize {
        CpuSet::current()
            .map(|cpuset| cpuset.len())
            .unwrap_or_default()
    }

    /// Return the maximal local worker threads.
    #[inline]
    pub const fn get_max_local_threads(&self) -> usize {
        self.max_local_threads
    }

    /// Change the maximal local worker threads.
    /// Put `0` to disable it.
    #[inline]
    pub const fn set_max_local_threads(&mut self, max_local_threads: usize) {
        self.max_local_threads = max_local_threads
    }
}

impl PoolBuilder {
    /// Creates a new [`ThreadPool`].
    pub async fn build<F, Fut, T>(&self, f: F) -> Result<ThreadPool<T>>
    where
        F: Fn(ThreadArgs<T>) -> Fut + Copy + Send + 'static,
        Fut: Future<Output = Result<()>> + 'static,
        T: Send + 'static,
    {
        let &PoolBuilder {
            cpu_affinity,
            max_local_threads,
            ref rt,
        } = self;

        // Load the current thread's CPU affinity.
        let cpuset = CpuSet::current()?;
        let mut workers = Vec::with_capacity(cpuset.len());

        // TODO: Acquire SMT Alignment information from kernel
        let worker_cpusets = cpuset
            .into_iter()
            .cycle()
            .map(CpuSet::one)
            .take(max_local_threads);

        // Create a local thread pool.
        let mut seed = SerialSeed::default();
        for cpuset in worker_cpusets {
            // Create a new worker metadata
            let id = ThreadId(seed.generate());

            #[cfg(feature = "tracing")]
            let parent_name = "thread";
            #[cfg(feature = "tracing")]
            let name = alloc::format!("{parent_name}-{id}");

            // Create a new worker pipe
            let crate::pipe::Pipe2 { rx, tx } =
                crate::builtins::pipe::pipe2(MSG_BUF_SIZE).await?;

            // Create a new worker
            let cpuset = if cpu_affinity { Some(cpuset) } else { None };
            let rt = rt.clone();
            let join_handle = std::thread::spawn(move || {
                // Update the CPU affinity
                if let Some(cpuset) = &cpuset {
                    #[cfg_attr(
                        not(feature = "tracing"),
                        allow(clippy::map_identity)
                    )]
                    if let Err(error) = cpuset.apply() {
                        #[cfg(feature = "tracing")]
                        ::tracing::error!(
                            "Failed to pin the local worker thread {name} into the CPU Affinity {cpuset:?}: {error}"
                        );
                        #[cfg(not(feature = "tracing"))]
                        crate::error::unsaid_error(error);
                    }
                }

                // Start tracing
                #[cfg(feature = "tracing")]
                let span = ::tracing::span!(
                    ::tracing::Level::ERROR,
                    "[Local thread]",
                    name = name,
                    cpuset = match cpuset {
                        Some(cpuset) => alloc::format!("{cpuset:?}"),
                        None => "*".into(),
                    },
                    edma = rt.edma.edma_kind.as_str(),
                );
                #[cfg(feature = "tracing")]
                let enter = span.enter();

                // Init
                #[cfg(feature = "tracing")]
                ::tracing::info!("Spawned");

                // Handle
                let future = f(ThreadArgs { id, signal: rx });
                if let Err(error) = rt.try_block_on(future) {
                    #[cfg(feature = "tracing")]
                    ::tracing::error!("{error}");
                    #[cfg(not(feature = "tracing"))]
                    crate::error::unsaid_error(error);
                };

                // Destroy
                #[cfg(feature = "tracing")]
                ::tracing::info!("Terminated");

                // Stop tracing
                #[cfg(feature = "tracing")]
                drop(enter)
            });
            let handle = ThreadHandle { join_handle, tx };

            // Register the new worker
            workers.push(handle)
        }

        // Create a pool instance
        Ok(ThreadPool {
            seed: Default::default(),
            workers,
        })
    }
}

/// A set of thread arguments.
pub struct ThreadArgs<T> {
    pub id: ThreadId,
    pub signal: TypedRx<T>,
}

/// A thread pool.
#[derive(Debug)]
pub struct ThreadPool<T> {
    seed: Rc<UnsafeCell<SerialSeed<usize>>>,
    workers: Vec<ThreadHandle<T>>,
}

impl<T> ThreadPool<T> {
    /// Sends a signal to all workers.
    #[inline]
    pub async fn broadcast(&self, signal: &T) -> Result<()>
    where
        T: Clone + Send + Unpin,
    {
        for worker in &self.workers {
            worker.tx.send(signal.clone()).await?
        }
        Ok(())
    }

    /// Sends a signal to one of workers.
    #[inline]
    pub async fn send(&self, signal: T) -> Result<()>
    where
        T: Send + Unpin,
    {
        // SAFETY: The thread pool instance is thread-local.
        let id = unsafe { self.seed.as_mut_unchecked().generate() };
        let worker = &self.workers[id % self.workers.len()];
        worker.tx.send(signal).await
    }
}

impl<T> Drop for ThreadPool<T> {
    #[inline]
    fn drop(&mut self) {
        // Join
        while let Some(worker) = self.workers.pop() {
            let _ = worker.join_handle.join();
        }
    }
}
