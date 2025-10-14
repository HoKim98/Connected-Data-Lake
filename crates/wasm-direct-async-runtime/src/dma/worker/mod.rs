mod thread;

use std::{
    any::{Any, TypeId},
    fmt, io,
};

use crate::{
    affinity::CpuSet,
    signal::{SignalTx, WorkerSignal},
};

pub use self::thread::NAME_PREFIX;
pub(crate) use self::thread::{ControlThreadWorker, ThreadWorker};

#[derive(Debug, Default)]
pub struct Cost {
    // duration: Duration,
}

pub struct Variable {}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkerId(pub(crate) u32);

impl fmt::Display for WorkerId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

pub trait Worker {
    /// Return [true] if the [Worker] is terminated.
    ///
    fn is_terminated(&self) -> bool;

    /// Apply the [CpuSet] into the target worker.
    ///
    fn set_cpu_affinity(&self, cpuset: &CpuSet) -> io::Result<()>;
}

pub(crate) struct WorkerHandler {
    inner: Box<dyn Worker>,
    is_controller: bool,
    tx: SignalTx<WorkerSignal>,
}

impl fmt::Debug for WorkerHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerHandler")
            .field("is_controller", &self.is_controller)
            .field("tx", &self.tx)
            .finish()
    }
}

impl Worker for WorkerHandler {
    #[inline]
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }

    #[inline]
    fn set_cpu_affinity(&self, cpuset: &CpuSet) -> io::Result<()> {
        self.inner.set_cpu_affinity(cpuset)
    }
}

impl WorkerHandler {
    #[inline]
    pub(crate) fn new<T>(inner: T, tx: SignalTx<WorkerSignal>) -> Self
    where
        T: Worker + 'static,
    {
        let is_controller = inner.type_id() == TypeId::of::<ControlThreadWorker>();

        Self {
            inner: Box::new(inner),
            is_controller,
            tx,
        }
    }

    #[inline]
    pub(crate) const fn tx(&self) -> SignalTx<WorkerSignal> {
        self.tx
    }
}

impl Drop for WorkerHandler {
    fn drop(&mut self) {
        if !self.is_controller {
            // Terminate the worker
            let signal = WorkerSignal::Terminate;
            self.tx.send(signal);

            // SAFETY: The tx is alive yet
            unsafe { self.tx.destroy() }
        }
    }
}
