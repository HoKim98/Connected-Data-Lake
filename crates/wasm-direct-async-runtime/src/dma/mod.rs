pub(crate) mod executor;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod io_uring;
mod poll;
pub mod pool;
pub mod rt;
pub mod task;
#[cfg(feature = "tokio")]
pub mod tokio;
pub mod worker;

use std::{collections::VecDeque, io, sync::Arc, task::Waker};

use crate::{dma::task::TaskRef, ops::OpCode};

#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub type DefaultDMA = self::io_uring::IoUringDMA;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub type DefaultDMABuilder = self::io_uring::IoUringDMABuilder;

pub type DynDMA = Box<dyn DMA>;
pub type DynDMABuilder = Arc<dyn DMABuilder + Send + Sync>;

type DMATaskId = u32;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DMAKind {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[default]
    IoUring,
    #[cfg(feature = "tokio")]
    Tokio,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum DMATaskKind {
    Future,
    Stream,
}

#[derive(Debug, PartialEq)]
#[must_use]
pub struct DMATask {
    id: DMATaskId,
}

pub trait DMABuilder {
    /// Create a new [DynDMA] instance.
    ///
    fn build(&self) -> io::Result<DynDMA>;

    /// Return the target [DMA]'s [DMAKind].
    ///
    fn kind(&self) -> DMAKind;
}

pub trait DMA {
    /// Abort all ongoing jobs and return all [Waker]s.
    ///
    fn abort(&mut self, wakers: &mut Vec<Waker>);

    /// Create a [DynDMABuilder].
    ///
    fn builder(&self) -> DynDMABuilder;

    /// Cancel a task.
    /// Do nothing if the task is already finished.
    ///
    fn cancel(&mut self, task: DMATask) -> io::Result<()>;

    /// Enter to a [TaskRef].
    ///
    fn enter(&mut self, task: TaskRef);

    /// Exit from the [TaskRef].
    ///
    #[must_use]
    fn exit(&mut self) -> bool;

    /// Return [true] if the [DMA] is empty.
    ///
    fn is_empty(&self) -> bool;

    /// Return the current [DMA]'s [DMAKind].
    ///
    fn kind(&self) -> DMAKind;

    /// Try polling one of tasks.
    ///
    fn poll(&mut self, wakers: &mut VecDeque<Waker>, force: bool) -> io::Result<()>;

    /// Send a request.
    ///
    /// Unlike the regular future poll, this function can perform [DMA] work
    /// requests in other spaces than the local CPU and kernel. Other spaces
    /// include other `NUMA` nodes, other kernels, other accelerators (such as
    /// `DPU`), other memory spaces, and even other nodes via `RDMA` or `TCP`.
    ///
    /// The actual execution location of the work is determined by the
    /// [crate::pool::Pool]. The [crate::pool::Pool] basically tries to
    /// optimize towards maximizing resource locality. If you know the
    /// independent variables that give hints to the optimization, use
    /// [crate::offload!] instead.
    ///
    /// The output [DMATask] can be used to cancel the running task.
    /// If the output is [None], the operation is already done.
    ///
    fn request(&mut self, waker: Waker, opcode: OpCode) -> io::Result<Option<DMATask>>;
}

impl DMA for DynDMA {
    #[inline]
    fn abort(&mut self, wakers: &mut Vec<Waker>) {
        self.as_mut().abort(wakers)
    }

    #[inline]
    fn builder(&self) -> DynDMABuilder {
        self.as_ref().builder()
    }

    #[inline]
    fn cancel(&mut self, task: DMATask) -> io::Result<()> {
        self.as_mut().cancel(task)
    }

    #[inline]
    fn enter(&mut self, task: TaskRef) {
        self.as_mut().enter(task)
    }

    #[inline]
    fn exit(&mut self) -> bool {
        self.as_mut().exit()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }

    #[inline]
    fn kind(&self) -> DMAKind {
        self.as_ref().kind()
    }

    #[inline]
    fn poll(&mut self, wakers: &mut VecDeque<Waker>, force: bool) -> io::Result<()> {
        self.as_mut().poll(wakers, force)
    }

    #[inline]
    fn request(&mut self, waker: Waker, opcode: OpCode) -> io::Result<Option<DMATask>> {
        self.as_mut().request(waker, opcode)
    }
}

pub trait DMAFallback
where
    Self: DMA,
{
    type Builder: DMABuilder + Default;

    /// Create a new [DMA] builder.
    ///
    fn builder() -> Self::Builder {
        <Self::Builder as Default>::default()
    }

    /// Create a new [DynDMA] instance.
    ///
    fn new_dyn() -> DynDMA
    where
        Self: Sized,
    {
        Self::try_new().expect("Failed to create a new DMA")
    }

    /// Try to create a new [DynDMA] instance.
    ///
    fn try_new() -> io::Result<DynDMA>
    where
        Self: Sized,
    {
        <Self as DMAFallback>::builder().build()
    }
}
