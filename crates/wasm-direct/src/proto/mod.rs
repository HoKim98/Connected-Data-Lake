use std::rc::Rc;

use wasm_direct_runtime_wasmtime::Runtime;

use crate::worker::WorkerState;

pub(crate) mod http;

/// A generic worker handler.
///
pub(crate) trait Handler
where
    Self: Clone + 'static,
{
    /// A worker handler event.
    ///
    type Event: Send + Unpin + 'static;

    /// Handle a given event.
    ///
    fn handle(self, event: Self::Event) -> impl Future<Output = ()>
    where
        Self: Sized;
}

pub(crate) trait HandlerFactory<H>
where
    Self: Clone,
{
    /// Create a new [Handler].
    ///
    fn build(&self, rt: Runtime, state: Rc<WorkerState>) -> H;
}

impl<H, T> HandlerFactory<H> for T
where
    Self: Clone,
    Self: Fn(Runtime, Rc<WorkerState>) -> H,
{
    #[inline]
    fn build(&self, rt: Runtime, state: Rc<WorkerState>) -> H {
        (*self)(rt, state)
    }
}
