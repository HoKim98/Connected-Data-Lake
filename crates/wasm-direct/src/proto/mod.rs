use std::rc::Rc;

use wasm_direct_plugin::sdk::Plugin;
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

pub(crate) trait HandlerFactory<H, P>
where
    Self: Clone,
    P: Plugin,
{
    /// Create a new [Handler].
    ///
    fn build(&self, rt: Runtime<P>, state: Rc<WorkerState>) -> H;
}

impl<H, P, T> HandlerFactory<H, P> for T
where
    Self: Clone,
    Self: Fn(Runtime<P>, Rc<WorkerState>) -> H,
    P: Plugin,
{
    #[inline]
    fn build(&self, rt: Runtime<P>, state: Rc<WorkerState>) -> H {
        (*self)(rt, state)
    }
}
