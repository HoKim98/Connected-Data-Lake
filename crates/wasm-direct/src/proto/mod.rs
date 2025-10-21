use std::rc::Rc;

use wasm_direct_runtime_wasmtime::{Runtime, StateMap};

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

pub(crate) trait HandlerFactory<H, S>
where
    Self: Clone,
    S: StateMap,
{
    /// Create a new [Handler].
    ///
    fn build(&self, rt: Runtime<S>, state: Rc<WorkerState>) -> H;
}

impl<H, S, T> HandlerFactory<H, S> for T
where
    Self: Clone,
    Self: Fn(Runtime<S>, Rc<WorkerState>) -> H,
    S: StateMap,
{
    #[inline]
    fn build(&self, rt: Runtime<S>, state: Rc<WorkerState>) -> H {
        (*self)(rt, state)
    }
}
