use std::sync::Arc;

use wasm_direct_plugin_sdk::Plugin;
use wasmtime::component::HasData;

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StateBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    core: crate::core::StoreBuilder,
}

impl StateBuilder {
    pub(super) fn build<P>(self, plugin: &Arc<P>) -> State<P>
    where
        P: Plugin,
    {
        let Self { core } = self;
        State {
            core: core.build(plugin),
            proto: Default::default(),
            wasi: Default::default(),
        }
    }
}

/// # Safety
///
/// This struct is not thread-safe.
/// So it should be bound into a thread.
///
#[derive(Debug)]
pub(crate) struct State<P>
where
    P: Plugin,
{
    pub(crate) core: crate::core::Store<P>,
    pub(crate) proto: crate::proto::Store,
    pub(crate) wasi: crate::wasi::Store,
}

unsafe impl<P> Send for State<P> where P: Plugin {}

impl<P> HasData for State<P>
where
    P: Plugin,
{
    type Data<'a> = &'a mut Self;
}

impl<P> State<P>
where
    P: Plugin,
{
    pub(crate) fn clear(&mut self) {
        self.core.clear();
        self.proto.clear();
        self.wasi.clear();
    }
}
