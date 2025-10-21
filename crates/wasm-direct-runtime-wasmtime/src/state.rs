use core::fmt;
use std::{hash::Hash, io};

use wasmtime::component::HasData;

pub trait StateMap
where
    Self: Copy + Clone + fmt::Debug + Default + Eq + Ord + Hash + 'static,
{
    type Filesystem: ::wasm_direct_fs_sdk::FilesystemBuilder;
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StateBuilder<S>
where
    S: StateMap,
{
    #[cfg_attr(feature = "clap", command(flatten))]
    core: crate::core::StoreBuilder<S>,
}

impl<S> StateBuilder<S>
where
    S: StateMap,
{
    pub(super) async fn build(self) -> io::Result<State<S>> {
        let Self { core } = self;
        Ok(State {
            core: core.build().await?,
            proto: Default::default(),
            wasi: Default::default(),
        })
    }
}

/// # Safety
///
/// This struct is not thread-safe.
/// So it should be bound into a thread.
///
#[derive(Debug)]
pub(crate) struct State<S>
where
    S: StateMap,
{
    pub(crate) core: crate::core::Store<S>,
    pub(crate) proto: crate::proto::Store,
    pub(crate) wasi: crate::wasi::Store,
}

unsafe impl<S> Send for State<S> where S: StateMap {}

impl<S> HasData for State<S>
where
    S: StateMap,
{
    type Data<'a> = &'a mut Self;
}

impl<S> State<S>
where
    S: StateMap,
{
    pub(crate) fn clear(&mut self) {
        self.core.clear();
        self.proto.clear();
        self.wasi.clear();
    }
}
