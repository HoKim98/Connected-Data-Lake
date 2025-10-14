use wasmtime::component::HasData;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StateBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    core: crate::core::StoreBuilder,
}

impl StateBuilder {
    pub(super) fn build(self) -> State {
        let Self { core } = self;
        State {
            core: core.build(),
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
pub(crate) struct State {
    pub(crate) core: crate::core::Store,
    pub(crate) proto: crate::proto::Store,
    pub(crate) wasi: crate::wasi::Store,
}

unsafe impl Send for State {}

impl HasData for State {
    type Data<'a> = &'a mut Self;
}

impl State {
    pub(crate) fn clear(&mut self) {
        self.core.clear();
        self.proto.clear();
        self.wasi.clear();
    }
}
