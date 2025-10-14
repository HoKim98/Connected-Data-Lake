mod error;
pub(crate) mod filesystem;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StoreBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    filesystem: self::filesystem::StoreBuilder,
}

impl StoreBuilder {
    pub(super) fn build(self) -> Store {
        let Self { filesystem } = self;
        Store {
            filesystem: filesystem.build(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Store {
    pub(crate) filesystem: self::filesystem::Store,
}

impl Store {
    pub(super) fn clear(&mut self) {
        self.filesystem.clear();
    }
}
