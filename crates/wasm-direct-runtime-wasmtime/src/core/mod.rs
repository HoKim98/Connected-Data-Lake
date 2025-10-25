mod error;
pub(crate) mod filesystem;

use std::sync::Arc;

use wasm_direct_plugin_sdk::Plugin;

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StoreBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    filesystem: self::filesystem::StoreBuilder,
}

impl StoreBuilder {
    pub(super) fn build<P>(self, plugin: &Arc<P>) -> Store<P>
    where
        P: Plugin,
    {
        let Self { filesystem } = self;
        Store {
            filesystem: filesystem.build(plugin),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Store<P>
where
    P: Plugin,
{
    pub(crate) filesystem: self::filesystem::Store<P>,
}

impl<P> Store<P>
where
    P: Plugin,
{
    pub(super) fn clear(&mut self) {
        self.filesystem.clear();
    }
}
