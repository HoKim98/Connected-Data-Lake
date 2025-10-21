mod error;
pub(crate) mod filesystem;

use std::io;

use crate::state::StateMap;

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub(super) struct StoreBuilder<S>
where
    S: StateMap,
{
    #[cfg_attr(feature = "clap", command(flatten))]
    filesystem: self::filesystem::StoreBuilder<S>,
}

impl<S> StoreBuilder<S>
where
    S: StateMap,
{
    pub(super) async fn build(self) -> io::Result<Store<S>> {
        let Self { filesystem } = self;
        Ok(Store {
            filesystem: filesystem.build().await?,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Store<S>
where
    S: StateMap,
{
    pub(crate) filesystem: self::filesystem::Store<S>,
}

impl<S> Store<S>
where
    S: StateMap,
{
    pub(super) fn clear(&mut self) {
        self.filesystem.clear();
    }
}
