use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};

use wasm_direct_async_runtime::{fd::IntoAnyFd, fs::FileOptions, ops};
use wasm_direct_broker_sdk::{
    models::UniqueAddr,
    runtime::{BrokerProperties, Channel, ConnectOptions},
};

fn parse_path(root: &Path, uaddr: &UniqueAddr) -> PathBuf {
    let mut path = match uaddr.name() {
        Some(name) => root.join(name),
        None => root.into(),
    };
    path.set_extension(uaddr.format());
    path
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct Builder {
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "fs-local-root",
            env = "FS_LOCAL_ROOT",
            value_name = "PATH",
            default_value = "./root",
        )
    )]
    fs_local_root: PathBuf,
}

impl ::wasm_direct_broker_sdk::runtime::BrokerBuilder for Builder {
    type Target = Broker;

    async fn build(self) -> io::Result<Self::Target> {
        let Self { fs_local_root } = self;
        Ok(Broker {
            root: fs_local_root.canonicalize()?,
        })
    }
}

#[derive(Debug)]
pub struct Broker {
    root: PathBuf,
}

impl ::wasm_direct_broker_sdk::runtime::Broker for Broker {
    type Properties<'a> = BrokerProperties<'a>;

    async fn connect(&self, uaddr: UniqueAddr, options: &ConnectOptions) -> io::Result<Channel> {
        debug_assert_eq!(uaddr.protocol(), "kafka", "Invalid protocol");
        let Self { root } = self;
        let ConnectOptions { src, sink } = *options;

        let options = match (src, sink) {
            (false, false) => return Ok(Channel::builder(uaddr).build()),
            (false, true) => FileOptions::default().create().write_only(),
            (true, false) => FileOptions::default().read_only(),
            (true, true) => FileOptions::default().append(),
        };
        let path = parse_path(root, &uaddr);

        #[cfg(feature = "tracing")]
        ::tracing::debug!("File path: {}", path.display());

        let file = ops::open_file(&path, options).await?.into_any_fd();

        let src = if src { Some(file) } else { None };
        let sink = if sink { Some(file) } else { None };
        Ok(Channel::builder(uaddr).src(src).sink(sink).build())
    }

    #[inline]
    fn properties(&self) -> Self::Properties<'_> {
        Self::Properties {
            connect: Some(true),
            persistent: Some(true),
            protocol: Some(Cow::Borrowed("fs")),
            sink: Some(true),
            src: Some(true),
            stream: Some(false),
            // TODO: Migrate `wasm-direct-watcher-fs` into `subscribe`
            subscribe: Some(false),
            versioning: Some(false),
        }
    }
}
