pub extern crate wasm_direct_plugin_sdk as sdk;

use std::io;

use futures::stream::{FusedStream, select_all};
use wasm_direct_async_runtime::future::DynFusedSendStream;

macro_rules! impl_builder {
    { $(
        $protocol:ident: {
            crate: $extern_crate:ident,
            feature: $feature:literal,
        },
    )* } => {
        #[derive(Clone, Debug)]
        #[cfg_attr(feature = "clap", derive(::clap::Parser))]
        #[cfg_attr(feature = "clap", group(skip))]
        pub struct Builder { $(
            #[cfg(feature = $feature)]
            #[cfg_attr(feature = "clap", command(flatten))]
            $protocol: ::$extern_crate::Builder,
        )* }

        impl ::wasm_direct_plugin_sdk::builder::Builder for Builder {
            type Target = Plugin;

            async fn build(self) -> io::Result<Self::Target> {
                let Self { $(
                    #[cfg(feature = $feature)]
                    $protocol,
                )* } = self;

                Ok(Self::Target { $(
                    #[cfg(feature = $feature)]
                    $protocol: $protocol.build().await?,
                )* })
            }
        }

        #[derive(Debug)]
        pub struct Plugin { $(
            #[cfg(feature = $feature)]
            $protocol: ::$extern_crate::Plugin,
        )* }
    };
}

macro_rules! impl_broker {
    { $(
        $protocol:ident: {
            crate: $extern_crate:ident,
            feature: $feature:literal,
        },
    )* } => {
        impl ::wasm_direct_plugin_sdk::broker::Broker for Plugin {
            type Properties<'a> = ::sdk::broker::BrokerProperties<'a>;

            #[allow(unused_variables)]
            async fn connect(
                &self,
                uaddr: ::sdk::broker::models::UniqueAddr,
                options: &::sdk::broker::ConnectOptions,
            ) -> io::Result<::sdk::broker::Channel> {
                match uaddr.protocol() {
                    $(
                        #[cfg(feature = $feature)]
                        $feature => self.$protocol.connect(uaddr, options).await,
                    )*
                    protocol => {
                        let kind = io::ErrorKind::Unsupported;
                        let error = format!("Unsupported protocol: {protocol}");
                        Err(io::Error::new(kind, error))
                    }
                }
            }

            #[inline]
            fn properties(&self) -> Self::Properties<'_> {
                Self::Properties::default()
            }

            async fn subscribe(&self) -> impl FusedStream<Item = io::Result<::sdk::broker::Channel>> + Send {
                select_all::<[DynFusedSendStream<_>; _]>([ $(
                    #[cfg(feature = $feature)]
                    Box::pin(self.$protocol.subscribe().await),
                )* ])
            }
        }
    };
}

impl ::sdk::Plugin for Plugin {
    type Filesystem = ::wasm_direct_plugin_fs::Plugin;

    #[inline]
    fn default_filesystem(&self) -> &Self::Filesystem {
        &self.fs
    }
}

impl Plugin {}

impl_builder! {
    // dds: {
    //     crate: wasm_direct_plugin_dds,
    //     feature: "dds",
    // },
    fs: {
        crate: wasm_direct_plugin_fs,
        feature: "fs",
    },
    kafka: {
        crate: wasm_direct_plugin_kafka,
        feature: "kafka",
    },
}

impl_broker! {
    // dds: {
    //     crate: wasm_direct_plugin_dds,
    //     feature: "dds",
    // },
    fs: {
        crate: wasm_direct_plugin_fs,
        feature: "fs",
    },
    kafka: {
        crate: wasm_direct_plugin_kafka,
        feature: "kafka",
    },
}
