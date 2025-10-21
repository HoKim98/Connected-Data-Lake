pub extern crate wasm_direct_broker_sdk as sdk;

use std::io;

use futures::stream::{FusedStream, select_all};
use sdk::{
    models::UniqueAddr,
    runtime::{BrokerProperties, Channel, ConnectOptions},
};
use wasm_direct_async_runtime::future::DynFusedSendStream;

macro_rules! impl_broker {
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

        impl ::wasm_direct_broker_sdk::runtime::BrokerBuilder for Builder {
            type Target = Broker;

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
        pub struct Broker { $(
            #[cfg(feature = $feature)]
            $protocol: ::$extern_crate::Broker,
        )* }

        impl ::wasm_direct_broker_sdk::runtime::Broker for Broker {
            type Properties<'a> = BrokerProperties<'a>;

            #[allow(unused_variables)]
            async fn connect(
                &self,
                uaddr: UniqueAddr,
                options: &ConnectOptions,
            ) -> io::Result<Channel> {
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

            async fn subscribe(&self) -> impl FusedStream<Item = io::Result<Channel>> + Send {
                select_all::<[DynFusedSendStream<_>; _]>([ $(
                    #[cfg(feature = $feature)]
                    Box::pin(self.$protocol.subscribe().await),
                )* ])
            }
        }
    };
}

impl_broker! {
    // dds: {
    //     crate: wasm_direct_broker_dds,
    //     feature: "dds",
    // },
    fs: {
        crate: wasm_direct_broker_fs,
        feature: "fs",
    },
    kafka: {
        crate: wasm_direct_broker_kafka,
        feature: "kafka",
    },
}
