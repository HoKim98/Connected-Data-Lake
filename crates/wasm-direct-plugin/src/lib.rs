pub extern crate wasm_direct_plugin_sdk as sdk;

use std::io;

use futures::TryFutureExt;
#[cfg(any(feature = "_base-broker"))]
use futures::stream::{FusedStream, select_all};
use sdk::fs::{BoxedFile, DynFile};
#[cfg(any(feature = "_base-broker"))]
use wasm_direct_async_runtime::future::DynFusedSendStream;

// type BytesMut = wasm_direct_async_runtime::buf::PagedBytesMut;
type BytesMut = ::bytes::BytesMut;

macro_rules! impl_builder {
    { $(
        $protocol:ident: {
            crate: $extern_crate:ident,
            feature: $feature:literal,
        },
    )* } => {
        $(
            #[cfg(feature = $feature)]
            pub extern crate $extern_crate as $protocol;
        )*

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
        #[cfg(any(feature = "_base-broker"))]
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

macro_rules! impl_fs {
    { $(
        $protocol:ident: {
            crate: $extern_crate:ident,
            feature: $feature:literal,
        },
    )* } => {
        #[cfg(feature = "_base-fs")]
        impl Plugin { $(
            #[cfg(feature = $feature)]
            pub const fn $protocol(
                &self,
            ) -> &impl ::wasm_direct_plugin_sdk::fs::Filesystem<
                BytesMut,
                File = <::$extern_crate::Plugin as ::wasm_direct_plugin_sdk::fs::Filesystem<BytesMut>>::File,
            > {
                &self.$protocol
            }
        )* }
    };
}

#[cfg(feature = "_base-fs")]
impl ::sdk::fs::Filesystem<BytesMut> for Plugin {
    type File = BoxedFile<BytesMut>;

    #[inline]
    fn create(
        &self,
        key: String,
        mkdir: bool,
    ) -> impl Future<Output = io::Result<DynFile<BytesMut, Self::File>>> + Send {
        self.default_filesystem()
            .create(key, mkdir)
            .map_ok(DynFile::boxed)
    }

    #[inline]
    fn entry(
        &self,
        key: String,
        options: ::sdk::fs::EntryOptions,
    ) -> impl Future<Output = io::Result<::sdk::fs::FileEntry>> + Send {
        self.default_filesystem().entry(key, options)
    }

    #[inline]
    fn exists(&self, key: String) -> impl Future<Output = io::Result<()>> + Send {
        self.default_filesystem().exists(key)
    }

    #[inline]
    fn get(
        &self,
        key: String,
    ) -> impl Future<Output = io::Result<DynFile<BytesMut, Self::File>>> + Send {
        self.default_filesystem().get(key).map_ok(DynFile::boxed)
    }

    #[inline]
    fn metadata(
        &self,
        key: String,
    ) -> impl Future<Output = io::Result<::sdk::fs::Metadata>> + Send {
        self.default_filesystem().metadata(key)
    }

    #[inline]
    fn mkdir(&self, key: String, recursive: bool) -> impl Future<Output = io::Result<()>> + Send {
        self.default_filesystem().mkdir(key, recursive)
    }

    #[inline]
    fn remove(
        &self,
        key: String,
        options: ::sdk::fs::RemoveOptions,
    ) -> impl Future<Output = io::Result<()>> + Send {
        self.default_filesystem().remove(key, options)
    }

    #[inline]
    fn rename(&self, src: String, dst: String) -> impl Future<Output = io::Result<()>> + Send {
        self.default_filesystem().rename(src, dst)
    }
}

#[cfg(feature = "_base-fs")]
impl ::sdk::Plugin for Plugin {
    type BytesMut = BytesMut;
}

#[cfg(feature = "_base-fs")]
impl Plugin {
    #[inline]
    const fn default_filesystem<'a, 'b>(
        &'a self,
    ) -> &'a impl ::sdk::fs::Filesystem<
        BytesMut,
        File = impl ::sdk::fs::File<BytesMut, External = ()> + 'b,
    > {
        #[cfg(feature = "fs")]
        {
            self.fs()
        }
        #[cfg(all(not(feature = "fs"), feature = "opendal"))]
        {
            self.opendal()
        }
        #[cfg(all(not(feature = "fs"), not(feature = "opendal")))]
        compile_error!("Cannot enable \"_base-fs\" feature manually")
    }
}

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
    opendal: {
        crate: wasm_direct_plugin_opendal,
        feature: "opendal",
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

impl_fs! {
    fs: {
        crate: wasm_direct_plugin_fs,
        feature: "fs",
    },
    opendal: {
        crate: wasm_direct_plugin_opendal,
        feature: "opendal",
    },
}
