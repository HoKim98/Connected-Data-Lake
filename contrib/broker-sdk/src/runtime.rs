use core::{fmt, future::ready};
use std::{borrow::Cow, format, io};

use futures::stream::{self, FusedStream};
use wasm_direct_async_runtime::{
    dma::{DMAKind, task::JoinHandle},
    fd,
};
use wasm_direct_utils::clap::{Args, FromArgMatches};

use crate::models::UniqueAddr;

#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    pub src: bool,
    pub sink: bool,
}

impl ConnectOptions {
    #[inline]
    pub const fn with_src() -> Self {
        Self {
            src: true,
            sink: false,
        }
    }

    #[inline]
    pub const fn with_sink() -> Self {
        Self {
            src: false,
            sink: true,
        }
    }

    #[inline]
    pub const fn bidirect() -> Self {
        Self {
            src: true,
            sink: true,
        }
    }
}

pub struct ChannelBuilder {
    inner: Channel,
}

impl ChannelBuilder {
    #[inline]
    pub fn src(mut self, rx: Option<fd::AnyFd>) -> Self {
        self.inner.src = rx;
        self
    }

    #[inline]
    pub fn sink(mut self, tx: Option<fd::AnyFd>) -> Self {
        self.inner.sink = tx;
        self
    }

    #[inline]
    pub fn task(mut self, handle: JoinHandle<io::Result<()>>) -> Self {
        self.inner._handle = Some(handle);
        self
    }

    #[inline]
    pub fn build(self) -> Channel {
        self.inner
    }
}

pub struct Channel {
    _handle: Option<JoinHandle<io::Result<()>>>,
    src: Option<fd::AnyFd>,
    sink: Option<fd::AnyFd>,
    uaddr: UniqueAddr,
}

impl Channel {
    #[inline]
    pub const fn builder(uaddr: UniqueAddr) -> ChannelBuilder {
        ChannelBuilder {
            inner: Self {
                _handle: None,
                src: None,
                sink: None,
                uaddr,
            },
        }
    }

    #[inline]
    pub fn src(&self) -> Option<fd::AnyFd> {
        self.src
    }

    #[inline]
    pub fn sink(&self) -> Option<fd::AnyFd> {
        self.sink
    }

    #[inline]
    pub const fn uaddr(&self) -> &UniqueAddr {
        &self.uaddr
    }
}

pub trait BrokerBuilder
where
    Self: Clone + fmt::Debug + Args + FromArgMatches,
{
    type Target: Broker;

    fn build(self) -> impl Future<Output = io::Result<Self::Target>> + Send;

    #[inline]
    fn dma(&self) -> DMAKind {
        Default::default()
    }
}

#[derive(Clone, Debug, Default)]
pub struct BrokerProperties<'a> {
    pub connect: Option<bool>,
    pub persistent: Option<bool>,
    pub protocol: Option<Cow<'a, str>>,
    pub sink: Option<bool>,
    pub src: Option<bool>,
    pub stream: Option<bool>,
    pub subscribe: Option<bool>,
    pub versioning: Option<bool>,
}

#[doc(hidden)]
mod sealed {
    use std::{boxed::Box, rc::Rc, sync::Arc};

    use super::BrokerProperties;

    pub trait BrokerPropertiesGuard<'a> {
        fn as_ref(&self) -> &BrokerProperties<'a>;
    }

    impl<'a> BrokerPropertiesGuard<'a> for BrokerProperties<'a> {
        #[inline]
        fn as_ref(&self) -> &BrokerProperties<'a> {
            self
        }
    }

    impl<'a> BrokerPropertiesGuard<'a> for Box<BrokerProperties<'a>> {
        #[inline]
        fn as_ref(&self) -> &BrokerProperties<'a> {
            self
        }
    }

    impl<'a> BrokerPropertiesGuard<'a> for Rc<BrokerProperties<'a>> {
        #[inline]
        fn as_ref(&self) -> &BrokerProperties<'a> {
            self
        }
    }

    impl<'a> BrokerPropertiesGuard<'a> for Arc<BrokerProperties<'a>> {
        #[inline]
        fn as_ref(&self) -> &BrokerProperties<'a> {
            self
        }
    }

    impl<'a, T> BrokerPropertiesGuard<'a> for &T
    where
        T: BrokerPropertiesGuard<'a>,
    {
        #[inline]
        fn as_ref(&self) -> &BrokerProperties<'a> {
            (*self).as_ref()
        }
    }
}

pub trait Broker {
    type Properties<'a>: self::sealed::BrokerPropertiesGuard<'a>
    where
        Self: 'a;

    fn connect(
        &self,
        uaddr: UniqueAddr,
        options: &ConnectOptions,
    ) -> impl Future<Output = io::Result<Channel>> + Send {
        use self::sealed::BrokerPropertiesGuard;

        let _ = (uaddr, options);
        let props = self.properties();
        let protocol = props.as_ref().protocol.as_deref().unwrap_or("this");
        let kind = io::ErrorKind::Unsupported;
        let error = format!("`connect` is not support yet for {protocol} protocol");
        ready(Err(io::Error::new(kind, error)))
    }

    fn properties(&self) -> Self::Properties<'_>;

    fn subscribe(
        &self,
    ) -> impl Future<Output = impl FusedStream<Item = io::Result<Channel>> + Send> + Send {
        ready(stream::empty())
    }
}
