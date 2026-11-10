#[cfg_attr(not(feature = "builtins-full"), allow(dead_code))]
mod asyncify;
#[cfg_attr(not(feature = "builtins-full"), allow(dead_code))]
mod consts;
#[cfg_attr(not(feature = "builtins-full"), allow(dead_code))]
mod io;
pub mod ioctl;

use core::{
    pin::Pin,
    task::{Context, Poll},
};

use crate::{
    link_builtins,
    result::Result,
    runtime::{WorkHandle, WorkId, WorkModule},
};

link_builtins! {
    struct LinkSet: Blocking {
        #[cfg(feature = "builtins-clock")]
        pub clock: ClockModule,
        #[cfg(feature = "builtins-fs")]
        pub fs: FilesystemModule,
        #[cfg(feature = "builtins-fs")]
        pub fs_stream: FilesystemStreamModule,
        #[cfg(feature = "builtins-pipe")]
        pub pipe: PipeModule,
        #[cfg(feature = "builtins-process")]
        pub process: ProcessModule,
        #[cfg(feature = "builtins-socket")]
        pub socket: SocketModule,
        #[cfg(all(feature = "alloc", feature = "builtins-socket"))]
        pub socket_stream: SocketStreamModule,
        #[cfg(feature = "builtins-time")]
        pub time: TimeModule,
    }
}

/// A thread-local blocking runtime module builder.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, Default)]
pub struct BlockingBuilder {}

impl BlockingBuilder {
    /// Creates a new [`Blocking`].
    #[inline]
    pub fn build(self) -> Result<Blocking> {
        // Complete building a module
        Ok(Blocking {
            is_started: false,
            links: Default::default(),
        })
    }
}

/// A libc-based blocking runtime module.
#[derive(Debug)]
pub struct Blocking {
    is_started: bool,
    links: LinkSet,
}

impl WorkModule for Blocking {
    #[inline]
    fn start(&mut self, id: WorkId) -> Result<()> {
        // Link submodules
        self.links.link(id, self)?;

        // Complete
        self.is_started = true;
        Ok(())
    }
}

impl WorkHandle for Blocking {}

impl Future for Blocking {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending // no-op
    }
}
