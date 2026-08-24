use byte_unit::Byte;
use serde::{Deserialize, Serialize};

use crate::{
    builtins,
    debug::DebugCounter,
    fd::{AsRawFd, RawFd},
    future::requeue,
    page,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
    print,
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementContext, ElementResult, StaticElement,
    static_element,
};

#[inline]
const fn default_chunk_size() -> Byte {
    Byte::from_u64(page::PAGE_SIZE.to_u64())
}

#[inline]
const fn default_fd() -> RawFd {
    print::STDIN.as_raw_fd()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FdSrcTemplate {
    #[serde(default = "default_fd")]
    pub fd: RawFd,

    #[serde(default = "default_chunk_size", alias = "bs")]
    pub chunk_size: Byte,

    #[serde(default)]
    pub nonblock: Option<bool>,
}

#[static_element(crate_name = "crate")]
pub struct FdSrc {
    counter: DebugCounter,
    fd: RawFd,
    chunk_size: usize,
    nonblock: bool,
}

impl StaticElement for FdSrc {
    type Template = FdSrcTemplate;

    const NUM_SRCS: usize = 0;
    const NUM_SINKS: usize = 1;

    #[inline]
    fn link_sinks<U>(
        template: &Self::Template,
        ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        if let Some(bufs) = ctx.get_buffer_pools_array() {
            Ok(bufs)
        } else {
            let chunk_size = template.chunk_size.as_u64().to_usize_or_max();
            let queue_size = 32;
            Ok([ctx.create_buffer_pool(chunk_size, queue_size)?])
        }
    }

    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {
            fd,
            chunk_size,
            mut nonblock,
        } = template;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // read a chunk size
        let chunk_size = match chunk_size.as_u64() {
            0 => {
                // enable non-blocking I/O
                if nonblock.is_none() {
                    nonblock = Some(true);
                }

                builtins::pipe::get_pipe_size(fd).await?.to_usize()
            }
            size => size.to_usize_or_max(),
        }
        .min(sink.chunk_size());
        let nonblock = nonblock.unwrap_or_default();

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/fdsrc").await,
            fd,
            chunk_size,
            nonblock,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut fd,
            chunk_size,
            nonblock,
        } = self;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // do nothing if the fd was already closed
        if fd.is_broken() {
            return Ok(ElementResult::Consumed);
        }

        // read a chunk
        let src = *fd;
        let mut chunk = sink.alloc().await;
        let count = chunk_size.to_u64();
        let read = counter
            .with(|| builtins::pipe::read(src, &mut chunk, count, nonblock))
            .await?;

        if read == 0 {
            // fuse
            *fd = -1; // close
            counter.print().await;
            Ok(ElementResult::Fuse)
        } else {
            requeue().await;
            Ok(ElementResult::Ready(chunk.freeze()))
        }
    }
}
