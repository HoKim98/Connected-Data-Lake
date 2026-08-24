use serde::{Deserialize, Serialize};

use crate::{
    buf::Buf,
    builtins,
    debug::DebugCounter,
    fd::{AsRawFd, RawFd},
    primitive::U64Primitive,
    print,
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[inline]
const fn default_fd() -> RawFd {
    print::STDOUT.as_raw_fd()
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FdSinkTemplate {
    #[serde(default = "default_fd")]
    pub fd: RawFd,
}

#[static_element(crate_name = "crate")]
pub struct FdSink {
    counter: DebugCounter,
    fd: RawFd,
}

impl StaticElement for FdSink {
    type Template = FdSinkTemplate;

    const NUM_SRCS: usize = 1;
    const NUM_SINKS: usize = 0;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template { fd } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [] = sinks;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/fdsink").await,
            fd,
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
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [] = sinks;

        // do nothing if the fd was already closed
        if fd.is_broken() {
            return Ok(ElementResult::Terminate);
        }

        // read a chunk
        match src {
            Some(chunk) => {
                // do nothing if the chunk is empty
                if chunk.is_empty() {
                    return Ok(ElementResult::Consumed);
                }

                // write
                let src = chunk.as_slice();
                let dst = *fd;
                let count = src.len().to_u64();
                let nonblock = false;
                let write = counter
                    .with(|| builtins::pipe::write(src, dst, count, nonblock))
                    .await?;

                if write == 0 {
                    // fuse
                    *fd = -1; // close
                    counter.print().await;
                }
                Ok(ElementResult::Consumed)
            }
            // empty buffer
            None => {
                // fuse
                *fd = -1; // close
                counter.print().await;
                Ok(ElementResult::Consumed)
            }
        }
    }
}
