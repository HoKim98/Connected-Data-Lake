use core::future::ready;

use serde::Deserialize;

use crate::{
    buf::{Buf, BufDyn},
    debug::DebugCounter,
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct QueueTemplate {}

#[static_element(crate_name = "crate")]
pub struct Queue {
    counter: DebugCounter,
}

impl StaticElement for Queue {
    type Template = QueueTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {} = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/queue").await,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self { ref mut counter } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [sink] = sinks;

        // read a chunk
        let src = match src {
            Some(chunk) => chunk,
            None => {
                counter.print().await;
                return Ok(ElementResult::Fuse);
            }
        };

        // copy
        let mut chunk = sink.alloc().await;
        counter
            .with(|| ready(chunk.extend_from_slice(src.as_slice())))
            .await?;

        // yield
        Ok(ElementResult::Ready(chunk.freeze()))
    }
}
