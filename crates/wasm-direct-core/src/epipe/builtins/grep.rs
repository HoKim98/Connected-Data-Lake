extern crate alloc;

use core::future::ready;

use alloc::{collections::VecDeque, format, string::String};

use bytes::{Buf as _, Bytes, BytesMut};
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    buf::{Buf, BufDyn},
    debug::DebugCounter,
    future::requeue,
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GrepTemplate {
    #[serde(default)]
    pub pattern: String,
}

#[static_element(crate_name = "crate")]
pub struct Grep {
    counter: DebugCounter,
    buf: Option<Bytes>,
    outputs: VecDeque<Bytes>,
    re: Regex,
    is_fused: bool,
}

impl StaticElement for Grep {
    type Template = GrepTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template { ref pattern } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // compile a regular expression
        let pattern = if pattern.is_empty() {
            r"(?m)^.*$".into()
        } else {
            format!(r"(?m)^.*{pattern}.*$")
        };
        let re = Regex::new(&pattern)?;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/grep").await,
            buf: Default::default(),
            outputs: Default::default(),
            re,
            is_fused: false,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut buf,
            ref mut outputs,
            ref re,
            ref mut is_fused,
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [sink] = sinks;

        // fuse
        *is_fused |= src.is_none();

        // concat
        if let Some(mut data) = match src {
            Some(chunk) => match buf.take() {
                Some(buf) => {
                    let mut buf: BytesMut = buf.into();
                    buf.extend_from_slice(chunk.as_slice());
                    Some(buf.freeze())
                }
                None => Some(Bytes::from(chunk.as_slice().to_vec())),
            },
            None => buf.take(),
        } {
            let len = data.len();

            // filter
            let matches = counter.with(|| ready(re.find_iter(&data))).await;
            outputs.extend(
                matches
                    .filter(|m| m.end() < len && data[m.end()] == b'\n')
                    .map(|m| data.slice(m.start()..m.end())),
            );

            // consume the complete lines
            let mut offset = 0;
            for (index, byte) in data.iter().enumerate().rev() {
                if *byte == b'\n' {
                    offset = index + 1;
                    break;
                }
            }
            if offset < len {
                data.advance(offset);
                *buf = Some(data);
            }
        }

        // yield
        match outputs.pop_front() {
            Some(chunk) => {
                if *is_fused {
                    requeue().await;
                }
                let mut buf = sink.alloc().await;
                buf.extend_from_slice(&chunk)?;
                Ok(ElementResult::Ready(buf.freeze()))
            }
            None => {
                if *is_fused {
                    // fuse
                    counter.print().await;
                    Ok(ElementResult::Fuse)
                } else {
                    Ok(ElementResult::Consumed)
                }
            }
        }
    }
}
