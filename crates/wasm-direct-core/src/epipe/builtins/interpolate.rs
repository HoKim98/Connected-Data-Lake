extern crate alloc;

use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::{
    buf::{Buf, BufDyn},
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[inline]
fn default_sep() -> String {
    "\n".into()
}

enum Mode {
    AttachPrefix { skip: bool },
    AttachSuffix,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InterpolateTemplate {
    #[serde(default = "default_sep")]
    pub sep: String,

    #[serde(default)]
    pub tail: Option<bool>,
}

#[static_element(crate_name = "crate")]
pub struct Interpolate {
    sep: String,
    mode: Mode,
}

impl StaticElement for Interpolate {
    type Template = InterpolateTemplate;

    const NUM_SRCS: usize = 1;
    const NUM_SINKS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template { ref sep, tail } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // done
        Ok(Self {
            sep: sep.clone(),
            mode: if tail.unwrap_or_else(|| sep == "\n") {
                Mode::AttachSuffix
            } else {
                Mode::AttachPrefix { skip: true }
            },
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref sep,
            ref mut mode,
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [sink] = sinks;

        // read a chunk
        let chunk = match src {
            Some(chunk) => chunk,
            None => return Ok(ElementResult::Fuse),
        };

        // yield
        match *mode {
            Mode::AttachPrefix { skip: true } => {
                *mode = Mode::AttachPrefix { skip: false };
                Ok(ElementResult::Ready(chunk))
            }
            Mode::AttachPrefix { skip: false } => {
                let mut new_chunk = sink.alloc().await;
                new_chunk.extend_from_slice(sep.as_bytes())?;
                new_chunk.extend_from_slice(chunk.as_slice())?;
                Ok(ElementResult::Ready(new_chunk.freeze()))
            }
            Mode::AttachSuffix => {
                let mut chunk = chunk.to_mut().await;
                chunk.extend_from_slice(sep.as_bytes())?;
                Ok(ElementResult::Ready(chunk.freeze()))
            }
        }
    }
}
