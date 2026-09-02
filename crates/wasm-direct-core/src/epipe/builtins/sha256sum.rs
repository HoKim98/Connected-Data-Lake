extern crate alloc;

use alloc::string::String;
use core::{future::ready, mem};

use serde::{Deserialize, Serialize};

use crate::{
    buf::{Buf, BufDyn},
    debug::DebugCounter,
    error::bail,
    result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

use ring::digest::{Context, SHA256, SHA256_OUTPUT_LEN};

const HEX_CAPACITY: usize = 2 * SHA256_OUTPUT_LEN;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Sha256SumTemplate {
    #[serde(default)]
    pub expect: Option<String>,
}

#[static_element(crate_name = "crate")]
pub struct Sha256Sum {
    counter: DebugCounter,
    context: Context,
    expect: Option<String>,
}

impl StaticElement for Sha256Sum {
    type Template = Sha256SumTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template { ref expect } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/sha256sum").await,
            context: Context::new(&SHA256),
            expect: expect.clone(),
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut context,
            ref expect,
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [sink] = sinks;

        // read a chunk
        match src {
            // digest
            Some(chunk) => {
                counter
                    .with(|| ready(context.update(chunk.as_slice())))
                    .await;
                Ok(ElementResult::Consumed)
            }
            // complete
            None => {
                // fuse
                counter.print().await;

                // switch context
                let mut old_context = Context::new(&SHA256);
                mem::swap(&mut old_context, context);

                // allocate a buffer
                let mut chunk = sink.alloc().await;
                let output = chunk.try_reserve_assumed(HEX_CAPACITY)?;

                // complete
                // SAFETY: The only case where the `encode_to_slice` function
                // returns an error is when the buffer size is insufficient.
                // The buffer size is pre-validated already, so there is no
                // encounter this error.
                let digest = old_context.finish();
                unsafe {
                    ::hex::encode_to_slice(digest.as_ref(), &mut *output)
                        .unwrap_unchecked()
                }

                // validate
                if let Some(expect) = expect.as_deref()
                    && expect.as_bytes() != output
                {
                    let given = str::from_utf8(output)?;
                    bail!(
                        Other,
                        "invalid hash: expected {expect:?} but given {given:?}"
                    )
                }

                // yield
                Ok(ElementResult::Ready(chunk.freeze()))
            }
        }
    }
}
