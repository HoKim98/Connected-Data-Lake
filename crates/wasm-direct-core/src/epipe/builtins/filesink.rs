use serde::{Deserialize, Serialize};

use crate::{
    buf::Buf, debug::DebugCounter, fs, path::PathBuf,
    primitive::UnsignedPrimitive, result::Result,
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[inline]
const fn default_create() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileSinkTemplate {
    #[serde(default = "default_create")]
    pub create: bool,

    pub path: PathBuf,

    #[serde(default)]
    pub mkdir: bool,
}

#[static_element(crate_name = "crate")]
pub struct FileSink {
    counter: DebugCounter,
    file: Option<fs::File>,
    offset: i64,
}

impl StaticElement for FileSink {
    type Template = FileSinkTemplate;

    const NUM_SRCS: usize = 1;
    const NUM_SINKS: usize = 0;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {
            create,
            ref path,
            mkdir,
        } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [] = sinks;

        // open a file
        let file = if create {
            fs::File::create(&path, mkdir).await?
        } else {
            let options = fs::FileOptions::default().write_only();
            fs::File::open(&path, options).await?
        };

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/fdsink").await,
            file: Some(file),
            offset: 0,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut file,
            ref mut offset,
        } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [] = sinks;

        // do nothing if the file was already closed
        let f = match file.take() {
            Some(file) => file,
            None => return Ok(ElementResult::Terminate),
        };

        // read a chunk
        match src {
            Some(chunk) => {
                // do nothing if the chunk is empty
                if chunk.is_empty() {
                    return Ok(ElementResult::Consumed);
                }

                // write
                let src = chunk.as_slice();
                let write = counter.with(|| f.write_to(*offset, src)).await?;

                if write == 0 {
                    // fuse
                    f.close().await?;
                    counter.print().await;
                } else {
                    *offset += write.to_signed();
                    *file = Some(f);
                }
                Ok(ElementResult::Consumed)
            }
            // empty buffer
            None => {
                // fuse
                f.close().await?;
                counter.print().await;
                Ok(ElementResult::Consumed)
            }
        }
    }
}
