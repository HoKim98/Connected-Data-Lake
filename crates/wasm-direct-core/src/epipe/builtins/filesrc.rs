use byte_unit::Byte;
use serde::{Deserialize, Serialize};

use crate::{
    builtins,
    debug::DebugCounter,
    fs,
    future::requeue,
    page,
    path::PathBuf,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileSrcTemplate {
    pub path: PathBuf,

    #[serde(default = "default_chunk_size", alias = "bs")]
    pub chunk_size: Byte,

    #[serde(default)]
    pub size: Byte,
}

#[static_element(crate_name = "crate")]
pub struct FileSrc {
    counter: DebugCounter,
    file: Option<fs::File>,
    chunk_size: usize,
    offset: i64,
    size: u64,
}

impl StaticElement for FileSrc {
    type Template = FileSrcTemplate;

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
            ref path,
            chunk_size,
            size,
        } = template;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // open a file
        let options = fs::FileOptions::default().read_only();
        let file = fs::File::open(path, options).await?;

        // read a chunk size
        let chunk_size = match chunk_size.as_u64() {
            0 => builtins::pipe::get_max_pipe_size().await?.to_usize(),
            size => size.to_usize_or_max(),
        }
        .min(sink.chunk_size());

        // clamp a size
        let size = match size.as_u64() {
            0 => file.metadata.size,
            size => file.metadata.size.min(size),
        };

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/filesrc").await,
            file: Some(file),
            chunk_size,
            offset: 0,
            size,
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
            chunk_size,
            ref mut offset,
            size,
        } = self;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // do nothing if the file was already closed
        let f = match file.take() {
            Some(file) => file,
            None => return Ok(ElementResult::Consumed),
        };

        // read a chunk
        if let Some(remaining) = size.checked_sub_signed(*offset)
            && remaining > 0
        {
            let mut chunk = sink.alloc().await;
            let count = chunk_size.to_u64().min(remaining);
            let read = counter
                .with(|| f.read_buf(&mut chunk, *offset, count))
                .await?;

            if read == 0 {
                // fuse
                f.close().await?;
                counter.print().await;
                Ok(ElementResult::Fuse)
            } else {
                requeue().await;
                *file = Some(f);
                *offset = offset.saturating_add_unsigned(read);
                Ok(ElementResult::Ready(chunk.freeze()))
            }
        } else {
            // fuse
            f.close().await?;
            counter.print().await;
            Ok(ElementResult::Fuse)
        }
    }
}
