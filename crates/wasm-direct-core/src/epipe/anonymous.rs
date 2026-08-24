extern crate alloc;

use alloc::boxed::Box;
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Stream, StreamExt, stream};
use itertools::Itertools;

use crate::{
    buf::{Buf, BufDyn},
    error::bail,
    future::DynStream,
    page,
    result::Result,
};

use super::{
    buf::{EPipeBuf, EPipeBufQueue},
    element::{ElementResult, ElementState, StaticElement},
};

/// The number of buffers in each anonymous `ePipe` node buffer pool.
const QUEUE_SIZE: usize = 32;

/// An anonymous `ePipe` node source instance.
pub struct AnonymousNodeInstance(DynStream<'static, Result<EPipeBuf>>);

impl AnonymousNodeInstance {
    /// Creates a new unnamed [`AnonymousNodeInstance`] with the given `src`
    /// stream.
    #[inline]
    pub fn new<S>(src: S) -> Self
    where
        S: Stream<Item = Result<EPipeBuf>> + 'static,
    {
        Self(Box::pin(src))
    }
}

impl Stream for AnonymousNodeInstance {
    type Item = Result<EPipeBuf>;

    #[inline]
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.0.as_mut().poll_next(cx)
    }
}

/// An initialized anonymous `ePipe` node.
struct AnonymousNodeElement<T>
where
    T: StaticElement,
    [(); T::NUM_SRCS]:,
    [(); T::NUM_SINKS]:,
{
    bufs: [EPipeBufQueue; T::NUM_SRCS],
    element: T,
    sinks: [EPipeBufQueue; T::NUM_SINKS],
}

impl<T> AnonymousNodeElement<T>
where
    T: StaticElement,
    [(); T::NUM_SRCS]:,
    [(); T::NUM_SINKS]:,
{
    /// Creates a new [`NodeElement`] with the given `template`.
    async fn new(template: &T::Template) -> Result<Self> {
        // create the source buffer pools
        let mut state =
            ElementState::<usize>::with_capacity(T::NUM_SRCS + T::NUM_SINKS);
        for _ in 0..T::NUM_SRCS {
            state.create_buffer_pool(page::PAGE_SIZE, QUEUE_SIZE)?;
        }

        // link the sink buffer pools
        let sinks = state.with(|ctx| T::link_sinks::<usize>(template, ctx))?;

        // collect the source buffer pools
        let bufs = match state
            .into_bufs()
            .into_iter()
            .take(T::NUM_SRCS)
            .collect_array()
        {
            Some(bufs) => bufs,
            None => bail!(OutOfMemory, "cannot allocate ePipe node buffers"),
        };

        // instantiate
        let element = T::init(template, &bufs, &sinks).await?;
        Ok(Self {
            bufs,
            element,
            sinks,
        })
    }

    /// Copies the given `chunk` into a corresponding source buffer.
    async fn alloc(&mut self, index: usize, chunk: &[u8]) -> Result<EPipeBuf> {
        let Self {
            ref mut bufs,
            element: _,
            ref mut sinks,
        } = *self;
        let buf = &mut bufs[index];

        // grow the buffer pool if the chunk does not fit in
        if buf.chunk_size() < chunk.len() {
            let chunk_size =
                chunk.len().next_power_of_two().max(page::PAGE_SIZE);
            let queue = EPipeBufQueue::new(chunk_size, QUEUE_SIZE)?;

            // relink the sinks sharing the pool
            for sink in sinks.iter_mut() {
                if sink.as_raw() == buf.as_raw() {
                    *sink = queue.clone();
                }
            }
            *buf = queue;
        }

        // copy
        let mut src = buf.alloc().await;
        src.extend_from_slice(chunk)?;
        Ok(src.freeze())
    }
}

/// An anonymous `ePipe` node state.
struct AnonymousNodeState<T>
where
    T: StaticElement,
    [(); T::NUM_SRCS]:,
    [(); T::NUM_SINKS]:,
{
    inner: Option<AnonymousNodeElement<T>>,
    is_eof: [bool; T::NUM_SRCS],
    is_fused: bool,
    srcs: [AnonymousNodeInstance; T::NUM_SRCS],
    template: T::Template,
}

impl<T> AnonymousNodeState<T>
where
    T: StaticElement,
    [(); T::NUM_SRCS]:,
    [(); T::NUM_SINKS]:,
{
    /// Creates a new [`AnonymousNodeState`] with the given `template` and
    /// `srcs` nodes.
    #[inline]
    fn new(
        template: T::Template,
        srcs: [AnonymousNodeInstance; T::NUM_SRCS],
    ) -> Self {
        Self {
            inner: None,
            is_eof: [false; T::NUM_SRCS],
            is_fused: false,
            srcs,
            template,
        }
    }

    /// Returns the next chunk, fusing the node if it is completed.
    async fn next(mut self) -> Option<(Result<EPipeBuf>, Self)> {
        // do nothing if the node is fused
        if self.is_fused {
            return None;
        }

        match self.poll().await {
            Ok(Some(chunk)) => Some((Ok(chunk), self)),
            Ok(None) => None,
            Err(error) => {
                self.is_fused = true;
                Some((Err(error), self))
            }
        }
    }

    /// Drives the element until it yields a chunk or fuses.
    async fn poll(&mut self) -> Result<Option<EPipeBuf>> {
        // initialize
        let inner = match self.inner {
            Some(ref mut inner) => inner,
            None => {
                let inner = AnonymousNodeElement::new(&self.template).await?;
                self.inner.insert(inner)
            }
        };

        loop {
            // feed the sources
            let mut srcs = [const { None }; T::NUM_SRCS];
            for (index, src) in self.srcs.iter_mut().enumerate() {
                if self.is_eof[index] {
                    continue;
                }
                match src.next().await {
                    Some(Ok(chunk)) => {
                        srcs[index] =
                            Some(inner.alloc(index, chunk.as_slice()).await?)
                    }
                    Some(Err(error)) => return Err(error),
                    None => self.is_eof[index] = true,
                }
            }

            // invoke
            match inner.element.call(srcs, &mut inner.sinks).await? {
                ElementResult::Ready(chunk) => {
                    break Ok(chunk.try_clone());
                }
                ElementResult::Consumed => continue,
                ElementResult::Fuse | ElementResult::Terminate => {
                    break Ok(None);
                }
            }
        }
    }
}
