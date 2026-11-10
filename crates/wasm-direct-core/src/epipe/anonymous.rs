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
    future::{DynFuture, DynStream},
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

/// An anonymous byte chunk stream owning one source buffer pool.
struct AnonymousChunkState<B> {
    bufs: Option<EPipeBufQueue>,
    src: DynStream<'static, Result<B>>,
}

impl<B> AnonymousChunkState<B>
where
    B: AsRef<[u8]>,
{
    /// Copies the next source chunk into the buffer pool.
    async fn next(mut self) -> Option<(Result<EPipeBuf>, Self)> {
        let chunk = match self.src.next().await {
            Some(Ok(chunk)) => chunk,
            Some(Err(error)) => return Some((Err(error), self)),
            None => return None,
        };
        let chunk = chunk.as_ref();

        // grow the buffer pool if the chunk does not fit in
        let is_small = match self.bufs {
            Some(ref bufs) => bufs.chunk_size() < chunk.len(),
            None => true,
        };
        if is_small {
            let chunk_size =
                chunk.len().next_power_of_two().max(page::PAGE_SIZE);
            match EPipeBufQueue::new(chunk_size, QUEUE_SIZE) {
                Ok(bufs) => self.bufs = Some(bufs),
                Err(error) => return Some((Err(error.into()), self)),
            }
        }

        // copy
        let bufs = match self.bufs {
            Some(ref mut bufs) => bufs,
            None => return None,
        };
        let mut src = bufs.alloc().await;
        match src.extend_from_slice(chunk) {
            Ok(()) => Some((Ok(src.freeze()), self)),
            Err(error) => Some((Err(error), self)),
        }
    }
}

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

    /// Creates a new unnamed [`AnonymousNodeInstance`] with the given `src`
    /// byte chunk stream, copying every chunk into its own buffer pool.
    #[inline]
    pub fn with_chunks<S, B>(src: S) -> Self
    where
        S: Stream<Item = Result<B>> + 'static,
        B: AsRef<[u8]> + 'static,
    {
        let init = AnonymousChunkState {
            bufs: None,
            src: Box::pin(src),
        };
        Self(Box::pin(stream::unfold(init, AnonymousChunkState::next)))
    }

    /// Consumes the given `srcs` nodes with `T`, yielding the node's output.
    #[inline]
    pub fn call<T>(
        template: T::Template,
        srcs: [Self; ::core::gca!(T::NUM_SRCS)],
    ) -> Self
    where
        T: StaticElement + 'static,
        [(); ::core::gca!(T::NUM_SRCS)]:,
        [(); ::core::gca!(T::NUM_SINKS)]:,
    {
        // The step future is boxed: an inline `async fn` body would make the
        // unfold state self-referential over a `T::NUM_SRCS` array, which the
        // `Freeze` obligation cannot evaluate.
        let init = AnonymousNodeState::<T>::new(template, srcs);
        let next = |state: AnonymousNodeState<T>| -> DynFuture<'static, _> {
            Box::pin(AnonymousNodeState::next(state))
        };
        Self(Box::pin(stream::unfold(init, next)))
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
    [(); ::core::gca!(T::NUM_SRCS)]:,
    [(); ::core::gca!(T::NUM_SINKS)]:,
{
    bufs: [EPipeBufQueue; ::core::gca!(T::NUM_SRCS)],
    element: T,
    sinks: [EPipeBufQueue; ::core::gca!(T::NUM_SINKS)],
}

impl<T> AnonymousNodeElement<T>
where
    T: StaticElement,
    [(); ::core::gca!(T::NUM_SRCS)]:,
    [(); ::core::gca!(T::NUM_SINKS)]:,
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
    [(); ::core::gca!(T::NUM_SRCS)]:,
    [(); ::core::gca!(T::NUM_SINKS)]:,
{
    inner: Option<AnonymousNodeElement<T>>,
    is_eof: [bool; ::core::gca!(T::NUM_SRCS)],
    is_fused: bool,
    srcs: [AnonymousNodeInstance; ::core::gca!(T::NUM_SRCS)],
    template: T::Template,
}

impl<T> AnonymousNodeState<T>
where
    T: StaticElement,
    [(); ::core::gca!(T::NUM_SRCS)]:,
    [(); ::core::gca!(T::NUM_SINKS)]:,
{
    /// Creates a new [`AnonymousNodeState`] with the given `template` and
    /// `srcs` nodes.
    #[inline]
    fn new(
        template: T::Template,
        srcs: [AnonymousNodeInstance; ::core::gca!(T::NUM_SRCS)],
    ) -> Self {
        Self {
            inner: None,
            is_eof: [false; ::core::gca!(T::NUM_SRCS)],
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
            let mut srcs = [const { None }; ::core::gca!(T::NUM_SRCS)];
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
