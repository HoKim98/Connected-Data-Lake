extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use core::{mem, pin::Pin};

use itertools::Itertools;
pub use serde_json::{Value, from_value, to_value};

use crate::{
    buf::BufMut,
    error::bail,
    primitive::{BigPrimitive, Primitive, ShortPrimitive},
    result::Result,
};

use super::{
    buf::{EPipeBuf, EPipeBufQueue},
    graph::{AsGraph, ElementSink, ElementSrc},
    runtime::EPipeState,
};

/// An enumeration of submittable `ePipe` result.
pub enum ElementResult {
    /// Submit buffer as is.
    Ready(EPipeBuf),
    /// Complete submitting buffers.
    Fuse,
    /// Stream consumed. Call again from the beginning.
    Consumed,
    /// Abort the `ePipe`.
    Terminate,
}

/// An enumeration of `ePipe` element feed result.
pub enum ElementFeedResult {
    /// The buffer is successfully enqueued.
    Continue,
    /// Retry submitting the buffer later.
    Retry(EPipeBuf),
}

/// An unit `ePipe` element builder.
pub trait ElementBuilder<U, T: Element<U> = DynElement<U>> {
    /// Creates a new [`Element`] into the given `args` and `ctx`.
    fn instantiate(
        &self,
        args: Value,
        ctx: &mut ElementContext<U>,
    ) -> Result<T>;

    /// Returns an element identifier.
    fn name(&self) -> &str;

    /// Returns the number of source buffers to be required.
    fn num_srcs(&self) -> usize;
}

/// An unit `ePipe` element handler.
pub trait EPipeHandler<U, T: Element<U> = DynElement<U>> {
    /// Builds all given handlers at once.
    fn build(&self) -> Result<()>;

    /// Returns the number of handlers.
    fn capacity(&self) -> U;

    /// Creates a new [`Element`] into the given `id` and `ctx`.
    fn instantiate(
        &mut self,
        element_id: U,
        handler_id: U,
        ctx: &mut ElementContext<U>,
    ) -> Result<T>;

    /// Returns `true` if there are no running works.
    fn is_busy(&self) -> bool;

    /// Attempts to resolve the handler to a final value, registering the
    /// current work for wakeup if the value is not yet available.
    fn poll<G, E>(
        self: Pin<&mut Self>,
        state: &mut EPipeState<'_, U, G, E>,
    ) -> Result<()>
    where
        G: AsGraph<ElementSrc<U>, ElementSink<U>, U>,
        E: ElementList<U>,
        U: Primitive;
}

/// A void `ePipe` element handler.
#[derive_const(Default)]
pub struct NopHandler {
    _private: (),
}

impl<U> EPipeHandler<U> for NopHandler
where
    U: Primitive,
{
    #[inline]
    fn build(&self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn capacity(&self) -> U {
        U::ZERO
    }

    #[inline]
    fn instantiate(
        &mut self,
        _element_id: U,
        handler_id: U,
        _ctx: &mut ElementContext<U>,
    ) -> Result<DynElement<U>> {
        bail!(NotFound, "no such handler: {handler_id}")
    }

    #[inline]
    fn is_busy(&self) -> bool {
        false
    }

    #[inline]
    fn poll<G, E>(
        self: Pin<&mut Self>,
        _state: &mut EPipeState<'_, U, G, E>,
    ) -> Result<()> {
        Ok(())
    }
}

/// A list of boxed unit `ePipe` element.
pub type DynElementList<U = usize> = Vec<DynElement<U>>;

/// A boxed unit `ePipe` element.
pub type DynElement<U = usize> = Pin<Box<dyn Element<U>>>;

/// An unit `ePipe` element.
pub const trait Element<U = usize>:
    Future<Output = Result<ElementResult>>
{
    /// Inserts a new source buffer.
    #[must_use = "The buffer for element must be lossless."]
    fn feed(self: Pin<&mut Self>, index: U, src: EPipeBuf)
    -> ElementFeedResult;

    /// Returns an element identifier.
    fn name(&self) -> &str;
}

impl<U> Element<U> for DynElement<U> {
    #[inline]
    fn feed(
        self: Pin<&mut Self>,
        index: U,
        src: EPipeBuf,
    ) -> ElementFeedResult {
        let this = self.get_mut().as_mut();
        Element::feed(this, index, src)
    }

    #[inline]
    fn name(&self) -> &str {
        let this = &**self;
        this.name()
    }
}

impl<U> Element<U> for Pin<&'_ mut dyn Element<U>> {
    #[inline]
    fn feed(
        self: Pin<&mut Self>,
        index: U,
        src: EPipeBuf,
    ) -> ElementFeedResult {
        let this = self.get_mut().as_mut();
        Element::feed(this, index, src)
    }

    #[inline]
    fn name(&self) -> &str {
        let this = &**self;
        this.name()
    }
}

/// A generic static `ePipe` element.
pub trait StaticElement {
    /// A command template.
    type Template: ::serde::de::DeserializeOwned;

    /// The number of source buffers to be required.
    const NUM_SRCS: usize;

    /// The number of target buffers to be required.
    const NUM_SINKS: usize = 0;

    /// Links sink buffers.
    #[inline]
    fn link_sinks<U>(
        template: &Self::Template,
        ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; ::core::gca!(Self::NUM_SINKS)]>
    where
        U: BigPrimitive,
    {
        let _ = template;
        ctx.get_source_buffer_pools_array()
    }

    /// Initializes a state. This method is called once at runtime.
    fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; ::core::gca!(Self::NUM_SRCS)],
        sinks: &[EPipeBufQueue; ::core::gca!(Self::NUM_SINKS)],
    ) -> impl Future<Output = Result<Self>>
    where
        Self: Sized;

    /// Processes the given source buffers.
    fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; ::core::gca!(Self::NUM_SRCS)],
        sinks: &mut [EPipeBufQueue; ::core::gca!(Self::NUM_SINKS)],
    ) -> impl Future<Output = Result<ElementResult>>;
}

/// A list of `ePipe` elements.
pub const trait ElementList<U> {
    /// Returns a corresponding ummutable element.
    ///
    /// # Safety
    ///
    /// The element `index` must be valid.
    unsafe fn get_element(&self, index: U) -> &dyn Element<U>;

    /// Returns a corresponding mutable element.
    ///
    /// # Safety
    ///
    /// The element `index` must be valid.
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>>;

    /// Returns the total number of elements.
    fn num_elements(&self) -> U;
}

const impl<U> ElementList<U> for ()
where
    U: [const] Primitive,
{
    #[inline]
    unsafe fn get_element(&self, _index: U) -> &dyn Element<U> {
        panic!("empty elements")
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        _index: U,
    ) -> Pin<&mut dyn Element<U>> {
        panic!("empty elements")
    }

    #[inline]
    fn num_elements(&self) -> U {
        U::ZERO
    }
}

const impl<T, U> ElementList<U> for [T]
where
    T: [const] Element<U> + Unpin,
    U: [const] BigPrimitive,
{
    #[inline]
    unsafe fn get_element(&self, index: U) -> &dyn Element<U> {
        unsafe { &self[index.to_usize_unchecked()] }
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>> {
        // SAFETY: pin-project
        unsafe {
            let this = self.get_unchecked_mut();
            Pin::new_unchecked(&mut this[index.to_usize_unchecked()])
        }
    }

    #[inline]
    fn num_elements(&self) -> U {
        U::from_usize(<[T]>::len(self))
    }
}

const impl<const N: usize, T, U> ElementList<U> for [T; N]
where
    T: [const] Element<U> + Unpin,
    U: [const] BigPrimitive,
{
    #[inline]
    unsafe fn get_element(&self, index: U) -> &dyn Element<U> {
        unsafe { &self[index.to_usize_unchecked()] }
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>> {
        // SAFETY: pin-project
        unsafe {
            let this = self.get_unchecked_mut();
            Pin::new_unchecked(&mut this[index.to_usize_unchecked()])
        }
    }

    #[inline]
    fn num_elements(&self) -> U {
        U::from_usize(N)
    }
}

const impl<T, U> ElementList<U> for &'_ mut T
where
    T: [const] ElementList<U> + ?Sized,
{
    #[inline]
    unsafe fn get_element(&self, index: U) -> &dyn Element<U> {
        unsafe { T::get_element(self, index) }
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>> {
        // SAFETY: pin-project
        unsafe {
            let this = Pin::new_unchecked(&mut **self.get_unchecked_mut());
            T::get_element_mut(this, index)
        }
    }

    #[inline]
    fn num_elements(&self) -> U {
        T::num_elements(self)
    }
}

impl<T, U> ElementList<U> for Box<[T]>
where
    T: Element<U> + Unpin,
    U: BigPrimitive,
{
    #[inline]
    unsafe fn get_element(&self, index: U) -> &dyn Element<U> {
        unsafe { <[T]>::get_element(self, index) }
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>> {
        // SAFETY: pin-project
        unsafe {
            let this = Pin::new_unchecked(self.get_mut().as_mut());
            <[T]>::get_element_mut(this, index)
        }
    }

    #[inline]
    fn num_elements(&self) -> U {
        U::from_usize(<[T]>::len(self))
    }
}

impl<T, U> ElementList<U> for Vec<T>
where
    T: Element<U> + Unpin,
    U: BigPrimitive,
{
    #[inline]
    unsafe fn get_element(&self, index: U) -> &dyn Element<U> {
        unsafe { <[T]>::get_element(self, index) }
    }

    #[inline]
    unsafe fn get_element_mut(
        self: Pin<&mut Self>,
        index: U,
    ) -> Pin<&mut dyn Element<U>> {
        // SAFETY: pin-project
        unsafe {
            let this = Pin::new_unchecked(self.get_mut().as_mut());
            <[T]>::get_element_mut(this, index)
        }
    }

    #[inline]
    fn num_elements(&self) -> U {
        U::from_usize(<[T]>::len(self))
    }
}

/// An unit `ePipe` element context.
#[derive(Debug)]
pub struct ElementContext<U = usize> {
    bufs: Vec<EPipeBufQueue>,
    prev: Vec<U>,
    next: Vec<U>,
}

impl<U> ElementContext<U> {
    /// Creates a fresh buffer pool.
    ///
    /// The `chunk_size` and `queue_size` must be positive.
    pub fn create_buffer_pool(
        &mut self,
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<EPipeBufQueue>
    where
        U: Primitive,
    {
        // create a buffer pool
        let buf = EPipeBufQueue::new(chunk_size, queue_size)?;

        // generate a unique ID
        let id = match U::try_from_usize(self.bufs.len()) {
            Some(id) => id,
            None => bail!(OutOfMemory, "too many buffer pools"),
        };

        // register
        self.bufs.push(buf.clone());

        // link
        self.next.push(id);

        // return
        Ok(buf)
    }

    /// Returns the last buffers.
    #[inline]
    pub fn get_buffer_pools(&mut self) -> impl Iterator<Item = &EPipeBufQueue>
    where
        U: BigPrimitive,
    {
        self.bufs.iter().enumerate().rev().map(|(index, buf)| {
            self.next.push(U::from_usize(index));
            buf
        })
    }

    /// Returns the last buffers as an array.
    #[inline]
    pub fn get_buffer_pools_array<const N: usize>(
        &mut self,
    ) -> Option<[EPipeBufQueue; N]>
    where
        U: BigPrimitive,
    {
        self.get_buffer_pools().take(N).cloned().collect_array()
    }

    /// Returns the last element's buffer sinks.
    #[inline]
    pub fn get_source_buffer_pools(
        &mut self,
    ) -> impl Iterator<Item = &EPipeBufQueue>
    where
        U: Primitive,
    {
        self.prev.iter().copied().map(|index| {
            self.next.push(index);
            // SAFETY: valid indices
            let index = unsafe { index.to_usize_unchecked() };
            &self.bufs[index]
        })
    }

    /// Returns the last element's buffer sinks as an array.
    #[inline]
    pub fn get_source_buffer_pools_array<const N: usize>(
        &mut self,
    ) -> Result<[EPipeBufQueue; N]>
    where
        U: Primitive,
    {
        match self
            .get_source_buffer_pools()
            .take(N)
            .cloned()
            .collect_array()
        {
            Some(array) => Ok(array),
            None => bail!(
                InvalidInput,
                "invalid source buffers: expected {expected} buffers, but given {given} buffers",
                expected = N,
                given = self.prev.len(),
            ),
        }
    }

    /// Returns the last element's buffer sinks.
    #[inline]
    pub fn last_buf_sinks(&self) -> &[U] {
        &self.prev
    }

    /// Links to an existing buffer pool.
    #[cfg(all(
        feature = "builtins-epipe",
        feature = "epipe-parser",
        feature = "runtime"
    ))]
    #[inline]
    pub(super) fn link_buffer_pool(&mut self, id: U) -> Result<()>
    where
        U: ShortPrimitive,
    {
        // validate id
        let num_bufs = self.bufs.len();
        if id.to_usize() >= num_bufs {
            bail!(NotFound, "no such buffer: {id}")
        }

        // link
        self.next.push(id);
        Ok(())
    }

    /// Links to existing buffer pools.
    #[inline]
    pub fn link_buffer_pools(&mut self) -> Result<()>
    where
        U: Copy,
    {
        // validate size
        if self.next.len().checked_add(self.prev.len()).is_none() {
            bail!(OutOfMemory, "too many buffers")
        }

        // link
        self.next.extend_from_slice(&self.prev);
        Ok(())
    }

    /// Registers an existing buffer pool.
    #[inline]
    pub fn register_buffer_pool<B>(
        &mut self,
        chunk_size: usize,
        buf: B,
    ) -> Result<EPipeBufQueue>
    where
        B: BufMut<Item = mem::MaybeUninit<u8>> + 'static,
        U: Primitive,
    {
        // create a buffer pool
        let buf = EPipeBufQueue::from_host(chunk_size, buf)?;

        // generate a unique ID
        let id = match U::try_from_usize(self.bufs.len()) {
            Some(id) => id,
            None => bail!(OutOfMemory, "too many buffer pools"),
        };

        // register
        self.bufs.push(buf.clone());

        // link
        self.next.push(id);

        // return
        Ok(buf)
    }

    /// Constructs a new, empty `ElementContext` with at least the specified
    /// capacity.
    #[inline]
    fn with_capacity(capacity: usize) -> Self {
        Self {
            bufs: Vec::with_capacity(capacity),
            prev: Vec::with_capacity(1),
            next: Vec::with_capacity(1),
        }
    }
}

/// An unit `ePipe` element state.
#[derive(Debug)]
pub struct ElementState<U = usize> {
    ctx: ElementContext<U>,
}

impl<U> Default for ElementState<U> {
    #[inline]
    fn default() -> Self {
        Self {
            ctx: ElementContext {
                bufs: Default::default(),
                prev: Default::default(),
                next: Default::default(),
            },
        }
    }
}

impl<U> ElementState<U> {
    /// Returns the number of registered buffer pools.
    #[inline]
    pub const fn num_buffer_pools(&self) -> usize {
        self.ctx.bufs.len()
    }

    /// Creates a fresh buffer pool.
    ///
    /// The `chunk_size` and `queue_size` must be positive.
    pub fn create_buffer_pool(
        &mut self,
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<U>
    where
        U: Primitive,
    {
        // create a buffer pool
        let buf = EPipeBufQueue::new(chunk_size, queue_size)?;

        // generate a unique ID
        let id = match U::try_from_usize(self.ctx.bufs.len()) {
            Some(id) => id,
            None => bail!(OutOfMemory, "too many buffer pools"),
        };

        // register
        self.ctx.bufs.push(buf);

        // link
        self.ctx.prev.push(id);

        // return
        Ok(id)
    }

    /// Returns the whole buffers.
    #[inline]
    pub fn into_bufs(self) -> Vec<EPipeBufQueue> {
        self.ctx.bufs
    }

    /// Returns the last element's buffer sinks.
    #[inline]
    pub fn last_buf_sinks(&self) -> &[U] {
        self.ctx.last_buf_sinks()
    }

    /// Registers an existing buffer pool.
    ///
    /// What bounds the table is the identity a pool is named by and never a
    /// count. Every pool is addressed as one `U`, so the position this one
    /// takes has to be representable in that type, and the type is what
    /// answers whether it is. A count compared against the widest number a
    /// host can hold answers for the host instead: a `U` narrower than a
    /// pointer runs out of identities long before that comparison is true,
    /// and every pool past its last one registers into a table nothing can
    /// name it in.
    ///
    /// The two siblings that hand out an identity ask the same question the
    /// same way, so a pool registered here and a pool created there are held
    /// to one limit.
    #[inline]
    pub fn register_buffer_pool(&mut self, buf: EPipeBufQueue) -> Result<()>
    where
        U: ShortPrimitive,
    {
        // validate size
        if U::try_from_usize(self.ctx.bufs.len()).is_none() {
            bail!(OutOfMemory, "too many buffer pools")
        }

        // register
        self.ctx.bufs.push(buf);
        Ok(())
    }

    /// Initializes an element using the context. Previous state information is
    /// discarded.
    #[inline]
    pub fn with<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut ElementContext<U>) -> R,
    {
        self.ctx.next.clear();
        let result = f(&mut self.ctx);
        mem::swap(&mut self.ctx.prev, &mut self.ctx.next);
        result
    }

    /// Constructs a new, empty `ElementState` with at least the specified
    /// capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            ctx: ElementContext::with_capacity(capacity),
        }
    }

    /// Attempts to construct an empty state with the requested buffer-table
    /// capacity.
    #[inline]
    pub fn try_with_capacity(capacity: usize) -> Result<Self> {
        let mut bufs = Vec::new();
        if bufs.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe buffer table")
        }
        Ok(Self {
            ctx: ElementContext {
                bufs,
                prev: Vec::new(),
                next: Vec::new(),
            },
        })
    }
}
