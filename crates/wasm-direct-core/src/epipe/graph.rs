extern crate alloc;

use alloc::vec::Vec;
use core::{fmt, marker::PhantomData, mem, slice};

use crate::{
    dylib::abi::GuestSlice,
    error::bail,
    primitive::{BigPrimitive, Primitive, ShortPrimitive},
    result::Result,
};

const ELEMENT_RATIO_SRC: usize =
    size_of::<ElementSrc<usize>>() / size_of::<usize>();
const _: () = debug_assert!(ELEMENT_RATIO_SRC == 1);

const ELEMENT_RATIO_SINK: usize =
    size_of::<ElementSink<usize>>() / size_of::<usize>();
const _: () = debug_assert!(ELEMENT_RATIO_SINK == 2);

/// An `ePipe` element graph.
pub type ElementGraph<T> = Graph<ElementSrc<T>, ElementSink<T>, T>;

/// A FFI-compatible immutable `ePipe` element graph.
pub type RawElementGraph<T, U = T> =
    RawGraph<ElementSrc<T>, ElementSink<T>, T, U>;

/// A FFI-compatible `ePipe` graph node.
pub type ElementNode<'a, T> = Node<'a, ElementSrc<T>, ElementSink<T>>;

/// An `ePipe` lazy element graph.
pub type LazyGraph<T> = Graph<T, T, T>;

/// A FFI-compatible immutable `ePipe` lazy element graph.
pub type RawLazyGraph<T, U = T> = RawGraph<T, T, T, U>;

/// A FFI-compatible `ePipe` lazy graph node.
pub type LazyNode<'a, T> = Node<'a, T, T>;

/// An `ePipe` graph source.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct ElementSrc<U> {
    buf_id: U,
}

impl<U> ElementSrc<U>
where
    U: Primitive,
{
    /// Creates a new [`ElementSrc`].
    #[inline]
    pub const fn new(buf_id: U) -> Self {
        Self { buf_id }
    }

    /// # Safety
    ///
    /// The slice must be valid.
    #[inline]
    pub(super) const unsafe fn from_raw(slice: &[U]) -> &[Self] {
        debug_assert!(
            size_of::<ElementSrc<U>>() == ELEMENT_RATIO_SRC * size_of::<U>()
        );
        unsafe {
            mem::transmute(slice.as_chunks_unchecked::<ELEMENT_RATIO_SRC>())
        }
    }

    #[inline]
    const fn to_raw(slice: &[Self]) -> &[U] {
        debug_assert!(
            size_of::<ElementSrc<U>>() == ELEMENT_RATIO_SRC * size_of::<U>()
        );
        let data = slice.as_ptr().cast::<U>();
        let len = slice.len() * ELEMENT_RATIO_SRC;

        // SAFETY: valid alignment and size
        unsafe { slice::from_raw_parts(data, len) }
    }
}

/// An `ePipe` graph sink.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct ElementSink<U> {
    node_id: U,
    buf_id: U,
}

impl<U> ElementSink<U>
where
    U: Primitive,
{
    const NO_BUF: U = U::MAX;

    /// Creates a new [`ElementSink`] with linking to a buffer.
    #[inline]
    pub const fn with_buf(node_id: U, buf_id: U) -> Self {
        Self { node_id, buf_id }
    }

    /// Creates a new [`ElementSink`] without linking to a buffer.
    #[inline]
    pub const fn without_buf(node_id: U) -> Self {
        let buf_id = Self::NO_BUF;
        Self::with_buf(node_id, buf_id)
    }

    #[inline]
    pub(super) const fn buf_id(&self) -> Option<U>
    where
        U: [const] Primitive,
    {
        if self.buf_id == Self::NO_BUF {
            None
        } else {
            Some(self.buf_id)
        }
    }

    #[inline]
    pub(super) const fn node_id(&self) -> U {
        self.node_id
    }

    /// # Safety
    ///
    /// The slice must be valid.
    #[inline]
    pub(super) const unsafe fn from_raw(slice: &[U]) -> &[Self] {
        debug_assert!(
            size_of::<ElementSink<U>>() == ELEMENT_RATIO_SINK * size_of::<U>()
        );
        unsafe {
            mem::transmute(slice.as_chunks_unchecked::<ELEMENT_RATIO_SINK>())
        }
    }

    #[inline]
    const fn to_raw(slice: &[Self]) -> &[U] {
        debug_assert!(
            size_of::<ElementSink<U>>() == ELEMENT_RATIO_SINK * size_of::<U>()
        );
        let data = slice.as_ptr().cast::<U>();
        let len = slice.len() * ELEMENT_RATIO_SINK;

        // SAFETY: valid alignment and size
        unsafe { slice::from_raw_parts(data, len) }
    }
}

/// A FFI-compatible `ePipe` node reference.
#[derive(Copy, Clone, Debug)]
pub(super) struct NodeRef<U> {
    pub(super) offset: U,
    pub(super) src: U,
    pub(super) sink: U,
}

/// An `ePipe` graph node.

#[derive(Debug)]
pub struct Node<'a, Src, Sink> {
    /// Target indices of sources.
    pub srcs: &'a [Src],

    /// Target indices of sinks.
    pub sinks: &'a [Sink],
}

/// A generic immutable `ePipe` graph.
pub trait AsGraph<Src, Sink, U>
where
    U: Primitive,
{
    /// Returns a corresponding node.
    ///
    /// # Safety
    ///
    /// The `index` must be valid.
    unsafe fn get(&self, index: U) -> Node<'_, Src, Sink>;

    /// Returns the total number of nodes.
    fn num_edges(&self) -> U;

    /// Returns the total number of nodes.
    fn num_nodes(&self) -> U;
}

impl<Src, Sink, T, U> AsGraph<Src, Sink, U> for &'_ T
where
    T: AsGraph<Src, Sink, U> + ?Sized,
    U: Primitive,
{
    #[inline]
    unsafe fn get(&self, index: U) -> Node<'_, Src, Sink> {
        unsafe { T::get(*self, index) }
    }

    #[inline]
    fn num_edges(&self) -> U {
        T::num_edges(*self)
    }

    #[inline]
    fn num_nodes(&self) -> U {
        T::num_nodes(*self)
    }
}

/// An `ePipe` graph.
pub struct Graph<Src, Sink, U = usize> {
    data: Vec<U>,
    nodes: Vec<NodeRef<U>>,
    edges: PhantomData<(Src, Sink)>,
}

impl<Src, Sink, U> fmt::Debug for Graph<Src, Sink, U>
where
    U: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Graph")
            .field("data", &self.data)
            .field("nodes", &self.nodes)
            .finish()
    }
}

impl<Src, Sink, U> Default for Graph<Src, Sink, U> {
    #[inline]
    fn default() -> Self {
        Self {
            data: Default::default(),
            nodes: Default::default(),
            edges: PhantomData,
        }
    }
}

impl<Src, Sink, U> Graph<Src, Sink, U>
where
    U: Primitive,
{
    /// # Safety
    ///
    /// The `index` must be in `[usize::MIN, usize::MAX]`.
    #[inline]
    unsafe fn get_inner(&self, index: U) -> Node<'_, U, U> {
        let Self {
            data,
            nodes,
            edges: PhantomData,
        } = self;

        // SAFETY: valid index
        debug_assert!(index.try_to_usize().is_some());
        let index = unsafe { index.to_usize_unchecked() };

        // SAFETY: valid graph
        let NodeRef { offset, src, sink } = nodes[index];
        let offset = unsafe { offset.to_usize_unchecked() };
        let src = unsafe { src.to_usize_unchecked() };
        let sink = unsafe { sink.to_usize_unchecked() };

        // map
        let srcs = &data[offset..src];
        let sinks = &data[src..sink];
        Node { srcs, sinks }
    }
}

#[cfg(feature = "runtime")]
impl<U> LazyGraph<U>
where
    U: ShortPrimitive,
{
    /// Creates a new [`Graph`] with given `guest` graph.
    pub fn from_guest(guest: RawLazyGraph<U>, num_buffers: U) -> Result<Self> {
        use crate::buf::Buf;

        // remap base
        let guest = guest.to_host()?;

        // Validate every node range before taking a slice. Guest metadata is
        // untrusted, and malformed offsets must be a typed input error rather
        // than an indexing panic in the host.
        validate_node_ranges(
            guest.nodes.as_slice(),
            guest.data.as_slice().len(),
        )?;

        // validate graph
        let len = guest.num_nodes().0;
        for index in U::ZERO..len {
            let node = guest.get_lazy(index);

            // validate source
            for &src in node.srcs {
                if src >= num_buffers {
                    bail!(
                        InvalidInput,
                        "no such guest buffer: call({index}).src -> {src}"
                    )
                }
            }

            // validate sinks
            for &sink in node.sinks {
                if sink >= num_buffers {
                    bail!(
                        InvalidInput,
                        "no such guest buffer: call({index}).sink -> {sink}"
                    )
                }
            }
        }

        // create a new buffer
        let data_src = guest.data.as_slice();
        let mut data = Vec::new();
        if data.try_reserve_exact(data_src.len()).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph edges")
        }
        data.extend_from_slice(data_src);
        let nodes_src = guest.nodes.as_slice();
        let mut nodes = Vec::new();
        if nodes.try_reserve_exact(nodes_src.len()).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph nodes")
        }
        nodes.extend_from_slice(nodes_src);
        let edges = PhantomData;

        // return
        Ok(Graph { data, nodes, edges })
    }
}

#[cfg(feature = "runtime")]
fn validate_node_ranges<U>(nodes: &[NodeRef<U>], data_len: usize) -> Result<()>
where
    U: Primitive,
{
    for node in nodes {
        let offset = match node.offset.try_to_usize() {
            Some(offset) => offset,
            None => bail!(InvalidInput, "guest graph offset is too large"),
        };
        let src = match node.src.try_to_usize() {
            Some(src) => src,
            None => bail!(InvalidInput, "guest graph source is too large"),
        };
        let sink = match node.sink.try_to_usize() {
            Some(sink) => sink,
            None => bail!(InvalidInput, "guest graph sink is too large"),
        };
        if offset > src || src > sink || sink > data_len {
            bail!(InvalidInput, "invalid guest graph node range")
        }
    }
    Ok(())
}

impl<Src, Sink, U> Graph<Src, Sink, U>
where
    U: Primitive,
{
    /// Constructs a new, empty `Graph` with at least the specified capacity.
    #[inline]
    pub fn with_capacity(capacity: U) -> Self
    where
        U: ShortPrimitive,
    {
        Self {
            data: Vec::with_capacity(capacity.to_usize()),
            nodes: Vec::with_capacity(capacity.to_usize()),
            edges: PhantomData,
        }
    }

    /// Attempts to construct a graph with the requested initial capacity.
    pub fn try_with_capacity(capacity: U) -> Result<Self>
    where
        U: ShortPrimitive,
    {
        let capacity = capacity.to_usize();
        let mut data = Vec::new();
        if data.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph edges")
        }
        let mut nodes = Vec::new();
        if nodes.try_reserve_exact(capacity).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph nodes")
        }
        Ok(Self {
            data,
            nodes,
            edges: PhantomData,
        })
    }

    #[inline]
    fn push_inner(&mut self, node: Node<'_, U, U>) -> Result<()>
    where
        U: BigPrimitive,
    {
        let Node { srcs, sinks } = node;

        // prevent OOM
        let offset = self.data.len();
        let src = match offset.checked_add(srcs.len()) {
            Some(src) => src,
            None => bail!(OutOfMemory, "too many graph edges"),
        };
        let sink = match src.checked_add(sinks.len()) {
            Some(sink) => sink,
            None => bail!(OutOfMemory, "too many graph edges"),
        };
        let additional = sink - offset;
        if self.data.try_reserve(additional).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph edges")
        }
        if self.nodes.try_reserve(1).is_err() {
            bail!(OutOfMemory, "cannot allocate ePipe graph nodes")
        }

        let offset = U::from_usize(offset);
        let src = U::from_usize(src);
        let sink = U::from_usize(sink);

        self.data.extend_from_slice(srcs);
        self.data.extend_from_slice(sinks);
        Ok(self.nodes.push(NodeRef { offset, src, sink }))
    }

    /// Returns a [`RawGraph`].
    ///
    /// # Safety
    ///
    /// **This method must be called on guest!** If `to_guest` is called on host
    /// and then `to_host` is called again, the pointer that was pointing to
    /// host may be mapped back, which causes unexpected behavior.
    #[inline]
    pub unsafe fn to_guest(&self) -> RawGraph<Src, Sink, U, U>
    where
        U: BigPrimitive,
    {
        let &Self {
            ref data,
            ref nodes,
            edges,
        } = self;

        RawGraph {
            data: unsafe { GuestSlice::from_ref(data).to_guest() },
            nodes: unsafe { GuestSlice::from_ref(nodes).to_guest() },
            edges,
        }
    }
}

impl<U> ElementGraph<U>
where
    U: BigPrimitive,
{
    /// Appends an element to the back of a collection.
    #[inline]
    pub fn push_element(&mut self, node: ElementNode<'_, U>) -> Result<()> {
        // map
        let Node { srcs, sinks } = node;
        let srcs = ElementSrc::to_raw(srcs);
        let sinks = ElementSink::to_raw(sinks);

        self.push_inner(Node { srcs, sinks })
    }
}

impl<U> LazyGraph<U>
where
    U: BigPrimitive,
{
    /// Appends an element to the back of a collection.
    #[inline]
    pub fn push_lazy(&mut self, node: LazyNode<'_, U>) -> Result<()> {
        self.push_inner(node)
    }
}

impl<U> AsGraph<ElementSrc<U>, ElementSink<U>, U> for ElementGraph<U>
where
    U: BigPrimitive,
{
    #[inline]
    unsafe fn get(&self, index: U) -> ElementNode<'_, U> {
        let Node { srcs, sinks } = unsafe { self.get_inner(index) };

        // SAFETY: valid slice
        let srcs = unsafe { ElementSrc::from_raw(srcs) };
        let sinks = unsafe { ElementSink::from_raw(sinks) };
        Node { srcs, sinks }
    }

    #[inline]
    fn num_edges(&self) -> U {
        U::from_usize(self.data.len())
    }

    #[inline]
    fn num_nodes(&self) -> U {
        U::from_usize(self.nodes.len())
    }
}

impl<U> AsGraph<U, U, U> for LazyGraph<U>
where
    U: BigPrimitive,
{
    #[inline]
    unsafe fn get(&self, index: U) -> LazyNode<'_, U> {
        unsafe { self.get_inner(index) }
    }

    #[inline]
    fn num_edges(&self) -> U {
        U::from_usize(self.data.len())
    }

    #[inline]
    fn num_nodes(&self) -> U {
        U::from_usize(self.nodes.len())
    }
}

/// A FFI-compatible immutable `ePipe` graph.
#[repr(C)]
pub struct RawGraph<Src, Sink, T = u64, U = T> {
    data: GuestSlice<T, U>,
    nodes: GuestSlice<NodeRef<T>, U>,
    edges: PhantomData<(Src, Sink)>,
}

impl<Src, Sink, T, U> Copy for RawGraph<Src, Sink, T, U> where U: Copy {}

impl<Src, Sink, T, U> Clone for RawGraph<Src, Sink, T, U>
where
    U: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        let &Self {
            ref data,
            ref nodes,
            edges,
        } = self;

        Self {
            data: data.clone(),
            nodes: nodes.clone(),
            edges,
        }
    }
}

impl<Src, Sink, T, U> fmt::Debug for RawGraph<Src, Sink, T, U>
where
    U: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawGraph")
            .field("data", &self.data)
            .field("nodes", &self.nodes)
            .finish()
    }
}

#[cfg(feature = "runtime")]
impl<Src, Sink, U> RawGraph<Src, Sink, U, U>
where
    U: ShortPrimitive,
{
    /// Maps memory space to the host.
    #[inline]
    pub fn to_host(
        &self,
    ) -> Result<RawGraph<Src, Sink, U, crate::dylib::abi::AssertHost<U>>> {
        // map
        let data = self.data.to_host()?;
        let nodes = self.nodes.to_host()?;
        let edges = PhantomData;
        Ok(RawGraph { data, nodes, edges })
    }
}

impl<Src, Sink, T, U> RawGraph<Src, Sink, T, U>
where
    U: Copy,
{
    /// Returns the total number of edges.
    #[inline]
    pub const fn num_edges(&self) -> U {
        self.data.guest_len()
    }

    /// Returns the total number of nodes.
    #[inline]
    pub const fn num_nodes(&self) -> U {
        self.nodes.guest_len()
    }
}

#[cfg(feature = "runtime")]
impl<U> RawLazyGraph<U, crate::dylib::abi::AssertHost<U>>
where
    U: ShortPrimitive,
{
    #[inline]
    fn get_lazy(&self, index: U) -> LazyNode<'_, U> {
        use crate::buf::Buf;

        let Self {
            data,
            nodes,
            edges: PhantomData,
        } = self;
        let data = data.as_slice();
        let nodes = nodes.as_slice();

        let NodeRef { offset, src, sink } = nodes[index.to_usize()];
        let offset = offset.to_usize();
        let src = src.to_usize();
        let sink = sink.to_usize();

        // map
        let srcs = &data[offset..src];
        let sinks = &data[src..sink];
        Node { srcs, sinks }
    }
}

#[cfg(all(test, feature = "runtime"))]
mod validation_tests {
    use crate::error::ErrorKind;

    use super::{NodeRef, validate_node_ranges};

    #[test]
    fn graph_range_boundary_and_huge_metadata_are_typed() {
        validate_node_ranges(
            &[NodeRef {
                offset: 0usize,
                src: 2,
                sink: 4,
            }],
            4,
        )
        .unwrap();

        let error = validate_node_ranges(
            &[NodeRef {
                offset: 0usize,
                src: 2,
                sink: 5,
            }],
            4,
        )
        .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);

        let error = validate_node_ranges(
            &[NodeRef {
                offset: 0usize,
                src: 0,
                sink: usize::MAX,
            }],
            4,
        )
        .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}
