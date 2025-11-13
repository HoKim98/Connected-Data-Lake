extern crate alloc;

use alloc::boxed::Box;
use core::{
    alloc::AllocError, any::Any, cell::UnsafeCell, fmt, future::poll_fn, mem,
    task::Poll,
};

use crate::{
    alloc::{
        RawSlabAlloc, SlabAlloc, SlabDMABuf, SlabGuard,
        get_capacity_for_slab_alloc,
    },
    buf::{Buf, BufDyn, BufMut},
    error::{Error, bail},
    future::yield_now,
    primitive::Primitive,
};

/// An immutable `ePipe` buffer entry.
pub struct EPipeBuf {
    guard: SlabGuard<Box<dyn Any>>,
    len: usize,
}

impl fmt::Debug for EPipeBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EPipeBuf")
            .field("ptr", &self.as_ptr())
            .field("len", &self.len())
            .field("cap", &self.capacity())
            .finish()
    }
}

impl Buf for EPipeBuf {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.guard.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

impl EPipeBuf {
    #[inline]
    const fn from_raw(guard: SlabGuard<Box<dyn Any>>, len: usize) -> Self {
        Self { guard, len }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.guard.len()
    }

    /// Returns the index without calling drop. This means that the reference
    /// count is not decreased. The corresponding space can be accessed again by
    /// calling [`EPipeBufQueue::get_raw`].
    #[inline]
    pub fn leak(self) -> u64 {
        self.guard.leak()
    }

    /// Returns a modifiable buffer.
    #[inline]
    pub async fn to_mut(mut self) -> EPipeBufMut {
        // return as-is if there are no other replicas
        if self.guard.refcnt() == 1 {
            return EPipeBufMut(self);
        }

        // allocate
        let mut guard = loop {
            match self.guard.with_mut(|alloc| alloc.alloc()) {
                Ok(buf) => break buf,
                Err(_) => yield_now().await,
            }
        };

        // copy
        let src = self.guard.as_slice();
        guard.as_mut_slice()[..src.len()].copy_from_slice(src);

        // return
        EPipeBufMut(EPipeBuf {
            guard,
            len: src.len(),
        })
    }

    /// Returns a duplicate of the value.
    #[inline]
    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        let &Self { ref guard, len } = self;

        let guard = guard.try_clone()?;
        Some(Self { guard, len })
    }
}

/// An immutable `ePipe` buffer entry.
#[repr(transparent)]
pub struct EPipeBufMut(EPipeBuf);

impl fmt::Debug for EPipeBufMut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EPipeBufMut")
            .field("ptr", &self.as_ptr())
            .field("len", &self.len())
            .field("cap", &self.capacity())
            .finish()
    }
}

impl Buf for EPipeBufMut {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.0.as_ptr()
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item] {
        self.0.as_slice()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
}

impl BufMut for EPipeBufMut {}

impl BufDyn for EPipeBufMut {
    #[inline]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    #[inline]
    fn clear(&mut self) {
        self.0.len = 0
    }

    #[inline]
    fn max_capacity(&self) -> Option<usize> {
        Some(self.capacity())
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        let new_len = self.len().strict_add(additional);
        assert!(new_len <= self.capacity(), "buffer is full");
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        self.0.len = new_len
    }
}

impl EPipeBufMut {
    #[inline]
    fn new(guard: SlabGuard<Box<dyn Any>>) -> Self {
        let len = 0;
        Self(EPipeBuf::from_raw(guard, len))
    }

    /// Freezes the buffer to make it unmodifiable.
    #[inline]
    pub fn freeze(self) -> EPipeBuf {
        self.0
    }

    /// Returns the index.
    #[inline]
    pub fn index(&self) -> u64 {
        self.0.guard.chunk_index()
    }
}

/// A FFI-compatible raw `ePipe` buffer queue.
#[repr(transparent)]
pub struct RawEPipeBufQueue(UnsafeCell<RawSlabAlloc>);

impl fmt::Debug for RawEPipeBufQueue {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An unit `ePipe` buffer queue.
#[derive(Clone)]
pub struct EPipeBufQueue(SlabAlloc<Box<dyn Any>>);

impl fmt::Debug for EPipeBufQueue {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl EPipeBufQueue {
    /// Creates a new [`EPipeBufQueue`] with given `capacity`, `chunk_size` and
    /// unique `id`.
    pub(super) fn new(
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<Self, Error> {
        // validate the capacity
        let capacity = match get_capacity_for_slab_alloc(chunk_size, queue_size)
        {
            Some(capacity) => capacity,
            None => bail!(InvalidInput, "too large capacity"),
        };

        // create a buffer pool
        let pool = cfg_select! {
            all(feature = "mmap", not(miri), unix) => {
                crate::buf::DMABuf::anonymous(capacity)?.into_dyn()
            },
            _ => {{
                // validate the layout
                let size = capacity;
                let align = chunk_size;
                let layout = ::core::alloc::Layout::from_size_align(
                    size,
                    align,
                )?;

                crate::buf::DMABuf::new_heap(layout).into_dyn()
            }},
        };

        // initialize
        Self::from_host(chunk_size, pool)
    }

    /// Creates a new [`EPipeBufQueue`] with given `raw` guest buffer queue.
    ///
    /// # Safety
    ///
    /// The `raw` pointer must be valid. The caller must complete the
    /// verification of the `raw` pointer itself.
    #[cfg(all(
        feature = "builtins-epipe",
        feature = "epipe-parser",
        feature = "runtime"
    ))]
    pub(super) unsafe fn from_guest(
        raw: *const RawEPipeBufQueue,
    ) -> Result<Self, Error> {
        use core::ptr;

        use crate::{dylib::abi::CURRENT_GUEST, primitive::U64Primitive};

        // build a context
        let pool = Box::new(()) as Box<dyn Any>;

        // wrap
        let pool = unsafe {
            let raw = &raw.as_ref_unchecked().0;
            raw.as_mut_unchecked().map_base(|data| {
                let ptr = ptr::from_ref::<u8>(CURRENT_GUEST.map(data)?);
                Ok(ptr.expose_provenance().to_u64())
            })?;
            SlabAlloc::from_raw(pool, raw)?
        };

        // initialize
        Ok(Self(pool))
    }

    /// Creates a new [`EPipeBufQueue`] with given `raw` host buffer queue.
    pub(super) fn from_host<T>(
        chunk_size: usize,
        pool: T,
    ) -> Result<Self, Error>
    where
        T: BufMut<Item = mem::MaybeUninit<u8>> + 'static,
    {
        // wrap
        let pool = SlabAlloc::new_dyn(pool, chunk_size)?;

        // initialize
        Ok(Self(pool))
    }

    /// Allocates a memory.
    #[inline]
    pub async fn alloc(&mut self) -> EPipeBufMut {
        poll_fn(|cx| match self.try_alloc() {
            Ok(buf) => Poll::Ready(buf),
            Err(AllocError {}) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await
    }

    /// Returns an inner [`RawEPipeBufQueue`].
    #[inline]
    pub fn as_raw(&self) -> *const RawEPipeBufQueue {
        self.0.as_raw().cast::<RawEPipeBufQueue>()
    }

    /// Accesses an existing allocated buffer while maintaining the reference
    /// count.
    ///
    /// # Safety
    ///
    /// The corresponding buffer must be alive.
    #[inline]
    pub unsafe fn get_raw(&self, index: u64, len: u64) -> Option<EPipeBuf> {
        let guard = unsafe { self.0.get_raw(index)? };
        let len = guard.len().min(len.to_usize_or_max());
        Some(EPipeBuf::from_raw(guard, len))
    }

    /// Creates a new [`SlabDMABuf`] with inner data space.
    #[inline]
    pub fn to_dma_buf(&self) -> SlabDMABuf {
        self.0.to_dma_buf()
    }

    /// Allocates a memory without waiting.
    #[inline]
    pub fn try_alloc(&mut self) -> Result<EPipeBufMut, AllocError> {
        let guard = self.0.alloc()?;
        Ok(EPipeBufMut::new(guard))
    }
}
