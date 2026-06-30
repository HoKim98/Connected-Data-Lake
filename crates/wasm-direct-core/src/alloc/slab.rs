extern crate alloc;

use alloc::{boxed::Box, rc::Rc};
use core::{alloc::AllocError, any::Any, cell::UnsafeCell, fmt, mem, ptr};

use crate::{
    buf::{Buf, BufMut, Bytes, DMABuf},
    error::{Error, bail},
    primitive::{Primitive, U64Primitive},
};

const METADATA_SIZE: usize = size_of::<Metadata>();

#[derive(Debug)]
#[repr(C)]
struct Metadata {
    refcnt: u64,
}

/// Finds the minimum capacity for initializing a [`SlabAlloc`] with given
/// `chunk_size` and `capacity`.
#[inline]
pub const fn get_capacity_for_slab_alloc(
    chunk_size: usize,
    capacity: usize,
) -> Option<usize> {
    let block_size = METADATA_SIZE.checked_add(chunk_size)?;
    block_size.checked_mul(capacity)
}

/// A lifetime holder for slab allocator.
pub struct SlabGuard<T = Bytes> {
    alloc: SlabAlloc<T>,
    index: u64,
}

impl<T> SlabGuard<T> {
    /// Returns a corresponding chunk index.
    #[inline]
    pub(crate) const fn chunk_index(&self) -> u64 {
        self.index
    }

    /// Returns the index without calling drop. This means that the reference
    /// count is not decreased. The corresponding space can be accessed again by
    /// calling [`SlabAlloc::get_raw`].
    #[inline]
    pub fn leak(self) -> u64 {
        let index = self.chunk_index();

        // SAFETY: It is the same as manually dropping a container
        unsafe {
            let this = mem::ManuallyDrop::new(self);
            Rc::decrement_strong_count(Rc::as_ptr(&this.alloc.0))
        };

        index
    }

    /// Returns a reference count.
    #[inline]
    #[must_use]
    pub fn refcnt(&self) -> u64 {
        self.with(|alloc| alloc.get_strong_count(self.index))
    }

    /// Returns a duplicate of the value.
    #[inline]
    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        let &Self { ref alloc, index } = self;

        // increment the count
        if !alloc.increment_strong_count(index) {
            return None;
        }

        // regard as cloned
        Some(Self {
            alloc: alloc.clone(),
            index,
        })
    }

    /// Accesses to the inner immutable allocator.
    #[inline]
    pub fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&SlabAlloc<T>) -> R,
        R: 'static,
    {
        f(&self.alloc)
    }

    /// Accesses to the inner mutable allocator.
    #[inline]
    pub fn with_mut<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut SlabAlloc<T>) -> R,
        R: 'static,
    {
        f(&mut self.alloc)
    }
}

impl<T> fmt::Debug for SlabGuard<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl<T> Buf for SlabGuard<T> {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        // SAFETY: valid offset
        unsafe {
            let base = self.alloc.data_ptr();
            let scale = self.alloc.chunk_scale();
            let offset = self.index.to_usize_unchecked() << scale;
            base.byte_add(offset)
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.alloc.chunk_size()
    }
}

impl<T> BufMut for SlabGuard<T> {}

impl<T> Drop for SlabGuard<T> {
    #[inline]
    fn drop(&mut self) {
        let &mut Self {
            ref mut alloc,
            index,
        } = self;

        // decrement the reference count
        // SAFETY: passed boundary check during guard creation
        unsafe { alloc.decrement_strong_count_unchecked(index) }
    }
}

/// A FFI-compatible raw slab allocator.
///
/// In the metadata space, a fixed-size memory pool equal to the number of
/// chunks is reserved.
///
/// In the data space, a large memory pool is secured, and then managed by
/// dividing into chunks of size that are powers of 2. The data exists after the
/// metadata space from the base pointer.
///
/// # Memory Layout
///
/// ```plain
/// 0 ------------------------------------------------------------ len
/// | metadata                            | data                     |
/// | size_of::<Metadata>() * chunk_total | chunk_size * chunk_total |
/// base --------------------------------------------------------- end
/// ```
///
/// # Safety
///
/// Metadata and data space do not need to be filled with zeros when initialized
/// and dropped. In other words, internal values is **never trusted**. That is,
/// all exposed methods of [`SlabAlloc`] must assume that all values ​​in the
/// metadata and data space have been maliciously corrupted.
///
/// Therefore, when accessing [`RawSlabAlloc`], an implementation must store a
/// separate **copy of immutable data** during the initialization phase and
/// utilize it. Also, it must performs **boundary checks** when accessing
/// mutable data. The [`SlabAlloc`] is a type of implementation that satisfies
/// these conditions. Please use it unless absolutely necessary.
///
/// The role of [`SlabAlloc`] is to prevent the system from panicking due to
/// such tampering. In other words, procedures utilizing this allocator may
/// behave unexpectedly due to external contamination. Therefore, **always
/// consider the worst-case scenario when using this allocator.**
#[derive(Debug)]
#[repr(C)]
pub struct RawSlabAlloc {
    // virtual cache line 1
    filled: u64,
    tail: u64,
    // virtual cache line 2
    chunk_size: u64,
    chunk_total: u64,
    // virtual cache line 3
    base: u64,
}

impl RawSlabAlloc {
    /// Creates a new [`RawSlabAlloc`] with given memory `pool`, `chunk_size`.
    #[inline]
    pub fn from_raw(
        pool: *mut [mem::MaybeUninit<u8>],
        chunk_size: usize,
    ) -> Result<Self, Error> {
        // validate the chunk size
        let chunk_size = chunk_size.to_u64();
        if chunk_size == 0 {
            bail!(InvalidInput, "chunk size must not be zero")
        }
        if !chunk_size.is_power_of_two() {
            bail!(InvalidInput, "chunk size must be power of two")
        }

        // get block size
        const _: () =
            debug_assert!(METADATA_SIZE.checked_next_power_of_two().is_some());
        let metadata_size = METADATA_SIZE.to_u64();
        let block_size = unsafe { metadata_size.unchecked_add(chunk_size) };

        // skip unaligned prefix
        let align = Ord::max(metadata_size, chunk_size);
        let ptr = pool.as_mut_ptr().expose_provenance().to_u64();
        let base = ptr.next_multiple_of(align);
        let byte_len = pool.len().to_u64().saturating_sub(base - ptr);

        // validate the number of chunks
        let chunk_total = byte_len / block_size;
        if chunk_total == 0 {
            bail!(InvalidData, "too small memory pool")
        }
        if !chunk_total.is_power_of_two() {
            bail!(InvalidInput, "the number of chunks must be power of two")
        }

        // complete validation
        Ok(Self {
            // virtual cache line 1
            filled: 0,
            tail: 0,
            // virtual cache line 2
            chunk_size,
            chunk_total,
            // virtual cache line 3
            base,
        })
    }

    /// Modifies the base pointer address using the given function `f`.
    #[inline]
    pub fn map_base<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(u64) -> Result<u64, Error>,
    {
        self.base = f(self.base)?;
        Ok(())
    }
}

struct AllocInner<T> {
    // virtual cache line 1
    metadata: u64,
    data: u64,
    // virtual cache line 2
    chunk_size: u64,
    chunk_total: u64,
    // virtual cache line 3
    chunk_mask: u64,
    chunk_scale: u32,
    is_owned: bool,
    // virtual cache line 4..
    raw: &'static UnsafeCell<RawSlabAlloc>,
    pool: T,
}

impl<T> fmt::Debug for AllocInner<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabAlloc")
            .field("metadata", &self.metadata_ptr())
            .field("data", &self.data_ptr())
            .field("tail", &self.tail())
            .field("filled", &self.filled())
            .field("chunk_size", &self.chunk_size())
            .field("chunk_total", &self.chunk_total())
            .finish()
    }
}

impl<T> AllocInner<T> {
    /// # Safety
    ///
    /// The `raw` must be valid.
    #[inline]
    unsafe fn new(
        pool: T,
        raw: &'static UnsafeCell<RawSlabAlloc>,
        is_owned: bool,
    ) -> Result<Self, Error> {
        // define immutable fields
        let alloc = unsafe { raw.as_ref_unchecked() };
        let base = alloc.base;
        let chunk_scale = alloc.chunk_size.highest_one().unwrap();
        let chunk_size = alloc.chunk_size.to_u64();
        let chunk_total = alloc.chunk_total;

        // split
        let metadata = base;
        let data = metadata + METADATA_SIZE.to_u64() * chunk_total;

        // mask
        let chunk_mask = chunk_total - 1;

        // initialize
        Ok(Self {
            // virtual cache line 1
            metadata,
            data,
            // virtual cache line 2
            chunk_size,
            chunk_total,
            // virtual cache line 3
            chunk_mask,
            chunk_scale,
            is_owned,
            // virtual cache line 4..
            raw,
            pool,
        })
    }

    #[inline]
    const fn chunk_scale(&self) -> u32 {
        self.chunk_scale
    }

    #[inline]
    const fn chunk_size(&self) -> usize {
        // SAFETY: valid length
        unsafe { self.chunk_size.to_usize_unchecked() }
    }

    #[inline]
    const fn chunk_total(&self) -> usize {
        // SAFETY: valid length
        unsafe { self.chunk_total.to_usize_unchecked() }
    }

    #[inline]
    fn clear_metadata(&mut self) {
        let ptr = self.metadata_ptr().cast_mut();
        for index in 0..self.chunk_total() {
            unsafe { ptr.add(index).write(Metadata { refcnt: 0 }) }
        }
    }

    #[inline]
    const fn data_ptr(&self) -> *const u8 {
        // SAFETY: valid pointer
        unsafe {
            let base = self.data.to_usize_unchecked();
            ptr::with_exposed_provenance(base)
        }
    }

    #[inline]
    fn filled(&self) -> u64 {
        self.with(|raw| raw.filled & self.chunk_mask)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.with(|raw| raw.filled == 0)
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.with(|raw| raw.filled >= self.chunk_total)
    }

    #[inline]
    const fn metadata_ptr(&self) -> *const Metadata {
        // SAFETY: valid pointer
        unsafe {
            let base = self.metadata.to_usize_unchecked();
            ptr::with_exposed_provenance(base)
        }
    }

    #[inline]
    fn step_head(&mut self) {
        self.with_mut(|raw| raw.filled = raw.filled.saturating_sub(1))
    }

    #[inline]
    fn step_tail(&mut self) -> Option<u64> {
        let start = self.tail();

        // loop
        let mut tail = start;
        loop {
            // SAFETY: passed the boundary chunk
            let metadata = unsafe {
                self.metadata_ptr()
                    .cast_mut()
                    .add(tail.to_usize_unchecked())
                    .as_mut_unchecked()
            };

            // search for empty space
            if metadata.refcnt == 0 {
                self.with_mut(|raw| {
                    raw.filled = raw.filled.saturating_add(1);
                    raw.tail = tail.wrapping_add(1);
                });
                break Some(tail);
            }

            // couldn't find an empty space
            tail = tail.wrapping_add(1) & self.chunk_mask;
            if tail == start {
                break None;
            }
        }
    }

    #[inline]
    fn tail(&self) -> u64 {
        self.with(|raw| raw.tail & self.chunk_mask)
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&RawSlabAlloc) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.raw.as_ref_unchecked() };
        f(this)
    }

    #[inline]
    fn with_mut<'a, F, R>(&'a mut self, f: F) -> R
    where
        F: FnOnce(&mut RawSlabAlloc) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.raw.as_mut_unchecked() };
        f(this)
    }
}

impl<T> Drop for AllocInner<T> {
    fn drop(&mut self) {
        // free
        if self.is_owned {
            // validate
            #[cfg(any(debug_assertions, miri, test))]
            debug_assert!(self.is_empty(), "still being allocated");

            // Safety: valid heap pointer
            unsafe { drop(Box::from_raw(self.raw.get())) }
        }
    }
}

/// A slab allocator.
///
/// Internally, a large memory pool is secured, and then managed by dividing
/// into blocks of size that are powers of 2.
///
/// It uses [Rc] to manage the buffer pool lifecycle. If you need to reduce the
/// overhead for this, consider using [::slab::Slab] instead.
///
/// # Safety
///
/// Duplicate declarations for the same [`RawSlabAlloc`] can be made within the
/// same thread. This can improve performance by allowing isolated tasks to
/// interact directly with the buffer and task scheduler. However, this is
/// clearly intended, as it may lead to unexpected buffer references due to data
/// and pointer tampering. The role of [`SlabAlloc`] is to prevent the system
/// from panicking due to such tampering. In other words, procedures utilizing
/// this allocator may behave unexpectedly due to external contamination.
/// Therefore, **always consider the worst-case scenario when using this
/// allocator.**
#[repr(C)]
pub struct SlabAlloc<T = Bytes>(Rc<UnsafeCell<AllocInner<T>>>);

impl<T> Clone for SlabAlloc<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for SlabAlloc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.fmt(f)
    }
}

impl SlabAlloc<()> {
    /// Creates a new [`SlabAlloc`] with given static memory pool and chunk
    /// size.
    #[inline]
    pub fn from_static(
        pool: &'static mut [mem::MaybeUninit<u8>],
        chunk_size: usize,
    ) -> Result<Self, Error> {
        // validate
        let raw = RawSlabAlloc::from_raw(pool, chunk_size)?;
        let raw = Box::leak(Box::new(UnsafeCell::new(raw)));
        let is_owned = true;
        let pool = ();

        // initialize
        // SAFETY: valid pool
        let mut inner = unsafe { AllocInner::new(pool, raw, is_owned)? };
        inner.clear_metadata();

        // wrap
        Ok(Self(Rc::new(UnsafeCell::new(inner))))
    }
}

impl SlabAlloc<Box<dyn Any>> {
    /// Creates a new [`SlabAlloc`] with given base memory pool and chunk size,
    /// erasing the original pool's type.
    #[inline]
    pub fn new_dyn<T>(mut pool: T, chunk_size: usize) -> Result<Self, Error>
    where
        T: BufMut<Item = mem::MaybeUninit<u8>> + 'static,
    {
        // validate
        let raw = RawSlabAlloc::from_raw(
            ptr::from_mut(pool.as_mut_slice()),
            chunk_size,
        )?;
        let raw = Box::leak(Box::new(UnsafeCell::new(raw)));
        let is_owned = true;
        let pool: Box<dyn Any> = Box::new(pool);

        // initialize
        // SAFETY: valid pool
        let mut inner = unsafe { AllocInner::new(pool, raw, is_owned)? };
        inner.clear_metadata();

        // wrap
        Ok(Self(Rc::new(UnsafeCell::new(inner))))
    }
}

impl<T> SlabAlloc<T> {
    /// Creates a new [`SlabAlloc`] with given base memory pool and chunk size.
    #[inline]
    pub fn new(mut pool: T, chunk_size: usize) -> Result<Self, Error>
    where
        T: BufMut<Item = mem::MaybeUninit<u8>> + 'static,
    {
        // validate
        let raw = RawSlabAlloc::from_raw(
            ptr::from_mut(pool.as_mut_slice()),
            chunk_size,
        )?;
        let raw = Box::leak(Box::new(UnsafeCell::new(raw)));
        let is_owned = true;

        // initialize
        // SAFETY: valid pool
        let mut inner = unsafe { AllocInner::new(pool, raw, is_owned)? };
        inner.clear_metadata();

        // wrap
        Ok(Self(Rc::new(UnsafeCell::new(inner))))
    }

    /// Creates a new [`SlabAlloc`] with given `raw` allocator.
    ///
    /// # Safety
    ///
    /// The `raw` pointer must be valid. The caller must complete the
    /// verification of the `raw` pointer itself.
    #[inline]
    pub unsafe fn from_raw(
        pool: T,
        raw: &'static UnsafeCell<RawSlabAlloc>,
    ) -> Result<Self, Error> {
        let is_owned = false;

        // initialize
        let inner = unsafe { AllocInner::new(pool, raw, is_owned)? };

        // wrap
        Ok(Self(Rc::new(UnsafeCell::new(inner))))
    }

    /// Allocates a memory.
    #[inline]
    pub fn alloc(&mut self) -> Result<SlabGuard<T>, AllocError> {
        // do nothing if there is no more space available
        if self.is_full() {
            return Err(AllocError); // out of memory
        }

        // step tail
        let index = match self.with_inner_mut(|this| this.step_tail()) {
            Some(tail) => tail,
            None => return Err(AllocError), // out of memory
        };

        // SAFETY: passed the boundary chunk
        let metadata = unsafe {
            self.metadata_ptr()
                .cast_mut()
                .add(index.to_usize_unchecked())
                .as_mut_unchecked()
        };

        // set the count
        metadata.refcnt = 1;

        // wrap
        Ok(SlabGuard {
            alloc: self.clone(),
            index,
        })
    }

    /// Returns an inner [`RawSlabAlloc`].
    #[inline]
    pub fn as_raw(&self) -> *const RawSlabAlloc {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.raw.get()
    }

    /// Resets the reference-count metadata of every chunk to zero, marking the
    /// whole pool as free.
    ///
    /// This is the formatting step that [`SlabAlloc::new`] runs implicitly; it
    /// is exposed for callers that attach to an existing [`RawSlabAlloc`] via
    /// [`SlabAlloc::from_raw`] and want to format a *freshly created* shared
    /// pool. Do **not** call it on a pool another process is already using — it
    /// would clear live refcounts.
    #[cfg_attr(not(feature = "epipe"), allow(dead_code))]
    #[inline]
    pub(crate) fn clear_metadata(&mut self) {
        self.with_inner_mut(|inner| inner.clear_metadata())
    }

    /// Accesses an existing allocated chunk while maintaining the reference
    /// count.
    ///
    /// # Safety
    ///
    /// The corresponding chunk must be alive. Otherwise, a use-after-free may
    /// occur, where the chunk is double-free and reallocated to a situation
    /// where the original [`SlabGuard`] exists. However, calling this method
    /// does not cause a panic. In other words, the chunk's lifecycle must
    /// be managed based on the worst-case scenario, and this is entirely
    /// the caller's responsibility.
    #[inline]
    pub unsafe fn get_raw(&self, index: u64) -> Option<SlabGuard<T>> {
        // do nothing if the index is out of memory
        if index >= self.chunk_total().to_u64() {
            return None;
        }

        // SAFETY: passed the boundary chunk
        let metadata = unsafe {
            self.metadata_ptr()
                .cast_mut()
                .add(index.to_usize_unchecked())
                .as_mut_unchecked()
        };

        // do nothing if the count is zero
        if metadata.refcnt == 0 {
            return None;
        }

        // wrap
        Some(SlabGuard {
            alloc: self.clone(),
            index,
        })
    }

    /// Creates a new [`DMABuf`] with inner data space.
    #[inline]
    pub fn to_dma_buf(&self) -> SlabDMABuf<T>
    where
        T: 'static,
    {
        DMABuf::from_raw(SlabDMABufInner(self.clone()))
    }

    /// Accesses to the inner pool.
    #[inline]
    pub fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
        R: 'static,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        f(&this.pool)
    }

    #[inline]
    fn with_inner_mut<'a, F, R>(&'a mut self, f: F) -> R
    where
        F: FnOnce(&mut AllocInner<T>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_mut_unchecked() };
        f(this)
    }

    /// Decrements the reference count of a chunk. Releases the allocated
    /// memory.
    ///
    /// # Safety
    ///
    /// The `index` must be less than the number of chunks. The corresponding
    /// chunk must be alive.
    #[inline]
    unsafe fn decrement_strong_count_unchecked(&mut self, index: u64) {
        // SAFETY: passed the boundary chunk
        let metadata = unsafe {
            self.metadata_ptr()
                .cast_mut()
                .add(index.to_usize_unchecked())
                .as_mut_unchecked()
        };

        // decrement the count
        debug_assert!(metadata.refcnt > 0, "double free");
        metadata.refcnt = metadata.refcnt.saturating_sub(1);

        // do nothing if the count is not zero (positive)
        if metadata.refcnt > 0 {
            return;
        }

        // check double free
        if self.is_empty() {
            return;
        }

        // step head
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_mut_unchecked() };
        this.step_head()
    }

    /// Returns the reference count of a chunk.
    ///
    /// # Safety
    ///
    /// The `index` must be less than the number of chunks. The corresponding
    /// chunk must be alive.
    #[inline]
    #[must_use]
    fn get_strong_count(&self, index: u64) -> u64 {
        // SAFETY: passed the boundary chunk
        let metadata = unsafe {
            self.metadata_ptr()
                .cast_mut()
                .add(index.to_usize_unchecked())
                .as_mut_unchecked()
        };

        // increment the count
        debug_assert!(metadata.refcnt > 0, "use-after-free");
        metadata.refcnt
    }

    /// Increments the reference count of a chunk. Returns `true` if the
    /// reference number is successfully incremented. If the reference number
    /// exceeds the limit, returns `false`.
    #[inline]
    #[must_use]
    fn increment_strong_count(&self, index: u64) -> bool {
        // do nothing if the index is out of memory
        if index >= self.chunk_total().to_u64() {
            return false;
        }

        // SAFETY: passed the boundary chunk
        unsafe { self.increment_strong_count_unchecked(index) }
    }

    /// Increments the reference count of a chunk. Returns `true` if the
    /// reference number is successfully incremented. If the reference number
    /// exceeds the limit, returns `false`.
    ///
    /// # Safety
    ///
    /// The `index` must be less than the number of chunks. The corresponding
    /// chunk must be alive.
    #[inline]
    #[must_use]
    unsafe fn increment_strong_count_unchecked(&self, index: u64) -> bool {
        // SAFETY: passed the boundary chunk
        let metadata = unsafe {
            self.metadata_ptr()
                .cast_mut()
                .add(index.to_usize_unchecked())
                .as_mut_unchecked()
        };

        // increment the count
        debug_assert!(metadata.refcnt > 0, "use-after-free");
        match metadata.refcnt.checked_add(1) {
            Some(refcnt) => {
                metadata.refcnt = refcnt;
                true
            }
            None => false,
        }
    }

    #[inline]
    fn chunk_scale(&self) -> u32 {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.chunk_scale()
    }

    #[inline]
    fn chunk_size(&self) -> usize {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.chunk_size()
    }

    #[inline]
    fn chunk_total(&self) -> usize {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.chunk_total()
    }

    #[inline]
    fn data_ptr(&self) -> *const u8 {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.data_ptr()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.is_empty()
    }

    #[inline]
    fn is_full(&self) -> bool {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.is_full()
    }

    #[inline]
    fn metadata_ptr(&self) -> *const Metadata {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.metadata_ptr()
    }
}

/// A [`DMABuf`] wrapper of slab data space.
pub type SlabDMABuf<T = Box<dyn Any>> = DMABuf<'static, u8, SlabDMABufInner<T>>;

/// A raw data space of slab allocator.
pub struct SlabDMABufInner<T = Box<dyn Any>>(SlabAlloc<T>);

impl<T> Buf for SlabDMABufInner<T> {
    type Item = mem::MaybeUninit<u8>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.0.data_ptr().cast::<mem::MaybeUninit<u8>>()
    }

    #[inline]
    fn len(&self) -> usize {
        self.0.chunk_size() * self.0.chunk_total()
    }
}

impl<T> BufMut for SlabDMABufInner<T> {}

#[cfg(all(test, feature = "std"))]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use super::*;

    macro_rules! static_alloc {
        ($chunk:expr, $chunks:expr) => {{
            const SIZE: usize = (size_of::<Metadata>() + $chunk) * $chunks;
            #[repr(align($chunk))]
            struct Aligned([mem::MaybeUninit<u8>; SIZE]);
            static mut BUF: Aligned =
                Aligned([mem::MaybeUninit::uninit(); SIZE]);

            let buf = unsafe { &mut *(&raw mut BUF.0) };
            SlabAlloc::from_static(buf, $chunk)
        }};
    }

    #[test]
    fn create_valid_allocator() {
        assert!(static_alloc!(64, 4).is_ok());
    }

    #[test]
    fn reject_zero_chunk_size() {
        const SIZE: usize = (size_of::<Metadata>() + 4096) * 16;
        #[repr(align(4096))]
        struct Aligned([mem::MaybeUninit<u8>; SIZE]);
        static mut BUF: Aligned = Aligned([mem::MaybeUninit::uninit(); SIZE]);

        let buf = unsafe { &mut *(&raw mut BUF.0) };
        assert!(SlabAlloc::from_static(buf, 0).is_err());
    }

    #[test]
    fn alloc_single_chunk() {
        let mut alloc = static_alloc!(64, 1).unwrap();
        assert!(alloc.alloc().is_ok());
    }

    #[test]
    fn reject_non_power_of_two_chunk_count() {
        assert!(static_alloc!(64, 3).is_err());
    }

    #[test]
    fn alloc_returns_guard() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        assert!(alloc.alloc().is_ok());
    }

    #[test]
    fn guard_len_equals_chunk_size() {
        let mut alloc = static_alloc!(128, 4).unwrap();
        assert_eq!(alloc.alloc().unwrap().len(), 128);
    }

    #[test]
    fn sequential_alloc_returns_distinct_pointers() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let g0 = alloc.alloc().unwrap();
        let g1 = alloc.alloc().unwrap();
        assert_ne!(g0.as_ptr(), g1.as_ptr());
    }

    #[test]
    fn alloc_fails_when_full() {
        let mut alloc = static_alloc!(64, 4).unwrap();

        let mut guards = vec![];
        while let Ok(g) = alloc.alloc() {
            guards.push(g);
            assert!(guards.len() <= 4);
        }

        assert!(!guards.is_empty());
        assert!(alloc.alloc().is_err());
    }

    #[test]
    fn drop_frees_slot() {
        let mut alloc = static_alloc!(64, 4).unwrap();

        let mut guards = vec![];
        while let Ok(g) = alloc.alloc() {
            guards.push(g);
        }

        guards.remove(0);
        assert!(alloc.alloc().is_ok());
    }

    #[test]
    fn guard_ptr_within_pool() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let base = alloc.data_ptr() as usize;
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        let g = alloc.alloc().unwrap();
        let p = g.as_ptr() as usize;
        assert!(p >= base && p + g.len() <= end);
    }

    #[test]
    fn all_guards_within_pool() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let base = alloc.data_ptr() as usize;
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        let mut guards = vec![];
        while let Ok(g) = alloc.alloc() {
            let p = g.as_ptr() as usize;
            assert!(p >= base && p + g.len() <= end);
            guards.push(g);
        }
    }

    #[test]
    fn with_accesses_inner_pool() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let g = alloc.alloc().unwrap();
        g.with(|alloc| {
            alloc.with(|pool| assert_eq!(mem::size_of_val(pool), 0))
        });
    }

    #[test]
    fn wrap_around() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let base = alloc.data_ptr() as usize;
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        for _ in 0..16 {
            let g = alloc.alloc().unwrap();
            drop(g);
        }

        let g = alloc.alloc().unwrap();
        let p = g.as_ptr() as usize;
        assert!(p >= base && p + g.len() <= end);
    }

    #[test]
    fn buf_len_consistent() {
        let alloc = static_alloc!(64, 4).unwrap();
        assert!(alloc.chunk_size() * alloc.chunk_total() >= 64 * 4);
    }

    #[test]
    fn buf_ptr_non_null() {
        let alloc = static_alloc!(64, 4).unwrap();
        assert!(!alloc.data_ptr().is_null());
    }

    #[test]
    fn large_chunk_size() {
        let mut alloc = static_alloc!(4096, 2).unwrap();
        assert_eq!(alloc.alloc().unwrap().len(), 4096);
    }

    #[test]
    fn index_round_robin() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let base = alloc.data_ptr() as usize;

        for i in 0..16 {
            let g = alloc.alloc().unwrap();
            assert_eq!(g.as_ptr() as usize - base, (i % 4) * 64);
            drop(g);
        }
    }

    #[test]
    fn out_of_order_drop_must_not_alias() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let a = alloc.alloc().unwrap();
        let _b = alloc.alloc().unwrap();
        let c = alloc.alloc().unwrap();
        let a_ptr = a.as_ptr();
        drop(c);
        let d = alloc.alloc().unwrap();
        drop(d);
        let e = alloc.alloc().unwrap();
        let e_ptr = e.as_ptr();
        assert_ne!(a_ptr, e_ptr, "use-after-free: a & e");
    }

    #[test]
    fn clone_guard_then_out_of_order_drop() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let a = alloc.alloc().unwrap();
        let a2 = a.try_clone().unwrap();
        let b = alloc.alloc().unwrap();
        // drop A, keep A2
        drop(a);
        drop(b);
        let c = alloc.alloc().unwrap();
        assert_ne!(a2.as_ptr(), c.as_ptr(), "use-after-free: a2 & c");
        drop(a2);
        drop(c);
    }

    #[test]
    fn filled_counter_consistency() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        assert!(alloc.is_empty());
        let a = alloc.alloc().unwrap();
        let b = alloc.alloc().unwrap();
        let c = alloc.alloc().unwrap();
        let d = alloc.alloc().unwrap();
        assert!(alloc.is_full());
        drop(b);
        assert!(!alloc.is_full());
        let e = alloc.alloc().unwrap();
        assert!(alloc.is_full());
        drop(a);
        drop(c);
        drop(d);
        drop(e);
        assert!(alloc.is_empty());
    }
}
