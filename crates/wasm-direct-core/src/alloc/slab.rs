extern crate alloc;

use alloc::{boxed::Box, rc::Rc};
use core::{alloc::AllocError, any::Any, cell::UnsafeCell, fmt, mem, ptr};

use crate::{
    atomic::{self, AccessMode},
    buf::{Buf, BufMut, Bytes, DMABuf},
    error::{Error, bail},
    primitive::{Primitive, U64Primitive},
};

const METADATA_SIZE: usize = size_of::<Metadata>();

/// The default access discipline: plain, single-threaded access.
const DEFAULT_MODE: AccessMode = AccessMode::LocalThread;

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
pub struct SlabGuard<T = Bytes, const MODE: AccessMode = DEFAULT_MODE> {
    alloc: SlabAlloc<T, MODE>,
    index: u64,
}

impl<T, const MODE: AccessMode> SlabGuard<T, MODE> {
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
        F: FnOnce(&SlabAlloc<T, MODE>) -> R,
        R: 'static,
    {
        f(&self.alloc)
    }

    /// Accesses to the inner mutable allocator.
    #[inline]
    pub fn with_mut<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut SlabAlloc<T, MODE>) -> R,
        R: 'static,
    {
        f(&mut self.alloc)
    }
}

impl<T, const MODE: AccessMode> fmt::Debug for SlabGuard<T, MODE> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl<T, const MODE: AccessMode> Buf for SlabGuard<T, MODE> {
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

impl<T, const MODE: AccessMode> BufMut for SlabGuard<T, MODE> {}

impl<T, const MODE: AccessMode> Drop for SlabGuard<T, MODE> {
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
/// metadata and data space are maliciously corrupted.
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
    // virtual cache line 3. Ordinary allocators store an absolute address;
    // EPipeBufQueue::create_in stores the byte offset from its pool slice so
    // each attaching process can rebase it locally.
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

struct AllocInner<T, const MODE: AccessMode = DEFAULT_MODE> {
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

impl<T, const MODE: AccessMode> fmt::Debug for AllocInner<T, MODE> {
    #[inline]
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

impl<T, const MODE: AccessMode> AllocInner<T, MODE> {
    /// # Safety
    ///
    /// The `raw` must be valid.
    #[inline]
    unsafe fn new(
        pool: T,
        raw: &'static UnsafeCell<RawSlabAlloc>,
        is_owned: bool,
    ) -> Result<Self, Error> {
        // Snapshot the immutable fields. `from_raw` leaves validation to its
        // unsafe caller, while all safe constructors have just produced this
        // header with `RawSlabAlloc::from_raw`.
        let alloc = unsafe { raw.as_ref_unchecked() };
        let base = alloc.base;
        let chunk_size = alloc.chunk_size;
        let chunk_total = alloc.chunk_total;

        // SAFETY: upheld by this function's caller.
        unsafe {
            Self::new_with_geometry(
                pool,
                raw,
                is_owned,
                base,
                chunk_size,
                chunk_total,
            )
        }
    }

    /// Builds a process-local view over a shared raw header. Only the cursor
    /// atomics are subsequently reached through `raw`; address-derived fields
    /// come from the supplied, validated local geometry.
    ///
    /// # Safety
    ///
    /// `raw` and the local pool geometry must remain valid for this handle.
    #[inline]
    unsafe fn new_with_geometry(
        pool: T,
        raw: &'static UnsafeCell<RawSlabAlloc>,
        is_owned: bool,
        base: u64,
        chunk_size: u64,
        chunk_total: u64,
    ) -> Result<Self, Error> {
        let chunk_scale = chunk_size.highest_one().unwrap();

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
            // SAFETY: `index < chunk_total`; formatting is a plain write done
            // before the pool is published/shared.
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
        // SAFETY: `filled` is a valid header cell.
        let filled = unsafe { atomic::load::<MODE, _>(self.filled_ptr()) };
        filled & self.chunk_mask
    }

    /// Returns a `*mut u64` to the shared `filled` cursor.
    #[inline]
    fn filled_ptr(&self) -> *mut u64 {
        // SAFETY: `raw` points at a live `UnsafeCell<RawSlabAlloc>`; `filled`
        // is a field of the mutably-shared header.
        unsafe { &raw mut (*self.raw.get()).filled }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        // SAFETY: `filled` is a valid header cell.
        let filled = unsafe { atomic::load::<MODE, _>(self.filled_ptr()) };
        filled == 0
    }

    #[inline]
    fn is_full(&self) -> bool {
        // SAFETY: `filled` is a valid header cell.
        let filled = unsafe { atomic::load::<MODE, _>(self.filled_ptr()) };
        filled >= self.chunk_total
    }

    #[inline]
    const fn metadata_ptr(&self) -> *const Metadata {
        // SAFETY: valid pointer
        unsafe {
            let base = self.metadata.to_usize_unchecked();
            ptr::with_exposed_provenance(base)
        }
    }

    /// Returns a `*mut u64` to the reference count of chunk `index`.
    #[inline]
    fn refcnt_ptr(&self, index: u64) -> *mut u64 {
        // SAFETY: `index` is within the metadata region (masked/checked by the
        // caller); the metadata pointer addresses the mutable pool region and
        // `refcnt` is `Metadata`'s only field.
        unsafe {
            let meta = self
                .metadata_ptr()
                .add(index.to_usize_unchecked())
                .cast_mut();
            &raw mut (*meta).refcnt
        }
    }

    #[inline]
    fn step_head(&mut self) {
        // SAFETY: `filled` is a valid header cell.
        unsafe {
            if let Err(count) =
                atomic::update::<MODE, _, _>(self.filled_ptr(), |v| {
                    Some(v.saturating_sub(1))
                })
            {
                crate::tracing::warn!(
                    "failed to step the filled count {count}"
                );
            }
        }
    }

    #[inline]
    fn step_tail(&mut self) -> Option<u64> {
        let start = self.tail();

        // loop
        let mut tail = start;
        loop {
            // search for empty space
            // SAFETY: `tail` is masked within `chunk_total`.
            let refcnt =
                unsafe { atomic::load::<MODE, _>(self.refcnt_ptr(tail)) };
            if refcnt == 0 {
                // SAFETY: `filled`/`tail` are valid header cells.
                unsafe {
                    if let Err(count) =
                        atomic::update::<MODE, _, _>(self.filled_ptr(), |v| {
                            Some(v.saturating_add(1))
                        })
                    {
                        crate::tracing::warn!(
                            "failed to step the filled count {count}"
                        );
                    }
                    atomic::store::<MODE, _>(
                        self.tail_ptr(),
                        tail.wrapping_add(1),
                    );
                }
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
        // SAFETY: `tail` is a valid header cell.
        let tail = unsafe { atomic::load::<MODE, _>(self.tail_ptr()) };
        tail & self.chunk_mask
    }

    /// Returns a `*mut u64` to the shared `tail` cursor.
    #[inline]
    fn tail_ptr(&self) -> *mut u64 {
        // SAFETY: `raw` points at a live `UnsafeCell<RawSlabAlloc>`; `tail` is
        // a field of the mutably-shared header.
        unsafe { &raw mut (*self.raw.get()).tail }
    }
}

impl<T, const MODE: AccessMode> Drop for AllocInner<T, MODE> {
    #[inline]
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
/// # Access discipline
///
/// The `MODE` const parameter is an [`AccessMode`] selecting how the pool's
/// shared counters (`filled`, `tail`, and every chunk's `refcnt`) are touched.
/// The default is [`AccessMode::LocalThread`] (plain loads/stores); a pool
/// mapped by more than one address space must instead use an atomic mode. The
/// choice is compile-time.
/// [`to_atomic_acqrel`](Self::to_atomic_acqrel) /
/// [`to_atomic_seqcst`](Self::to_atomic_seqcst) /
/// [`erase_atomic`](Self::erase_atomic) switch between modes; because the
/// counters are plain `u64` under every mode the switch never changes a
/// struct's layout.
///
/// # Safety
///
/// Duplicate declarations for the same [`RawSlabAlloc`] can be made within the
/// same thread. This can improve performance by allowing isolated tasks to
/// interact directly with the buffer and task scheduler. However, this is
/// plainly intended, as it can lead to unexpected buffer references due to data
/// and pointer tampering. The role of [`SlabAlloc`] is to prevent the system
/// from panicking due to such tampering. In other words, procedures utilizing
/// this allocator may behave unexpectedly due to external contamination.
/// Therefore, **always consider the worst-case scenario when using this
/// allocator.**
#[repr(C)]
pub struct SlabAlloc<T = Bytes, const MODE: AccessMode = DEFAULT_MODE>(
    Rc<UnsafeCell<AllocInner<T, MODE>>>,
);

impl<T, const MODE: AccessMode> Clone for SlabAlloc<T, MODE> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T, const MODE: AccessMode> fmt::Debug for SlabAlloc<T, MODE> {
    #[inline]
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

impl<const MODE: AccessMode> SlabAlloc<Box<dyn Any>, MODE> {
    /// Creates a new [`SlabAlloc`] with given base memory pool and chunk size,
    /// erasing the original pool's type. The [`AccessMode`] is chosen by the
    /// caller (inferred from the call site).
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
}

impl<T, const MODE: AccessMode> SlabAlloc<T, MODE> {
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

    /// Attaches to an in-region ePipe `raw` header while deriving all pool
    /// pointers from this process's own mapping of `local_pool`.
    ///
    /// The shared header remains the source of the `filled` and `tail`
    /// atomics. Its immutable `chunk_size` and `chunk_total` must exactly match
    /// the geometry bounded by `local_pool`. For this constructor, `base` is a
    /// byte offset from the start of `local_pool`, as formatted by
    /// `EPipeBufQueue::create_in`, and never an absolute address.
    ///
    /// # Safety
    ///
    /// `raw` must point to the header paired with `local_pool`, both mappings
    /// must remain live for the returned allocator and its guards, and the
    /// creator must have finished publishing the header before this call.
    #[cfg_attr(not(feature = "epipe"), allow(dead_code))]
    pub(crate) unsafe fn from_raw_rebased(
        pool: T,
        raw: &'static UnsafeCell<RawSlabAlloc>,
        local_pool: *mut [mem::MaybeUninit<u8>],
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<Self, Error> {
        if chunk_size == 0 || !chunk_size.is_power_of_two() {
            bail!(InvalidInput, "chunk size must be a non-zero power of two")
        }

        // SAFETY: guaranteed by the caller. Copy every shared immutable field
        // once; `AllocInner` below uses only the validated snapshot, so later
        // shared-memory corruption cannot redirect its pointers.
        let shared = unsafe { raw.as_ref_unchecked() };
        let base_offset = shared.base;
        let shared_chunk_size = shared.chunk_size;
        let shared_chunk_total = shared.chunk_total;
        if shared_chunk_size != chunk_size.to_u64() {
            bail!(
                InvalidData,
                "shared slab chunk size does not match local pool geometry"
            )
        }
        if shared_chunk_total == 0 || !shared_chunk_total.is_power_of_two() {
            bail!(InvalidData, "shared slab chunk count is invalid")
        }
        if shared_chunk_total < queue_size.to_u64() {
            bail!(
                InvalidData,
                "shared slab chunk count is smaller than the requested queue"
            )
        }

        let base_offset = match usize::try_from(base_offset) {
            Ok(v) => v,
            Err(_) => {
                bail!(InvalidData, "shared slab base offset is out of range")
            }
        };
        let chunk_total = match usize::try_from(shared_chunk_total) {
            Ok(v) => v,
            Err(_) => {
                bail!(InvalidData, "shared slab chunk count is out of range")
            }
        };
        let block_size = match METADATA_SIZE.checked_add(chunk_size) {
            Some(v) => v,
            None => bail!(InvalidData, "shared slab block size overflows"),
        };
        let required = match block_size.checked_mul(chunk_total) {
            Some(v) => v,
            None => bail!(InvalidData, "shared slab extent overflows"),
        };
        let pool_len = local_pool.len();
        let available = match pool_len.checked_sub(base_offset) {
            Some(v) if v >= required => v,
            _ => bail!(
                InvalidData,
                "shared slab extent exceeds local pool mapping"
            ),
        };

        // `create_in` chooses the largest power-of-two chunk count that fits.
        // Re-derive that count from physical offsets and lengths only; unlike
        // re-running `from_raw`, this does not depend on the local VA's residue
        // modulo `chunk_size`.
        let max_chunks = available / block_size;
        if max_chunks == 0 {
            bail!(InvalidData, "shared slab pool contains no chunks")
        }
        let expected_total =
            1usize << (usize::BITS - 1 - max_chunks.leading_zeros());
        if expected_total != chunk_total {
            bail!(
                InvalidData,
                "shared slab chunk count does not match local pool geometry"
            )
        }

        let pool_base = local_pool.as_mut_ptr().expose_provenance();
        let local_base = match pool_base.checked_add(base_offset) {
            Some(v) => v,
            None => bail!(InvalidData, "shared slab local base overflows"),
        };
        // The creator aligns its pool to simplify placement. Relocation keeps
        // the recorded byte offsets and chunk stride; only the metadata's
        // atomic alignment constrains the receiving virtual address. The data
        // follows the metadata array and already has no chunk-size alignment
        // guarantee. Typed users establish their own data alignment.
        let local_alignment = mem::align_of::<Metadata>();
        if local_base % local_alignment != 0 {
            bail!(
                InvalidData,
                "shared slab base is not aligned in the local mapping"
            )
        }

        let is_owned = false;
        // SAFETY: the shared geometry and its locally rebased extent are
        // validated above.
        let inner = unsafe {
            AllocInner::new_with_geometry(
                pool,
                raw,
                is_owned,
                local_base.to_u64(),
                shared_chunk_size,
                shared_chunk_total,
            )?
        };

        Ok(Self(Rc::new(UnsafeCell::new(inner))))
    }

    /// Allocates a memory.
    #[inline]
    pub fn alloc(&mut self) -> Result<SlabGuard<T, MODE>, AllocError> {
        // do nothing if there is no more space available
        if self.is_full() {
            return Err(AllocError); // out of memory
        }

        // step tail
        let index = match self.with_inner_mut(|this| this.step_tail()) {
            Some(tail) => tail,
            None => return Err(AllocError), // out of memory
        };

        // set the count
        // SAFETY: `index` came from `step_tail`, so it is within bounds.
        unsafe { atomic::store::<MODE, _>(self.refcnt_ptr(index), 1) };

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
    /// pool. Do **not** call it on a pool another process holds. It clears
    /// live refcounts.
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
    pub unsafe fn get_raw(&self, index: u64) -> Option<SlabGuard<T, MODE>> {
        // do nothing if the index is out of memory
        if index >= self.chunk_total().to_u64() {
            return None;
        }

        // do nothing if the count is zero
        // SAFETY: `index` is within bounds (checked above).
        let refcnt = unsafe { atomic::load::<MODE, _>(self.refcnt_ptr(index)) };
        if refcnt == 0 {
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
    pub fn to_dma_buf(&self) -> SlabDMABuf<T, MODE>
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
        F: FnOnce(&mut AllocInner<T, MODE>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_mut_unchecked() };
        f(this)
    }

    /// Reinterprets this handle under a different [`AccessMode`] `M2`. Sound
    /// only because `AllocInner`'s layout is independent of the `MODE`
    /// parameter (a compile-time value stores nothing and the counters stay
    /// `u64`): `SlabAlloc<T, MODE>` and `SlabAlloc<T, M2>` are therefore the
    /// same `#[repr(C)]` single-`Rc` layout, so this is a `const`, zero-copy,
    /// ownership-preserving retype, a plain pointer (`transmute`) cast that
    /// moves the sole `Rc` and preserves its strong count.
    ///
    /// # Safety
    ///
    /// The caller upholds the discipline contract of the `to_atomic_*` /
    /// [`erase_atomic`](Self::erase_atomic) wrappers.
    #[inline]
    const unsafe fn cast_mode<const M2: AccessMode>(self) -> SlabAlloc<T, M2> {
        // SAFETY: identical layout across `MODE` (see above); the transmute
        // moves the `Rc` without touching its refcount.
        unsafe { mem::transmute(self) }
    }

    /// Switches this pool to the single-threaded discipline
    /// ([`AccessMode::LocalThread`]), collapsing every counter access to a
    /// plain load/store, valid once the pool has become single-threaded. The
    /// inverse of [`to_atomic_acqrel`](Self::to_atomic_acqrel); likewise
    /// zero-copy and layout-preserving, and the plain accesses carry no atomic
    /// cost after monomorphization.
    ///
    /// # Safety
    ///
    /// The caller must ensure no live handle and no peer address space
    /// reaches the pool atomically; a surviving atomic peer races with the
    /// plain accesses this leaves behind.
    #[inline]
    pub const unsafe fn erase_atomic(
        self,
    ) -> SlabAlloc<T, { AccessMode::LocalThread }> {
        // SAFETY: the layout is independent of `MODE`; the caller upholds the
        // discipline contract.
        unsafe { self.cast_mode() }
    }

    /// Switches this pool to the acquire/release atomic discipline
    /// ([`AccessMode::AtomicAcqRel`]) so its counters can be shared across
    /// address spaces, without moving a byte: the [`RawSlabAlloc`] header, the
    /// refcount metadata, and every handle keep an identical layout regardless
    /// of mode (the counters are plain `u64` and `MODE` is a `const` that
    /// stores nothing), so this is a zero-copy retype.
    ///
    /// # Safety
    ///
    /// The caller must ensure no live handle or peer address space accesses the
    /// same pool under a different discipline concurrently; mixing disciplines
    /// on a single pool races.
    #[inline]
    pub const unsafe fn to_atomic_acqrel(
        self,
    ) -> SlabAlloc<T, { AccessMode::AtomicAcqRel }> {
        // SAFETY: the layout is independent of `MODE`; the caller upholds the
        // discipline contract.
        unsafe { self.cast_mode() }
    }

    /// Switches this pool to the sequentially-consistent atomic discipline
    /// ([`AccessMode::AtomicSeqCst`]). Like
    /// [`to_atomic_acqrel`](Self::to_atomic_acqrel) but with the strongest
    /// ordering; likewise a zero-copy, layout-preserving retype.
    ///
    /// # Safety
    ///
    /// Same contract as [`to_atomic_acqrel`](Self::to_atomic_acqrel).
    #[inline]
    pub const unsafe fn to_atomic_seqcst(
        self,
    ) -> SlabAlloc<T, { AccessMode::AtomicSeqCst }> {
        // SAFETY: the layout is independent of `MODE`; the caller upholds the
        // discipline contract.
        unsafe { self.cast_mode() }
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
        // decrement the count
        // SAFETY: `index` is within bounds (guard invariant).
        let prev = match unsafe {
            atomic::update::<MODE, _, _>(self.refcnt_ptr(index), |v| {
                Some(v.saturating_sub(1))
            })
        } {
            Ok(prev) | Err(prev) => prev,
        };
        debug_assert!(prev > 0, "double free");

        // do nothing if the count is not zero (positive)
        if prev != 1 {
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
        // read the count
        // SAFETY: `index` is within bounds (guard invariant).
        let refcnt = unsafe { atomic::load::<MODE, _>(self.refcnt_ptr(index)) };
        debug_assert!(refcnt > 0, "use-after-free");
        refcnt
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
        // increment the count
        // SAFETY: `index` is within bounds (checked by the caller).
        match unsafe {
            atomic::update::<MODE, _, _>(self.refcnt_ptr(index), |v| {
                v.checked_add(1)
            })
        } {
            Ok(prev) => {
                debug_assert!(prev > 0, "use-after-free");
                true
            }
            Err(_) => false,
        }
    }

    #[inline]
    fn chunk_scale(&self) -> u32 {
        // SAFETY: thread-local access
        let this = unsafe { self.0.as_ref_unchecked() };
        this.chunk_scale()
    }

    #[inline]
    pub(crate) fn chunk_size(&self) -> usize {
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

    /// Returns a `*mut u64` to the reference count of chunk `index`.
    #[inline]
    fn refcnt_ptr(&self, index: u64) -> *mut u64 {
        // SAFETY: `index` is validated by the caller; the metadata pointer
        // addresses the mutable pool region and `refcnt` is `Metadata`'s only
        // field.
        unsafe {
            let meta = self
                .metadata_ptr()
                .add(index.to_usize_unchecked())
                .cast_mut();
            &raw mut (*meta).refcnt
        }
    }
}

/// A [`DMABuf`] wrapper of slab data space.
pub type SlabDMABuf<T = Box<dyn Any>, const MODE: AccessMode = DEFAULT_MODE> =
    DMABuf<'static, u8, SlabDMABufInner<T, MODE>>;

/// A raw data space of slab allocator.
pub struct SlabDMABufInner<
    T = Box<dyn Any>,
    const MODE: AccessMode = DEFAULT_MODE,
>(SlabAlloc<T, MODE>);

impl<T, const MODE: AccessMode> Buf for SlabDMABufInner<T, MODE> {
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

impl<T, const MODE: AccessMode> BufMut for SlabDMABufInner<T, MODE> {}

#[cfg(all(feature = "std", test))]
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
        let base = alloc.data_ptr().addr();
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        let g = alloc.alloc().unwrap();
        let p = g.as_ptr().addr();
        assert!(p >= base && p + g.len() <= end);
    }

    #[test]
    fn all_guards_within_pool() {
        let mut alloc = static_alloc!(64, 4).unwrap();
        let base = alloc.data_ptr().addr();
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        let mut guards = vec![];
        while let Ok(g) = alloc.alloc() {
            let p = g.as_ptr().addr();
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
        let base = alloc.data_ptr().addr();
        let end = base + alloc.chunk_size() * alloc.chunk_total();

        for _ in 0..16 {
            let g = alloc.alloc().unwrap();
            drop(g);
        }

        let g = alloc.alloc().unwrap();
        let p = g.as_ptr().addr();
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
        let base = alloc.data_ptr().addr();

        for i in 0..16 {
            let g = alloc.alloc().unwrap();
            assert_eq!(g.as_ptr().addr() - base, (i % 4) * 64);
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

    #[test]
    fn access_mode_layout_is_stable() {
        // Switching the access mode must not change any layout: `MODE` stores
        // nothing and the counters stay `u64`.
        assert_eq!(size_of::<RawSlabAlloc>(), 5 * size_of::<u64>());
        assert_eq!(size_of::<Metadata>(), size_of::<u64>());
        assert_eq!(
            size_of::<SlabAlloc<(), { AccessMode::LocalThread }>>(),
            size_of::<SlabAlloc<(), { AccessMode::AtomicAcqRel }>>(),
        );
        assert_eq!(
            size_of::<SlabAlloc<(), { AccessMode::AtomicRelaxed }>>(),
            size_of::<SlabAlloc<(), { AccessMode::AtomicSeqCst }>>(),
        );
        assert_eq!(
            align_of::<SlabAlloc<(), { AccessMode::LocalThread }>>(),
            align_of::<SlabAlloc<(), { AccessMode::AtomicAcqRel }>>(),
        );
        assert_eq!(
            size_of::<SlabGuard<(), { AccessMode::AtomicSeqCst }>>(),
            size_of::<SlabGuard<(), { AccessMode::LocalThread }>>(),
        );
    }

    #[test]
    fn default_is_local_thread() {
        // The default mode is single-threaded; `static_alloc!` builds a
        // `LocalThread` pool that allocates without atomics.
        let mut alloc = static_alloc!(64, 2).unwrap();
        let a = alloc.alloc().unwrap();
        assert_eq!(a.refcnt(), 1);
    }

    #[test]
    fn to_atomic_acqrel_allocates() {
        let local = static_alloc!(64, 4).unwrap(); // LocalThread

        // SAFETY: single-threaded test; sole handle.
        let mut atomic = unsafe { local.to_atomic_acqrel() };

        let mut guards = vec![];
        while let Ok(g) = atomic.alloc() {
            guards.push(g);
        }
        assert_eq!(guards.len(), 4);
        assert!(atomic.is_full());

        let g = guards.pop().unwrap();
        assert_eq!(g.refcnt(), 1);
        let g2 = g.try_clone().unwrap();
        assert_eq!(g.refcnt(), 2);
        drop(g2);
        assert_eq!(g.refcnt(), 1);

        drop(g);
        guards.clear();
        assert!(atomic.is_empty());
    }

    #[test]
    fn to_atomic_seqcst_allocates() {
        let local = static_alloc!(64, 2).unwrap();

        // SAFETY: single-threaded test; sole handle.
        let mut atomic = unsafe { local.to_atomic_seqcst() };

        let a = atomic.alloc();
        let b = atomic.alloc();
        assert!(a.is_ok());
        assert!(b.is_ok());
        assert!(atomic.alloc().is_err()); // both chunks held
    }

    #[test]
    fn switch_mode_round_trip() {
        let local = static_alloc!(64, 2).unwrap();

        // SAFETY: single-threaded test; sole handle at each step.
        let atomic = unsafe { local.to_atomic_acqrel() };
        // SAFETY: single-threaded test; sole handle at each step.
        let mut back = unsafe { atomic.erase_atomic() };

        assert!(back.alloc().is_ok());
    }
}
