extern crate alloc;

use alloc::boxed::Box;
use core::{
    alloc::AllocError, any::Any, cell::UnsafeCell, fmt, future::poll_fn, mem,
    ptr, slice, task::Poll,
};

use crate::{
    alloc::{
        RawSlabAlloc, SlabAlloc, SlabDMABuf, SlabGuard,
        get_capacity_for_slab_alloc,
    },
    atomic::AccessMode,
    buf::{Buf, BufDyn, BufMut},
    error::{Error, bail},
    future::yield_now,
    primitive::{Primitive, U64Primitive},
};

/// ePipe buffer pools live in (potentially CXL-shared) memory addressed by more
/// than one process, so their slab counters use the acquire/release atomic
/// discipline. This is the ePipe "CXL dependency" area that opts into atomics;
/// everything else defaults to [`AccessMode::LocalThread`].
/// The default access discipline for `ePipe` buffer pools: acquire/release
/// atomics, so a pool published into shared memory can be driven from more than
/// one address space.
const DEFAULT_MODE: AccessMode = AccessMode::AtomicAcqRel;

/// Splits a shared `region` into the in-region [`RawSlabAlloc`] header and the
/// pool bytes, sizing the pool to a **power-of-two** chunk count (as
/// [`RawSlabAlloc::from_raw`] requires) that fits and is at least `queue_size`.
///
/// The header is placed at offset zero of an aligned `region`; the pool region
/// (metadata + data) follows it. The pool slice length is trimmed so that
/// `RawSlabAlloc::from_raw` derives exactly the chosen chunk count. The
/// creator records the resulting pool-base offset in the header, making the
/// physical layout independent of every process's virtual address.
fn region_parts(
    region: *mut mem::MaybeUninit<u8>,
    region_len: usize,
) -> Result<(*mut UnsafeCell<RawSlabAlloc>, *mut [mem::MaybeUninit<u8>]), Error>
{
    let raw_align = mem::align_of::<RawSlabAlloc>();
    let raw_size = mem::size_of::<RawSlabAlloc>();
    let addr = region.expose_provenance();
    if addr % raw_align != 0 {
        bail!(
            InvalidInput,
            "shared region is not aligned for its pool header"
        )
    }
    if raw_size >= region_len {
        bail!(InvalidInput, "shared region too small for the pool header")
    }

    let raw = cfg_select! {
        target_abi = "polyasm" => unsafe {
            // SAFETY: `region` is aligned for the header, checked above, and
            // PolyASM stores wide values in its little-endian container order.
            ::core::polyasm::little_endian_pointer_mut::<
                mem::MaybeUninit<u8>,
                UnsafeCell<RawSlabAlloc>,
            >(region)
        },
        _ => region.cast::<UnsafeCell<RawSlabAlloc>>(),
    };

    // SAFETY: `raw_size < region_len`, checked above.
    let pool = unsafe {
        let ptr = region.byte_add(raw_size);
        slice::from_raw_parts_mut(ptr, region_len - raw_size)
    };
    Ok((raw, ptr::from_mut(pool)))
}

fn split_region(
    region: *mut mem::MaybeUninit<u8>,
    region_len: usize,
    chunk_size: usize,
    queue_size: usize,
) -> Result<(*mut UnsafeCell<RawSlabAlloc>, *mut [mem::MaybeUninit<u8>]), Error>
{
    if !chunk_size.is_power_of_two() || chunk_size == 0 {
        bail!(InvalidInput, "chunk size must be a non-zero power of two")
    }

    let (raw, full_pool) = region_parts(region, region_len)?;
    let pool_addr = full_pool.as_mut_ptr().expose_provenance();
    let avail = full_pool.len();

    // `RawSlabAlloc::from_raw` aligns the data base up by `max(metadata,
    // chunk)` and divides the rest into `metadata + chunk`-sized blocks,
    // requiring the resulting count to be a power of two. Reproduce that
    // arithmetic so the trimmed slice yields exactly the chunk count we
    // choose.
    let block = match get_capacity_for_slab_alloc(chunk_size, 1) {
        Some(block) => block, // size_of::<Metadata>() + chunk_size
        None => bail!(InvalidInput, "too large chunk size"),
    };
    let align = Ord::max(block - chunk_size, chunk_size); // max(metadata, chunk)
    let skip = pool_addr.next_multiple_of(align) - pool_addr;

    let usable = avail.saturating_sub(skip);
    let max_chunks = usable / block;
    if max_chunks == 0 {
        bail!(InvalidData, "shared region too small for any chunk")
    }
    // Largest power of two that fits.
    let chunks = 1usize << (usize::BITS - 1 - max_chunks.leading_zeros());
    if chunks < queue_size {
        bail!(InvalidInput, "shared region too small for the pool")
    }
    let pool_len = skip + chunks * block;

    // SAFETY: `pool_len <= avail`, established by the arithmetic above.
    let pool = unsafe {
        let ptr = full_pool.as_mut_ptr();
        slice::from_raw_parts_mut(ptr, pool_len)
    };
    Ok((raw, ptr::from_mut(pool)))
}

/// An immutable `ePipe` buffer entry.
pub struct EPipeBuf<const MODE: AccessMode = DEFAULT_MODE> {
    guard: SlabGuard<Box<dyn Any>, MODE>,
    len: usize,
}

impl<const MODE: AccessMode> fmt::Debug for EPipeBuf<MODE> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EPipeBuf")
            .field("ptr", &self.as_ptr())
            .field("len", &self.len())
            .field("cap", &self.capacity())
            .finish()
    }
}

impl<const MODE: AccessMode> Buf for EPipeBuf<MODE> {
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

impl<const MODE: AccessMode> EPipeBuf<MODE> {
    #[inline]
    const fn from_raw(
        guard: SlabGuard<Box<dyn Any>, MODE>,
        len: usize,
    ) -> Self {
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
    pub async fn to_mut(mut self) -> EPipeBufMut<MODE> {
        // allocate
        let mut guard = loop {
            // A replica can be released while allocation yields. Reuse the
            // original chunk once this is its last reference.
            if self.guard.refcnt() == 1 {
                return EPipeBufMut(self);
            }
            match self.guard.with_mut(|alloc| alloc.alloc()) {
                Ok(buf) => break buf,
                Err(_) => yield_now().await,
            }
        };

        // copy
        let src = self.as_slice();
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
pub struct EPipeBufMut<const MODE: AccessMode = DEFAULT_MODE>(EPipeBuf<MODE>);

impl<const MODE: AccessMode> fmt::Debug for EPipeBufMut<MODE> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EPipeBufMut")
            .field("ptr", &self.as_ptr())
            .field("len", &self.len())
            .field("cap", &self.capacity())
            .finish()
    }
}

impl<const MODE: AccessMode> Buf for EPipeBufMut<MODE> {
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

impl<const MODE: AccessMode> BufMut for EPipeBufMut<MODE> {}

impl<const MODE: AccessMode> BufDyn for EPipeBufMut<MODE> {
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

impl<const MODE: AccessMode> EPipeBufMut<MODE> {
    #[inline]
    fn new(guard: SlabGuard<Box<dyn Any>, MODE>) -> Self {
        let len = 0;
        Self(EPipeBuf::from_raw(guard, len))
    }

    /// Freezes the buffer to make it unmodifiable.
    #[inline]
    pub fn freeze(self) -> EPipeBuf<MODE> {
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
pub struct EPipeBufQueue<const MODE: AccessMode = DEFAULT_MODE>(
    SlabAlloc<Box<dyn Any>, MODE>,
);

impl<const MODE: AccessMode> fmt::Debug for EPipeBufQueue<MODE> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<const MODE: AccessMode> EPipeBufQueue<MODE> {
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
            }
            _ => {
                {
                    // validate the layout
                    let size = capacity;
                    let align = chunk_size;
                    let layout =
                        ::core::alloc::Layout::from_size_align(size, align)?;

                    crate::buf::DMABuf::new_heap(layout).into_dyn()
                }
            }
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
        let pool: Box<dyn Any> = Box::new(());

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
    #[inline]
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
    pub async fn alloc(&mut self) -> EPipeBufMut<MODE> {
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

    /// Returns the byte capacity of each buffer in this queue.
    #[inline]
    pub fn chunk_size(&self) -> usize {
        self.0.chunk_size()
    }

    /// Accesses an existing allocated buffer while maintaining the reference
    /// count.
    ///
    /// # Safety
    ///
    /// The corresponding buffer must be alive.
    #[inline]
    pub unsafe fn get_raw(
        &self,
        index: u64,
        len: u64,
    ) -> Option<EPipeBuf<MODE>> {
        let guard = unsafe { self.0.get_raw(index)? };
        let len = guard.len().min(len.to_usize_or_max());
        Some(EPipeBuf::from_raw(guard, len))
    }

    /// Creates a new [`SlabDMABuf`] with inner data space.
    #[inline]
    pub fn to_dma_buf(&self) -> SlabDMABuf<Box<dyn Any>, MODE> {
        self.0.to_dma_buf()
    }

    /// Allocates a memory without waiting.
    #[inline]
    pub fn try_alloc(&mut self) -> Result<EPipeBufMut<MODE>, AllocError> {
        let guard = self.0.alloc()?;
        Ok(EPipeBufMut::new(guard))
    }
}

impl<const MODE: AccessMode> EPipeBufQueue<MODE> {
    /// Builds a shared `ePipe` buffer pool **over a caller-provided region**,
    /// placing the [`RawSlabAlloc`] header (the shared `filled`/`tail` cursors)
    /// and the refcount metadata *inside that region*, then formatting the pool
    /// as empty.
    ///
    /// This is the producer side of a cross-process zero-copy handoff: the
    /// `region` is a piece of shared memory (e.g. a CXL `/dev/dax` mapping)
    /// that another process [`attach`](Self::attach)es to. Because the header
    /// and metadata live in the region itself, both processes observe the same
    /// allocation state, and the chunk data lives in the shared pages, buffers
    /// are exchanged by *index*, never copied.
    ///
    /// Each process derives the pool's data `base` from its own mapping. The
    /// creator's absolute address is never required by
    /// [`attach`](Self::attach).
    ///
    /// # Safety
    ///
    /// `region` must point to `region_len` bytes of memory that lives at least
    /// as long as the returned queue (and any [`EPipeBuf`] derived from it), is
    /// not aliased by another live pool. Cross-process mappings may use
    /// different virtual addresses. The region is treated as untrusted/shared
    /// per [`RawSlabAlloc`]'s contract.
    pub unsafe fn create_in(
        region: *mut mem::MaybeUninit<u8>,
        region_len: usize,
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<Self, Error> {
        let (raw, pool_region) =
            split_region(region, region_len, chunk_size, queue_size)?;

        // Compute a fresh header over the pool region and publish it into the
        // shared region, then attach to it and format the pool as empty.
        let mut header = RawSlabAlloc::from_raw(pool_region, chunk_size)?;
        let pool_start = pool_region.as_mut_ptr().expose_provenance().to_u64();
        // The on-medium header stores an in-pool byte offset, never the
        // creator's process-local VA.
        header.map_base(|base| match base.checked_sub(pool_start) {
            Some(offset) => Ok(offset),
            None => bail!(InvalidData, "shared slab base precedes its pool"),
        })?;
        // SAFETY: `raw` points at `RawSlabAlloc`-sized, suitably aligned bytes
        // at the start of `region` (checked by `split_region`).
        let raw = unsafe {
            raw.write(UnsafeCell::new(header));
            raw.as_ref_unchecked()
        };

        let pool: Box<dyn Any> = Box::new(());
        // SAFETY: `raw` is valid and lives as long as `region`.
        let mut pool = unsafe {
            SlabAlloc::from_raw_rebased(
                pool,
                raw,
                pool_region,
                chunk_size,
                queue_size,
            )?
        };
        pool.clear_metadata();

        Ok(Self(pool))
    }

    /// Attaches to a shared `ePipe` buffer pool published by
    /// [`create_in`](Self::create_in) **without reformatting it**, the existing
    /// [`RawSlabAlloc`] header and refcount metadata in `region` are reused
    /// as-is, so allocation state is shared with the creating process.
    ///
    /// `chunk_size`/`queue_size` must match the values passed to `create_in`;
    /// they are used only to validate the region layout, not to re-derive the
    /// header (which is read from the region).
    ///
    /// # Safety
    ///
    /// Same contract as [`create_in`](Self::create_in). In addition, `region`
    /// must contain a header published by `create_in` (the caller is
    /// responsible for synchronizing with the creator, e.g. via a separate
    /// ready flag). The shared base offset, chunk size, chunk count, and full
    /// local extent are validated before any pool pointer is constructed.
    pub unsafe fn attach(
        region: *mut mem::MaybeUninit<u8>,
        region_len: usize,
        chunk_size: usize,
        queue_size: usize,
    ) -> Result<Self, Error> {
        let (raw, pool_region) = region_parts(region, region_len)?;

        // SAFETY: `raw` points at a `RawSlabAlloc` published by `create_in`.
        let raw = unsafe { raw.as_ref_unchecked() };

        let pool: Box<dyn Any> = Box::new(());
        // SAFETY: `raw` is valid and lives as long as `region`; no reformat.
        // `from_raw_rebased` derives pointers from this local `pool_region` and
        // accepts the shared header only when its immutable geometry agrees.
        let pool = unsafe {
            SlabAlloc::from_raw_rebased(
                pool,
                raw,
                pool_region,
                chunk_size,
                queue_size,
            )?
        };

        Ok(Self(pool))
    }
}

#[cfg(all(
    feature = "std",
    feature = "sys",
    not(miri),
    target_os = "linux",
    test
))]
mod shared_mapping_tests {
    extern crate std;

    use core::ffi::c_void;
    use std::os::fd::AsRawFd;

    use crate::consts;

    use super::*;

    type SharedQueue = EPipeBufQueue<{ AccessMode::AtomicAcqRel }>;

    struct Mapping {
        ptr: *mut mem::MaybeUninit<u8>,
        len: usize,
    }

    impl Mapping {
        fn shared_at(fd: std::os::fd::RawFd, len: usize, addr: usize) -> Self {
            // SAFETY: MAP_FIXED_NOREPLACE either creates exactly the requested
            // mapping or fails without replacing an existing mapping.
            let ptr = unsafe {
                ::libc::mmap(
                    ptr::with_exposed_provenance_mut::<c_void>(addr),
                    len,
                    consts::PROT_READ | consts::PROT_WRITE,
                    consts::MAP_SHARED | consts::MAP_FIXED_NOREPLACE,
                    fd,
                    0,
                )
            };
            assert_ne!(ptr, consts::MAP_FAILED);
            assert_eq!(ptr.addr(), addr);
            Self {
                ptr: ptr.cast(),
                len,
            }
        }
    }

    impl Drop for Mapping {
        #[inline]
        fn drop(&mut self) {
            // SAFETY: `ptr..ptr+len` is the live mapping owned by this holder.
            let result =
                unsafe { ::libc::munmap(self.ptr.cast::<c_void>(), self.len) };
            assert_eq!(result, 0);
        }
    }

    #[test]
    fn attach_rebases_same_backing_at_a_different_virtual_address() {
        const CREATOR_ADDR: usize = 0x0000_5200_0000_0000;
        const ATTACHER_ADDR: usize = 0x0000_5300_0000_0000;
        const REGION_LEN: usize = 1 << 20;
        const CHUNK_SIZE: usize = 4096;
        const MIN_CHUNKS: usize = 8;
        const PAYLOAD: &[u8] = b"position-independent ePipe handoff";

        let file = ::tempfile::tempfile().unwrap();
        file.set_len(REGION_LEN.to_u64()).unwrap();
        let creator_map =
            Mapping::shared_at(file.as_raw_fd(), REGION_LEN, CREATOR_ADDR);
        let attacher_map =
            Mapping::shared_at(file.as_raw_fd(), REGION_LEN, ATTACHER_ADDR);
        assert_ne!(creator_map.ptr, attacher_map.ptr);

        // SAFETY: both mappings cover the same live file region. Creation is
        // complete before attach, and the queues are dropped before mappings.
        let mut creator = unsafe {
            SharedQueue::create_in(
                creator_map.ptr,
                REGION_LEN,
                CHUNK_SIZE,
                MIN_CHUNKS,
            )
        }
        .unwrap();
        let attacher = unsafe {
            SharedQueue::attach(
                attacher_map.ptr,
                REGION_LEN,
                CHUNK_SIZE,
                MIN_CHUNKS,
            )
        }
        .unwrap();

        let mut sent = creator.try_alloc().unwrap();
        sent.extend_from_slice(PAYLOAD).unwrap();
        let expected_index = sent.index();
        let len = sent.len().to_u64();
        let index = sent.freeze().leak();
        assert_eq!(index, expected_index);

        // SAFETY: `leak` transferred the one live reference identified by
        // `index`; the attached view uses the same shared refcount metadata.
        let received = unsafe { attacher.get_raw(index, len) }.unwrap();
        assert_eq!(received.as_slice(), PAYLOAD);

        // Cloning increments the shared count. Dropping both attached guards
        // releases the leaked producer reference exactly once.
        let clone = received.try_clone().unwrap();
        drop(received);
        assert_eq!(clone.as_slice(), PAYLOAD);
        drop(clone);
        assert!(unsafe { attacher.get_raw(index, len) }.is_none());
    }

    #[test]
    fn attach_preserves_offsets_across_different_chunk_residues() {
        const CREATOR_ADDR: usize = 0x0000_5400_0000_0000;
        const ATTACHER_ADDR: usize = 0x0000_5500_0020_0000;
        const REGION_LEN: usize = 16 * 1024 * 1024;
        const CHUNK_SIZE: usize = 4 * 1024 * 1024;
        const MIN_CHUNKS: usize = 1;

        assert_eq!(CREATOR_ADDR % CHUNK_SIZE, 0);
        assert_ne!(ATTACHER_ADDR % CHUNK_SIZE, 0);
        let file = ::tempfile::tempfile().unwrap();
        file.set_len(REGION_LEN.to_u64()).unwrap();
        let creator_map =
            Mapping::shared_at(file.as_raw_fd(), REGION_LEN, CREATOR_ADDR);
        let attacher_map =
            Mapping::shared_at(file.as_raw_fd(), REGION_LEN, ATTACHER_ADDR);

        // SAFETY: both mappings are live and cover the same file region. The
        // second VA has a different residue modulo the chunk stride while
        // retaining the alignment required by the shared atomic metadata.
        let mut creator = unsafe {
            SharedQueue::create_in(
                creator_map.ptr,
                REGION_LEN,
                CHUNK_SIZE,
                MIN_CHUNKS,
            )
        }
        .unwrap();
        let attacher = unsafe {
            SharedQueue::attach(
                attacher_map.ptr,
                REGION_LEN,
                CHUNK_SIZE,
                MIN_CHUNKS,
            )
        }.unwrap();
        let mut sent = creator.try_alloc().unwrap();
        sent.extend_from_slice(b"relocated shared chunk").unwrap();
        let length = sent.len().to_u64();
        let creator_offset = sent.as_ptr().addr() - creator_map.ptr.addr();
        let index = sent.freeze().leak();
        // SAFETY: the single live reference moves to the attached mapping.
        let received = unsafe { attacher.get_raw(index, length) }.unwrap();
        assert_eq!(received.as_slice(), b"relocated shared chunk");
        assert_eq!(received.as_ptr().addr() - attacher_map.ptr.addr(), creator_offset);
        drop(received);
        assert!(unsafe { creator.get_raw(index, length) }.is_none());
    }
}
