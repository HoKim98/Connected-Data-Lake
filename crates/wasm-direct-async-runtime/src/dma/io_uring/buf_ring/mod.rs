pub(super) mod pool;
pub(super) mod ring;

use std::{
    any,
    cell::UnsafeCell,
    collections::{
        HashMap,
        hash_map::{Entry, OccupiedEntry},
    },
    io,
    marker::{PhantomData, PhantomPinned},
    mem, ptr,
    sync::Arc,
};

use io_uring::{Submitter, cqueue};

use crate::{
    buf::{Buf, BufIter, BufIterMut, BufMut, Ring, RingExt},
    dma::io_uring::{
        DMAPoll,
        buf_ring::{
            pool::{DensePool, Pool, PoolEntry, PoolExt, PoolIndex, PoolMut, PoolSeed},
            ring::{BufGroup, BufRing, BufRingIndex},
        },
    },
    ops,
    seed::{MapSeed, PartialSeed, Seed, UniqueSeed},
};

pub(super) trait BufRingItem
where
    Self: Send + Unpin + 'static,
{
    const CAPACITY: u16 = 1024;
}

pub(super) trait BufRingItemStream<T> {
    fn push_back(&mut self, value: Option<io::Result<T>>) -> DMAPoll;
}

impl<T> BufRingItemStream<T> for Option<io::Result<T>> {
    #[inline]
    fn push_back(&mut self, value: Option<io::Result<T>>) -> DMAPoll {
        match &value {
            Some(_) => {
                *self = value;
                DMAPoll::Ready
            }
            None => DMAPoll::Skip,
        }
    }
}

impl<T> BufRingItemStream<T> for ops::TypedStream<T> {
    #[inline]
    fn push_back(&mut self, value: Option<io::Result<T>>) -> DMAPoll {
        match &value {
            Some(Ok(_)) => {
                ops::TypedStream::push_back(self, value);
                DMAPoll::Yield
            }
            Some(Err(_)) | None => {
                ops::TypedStream::push_back(self, value);
                DMAPoll::Ready
            }
        }
    }
}

#[derive(Debug)]
struct BufPoolInner<P> {
    pin: PhantomPinned,
    pool: P,
    ring: BufRing,
    seed: UnsafeCell<PoolSeed>,
}

impl<P> Pool for BufPoolInner<P>
where
    P: Pool,
{
    #[inline]
    fn chunk_size(&self) -> u32 {
        self.pool.chunk_size()
    }

    #[inline]
    unsafe fn get(&self, index: PoolIndex) -> *mut u8 {
        // SAFETY: The caller should take care of the safety.
        unsafe { self.pool.get(index) }
    }

    #[inline]
    fn len(&self) -> u16 {
        self.pool.len()
    }
}

impl<P> PoolMut for BufPoolInner<P>
where
    P: Pool,
{
    #[inline]
    unsafe fn alloc(&self, len: u32) -> PoolEntry {
        // Allocate a buffer
        let index = {
            // SAFETY: The caller should take care of the safety.
            let seed = unsafe { self.seed.as_mut_unchecked() };
            let val = seed.generate();
            debug_assert!(val.into_inner() < self.len(), "Buffers are full");
            val
        };
        // SAFETY: The caller should take care of the safety.
        let ptr = unsafe { self.get(index) };
        PoolEntry { ptr, len, index }
    }

    #[inline]
    unsafe fn free(&self, entry: PoolEntry) {
        // SAFETY: The caller should take care of the safety.
        let seed = unsafe { self.seed.as_mut_unchecked() };
        seed.free(entry.index)
    }
}

impl<P> BufPoolInner<P>
where
    P: Pool,
{
    /// Enqueue the whole buffers into the buffer ring.
    /// It's useful to receive data streams.
    ///
    /// # Safety
    ///
    /// It should be called while initialization.
    ///
    #[inline]
    unsafe fn fill<'a>(&'a mut self)
    where
        P: BufIterMut<'a>,
        <P as BufIter<'a>>::Item: BufMut,
    {
        let Self {
            pin: PhantomPinned,
            pool,
            ring,
            seed,
        } = self;

        // Register the inner buffers
        for buf in pool.iter_mut() {
            // SAFETY: The pool size should be lower than `u16::MAX`
            let bid = unsafe { seed.as_mut_unchecked().try_generate().unwrap_unchecked() };
            // SAFETY: Fill from zero
            let index = unsafe { BufRingIndex::from_pool_index(bid) };

            let entry = PoolEntry {
                ptr: buf.as_mut_ptr(),
                len: buf.len() as _,
                index: bid,
            };

            // SAFETY: Valid buffer pool
            unsafe { ring.insert_unchecked(index, entry) }
        }

        // Regard the buffers as stored.
        // SAFETY: Fresh buffer pool
        unsafe {
            let len = ring.len();
            ring.advance(len)
        }
    }
}

#[derive(Debug)]
struct BufPool<P>(Arc<MapSeed<u16, PoolEntry, BufPoolInner<P>>>);

impl<P> Clone for BufPool<P> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> Pool for BufPool<P>
where
    P: Pool,
{
    #[inline]
    fn chunk_size(&self) -> u32 {
        self.0.chunk_size()
    }

    #[inline]
    unsafe fn get(&self, index: PoolIndex) -> *mut u8 {
        // SAFETY: The caller should take care of the safety.
        unsafe { self.0.get(index) }
    }

    #[inline]
    fn len(&self) -> u16 {
        self.0.len()
    }
}

impl<P> PoolMut for BufPool<P>
where
    P: Pool,
{
    #[inline]
    unsafe fn alloc(&self, len: u32) -> PoolEntry {
        // SAFETY: The caller should take care of the safety.
        unsafe { self.0.alloc(len) }
    }

    #[inline]
    unsafe fn free(&self, entry: PoolEntry) {
        // SAFETY: The caller should take care of the safety.
        unsafe { self.0.free(entry) }
    }
}

impl<P> BufPool<P>
where
    P: Pool,
{
    /// Return the buffer pool's [BufGroup].
    ///
    #[inline]
    fn group(&self) -> BufGroup {
        self.0.ring.group()
    }

    /// Enqueue the used entry to the last.
    ///
    /// # Safety
    ///
    /// - The entry should not be registered yet in the buffer ring.
    ///
    #[inline]
    unsafe fn push_back_unchecked(&self, entry: PoolEntry) {
        // Requeue the entry into the buffer ring.
        // SAFETY: The caller should take care of the safety.
        unsafe {
            let mask = self.mask();
            self.0.ring.push_back(entry, mask);
        }
    }
}

#[derive(Debug)]
pub(super) struct BufReader<P>(BufPool<P>);

impl<P> Clone for BufReader<P> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> BufReader<P>
where
    P: Pool,
{
    /// Convert the pool into a [BufStream].
    /// The stream can poll the chunk into the [ChunkStream] by [BufStream::poll].
    ///
    #[inline]
    pub(super) const fn into_stream<'a, T, S>(self, ret: &'a mut S) -> BufStream<'a, T, S, P>
    where
        T: 'static,
    {
        BufStream {
            item: PhantomData,
            reader: self,
            ret,
        }
    }

    /// Try polling a bytes chunk.
    ///
    /// # Safety
    ///
    /// The entry should contain a buffer.
    ///
    unsafe fn poll_typed<T>(&self, entry: cqueue::Entry) -> io::Result<T> {
        // Handle the result
        let res = entry.result();
        if res < 0 {
            return Err(io::Error::from_raw_os_error(-res));
        }

        // Validate the length
        let count = size_of::<T>();
        debug_assert_eq!(res as usize, count);

        // Reconstruct a buffer entry
        // SAFETY: The caller should take care of the safety.
        let index = unsafe { PoolIndex::from_cq(&entry) };
        let ptr = unsafe { self.0.get(index) };
        let len = res as _;
        let entry = PoolEntry { ptr, len, index };

        // Create a stack memory space
        let mut data = mem::MaybeUninit::<T>::uninit();

        // Read a chunk from the buffer
        // SAFETY: Valid buffer size
        unsafe {
            let src = ptr.cast_const().cast();
            let dst = data.as_mut_ptr() as *mut u8;
            ptr::copy_nonoverlapping(src, dst, count)
        }

        // Release the buffer
        // SAFETY: Valid buffer entry
        unsafe { self.0.push_back_unchecked(entry) };

        // Return the output data
        // SAFETY: Data is copied from the buffer.
        Ok(unsafe { data.assume_init() })
    }

    // /// Try polling a bytes chunk.
    // ///
    // /// # Safety
    // ///
    // /// The entry should contain a buffer.
    // ///
    // unsafe fn poll_bytes(&self, entry: cqueue::Entry) -> io::Result<Chunk> {
    //     // ************************************************
    //     // ****              Guard VTable              ****
    //     // ************************************************

    //     struct GuardVTable {
    //         clone: fn(&atomic::AtomicPtr<()>, *const u8, usize) -> Chunk,
    //         drop: fn(&atomic::AtomicPtr<()>) -> Chunk,
    //     }

    //     struct GuardInner<P>
    //     where
    //         P: Pool,
    //     {
    //         entry: PoolEntry,
    //         pool: BufPool<P>,
    //     }

    //     impl<P> Drop for GuardInner<P>
    //     where
    //         P: Pool,
    //     {
    //         fn drop(&mut self) {
    //             let Self { entry, pool } = self;

    //             // Release the borrowed buffer
    //             // SAFETY: The reference counter of this buffer is `0`.
    //             unsafe { pool.push_back_unchecked(*entry) };
    //         }
    //     }

    //     impl<P> GuardInner<P>
    //     where
    //         P: Pool,
    //     {
    //         fn into_dyn(self) -> Box<GuardVTable> {
    //             let guard = Arc::new(guard);

    //             let drop = |

    //             Box::new(GuardVTable {
    //                 clone: todo!(),
    //                 drop: self.drop,
    //             })
    //         }
    //     }

    //     // ************************************************
    //     // ****              Chunk VTable              ****
    //     // ************************************************

    //     static VTABLE: ChunkVTable = ChunkVTable { clone, drop };

    //     unsafe fn clone(data: &atomic::AtomicPtr<()>, ptr: *const u8, len: usize) -> Chunk {
    //         // SAFETY: The pointer is immutable.
    //         let data = unsafe { *data.as_ptr() };
    //         {
    //             // Consume the refcnt => -1
    //             // SAFETY: The pointer is immutable.
    //             let data: Arc<GuardVTable> = unsafe { Arc::from_raw(data.cast()) };
    //             // Keep the refcnt => 0
    //             let _ = mem::ManuallyDrop::new(data.clone());
    //             // Increase the refcnt => 1
    //             let _ = mem::ManuallyDrop::new(data);
    //         }
    //         Chunk {
    //             data: atomic::AtomicPtr::new(data),
    //             ptr,
    //             len,
    //             vtable: &VTABLE,
    //         }
    //     }

    //     unsafe fn drop(data: &mut atomic::AtomicPtr<()>, _: *const u8, _: usize) {
    //         // SAFETY: The pointer is immutable.
    //         let _: Arc<GuardVTable> = unsafe {
    //             // Consume the refcnt => -1
    //             Arc::from_raw((*data.as_ptr()).cast())
    //         };
    //     }

    //     // ************************************************
    //     // ****             VTable Builder             ****
    //     // ************************************************

    //     // Handle the result
    //     let res = entry.result();
    //     if res < 0 {
    //         return Err(io::Error::from_raw_os_error(-res));
    //     }

    //     // Reconstruct a buffer entry
    //     // SAFETY: The caller should take care of the safety.
    //     let index = unsafe { PoolIndex::from_cq(&entry) };
    //     let ptr = unsafe { self.0.get(index) };
    //     let len = res as _;
    //     let entry = PoolEntry { ptr, len, index };

    //     // Protect the buffer entry
    //     // SAFETY: We do not touch the inner data.
    //     let guard = GuardInner {
    //         entry,
    //         pool: self.0.clone(),
    //     };

    //     // Store in the heap
    //     let data = {
    //         let vt = guard.into_dyn();
    //         let ptr = Arc::as_ptr(&vt).cast_mut().cast();
    //         let _ = mem::ManuallyDrop::new(vt); // Keep the refcnt (=1)
    //         ptr
    //     };

    //     // Convert the buffer into a chunk
    //     Ok(Chunk {
    //         data: atomic::AtomicPtr::new(data),
    //         ptr: ptr.cast_const(),
    //         len: len as _,
    //         vtable: &VTABLE,
    //     })
    // }
}

#[derive(Debug)]
pub(super) struct BufWriter<P>(BufPool<P>);

impl<P> BufWriter<P>
where
    P: Pool,
{
    /// Store the data into a buffer.
    ///
    /// # Safety
    ///
    /// - The buffer's length should be in `(0, u32::MAX)`.
    /// - The buffer pool should not be full.
    /// - The buffer should be freed.
    ///
    #[inline]
    pub(super) unsafe fn push_back(&self, data: &[u8]) -> PoolEntry {
        // Validate the data: (0, chunk_size]
        let count = data.len();
        debug_assert!(count <= self.0.chunk_size() as usize);
        let len = count as _;

        // Allocate a new buffer
        // SAFETY: The caller should take care of the buffer pool size.
        let entry = unsafe { self.0.alloc(len) };

        // Store the data
        // SAFETY: Valid buffer size
        unsafe {
            let src = data.as_ptr();
            let dst = entry.ptr;
            ptr::copy_nonoverlapping(src, dst, count)
        }
        entry
    }
}

#[derive(Debug)]
pub(super) struct BufStream<'a, T, S = ops::TypedStream<T>, P = DensePool>
where
    T: 'static,
{
    item: PhantomData<T>,
    reader: BufReader<P>,
    ret: &'a mut S,
}

impl<T, S> BufStream<'_, T, S>
where
    T: 'static,
{
    /// Return the buffer pool's [BufGroup].
    ///
    #[inline]
    pub(super) fn group(&self) -> BufGroup {
        self.reader.0.group()
    }

    /// Try polling a chunk into the chunk stream.
    ///
    pub(super) unsafe fn poll_typed(&mut self, entry: cqueue::Entry) -> DMAPoll
    where
        S: BufRingItemStream<T>,
    {
        // Handle the result
        let ret = entry.result();
        match ret {
            // ENOBUFS
            -105 => {
                debug_assert_eq!(::libc::ENOBUFS, 105);
                DMAPoll::Skip
            }
            // EPIPE
            -32 => {
                debug_assert_eq!(::libc::EPIPE, 32);
                self.ret.push_back(None)
            }
            ..0 => {
                let error = io::Error::from_raw_os_error(-ret);
                let result = Err(error);
                self.ret.push_back(Some(result))
            }
            0 => self.ret.push_back(None),
            1.. => {
                // SAFETY: The caller should take care of the safety.
                let result = unsafe { self.reader.poll_typed(entry) };
                self.ret.push_back(Some(result))
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    ring: self::ring::State,
    readers: HashMap<any::TypeId, BufReader<DensePool>>,
    writers: HashMap<any::TypeId, BufWriter<DensePool>>,
}

impl State {
    /// Get or create a new static buffer reader.
    ///
    #[inline]
    pub(super) fn get_or_insert_reader<T>(
        &mut self,
        submitter: &Submitter,
    ) -> io::Result<OccupiedEntry<'_, any::TypeId, BufReader<DensePool>>>
    where
        T: BufRingItem,
    {
        let Self { ring, readers, .. } = self;

        let key = any::TypeId::of::<T>();
        match readers.entry(key) {
            Entry::Occupied(entry) => Ok(entry),
            Entry::Vacant(entry) => {
                // Create a new buffer pool
                let len = T::CAPACITY;
                let builder = BufPoolBuilder {
                    state: ring,
                    submitter,
                };
                let pool = builder.build_reader_with_capacity::<T>(len)?;

                // Store the buffer pool
                Ok(entry.insert_entry(pool))
            }
        }
    }

    /// Get or create a new static buffer writer.
    ///
    #[inline]
    pub(super) fn get_or_insert_writer<T>(
        &mut self,
        submitter: &Submitter,
    ) -> io::Result<OccupiedEntry<'_, any::TypeId, BufWriter<DensePool>>>
    where
        T: BufRingItem,
    {
        let Self { ring, writers, .. } = self;

        let key = any::TypeId::of::<T>();
        match writers.entry(key) {
            Entry::Occupied(entry) => Ok(entry),
            Entry::Vacant(entry) => {
                // Create a new buffer pool
                let len = T::CAPACITY;
                let builder = BufPoolBuilder {
                    state: ring,
                    submitter,
                };
                let pool = builder.build_writer_with_capacity::<T>(len)?;

                // Store the buffer pool
                Ok(entry.insert_entry(pool))
            }
        }
    }
}

#[must_use]
pub(super) struct BufPoolBuilder<'a> {
    state: &'a mut self::ring::State,
    submitter: &'a Submitter<'a>,
}

impl<'a> BufPoolBuilder<'a> {
    pub(super) const fn new(state: &'a mut State, submitter: &'a Submitter<'a>) -> Self {
        Self {
            state: &mut state.ring,
            submitter,
        }
    }

    /// Create a new [BufRing] with given buffer pool.
    ///
    fn build<P>(self, pool: P, fill: bool) -> io::Result<BufPool<P>>
    where
        P: Pool,
        for<'p> P: BufIterMut<'p>,
        for<'p> <P as BufIter<'p>>::Item: BufMut,
    {
        // Unpack the arguments
        let Self { state, submitter } = self;

        // Create a new buffer pool
        let capacity = pool.len();
        let ring = BufRing::new(state, submitter, capacity)?;

        // Create a new buffer pool instance
        let mut pool = BufPoolInner {
            pin: PhantomPinned,
            pool,
            ring,
            seed: Default::default(),
        };

        // Enqueue the buffers into the ring
        if fill {
            // SAFETY: This pool is never used yet.
            unsafe { pool.fill() }
        }
        Ok(BufPool(Arc::new(MapSeed::new(pool))))
    }

    /// Create a new [BufRing] with given `chunk_size` and `length`.
    ///
    #[inline]
    fn with_capacity(
        self,
        chunk_size: u32,
        len: u16,
        fill: bool,
    ) -> io::Result<BufPool<DensePool>> {
        let pool = DensePool::new(chunk_size, len);
        self.build(pool, fill)
    }

    /// Create a new [BufReader] with given `length`.
    ///
    #[inline]
    pub(super) fn build_reader_with_capacity<T>(
        self,
        len: u16,
    ) -> io::Result<BufReader<DensePool>> {
        let chunk_size = size_of::<T>() as _;
        let fill = true;
        self.with_capacity(chunk_size, len, fill).map(BufReader)
    }

    /// Create a new [BufWriter] with given `length`.
    ///
    #[inline]
    fn build_writer_with_capacity<T>(self, len: u16) -> io::Result<BufWriter<DensePool>> {
        let chunk_size = size_of::<T>() as _;
        let fill = false;
        self.with_capacity(chunk_size, len, fill).map(BufWriter)
    }
}
