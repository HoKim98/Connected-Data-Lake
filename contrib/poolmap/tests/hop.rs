#![feature(allocator_api)]
#![feature(const_trait_impl)]
#![feature(unsafe_cell_access)]

use std::{
    alloc::{Allocator, Global},
    borrow::Borrow,
    cell::UnsafeCell,
    collections::{BTreeMap, HashMap},
    fmt,
    hash::{BuildHasher, Hash, RandomState},
    marker::PhantomData,
    mem, slice,
    sync::atomic::{AtomicUsize, Ordering},
};

use criterion::{Criterion, criterion_group, criterion_main};
use wasm_direct_core::{
    buf::{Buf, BufHeap, BufMut, PagedBytesMut},
    page::PAGE_SIZE,
    primitive::ShortPrimitive,
};

type Neighborhood = u64;
type HasherState = RandomState;

const BENCHMARK_BATCH_SIZE: usize = 1000000;

const MAX_LOAD_FACTOR: f32 = 0.9;
const NEIGHBORHOOD_SIZE: usize = 64;

struct Partition<T> {
    capacity: usize,
    len: usize,
    marker: PhantomData<T>,
    offset: usize,
}

impl<T> Copy for Partition<T> {}

impl<T> Clone for Partition<T> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            capacity: self.capacity,
            len: self.len,
            marker: PhantomData,
            offset: self.offset,
        }
    }
}

impl<T> fmt::Debug for Partition<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Partition")
            .field("capacity", &self.capacity)
            .field("len", &self.len)
            .field("offset", &self.offset)
            .finish()
    }
}

impl<T> Partition<T> {
    const UNIT: usize = size_of::<T>();

    #[inline]
    fn with_capacity(capacity: usize, offset: usize) -> Self {
        {
            debug_assert_eq!(PAGE_SIZE % Self::UNIT, 0);
            debug_assert_eq!(Self::UNIT % PAGE_SIZE, Self::UNIT);
        }

        Self {
            capacity,
            len: capacity / Self::UNIT,
            marker: PhantomData,
            offset,
        }
    }
}

pub struct MemoryBlockDevice<A = Global>
where
    A: Allocator,
{
    data: UnsafeCell<PagedBytesMut<A>>,
}

impl<A> MemoryBlockDevice<A>
where
    A: Allocator + Copy,
{
    #[inline]
    fn allocator(&self) -> &A {
        // SAFETY: Immutable value: allocator
        let data = unsafe { self.data.as_ref_unchecked() };
        data.allocator()
    }
}

impl<A> MemoryBlockDevice<A>
where
    A: Allocator,
{
    #[inline]
    fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        debug_assert_eq!(capacity % PAGE_SIZE, 0);
        debug_assert_eq!(PAGE_SIZE % capacity, PAGE_SIZE);
        Self {
            data: UnsafeCell::new(PagedBytesMut::new_in(capacity, alloc)),
        }
    }

    #[inline]
    const fn as_mut_ptr(&self) -> *mut u8 {
        // SAFETY: Immutable value: as_mut_ptr
        let data = unsafe { self.data.as_mut_unchecked() };
        BufMut::as_mut_ptr(data)
    }

    #[inline]
    const fn as_ptr(&self) -> *const u8 {
        // SAFETY: Immutable value: as_ptr
        let data = unsafe { self.data.as_ref_unchecked() };
        Buf::as_ptr(data)
    }

    const fn capacity(&self) -> usize {
        // SAFETY: Immutable value: len
        let data = unsafe { self.data.as_ref_unchecked() };
        Buf::len(data)
    }

    /// # Safety
    ///
    /// The partition should be aligned.
    #[inline]
    const unsafe fn partition<T>(
        &self,
        partition: Partition<T>,
    ) -> &[mem::MaybeUninit<T>] {
        // SAFETY: Valid partition
        let data = unsafe { self.as_ptr().byte_add(partition.offset).cast() };
        let len = partition.len;
        // SAFETY: Aligned partition
        unsafe { slice::from_raw_parts(data, len) }
    }

    /// # Safety
    ///
    /// The partition should be aligned.
    #[inline]
    const unsafe fn partition_mut<T>(
        &self,
        partition: Partition<T>,
    ) -> &mut [mem::MaybeUninit<T>] {
        // SAFETY: Valid partition
        let data =
            unsafe { self.as_mut_ptr().byte_add(partition.offset).cast() };
        let len = partition.len;
        // SAFETY: Aligned partition
        unsafe { slice::from_raw_parts_mut(data, len) }
    }

    /// # Safety
    ///
    /// The partition should be aligned and initialized.
    #[inline]
    const unsafe fn partition_unchecked<T>(
        &self,
        partition: Partition<T>,
    ) -> &[T] {
        // SAFETY: Valid partition
        let data = unsafe { self.as_ptr().byte_add(partition.offset).cast() };
        let len = partition.len;
        // SAFETY: Aligned partition
        unsafe { slice::from_raw_parts(data, len) }
    }

    /// # Safety
    ///
    /// The partition should be aligned and initialized.
    #[inline]
    const unsafe fn partition_unchecked_mut<T>(
        &self,
        partition: Partition<T>,
    ) -> &mut [T] {
        // SAFETY: Valid partition
        let data =
            unsafe { self.as_mut_ptr().byte_add(partition.offset).cast() };
        let len = partition.len;
        // SAFETY: Aligned partition
        unsafe { slice::from_raw_parts_mut(data, len) }
    }
}

#[derive(Copy, Clone, Default)]
struct HashEntry {
    hop_info: Neighborhood,
    is_occupied: bool,
}

impl HashEntry {
    #[inline]
    const fn is_empty(&self) -> bool {
        !self.is_occupied
    }
}

#[derive(Copy, Clone)]
struct Entry<K, V> {
    key: K,
    value: V,
}

struct HopscotchPartitions<K, V> {
    hash: Partition<HashEntry>,
    data: Partition<Entry<K, V>>,
}

impl<K, V> fmt::Debug for HopscotchPartitions<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopscotchPartitions")
            .field("hash", &self.hash)
            .field("data", &self.data)
            .finish()
    }
}

impl<K, V> HopscotchPartitions<K, V> {
    #[inline]
    fn with_capacity(capacity: usize) -> Self {
        // Calculate the chunk size
        let unit_hash = size_of::<HashEntry>();
        let unit_data = size_of::<Entry<K, V>>();
        let unit_total = unit_hash + unit_data;
        let chunk_size = capacity / unit_total;
        if chunk_size == 0 {
            panic!("Too small capacity");
        }

        // Calculate the capacity per partition
        let hash = {
            let capacity = unit_hash * chunk_size;
            let offset = 0;
            Partition::with_capacity(capacity, offset)
        };
        let data = {
            let capacity = unit_data * chunk_size;
            let offset = hash.capacity;
            Partition::with_capacity(capacity, offset)
        };
        Self { hash, data }
    }
}

pub struct HopscotchHashMap<K, V, S = RandomState, A = Global>
where
    A: Allocator,
{
    capacity: usize,
    bdev: MemoryBlockDevice<A>,
    hasher: S,
    len: usize,
    partitions: HopscotchPartitions<K, V>,
}

impl<K, V> HopscotchHashMap<K, V> {
    #[inline]
    pub fn new() -> Self {
        Self::with_capacity(NEIGHBORHOOD_SIZE * 2)
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        let alloc = Default::default();
        let hasher = Default::default();
        Self::with_capacity_and_hasher_in(capacity, alloc, hasher)
    }
}

impl<K, V, S, A> HopscotchHashMap<K, V, S, A>
where
    A: Allocator,
{
    #[inline]
    pub fn with_bdev_and_hasher(bdev: MemoryBlockDevice<A>, hasher: S) -> Self {
        // Split into partitions
        let bdev_capacity = bdev.capacity();
        let partitions = HopscotchPartitions::with_capacity(bdev_capacity);

        // Fill the hash partition with zero
        // SAFETY: Valid partition
        let partition =
            unsafe { bdev.partition_unchecked_mut(partitions.hash) };
        partition.fill(Default::default());

        // The capacity should be a power of 2 for masking
        let min_capacity = partitions.hash.len;
        let capacity = ((min_capacity >> 1) + 1).next_power_of_two();

        HopscotchHashMap {
            capacity,
            bdev,
            hasher,
            len: 0,
            partitions,
        }
    }

    #[inline]
    pub fn with_capacity_and_hasher_in(
        capacity: usize,
        alloc: A,
        hasher: S,
    ) -> Self {
        let capacity = capacity.next_power_of_two().max(2 * NEIGHBORHOOD_SIZE);

        // Calculate the capacity
        let unit_hash = size_of::<HashEntry>();
        let unit_data = size_of::<Entry<K, V>>();
        let unit_total = unit_hash + unit_data;
        let num_partitions = 2;
        let bdev_capacity = capacity * unit_total;
        let bdev_capacity_paged =
            bdev_capacity.next_multiple_of(num_partitions * PAGE_SIZE);

        // Create a new linear memory
        let bdev =
            MemoryBlockDevice::with_capacity_in(bdev_capacity_paged, alloc);
        Self::with_bdev_and_hasher(bdev, hasher)
    }

    #[inline]
    const fn capacity(&self) -> usize {
        self.capacity
    }

    /// # Safety
    ///
    /// The entry should be set ahead.
    #[inline]
    const unsafe fn entry(&self, index: usize) -> &Entry<K, V> {
        let entry = self.entry_uninit(index);
        // SAFETY: Set ahead
        unsafe { entry.assume_init_ref() }
    }

    /// # Safety
    ///
    /// The entry should be set ahead.
    #[inline]
    const unsafe fn entry_mut(&mut self, index: usize) -> &mut Entry<K, V> {
        let entry = self.entry_uninit_mut(index);
        // SAFETY: Set ahead
        unsafe { entry.assume_init_mut() }
    }

    #[inline]
    const fn entry_slice(&self) -> &[mem::MaybeUninit<Entry<K, V>>] {
        // SAFETY: Valid partition
        unsafe { self.bdev.partition(self.partitions.data) }
    }

    #[inline]
    const fn entry_slice_mut(
        &mut self,
    ) -> &mut [mem::MaybeUninit<Entry<K, V>>] {
        // SAFETY: Valid partition
        unsafe { self.bdev.partition_mut(self.partitions.data) }
    }

    #[inline]
    const fn entry_uninit(
        &self,
        index: usize,
    ) -> &mem::MaybeUninit<Entry<K, V>> {
        let partition = self.entry_slice();
        &partition[index]
    }

    #[inline]
    const fn entry_uninit_mut(
        &mut self,
        index: usize,
    ) -> &mut mem::MaybeUninit<Entry<K, V>> {
        let partition = self.entry_slice_mut();
        &mut partition[index]
    }

    #[inline]
    const fn entry_swap(&mut self, a: usize, b: usize) {
        let partition = self.entry_slice_mut();
        partition.swap(a, b)
    }

    #[inline]
    const fn hash_entry(&self, index: usize) -> &HashEntry {
        let partition = self.hash_entry_slice();
        &partition[index]
    }

    #[inline]
    const fn hash_entry_mut(&mut self, index: usize) -> &mut HashEntry {
        let partition = self.hash_entry_slice_mut();
        &mut partition[index]
    }

    #[inline]
    const fn hash_entry_slice(&self) -> &[HashEntry] {
        // SAFETY: Valid partition
        unsafe { self.bdev.partition_unchecked(self.partitions.hash) }
    }

    #[inline]
    const fn hash_entry_slice_mut(&mut self) -> &mut [HashEntry] {
        // SAFETY: Valid partition
        unsafe { self.bdev.partition_unchecked_mut(self.partitions.hash) }
    }

    #[inline]
    const fn hop_info(&self, index: usize) -> Neighborhood {
        self.hash_entry(index).hop_info
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    const fn load_factor(&self) -> f32 {
        self.len as f32 / self.capacity() as f32
    }

    #[inline]
    const fn mask(&self) -> usize {
        self.capacity() - 1
    }

    /// Try to move the space into the neighborhood.
    fn move_in(&mut self, home: usize, mut dist: usize) -> usize {
        let capacity = self.capacity();
        let mask = self.mask();
        'relocate: while dist >= NEIGHBORHOOD_SIZE {
            // Repeat while gradually reducing the stride
            let empty = home.wrapping_add(dist) & mask;
            for offset in 1..NEIGHBORHOOD_SIZE {
                // Skip if the base is not relocatable
                let i = NEIGHBORHOOD_SIZE - offset; // [1, N)
                let base = empty.wrapping_add(capacity - i) & mask;
                let hop = self.hop_info(base);
                if hop == 0 {
                    continue;
                }

                // Find candidates in the neighborhood
                let i_mask = (1 << i) - 1;
                let candidates = hop & i_mask;
                if candidates == 0 {
                    continue;
                }

                // Select the nearest one to circulate the hop
                let j = candidates.trailing_zeros().to_usize();
                let next = base.wrapping_add(j) & mask; // [base, base+i)

                // Advance the empty space
                self.entry_swap(empty, next);

                // Update the hops
                let entry = self.hash_entry_mut(base);
                entry.hop_info &= !(1 << j); // unset `j`
                entry.hop_info |= 1 << i; // set `i`

                // Update the flags
                {
                    let entry = self.hash_entry_mut(empty);
                    entry.is_occupied = true;
                }
                {
                    let entry = self.hash_entry_mut(next);
                    entry.is_occupied = false;
                }

                // Repeat this process
                dist -= i - j;
                continue 'relocate;
            }
            // No candidates at all;
            break;
        }
        dist
    }

    #[inline]
    const fn needs_resize(&self) -> bool {
        self.load_factor() > MAX_LOAD_FACTOR
    }

    #[inline]
    fn place_entry(&mut self, home: usize, dist: usize, key: K, value: V) {
        // Store the entry
        let index = home.wrapping_add(dist) & self.mask();
        let entry = self.entry_uninit_mut(index);
        entry.write(Entry { key, value });

        // Increment the counter
        self.len += 1;

        // Update the hop
        let entry = self.hash_entry_mut(home);
        entry.hop_info |= 1 << dist;

        // Update the flag
        let entry = self.hash_entry_mut(index);
        entry.is_occupied = true;
    }
}

impl<K, V, S, A> HopscotchHashMap<K, V, S, A>
where
    A: Allocator,
    S: BuildHasher,
{
    /// Calculate the masked hash value of given key.
    #[inline]
    fn hash_index<Q>(&self, key: &Q) -> usize
    where
        Q: ?Sized + Hash,
    {
        let hash = self.hasher.hash_one(key);
        hash.to_usize() & self.mask()
    }
}

impl<K, V, S, A> HopscotchHashMap<K, V, S, A>
where
    A: Allocator,
    K: Eq + Hash,
    S: BuildHasher,
{
    /// Find the distance in the neighborhood.
    fn find_in_neighborhood<Q>(&self, home: usize, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        // Skip if empty
        let hop = self.hop_info(home);
        if hop == 0 {
            return None;
        }

        // Visit the neighbors
        let mask = self.mask();
        for dist in 0..NEIGHBORHOOD_SIZE {
            if (hop & (1 << dist)) != 0 {
                let index = home.wrapping_add(dist) & mask;
                // SAFETY: Hop is set
                let entry = unsafe { self.entry(index) };
                if *entry.key.borrow() == *key {
                    return Some(dist);
                }
            }
        }
        None
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let home = self.hash_index(key);
        if let Some(dist) = self.find_in_neighborhood(home, key) {
            let index = home.wrapping_add(dist) & self.mask();
            // SAFETY: Valid entry
            let entry = unsafe { self.entry(index) };
            return Some(&entry.value);
        }
        None
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let home = self.hash_index(key);
        if let Some(dist) = self.find_in_neighborhood(home, key) {
            let index = home.wrapping_add(dist) & self.mask();
            // SAFETY: Valid entry
            let entry = unsafe { self.entry_mut(index) };
            return Some(&mut entry.value);
        }
        None
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let home = self.hash_index(key);
        let dist = self.find_in_neighborhood(home, key)?;

        // Update the hop
        let entry = self.hash_entry_mut(home);
        entry.hop_info &= !(1 << dist);

        // Update the flag
        let index = home.wrapping_add(dist) & self.mask();
        let entry = self.hash_entry_mut(index);
        entry.is_occupied = false;

        // Decrement the counter
        self.len -= 1;

        // Pop the entry
        // SAFETY: Valid entry
        let entry = unsafe { self.entry_uninit(index).assume_init_read() };
        Some(entry.value)
    }
}

impl<K, V, S, A> HopscotchHashMap<K, V, S, A>
where
    A: Allocator + Copy,
    K: Eq + Hash,
    S: BuildHasher + Clone,
{
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        // Allocate the space ahead if needed
        if self.needs_resize() {
            self.resize();
        }

        self.insert_inner(key, value)
    }

    fn insert_inner(&mut self, key: K, value: V) -> Option<V> {
        let home = self.hash_index(&key);
        let mask = self.mask();

        // Replace inline
        if let Some(dist) = self.find_in_neighborhood(home, &key) {
            let index = home.wrapping_add(dist) & mask;
            // SAFETY: Valid entry
            let entry = unsafe { self.entry_mut(index) };
            let mut slot = Entry { key, value };
            mem::swap(entry, &mut slot);
            return Some(slot.value);
        }

        // Find an empty space with linear probing
        let mut dist = 0;
        loop {
            let empty = home.wrapping_add(dist) & mask;
            if self.hash_entry(empty).is_empty() {
                break;
            }
            dist += 1;
        }

        // Place inline if in the neighborhood
        if dist < NEIGHBORHOOD_SIZE {
            self.place_entry(home, dist, key, value);
            return None;
        }

        // Advance the empty space
        let dist = self.move_in(home, dist);
        if dist < NEIGHBORHOOD_SIZE {
            self.place_entry(home, dist, key, value);
            return None;
        }

        // Resize and try again
        self.resize();
        self.insert_inner(key, value)
    }

    /// Recreate a double-sized table and insert all data.
    ///
    /// **It's very expensive task.**
    fn resize(&mut self) {
        let new_cap = self.capacity() << 1;
        let alloc = self.bdev.allocator().clone();
        let hasher = self.hasher.clone();
        let mut new_map =
            Self::with_capacity_and_hasher_in(new_cap, alloc, hasher);

        for index in 0..self.capacity() {
            if self.hash_entry(index).is_empty() {
                continue;
            }
            // SAFETY: Valid entry
            let Entry { key, value } =
                unsafe { self.entry_uninit(index).assume_init_read() };
            new_map.insert(key, value);
        }
        *self = new_map;
    }
}

#[test]
fn test_hopscotch_hash_map() {
    let size = 1000000;
    let mut map = HopscotchHashMap::with_capacity(size);

    static REFCNT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(align(16))]
    struct Value(usize);

    impl Value {
        fn new(value: usize) -> Self {
            REFCNT.fetch_add(1, Ordering::SeqCst);
            Self(value)
        }
    }

    impl Drop for Value {
        fn drop(&mut self) {
            REFCNT.fetch_sub(1, Ordering::SeqCst);
        }
    }

    // Create
    for key in 0..(size - 1) {
        map.insert(key, Value::new(key));
    }
    assert_eq!(REFCNT.load(Ordering::SeqCst), size - 1);

    // Read
    for key in 0..(size - 1) {
        let value = map.get(&key).unwrap();
        assert_eq!(key, value.0);
    }
    assert_eq!(REFCNT.load(Ordering::SeqCst), size - 1);

    // Update
    for key in 0..(size - 1) {
        let value = map.insert(key, Value::new(size - key)).unwrap();
        assert_eq!(key, value.0);
    }
    assert_eq!(REFCNT.load(Ordering::SeqCst), size - 1);

    // Delete
    for key in 0..(size - 1) {
        let value = map.remove(&key).unwrap();
        assert_eq!(size - key, value.0);
    }
    assert_eq!(REFCNT.load(Ordering::SeqCst), 0);
}

fn bench_hopscotch_hash_map(c: &mut Criterion) {
    let size = BENCHMARK_BATCH_SIZE;
    let mut map = HopscotchHashMap::with_capacity(size);
    // TODO: block storage, multiple devices, heterogeneous devices, caching,
    // tiering, peering, paging(4K) 고려가능한 해시 테이블!
    // TODO: - 한 페이지 안에 '후보군'들을 군집화 (HopscotchHashMap 의 '집
    // 지키기' 방식을 참고) TODO: - 스토리지 백엔드 없이 인메모리에서 atomic
    // 없이 사용 시 hashbrown 과 비등해야 함 TODO: - 스토리지는 atomic
    // 연산이 안 되므로 LSM-Tree 의 append 구조를 본따 `move_in` 함수를 개량해야
    // 할 듯 (상수 시간 탐색 기능은 유지, linear probing 에서 페이징을 고려해야
    // 함)

    // Create
    c.bench_function("bench_hopscotch_hash_map_create", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                map.insert(value, value);
            }
        };
        b.iter(routine)
    });

    // Read
    c.bench_function("bench_hopscotch_hash_map_read", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                let stored = map.get(&value).unwrap();
                assert_eq!(value, *stored);
            }
        };
        b.iter(routine)
    });
}

fn bench_std_btree_map(c: &mut Criterion) {
    let size = BENCHMARK_BATCH_SIZE;
    let mut map = BTreeMap::new();
    let state = RandomState::new();

    // Create
    c.bench_function("bench_std_btree_map_create", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                let key = state.hash_one(&value);
                map.insert(key, value);
            }
        };
        b.iter(routine)
    });

    // Read
    c.bench_function("bench_std_btree_map_read", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                let key = state.hash_one(&value);
                let stored = map.get(&key).unwrap();
                assert_eq!(value, *stored);
            }
        };
        b.iter(routine)
    });
}

fn bench_std_hash_map(c: &mut Criterion) {
    let size = BENCHMARK_BATCH_SIZE;
    let mut map = HashMap::<_, _, HasherState>::with_capacity(size);

    // Create
    c.bench_function("bench_std_hash_map_create", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                map.insert(value, value);
            }
        };
        b.iter(routine)
    });

    // Read
    c.bench_function("bench_std_hash_map_read", |b| {
        let routine = || {
            for value in 0..(size - 1) {
                let stored = map.get(&value).unwrap();
                assert_eq!(value, *stored);
            }
        };
        b.iter(routine)
    });
}

criterion_group!(
    benches,
    bench_hopscotch_hash_map,
    bench_std_btree_map,
    bench_std_hash_map
);
criterion_main!(benches);
