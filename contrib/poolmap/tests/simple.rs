#![feature(allocator_api)]
#![feature(const_trait_impl)]

use std::{
    alloc::{Allocator, Global},
    borrow::Borrow,
    hash::{BuildHasher, Hash, RandomState},
    io,
    marker::PhantomData,
    mem,
    sync::atomic::{AtomicU64, Ordering},
};

use wasm_direct_async_runtime::buf::{Buf, PagedBytesMut};
use wasm_direct_utils::{dma_len, host_len};

type HashKey = u64;

const EMPTY_KEY: u64 = 0;

#[must_use = "Creating a query is sometimes a heavy operation"]
struct Query<'a, K, V> {
    hash: &'a AtomicU64,
    key: &'a mut mem::MaybeUninit<K>,
    value: &'a mut mem::MaybeUninit<V>,
}

impl<'a, K, V> Query<'a, K, V> {
    #[inline]
    fn compare_exchange(
        &self,
        current: HashKey,
        new: HashKey,
        success: Ordering,
        failure: Ordering,
    ) -> Result<HashKey, HashKey> {
        self.hash.compare_exchange(current, new, success, failure)
    }

    // #[inline]
    // fn compare_exchange_weak(
    //     &self,
    //     current: HashKey,
    //     new: HashKey,
    //     success: Ordering,
    //     failure: Ordering,
    // ) -> Result<HashKey, HashKey> {
    //     self.hash
    //         .compare_exchange_weak(current, new, success, failure)
    // }

    #[inline]
    fn load(&self, order: Ordering) -> HashKey {
        self.hash.load(order)
    }
}

pub struct SimplePoolMap<K, V, S = RandomState, A = Global>
where
    A: Allocator,
{
    _entry: PhantomData<(K, V)>,
    data: PagedBytesMut<A>,
    hash_builder: S,
    mask: HashKey,
    offset_key: usize,
    offset_value: usize,
}

impl<K, V> SimplePoolMap<K, V> {
    #[inline]
    pub fn new(len: usize) -> Self {
        let hash_builder = Default::default();
        let alloc = Global;
        Self::new_in(len, hash_builder, alloc)
    }

    pub fn try_new(len: usize) -> Option<Self> {
        let hash_builder = Default::default();
        let alloc = Global;
        Self::try_new_in(len, hash_builder, alloc)
    }
}

impl<K, V, S, A> SimplePoolMap<K, V, S, A>
where
    A: Allocator,
{
    pub fn new_in(len: usize, hash_builder: S, alloc: A) -> Self {
        match Self::try_new_in(len, hash_builder, alloc) {
            Some(this) => this,
            None => panic!("Too large length"),
        }
    }

    pub fn try_new_in(len: usize, hash_builder: S, alloc: A) -> Option<Self> {
        let len = {
            debug_assert!(len > 0, "Cannot create a zero-sized pool");
            len.checked_next_power_of_two()?
        };
        let mask = dma_len(len - 1);

        let size_hash = {
            debug_assert_eq!(
                size_of::<HashKey>(),
                size_of::<HashKey>().next_power_of_two(),
            );
            size_of::<HashKey>().checked_mul(len)?
        };
        let size_key = size_of::<K>()
            .checked_next_power_of_two()?
            .checked_mul(len)?;
        let size_value = size_of::<V>()
            .checked_next_power_of_two()?
            .checked_mul(len)?;

        let offset_key = size_hash;
        let offset_value = offset_key.checked_add(size_key)?;
        let total_size = offset_value.checked_add(size_value)?;
        let data = PagedBytesMut::new_in(total_size, alloc);

        Some(Self {
            _entry: PhantomData,
            data,
            hash_builder,
            mask,
            offset_key,
            offset_value,
        })
    }
}

impl<K, V, S, A> SimplePoolMap<K, V, S, A>
where
    A: Allocator,
    K: Eq + Hash,
    S: BuildHasher,
{
    #[inline]
    const fn entry(&self, hash: HashKey) -> Query<'_, K, V> {
        let ptr = self.data.as_ptr().cast_mut();
        Query {
            hash: {
                // SAFETY: The count is in the mask
                unsafe {
                    // HashMap::insert(&mut self, k, v)
                    let size = dma_len(size_of::<HashKey>());
                    let count = host_len(hash.wrapping_mul(size) & self.mask);
                    let ptr = ptr.byte_add(count).cast();
                    AtomicU64::from_ptr(ptr)
                }
            },
            key: {
                // SAFETY: Valid heap space
                let ptr = unsafe { ptr.byte_add(self.offset_key) };
                // SAFETY: The count is in the mask
                unsafe {
                    let size = dma_len(size_of::<K>().next_power_of_two());
                    let count = host_len(hash.wrapping_mul(size) & self.mask);
                    let ptr = ptr.byte_add(count).cast();
                    &mut *ptr
                }
            },
            value: {
                // SAFETY: Valid heap space
                let ptr = unsafe { ptr.byte_add(self.offset_value) };
                // SAFETY: The count is in the mask
                unsafe {
                    let size = dma_len(size_of::<V>().next_power_of_two());
                    let count = host_len(hash.wrapping_mul(size) & self.mask);
                    let ptr = ptr.byte_add(count).cast();
                    &mut *ptr
                }
            },
        }
    }

    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let hash = self.hash_builder.hash_one(key);
        let entry = self.get_entry_raw(hash)?;

        // Key mismatch?
        // SAFETY: Valid hash -> Valid entry
        let entry_key = unsafe { entry.key.assume_init_ref() };
        if entry_key.borrow() == key {
            let value = unsafe { entry.value.assume_init_ref() };
            Some(value)
        } else {
            None
        }
    }

    fn get_entry_raw(&self, hash: HashKey) -> Option<Query<'_, K, V>> {
        let entry = self.entry(hash);

        // Hash mismatch?
        let order = Ordering::SeqCst;
        if entry.load(order) == hash {
            Some(entry)
        } else {
            None
        }
    }

    #[inline]
    pub fn remove<Q>(&self, key: &Q) -> Option<()>
    where
        K: Borrow<Q>,
        Q: ?Sized + Hash + Eq,
    {
        let hash = self.hash_builder.hash_one(key);
        let entry = self.entry(hash);
        match {
            let current = hash;
            let new = EMPTY_KEY;
            let success = Ordering::SeqCst;
            let failure = Ordering::SeqCst;
            entry.compare_exchange(current, new, success, failure)
        } {
            Ok(_) => Some(()),
            Err(_) => None,
        }
    }

    #[inline]
    pub fn try_insert(&self, key: K, value: V) -> io::Result<()> {
        let hash = self.hash_builder.hash_one(&key);
        let entry = self.entry(hash);
        match {
            let current = EMPTY_KEY;
            let new = hash;
            let success = Ordering::SeqCst;
            let failure = Ordering::SeqCst;
            entry.compare_exchange(current, new, success, failure)
        } {
            Ok(_) => {
                entry.key.write(key);
                entry.value.write(value);
                Ok(())
            }
            Err(_) => {
                let kind = io::ErrorKind::StorageFull;
                let error = "Hash collision";
                Err(io::Error::new(kind, error))
            }
        }
    }
}

#[test]
fn test_simple() {
    #[allow(dead_code)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct Foo {
        age: u8,
        year: u16,
        month: u8,
        day: u8,
    }

    // Create a new map
    let map = SimplePoolMap::new(1);

    // Store an entry into the map
    let key = "Alice";
    let value = Foo {
        age: 42,
        year: 2025,
        month: 11,
        day: 11,
    };
    map.try_insert(&key, value).expect("hash error");

    // Get the entry from the map
    let borrowed = map.get(&key).expect("missing value");
    assert_eq!(value, *borrowed);

    // Remove the entry from the map
    map.remove(&key).expect("missing value");
}
