#![feature(allocator_api)]
#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;

use alloc::alloc::Global;
use core::{
    alloc::Allocator,
    borrow::Borrow,
    fmt,
    hash::{BuildHasher, Hash, Hasher},
    marker::PhantomData,
    mem,
    sync::atomic::{AtomicU64, Ordering},
};

use wasm_direct_core::{
    buf::{Buf, PagedBytesMut},
    primitive::{BigPrimitive, Primitive},
};

type HashKey = u64;

const EMPTY_KEY: u64 = 0;
const HASH_OFFSET_BASIS: HashKey = 0xcbf2_9ce4_8422_2325;
const HASH_PRIME: HashKey = 0x0000_0100_0000_01b3;

/// Widens a host length into the hash space the slots are keyed in.
///
/// The hash space is a fixed 64 bits so that a buffer keyed by one host stays
/// readable on another, whatever its pointer width.  The conversion itself is
/// drawn from `wasm-direct-core`, so no cast is written by hand.
#[inline]
const fn dma_len(value: usize) -> HashKey {
    HashKey::from_usize(value)
}

/// Narrows a hash-space length back into a host length.
///
/// # Safety
///
/// The value should be in the `0..=usize::MAX`. Every call site masks the
/// value with [`SimplePoolMap::mask`] first, which is itself a host length.
#[inline]
const unsafe fn host_len(value: HashKey) -> usize {
    unsafe { value.to_usize_unchecked() }
}

/// The reason a pooled insertion could not claim its slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InsertError {
    /// A live entry with a different key already owns the slot.
    HashCollision,
}

impl fmt::Display for InsertError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashCollision => formatter.write_str("Hash collision"),
        }
    }
}

impl ::core::error::Error for InsertError {}

/// The FNV-1a state behind the default hash builder.
///
/// `core` offers neither a hasher nor an entropy source, so the pool carries
/// its own.  The digest doubles as the occupancy key of a slot, so it stays
/// deterministic: a per-instance random seed would leave an entry written by
/// one map unreachable through another over the same buffer.
#[derive(Copy, Clone, Debug)]
pub struct PoolHasher(HashKey);

impl Hasher for PoolHasher {
    #[inline]
    fn finish(&self) -> HashKey {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= HashKey::from(*byte);
            self.0 = self.0.wrapping_mul(HASH_PRIME);
        }
    }
}

/// The default hash builder of [`SimplePoolMap`].
#[derive(Copy, Clone, Debug, Default)]
pub struct PoolHasherState;

impl BuildHasher for PoolHasherState {
    type Hasher = PoolHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        PoolHasher(HASH_OFFSET_BASIS)
    }
}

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

pub struct SimplePoolMap<K, V, S = PoolHasherState, A = Global>
where
    A: Allocator,
{
    data: PagedBytesMut<A>,
    entry: PhantomData<(K, V)>,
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

    #[inline]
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
        let mut data = PagedBytesMut::new_in(total_size, alloc);
        data[..offset_value].fill(0);

        Some(Self {
            data,
            entry: PhantomData,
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
    pub fn try_insert(&self, key: K, value: V) -> Result<(), InsertError> {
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
                // SAFETY: Valid hash -> Valid entry
                let entry_key = unsafe { entry.key.assume_init_ref() };
                if *entry_key == key {
                    entry.key.write(key);
                    entry.value.write(value);
                    Ok(())
                } else {
                    Err(InsertError::HashCollision)
                }
            }
        }
    }
}
