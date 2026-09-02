#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::collections::{BTreeSet, VecDeque};
#[cfg(feature = "alloc")]
use core::marker::PhantomData;
use core::{fmt, ops};

use crate::primitive::Primitive;

pub const trait PartialSeed<T> {
    /// Tries allocating a new value.
    fn try_generate(&mut self) -> Option<T>;
}

pub const trait Seed<T>
where
    Self: PartialSeed<T>,
{
    /// Allocates a new value.
    fn generate(&mut self) -> T;
}

#[derive(Debug, Default)]
pub struct SerialSeed<T>(T);

const impl<T> PartialSeed<T> for SerialSeed<T>
where
    T: [const] Primitive,
{
    #[inline]
    fn try_generate(&mut self) -> Option<T> {
        let next = self.0;
        self.0 = self.0.wrapping_add(T::ONE);
        Some(next)
    }
}

const impl<T> Seed<T> for SerialSeed<T>
where
    T: [const] Primitive,
{
    #[inline]
    fn generate(&mut self) -> T {
        let next = self.0;
        self.0 = self.0.wrapping_add(T::ONE);
        next
    }
}

#[derive(Debug)]
pub struct CycleSeed<T, S = SerialSeed<T>> {
    len: T,
    seed: S,
}

impl<T, S> CycleSeed<T, S> {
    #[inline]
    pub fn new(len: T) -> Self
    where
        T: Primitive + fmt::Debug + PartialEq,
        S: Default,
    {
        debug_assert_ne!(len, T::ZERO, "Cannot use zero-sized cycle seed");
        Self {
            len,
            seed: Default::default(),
        }
    }
}

const impl<T, S> PartialSeed<T> for CycleSeed<T, S>
where
    T: Copy + [const] ops::Rem<Output = T>,
    S: [const] PartialSeed<T>,
{
    #[inline]
    fn try_generate(&mut self) -> Option<T> {
        match self.seed.try_generate() {
            Some(next) => Some(next % self.len),
            None => None,
        }
    }
}

const impl<T, S> Seed<T> for CycleSeed<T, S>
where
    T: Copy + [const] ops::Rem<Output = T>,
    S: [const] Seed<T>,
{
    #[inline]
    fn generate(&mut self) -> T {
        self.seed.generate() % self.len
    }
}

#[derive(Debug)]
pub struct OffsetSeed<T> {
    next: T,
    offset: T,
}

impl<T> OffsetSeed<T> {
    #[inline]
    pub const fn new(offset: T) -> Self
    where
        T: Copy,
    {
        Self {
            next: offset,
            offset,
        }
    }
}

impl<T> PartialSeed<T> for OffsetSeed<T>
where
    T: Primitive,
{
    #[inline]
    fn try_generate(&mut self) -> Option<T> {
        let next = self.next;
        self.next = Ord::max(self.next.wrapping_add(T::ONE), self.offset);
        Some(next)
    }
}

impl<T> Seed<T> for OffsetSeed<T>
where
    T: Primitive,
{
    #[inline]
    fn generate(&mut self) -> T {
        let next = self.next;
        self.next = Ord::max(self.next.wrapping_add(T::ONE), self.offset);
        next
    }
}

#[derive(Debug)]
pub struct NonZeroSeed<T>(OffsetSeed<T>);

impl<T> NonZeroSeed<T>
where
    T: Primitive,
{
    pub const NONE: T = T::ZERO;
}

const impl<T> Default for NonZeroSeed<T>
where
    T: Primitive,
{
    #[inline]
    fn default() -> Self {
        Self(OffsetSeed::new(T::ONE))
    }
}

impl<T> PartialSeed<T> for NonZeroSeed<T>
where
    T: Primitive,
{
    #[inline]
    fn try_generate(&mut self) -> Option<T> {
        self.0.try_generate()
    }
}

impl<T> Seed<T> for NonZeroSeed<T>
where
    T: Primitive,
{
    #[inline]
    fn generate(&mut self) -> T {
        self.0.generate()
    }
}

pub trait UniqueSeed<T>
where
    Self: PartialSeed<T>,
{
    /// Frees the used value.
    fn free(&mut self, value: T);

    /// Returns `true` if the seed is empty.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of allocated values.
    fn len(&self) -> usize;
}

#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct BTreeSeed<T> {
    alloc: BTreeSet<T>,
    free: VecDeque<T>,
    max: Option<T>,
}

#[cfg(feature = "alloc")]
impl<T> BTreeSeed<T> {
    #[inline]
    pub fn new(free: VecDeque<T>, max: Option<T>) -> Self {
        Self {
            alloc: Default::default(),
            free,
            max,
        }
    }

    #[inline]
    pub fn with_capacity(max: Option<T>) -> Self {
        let free = Default::default();
        Self::new(free, max)
    }
}

#[cfg(feature = "alloc")]
impl<T> Default for BTreeSeed<T> {
    #[inline]
    fn default() -> Self {
        let max = None;
        Self::with_capacity(max)
    }
}

#[cfg(feature = "alloc")]
impl<T> PartialSeed<T> for BTreeSeed<T>
where
    T: Primitive + Ord,
{
    #[inline]
    fn try_generate(&mut self) -> Option<T> {
        // Try to take a free value, or get the last value
        if let Some(next) = self.free.pop_front() {
            return Some(next);
        }

        // Find a last value
        // NOTE: If there is no free value, the next value should be greater
        // than the allocated ones.
        let prev = match self.alloc.last() {
            Some(prev) => *prev,
            None => {
                // Welcome, it's the first value
                let next = T::ZERO;
                self.alloc.insert(next);
                return Some(next);
            }
        };

        // Create a new value
        // Return [None] if there are no available values.
        let next = prev.checked_add(T::ONE)?;
        if let Some(max) = self.max
            && next >= max
        {
            return None;
        }
        self.alloc.insert(next);
        Some(next)
    }
}

#[cfg(feature = "alloc")]
impl<T> UniqueSeed<T> for BTreeSeed<T>
where
    T: Primitive + Ord,
{
    #[inline]
    fn free(&mut self, value: T) {
        self.free.push_back(value)
    }

    #[inline]
    fn len(&self) -> usize {
        self.alloc.len() - self.free.len()
    }
}

pub trait SeedMap<K, V> {
    /// Gets or creates a value with given key.
    fn get_or_insert(&self, key: K) -> Option<V>;

    /// Releases a value.
    fn free(&self, value: V) -> K;
}

#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct MapSeed<K, V, M, S = BTreeSeed<K>> {
    item: PhantomData<(K, V)>,
    map: M,
    seed: S,
}

#[cfg(feature = "alloc")]
impl<K, V, M, S> MapSeed<K, V, M, S> {
    #[inline]
    pub const fn new(map: M) -> Self
    where
        S: [const] Default,
    {
        let seed = Default::default();
        Self::with_seed(map, seed)
    }

    #[inline]
    pub const fn with_seed(map: M, seed: S) -> Self {
        Self {
            item: PhantomData,
            map,
            seed,
        }
    }
}

#[cfg(feature = "alloc")]
impl<K, V, M, S> Default for MapSeed<K, V, M, S>
where
    M: Default,
    S: Default,
{
    #[inline]
    fn default() -> Self {
        let map = Default::default();
        Self::new(map)
    }
}

#[cfg(feature = "alloc")]
const impl<K, V, M, S> ops::Deref for MapSeed<K, V, M, S> {
    type Target = M;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

#[cfg(feature = "alloc")]
impl<K, V, M, S> PartialSeed<V> for MapSeed<K, V, M, S>
where
    M: SeedMap<K, V>,
    S: PartialSeed<K>,
{
    #[inline]
    fn try_generate(&mut self) -> Option<V> {
        let key = self.seed.try_generate()?;
        self.map.get_or_insert(key)
    }
}

#[cfg(feature = "alloc")]
impl<K, V, M, S> UniqueSeed<V> for MapSeed<K, V, M, S>
where
    M: SeedMap<K, V>,
    S: UniqueSeed<K>,
{
    #[inline]
    fn free(&mut self, value: V) {
        let key = self.map.free(value);
        self.seed.free(key)
    }

    #[inline]
    fn len(&self) -> usize {
        self.seed.len()
    }
}
