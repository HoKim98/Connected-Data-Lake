use std::{
    collections::{BTreeSet, VecDeque},
    fmt,
    marker::PhantomData,
    ops,
};

use crate::primitive::Primitive;

#[const_trait]
pub trait PartialSeed<T> {
    /// Try allocating a new value.
    ///
    fn try_generate(&mut self) -> Option<T>;
}

#[const_trait]
pub trait Seed<T>
where
    Self: PartialSeed<T>,
{
    /// Allocate a new value.
    ///
    fn generate(&mut self) -> T;
}

#[derive(Debug, Default)]
pub struct SerialSeed<T>(T);

impl<T> const PartialSeed<T> for SerialSeed<T>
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

impl<T> const Seed<T> for SerialSeed<T>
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

impl<T, S> const PartialSeed<T> for CycleSeed<T, S>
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

impl<T, S> const Seed<T> for CycleSeed<T, S>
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
        self.next = self.next.wrapping_add(T::ONE).max(self.offset);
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
        self.next = self.next.wrapping_add(T::ONE).max(self.offset);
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

impl<T> const Default for NonZeroSeed<T>
where
    T: Primitive,
{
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
    /// Free the used value.
    ///
    fn free(&mut self, value: T);
}

#[derive(Debug)]
pub struct BTreeSeed<T> {
    alloc: BTreeSet<T>,
    free: VecDeque<T>,
    max: Option<T>,
}

impl<T> BTreeSeed<T> {
    pub fn new(free: VecDeque<T>, max: Option<T>) -> Self {
        Self {
            alloc: Default::default(),
            free,
            max,
        }
    }

    pub fn with_capacity(max: Option<T>) -> Self {
        let free = Default::default();
        Self::new(free, max)
    }
}

impl<T> Default for BTreeSeed<T> {
    fn default() -> Self {
        let max = None;
        Self::with_capacity(max)
    }
}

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

impl<T> UniqueSeed<T> for BTreeSeed<T>
where
    T: Primitive + Ord,
{
    #[inline]
    fn free(&mut self, value: T) {
        self.free.push_back(value)
    }
}

pub trait SeedMap<K, V> {
    /// Get or create a value with given key.
    ///
    fn get_or_insert(&self, key: K) -> Option<V>;

    /// Release a value.
    ///
    fn free(&self, value: V) -> K;
}

#[derive(Debug)]
pub struct MapSeed<K, V, M, S = BTreeSeed<K>> {
    item: PhantomData<(K, V)>,
    map: M,
    seed: S,
}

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

impl<K, V, M, S> const ops::Deref for MapSeed<K, V, M, S> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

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
}
