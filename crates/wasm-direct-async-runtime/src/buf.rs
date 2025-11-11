use core::fmt;
use std::{
    alloc::{Allocator, Global},
    mem, ops, ptr, slice,
    sync::atomic,
};

use bytes::{Bytes, BytesMut};

use crate::{
    fs,
    primitive::{AtomicPrimitive, FromAtomicPrimitive, Primitive},
};

#[const_trait]
pub trait Buf {
    fn as_ptr(&self) -> *const u8;

    #[inline]
    fn as_slice(&self) -> &[u8] {
        let data = self.as_ptr();
        let len = self.len();
        // SAFETY: Valid pointer and length
        unsafe { slice::from_raw_parts(data, len) }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn len(&self) -> usize;
}

impl<T> const Buf for &T
where
    T: [const] Buf + ?Sized,
{
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        T::as_ptr(*self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        T::as_slice(*self)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        T::is_empty(*self)
    }

    #[inline]
    fn len(&self) -> usize {
        T::len(*self)
    }
}

impl<T> const Buf for &mut T
where
    T: [const] Buf + ?Sized,
{
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        T::as_ptr(*self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        T::as_slice(*self)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        T::is_empty(*self)
    }

    #[inline]
    fn len(&self) -> usize {
        T::len(*self)
    }
}

impl<T> Buf for Box<T>
where
    T: Buf + ?Sized,
{
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        T::as_ptr(Box::as_ref(self))
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        T::as_slice(Box::as_ref(self))
    }

    #[inline]
    fn is_empty(&self) -> bool {
        T::is_empty(Box::as_ref(self))
    }

    #[inline]
    fn len(&self) -> usize {
        T::len(Box::as_ref(self))
    }
}

#[const_trait]
pub trait BufMut: [const] Buf {
    fn as_mut_ptr(&mut self) -> *mut u8;

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        let data = self.as_mut_ptr();
        let len = self.len();
        // SAFETY: Valid pointer and length
        unsafe { slice::from_raw_parts_mut(data, len) }
    }
}

impl<T> const BufMut for &mut T
where
    T: [const] BufMut + ?Sized,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        T::as_mut_ptr(*self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        T::as_mut_slice(*self)
    }
}

impl<T> BufMut for Box<T>
where
    T: BufMut + ?Sized,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        T::as_mut_ptr(Box::as_mut(self))
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        T::as_mut_slice(Box::as_mut(self))
    }
}

pub trait BufHeap<A = Global>: BufMut
where
    A: Allocator,
{
    fn with_capacity_in(capacity: usize, alloc: A) -> Self
    where
        Self: Sized;
}

pub trait BufDyn<A = Global>: BufHeap<A>
where
    A: Allocator,
{
    fn capacity(&self) -> usize;

    fn clear(&mut self);

    fn extend_from_slice(&mut self, other: &[u8]) {
        let capacity = self.capacity();
        let count = other.len();

        // Reserve the space
        let additional = count.saturating_sub(capacity);
        if additional > 0 {
            self.reserve(additional)
        }

        let len = self.len();
        let new_len = len + count;

        let slice = {
            let data = self.as_mut_ptr();
            // SAFETY: Valid pointer and length
            unsafe { slice::from_raw_parts_mut(data, new_len) }
        };
        slice.copy_from_slice(other);

        // SAFETY: Valid length
        unsafe { self.set_len(new_len) }
    }

    fn from_vec(vec: Vec<u8, A>) -> Self;

    fn put_slice(&mut self, value: &[u8]);

    fn put_u8(&mut self, value: u8);

    fn reserve(&mut self, additional: usize);

    #[inline]
    fn reserve_assumed(&mut self, additional: usize) {
        self.reserve(additional);

        // SAFETY: Valid length
        let new_len = self.len().saturating_add(additional);
        unsafe { self.set_len(new_len) }
    }

    fn resize(&mut self, new_len: usize, value: u8);

    /// # Safety
    ///
    /// - The `new_len` should be valid.
    ///
    unsafe fn set_len(&mut self, new_len: usize);
}

impl const Buf for [u8] {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        <[u8]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn is_empty(&self) -> bool {
        <[u8]>::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }
}

impl const BufMut for [u8] {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        <[u8]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

impl<const N: usize> const Buf for [u8; N] {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        <[u8]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn is_empty(&self) -> bool {
        <[u8]>::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }
}

impl<const N: usize> const BufMut for [u8; N] {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        <[u8]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

impl<A> const Buf for Vec<u8, A>
where
    A: Allocator,
{
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        Vec::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        Vec::as_slice(self)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        Vec::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }
}

impl<A> BufMut for Vec<u8, A>
where
    A: Allocator,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        Vec::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        Vec::as_mut_slice(self)
    }
}

impl<A> BufHeap<A> for Vec<u8, A>
where
    A: Allocator,
{
    #[inline]
    fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        Vec::with_capacity_in(capacity, alloc)
    }
}

impl<A> BufDyn<A> for Vec<u8, A>
where
    A: Allocator,
    Vec<u8, A>: ::bytes::BufMut,
{
    #[inline]
    fn capacity(&self) -> usize {
        Vec::capacity(self)
    }

    #[inline]
    fn clear(&mut self) {
        Vec::clear(self)
    }

    #[inline]
    fn extend_from_slice(&mut self, other: &[u8]) {
        Vec::extend_from_slice(self, other)
    }

    #[inline]
    fn from_vec(vec: Vec<u8, A>) -> Self {
        vec
    }

    #[inline]
    fn put_slice(&mut self, src: &[u8]) {
        ::bytes::BufMut::put_slice(self, src)
    }

    #[inline]
    fn put_u8(&mut self, n: u8) {
        ::bytes::BufMut::put_u8(self, n)
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        Vec::reserve(self, additional)
    }

    #[inline]
    fn resize(&mut self, new_len: usize, value: u8) {
        Vec::resize(self, new_len, value)
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        unsafe { Vec::set_len(self, new_len) }
    }
}

impl Buf for BytesMut {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        <[u8]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self[..]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        BytesMut::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        BytesMut::len(self)
    }
}

impl BufMut for BytesMut {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        <[u8]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self[..]
    }
}

impl BufHeap<Global> for BytesMut {
    #[inline]
    fn with_capacity_in(capacity: usize, _: Global) -> Self {
        BytesMut::with_capacity(capacity)
    }
}

impl BufDyn<Global> for BytesMut {
    #[inline]
    fn capacity(&self) -> usize {
        BytesMut::capacity(self)
    }

    #[inline]
    fn clear(&mut self) {
        BytesMut::clear(self)
    }

    #[inline]
    fn extend_from_slice(&mut self, other: &[u8]) {
        BytesMut::extend_from_slice(self, other)
    }

    #[inline]
    fn from_vec(vec: Vec<u8>) -> Self {
        BytesMut::from(Bytes::from(vec))
    }

    #[inline]
    fn put_slice(&mut self, src: &[u8]) {
        ::bytes::BufMut::put_slice(self, src)
    }

    #[inline]
    fn put_u8(&mut self, n: u8) {
        ::bytes::BufMut::put_u8(self, n)
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        BytesMut::reserve(self, additional)
    }

    #[inline]
    fn resize(&mut self, new_len: usize, value: u8) {
        BytesMut::resize(self, new_len, value)
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        unsafe { BytesMut::set_len(self, new_len) }
    }
}

#[derive(Copy, Clone)]
#[repr(C, align(4096))]
struct PageBuf([u8; 4096]);

#[derive(Clone)]
pub struct PagedBytesMut<A: Allocator = Global> {
    inner: Vec<PageBuf, A>,
    len: usize,
}

impl<'a, A> From<&'a [u8]> for PagedBytesMut<A>
where
    A: Allocator + Default,
{
    #[inline]
    fn from(value: &'a [u8]) -> Self {
        let alloc = Default::default();
        Self::from_slice(value, alloc)
    }
}

impl<A> From<Vec<u8, A>> for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    fn from(value: Vec<u8, A>) -> Self {
        let (prefix, _, suffix) = unsafe { value.align_to::<PageBuf>() };

        if prefix.is_empty() && suffix.is_empty() {
            let (ptr, len, capacity, alloc) = value.into_raw_parts_with_alloc();
            let inner = {
                let ptr = ptr.cast();
                let length = len.div_ceil(fs::PAGE_USIZE);
                let capacity = capacity.div_ceil(fs::PAGE_USIZE);
                unsafe { Vec::from_raw_parts_in(ptr, length, capacity, alloc) }
            };
            Self { inner, len }
        } else {
            // Alignment
            let alloc = *value.allocator();
            Self::from_slice(&value, alloc)
        }
    }
}

impl<A> From<PagedBytesMut<A>> for Vec<u8, A>
where
    A: Allocator,
{
    fn from(value: PagedBytesMut<A>) -> Self {
        let PagedBytesMut { inner, len: length } = value;
        let (ptr, _, capacity, alloc) = inner.into_raw_parts_with_alloc();
        let capacity = capacity * fs::PAGE_USIZE;
        unsafe { Vec::from_raw_parts_in(ptr.cast(), length, capacity, alloc) }
    }
}

impl<A> Default for PagedBytesMut<A>
where
    A: Allocator + Default,
{
    #[inline]
    fn default() -> Self {
        let len = 1;
        let alloc = Default::default();
        Self::new_in(len, alloc)
    }
}

impl<A> ops::Deref for PagedBytesMut<A>
where
    A: Allocator,
{
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<A> ops::DerefMut for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl<A> fmt::Debug for PagedBytesMut<A>
where
    A: Allocator,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagedBytesMut")
            .field("len", &self.len)
            .finish()
    }
}

impl<A> const Buf for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        Vec::as_ptr(&self.inner).cast()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

impl<A> BufMut for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        Vec::as_mut_ptr(&mut self.inner).cast()
    }
}

impl<A> BufHeap<A> for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        Self::new_in(capacity, alloc)
    }
}

impl<A> BufDyn<A> for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    #[inline]
    fn capacity(&self) -> usize {
        Vec::capacity(&self.inner) * fs::PAGE_USIZE
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        Vec::clear(&mut self.inner)
    }

    #[inline]
    fn from_vec(vec: Vec<u8, A>) -> Self {
        Self::from(vec)
    }

    #[inline]
    fn put_slice(&mut self, src: &[u8]) {
        ::bytes::BufMut::put_slice(self, src)
    }

    #[inline]
    fn put_u8(&mut self, n: u8) {
        ::bytes::BufMut::put_u8(self, n)
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        let remaining = self.capacity() - self.len();
        if let Some(additional) = additional.checked_sub(remaining) {
            let additional = additional.div_ceil(fs::PAGE_USIZE);
            Vec::reserve(&mut self.inner, additional)
        }
    }

    fn resize(&mut self, new_len: usize, value: u8) {
        self.len = new_len;

        let ptr = self.inner.as_mut_ptr().cast();
        let length = self.len();
        let capacity = self.capacity();
        let mut inner =
            unsafe { mem::ManuallyDrop::new(Vec::from_raw_parts(ptr, length, capacity)) };

        let new_len = new_len.div_ceil(fs::PAGE_USIZE);
        Vec::resize(&mut inner, new_len, value)
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        self.len = new_len;
        let new_len = new_len.div_ceil(fs::PAGE_USIZE);
        unsafe { Vec::set_len(&mut self.inner, new_len) }
    }
}

unsafe impl<A> ::bytes::BufMut for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    unsafe fn advance_mut(&mut self, cnt: usize) {
        let len = self.len();
        if cfg!(debug_assertions) {
            let remaining = self.capacity() - len;
            debug_assert!(remaining >= cnt);
        }

        let new_len = len + cnt;
        unsafe { self.set_len(new_len) };
    }

    fn chunk_mut(&mut self) -> &mut ::bytes::buf::UninitSlice {
        self.reserve(fs::PAGE_USIZE);

        let len = self.len();

        let ptr = self.as_mut_ptr();
        let remaining = self.capacity() - len;
        unsafe { ::bytes::buf::UninitSlice::from_raw_parts_mut(ptr.add(len), remaining) }
    }

    #[inline]
    fn remaining_mut(&self) -> usize {
        // Unbounded
        isize::MAX as usize - self.len()
    }
}

impl PagedBytesMut {
    /// Create a new [PagedBytesMut] with given dirty heap-allocated space.
    ///
    #[inline]
    pub fn new(len: usize) -> Self {
        let alloc = Global;
        Self::new_in(len, alloc)
    }
}

impl<A> PagedBytesMut<A>
where
    A: Allocator,
{
    /// Create a new [PagedBytesMut] with given allocator.
    ///
    pub fn new_in(len: usize, alloc: A) -> Self {
        let capacity = len.div_ceil(fs::PAGE_USIZE);
        let inner = Vec::with_capacity_in(capacity, alloc);
        Self { inner, len }
    }

    fn from_slice(value: &[u8], alloc: A) -> Self {
        let len = value.len();
        let capacity = len.div_ceil(fs::PAGE_USIZE);
        let mut inner: Vec<PageBuf, A> = Vec::with_capacity_in(capacity, alloc);

        let src = value.as_ptr();
        let dst = inner.as_mut_ptr().cast();
        unsafe { ptr::copy_nonoverlapping(src, dst, len) };

        Self { inner, len }
    }
}

pub trait BufIter<'a> {
    type Item: Buf + ?Sized + 'a;

    type Iter: Iterator<Item = &'a Self::Item>;

    fn iter(&'a self) -> Self::Iter;
}

pub trait BufIterMut<'a>
where
    Self: BufIter<'a>,
    Self::Item: BufMut,
{
    type IterMut: Iterator<Item = &'a mut Self::Item>;

    fn iter_mut(&'a mut self) -> Self::IterMut;
}

impl<'a, B> BufIter<'a> for [B]
where
    B: Buf + 'a,
{
    type Item = B;
    type Iter = slice::Iter<'a, Self::Item>;

    #[inline]
    fn iter(&'a self) -> Self::Iter {
        <[B]>::iter(self)
    }
}

impl<'a, B> BufIterMut<'a> for [B]
where
    B: BufMut + 'a,
{
    type IterMut = slice::IterMut<'a, Self::Item>;

    fn iter_mut(&'a mut self) -> Self::IterMut {
        <[B]>::iter_mut(self)
    }
}

impl<'a, B> BufIter<'a> for Vec<B>
where
    B: Buf + 'a,
{
    type Item = B;
    type Iter = slice::Iter<'a, Self::Item>;

    #[inline]
    fn iter(&'a self) -> Self::Iter {
        self.as_slice().iter()
    }
}

impl<'a, B> BufIterMut<'a> for Vec<B>
where
    B: BufMut + 'a,
{
    type IterMut = slice::IterMut<'a, Self::Item>;

    fn iter_mut(&'a mut self) -> Self::IterMut {
        self.as_mut_slice().iter_mut()
    }
}

pub trait Ring {
    type Size: AtomicPrimitive;

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == Self::Size::ZERO
    }

    fn len(&self) -> Self::Size;

    /// # Safety
    ///
    /// - The ring should not be full.
    ///
    #[must_use]
    unsafe fn tail_ptr(&self) -> *mut Self::Size;
}

pub trait RingExt
where
    Self: Ring,
{
    /// Return the index of tail.
    ///
    /// # Safety
    ///
    /// - The ring should not be full.
    /// - The ring should not be shared across threads.
    /// - The count and ordering should be valid.
    ///
    #[inline]
    unsafe fn advance(&self, count: Self::Size) {
        // SAFETY: The safety is handled by the caller.
        unsafe {
            let ptr = self.tail_ptr();
            let val = *ptr;
            *ptr = <Self::Size as Primitive>::wrapping_add(val, count)
        }
    }

    /// Return the index of tail.
    ///
    /// # Safety
    ///
    /// - The ring should not be full.
    /// - The count and ordering should be valid.
    ///
    #[inline]
    unsafe fn atomic_advance(&self, count: Self::Size, order: atomic::Ordering)
    where
        Self::Size: AtomicPrimitive + FromAtomicPrimitive,
    {
        // SAFETY: The safety is handled by the caller.
        unsafe {
            let val = self.atomic_tail();
            <Self::Size as AtomicPrimitive>::fetch_add(val, count, order);
        }
    }

    /// Return the index of tail.
    ///
    /// # Safety
    ///
    /// - The ring should not be full.
    ///
    #[inline]
    #[must_use]
    unsafe fn atomic_tail(&self) -> &atomic::Atomic<Self::Size>
    where
        Self::Size: FromAtomicPrimitive,
    {
        // SAFETY: The safety is handled by the caller.
        unsafe { <Self::Size as FromAtomicPrimitive>::from_ptr(self.tail_ptr()) }
    }

    /// Return the index of tail.
    ///
    /// # Safety
    ///
    /// - The ring should not be full.
    /// - The ring should not be shared across threads.
    ///
    #[inline]
    #[must_use]
    unsafe fn tail(&self) -> Self::Size {
        // SAFETY: The safety is handled by the caller.
        unsafe { *self.tail_ptr() }
    }
}

impl<T> RingExt for T where Self: Ring {}
