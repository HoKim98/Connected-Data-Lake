#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::{alloc::Global, boxed::Box, vec::Vec};
#[cfg(feature = "alloc")]
use core::{
    alloc::{Allocator, Layout},
    ffi::c_void,
    fmt,
    marker::PhantomData,
    ops,
};
use core::{mem, ptr, slice};

#[cfg(feature = "alloc")]
use crate::{error::bail, mem::PhyAddr, result::Result};
use crate::{page, primitive::ShortPrimitive};

pub const trait Buf {
    type Item: ?Sized;

    fn as_ptr(&self) -> *const Self::Item;

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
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

const impl<T> Buf for &T
where
    T: [const] Buf + ?Sized,
{
    type Item = T::Item;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        T::as_ptr(*self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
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

const impl<T> Buf for &mut T
where
    T: [const] Buf + ?Sized,
{
    type Item = T::Item;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        T::as_ptr(*self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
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

#[cfg(feature = "alloc")]
impl<T> Buf for Box<T>
where
    T: Buf + ?Sized,
{
    type Item = T::Item;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        T::as_ptr(Box::as_ref(self))
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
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

pub const trait BufMut: [const] Buf {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.as_ptr().cast_mut()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        let data = self.as_mut_ptr();
        let len = self.len();
        // SAFETY: Valid pointer and length
        unsafe { slice::from_raw_parts_mut(data, len) }
    }
}

const impl<T> BufMut for &mut T
where
    T: [const] BufMut + ?Sized,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        T::as_mut_ptr(*self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        T::as_mut_slice(*self)
    }
}

#[cfg(feature = "alloc")]
impl<T> BufMut for Box<T>
where
    T: BufMut + ?Sized,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        T::as_mut_ptr(Box::as_mut(self))
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        T::as_mut_slice(Box::as_mut(self))
    }
}

#[cfg(feature = "alloc")]
pub trait BufDyn<A = Global>: BufMut
where
    A: Allocator,
{
    #[inline]
    fn available(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    fn capacity(&self) -> usize;

    fn clear(&mut self);

    #[inline]
    #[must_use]
    fn extend_from_slice<'a>(&mut self, other: &'a [Self::Item]) -> Result<()>
    where
        Self::Item: Copy,
    {
        let suffix = self.try_extend_from_slice(other);
        match suffix {
            [] => Ok(()),
            _ => bail!(OutOfMemory, "cannot extend out of buffer's capacity"),
        }
    }

    #[inline]
    fn max_capacity(&self) -> Option<usize> {
        None
    }

    #[inline]
    fn push(&mut self, value: Self::Item)
    where
        Self::Item: Sized,
    {
        // reserve
        self.reserve(1);

        // write
        let len = self.len();
        unsafe { self.as_mut_ptr().add(1).write(value) };

        // set
        let new_len = len.saturating_add(1);
        unsafe { self.set_len(new_len) }
    }

    fn reserve(&mut self, additional: usize);

    #[inline]
    fn reserve_assumed(&mut self, additional: usize) {
        self.reserve(additional);

        // SAFETY: Valid length
        let new_len = self.len().saturating_add(additional);
        unsafe { self.set_len(new_len) }
    }

    /// # Safety
    ///
    /// - The `new_len` should be valid.
    unsafe fn set_len(&mut self, new_len: usize);

    #[inline]
    fn try_extend_from_slice<'a>(
        &mut self,
        other: &'a [Self::Item],
    ) -> &'a [Self::Item]
    where
        Self::Item: Copy,
    {
        // split
        let len = self.len();
        let count = match self.max_capacity() {
            Some(capacity) => {
                let available = capacity.saturating_sub(len);
                available.min(other.len())
            }
            None => other.len(),
        };
        let (prefix, suffix) = other.split_at(count);

        // reserve the space
        let additional = count.saturating_sub(self.capacity());
        if additional > 0 {
            self.reserve(additional)
        }
        let new_len = len + count;

        // SAFETY: valid slice
        let slice = unsafe {
            let data = self.as_mut_ptr().byte_add(len);
            slice::from_raw_parts_mut(data, count)
        };
        slice.copy_from_slice(prefix);

        // SAFETY: Valid length
        unsafe { self.set_len(new_len) };

        // return the remaining
        suffix
    }

    #[inline]
    fn try_reserve(&mut self, additional: usize) -> Result<()> {
        let offset = self.len();
        let end = offset.saturating_add(additional);
        if let Some(max) = self.max_capacity()
            && end > max
        {
            bail!(OutOfMemory, "buffer is full")
        } else {
            Ok(self.reserve(additional))
        }
    }

    #[inline]
    fn try_reserve_assumed(
        &mut self,
        additional: usize,
    ) -> Result<&mut [Self::Item]>
    where
        Self::Item: Copy,
    {
        let offset = self.len();
        let end = offset.saturating_add(additional);
        if let Some(max) = self.max_capacity()
            && end > max
        {
            bail!(OutOfMemory, "buffer is full")
        } else {
            self.reserve_assumed(additional);
            // SAFETY: valid length
            unsafe {
                let data = self.as_mut_ptr().add(offset);
                let len = additional;
                Ok(slice::from_raw_parts_mut(data, len))
            }
        }
    }
}

#[cfg(feature = "alloc")]
pub trait BufHeap<A = Global>: BufDyn<A>
where
    A: Allocator,
{
    fn allocator(&self) -> &A;

    fn with_capacity_in(capacity: usize, alloc: A) -> Self
    where
        Self: Sized;
}

const impl<T> Buf for [T] {
    type Item = T;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        <[Self::Item]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
        self
    }

    #[inline]
    fn is_empty(&self) -> bool {
        <[Self::Item]>::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        <[Self::Item]>::len(self)
    }
}

const impl<T> BufMut for [T] {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        <[Self::Item]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        self
    }
}

const impl<T, const N: usize> Buf for [T; N] {
    type Item = T;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        <[Self::Item]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
        self
    }

    #[inline]
    fn is_empty(&self) -> bool {
        <[Self::Item]>::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        <[Self::Item]>::len(self)
    }
}

const impl<T, const N: usize> BufMut for [T; N] {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        <[Self::Item]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        self
    }
}

#[cfg(feature = "alloc")]
const impl<T, A> Buf for Vec<T, A>
where
    A: Allocator,
{
    type Item = T;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        Vec::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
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

#[cfg(feature = "alloc")]
const impl<T, A> BufMut for Vec<T, A>
where
    A: Allocator,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        Vec::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        Vec::as_mut_slice(self)
    }
}

#[cfg(feature = "alloc")]
impl<T, A> BufHeap<A> for Vec<T, A>
where
    A: Allocator,
{
    #[inline]
    fn allocator(&self) -> &A {
        self.allocator()
    }

    #[inline]
    fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        Vec::with_capacity_in(capacity, alloc)
    }
}

#[cfg(feature = "alloc")]
impl<T, A> BufDyn<A> for Vec<T, A>
where
    A: Allocator,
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
    fn push(&mut self, value: Self::Item) {
        self.push(value)
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        Vec::reserve(self, additional)
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        unsafe { Vec::set_len(self, new_len) }
    }

    #[inline]
    fn try_extend_from_slice<'a>(
        &mut self,
        other: &'a [Self::Item],
    ) -> &'a [Self::Item]
    where
        Self::Item: Copy,
    {
        Vec::extend_from_slice(self, other);
        &[]
    }
}

#[cfg(feature = "bytes")]
impl Buf for ::bytes::Bytes {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        <[Self::Item]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
        &self[..]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        ::bytes::Bytes::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        ::bytes::Bytes::len(self)
    }
}

#[cfg(feature = "bytes")]
impl Buf for ::bytes::BytesMut {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        <[Self::Item]>::as_ptr(self)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item]
    where
        Self::Item: Sized,
    {
        &self[..]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        ::bytes::BytesMut::is_empty(self)
    }

    #[inline]
    fn len(&self) -> usize {
        ::bytes::BytesMut::len(self)
    }
}

#[cfg(feature = "bytes")]
impl BufMut for ::bytes::BytesMut {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        <[Self::Item]>::as_mut_ptr(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        &mut self[..]
    }
}

#[cfg(feature = "bytes")]
impl BufHeap<Global> for ::bytes::BytesMut {
    #[inline]
    fn allocator(&self) -> &Global {
        &Global
    }

    #[inline]
    fn with_capacity_in(capacity: usize, _: Global) -> Self {
        ::bytes::BytesMut::with_capacity(capacity)
    }
}

#[cfg(feature = "bytes")]
impl BufDyn<Global> for ::bytes::BytesMut {
    #[inline]
    fn capacity(&self) -> usize {
        ::bytes::BytesMut::capacity(self)
    }

    #[inline]
    fn clear(&mut self) {
        ::bytes::BytesMut::clear(self)
    }

    #[inline]
    fn push(&mut self, src: Self::Item) {
        ::bytes::BufMut::put_u8(self, src)
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        ::bytes::BytesMut::reserve(self, additional)
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        unsafe { ::bytes::BytesMut::set_len(self, new_len) }
    }

    #[inline]
    fn try_extend_from_slice<'a>(
        &mut self,
        src: &'a [Self::Item],
    ) -> &'a [Self::Item] {
        ::bytes::BufMut::put_slice(self, src);
        &[]
    }
}

pub const trait Chunk {
    type Value: ?Sized;

    /// # Safety
    ///
    /// The inner data should be initialized ahead.
    unsafe fn assume_init_mut(&mut self) -> &mut Self::Value;

    fn write(&mut self, value: Self::Value) -> &mut Self::Value
    where
        Self::Value: Sized;
}

const impl<T> Chunk for mem::MaybeUninit<T> {
    type Value = T;

    #[inline]
    unsafe fn assume_init_mut(&mut self) -> &mut Self::Value {
        unsafe { mem::MaybeUninit::assume_init_mut(self) }
    }

    #[inline]
    fn write(&mut self, value: Self::Value) -> &mut Self::Value
    where
        Self::Value: Sized,
    {
        mem::MaybeUninit::write(self, value)
    }
}

pub const trait ChunkedBufRef<U> {
    type Chunk: [const] Chunk + ?Sized;

    fn capacity(&self) -> U;

    /// Returns a borrowed chunk in given `index`.
    ///
    /// # Safety
    ///
    /// - The `index` should be valid.
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk;
}

pub const trait ChunkedBufMut<U>: [const] ChunkedBufRef<U> {
    /// Returns a mutable borrowed chunk in given `index`.
    ///
    /// # Safety
    ///
    /// - The `index` should be valid.
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk;
}

pub const trait ChunkedBufOwned<U>: [const] ChunkedBufMut<U> {
    /// Returns an owned chunk in given `index`.
    ///
    /// # Safety
    ///
    /// - The `index` should be valid.
    unsafe fn chunk(&self, index: U) -> Self::Chunk;
}

pub const trait ChunkedBuf<U>: [const] ChunkedBufRef<U> {
    /// Creates a new [ChunkedBuf] with given `capacity` and `chunk size`.
    fn with_capacity(capacity: U, chunk_size: U) -> Self
    where
        Self: Sized;
}

const impl<T, U> ChunkedBufRef<U> for *const mem::MaybeUninit<T>
where
    U: [const] ShortPrimitive,
{
    type Chunk = mem::MaybeUninit<T>;

    #[inline]
    fn capacity(&self) -> U {
        U::MAX
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        unsafe { self.add(index.to_usize()).as_ref_unchecked() }
    }
}

const impl<T, U> ChunkedBufRef<U> for *mut mem::MaybeUninit<T>
where
    U: [const] ShortPrimitive,
{
    type Chunk = mem::MaybeUninit<T>;

    #[inline]
    fn capacity(&self) -> U {
        U::MAX
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        unsafe { self.add(index.to_usize()).as_ref_unchecked() }
    }
}

const impl<T, U> ChunkedBufMut<U> for *mut mem::MaybeUninit<T>
where
    U: [const] ShortPrimitive,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        unsafe { self.add(index.to_usize()).as_mut_unchecked() }
    }
}

pub trait VolatileBuf {
    type Item: ?Sized;

    fn clone_from_slice_volatile(&mut self, src: &[Self::Item])
    where
        Self::Item: Clone;

    fn copy_from_slice_volatile(&mut self, src: &[Self::Item])
    where
        Self::Item: Copy;
}

impl<T> VolatileBuf for T
where
    T: BufMut + ?Sized,
{
    type Item = <Self as Buf>::Item;

    #[inline]
    fn clone_from_slice_volatile(&mut self, src: &[Self::Item])
    where
        Self::Item: Clone,
    {
        debug_assert!(
            self.len() == src.len(),
            "source slice length does not match destination slice length",
        );

        let dst = self.as_mut_ptr();

        for index in 0..src.len() {
            // SAFETY: Valid pointers and length
            unsafe {
                let dst = dst.byte_add(index);
                let src = src[index].clone();
                ptr::write_volatile(dst, src)
            }
        }
    }

    #[inline]
    fn copy_from_slice_volatile(&mut self, src: &[Self::Item])
    where
        Self::Item: Copy,
    {
        debug_assert!(
            self.len() == src.len(),
            "source slice length does not match destination slice length",
        );

        let dst = self.as_mut_ptr();

        for index in 0..src.len() {
            // SAFETY: Valid pointers and length
            unsafe {
                let dst = dst.byte_add(index);
                let src = src[index];
                ptr::write_volatile(dst, src)
            }
        }
    }
}

/// A unit page buffer.
#[derive(Copy)]
#[derive_const(Clone)]
#[repr(C, align(4096))]
pub struct PageBuf([u8; page::PAGE_SIZE]);

impl PageBuf {
    /// Creates a new zero-filled [`PageBuf`].
    #[inline]
    pub const fn zeroed() -> Self {
        Self([0; _])
    }
}

const impl Buf for PageBuf {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.0.as_ptr()
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item] {
        &self.0
    }

    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }
}

const impl BufMut for PageBuf {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.0.as_mut_ptr()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item] {
        &mut self.0
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone)]
pub struct PagedBytesMut<A: Allocator = Global> {
    inner: Vec<PageBuf, A>,
    len: usize,
}

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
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
                let length = len.div_ceil(page::PAGE_SIZE);
                let capacity = capacity.div_ceil(page::PAGE_SIZE);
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

#[cfg(feature = "alloc")]
impl<A> From<PagedBytesMut<A>> for Vec<u8, A>
where
    A: Allocator,
{
    #[inline]
    fn from(value: PagedBytesMut<A>) -> Self {
        let PagedBytesMut { inner, len: length } = value;
        let (ptr, _, capacity, alloc) = inner.into_raw_parts_with_alloc();
        let capacity = capacity * page::PAGE_SIZE;
        unsafe { Vec::from_raw_parts_in(ptr.cast(), length, capacity, alloc) }
    }
}

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
impl<A> ops::DerefMut for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

#[cfg(feature = "alloc")]
impl<A> fmt::Debug for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PagedBytesMut")
            .field("len", &self.len)
            .finish()
    }
}

#[cfg(feature = "alloc")]
const impl<A> Buf for PagedBytesMut<A>
where
    A: Allocator,
{
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        Vec::as_ptr(&self.inner).cast()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

#[cfg(feature = "alloc")]
const impl<A> BufMut for PagedBytesMut<A>
where
    A: Allocator,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        Vec::as_mut_ptr(&mut self.inner).cast()
    }
}

#[cfg(feature = "alloc")]
impl<A> BufDyn<A> for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    #[inline]
    fn capacity(&self) -> usize {
        Vec::capacity(&self.inner) * page::PAGE_SIZE
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
        Vec::clear(&mut self.inner)
    }

    #[inline]
    fn push(&mut self, src: Self::Item) {
        // Reserve
        let offset = self.len();
        self.reserve_assumed(1);
        self[offset] = src
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        let remaining = self.capacity() - self.len();
        if let Some(additional) = additional.checked_sub(remaining) {
            let additional = additional.div_ceil(page::PAGE_SIZE);
            Vec::reserve(&mut self.inner, additional)
        }
    }

    #[inline]
    unsafe fn set_len(&mut self, new_len: usize) {
        self.len = new_len;
        let new_len = new_len.div_ceil(page::PAGE_SIZE);
        unsafe { Vec::set_len(&mut self.inner, new_len) }
    }
}

#[cfg(feature = "alloc")]
impl<A> BufHeap<A> for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    #[inline]
    fn allocator(&self) -> &A {
        self.inner.allocator()
    }

    #[inline]
    fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        Self::new_in(capacity, alloc)
    }
}

#[cfg(feature = "bytes")]
unsafe impl<A> ::bytes::BufMut for PagedBytesMut<A>
where
    A: Allocator + Copy,
{
    #[inline]
    unsafe fn advance_mut(&mut self, cnt: usize) {
        let len = self.len();
        if cfg!(debug_assertions) {
            let remaining = self.capacity() - len;
            debug_assert!(remaining >= cnt);
        }

        let new_len = len + cnt;
        unsafe { self.set_len(new_len) };
    }

    #[inline]
    fn chunk_mut(&mut self) -> &mut ::bytes::buf::UninitSlice {
        self.reserve(page::PAGE_SIZE);

        let len = self.len();

        let ptr = self.as_mut_ptr();
        let remaining = self.capacity() - len;
        unsafe {
            ::bytes::buf::UninitSlice::from_raw_parts_mut(
                ptr.add(len),
                remaining,
            )
        }
    }

    #[inline]
    fn remaining_mut(&self) -> usize {
        // Unbounded
        isize::MAX.to_usize() - self.len()
    }
}

#[cfg(feature = "alloc")]
impl PagedBytesMut {
    /// Creates a new [PagedBytesMut] with given dirty heap-allocated space.
    #[inline]
    pub fn new(len: usize) -> Self {
        let alloc = Global;
        Self::new_in(len, alloc)
    }

    /// Creates a new [PagedBytesMut].
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        let alloc = Global;
        Self::with_capacity_in(capacity, alloc)
    }
}

#[cfg(feature = "alloc")]
impl<A> PagedBytesMut<A>
where
    A: Allocator,
{
    /// Creates a new [PagedBytesMut] with given dirty allocated space.
    #[inline]
    pub fn new_in(len: usize, alloc: A) -> Self {
        let mut bytes = Self::with_capacity_in(len, alloc);
        bytes.len = len;
        bytes
    }

    /// Creates a new [PagedBytesMut] with given allocator.
    #[inline]
    pub fn with_capacity_in(capacity: usize, alloc: A) -> Self {
        let capacity = capacity.div_ceil(page::PAGE_SIZE);
        let inner = Vec::with_capacity_in(capacity, alloc);
        Self { inner, len: 0 }
    }

    #[inline]
    fn from_slice(value: &[u8], alloc: A) -> Self {
        let len = value.len();
        let capacity = len.div_ceil(page::PAGE_SIZE);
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

    #[inline]
    fn iter_mut(&'a mut self) -> Self::IterMut {
        <[B]>::iter_mut(self)
    }
}

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
impl<'a, B> BufIterMut<'a> for Vec<B>
where
    B: BufMut + 'a,
{
    type IterMut = slice::IterMut<'a, Self::Item>;

    #[inline]
    fn iter_mut(&'a mut self) -> Self::IterMut {
        self.as_mut_slice().iter_mut()
    }
}

/// A dynamic-sized box in the heap.
#[cfg(feature = "alloc")]
pub struct DynBox {
    ptr: *mut u8,
    layout: Layout,
}

#[cfg(feature = "alloc")]
impl DynBox {
    /// Creates a new [`DynBox`] with given `layout`.
    #[inline]
    pub fn new(layout: Layout) -> Self {
        // allocate
        // SAFETY: valid layout
        let ptr = unsafe { alloc::alloc::alloc(layout) };

        // return
        Self { ptr, layout }
    }
}

#[cfg(feature = "alloc")]
impl DynBox {
    /// Returns an immutable data pointer.
    #[inline]
    pub const fn as_ptr(&self) -> *const c_void {
        self.ptr.cast::<c_void>().cast_const()
    }

    /// Returns a mutable data pointer.
    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut c_void {
        self.ptr.cast::<c_void>()
    }

    /// Returns a length in bytes.
    #[inline]
    pub const fn byte_len(&self) -> usize {
        self.layout.size()
    }
}

#[cfg(feature = "alloc")]
impl Drop for DynBox {
    #[inline]
    fn drop(&mut self) {
        let &mut Self { ptr, layout } = self;

        // deallocate
        // SAFETY: valid pointer and layout
        unsafe { alloc::alloc::dealloc(ptr, layout) }
    }
}

/// A DMA-capable and sliceable typed chunk of contiguous memory.
#[cfg(feature = "alloc")]
pub struct DMABuf<'a, T = u8, B = Box<dyn ::core::any::Any + 'a>, U = usize> {
    capacity: U,
    phys: PhyAddr,
    virt: *mut mem::MaybeUninit<T>,
    #[allow(dead_code)]
    data: B,
    parent: PhantomData<&'a ()>,
}

#[cfg(feature = "alloc")]
impl<T, B, U> fmt::Debug for DMABuf<'_, T, B, U>
where
    U: ShortPrimitive,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DMABuf")
            .field("phys", &self.phys)
            .field("ptr", &self.virt)
            .field("capacity", &self.capacity)
            .field("total_bytes", &self.total_bytes())
            .finish()
    }
}

#[cfg(feature = "alloc")]
impl DMABuf<'static, u8, DynBox> {
    /// Creates a new [DMABuf] with a raw buffer.
    #[inline]
    pub fn from_boxed(mut data: DynBox) -> Self {
        let capacity = data.byte_len();
        let phys = PhyAddr::null();
        let virt = data.as_mut_ptr().cast::<mem::MaybeUninit<u8>>();

        DMABuf {
            capacity,
            phys,
            virt,
            data,
            parent: PhantomData,
        }
    }

    /// Creates a new [DMABuf] with a heap memory, aligned with the chunk size.
    #[inline]
    pub fn new_heap(layout: Layout) -> Self {
        // allocate
        let data = DynBox::new(layout);

        // wrap
        Self::from_boxed(data)
    }
}

#[cfg(feature = "alloc")]
impl<B> DMABuf<'static, u8, B> {
    /// Creates a new [DMABuf] with a buffer whose lifetime is controlled via an
    /// explicit owner.
    #[inline]
    pub fn from_raw(mut data: B) -> Self
    where
        B: BufMut<Item = mem::MaybeUninit<u8>> + 'static,
    {
        let capacity = data.len();
        let phys = PhyAddr::null();
        let virt = data.as_mut_ptr().cast::<mem::MaybeUninit<u8>>();

        DMABuf {
            capacity,
            phys,
            virt,
            data,
            parent: PhantomData,
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a, T, B, U> DMABuf<'a, T, B, U>
where
    B: 'a,
{
    /// Adds an unsigned offset in bytes to a pointer.
    ///
    /// # Safety
    ///
    /// The count and data should be valid.
    #[inline]
    pub const unsafe fn byte_add<B2>(
        &self,
        count: usize,
        data: B2,
    ) -> DMABuf<'a, T, B2, U>
    where
        B2: 'a,
        U: Copy,
    {
        let &Self {
            capacity,
            phys,
            virt,
            data: _,
            parent,
        } = self;

        DMABuf {
            capacity,
            phys: unsafe { phys.byte_add(count) },
            virt: unsafe { virt.byte_add(count) },
            data,
            parent,
        }
    }

    /// Erases the type of inner data.
    #[inline]
    pub fn into_dyn(self) -> DMABuf<'a, T, Box<dyn ::core::any::Any + 'a>, U> {
        let Self {
            capacity,
            phys,
            virt,
            data,
            parent,
        } = self;

        DMABuf {
            capacity,
            phys,
            virt,
            data: Box::new(data),
            parent,
        }
    }
}

#[cfg(feature = "alloc")]
impl<'a, T, B, U> DMABuf<'a, T, B, U> {
    /// Returns the physical memory address.
    #[inline]
    pub const fn phy_addr(&self) -> PhyAddr {
        self.phys
    }

    /// Returns the mutable physical memory address.
    ///
    /// # Safety
    ///
    /// - The address should be valid and can be accessed by the DMA controller.
    #[inline]
    pub const fn phy_addr_mut(&mut self) -> &mut PhyAddr {
        &mut self.phys
    }

    #[inline]
    const fn total_bytes(&self) -> usize
    where
        U: [const] ShortPrimitive,
    {
        // SAFETY: The total bytes must be equal or less than `usize::MAX`.
        self.capacity.to_usize() * size_of::<T>()
    }

    /// Maps a virtual memory address into physical memory address.
    ///
    /// # Safety
    ///
    /// The `virt` must be a valid pointer.
    #[inline]
    pub unsafe fn virt_to_phy(&self, virt: *mut T) -> PhyAddr
    where
        U: ShortPrimitive,
    {
        let base = self.virt.cast::<T>();
        // SAFETY: Valid memory base
        let end = unsafe { base.byte_add(self.capacity.to_usize()) };

        // boundary check
        debug_assert!(virt >= base && virt < end, "invalid pointer");

        // SAFETY: Valid memory pointer
        unsafe { self.phys.byte_offset(virt.offset_from(base)) }
    }
}

#[cfg(feature = "alloc")]
const impl<T, B, U> Buf for DMABuf<'_, T, B, U>
where
    U: [const] ShortPrimitive,
{
    type Item = mem::MaybeUninit<T>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.virt.cast_const()
    }

    #[inline]
    fn len(&self) -> usize {
        self.capacity.to_usize()
    }
}

#[cfg(feature = "alloc")]
const impl<T, B, U> BufMut for DMABuf<'_, T, B, U>
where
    U: [const] ShortPrimitive,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        self.virt
    }
}

#[cfg(feature = "alloc")]
const impl<T, B, U> ChunkedBufRef<U> for DMABuf<'_, T, B, U>
where
    <Self as Buf>::Item: [const] Chunk + Sized,
    U: [const] ShortPrimitive,
{
    type Chunk = <Self as Buf>::Item;

    #[inline]
    fn capacity(&self) -> U {
        self.capacity
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        &self.as_slice()[index.to_usize()]
    }
}

#[cfg(feature = "alloc")]
const impl<T, B, U> ChunkedBufMut<U> for DMABuf<'_, T, B, U>
where
    <Self as Buf>::Item: [const] Chunk + Sized,
    U: [const] ShortPrimitive,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        &mut self.as_mut_slice()[index.to_usize()]
    }
}

#[cfg(feature = "alloc")]
const impl<T, B, U> ChunkedBufOwned<U> for DMABuf<'_, T, B, U>
where
    <Self as Buf>::Item: [const] Chunk + [const] Clone,
    U: [const] ShortPrimitive,
{
    #[inline]
    unsafe fn chunk(&self, index: U) -> Self::Chunk {
        let chunk = unsafe { self.chunk_ref(index) };
        chunk.clone()
    }
}

cfg_select! {
    all(feature = "mmap", unix) => {
        mod mmap {
            use super::*;

            use crate::{mmap, primitive::UnsignedPrimitive};

            pub type MmapDMABuf<'a, U = usize> = DMABuf<'a, u8, mmap::Mmap, U>;
            pub type TypedMmapDMABuf<'a, T, U = usize> =
                DMABuf<'a, T, mmap::TypedMmap<T, U>, U>;

            impl<T, B, U> DMABuf<'static, T, B, U>
            where
                B: BufMut<Item = mem::MaybeUninit<T>>,
                U: ShortPrimitive,
            {
                /// Creates a [DMABuf] space with given buffer and physical
                /// address.
                ///
                /// # Panics
                ///
                /// - Panics if the chunk size is bigger than `U::MAX`.
                /// - Panics if the capacity is different with the total
                ///   capacity.
                fn new(mut data: B, capacity: U, phys: PhyAddr) -> Self {
                    // Full range
                    debug_assert!(
                        size_of::<T>() <= U::MAX.to_usize(),
                        "too large chunk size"
                    );
                    debug_assert_eq!(
                        capacity.to_usize(),
                        data.len(),
                        "invalid capacity"
                    );
                    let virt = data.as_mut_ptr();

                    Self {
                        capacity,
                        phys,
                        virt,
                        data,
                        parent: PhantomData,
                    }
                }
            }

            #[cfg(all(feature = "mmap", unix))]
            impl DMABuf<'static, u8, mmap::Mmap> {
                /// Creates an anonymous [DMABuf] space with given capacity.
                pub fn anonymous(capacity: usize) -> Result<Self> {
                    let paging = mmap::MmapPaging::HugeTLB;
                    let data = mmap::Mmap::anonymous()
                        .capacity(capacity)
                        .lock()
                        .page(paging)
                        .populate()
                        .private()
                        .build()?;

                    // Full range
                    let phys = data.phy_addr();
                    Ok(Self::new(data, capacity, phys))
                }

                /// Creates a [DMABuf] space with given [mmap::Mmap] file path
                /// and capacity.
                pub async fn open(
                    path: crate::path::PathBuf,
                    capacity: usize,
                ) -> Result<Self> {
                    let paging = mmap::MmapPaging::HugeTLB;
                    let data = mmap::Mmap::open(path)
                        .capacity(capacity)
                        .lock()
                        .page(paging)
                        .populate()
                        .shared()
                        .build()?;

                    // Full range
                    let phys = data.phy_addr();
                    Ok(Self::new(data, capacity, phys))
                }
            }

            #[cfg(all(feature = "mmap", unix))]
            impl<T, U> DMABuf<'static, T, mmap::TypedMmap<T, U>, U>
            where
                U: ShortPrimitive + UnsignedPrimitive,
            {
                /// Creates a typed anonymous [DMABuf] space with given
                /// capacity.
                ///
                /// # Panics
                ///
                /// - Panics if the chunk size is bigger than `U::MAX`.
                pub fn anonymous_typed(capacity: U) -> Result<Self> {
                    let paging = mmap::MmapPaging::HugeTLB;
                    let data = mmap::TypedMmap::anonymous()
                        .capacity(capacity)
                        .lock()
                        .page(paging)
                        .populate()
                        .private()
                        .build()?;

                    // Full range
                    let phys = data.phy_addr();
                    Ok(Self::new(data, capacity, phys))
                }

                /// Creates a typed [DMABuf] space with given [mmap::Mmap] file
                /// path and capacity.
                ///
                /// # Panics
                ///
                /// - Panics if the chunk size is bigger than `U::MAX`.
                pub async fn open_typed(
                    path: crate::path::PathBuf,
                    capacity: U,
                ) -> Result<Self> {
                    let paging = mmap::MmapPaging::HugeTLB;
                    let data = mmap::TypedMmap::open(path)
                        .capacity(capacity)
                        .lock()
                        .page(paging)
                        .populate()
                        .shared()
                        .build()?;

                    // Full range
                    let phys = data.phy_addr();
                    Ok(Self::new(data, capacity, phys))
                }
            }
        }
        pub use self::mmap::{MmapDMABuf, TypedMmapDMABuf};
    },
    _ => {},
}

/// A DMA-capable and sliceable chunk of contiguous memory.
#[cfg(feature = "alloc")]
pub type Bytes<T = Box<dyn ::core::any::Any>> = DMABuf<'static, u8, T>;
