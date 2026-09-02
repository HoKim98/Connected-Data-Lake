use core::{cell::UnsafeCell, fmt, mem};

use crate::{
    buf::{Buf, BufMut, ChunkedBufMut, ChunkedBufRef},
    dylib::abi::{AssertHost, GuestSlice},
    primitive::{BigPrimitive, Primitive, UnsignedPrimitive},
    result::Result,
};

/// A FFI-compatible upper ring which is polled by the external controllers.
#[derive(Debug)]
#[repr(C)]
pub struct RawGuestRing<T, U = T> {
    base: GuestSlice<mem::MaybeUninit<T>, U>,
    head: U,
    tail: U,
}

impl<T, U> Copy for RawGuestRing<T, AssertHost<U>> where U: Copy {}

impl<T, U> Clone for RawGuestRing<T, AssertHost<U>>
where
    U: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            head: self.head.clone(),
            tail: self.tail.clone(),
        }
    }
}

impl<T, U> RawGuestRing<T, AssertHost<U>> {
    /// Creates a new [`RawGuestRing`] with given base pointer and length.
    ///
    /// # Safety
    ///
    /// The base pointer and length must be valid.
    #[inline]
    unsafe fn from_raw_parts(base: *mut mem::MaybeUninit<T>, len: U) -> Self
    where
        U: BigPrimitive,
    {
        Self {
            base: unsafe { GuestSlice::from_raw_parts(base, len) },
            head: AssertHost(U::ZERO),
            tail: AssertHost(U::ZERO),
        }
    }

    /// Creates a new [`RawGuestRing`] with given raw buffer slice.
    ///
    /// # Safety
    ///
    /// The given memory `slice` must be valid.
    #[inline]
    pub unsafe fn from_raw_slice<B>(slice: &mut B) -> Option<Self>
    where
        B: BufMut<Item = mem::MaybeUninit<T>>,
        U: BigPrimitive,
    {
        let base = slice.as_mut_ptr();
        let len = U::from_usize(slice.len());
        unsafe { Some(Self::from_raw_parts(base, len)) }
    }
}

#[cfg(feature = "runtime")]
impl<T, U> RawGuestRing<T, U> {
    /// Creates a new [`RawGuestRing`] with given raw `guest` pointer.
    ///
    /// # Safety
    ///
    /// The `guest` pointer must be valid.
    #[inline]
    unsafe fn from_raw_guest<'a>(
        guest: *const UnsafeCell<Self>,
    ) -> Result<&'a UnsafeCell<Self>> {
        // validate the pointer
        let data = guest;
        unsafe { crate::dylib::abi::CURRENT_GUEST.map_with_ptr(data)? };

        // unwrap
        // SAFETY: valid memory layout
        Ok(unsafe { data.as_ref_unchecked() })
    }
}

#[cfg(feature = "runtime")]
impl<T, U> RawGuestRing<T, U>
where
    U: crate::primitive::ShortPrimitive,
{
    /// Maps memory space to the host.
    #[inline]
    pub fn to_host(&self) -> Result<RawGuestRing<T, AssertHost<U>>> {
        let &Self {
            ref base,
            head,
            tail,
        } = self;

        let base = base.to_host()?;
        let head = AssertHost(head);
        let tail = AssertHost(tail);
        Ok(RawGuestRing { base, head, tail })
    }
}

impl<T, U> RawGuestRing<T, AssertHost<U>>
where
    U: Copy,
{
    #[inline]
    const fn as_guest(
        this: &UnsafeCell<Self>,
    ) -> &UnsafeCell<RawGuestRing<T, U>> {
        // SAFETY: the corresponding value was mapped to the host
        unsafe {
            mem::transmute::<
                &UnsafeCell<RawGuestRing<T, AssertHost<U>>>,
                &UnsafeCell<RawGuestRing<T, U>>,
            >(this)
        }
    }
}

impl<T, U> RawGuestRing<T, AssertHost<U>>
where
    U: Copy,
{
    /// Returns the size of slice.
    #[inline]
    const fn host_len(&self) -> U {
        self.base.host_len()
    }
}

const impl<T, U> Buf for RawGuestRing<T, AssertHost<U>>
where
    U: [const] Primitive,
{
    type Item = mem::MaybeUninit<T>;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        Buf::as_ptr(&self.base)
    }

    #[inline]
    fn as_slice(&self) -> &[Self::Item] {
        Buf::as_slice(&self.base)
    }

    #[inline]
    fn len(&self) -> usize {
        Buf::len(&self.base)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        Buf::is_empty(&self.base)
    }
}

const impl<T, U> BufMut for RawGuestRing<T, AssertHost<U>>
where
    U: [const] Primitive,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        BufMut::as_mut_ptr(&mut self.base)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [Self::Item]
    where
        Self::Item: Sized,
    {
        BufMut::as_mut_slice(&mut self.base)
    }
}

/// An upper ring which is polled by the external controllers.
pub struct GuestRing<'a, T, U> {
    guest: &'a UnsafeCell<RawGuestRing<T, U>>,
    host: RawGuestRing<T, AssertHost<U>>,
    mask: U,
}

#[cfg(feature = "runtime")]
impl<'a, T, U> GuestRing<'a, T, U> {
    /// Creates a new [`GuestRing`] with given `raw` guest ring.
    ///
    /// # Safety
    ///
    /// The `guest` pointer must be valid.
    #[inline]
    pub unsafe fn from_guest(
        raw: *const UnsafeCell<RawGuestRing<T, U>>,
    ) -> Result<Self>
    where
        U: crate::primitive::ShortPrimitive + UnsignedPrimitive,
    {
        // validate guest memory region
        let guest = unsafe { RawGuestRing::from_raw_guest(raw)? };

        // validate host memory region
        let host = unsafe { guest.as_ref_unchecked().to_host()? };

        // wrap
        Self::from_raw(guest, host)
    }
}

impl<'a, T, U> GuestRing<'a, T, U> {
    /// Creates a new [`GuestRing`] with given `raw` host ring.
    #[inline]
    pub fn from_host(
        raw: &'a mut UnsafeCell<RawGuestRing<T, AssertHost<U>>>,
    ) -> Result<Self>
    where
        U: UnsignedPrimitive,
    {
        let host = *raw.get_mut();
        let guest = RawGuestRing::as_guest(raw);
        Self::from_raw(guest, host)
    }

    /// Creates a new [`GuestRing`] with given raw ring pair.
    #[inline]
    fn from_raw(
        guest: &'a UnsafeCell<RawGuestRing<T, U>>,
        host: RawGuestRing<T, AssertHost<U>>,
    ) -> Result<Self>
    where
        U: UnsignedPrimitive,
    {
        use crate::error::bail;

        // validate ring pair
        let guest_len = unsafe { guest.as_ref_unchecked().base.guest_len() };
        let len = host.host_len();
        debug_assert_eq!(guest_len, len);

        // validate the size
        if len == U::ZERO || !len.is_power_of_two() {
            bail!(InvalidInput, "ring size must be positive and power of two")
        }

        // wrap
        let mask = len - U::ONE;
        Ok(Self { guest, host, mask })
    }
}

impl<T, U> GuestRing<'_, T, U> {
    /// Returns a raw ring pointer.
    #[inline]
    pub const fn as_raw(&self) -> *const UnsafeCell<RawGuestRing<T, U>> {
        self.guest
    }

    #[inline]
    fn with<'a, F, R>(&'a self, f: F) -> R
    where
        F: FnOnce(&'a RawGuestRing<T, U>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let guest = unsafe { self.guest.as_ref_unchecked() };
        f(guest)
    }

    #[inline]
    fn with_mut<'a, F, R>(&'a mut self, f: F) -> R
    where
        F: FnOnce(&'a mut RawGuestRing<T, U>) -> R,
        R: 'a,
    {
        // SAFETY: thread-local access
        let guest = unsafe { self.guest.as_mut_unchecked() };
        f(guest)
    }
}

impl<T, U> fmt::Debug for GuestRing<'_, T, U>
where
    T: fmt::Debug,
    U: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestRing")
            .field("guest", &self.guest)
            .field("host", &self.host)
            .finish()
    }
}

impl<'a, T, U> ChunkedBufRef<U> for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    type Chunk = mem::MaybeUninit<T>;

    #[inline]
    fn capacity(&self) -> U {
        super::UpperRing::capacity(self)
    }

    #[inline]
    unsafe fn chunk_ref(&self, index: U) -> &Self::Chunk {
        debug_assert!(index < self.capacity());
        unsafe {
            let base = self.host.as_ptr().cast::<Self::Chunk>();
            base.add(index.to_usize_unchecked()).as_ref_unchecked()
        }
    }
}

impl<'a, T, U> ChunkedBufMut<U> for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    #[inline]
    unsafe fn chunk_mut(&mut self, index: U) -> &mut Self::Chunk {
        debug_assert!(index < self.capacity());
        unsafe {
            let base = self.host.as_mut_ptr().cast::<Self::Chunk>();
            base.add(index.to_usize_unchecked()).as_mut_unchecked()
        }
    }
}

unsafe impl<'a, T, U> super::super::SubmissionQueueRef for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    type SQTail = U;

    #[inline]
    fn capacity_tail(&self) -> Self::SQTail {
        super::UpperRing::capacity(self)
    }

    #[inline]
    fn mask_tail(&self) -> Self::SQTail {
        super::UpperRing::mask(self)
    }

    #[inline]
    fn tail(&self) -> Self::SQTail {
        self.with(|guest| guest.tail) & self.mask_tail()
    }

    #[inline]
    fn tail_mut(&mut self) -> &mut Self::SQTail {
        self.with_mut(|guest| &mut guest.tail)
    }

    #[inline]
    fn tail_mut_ptr(&mut self) -> *mut Self::SQTail {
        self.with_mut(|guest| &raw mut guest.tail)
    }

    #[inline]
    fn tail_ptr(&self) -> *const Self::SQTail {
        self.with(|guest| &raw const guest.tail)
    }

    #[inline]
    fn tail_raw(&self) -> &UnsafeCell<Self::SQTail> {
        // SAFETY: valid casting
        unsafe {
            self.tail_ptr()
                .cast::<UnsafeCell<Self::SQTail>>()
                .as_ref_unchecked()
        }
    }

    #[inline]
    fn tail_ref(&self) -> &Self::SQTail {
        self.with(|guest| &guest.tail)
    }
}

unsafe impl<'a, T, U> super::super::SubmissionQueue for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    type SQBuf = Self;

    #[inline]
    fn sq_buf(&self) -> &Self::SQBuf {
        self
    }

    #[inline]
    fn sq_buf_mut(&mut self) -> &mut Self::SQBuf {
        self
    }
}

unsafe impl<'a, T, U> super::super::SubmissionQueueTxRef for GuestRing<'a, T, U> where
    U: UnsignedPrimitive
{
}

unsafe impl<'a, T, U> super::super::SubmissionQueueTx for GuestRing<'a, T, U> where
    U: UnsignedPrimitive
{
}

unsafe impl<'a, T, U> super::super::CompletionQueueRef for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    type CQHead = U;

    #[inline]
    fn capacity_head(&self) -> Self::CQHead {
        super::UpperRing::capacity(self)
    }

    #[inline]
    fn mask_head(&self) -> Self::CQHead {
        super::UpperRing::mask(self)
    }

    #[inline]
    fn head(&self) -> Self::CQHead {
        self.with(|guest| guest.head) & self.mask_head()
    }

    #[inline]
    fn head_mut(&mut self) -> &mut Self::CQHead {
        self.with_mut(|guest| &mut guest.head)
    }

    #[inline]
    fn head_mut_ptr(&mut self) -> *mut Self::CQHead {
        self.with_mut(|guest| &raw mut guest.head)
    }

    #[inline]
    fn head_ptr(&self) -> *const Self::CQHead {
        self.with(|guest| &raw const guest.head)
    }

    #[inline]
    fn head_raw(&self) -> &UnsafeCell<Self::CQHead> {
        // SAFETY: valid casting
        unsafe {
            self.head_ptr()
                .cast::<UnsafeCell<Self::CQHead>>()
                .as_ref_unchecked()
        }
    }

    #[inline]
    fn head_ref(&self) -> &Self::CQHead {
        self.with(|guest| &guest.head)
    }
}

unsafe impl<'a, T, U> super::super::CompletionQueue for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    type CQBuf = Self;

    #[inline]
    fn cq_buf(&self) -> &Self::CQBuf {
        self
    }

    #[inline]
    fn cq_buf_mut(&mut self) -> &mut Self::CQBuf {
        self
    }
}

unsafe impl<'a, T, U> super::super::CompletionQueueRxRef for GuestRing<'a, T, U> where
    U: UnsignedPrimitive
{
}

unsafe impl<'a, T, U> super::super::CompletionQueueRx for GuestRing<'a, T, U> where
    U: UnsignedPrimitive
{
}

unsafe impl<'a, T, U> super::UpperRing for GuestRing<'a, T, U>
where
    U: UnsignedPrimitive,
{
    #[inline]
    fn capacity(&self) -> Self::SQTail {
        let len = self.host.host_len();
        debug_assert!(len > U::ZERO && len.is_power_of_two());
        len
    }

    #[inline]
    fn mask(&self) -> Self::SQTail {
        let len = self.host.host_len();
        debug_assert!(len > U::ZERO && len.is_power_of_two());
        debug_assert!(self.mask + U::ONE == len);
        self.mask
    }
}
