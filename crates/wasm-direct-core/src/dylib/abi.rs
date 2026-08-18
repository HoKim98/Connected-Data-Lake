#[cfg(feature = "runtime")]
extern crate alloc;

use core::{
    alloc::{Layout, LayoutError},
    ffi::c_void,
    fmt,
    marker::PhantomData,
    ptr,
};

#[cfg(feature = "runtime")]
use alloc::vec::Vec;

use zerocopy::{Immutable, KnownLayout};

use crate::{
    buf::{Buf, BufMut},
    error::{Error, bail},
    primitive::{BigPrimitive, Primitive, ShortPrimitive},
};

/// A guest memory boundary.
#[cfg(feature = "runtime")]
#[thread_local]
pub static CURRENT_GUEST: GuestModuleContext = GuestModuleContext::null();

/// A guest future's poll state.
#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum GuestPoll {
    Pending,
    Ready,
    Trap,
}

const impl<T> From<T> for GuestPoll
where
    T: [const] Primitive,
{
    #[inline]
    fn from(value: T) -> Self {
        if value == T::ZERO {
            Self::Pending
        } else {
            Self::Ready
        }
    }
}

/// Confirms that the corresponding value has been mapped to the host.
#[derive(Copy, Clone)]
#[repr(transparent)]
pub struct AssertHost<T>(pub T);

impl<T> fmt::Debug for AssertHost<T>
where
    T: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> fmt::Display for AssertHost<T>
where
    T: fmt::Display,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> fmt::LowerHex for AssertHost<T>
where
    T: fmt::LowerHex,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> fmt::UpperHex for AssertHost<T>
where
    T: fmt::UpperHex,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A FFI-compatible guest's memory pointer.
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct GuestPtr<U = AssertHost<usize>>(U);

/// A FFI-compatible guest's memory slice.
#[repr(C)]
pub struct GuestSlice<T, U = AssertHost<usize>> {
    item: PhantomData<T>,
    data: U,
    len: U,
}

impl<T, U> Copy for GuestSlice<T, U> where U: Copy {}

impl<T, U> Clone for GuestSlice<T, U>
where
    U: Clone,
{
    #[inline]
    fn clone(&self) -> Self {
        Self {
            item: PhantomData,
            data: self.data.clone(),
            len: self.len.clone(),
        }
    }
}

impl<T, U> fmt::Debug for GuestSlice<T, U>
where
    U: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSlice")
            .field("data", &self.data)
            .field("len", &self.len)
            .finish()
    }
}

#[cfg(all(feature = "runtime", feature = "serde"))]
impl<'de, T> ::serde::de::Deserialize<'de> for GuestSlice<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: ::serde::de::Deserializer<'de>,
    {
        #[derive(::serde::Deserialize)]
        struct Template {
            base: ::byte_unit::Byte,
            len: ::byte_unit::Byte,
        }

        // parse
        let Template { base, len } = Template::deserialize(deserializer)?;
        let data = base.as_u64().to_usize();
        let len = len.as_u64().to_usize();

        // validate
        let guest = GuestSlice {
            item: PhantomData,
            data,
            len,
        };
        match guest.to_host() {
            Ok(host) => Ok(host),
            Err(error) => Err(::serde::de::Error::custom(error)),
        }
    }
}

impl<T, U> GuestSlice<T, AssertHost<U>>
where
    U: BigPrimitive,
{
    /// Creates a new [`GuestSlice`] with given immutable `data` and `len`.
    ///
    /// # Safety
    ///
    /// The `data` pointer and `len` must be valid.
    #[inline]
    pub unsafe fn from_raw_parts(data: *const T, len: U) -> Self {
        let data = data.expose_provenance();
        Self {
            item: PhantomData,
            data: AssertHost(U::from_usize(data)),
            len: AssertHost(len),
        }
    }

    /// Creates a new [`GuestSlice`] with given immutable `buf`.
    #[inline]
    pub fn from_ref<B>(buf: B) -> Self
    where
        B: Buf<Item = T>,
    {
        let data = buf.as_ptr();
        let len = U::from_usize(buf.len());
        // SAFETY: valid data pointer and length
        unsafe { Self::from_raw_parts(data, len) }
    }
}

impl<T, U> GuestSlice<T, U>
where
    U: Copy,
{
    /// Creates a new [`GuestSlice`] with given immutable guest `data` and
    /// `len`.
    #[inline]
    pub fn from_raw_parts_guest(data: U, len: U) -> Self {
        Self {
            item: PhantomData,
            data,
            len,
        }
    }

    /// Returns the size of slice.
    #[inline]
    pub const fn guest_len(&self) -> U {
        self.len
    }
}

impl<T, U> GuestSlice<T, AssertHost<U>>
where
    U: Copy,
{
    /// Returns the size of slice.
    #[inline]
    pub const fn host_len(&self) -> U {
        self.len.0
    }

    /// Forgets the memory layout.
    ///
    /// # Safety
    ///
    /// **This method must be called on guest!** If `to_guest` is called on host
    /// and then `to_host` is called again, the pointer that was pointing to
    /// host may be mapped back, which causes unexpected behavior.
    #[inline]
    pub const unsafe fn to_guest(&self) -> GuestSlice<T, U> {
        let &Self { item, data, len } = self;
        GuestSlice {
            item,
            data: data.0,
            len: len.0,
        }
    }
}

const impl<T, U> Buf for GuestSlice<T, AssertHost<U>>
where
    U: [const] Primitive,
{
    type Item = T;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        // SAFETY: valid memory range
        ptr::with_exposed_provenance(unsafe {
            self.data.0.to_usize_unchecked()
        })
    }

    #[inline]
    fn len(&self) -> usize {
        // SAFETY: valid memory range
        unsafe { self.host_len().to_usize_unchecked() }
    }
}

const impl<T, U> BufMut for GuestSlice<T, AssertHost<U>>
where
    U: [const] Primitive,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut Self::Item {
        // SAFETY: valid memory range
        ptr::with_exposed_provenance_mut(unsafe {
            self.data.0.to_usize_unchecked()
        })
    }
}

#[cfg(feature = "runtime")]
impl<T, U> GuestSlice<T, U>
where
    U: ShortPrimitive,
{
    /// Maps memory space to the host.
    #[inline]
    pub fn to_host(&self) -> Result<GuestSlice<T, AssertHost<U>>, Error> {
        // SAFETY: We must perform a check before entering the data
        let layout = unsafe { CURRENT_GUEST.memory.as_ref_unchecked() };
        self.to_host_with(layout)
    }

    /// Maps memory space to the host with given guest memory `layout`.
    #[inline]
    pub(crate) fn to_host_with(
        &self,
        layout: &GuestModuleLayout,
    ) -> Result<GuestSlice<T, AssertHost<U>>, Error> {
        // validate
        // SAFETY: impl T: Copy
        let &Self { item, data, len } = self;
        let data = unsafe { layout.map_slice::<T, U>(data, len)? };

        // SAFETY: valid host pointer
        let data = unsafe {
            U::from_usize_unchecked(data.as_ptr().expose_provenance())
        };

        // return
        Ok(GuestSlice {
            item,
            data: AssertHost(data),
            len: AssertHost(len),
        })
    }
}

/// A guest future's memory layout.
#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, PartialEq, Eq)]
pub struct GuestLayout<T = usize> {
    size: T,
    align: T,
}

const impl From<Layout> for GuestLayout {
    #[inline]
    fn from(value: Layout) -> Self {
        Self {
            size: value.size(),
            align: value.align(),
        }
    }
}

impl<T> GuestLayout<T> {
    /// Creates a new [`GuestLayout`] with given `size` and `align`.
    ///
    /// # Safety
    ///
    /// - `align` must not be zero.
    /// - `align` must be a power of two.
    /// - `size`, when rounded up to the nearest multiple of `align`, must not
    ///   overflow `isize` (i.e., the rounded value must be less than or equal
    ///   to `isize::MAX`).
    #[inline]
    pub const unsafe fn new_unchecked(size: T, align: T) -> Self {
        Self { size, align }
    }

    /// Returns the memory alignment.
    #[inline]
    pub const fn align(&self) -> &T {
        &self.align
    }

    #[inline]
    pub const fn get(&self) -> Result<Layout, LayoutError>
    where
        T: [const] ShortPrimitive,
    {
        let &Self { size, align } = self;
        let size = size.to_usize();
        let align = align.to_usize();
        Layout::from_size_align(size, align)
    }

    /// # Safety
    ///
    /// The validation must be called ahead.
    #[inline]
    pub const unsafe fn get_unchecked(&self) -> Layout
    where
        T: [const] ShortPrimitive,
    {
        let &Self { size, align } = self;
        let size = size.to_usize();
        let align = align.to_usize();
        unsafe { Layout::from_size_align_unchecked(size, align) }
    }

    #[inline]
    pub const fn to_native(self) -> GuestLayout
    where
        T: [const] ShortPrimitive,
    {
        GuestLayout {
            size: self.size.to_usize(),
            align: self.align.to_usize(),
        }
    }

    /// Returns the memory size.
    pub const fn size(&self) -> &T {
        &self.size
    }
}

/// A guest future's memory layout.
#[derive(Copy, Debug, KnownLayout, Immutable)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(C)]
pub struct GuestFutureLayout<T = usize> {
    future: GuestLayout<T>,
    params: GuestLayout<T>,
    ret: GuestLayout<T>,
}

impl GuestFutureLayout {
    /// Creates a new [`GuestFutureLayout`] with given future memory layout.
    #[inline]
    pub const fn new(future: Layout, params: Layout, ret: Layout) -> Self {
        Self {
            future: future.into(),
            params: params.into(),
            ret: ret.into(),
        }
    }
}

impl<T> GuestFutureLayout<T> {
    /// Adds a `params` offset in bytes to a pointer.
    ///
    /// # Safety
    ///
    /// The memory layout must be validated ahead.
    pub const unsafe fn params_unchecked<U>(&self, base: *mut c_void) -> *mut U
    where
        T: [const] ShortPrimitive,
    {
        unsafe {
            let future = self.future.get_unchecked();
            let params = self.params.get_unchecked();

            let layout = future;
            let (_, offset) = layout.extend(params).unwrap_unchecked();
            base.byte_add(offset).cast::<U>()
        }
    }

    /// Adds a `ret` offset in bytes to a pointer.
    ///
    /// # Safety
    ///
    /// The memory layout must be validated ahead.
    pub const unsafe fn ret_unchecked<U>(&self, base: *mut c_void) -> *mut U
    where
        T: [const] ShortPrimitive,
    {
        unsafe {
            let future = self.future.get_unchecked();
            let params = self.params.get_unchecked();
            let ret = self.ret.get_unchecked();

            let layout = future;
            let (layout, _) = layout.extend(params).unwrap_unchecked();
            let (_, offset) = layout.extend(ret).unwrap_unchecked();
            base.byte_add(offset).cast::<U>()
        }
    }

    #[inline]
    pub const fn to_native(self) -> GuestFutureLayout
    where
        T: [const] ShortPrimitive,
    {
        GuestFutureLayout {
            future: self.future.to_native(),
            params: self.params.to_native(),
            ret: self.ret.to_native(),
        }
    }

    pub const fn validate(&self) -> Result<Layout, LayoutError>
    where
        T: [const] ShortPrimitive,
    {
        let future = self.future.get()?;
        let params = self.params.get()?;
        let ret = self.ret.get()?;

        let layout = future;
        let (layout, _) = layout.extend(params)?;
        let (layout, _) = layout.extend(ret)?;
        Ok(layout)
    }

    pub fn validate_typed<Params, Results>(&self) -> Result<Layout, Error>
    where
        T: ShortPrimitive,
    {
        let layout = self.validate()?;

        let expected = Layout::new::<Params>();
        let given = self.params.get()?;
        if expected.size() != given.size() || expected.align() != given.align()
        {
            bail!(InvalidInput, "invalid `parameters` type")
        }

        let expected = Layout::new::<Results>();
        let given = self.ret.get()?;
        if expected.size() != given.size() || expected.align() != given.align()
        {
            bail!(InvalidInput, "invalid `results` type")
        }

        Ok(layout)
    }
}

/// A guest module's memory layout.
#[cfg(feature = "runtime")]
#[derive(Copy, Clone, Debug)]
pub(crate) struct GuestModuleLayout {
    base: *const u8,
    borrows: *mut GuestBorrowTracker,
    layout: GuestLayout,
}

#[cfg(feature = "runtime")]
#[derive(Debug)]
struct GuestBorrowTracker {
    ranges: Vec<(usize, usize)>,
}

#[cfg(feature = "runtime")]
impl GuestBorrowTracker {
    #[inline]
    const fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    fn insert(&mut self, start: usize, len: usize) -> Result<(), Error> {
        if len == 0 {
            return Ok(());
        }
        let end = match start.checked_add(len) {
            Some(end) => end,
            None => bail!(OutOfMemory, "guest slice length overflow"),
        };
        if self.ranges.iter().any(|&(other_start, other_end)| {
            start < other_end && other_start < end
        }) {
            bail!(InvalidInput, "guest memory ranges overlap")
        }
        if self.ranges.try_reserve(1).is_err() {
            bail!(OutOfMemory, "cannot track guest memory range")
        }
        self.ranges.push((start, end));
        Ok(())
    }
}

#[cfg(feature = "runtime")]
impl GuestModuleLayout {
    #[inline]
    const fn null() -> Self {
        Self {
            base: ::core::ptr::null(),
            borrows: ::core::ptr::null_mut(),
            layout: GuestLayout { size: 0, align: 1 },
        }
    }

    #[inline]
    const unsafe fn end(&self) -> *const u8 {
        unsafe { self.base.byte_add(self.layout.size) }
    }

    #[inline]
    fn track(&self, data: *const u8, byte_len: usize) -> Result<(), Error> {
        if self.borrows.is_null() || byte_len == 0 {
            return Ok(());
        }
        // SAFETY: the exclusive scope owns this tracker on the current thread
        // until the installed guest-memory guard is dropped.
        unsafe {
            self.borrows
                .as_mut_unchecked()
                .insert(data.expose_provenance(), byte_len)
        }
    }

    /// Validates the given memory slice.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map<T, U>(&self, data: U) -> Result<&T, Error>
    where
        U: ShortPrimitive,
    {
        // SAFETY: We must perform a check before entering the data
        let offset = data.to_usize();
        unsafe {
            // Use the host memory layout AS-IS
            if self.base.is_null() {
                // Validate the layout
                let data = ptr::with_exposed_provenance::<T>(offset);
                if !data.is_aligned() {
                    bail!(InvalidInput, "unaligned pointer")
                }

                return Ok(data.as_ref_unchecked());
            }

            // Validate the pointer
            if self.base.expose_provenance().saturating_add(offset)
                >= self.end().expose_provenance()
            {
                bail!(OutOfMemory, "guest pointer went out of memory")
            }
            let data = self.base.byte_add(offset).cast::<T>();

            // Cast
            self.map_with_ptr(data)
        }
    }

    /// Validates the given memory slice without validating the pointer.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_with_ptr<T>(&self, data: *const T) -> Result<&T, Error> {
        // Validate the layout
        if !data.is_aligned() {
            bail!(InvalidInput, "unaligned pointer")
        }

        // SAFETY: We must perform a check before entering the data
        unsafe {
            // Use the host memory layout AS-IS
            if self.base.is_null() {
                return Ok(data.as_ref_unchecked());
            }

            // Validate the length
            let byte_len = size_of::<T>();
            if data.expose_provenance().saturating_add(byte_len)
                >= self.end().expose_provenance()
            {
                bail!(OutOfMemory, "guest slice went out of memory")
            }
            self.track(data.cast(), byte_len)?;

            Ok(data.as_ref_unchecked())
        }
    }

    /// Maps the given immutable memory slice to the host memory slice.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_slice<'a, T, U>(
        &self,
        data: U,
        len: U,
    ) -> Result<&'a [T], Error>
    where
        U: ShortPrimitive,
    {
        use core::{ptr, slice};

        // SAFETY: We must perform a check before entering the data
        let offset = data.to_usize();
        unsafe {
            // Use the host memory layout AS-IS
            if self.base.is_null() {
                // Validate the layout
                let data = ptr::with_exposed_provenance::<T>(offset);
                if !data.is_aligned() {
                    bail!(InvalidInput, "unaligned pointer")
                }

                let len = len.to_usize();
                return Ok(slice::from_raw_parts(data, len));
            }

            // Validate the pointer
            if self.base.expose_provenance().saturating_add(offset)
                >= self.end().expose_provenance()
            {
                bail!(OutOfMemory, "guest pointer went out of memory")
            }
            let data = self.base.byte_add(offset).cast::<T>();

            // Cast
            self.map_slice_with_ptr(data, len)
        }
    }

    /// Maps the given immutable memory slice to the host memory slice without
    /// validating the pointer.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_slice_with_ptr<'a, T, U>(
        &self,
        data: *const T,
        len: U,
    ) -> Result<&'a [T], Error>
    where
        U: ShortPrimitive,
    {
        // Validate the layout
        if !data.is_aligned() {
            bail!(InvalidInput, "unaligned pointer")
        }

        // SAFETY: We must perform a check before entering the data
        unsafe {
            // Use the host memory layout AS-IS
            if self.base.is_null() {
                return Ok(::core::slice::from_raw_parts(data, len.to_usize()));
            }

            // Validate the length
            let byte_len = size_of::<T>().saturating_mul(len.to_usize());
            if data.expose_provenance().saturating_add(byte_len)
                >= self.end().expose_provenance()
            {
                bail!(OutOfMemory, "guest slice went out of memory")
            }
            self.track(data.cast(), byte_len)?;

            // Cast
            Ok(::core::slice::from_raw_parts(data, len.to_usize()))
        }
    }
}

/// A current guest module's context.
#[cfg(feature = "runtime")]
pub struct GuestModuleContext {
    memory: ::core::cell::UnsafeCell<GuestModuleLayout>,
}

#[cfg(feature = "runtime")]
struct GuestModuleContextGuard<'a> {
    inner: &'a GuestModuleContext,
}

#[cfg(feature = "runtime")]
impl Drop for GuestModuleContextGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The guard exclusively owns the installed thread-local
        // context until it is dropped.
        unsafe {
            *self.inner.memory.as_mut_unchecked() = GuestModuleLayout::null()
        }
    }
}

#[cfg(feature = "runtime")]
impl GuestModuleContext {
    #[inline]
    const fn null() -> Self {
        Self {
            memory: ::core::cell::UnsafeCell::new(GuestModuleLayout::null()),
        }
    }

    unsafe fn with_memory_inner<F, R>(
        &self,
        base: *const u8,
        layout: GuestLayout,
        borrows: *mut GuestBorrowTracker,
        f: F,
    ) -> Result<R, Error>
    where
        F: FnOnce() -> R,
    {
        let allocation = layout.get()?;
        if base.is_null() {
            bail!(InvalidInput, "guest memory base is null")
        }
        if allocation.size() == 0 {
            bail!(InvalidInput, "guest memory is empty")
        }
        if !base.expose_provenance().is_multiple_of(allocation.align()) {
            bail!(InvalidInput, "guest memory base is unaligned")
        }

        // SAFETY: The caller owns this execution context exclusively.
        let memory = unsafe { self.memory.as_mut_unchecked() };
        if !memory.base.is_null() {
            bail!(AlreadyExists, "another guest memory scope is active")
        }
        *memory = GuestModuleLayout {
            base,
            borrows,
            layout,
        };
        let guard = GuestModuleContextGuard { inner: self };

        let result = f();
        drop(guard);
        Ok(result)
    }

    /// Calls a closure with the given fixed guest memory boundary.
    ///
    /// The boundary is removed before this method returns or unwinds. Nested
    /// boundaries are rejected so two guest allocations can never be active
    /// in the same execution context.
    ///
    /// # Safety
    ///
    /// - `base` must point to the allocation described by `layout`.
    /// - The allocation must remain fixed and exclusively owned for the whole
    ///   closure call.
    /// - References and pointers mapped through this context must not escape
    ///   the closure.
    /// - Without thread-local storage, the caller must also exclude concurrent
    ///   access to this context.
    pub unsafe fn with_memory<F, R>(
        &self,
        base: *const u8,
        layout: GuestLayout,
        f: F,
    ) -> Result<R, Error>
    where
        F: FnOnce() -> R,
    {
        unsafe {
            self.with_memory_inner(base, layout, ::core::ptr::null_mut(), f)
        }
    }

    /// Calls a closure whose mapped pointers may outlive the context boundary.
    ///
    /// The boundary itself is still removed before this method returns or
    /// unwinds. This variant exists only for a host work owner that can retain
    /// the complete fixed allocation until every spawned child is drained.
    ///
    /// # Safety
    ///
    /// - `base` must point to the allocation described by `layout`.
    /// - The allocation must remain fixed and exclusively owned until every
    ///   pointer mapped by `f` is unreachable, including after `f` returns.
    /// - The caller must abort and drain all spawned work before deallocating
    ///   or dropping the allocation.
    /// - Without thread-local storage, the caller must also exclude concurrent
    ///   access to this context.
    pub unsafe fn with_escaping_memory<F, R>(
        &self,
        base: *const u8,
        layout: GuestLayout,
        f: F,
    ) -> Result<R, Error>
    where
        F: FnOnce() -> R,
    {
        unsafe {
            self.with_memory_inner(base, layout, ::core::ptr::null_mut(), f)
        }
    }

    /// Calls a closure whose mapped ranges must be mutually disjoint.
    ///
    /// `reserved_offset..reserved_offset + reserved_len` is registered before
    /// the closure runs. Every later [`GuestModuleContext::map`] or
    /// [`GuestModuleContext::map_slice`] rejects a range that overlaps it or a
    /// previously mapped range. This is intended for generated interfaces that
    /// retain several mutable nested guest-memory regions asynchronously.
    ///
    /// # Safety
    ///
    /// The requirements of [`GuestModuleContext::with_escaping_memory`] apply.
    /// In addition, every retained range must be obtained through this context;
    /// the closure must not construct an unchecked guest pointer.
    pub unsafe fn with_exclusive_escaping_memory<F, R>(
        &self,
        base: *const u8,
        layout: GuestLayout,
        reserved_offset: usize,
        reserved_len: usize,
        f: F,
    ) -> Result<R, Error>
    where
        F: FnOnce() -> R,
    {
        let allocation = layout.get()?;
        let reserved_end = match reserved_offset.checked_add(reserved_len) {
            Some(end) if end <= allocation.size() => end,
            _ => bail!(OutOfMemory, "reserved guest range is out of memory"),
        };
        if base.is_null() {
            bail!(InvalidInput, "guest memory base is null")
        }
        let mut borrows = GuestBorrowTracker::new();
        borrows.insert(
            base.wrapping_add(reserved_offset).expose_provenance(),
            reserved_end - reserved_offset,
        )?;
        unsafe { self.with_memory_inner(base, layout, &raw mut borrows, f) }
    }

    /// Validates the given memory slice.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map<T, U>(&self, data: U) -> Result<&T, Error>
    where
        U: ShortPrimitive,
    {
        // SAFETY: We must perform a check before entering the data
        unsafe {
            let memory = self.memory.as_ref_unchecked();
            memory.map(data)
        }
    }

    /// Validates the given memory slice without validating the pointer.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_with_ptr<T>(&self, data: *const T) -> Result<&T, Error> {
        // SAFETY: We must perform a check before entering the data
        unsafe {
            let memory = self.memory.as_ref_unchecked();
            memory.map_with_ptr(data)
        }
    }

    /// Maps the given immutable memory slice to the host memory slice.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_slice<'a, T, U>(
        &self,
        data: U,
        len: U,
    ) -> Result<&'a [T], Error>
    where
        U: ShortPrimitive,
    {
        // SAFETY: We must perform a check before entering the data
        unsafe {
            let memory = self.memory.as_ref_unchecked();
            memory.map_slice(data, len)
        }
    }

    /// Maps the given immutable memory slice to the host memory slice without
    /// validating the pointer.
    ///
    /// # Safety
    ///
    /// The actual data must be valid.
    #[inline]
    pub unsafe fn map_slice_with_ptr<'a, T, U>(
        &self,
        data: *const T,
        len: U,
    ) -> Result<&'a [T], Error>
    where
        U: ShortPrimitive,
    {
        // SAFETY: We must perform a check before entering the data
        unsafe {
            let memory = self.memory.as_ref_unchecked();
            memory.map_slice_with_ptr(data, len)
        }
    }
}

cfg_select! {
    any(
        feature = "dylib-wasm-wamr",
        feature = "dylib-wasm-wasmer",
        feature = "dylib-wasm-wasmtime",
    ) => {
        /// A current guest module's context builder.
        pub(crate) struct GuestModuleContextBuilder<'a, F, R>
        where
            F: FnOnce() -> R,
        {
            inner: &'a GuestModuleContext,
            f: F,
        }

        impl<'a, F, R> GuestModuleContextBuilder<'a, F, R>
        where
            F: FnOnce() -> R,
        {
            /// Calls a function with the given context.
            #[inline]
            pub(crate) fn call(self) -> R {
                (self.f)()
            }

            /// Configures the memory layout.
            #[inline]
            pub(crate) fn memory(
                self,
                base: *const u8,
                layout: GuestLayout,
            ) -> GuestModuleContextBuilder<'a, impl FnOnce() -> R, R> {
                let Self { inner, f } = self;

                let f = move || {
                    // SAFETY: Wasm engines pin and exclusively borrow their
                    // linear memory for this call.
                    match unsafe { inner.with_memory(base, layout, f) } {
                        Ok(result) => result,
                        Err(error) => panic!("{error}"),
                    }
                };

                GuestModuleContextBuilder { inner, f }
            }
        }

        impl GuestModuleContext {
            /// Creates a new [`GuestModuleContextBuilder`].
            #[inline]
            pub(crate) const fn with<'a, F, R>(
                &'a self,
                f: F,
            ) -> GuestModuleContextBuilder<'a, F, R>
            where
                F: FnOnce() -> R,
            {
                GuestModuleContextBuilder { inner: self, f }
            }
        }
    },
    _ => {},
}
