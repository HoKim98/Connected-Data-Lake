use std::{io, marker::PhantomData, mem, ptr, slice};

#[derive(Debug)]
pub struct Mmap {
    ptr: *mut u8,
    len: usize,
}

impl Mmap {
    /// Create a new private [Mmap].
    ///
    /// # Safety
    ///
    /// The length should be positive and power of 2.
    ///
    pub fn new_rw(len: usize) -> io::Result<Self> {
        // Validate the length
        debug_assert_ne!(len, 0, "length should be positive");
        let mmap_len = len.next_power_of_two();

        let addr = ptr::null_mut();
        let prot = ::libc::PROT_READ | ::libc::PROT_WRITE;
        let flags = {
            // NOTE: `MAP_ANONYMOUS` flag will wipes the whole bytes with `0`
            ::libc::MAP_ANONYMOUS | ::libc::MAP_PRIVATE
        };
        let fd = -1;
        let offset = 0;

        // SAFETY: Valid `[u8; len]`
        let ptr = unsafe { ::libc::mmap64(addr, mmap_len, prot, flags, fd, offset).cast() };
        if ptr as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.ptr.cast_const().cast()
    }

    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    #[inline]
    pub const fn as_mut_slice(&mut self) -> &mut [mem::MaybeUninit<u8>] {
        // SAFETY: Valid `&mut [u8; len]`
        unsafe { slice::from_raw_parts_mut(self.ptr.cast(), self.len) }
    }

    #[inline]
    pub const fn as_slice(&self) -> &[mem::MaybeUninit<u8>] {
        // SAFETY: Valid `&[u8; len]`
        unsafe { slice::from_raw_parts(self.ptr.cast(), self.len) }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }
}

impl Drop for Mmap {
    fn drop(&mut self) {
        let &mut Self { ptr, len } = self;

        // Free the mmap
        let addr = ptr.cast();
        let mmap_len = len.next_power_of_two();
        let ret = unsafe { ::libc::munmap(addr, mmap_len) };
        if ret < 0 {
            let error = io::Error::last_os_error();
            panic!("Failed to free a mmap: {error}")
        }
    }
}

#[derive(Debug)]
pub struct TypedMmap<T> {
    data: PhantomData<T>,
    inner: Mmap,
    len: usize,
}

impl<T> TypedMmap<T> {
    /// Create a new private [TypedMmap].
    ///
    /// # Safety
    ///
    /// The length should be positive.
    ///
    pub fn new_rw(len: usize) -> io::Result<Self> {
        Ok(Self {
            data: PhantomData,
            inner: Mmap::new_rw(size_of::<T>() * len)?,
            len,
        })
    }

    #[inline]
    pub const fn as_ptr(&self) -> *const T {
        self.inner.as_ptr().cast()
    }

    #[inline]
    pub const fn as_mut_ptr(&mut self) -> *mut T {
        self.inner.as_mut_ptr().cast()
    }

    #[inline]
    pub const fn as_mut_slice(&mut self) -> &mut [mem::MaybeUninit<T>] {
        // SAFETY: Valid `&mut [T; len]`
        unsafe { slice::from_raw_parts_mut(self.as_mut_ptr().cast(), self.len) }
    }

    #[inline]
    pub const fn as_slice(&self) -> &[mem::MaybeUninit<T>] {
        // SAFETY: Valid `&[T; len]`
        unsafe { slice::from_raw_parts(self.as_ptr().cast(), self.len) }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }
}
