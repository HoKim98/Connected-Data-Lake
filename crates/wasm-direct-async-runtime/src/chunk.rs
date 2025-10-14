use std::{fmt, mem, slice, sync::atomic};

use crate::buf::Buf;

#[repr(C)]
pub(crate) struct ChunkVTable {
    /// fn(data, ptr, len)
    pub(crate) clone: unsafe fn(&atomic::AtomicPtr<()>, *const u8, usize) -> Chunk,
    /// fn(data, ptr, len)
    pub(crate) drop: unsafe fn(&mut atomic::AtomicPtr<()>, *const u8, usize),
}

pub struct Chunk<T = u8>
where
    T: 'static,
{
    pub(crate) data: atomic::AtomicPtr<()>,
    pub(crate) ptr: *const T,
    pub(crate) len: usize,
    pub(crate) vtable: &'static ChunkVTable,
}

unsafe impl<T> Send for Chunk<T> where T: Send + 'static {}
unsafe impl<T> Sync for Chunk<T> where T: Sync + 'static {}

impl<T> Clone for Chunk<T>
where
    T: Clone + 'static,
{
    #[inline]
    fn clone(&self) -> Self {
        unsafe {
            let ptr = self.ptr.cast();
            let mut chunk = (self.vtable.clone)(&self.data, ptr, self.len);
            // Align
            chunk.len /= size_of::<T>();
            mem::transmute(chunk)
        }
    }
}

impl<T> fmt::Debug for Chunk<T>
where
    T: 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chunk").field("len", &self.len).finish()
    }
}

impl<T> Drop for Chunk<T>
where
    T: 'static,
{
    #[inline]
    fn drop(&mut self) {
        let ptr = self.ptr.cast();
        unsafe { (self.vtable.drop)(&mut self.data, ptr, self.len) }
    }
}

impl<T> Chunk<T>
where
    T: 'static,
{
    #[inline]
    pub fn new_boxed(item: Box<T>) -> Self
    where
        T: Clone,
    {
        struct DynClone {
            /// fn(ptr, len)
            clone: unsafe fn(*const u8, usize) -> Chunk,
            /// fn(ptr)
            drop: unsafe fn(*const u8, usize),
        }

        unsafe fn dyn_clone<T>(ptr: *const u8, len: usize) -> Chunk
        where
            T: Clone + 'static,
        {
            {
                debug_assert_eq!(len, 1);
                let _ = len;
            }
            let item = unsafe { ptr.cast::<T>().as_ref_unchecked() };
            let item = Box::new(T::clone(item));
            let chunk = Chunk::new_boxed(item);
            unsafe { mem::transmute(chunk) }
        }

        unsafe fn dyn_drop<T>(ptr: *const u8, len: usize) {
            {
                debug_assert_eq!(len, 1);
                let _ = len;
            }
            let _ = unsafe { Box::from_raw(ptr.cast_mut().cast::<T>().as_mut_unchecked()) };
        }

        let data = DynClone {
            clone: dyn_clone::<T>,
            drop: dyn_drop::<T>,
        };

        unsafe fn chunk_clone(data: &atomic::AtomicPtr<()>, ptr: *const u8, len: usize) -> Chunk {
            unsafe {
                let data = (*data.as_ptr()).cast::<DynClone>();
                ((*data).clone)(ptr, len)
            }
        }

        unsafe fn chunk_drop(data: &mut atomic::AtomicPtr<()>, ptr: *const u8, len: usize) {
            unsafe {
                let data = Box::from_raw((*data.as_ptr()).cast::<DynClone>());
                (data.drop)(ptr, len)
            }
        }

        static VTABLE: ChunkVTable = ChunkVTable {
            clone: chunk_clone,
            drop: chunk_drop,
        };

        Self {
            data: atomic::AtomicPtr::new((Box::leak(Box::new(data)) as *mut DynClone).cast()),
            ptr: Box::leak(item),
            len: 1,
            vtable: &VTABLE,
        }
    }

    #[inline]
    pub fn new_unique(item: Box<T>) -> Self {
        struct DynUnique {
            /// fn(ptr)
            drop: unsafe fn(*const u8, usize),
        }

        unsafe fn dyn_drop<T>(ptr: *const u8, len: usize) {
            {
                debug_assert_eq!(len, 1);
                let _ = len;
            }
            let _ = unsafe { Box::from_raw(ptr.cast_mut().cast::<T>().as_mut_unchecked()) };
        }

        let data = DynUnique {
            drop: dyn_drop::<T>,
        };

        unsafe fn chunk_clone(_: &atomic::AtomicPtr<()>, _: *const u8, _: usize) -> Chunk {
            panic!("Cannot clone an unique chunk")
        }

        unsafe fn chunk_drop(data: &mut atomic::AtomicPtr<()>, ptr: *const u8, len: usize) {
            unsafe {
                let data = Box::from_raw((*data.as_ptr()).cast::<DynUnique>());
                (data.drop)(ptr, len)
            }
        }

        static VTABLE: ChunkVTable = ChunkVTable {
            clone: chunk_clone,
            drop: chunk_drop,
        };

        Self {
            data: atomic::AtomicPtr::new((Box::leak(Box::new(data)) as *mut DynUnique).cast()),
            ptr: Box::leak(item),
            len: 1,
            vtable: &VTABLE,
        }
    }

    #[inline]
    pub const fn as_ptr(&self) -> *const T {
        self.ptr
    }

    #[inline]
    pub const fn as_slice(&self) -> &[T] {
        let data = self.as_ptr();
        let len = self.len();
        // SAFETY: Valid pointer and length
        unsafe { slice::from_raw_parts(data, len) }
    }

    /// Convert the inner data.
    ///
    /// # Safety
    ///
    #[inline]
    pub const unsafe fn cast_unchecked<R>(mut self) -> Chunk<R> {
        // Validate the layout
        let src = size_of::<T>();
        let dst = size_of::<R>();
        debug_assert!(dst > 0, "Cannot convert into a zero-sized buffer");

        // Update the layout
        self.len = self.len * src / dst;
        unsafe { mem::transmute(self) }
    }

    #[inline]
    pub fn iter(&self) -> <&Self as IntoIterator>::IntoIter {
        self.into_iter()
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }
}

impl const Buf for Chunk<u8> {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        self.as_ptr()
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.as_slice()
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

impl<'a, T> IntoIterator for &'a Chunk<T>
where
    T: 'static,
{
    type Item = &'a T;
    type IntoIter = slice::Iter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'a, T> IntoIterator for &'a mut Chunk<T>
where
    T: 'static,
{
    type Item = &'a T;
    type IntoIter = slice::Iter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}
