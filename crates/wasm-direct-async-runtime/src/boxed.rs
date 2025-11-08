#[cfg(debug_assertions)]
use std::sync::atomic;
use std::{
    alloc::{Layout, alloc, dealloc},
    mem, ptr,
};

#[cfg(debug_assertions)]
pub static BOX_PROFILER: DynBoxProfiler = DynBoxProfiler {
    allocated: atomic::AtomicIsize::new(0),
    count: atomic::AtomicIsize::new(0),
};

#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct DynBoxProfiler {
    allocated: atomic::AtomicIsize,
    count: atomic::AtomicIsize,
}

#[cfg(debug_assertions)]
impl DynBoxProfiler {
    #[track_caller]
    pub fn assert_empty(&self) {
        let count = self.count.load(atomic::Ordering::SeqCst);
        assert_eq!(
            count,
            0,
            "DynBox memory leak ({count} boxes: {allocated} bytes)",
            allocated = self.allocated.load(atomic::Ordering::SeqCst),
        )
    }

    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn clear(&self) {
        self.allocated.store(0, atomic::Ordering::SeqCst);
        self.count.store(0, atomic::Ordering::SeqCst);
    }

    fn alloc(&self, len: usize) {
        self.allocated.fetch_add(len as _, atomic::Ordering::SeqCst);
        self.count.fetch_add(1, atomic::Ordering::SeqCst);
    }

    fn dealloc(&self, len: usize) {
        self.allocated.fetch_sub(len as _, atomic::Ordering::SeqCst);
        self.count.fetch_sub(1, atomic::Ordering::SeqCst);
    }
}

#[cfg(debug_assertions)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DynBoxDebugInfo {
    layout: Layout,
    name: &'static str,
}

#[derive(Copy, Clone, Debug)]
pub struct DynBox {
    #[cfg(debug_assertions)]
    debug_info: DynBoxDebugInfo,
    ptr: *mut u8,
}

unsafe impl Send for DynBox {}

impl DynBox {
    /// # Safety
    ///
    /// - The `data` is not dropped.
    /// - The `data` should be alive.
    ///
    pub(crate) unsafe fn new<T>(data: T) -> Self {
        // Get the data's memory layout
        // SAFETY: The input type `T` is known.
        let align = mem::align_of::<T>();
        let size = mem::size_of::<T>();
        let layout = unsafe { Layout::from_size_align_unchecked(size, align) };

        // Build a new debug info
        #[cfg(debug_assertions)]
        let debug_info = DynBoxDebugInfo {
            layout,
            name: ::core::any::type_name::<T>(),
        };

        // Update the profiler
        #[cfg(debug_assertions)]
        {
            BOX_PROFILER.alloc(size);
        }

        // Do nothing if the data is zero-sized
        if size == 0 {
            return Self {
                #[cfg(debug_assertions)]
                debug_info,
                ptr: ptr::null_mut(),
            };
        }

        // Copy the data to heap
        // SAFETY: The input type `T` is known.
        let src = (&data as *const T).cast();
        let dst = unsafe { alloc(layout) };
        unsafe { ptr::copy_nonoverlapping(src, dst, size) };

        // Forget the data
        mem::forget(data);

        // Convert the slice pointer to Box<[u8]>
        Self {
            #[cfg(debug_assertions)]
            debug_info,
            ptr: dst,
        }
    }

    pub(crate) unsafe fn into_inner<T>(self) -> T {
        // Get the data's memory layout
        // SAFETY: The input type `T` is known.
        let align = mem::align_of::<T>();
        let size = mem::size_of::<T>();
        let layout = unsafe { Layout::from_size_align_unchecked(size, align) };

        // Build a new debug info
        #[cfg(debug_assertions)]
        let debug_info = DynBoxDebugInfo {
            layout,
            name: ::core::any::type_name::<T>(),
        };

        // Update the profiler
        #[cfg(debug_assertions)]
        {
            debug_assert_eq!(self.debug_info, debug_info);
            BOX_PROFILER.dealloc(size);
        }

        // Create a stack memory space
        let mut data = mem::MaybeUninit::<T>::uninit();

        // Do nothing if the data is zero-sized
        if size == 0 {
            // SAFETY: The output type is zero-sized.
            return unsafe { data.assume_init() };
        }

        // Copy the data from heap
        // SAFETY: The output type `T` is known.
        let src = self.ptr;
        let dst = data.as_mut_ptr() as *mut u8;
        unsafe { ptr::copy_nonoverlapping(src, dst, size) };

        // Release the heap
        // SAFETY: The output type `T` is known.
        unsafe { dealloc(src, layout) };

        // Return the output data
        unsafe { data.assume_init() }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(debug_assertions)]
    use crate::boxed::BOX_PROFILER;

    use super::DynBox;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct MyStruct {
        foo: u32,
        bar: String,
    }

    #[test]
    fn test_serde() {
        let data = MyStruct {
            foo: 42,
            bar: "hello world".into(),
        };

        let src = data.clone();
        let src_ptr = src.bar.as_ptr();

        let src_box = unsafe { DynBox::new(src) };

        let dst: MyStruct = unsafe { src_box.into_inner() };
        let dst_ptr = dst.bar.as_ptr();

        #[cfg(debug_assertions)]
        BOX_PROFILER.assert_empty();
        assert_eq!(data, dst);
        assert_eq!(src_ptr, dst_ptr);
    }
}
