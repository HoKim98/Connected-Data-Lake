// buddy allocator
mod buddy;
pub use self::buddy::{BuddyAlloc, BuddyGuard};

// queue allocator
mod slab;
pub(crate) use self::slab::Metadata;
pub use self::slab::{
    RawSlabAlloc, SlabAlloc, SlabDMABuf, SlabGuard, get_capacity_for_slab_alloc,
};

// linux allocator
cfg_select! {
    all(
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ),
        target_os = "linux",
        target_pointer_width = "64"
    ) => {
        mod linux;
        pub use self::linux::LinuxAllocator;
    }
    _ => {}
}

/// The global allocator of this target.
pub type GlobalAlloc = cfg_select! {
    feature = "std" => std::alloc::System,
    target_arch = "nvptx64" => NvptxAllocator,
    all(
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ),
        target_os = "linux",
        target_pointer_width = "64"
    ) => LinuxAllocator,
    all(
        feature = "foreign-lang-items",
        not(feature = "std"),
        target_os = "unknown"
    ) => ForeignAllocator,
    not(target_os = "none") => DlmallocAllocator,
    _ => HostAllocator,
};

#[cfg(not(all(
    any(feature = "foreign-lang-items", target_os = "none"),
    feature = "std"
)))]
#[cfg_attr(feature = "foreign-lang-items", allow(dead_code))]
#[cfg_attr(
    all(not(feature = "foreign-lang-items"), not(feature = "std")),
    global_allocator
)]
pub(crate) static GLOBAL_ALLOC: GlobalAlloc = cfg_select! {
    feature = "std" => std::alloc::System,
    _ => Default::default(),
};

cfg_select! {
    feature = "std" => {
        extern crate std;
    }
    target_arch = "nvptx64" => {
        use core::{alloc::Layout, ffi::c_void};

        /// A default host memory allocator.
        #[derive_const(Default)]
        pub struct NvptxAllocator {
            _private: (),
        }

        unsafe impl ::core::alloc::GlobalAlloc for NvptxAllocator {
            #[inline]
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let size = layout.size();
                unsafe { ::core::arch::nvptx::malloc(size).cast::<u8>() }
            }

            #[inline]
            unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
                let ptr = ptr.cast::<c_void>();
                unsafe { ::core::arch::nvptx::free(ptr) }
            }
        }
    }
    all(
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ),
        target_os = "linux",
        target_pointer_width = "64"
    ) => {}
    all(
        feature = "foreign-lang-items",
        not(feature = "std"),
        target_os = "unknown"
    ) => {
        extern crate alloc;

        use core::alloc::Layout;

        /// The global allocator the linked artifact owns.
        #[derive_const(Default)]
        pub struct ForeignAllocator {
            _private: (),
        }

        unsafe impl ::core::alloc::GlobalAlloc for ForeignAllocator {
            #[inline]
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                unsafe { alloc::alloc::alloc(layout) }
            }

            #[inline]
            unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
                unsafe { alloc::alloc::alloc_zeroed(layout) }
            }

            #[inline]
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                unsafe { alloc::alloc::dealloc(ptr, layout) }
            }

            #[inline]
            unsafe fn realloc(
                &self,
                ptr: *mut u8,
                layout: Layout,
                new_size: usize,
            ) -> *mut u8 {
                unsafe { alloc::alloc::realloc(ptr, layout, new_size) }
            }
        }
    }
    not(target_os = "none") => {
        use core::{alloc::Layout, cell::UnsafeCell};

        use dlmalloc::Dlmalloc as Allocator;

        /// A default host memory allocator.
        pub struct DlmallocAllocator(UnsafeCell<Allocator>);

        const impl Default for DlmallocAllocator {
            #[inline]
            fn default() -> Self {
                Self(UnsafeCell::new(Allocator::new()))
            }
        }

        impl DlmallocAllocator {
            #[inline]
            const fn call<F, R>(&self, f: F) -> R
            where
                F: [const] FnOnce(&mut Allocator) -> R,
            {
                // SAFETY: Concurrency is not supported for `wasm` targets.
                let alloc = unsafe { self.0.as_mut_unchecked() };
                f(alloc)
            }
        }

        /// # Safety
        ///
        /// **In fact, thread boundaries stay uncrossed!**
        /// This reference must be used thread-locally.
        #[cfg(not(feature = "threads"))]
        unsafe impl Sync for DlmallocAllocator {}

        unsafe impl ::core::alloc::GlobalAlloc for DlmallocAllocator {
            #[inline]
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let size = layout.size();
                let align = layout.align();
                self.call(|alloc| unsafe {
                    // SAFETY: Valid size and align
                    alloc.malloc(size, align)
                })
            }

            #[inline]
            unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
                let size = layout.size();
                let align = layout.align();
                self.call(|alloc| unsafe {
                    // SAFETY: Valid size and align
                    alloc.calloc(size, align)
                })
            }

            #[inline]
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                let size = layout.size();
                let align = layout.align();
                self.call(|alloc| unsafe {
                    // SAFETY: Valid ptr, size and align
                    alloc.free(ptr, size, align)
                })
            }

            #[inline]
            unsafe fn realloc(
                &self,
                ptr: *mut u8,
                layout: Layout,
                new_size: usize,
            ) -> *mut u8 {
                let old_size = layout.size();
                let old_align = layout.align();
                self.call(|alloc| unsafe {
                    // SAFETY: Valid ptr, old_size, old_align and new_size
                    alloc.realloc(ptr, old_size, old_align, new_size)
                })
            }
        }
    }
    _ => {
        use core::alloc::Layout;

        /// A default host memory allocator.
        #[derive_const(Default)]
        pub struct HostAllocator {
            _private: (),
        }

        #[repr(transparent)]
        struct AllocResult(*mut u8);

        unsafe extern "C" {
            #[link_name = "wasm-direct::alloc::alloc"]
            unsafe fn __alloc(size: usize, align: usize) -> AllocResult;

            #[link_name = "wasm-direct::alloc::alloc-zeroed"]
            unsafe fn __alloc_zeroed(size: usize, align: usize) -> AllocResult;

            #[link_name = "wasm-direct::alloc::dealloc"]
            unsafe fn __dealloc(ptr: *mut u8, size: usize, align: usize);

            #[link_name = "wasm-direct::alloc::realloc"]
            unsafe fn __realloc(
                ptr: *mut u8,
                old_size: usize,
                old_align: usize,
                new_size: usize,
            ) -> AllocResult;
        }

        unsafe impl ::core::alloc::GlobalAlloc for HostAllocator {
            #[inline]
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                let size = layout.size();
                let align = layout.align();
                unsafe { __alloc(size, align).0 }
            }

            #[inline]
            unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
                let size = layout.size();
                let align = layout.align();
                unsafe { __alloc_zeroed(size, align).0 }
            }

            #[inline]
            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                let size = layout.size();
                let align = layout.align();
                unsafe { __dealloc(ptr, size, align) }
            }

            #[inline]
            unsafe fn realloc(
                &self,
                ptr: *mut u8,
                layout: Layout,
                new_size: usize,
            ) -> *mut u8 {
                let old_size = layout.size();
                let old_align = layout.align();
                unsafe { __realloc(ptr, old_size, old_align, new_size).0 }
            }
        }
    }
}

#[cfg(any(
    all(
        any(feature = "std", not(target_os = "none")),
        not(feature = "foreign-lang-items")
    ),
    all(
        feature = "foreign-lang-items",
        not(feature = "std"),
        target_os = "unknown"
    )
))]
mod exports {
    use core::{
        alloc::{GlobalAlloc, Layout, LayoutError},
        convert::Infallible,
        ops::FromResidual,
        ptr::null_mut,
    };

    use super::GLOBAL_ALLOC;

    #[repr(transparent)]
    struct AllocResult(*mut u8);

    impl AllocResult {
        #[inline]
        const fn ok(ptr: *mut u8) -> Self {
            Self(ptr)
        }
    }

    const impl FromResidual<::core::result::Result<Infallible, LayoutError>>
        for AllocResult
    {
        #[inline]
        fn from_residual(
            residual: ::core::result::Result<Infallible, LayoutError>,
        ) -> Self {
            match residual {
                Ok(infallible) => match infallible {},
                Err(LayoutError { .. }) => Self(null_mut()),
            }
        }
    }

    #[unsafe(export_name = "wasm-direct::alloc::alloc")]
    extern "C" fn alloc(size: usize, align: usize) -> AllocResult {
        let layout = Layout::from_size_align(size, align)?;
        // SAFETY: Valid layout
        AllocResult::ok(unsafe { GLOBAL_ALLOC.alloc(layout) })
    }

    #[unsafe(export_name = "wasm-direct::alloc::alloc-zeroed")]
    extern "C" fn alloc_zeroed(size: usize, align: usize) -> AllocResult {
        let layout = Layout::from_size_align(size, align)?;
        // SAFETY: Valid layout
        AllocResult::ok(unsafe { GLOBAL_ALLOC.alloc_zeroed(layout) })
    }

    #[unsafe(export_name = "wasm-direct::alloc::dealloc")]
    extern "C" fn dealloc(ptr: *mut u8, size: usize, align: usize) {
        if let Ok(layout) = Layout::from_size_align(size, align) {
            // SAFETY: Valid layout
            unsafe { GLOBAL_ALLOC.dealloc(ptr, layout) }
        }
    }

    #[unsafe(export_name = "wasm-direct::alloc::realloc")]
    extern "C" fn realloc(
        ptr: *mut u8,
        old_size: usize,
        old_align: usize,
        new_size: usize,
    ) -> AllocResult {
        let layout = Layout::from_size_align(old_size, old_align)?;
        // SAFETY: Valid layout
        AllocResult::ok(unsafe { GLOBAL_ALLOC.realloc(ptr, layout, new_size) })
    }
}
