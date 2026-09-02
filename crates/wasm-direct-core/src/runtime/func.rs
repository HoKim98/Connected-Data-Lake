extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use core::{alloc::Layout, ffi::c_void, fmt, marker::Tuple, mem};

use super::types::{GenericType, KnownTypeTuple};

/// A type-erased type.
#[derive(Copy, Debug)]
#[derive_const(Clone)]
pub struct Type {
    ty: GenericType,
    offset: usize,
}

impl Type {
    /// Returns a memory offset.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Returns a [`GenericType`].
    #[inline]
    pub const fn ty(&self) -> GenericType {
        self.ty
    }
}

/// A type-erased type tuple.
#[derive(Clone, Debug)]
pub struct TypeTuple {
    types: Vec<Type>,
    layout: Layout,
    have_pointers: bool,
}

impl TypeTuple {
    fn new<const LEN: usize, T: KnownTypeTuple<LEN>>() -> Self {
        Self {
            types: T::GENERIC
                .into_iter()
                .zip(T::OFFSETS)
                .map(|(ty, offset)| Type { ty, offset })
                .collect(),
            layout: Layout::new::<T>(),
            have_pointers: T::HAVE_POINTERS,
        }
    }

    /// Returns `true` if the tuple has a pointer type.
    #[inline]
    pub const fn have_pointers(&self) -> bool {
        self.have_pointers
    }

    /// Returns a memory layout.
    #[inline]
    pub const fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Returns the inner types.
    #[inline]
    pub fn types(&self) -> &[Type] {
        &self.types
    }
}

/// A type-erased host function.
#[derive(Clone)]
pub struct Func {
    f: Arc<dyn Fn(*mut u8) + Send + Sync>,
    args: TypeTuple,
    output: TypeTuple,
}

impl fmt::Debug for Func {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Func")
            .field("args", &self.args)
            .field("output", &self.output)
            .finish()
    }
}

impl Func {
    /// Returns the function argument types.
    #[inline]
    pub const fn args(&self) -> &TypeTuple {
        &self.args
    }

    /// Returns an inner raw function.
    #[inline]
    pub const fn as_inner(&self) -> &Arc<dyn Fn(*mut u8) + Send + Sync> {
        &self.f
    }

    /// Returns an inner raw function pointer.
    #[inline]
    pub fn as_ptr(&self) -> *const c_void {
        Arc::as_ptr(self.as_inner()).cast::<c_void>()
    }

    /// Creates a thread-local reusable trampoline memory space.
    #[inline]
    pub fn bar(&self) -> FuncBar {
        let Self { args, output, .. } = self;
        let align = args.layout.align().max(output.layout.align());
        let size = args.layout.size().max(output.layout.size());
        let layout = unsafe { Layout::from_size_align_unchecked(size, align) };
        let ptr = unsafe { alloc::alloc::alloc(layout) };
        FuncBar { ptr, layout }
    }

    /// Returns the function output types.
    #[inline]
    pub const fn output(&self) -> &TypeTuple {
        &self.output
    }

    /// Erases the host function type.
    pub fn wrap<const ARGS: usize, const OUTPUT: usize, Args, F>(f: F) -> Self
    where
        Args: KnownTypeTuple<ARGS> + Tuple,
        F: Fn<Args> + Send + Sync + 'static,
        F::Output: KnownTypeTuple<OUTPUT>,
    {
        Self {
            f: Arc::new(move |slots: *mut u8| {
                // Load arguments
                let args = unsafe {
                    slots
                        .cast::<mem::MaybeUninit<Args>>()
                        .as_ref_unchecked()
                        .assume_init_read()
                };

                // Call
                let output = mem::MaybeUninit::new(f.call(args));

                // Store outputs
                let dest = slots.cast::<F::Output>();
                let count = size_of::<F::Output>();
                unsafe { output.as_ptr().copy_to_nonoverlapping(dest, count) }
            }),
            args: TypeTuple::new::<ARGS, Args>(),
            output: TypeTuple::new::<OUTPUT, F::Output>(),
        }
    }
}

/// A thread-local reusable trampoline memory space.
pub struct FuncBar {
    ptr: *mut u8,
    layout: Layout,
}

impl FuncBar {
    /// Returns an immutable base pointer.
    #[inline]
    pub const fn as_ptr(&self) -> *const u8 {
        self.ptr.cast_const()
    }

    /// Returns a mutable base pointer.
    #[inline]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for FuncBar {
    #[inline]
    fn drop(&mut self) {
        let &mut Self { ptr, layout } = self;
        unsafe { alloc::alloc::dealloc(ptr, layout) }
    }
}
