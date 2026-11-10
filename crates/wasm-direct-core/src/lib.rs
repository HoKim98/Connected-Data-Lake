#![cfg_attr(all(feature = "alloc", feature = "runtime"), feature(fn_traits))]
#![cfg_attr(
    all(
        any(
            all(
                any(feature = "std", not(target_os = "none")),
                not(feature = "foreign-lang-items"),
            ),
            all(
                feature = "foreign-lang-items",
                not(feature = "std"),
                target_os = "unknown",
            ),
        ),
        feature = "alloc",
    ),
    feature(try_trait_v2)
)]
#![cfg_attr(all(feature = "nvme", unix), feature(int_roundings))]
#![cfg_attr(all(feature = "nvme", unix), feature(ptr_cast_array))]
#![cfg_attr(all(feature = "pci", unix), feature(int_from_ascii))]
#![cfg_attr(feature = "runtime", feature(thread_local))]
#![cfg_attr(feature = "alloc", feature(slice_ptr_get))]
#![cfg_attr(feature = "compiler", feature(sync_unsafe_cell))]
#![cfg_attr(feature = "epipe-runtime", feature(type_alias_impl_trait))]
#![cfg_attr(feature = "std", feature(raw_os_error_ty))]
#![cfg_attr(target_arch = "nvptx64", feature(stdarch_nvptx))]
#![expect(
    incomplete_features,
    reason = "`adt_const_params` and `specialization` carry the compiler's \
    unfinished mark; typed rings and specialized tensor access use these \
    features"
)]
#![expect(
    internal_features,
    reason = "the same gate turns on `core_intrinsics`"
)]
#![feature(adt_const_params)]
#![feature(associated_type_defaults)]
#![feature(async_fn_traits)]
#![feature(coerce_unsized)]
#![feature(core_float_math)]
#![feature(core_intrinsics)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_destruct)]
#![feature(const_drop_in_place)]
#![feature(const_index)]
#![feature(const_ops)]
#![feature(const_option_ops)]
#![feature(const_result_trait_fn)]
#![feature(const_result_unwrap_unchecked)]
#![feature(const_trait_impl)]
#![feature(const_try)]
#![feature(decl_macro)]
#![feature(derive_const)]
#![feature(gca_const_items)]
#![feature(gca_min_const_items)]
#![feature(generic_const_items)]
#![feature(inherent_associated_types)]
#![feature(macro_attr)]
#![feature(pin_coerce_unsized_trait)]
#![feature(specialization)]
#![feature(step_trait)]
#![feature(tuple_trait)]
#![feature(unboxed_closures)]
#![feature(unsize)]
#![no_std]

#[cfg(feature = "std")]
extern crate std;

#[cfg(any(feature = "clap", feature = "clap-derive"))]
pub extern crate clap;
pub extern crate futures;
pub extern crate pin_project;
pub extern crate zerocopy;

// Core modules
#[cfg(feature = "alloc")]
pub mod alloc;
pub mod array;
pub mod atomic;
pub mod boxed;
pub mod buf;
#[cfg(feature = "compiler")]
mod cell;
#[cfg(all(
    feature = "sys",
    not(target_os = "none"),
    not(target_os = "unknown"),
))]
pub mod cpu;
pub mod default;
pub mod dylib;
pub mod intrinsics;
pub mod math;
pub mod mem;
pub mod net;
pub mod page;
pub mod path;
pub mod pipe;
pub mod primitive;
pub mod ring;
pub mod seed;
#[cfg(feature = "serde")]
pub mod serde;
pub mod stack;
pub mod sync;
pub mod time;
pub mod work_queue;

// Compatibility
#[cfg(feature = "criterion")]
pub mod criterion;

// Compilers
#[cfg(feature = "compiler")]
pub mod compiler;

// Debugging
pub mod debug;
pub mod tracing;

// eDMA
pub mod edma;

// ePipe
#[cfg(feature = "epipe")]
pub mod epipe;
#[cfg(feature = "epipe")]
pub mod subring;

// Errors & Result
pub mod error;
pub mod result {
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

// Macros
cfg_select! {
    feature = "macros" => {
        pub mod print;

        // Re-exports
        pub use wasm_direct_bindgen::{
            attribute_interface as wasm_direct_interface,
            attribute_main as main, attribute_sandbox_export as export,
        };
    }
    _ => {
        mod print;
    }
}

// Panicking & Unwinding
pub mod panic;

// Security
pub mod digest {
    cfg_select! {
        feature = "ring" => {
            // Re-exports
            pub use ring::digest::*;
        }
        _ => {}
    }
}

// Systems
#[cfg(all(feature = "sys", unix))]
#[cfg_attr(not(feature = "mmap"), allow(dead_code))]
mod consts;
pub mod fd;
pub mod fs;
#[cfg(all(feature = "mmap", unix))]
pub mod mmap;
#[cfg(target_os = "linux")]
pub mod signal;
pub mod sys;
pub mod thread;

// Tasks
pub mod builtins;
#[cfg(feature = "coroutine")]
pub mod coroutine;
pub mod future;
pub mod runtime;

#[cfg(feature = "runtime")]
use self::default::TryDefault;

/// Initializes global variables and runs the main function. Returns a proper
/// return code of this program.
///
/// # Safety
///
/// This function should never be called more than once,
/// and there is no code to verify this, making it unsafe.
/// This function serves as the prologue for the main function.
unsafe fn entrypoint_unchecked<F>(main: F) -> i32
where
    F: FnOnce() -> i32 + ::core::panic::UnwindSafe,
{
    #[cfg(feature = "compiler")]
    let main = || unsafe { self::compiler::GlobalGuard::with_unchecked(main) };

    cfg_select! {
        feature = "panic" => {
            let options = Default::default();
            self::panic::set_hook_and_catch_unwind(options, main).unwrap_or(
                101, // normal Rust `panic` return code
            )
        }
        _ => main(),
    }
}

/// Initializes global variables and runs the main function. Returns a proper
/// return code of this program.
///
/// # Panics
///
/// This program aborts on a second call to this function during the
/// lifetime of the program.
#[inline]
pub fn entrypoint<F>(main: F) -> i32
where
    F: FnOnce() -> i32 + ::core::panic::UnwindSafe,
{
    unsafe { entrypoint_unchecked(main) }
}

/// A common wasm-direct runtime builder.
#[cfg(feature = "runtime")]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, ::wasm_direct_bindgen::TryDefault)]
pub struct RuntimeBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    pub edma: self::edma::EDMABuilder,
}

#[cfg(feature = "runtime")]
impl RuntimeBuilder {
    /// Starts execution of the asynchronous main task with a custom runtime.
    ///
    /// # Panics
    ///
    /// Panics if the main function is nested, `eDMA` holds an
    /// initialization, or the [`Result`] of the main operation is [`Err`].
    #[inline]
    #[track_caller]
    pub fn block_on<F, R>(self, future: F) -> R
    where
        F: Future<Output = crate::result::Result<R>>,
    {
        match self.try_block_on(future) {
            Ok(output) => output,
            Err(error) => {
                cfg_select! {
                    feature = "tracing" => {
                        ::tracing::error!("{error}");
                        crate::intrinsics::abort()
                    }
                    _ => panic!("{error}"),
                }
            }
        }
    }

    /// Creates a new [`crate::runtime::LocalRuntime`].
    #[inline]
    pub fn build_local(
        self,
    ) -> crate::result::Result<crate::runtime::LocalRuntime> {
        let Self { edma } = self;

        // Construct a runtime
        let mut rt = crate::runtime::LocalRuntime::try_default()?;

        // Link an eDMA module
        edma.boot(&mut rt)?;

        // Complete
        Ok(rt)
    }

    /// Creates a [`crate::runtime::LocalRuntime`] with a custom `ePipe`
    /// interpreter.
    ///
    /// The supplied interpreter replaces the default `ePipe` module. In
    /// particular, an [`crate::epipe::EPipeInterpreter::try_empty`] interpreter
    /// exposes only the element builders that the caller explicitly registers.
    #[cfg(all(feature = "builtins-epipe", feature = "epipe-parser"))]
    #[inline]
    pub fn build_local_with_epipe(
        self,
        interpreter: crate::epipe::EPipeInterpreter<crate::epipe::EPipeSize>,
    ) -> crate::result::Result<crate::runtime::LocalRuntime> {
        let Self { edma } = self;

        // Construct a runtime.
        let mut rt = crate::runtime::LocalRuntime::try_default()?;

        // Link eDMA with only the supplied ePipe interpreter.
        let module = crate::epipe::EPipeModule::new(interpreter);
        edma.boot_with_epipe(&mut rt, module)?;

        Ok(rt)
    }

    /// Starts execution of the asynchronous main task with a custom runtime.
    /// Returns an [`Err`] if the main function is nested, `eDMA` holds an
    /// initialization, or the [`Result`] of the main operation is [`Err`].
    ///
    /// In environments such as embedded systems where entrypoint is not
    /// provided by default, you must wrap it with the [`entrypoint`] function.
    #[track_caller]
    #[inline]
    pub fn try_block_on<F, R>(self, future: F) -> crate::result::Result<R>
    where
        F: Future<Output = crate::result::Result<R>>,
    {
        // Construct a runtime
        let rt = self.build_local()?;

        // Start
        rt.block_on(future)
    }
}

/// Starts execution of the asynchronous main task. Returns an [`Err`] if the
/// main function is nested, `eDMA` holds an initialization, or the
/// [`Result`] of the main operation is [`Err`].
///
/// In environments such as embedded systems where entrypoint is not provided by
/// default, you must wrap it with the [`entrypoint`] function.
#[cfg(feature = "runtime")]
#[inline]
#[track_caller]
pub fn try_block_on<F, R>(future: F) -> crate::result::Result<R>
where
    F: Future<Output = crate::result::Result<R>>,
{
    self::RuntimeBuilder::try_default()?.try_block_on(future)
}

/// Starts execution of the asynchronous main task.
///
/// # Panics
///
/// Panics if the main function is nested, `eDMA` holds an initialization,
/// or the [`Result`] of the main operation is [`Err`].
#[cfg(feature = "runtime")]
#[inline]
#[track_caller]
pub fn block_on<F, R>(future: F) -> R
where
    F: Future<Output = crate::result::Result<R>>,
{
    self::RuntimeBuilder::try_default()
        .expect("unsupported runtime environment")
        .block_on(future)
}
