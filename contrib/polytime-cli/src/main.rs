#![cfg_attr(not(test), feature(lang_items))]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(test))]
use alloc::{string::String, vec::Vec};

/// Freestanding language items.
///
/// `wasm-direct-core` is taken with `foreign-lang-items`, so the artifact that
/// links it owns `panic_impl`, the allocator and the unwinder surface instead
/// of the library: a `std` test harness linking the same rlib owns them
/// through `std`, and this binary owns them here. The allocator stays the
/// core's own first-party Linux allocator; the binary carries no unwinder, so
/// a panic reports and ends the process and no frame is ever unwound.
#[cfg(not(test))]
mod lang {
    use core::{
        fmt::{self, Write},
        panic::PanicInfo,
    };

    use wasm_direct_core::alloc::GlobalAlloc;

    #[global_allocator]
    static ALLOCATOR: GlobalAlloc = GlobalAlloc::new();

    /// The standard error stream as a formatting sink.
    ///
    /// Every fragment reaches the stream on its own write, so reporting a
    /// panic allocates nothing.
    struct Stderr;

    impl Write for Stderr {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            ::polytime_runtime::linux::write_stderr(text.as_bytes())
                .map_err(|_| fmt::Error)
        }
    }

    /// Reports the panic on the standard error stream and ends the process.
    #[panic_handler]
    fn panic(information: &PanicInfo<'_>) -> ! {
        let _ = writeln!(Stderr, "polytime: {information}");
        ::polytime_runtime::linux::exit(101)
    }

    /// Answers the unwinder personality a `panic = "unwind"` target requires.
    ///
    /// The handler above ends the process, so no frame is ever unwound and
    /// this routine is never entered.
    #[lang = "eh_personality"]
    extern "C" fn personality() {}

    /// Ends the process where a cleanup path resumes unwinding.
    ///
    /// `core` lowers every cleanup landing pad to this symbol. The handler
    /// above never returns, so no landing pad is ever entered.
    #[unsafe(no_mangle)]
    extern "C" fn _Unwind_Resume() -> ! {
        ::polytime_runtime::linux::exit(101)
    }
}

/// Freestanding memory intrinsics.
///
/// The binary links `-nostartfiles` without libc, so the two byte-string
/// symbols that `core` lowers to are supplied here: `bcmp` from slice
/// equality and `strlen` from the argv iterator.
#[cfg(not(test))]
mod mem {
    /// Compares `count` bytes and answers zero when they are equal.
    ///
    /// # Safety
    ///
    /// Both pointers must be valid for `count` bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn bcmp(
        left: *const ::core::ffi::c_void,
        right: *const ::core::ffi::c_void,
        count: usize,
    ) -> i32 {
        let (left, right) = (left.cast::<u8>(), right.cast::<u8>());
        let mut offset = 0_usize;
        while offset < count {
            let (left, right) =
                unsafe { (*left.add(offset), *right.add(offset)) };
            if left != right {
                return 1;
            }
            offset += 1;
        }
        0
    }

    /// Answers the length of a NUL-terminated byte string.
    ///
    /// # Safety
    ///
    /// `text` must point at a NUL-terminated byte string.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strlen(text: *const ::core::ffi::c_char) -> usize {
        let mut length = 0_usize;
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        length
    }
}

mod always;
mod args;
mod artifact;
mod cloud;
mod command;
mod diagnostic;
mod entry;
mod error;
mod example;
mod placement_text;
mod report;
mod runner;
mod source;
mod work;

/// The canonical PolyASM bytecode extension.
pub const BYTECODE_EXTENSION: &str = "poly";

#[cfg(not(test))]
fn run(arguments: Vec<String>) -> command::Result<()> {
    let command = args::parse(arguments).map_err(command::Error::message)?;
    if let Some(output) = command::execute(command)?.text() {
        ::polytime_runtime::linux::write_stdout(output.as_bytes())?;
    }
    Ok(())
}
