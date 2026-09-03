//! Drives the translator once and answers its verdict as an exit status.
#![no_std]
#![no_main]

use wasm_direct_jit::translate;

/// What the process exits with when the lane answered.
const EXIT_OK: i32 = 0;

/// What the process exits with when the lane refused.
///
/// The refusal itself is logged rather than encoded: a status byte cannot
/// carry an [`ErrorKind`], and a caller that needs the kind reads the log.
///
/// [`ErrorKind`]: wasm_direct_core::error::ErrorKind
const EXIT_REFUSED: i32 = 1;

/// The process entry point, named for the C runtime that calls it.
#[unsafe(export_name = "main")]
extern "C" fn start(
    _argc: i32,
    _argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    ::wasm_direct_core::entrypoint(|| match translate() {
        Ok(()) => EXIT_OK,
        Err(error) => {
            #[cfg(feature = "tracing")]
            ::tracing::error!("the JIT lane refused: {error}");
            EXIT_REFUSED
        }
    })
}

/// The entry point Miri calls in place of the C runtime's.
#[cfg(miri)]
#[unsafe(no_mangle)]
fn miri_start(argc: isize, argv: *const *const u8) -> isize {
    let Ok(argc) = i32::try_from(argc) else {
        return isize::from(EXIT_REFUSED);
    };
    let envp = ::core::ptr::null();
    isize::from(start(argc, argv, envp))
}
