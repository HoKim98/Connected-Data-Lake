use core::{ffi, panic::PanicInfo, ptr};

use unwinding::abi;
pub use unwinding::panic::catch_unwind;

unsafe extern "C" {
    /// Enters panic handling mode for the current thread.
    ///
    /// Returns `true` if the current thread's panic has started.
    /// Returns `false` if another panic had started **(double-panic)**!
    ///
    /// # Safety
    ///
    /// The call to this function itself must be "safe",
    /// i.e., it must never panic or cause `Unexpected Behavior (UB)`.
    unsafe fn __rust_panic_enter() -> bool;

    /// Consumes the panic for the current thread.
    /// If there is no panic being handled, nothing changes.
    ///
    /// # Safety
    ///
    /// The call to this function itself must be "safe",
    /// i.e., it must never panic or cause `Unexpected Behavior (UB)`.
    unsafe fn __rust_panic_consume();

    /// Exits panic handling mode for the current thread.
    ///
    /// Returns `true` if the current thread's panic is consumed.
    /// Returns `false` if the panic has not yet been handled.
    ///
    /// # Safety
    ///
    /// The call to this function itself must be "safe",
    /// i.e., it must never panic or cause `Unexpected Behavior (UB)`.
    unsafe fn __rust_panic_exit() -> bool;
}

/// Setups a global EH frame finder.
///
/// This function should only be called once during the lifetime of the
/// program.
///
/// # Panics
///
/// This program aborts on a second call to this function during the
/// lifetime of the program.
#[inline]
pub(super) fn setup_eh_frame_finder() {
    // TODO: To be implemented! ("fde-custom" feature)
}

/// A panic state guard. Detects double panic and performs unwinding.
struct RustPanicGuard {
    _private: (),
}

impl RustPanicGuard {
    // /// Consumes the panic for the current thread.
    // fn consume(&mut self) {
    //     // SAFETY: It is safe to call this function twice or more.
    //     unsafe { __rust_panic_consume() }
    // }

    /// Unwind the stack.
    /// At least one backtrace callback must consume the panic.
    fn stack_trace(&mut self) {
        struct CallbackData {
            counter: usize,
        }

        extern "C" fn callback(
            unwind_ctx: &abi::UnwindContext<'_>,
            arg: *mut ffi::c_void,
        ) -> abi::UnwindReasonCode {
            // Increase the counter
            let data = unsafe { arg.cast::<CallbackData>().as_mut_unchecked() };
            data.counter = data.counter.saturating_add(1);

            let counter = data.counter;
            let ip = abi::_Unwind_GetIP(unwind_ctx);

            let span = {
                cfg_select! {
                    feature = "unwind-dwarf" => {
                        super::print::TraceSpan::<&str, &str> {
                            counter,
                            ip,
                            name: None,
                            file: None,
                            lineno: None,
                            colno: None,
                        }
                    },
                    _ => {
                        super::print::TraceSpan::<&str, &str> {
                            counter,
                            ip,
                            name: None,
                            file: None,
                            lineno: None,
                            colno: None,
                        }
                    }
                }
            };

            // Print the trace span
            super::print::unwind_trace_span(span);

            // Unwind
            abi::UnwindReasonCode::NO_REASON
        }

        // Enter `unwind`
        super::print::unwind_enter();

        // Backtrace
        {
            let mut data = CallbackData { counter: 0 };
            let data = ptr::from_mut(&mut data).cast::<ffi::c_void>();
            abi::_Unwind_Backtrace(callback, data);
        }

        // Exit `unwind`
        super::print::unwind_exit();
    }

    /// Activates the panic guard and handle the panic.
    fn with(panic_info: &PanicInfo) -> ! {
        // Activate the guard
        let mut guard = Self { _private: () };

        // Print the panic info
        super::print::panic_info(panic_info);

        // Enter
        // SAFERY: We can filter the double-panic scenario.
        if !unsafe { __rust_panic_enter() } {
            guard.stack_trace();
            #[cfg(feature = "std")]
            crate::print::eprintln!(
                "thread panicked while processing panic. aborting."
            );
            crate::intrinsics::abort()
        }

        // Backtrace
        guard.stack_trace();

        // Exit
        drop(guard);
        crate::intrinsics::abort()
    }
}

impl Drop for RustPanicGuard {
    fn drop(&mut self) {
        // SAFETY: The function should be safe.
        if !unsafe { __rust_panic_exit() } {
            #[cfg(feature = "std")]
            {
                extern crate alloc;
                use alloc::boxed::Box;

                let msg = ();
                let code = ::unwinding::panic::begin_panic(Box::new(msg));
                crate::print::eprintln!(
                    "failed to initiate panic, error {}",
                    code.0,
                );
            }
            crate::intrinsics::abort()
        }
    }
}

#[panic_handler]
fn panic(panic_info: &PanicInfo) -> ! {
    RustPanicGuard::with(panic_info)
}
