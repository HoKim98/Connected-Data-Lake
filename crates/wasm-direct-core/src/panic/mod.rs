use core::range::Range;

#[cfg(any(
    feature = "std",
    all(
        feature = "unwind",
        not(feature = "foreign-lang-items"),
        not(target_os = "none"),
        not(target_os = "unknown"),
    ),
))]
mod print;

cfg_select! {
    feature = "std" => {
        mod imp_unwind_std;
        pub use imp_unwind_std::*;
    },
    all(
        feature = "unwind",
        not(feature = "foreign-lang-items"),
        not(target_os = "none"),
        not(target_os = "unknown"),
    ) => {
        mod imp_unwind_no_std;
        pub use imp_unwind_no_std::*;

        cfg_select! {
            feature = "atomic" => {
                mod atomio;
            },
            _ => {
                mod unsafe_single_thread;
            }
        }
    },
    _ => {
        #[cfg(not(any(feature = "foreign-lang-items", test)))]
        mod imp_abort;
    }
}

cfg_select! {
    feature = "alloc" => {
        extern crate alloc;
        type Error = alloc::boxed::Box<dyn ::core::any::Any + Send>;
    },
    _ => {
        type Error = !;
    }
}

#[derive(Copy, Debug)]
#[derive_const(Clone)]
pub struct PanicHookOptions {
    backtrace: bool,
    stack_range: Option<Range<usize>>,
}

const impl Default for PanicHookOptions {
    #[inline]
    fn default() -> Self {
        Self {
            backtrace: true,
            stack_range: None,
        }
    }
}

impl PanicHookOptions {
    #[inline]
    pub const fn no_backtrace(mut self) -> Self {
        self.backtrace = false;
        self
    }

    #[inline]
    pub const fn stack_range(mut self, start: usize, end: usize) -> Self {
        debug_assert!(start <= end, "invalid stack range");
        self.stack_range = Some(Range { start, end });
        self
    }
}

/// Registers a custom panic hook, replacing the previously registered hook.
/// Then invokes a closure, capturing the cause of an unwinding panic if one
/// occurs.
///
/// Placing this function in the prolog of the `main` function will enable the
/// custom panic handler throughout its lifecycle.
///
/// # Panics
///
/// This program would be aborted if this function has already been called
/// during the lifetime of the program.
#[inline]
pub fn set_hook_and_catch_unwind<F, R>(
    options: PanicHookOptions,
    f: F,
) -> Result<R, Error>
where
    F: FnOnce() -> R + ::core::panic::UnwindSafe,
{
    cfg_select! {
        feature = "std" => {
            extern crate std;

            struct PanicHookGuard {
                prev_hook: Option<PanicHook>,
            }

            impl Drop for PanicHookGuard {
                #[inline]
                fn drop(&mut self) {
                    // It must be called once
                    debug_assert!(self.prev_hook.is_some());

                    // It must be called outside of `unwind`.
                    debug_assert!(!std::thread::panicking());

                    // Restore the previous hook
                    if let Some(hook) = self.prev_hook.take() {
                        std::panic::set_hook(hook)
                    }
                }
            }

            // We do not need to `catch_unwind`.
            // Just `set_hook`
            let guard = PanicHookGuard {
                prev_hook: Some(std::panic::take_hook()),
            };

            std::panic::set_hook(create_hook(options));
            let result = std::panic::catch_unwind(f);

            drop(guard);
            result
        },
        all(
            feature = "unwind",
            not(feature = "foreign-lang-items"),
            not(target_os = "none"),
            not(target_os = "unknown"),
        ) => {
            let _ = options;

            // Setup a global EH frame finder
            setup_eh_frame_finder();

            // We do not need to `set_hook`.
            // Just `catch_unwind`
            catch_unwind(f)
        },
        _ => {
            let _ = options;

            // We won't be able to unwind Panic;
            // we'll just have to run, hoping not to die.
            Ok(f())
        }
    }
}

/// Invokes a closure, capturing the cause of an unwinding panic if one occurs.
/// The error is consumed immediately and returns [`None`] instead.
///
///  If the `panic` feature is not enabled, hooking and panicking are ignored.
#[inline]
pub fn try_catch_unwind<F, R>(f: F) -> Option<R>
where
    F: FnOnce() -> R + ::core::panic::UnwindSafe,
{
    cfg_select! {
        any(
            feature = "std",
            all(
                feature = "unwind",
                not(feature = "foreign-lang-items"),
                not(target_os = "none"),
                not(target_os = "unknown"),
            ),
        ) => match catch_unwind(f) {
            Ok(ret) => Some(ret),
            Err(_error) => None,
        },
        _ => Some(f()),
    }
}
