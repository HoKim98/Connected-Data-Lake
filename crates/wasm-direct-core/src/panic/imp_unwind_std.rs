extern crate alloc;
extern crate std;

use alloc::boxed::Box;
use std::panic::PanicHookInfo;
pub use std::panic::catch_unwind;

pub(super) type PanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send>;

/// Creates a new panic hook.
pub(super) fn create_hook(options: super::PanicHookOptions) -> PanicHook {
    let super::PanicHookOptions {
        backtrace,
        stack_range,
    } = options;

    if !backtrace {
        return Box::new(move |_| {
            // No backtrace
        });
    }

    Box::new(move |panic_info| {
        // Print the panic info
        super::print::panic_info(panic_info);

        // Enter `unwind`
        super::print::unwind_enter();

        {
            let mut counter: usize = 0;
            unsafe {
                // TODO: Lock 을 추가 (resolve_frame_unsynchronized 에도 걸릴 수
                // 있도록 trace 구간을 lock)
                ::backtrace::trace_unsynchronized(|frame| {
                    // Filter the stack range
                    if let Some(range) = stack_range {
                        let sp = frame.sp().expose_provenance();
                        if !range.contains(&sp) {
                            return false;
                        }
                    }

                    let ip = frame.ip().expose_provenance();

                    // Case: custom symbol
                    #[cfg(feature = "compiler")]
                    if crate::compiler::CustomSymbols::with(move |symbols| {
                        match symbols.get(ip) {
                            Some(name) => {
                                // Increase the counter
                                let counter = {
                                    counter = counter.saturating_add(1);
                                    counter
                                };

                                // Print the trace span
                                super::print::unwind_trace_span(
                                    super::print::TraceSpan::<_, &str> {
                                        counter,
                                        ip,
                                        name: Some(name),
                                        file: None,
                                        lineno: None,
                                        colno: None,
                                    },
                                );
                                true
                            }
                            None => false,
                        }
                    }) {
                        // Unwind `NO_REASON`
                        return true;
                    }

                    // Case: entrypoint symbol
                    if ip == 0 {
                        // Increase the counter
                        let counter = {
                            counter = counter.saturating_add(1);
                            counter
                        };

                        // Print the trace span
                        super::print::unwind_trace_span(
                            super::print::TraceSpan::<&str, &str> {
                                counter,
                                ip,
                                name: None,
                                file: None,
                                lineno: None,
                                colno: None,
                            },
                        );

                        // Unwind `CONTINUE_UNWIND`
                        return false;
                    }

                    // Case: native symbol
                    ::backtrace::resolve_frame_unsynchronized(
                        frame,
                        |symbol| {
                            // Increase the counter
                            let counter = {
                                counter = counter.saturating_add(1);
                                counter
                            };

                            // Print the trace span
                            super::print::unwind_trace_span(
                                super::print::TraceSpan {
                                    counter,
                                    ip,
                                    name: symbol.name(),
                                    file: symbol
                                        .filename()
                                        .map(|path| path.display()),
                                    lineno: symbol.lineno(),
                                    colno: symbol.colno(),
                                },
                            )
                        },
                    );

                    // Unwind `NO_REASON`
                    true
                })
            }
        }

        // Exit `unwind`
        super::print::unwind_exit()
    })
}
