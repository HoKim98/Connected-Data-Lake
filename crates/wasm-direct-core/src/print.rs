//! Printing onto a raw file descriptor.
//!
//! Two paths reach a descriptor: `std`'s own macros on a hosted target, and
//! `builtins-pipe` on a guest. A build carrying neither prints nowhere, so
//! the whole macro surface below stands away in that configuration and a
//! caller naming `print!` fails to resolve it, where a surface that answered
//! `Ok` and dropped the bytes would look like a print that happened.

use core::fmt;

use crate::{
    fd::{AsRawFd, RawFd},
    result::Result,
};

#[doc(hidden)]
pub struct Printer<T = RawFd>(T);

const impl<T> AsRawFd for Printer<T>
where
    T: [const] AsRawFd,
{
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl<T> fmt::Write for Printer<T>
where
    T: AsRawFd,
{
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = self.write_str_blocking(s); // ignore errors
        Ok(())
    }
}

impl<T> fmt::Write for &'_ Printer<T>
where
    T: AsRawFd,
{
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let _ = self.write_str_blocking(s); // ignore errors
        Ok(())
    }
}

impl<T> Printer<T>
where
    T: AsRawFd,
{
    /// Writes an bytes into the fd.
    #[inline]
    pub async fn write(&self, src: &[u8]) -> Result<()> {
        cfg_select! {
            feature = "builtins-pipe" => {
                use crate::primitive::U64Primitive;

                let dst = self.0.as_raw_fd();
                let count = src.len().to_u64();
                let nonblock = false;
                crate::builtins::pipe::write(src, dst, count, nonblock).await?;
                Ok(())
            }
            _ => {
                // Do nothing
                let _ = src;
                Ok(())
            }
        }
    }

    /// Writes a string into the fd.
    #[inline]
    pub async fn write_str(&self, s: &str) -> Result<()> {
        self.write(s.as_bytes()).await
    }

    #[inline]
    fn write_str_blocking(&self, s: &str) -> Result<()> {
        crate::future::block_on(self.write_str(s))
    }
}

const STDIN_FILENO: i32 = 0;
const STDOUT_FILENO: i32 = 1;
const STDERR_FILENO: i32 = 2;

// Validate stdio filenos
#[cfg(all(feature = "sys", unix))]
const _: () = const {
    use crate::primitive::ShortPrimitive;

    const _: [(); 0] =
        [(); STDIN_FILENO.abs_diff(::libc::STDIN_FILENO).to_usize()];
    const _: [(); 0] =
        [(); STDOUT_FILENO.abs_diff(::libc::STDOUT_FILENO).to_usize()];
    const _: [(); 0] =
        [(); STDERR_FILENO.abs_diff(::libc::STDERR_FILENO).to_usize()];
};

#[doc(hidden)]
pub const STDIN: Printer<RawFd> = Printer(STDIN_FILENO.as_raw_fd());
#[doc(hidden)]
pub const STDOUT: Printer<RawFd> = Printer(STDOUT_FILENO.as_raw_fd());
#[doc(hidden)]
pub const STDERR: Printer<RawFd> = Printer(STDERR_FILENO.as_raw_fd());

cfg_select! {
    any(
        all(
            feature = "std",
            not(target_os = "none"),
            not(target_os = "unknown"),
        ),
        feature = "builtins-pipe",
    ) => {
        mod macros {
            cfg_select! {
                all(
                    feature = "std",
                    not(target_os = "none"),
                    not(target_os = "unknown"),
                ) => {
                    mod imp_std {
                        extern crate std;
                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub use std::{dbg, eprint, eprintln, print, println};
                    }

                    #[cfg_attr(not(feature = "macros"), allow(unused_imports))]
                    pub use self::imp_std::*;
                }
                _ => {
                    mod imp_pipe {
                        use crate::{builtins, primitive::U64Primitive};

                        /// Prints a message to the `stdout`.
                        #[inline]
                        pub async fn print(s: &str) {
                            printb(s.as_bytes()).await
                        }

                        /// Prints a byte message to the `stdout`.
                        #[inline]
                        pub async fn printb(src: &[u8]) {
                            let dst = super::super::STDOUT.0;
                            let count = src.len().to_u64();
                            let nonblock = false;
                            let _ =
                                builtins::pipe::write(src, dst, count, nonblock)
                                    .await;
                        }

                        /// Prints a message to the `stderr`.
                        #[inline]
                        pub async fn eprint(s: &str) {
                            eprintb(s.as_bytes()).await
                        }

                        /// Prints a byte message to the `stderr`.
                        #[inline]
                        pub async fn eprintb(src: &[u8]) {
                            let dst = super::super::STDERR.0;
                            let count = src.len().to_u64();
                            let nonblock = false;
                            let _ =
                                builtins::pipe::write(src, dst, count, nonblock)
                                    .await;
                        }

                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub macro print($($arg:tt)*) {{
                            let s = $crate::error::__alloc::format!(
                                $($arg)*
                            );
                            print(&s).await
                        }}

                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub macro println($($arg:tt)*) {{
                            let mut s = $crate::error::__alloc::format!(
                                $($arg)*
                            );
                            s.push('\n');
                            print(&s).await
                        }}

                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub macro eprint($($arg:tt)*) {{
                            let s = $crate::error::__alloc::format!(
                                $($arg)*
                            );
                            eprint(&s).await
                        }}

                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub macro eprintln($($arg:tt)*) {{
                            let mut s = $crate::error::__alloc::format!(
                                $($arg)*
                            );
                            s.push('\n');
                            eprint(&s).await
                        }}

                        #[cfg_attr(
                            not(feature = "macros"),
                            allow(unused_imports)
                        )]
                        pub macro dbg {
                            () => {
                                $crate::print::eprintln!(
                                    "[{}:{}:{}]",
                                    $crate::error::__core::file!(),
                                    $crate::error::__core::line!(),
                                    $crate::error::__core::column!(),
                                )
                            },
                            ($($val:expr),+ $(,)?) => {
                                $crate::print::dbg_internal!(() () ($($val),+))
                            },
                        }

                        #[doc(hidden)]
                        pub macro dbg_internal {
                            (($($piece:literal),+) ($($processed:expr => $bound:expr),+) ()) => {{
                                $crate::print::eprint!(
                                    $crate::error::__core::concat!($($piece),+),
                                    $(
                                        $crate::error::__core::stringify!($processed),
                                        // The `&T: Debug` check happens here (not in the format literal desugaring)
                                        // to avoid format literal related messages and suggestions.
                                        &&$bound as &dyn $crate::error::__core::fmt::Debug
                                    ),+,
                                    // The location returned here is that of the macro invocation, so
                                    // it will be the same for all expressions. Thus, label these
                                    // arguments so that they can be reused in every piece of the
                                    // formatting template.
                                    file=$crate::error::__core::file!(),
                                    line=$crate::error::__core::line!(),
                                    column=$crate::error::__core::column!(),
                                );
                                // Comma separate the variables only when necessary so that this will
                                // not yield a tuple for a single expression, but rather just parenthesize
                                // the expression.
                                ($($bound),+)
                            }},
                            (($($piece:literal),*) ($($processed:expr => $bound:expr),*) ($val:expr $(,$rest:expr)*)) => {
                                // Use of `match` here is intentional because it affects the lifetimes
                                // of temporaries - https://stackoverflow.com/a/48732525/1063961
                                match $val {
                                    tmp => $crate::print::dbg_internal!(
                                        ($($piece,)* "[{file}:{line}:{column}] {} = {:#?}\n")
                                        ($($processed => $bound,)* $val => tmp)
                                        ($($rest),*)
                                    ),
                                }
                            },
                        }
                    }

                    #[cfg_attr(not(feature = "macros"), allow(unused_imports))]
                    pub use self::imp_pipe::*;
                }
            }
        }

        /// The surface itself, re-exported at this module's own
        /// visibility.
        ///
        /// `lib.rs` decides that visibility: the `macros` feature makes
        /// this module `pub`, and a build without it keeps the
        /// module private, so the same `pub use` reaches the crate
        /// alone.
        #[cfg_attr(
            not(feature = "macros"),
            allow(
                unused_imports,
                reason = "without `macros` this module is private, so the \
surface reaches only the crate's own callers: `panic::print`, \
`debug::counter` and the no-std unwinder, each of which stands behind a \
feature of its own. A build that turns an output path on and every one of \
those off leaves the re-export with no caller at all."
            )
        )]
        pub use self::macros::*;
    }
    _ => {}
}
