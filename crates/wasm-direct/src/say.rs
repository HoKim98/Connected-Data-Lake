//! Saying a failure, in a build that carries `tracing` and in one that does
//! not.
//!
//! The measurement build takes this crate's defaults, and the defaults do not
//! name `tracing`, so every `::tracing::error!` in this crate stands behind a
//! `cfg` and compiles to nothing. What was left behind was the binding the
//! call would have read: an `error` that nothing reads is a warning, and the
//! warning was answered by `let _ = error`, which is the failure being thrown
//! away rather than said.
//!
//! Whether a failure is said is not a build's choice. Where it goes is: with
//! `tracing` it goes to whatever subscriber the process installed, and without
//! it there is exactly one place a process can always say something, which is
//! its own standard error. So the two arms differ in the destination and in
//! nothing else, and neither of them drops the value.

/// Says one failure at the level of an error.
///
/// Takes what `::tracing::error!` takes for a plain message, which is a format
/// string and the arguments it captures, so one call site reads the same
/// either way.
macro_rules! failed {
    ($($arg:tt)*) => {{
        #[cfg(feature = "tracing")]
        ::tracing::error!($($arg)*);
        #[cfg(not(feature = "tracing"))]
        ::std::eprintln!($($arg)*);
    }};
}

pub(crate) use failed;
