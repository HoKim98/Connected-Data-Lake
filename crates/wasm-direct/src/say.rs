//! Feature-gated error reporting through the configured tracing subscriber.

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
        let _ = ::core::format_args!($($arg)*);
    }};
}

pub(crate) use failed;
