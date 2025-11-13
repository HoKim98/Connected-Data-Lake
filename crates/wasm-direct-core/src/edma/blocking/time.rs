use core::ptr;

use crate::{primitive::UnsignedPrimitive, result::Result};

#[::wasm_direct_bindgen::attribute_blocking]
impl crate::builtins::time::Time for super::Blocking {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn sleep_raw(&self, secs: u64, nsecs: u32) -> Result<()> {
        let duration = ::libc::timespec {
            tv_sec: secs.to_signed(),
            tv_nsec: nsecs.into(),
        };
        let rem = ptr::null_mut(); // no-op
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::nanosleep(&duration, rem)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()
    }
}
