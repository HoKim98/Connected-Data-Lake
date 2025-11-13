use jiff::Timestamp;

use crate::{result::Result, time::Duration};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Clock {
    #[inline]
    async fn wall_clock_now(&self) -> Result<Timestamp> {
        // Call
        let duration = unsafe { self.wall_clock_now_raw().await? };

        // Convert
        let timestamp = Timestamp::try_from(duration)?;
        Ok(timestamp)
    }

    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration>;
}

#[cfg(feature = "getrandom")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _dest: *mut u8,
    _len: usize,
) -> ::core::result::Result<(), ::getrandom::Error> {
    // TODO: To be implemented!
    todo!()
}
