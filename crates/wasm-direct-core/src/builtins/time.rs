use core::time::Duration;

use crate::result::Result;

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait Time {
    #[inline]
    async fn sleep(&self, duration: Duration) -> Result<()> {
        let secs = duration.as_secs();
        let nsecs = duration.subsec_nanos();
        self.sleep_raw(secs, nsecs).await
    }

    async fn sleep_raw(&self, secs: u64, nsecs: u32) -> Result<()>;
}
