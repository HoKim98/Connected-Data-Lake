use crate::{edma::link::LinkOptions, result::Result, time::Duration};

impl crate::builtins::clock::Clock for super::LocalIoUring {
    const __FILL_RANDOM_RAW_OPTIONS: LinkOptions = LinkOptions::FORCE_BLOCKING;

    const __WALL_CLOCK_NOW_RAW_OPTIONS: LinkOptions =
        LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn fill_random_raw(
        &self,
        dst_ptr: *mut u8,
        dst_len: u64,
    ) -> Result<()> {
        unsafe {
            crate::edma::blocking::clock::fill_random_raw(dst_ptr, dst_len)
        }
    }

    #[inline]
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration> {
        crate::edma::blocking::clock::wall_clock_now_raw()
    }
}
