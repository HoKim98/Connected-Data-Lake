use crate::{edma::link::LinkOptions, result::Result, time::Duration};

impl crate::builtins::clock::Clock for super::LocalIoUring {
    const __WALL_CLOCK_NOW_RAW_OPTIONS: LinkOptions =
        LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration> {
        crate::edma::blocking::clock::wall_clock_now_raw()
    }
}
