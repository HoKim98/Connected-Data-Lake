use core::mem;

use crate::{edma::link::LinkOptions, result::Result, time::Duration};

impl crate::builtins::clock::Clock for super::Blocking {
    const __WALL_CLOCK_NOW_RAW_OPTIONS: LinkOptions =
        LinkOptions::FORCE_BLOCKING;

    #[inline]
    async unsafe fn wall_clock_now_raw(&self) -> Result<Duration> {
        self::wall_clock_now_raw()
    }
}

#[inline]
pub(crate) fn wall_clock_now_raw() -> Result<Duration> {
    let clock_id = libc::CLOCK_REALTIME;
    let mut timespec = mem::MaybeUninit::uninit();
    let tp = timespec.as_mut_ptr();
    let handle = move || unsafe {
        // SAFETY: Valid parameters
        ::libc::clock_gettime(clock_id, tp)
    };
    super::asyncify::AsyncifyBuilder::default()
        .repeat(handle)
        .return_ok()
        .block_once()?;

    // Return
    // SAFETY: The output is ready.
    let timespec = unsafe { timespec.assume_init() };
    Ok(Duration {
        secs: timespec.tv_sec,
        nsecs: timespec.tv_nsec as i32,
    })
}
