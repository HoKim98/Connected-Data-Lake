use io_uring::{opcode, types};

use crate::edma::blocking::consts;
use crate::result::Result;

impl crate::builtins::time::Time for super::LocalIoUring {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn sleep_raw(&self, secs: u64, nsecs: u32) -> Result<()> {
        let timespec = types::Timespec::new().sec(secs).nsec(nsecs);
        let entry = opcode::Timeout::new(&timespec).build();
        let ret = super::block_on(entry).await;
        debug_assert_eq!(ret, -consts::ETIME); // IORING_TIMEOUT_ETIME_SUCCESS
        Ok(())
    }
}
