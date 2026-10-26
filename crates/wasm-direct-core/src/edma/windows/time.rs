extern crate alloc;

use crate::result::Result;

impl crate::builtins::time::Time for super::LocalIocp {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    #[inline]
    async fn sleep_raw(&self, secs: u64, nsecs: u32) -> Result<()> {
        let nanos = secs
            .checked_mul(1_000_000_000)
            .and_then(|nanos| nanos.checked_add(u64::from(nsecs)))
            .ok_or(crate::error::ErrorKind::InvalidInput)?;
        let deadline = super::iocp::now()
            .checked_add(nanos)
            .ok_or(crate::error::ErrorKind::InvalidInput)?;
        let entry = super::Entry::new(
            super::Operation::Timeout(deadline),
            None,
            alloc::vec::Vec::new(),
            core::ptr::null_mut(),
            0,
            0,
        );
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
    }
}
