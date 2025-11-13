use core::time::Duration;

use crate::result::Result;

impl crate::builtins::time::Time for super::LocalTokio {
    #[inline]
    async fn sleep_raw(&self, secs: u64, nanos: u32) -> Result<()> {
        let duration = Duration::new(secs, nanos);
        let future = async move {
            ::tokio::time::sleep(duration).await;
            Result::Ok(())
        };
        super::spawn_local(future).await
    }
}
