//! One absolute stage deadline shared by every model call and retry.

use core::{cell::Cell, future::Future, pin::pin, time::Duration};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    futures::future::{Either, select},
    result::Result,
};

use crate::{config::Stage, network::now_ms};

/// A stage budget. Copying it preserves the original deadline.
#[derive(Copy, Clone)]
pub struct Budget {
    at: u64,
}

impl Budget {
    pub async fn after(milliseconds: u64) -> Result<Self> {
        Ok(Self {
            at: now_ms().await?.saturating_add(milliseconds),
        })
    }

    /// Preserve modec's configured reserve without changing stage defaults.
    pub async fn for_stage(stage: &Stage) -> Result<Self> {
        let reserve = stage
            .parameters
            .get("deadline_reserve_ms")
            .map(|value| value.as_u64().ok_or(ErrorKind::InvalidInput))
            .transpose()?
            .unwrap_or(0);
        Self::after(stage.deadline_ms.saturating_sub(reserve)).await
    }

    pub async fn remaining(self) -> Result<Duration> {
        let milliseconds = self.at.saturating_sub(now_ms().await?);
        if milliseconds == 0 {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(Duration::from_millis(milliseconds))
    }

    /// Keep the deadline timer owned until its submitted operation completes.
    pub async fn run<T>(
        self,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        // Submit
        // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
        // network::Deadline::finish: settle the timer before its completion
        // slot is reused by the next device or model operation.
        self.remaining().await?;
        let finished = Cell::new(false);
        let timer = pin!(async {
            while !finished.get() {
                let remaining = self.remaining().await?;
                builtins::time::sleep(remaining.min(Duration::from_millis(5)))
                    .await?;
            }
            Ok::<(), wasm_direct_core::error::Error>(())
        });
        let work = pin!(work);

        // Complete
        match select(timer, work).await {
            Either::Left((result, _)) => {
                result?;
                Err(ErrorKind::TimedOut.into())
            }
            Either::Right((result, timer)) => {
                finished.set(true);
                timer.await?;
                self.remaining().await.and(result)
            }
        }
    }
}
