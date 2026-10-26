//! The lifecycle owner publishes stop values to this request's private pipes.
use super::super::consts;
use crate::{
    Settings,
    shutdown::{Signal, Watch},
};
use alloc::boxed::Box;
use core::time::Duration;
use wasm_direct_core::{error::ErrorKind, future::DynFuture, result::Result};
use wasm_direct_tls::Halt;

pub(crate) struct Stop {
    at: u64,
    shutdown: Watch,
    cancelled: Option<Watch>,
}

impl Stop {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    pub async fn with_cancel(
        settings: &Settings,
        duration: Duration,
        cancelled: Option<&Signal>,
    ) -> Result<Self> {
        let now = crate::telemetry::now().ok_or(ErrorKind::InvalidData)?;
        let span = u64::try_from(duration.as_nanos())
            .map_err(|_| ErrorKind::InvalidInput)?;
        let at = now.checked_add(span).ok_or(ErrorKind::InvalidInput)?;
        let shutdown = settings.shutdown.watch().await?;
        let cancelled = match cancelled {
            Some(signal) => match signal.watch().await {
                Ok(watch) => Some(watch),
                Err(error) => {
                    let _ = shutdown.close().await;
                    return Err(error);
                }
            },
            None => None,
        };
        Ok(Self {
            at,
            shutdown,
            cancelled,
        })
    }

    pub fn expired(&self) -> bool {
        crate::telemetry::now().is_none_or(|now| now >= self.at)
    }

    pub async fn finish(self) {
        if let Some(cancelled) = self.cancelled {
            let _ = cancelled.close().await;
        }
        let _ = self.shutdown.close().await;
    }
}

impl Halt for Stop {
    fn halted(&self) -> bool {
        self.expired()
            || self.shutdown.ready()
            || self.cancelled.as_ref().is_some_and(Watch::ready)
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(async move {
            while !self.halted() {
                if crate::time::sleep(Duration::from_millis(
                    consts::HALT_MILLISECONDS,
                ))
                .await
                .is_err()
                {
                    return;
                }
            }
        })
    }
}
