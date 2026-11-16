//! The lifecycle owner publishes stop values to this request's private pipes.
use super::super::consts;
use crate::{Settings, shutdown::Signal};
use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::{Cell, RefCell},
    future::{pending, poll_fn},
    task::{Context, Poll},
    time::Duration,
};
use wasm_direct_core::{
    error::ErrorKind,
    future::DynFuture,
    futures::{self, FutureExt, future::FusedFuture},
    result::Result,
};
use wasm_direct_tls::Halt;

pub(crate) struct Stop {
    at: u64,
    expired: Rc<Cell<bool>>,
    finished: Rc<Cell<bool>>,
    timer: RefCell<Option<DynFuture<'static, ()>>>,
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
        let expired = Rc::new(Cell::new(false));
        let finished = Rc::new(Cell::new(false));
        let timer = {
            let finished = finished.clone();
            let expired = expired.clone();
            Box::pin(async move {
                // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                // Each deadline slice awaits the stop watches together, so a
                // stop or a cancel ends the timer at once and each slice asks
                // the stop owner nothing. Each slice doubles the one before
                // it: a request that waits on its peer wakes a few times
                // across its deadline, and the slice a finished request
                // leaves behind stays within the time that request ran.
                let mut span = Duration::from_millis(consts::HALT_MILLISECONDS);
                let ended = {
                    let stopped = shutdown.wait().fuse();
                    let cancel = async {
                        match &cancelled {
                            Some(cancelled) => cancelled.wait().await,
                            None => pending().await,
                        }
                    }
                    .fuse();
                    // finish() sets the flag and then polls this timer itself.
                    let done = poll_fn(|_| {
                        if finished.get() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .fuse();
                    futures::pin_mut!(stopped, cancel, done);
                    let ended = loop {
                        let Some(now) = crate::telemetry::now() else {
                            break true;
                        };
                        let rest = at.saturating_sub(now);
                        if rest == 0 {
                            break true;
                        }
                        let slice = crate::time::sleep(
                            span.min(Duration::from_nanos(rest)),
                        )
                        .fuse();
                        span = span.saturating_mul(2);
                        futures::pin_mut!(slice);
                        futures::select! {
                            () = done => break false,
                            _ = stopped => break true,
                            _ = cancel => break true,
                            slept = slice => {
                                if slept.is_err() {
                                    break true;
                                }
                            }
                        }
                    };
                    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
                    // 가능하고, 예외는 없다."
                    // Settle each submitted stop wait before releasing its
                    // descriptor.
                    if !stopped.is_terminated()
                        && shutdown.release().await.is_ok()
                    {
                        let _ = stopped.await;
                    }
                    if !cancel.is_terminated()
                        && let Some(cancelled) = &cancelled
                        && cancelled.release().await.is_ok()
                    {
                        let _ = cancel.await;
                    }
                    ended
                };
                expired.set(ended);
                if let Some(cancelled) = cancelled {
                    let _ = cancelled.close().await;
                }
                let _ = shutdown.close().await;
            }) as DynFuture<'static, ()>
        };
        Ok(Self {
            at,
            expired,
            finished,
            timer: RefCell::new(Some(timer)),
        })
    }

    pub fn expired(&self) -> bool {
        self.expired.get()
            || crate::telemetry::now().is_none_or(|now| now >= self.at)
    }

    fn poll_timer(&self, context: &mut Context<'_>) -> Poll<()> {
        let mut timer = self.timer.borrow_mut();
        if let Some(timer) = timer.as_mut()
            && timer.as_mut().poll(context).is_pending()
        {
            return Poll::Pending;
        }
        *timer = None;
        Poll::Ready(())
    }

    pub async fn finish(self) {
        self.finished.set(true);
        // Join the submitted stop waits before releasing their pipe buffers.
        poll_fn(|cx| self.poll_timer(cx)).await;
    }
}

impl Halt for Stop {
    fn halted(&self) -> bool {
        self.expired()
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(poll_fn(|cx| {
            if self.halted() {
                Poll::Ready(())
            } else {
                self.poll_timer(cx)
            }
        }))
    }
}
