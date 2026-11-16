//! Preserve the existing portable halt adapter until its OS implementation.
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
    future::DynFuture,
    futures::{self, FutureExt, future::FusedFuture},
    result::Result,
};
use wasm_direct_tls::Halt;

pub(crate) struct Stop<'a> {
    expired: Rc<Cell<bool>>,
    finished: Rc<Cell<bool>>,
    timer: RefCell<Option<DynFuture<'a, ()>>>,
}

impl<'a> Stop<'a> {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    pub async fn with_cancel(
        settings: &'a Settings,
        duration: Duration,
        cancelled: Option<&Signal>,
    ) -> Result<Self> {
        let expired = Rc::new(Cell::new(false));
        // Follow Polylogy's kube::Deadline: every receive shares one absolute
        // deadline, even when the request advances through several fragments.
        let span = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let at = crate::tool::now_ms().await.saturating_add(span);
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
                let mut span = consts::HALT_MILLISECONDS;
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
                        let rest =
                            at.saturating_sub(crate::tool::now_ms().await);
                        if rest == 0 {
                            break true;
                        }
                        let slice = crate::time::sleep(Duration::from_millis(
                            rest.min(span),
                        ))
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
            })
        };
        Ok(Self {
            expired,
            finished,
            timer: RefCell::new(Some(timer)),
        })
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

    pub async fn finish(&self) {
        self.finished.set(true);
        // Join any submitted lifecycle query before releasing its pipe buffer.
        wasm_direct_core::futures::future::poll_fn(|cx| self.poll_timer(cx))
            .await;
    }
}

impl Stop<'_> {
    pub fn expired(&self) -> bool {
        self.expired.get()
    }
}

impl Halt for Stop<'_> {
    fn halted(&self) -> bool {
        self.expired.get()
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(wasm_direct_core::futures::future::poll_fn(|cx| {
            if self.halted() {
                Poll::Ready(())
            } else {
                self.poll_timer(cx)
            }
        }))
    }
}
