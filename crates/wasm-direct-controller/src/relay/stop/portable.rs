//! Preserve the existing portable halt adapter until its OS implementation.
use super::super::consts;
use crate::Settings;
use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::{Cell, RefCell},
    task::{Context, Poll},
    time::Duration,
};
use wasm_direct_core::{future::DynFuture, result::Result};
use wasm_direct_tls::Halt;

pub(crate) struct Stop<'a> {
    expired: Rc<Cell<bool>>,
    finished: Rc<Cell<bool>>,
    timer: RefCell<Option<DynFuture<'a, ()>>>,
}

impl<'a> Stop<'a> {
    pub async fn with_cancel(
        settings: &'a Settings,
        duration: Duration,
        cancelled: Option<&crate::shutdown::Signal>,
    ) -> Result<Self> {
        let expired = Rc::new(Cell::new(false));
        // Follow Polylogy's kube::Deadline: every receive shares one absolute
        // deadline, even when the request advances through several fragments.
        let span = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let at = crate::tool::now_ms().await.saturating_add(span);
        let finished = Rc::new(Cell::new(false));
        let timer = {
            let finished = finished.clone();
            let expired = expired.clone();
            let cancelled = cancelled.cloned();
            Box::pin(async move {
                while !finished.get()
                    && !settings.shutdown.stopped().await.unwrap_or(true)
                {
                    if let Some(cancelled) = &cancelled
                        && cancelled.stopped().await.unwrap_or(true)
                    {
                        break;
                    }
                    let rest = at.saturating_sub(crate::tool::now_ms().await);
                    if rest == 0 {
                        expired.set(true);
                        break;
                    }
                    wasm_direct_core::future::yield_now().await;
                    if crate::time::sleep(Duration::from_millis(
                        rest.min(consts::HALT_MILLISECONDS),
                    ))
                    .await
                    .is_err()
                    {
                        expired.set(true);
                        break;
                    }
                }
                if !finished.get() {
                    expired.set(true);
                }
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
