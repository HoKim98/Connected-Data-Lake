//! Bounded provider HTTP using the controller relay's owned halt timer.

use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::{Cell, RefCell},
    task::{Context, Poll},
    time::Duration,
};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    future::DynFuture,
    futures::future::{poll_fn, select},
    result::Result,
};
use wasm_direct_tls::{Halt, Request, Response};

pub async fn now_ms() -> Result<u64> {
    u64::try_from(builtins::clock::wall_clock_now().await?.as_millisecond())
        .map_err(|_| ErrorKind::InvalidData.into())
}

struct Deadline {
    expired: Rc<Cell<bool>>,
    finished: Rc<Cell<bool>>,
    timer: RefCell<Option<DynFuture<'static, ()>>>,
}

impl Deadline {
    async fn new(milliseconds: u64) -> Result<Self> {
        let at = now_ms().await?.saturating_add(milliseconds);
        let expired = Rc::new(Cell::new(false));
        let finished = Rc::new(Cell::new(false));
        let timer = {
            let expired = expired.clone();
            let finished = finished.clone();
            Box::pin(async move {
                while !finished.get() {
                    let rest = at.saturating_sub(now_ms().await.unwrap_or(at));
                    if rest == 0 {
                        expired.set(true);
                        break;
                    }
                    wasm_direct_core::future::yield_now().await;
                    if builtins::time::sleep(Duration::from_millis(
                        rest.min(25),
                    ))
                    .await
                    .is_err()
                    {
                        expired.set(true);
                        break;
                    }
                }
            }) as DynFuture<'static, ()>
        };
        Ok(Self {
            expired,
            finished,
            timer: RefCell::new(Some(timer)),
        })
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut timer = self.timer.borrow_mut();
        if let Some(timer) = timer.as_mut()
            && timer.as_mut().poll(cx).is_pending()
        {
            return Poll::Pending;
        }
        *timer = None;
        Poll::Ready(())
    }

    async fn finish(&self) {
        self.finished.set(true);
        poll_fn(|cx| self.poll(cx)).await;
    }
}

impl Halt for Deadline {
    fn halted(&self) -> bool {
        self.expired.get()
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(poll_fn(|cx| self.poll(cx)))
    }
}

pub async fn exchange(
    request: Request<'_>,
    limit: usize,
    ca_pem: &[u8],
) -> Result<Response> {
    let deadline = Deadline::new(20_000).await?;
    let result = request
        .halting_bounded_with_credentials(
            &wasm_direct_tls::Credentials {
                ca_pem,
                client_cert_pem: &[],
                client_key_pem: &[],
            },
            &deadline,
            limit,
        )
        .await;
    deadline.finish().await;
    result?.ok_or_else(|| ErrorKind::TimedOut.into())
}

struct Stoppable<'a, H> {
    deadline: &'a Deadline,
    halt: &'a H,
}

impl<H: Halt> Halt for Stoppable<'_, H> {
    fn halted(&self) -> bool {
        self.deadline.halted() || self.halt.halted()
    }

    fn halting(&self) -> DynFuture<'_, ()> {
        Box::pin(async move {
            select(self.deadline.halting(), self.halt.halting()).await;
        })
    }
}

pub async fn exchange_stoppable(
    request: Request<'_>,
    limit: usize,
    ca_pem: &[u8],
    halt: &impl Halt,
) -> Result<Response> {
    let deadline = Deadline::new(20_000).await?;
    let result = request
        .halting_bounded_with_credentials(
            &wasm_direct_tls::Credentials {
                ca_pem,
                client_cert_pem: &[],
                client_key_pem: &[],
            },
            &Stoppable {
                deadline: &deadline,
                halt,
            },
            limit,
        )
        .await;
    deadline.finish().await;
    result?.ok_or_else(|| {
        if halt.halted() {
            ErrorKind::Interrupted
        } else {
            ErrorKind::TimedOut
        }
        .into()
    })
}
