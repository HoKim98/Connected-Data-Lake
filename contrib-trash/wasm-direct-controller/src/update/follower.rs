//! Each release subscriber retains its own outstanding eDMA delivery.

use super::{Generation, Reply};
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::{Context, Poll, ready},
};
use wasm_direct_core::{fd::RawFd, pipe::TypedTx, result::Result};

type Delivery = Pin<Box<dyn Future<Output = Result<()>>>>;

pub(super) struct Follower {
    sender: Option<TypedTx<Arc<Generation>>>,
    delivery: Option<Delivery>,
    next: Option<Arc<Generation>>,
    closing: bool,
    answer: Result<()>,
    pub(super) reply: Option<Reply<()>>,
}

impl Follower {
    pub(super) fn new(
        sender: TypedTx<Arc<Generation>>,
        generation: Arc<Generation>,
    ) -> Self {
        Self {
            sender: Some(sender),
            delivery: None,
            next: Some(generation),
            closing: false,
            answer: Ok(()),
            reply: None,
        }
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다." The release owner publishes the selected generation while a
    // subscriber completes its preceding delivery. Only the latest selection is
    // needed.
    pub(super) fn publish(&mut self, generation: Arc<Generation>) {
        if !self.closing {
            self.next = Some(generation);
        }
    }

    pub(super) fn close(&mut self, reply: Option<Reply<()>>) {
        self.closing = true;
        self.next = None;
        if let Some(reply) = reply {
            self.reply = Some(reply);
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // Keep every admitted write alive through its completion. Unsubscription
    // drains that write before closing its endpoint and acknowledging close.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        loop {
            if let Some(delivery) = self.delivery.as_mut() {
                let result = ready!(delivery.as_mut().poll(cx));
                self.delivery = None;
                if self.answer.is_ok() {
                    self.answer = result;
                }
                if self.sender.is_none() {
                    return Poll::Ready(core::mem::replace(
                        &mut self.answer,
                        Ok(()),
                    ));
                }
                if self.answer.is_err() {
                    self.closing = true;
                    self.next = None;
                }
            }
            if self.closing {
                let sender = self.sender.take().unwrap();
                self.delivery = Some(Box::pin(sender.close()));
            } else if let Some(generation) = self.next.take() {
                let sender = self.sender.as_ref().unwrap().detach();
                self.delivery =
                    Some(Box::pin(
                        async move { sender.send(generation).await },
                    ));
            } else {
                return Poll::Pending;
            }
        }
    }
}

pub(super) async fn next(
    followers: &mut BTreeMap<RawFd, Follower>,
) -> (RawFd, Result<()>) {
    poll_fn(|cx| {
        for (key, follower) in &mut *followers {
            if let Poll::Ready(answer) = follower.poll(cx) {
                return Poll::Ready((*key, answer));
            }
        }
        Poll::Pending
    })
    .await
}
