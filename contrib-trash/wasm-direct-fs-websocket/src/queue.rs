//! The socket task owns its submission identifiers and completion progress.
use crate::{
    consts::{
        HANDOFF_ACK, HANDOFF_READY, HANDOFF_REQUEST, MAX_BYTES, MAX_DEPTH,
        MAX_QUEUES, QUEUE_CLOSE,
    },
    wire::{self, Command, Entry, MAX_MESSAGE, Reply},
};
use alloc::{boxed::Box, collections::BTreeSet, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    fd::RawFd,
    futures::{self, FutureExt, future::poll_fn},
    pipe::TypedRx,
    result::Result,
};
use wasm_direct_tls::websocket::{Message, Receiver, Sender};

#[derive(Copy, Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameters {
    pub id: u16,
    pub depth: u16,
    pub bytes: u32,
}

impl Parameters {
    pub fn validate(&self) -> Result<()> {
        if !(1..=MAX_QUEUES).contains(&self.id)
            || !(1..=MAX_DEPTH).contains(&self.depth)
            || !(MAX_MESSAGE as u32..=MAX_BYTES).contains(&self.bytes)
        {
            bail!(InvalidInput, "invalid filesystem queue parameters");
        }
        Ok(())
    }
}

pub trait Handler {
    fn execute(&self, command: Command) -> impl Future<Output = Result<Reply>>;
}

type Work<'a> = Pin<Box<dyn Future<Output = (u16, Result<Reply>)> + 'a>>;

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// Core completion wakes the owning task. Every submitted backend reply is
// polled from that wake, including replies whose nested waker was unused.
fn poll_completed(
    pending: &mut Vec<Work<'_>>,
    context: &mut Context<'_>,
) -> Poll<(u16, Result<Reply>)> {
    for index in 0..pending.len() {
        if let Poll::Ready(reply) = pending[index].as_mut().poll(context) {
            drop(pending.swap_remove(index));
            return Poll::Ready(reply);
        }
    }
    Poll::Pending
}

pub async fn serve<H: Handler>(
    receiver: &mut Receiver<'_>,
    sender: Sender<'_>,
    parameters: Parameters,
    handler: &H,
) -> Result<()> {
    serve_with(receiver, sender, parameters, handler, None, None).await
}

pub async fn serve_nvme<H: Handler>(
    receiver: &mut Receiver<'_>,
    sender: Sender<'_>,
    parameters: Parameters,
    handler: &H,
    namespace: &crate::nvme::Namespace,
) -> Result<()> {
    namespace.validate()?;
    serve_with(receiver, sender, parameters, handler, Some(namespace), None)
        .await
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// A mounted driver acknowledges the handoff after every submitted command
// has its completion. Its OS volume remains owned by the same driver.
pub async fn serve_mount<H: Handler>(
    receiver: &mut Receiver<'_>,
    sender: Sender<'_>,
    parameters: Parameters,
    handler: &H,
    namespace: Option<&crate::nvme::Namespace>,
    handoff: &TypedRx<bool, RawFd>,
) -> Result<()> {
    if let Some(namespace) = namespace {
        namespace.validate()?;
    }
    serve_with(
        receiver,
        sender,
        parameters,
        handler,
        namespace,
        Some(handoff),
    )
    .await
}

enum Event<'a, 'b> {
    Received(&'a mut Receiver<'b>, Result<Option<Message>>),
    Completed(u16, Result<Reply>),
    Handoff(Result<bool>),
}

async fn receive<'a, 'b>(
    receiver: &'a mut Receiver<'b>,
) -> (&'a mut Receiver<'b>, Result<Option<Message>>) {
    let result = receiver.recv_limit(MAX_MESSAGE).await;
    (receiver, result)
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
// This task owns admission and socket completion. Backend commands submit
// their owned data to the subsystem's pipe2 SQ and await its response.
async fn serve_with<H: Handler>(
    receiver: &mut Receiver<'_>,
    sender: Sender<'_>,
    parameters: Parameters,
    handler: &H,
    namespace: Option<&crate::nvme::Namespace>,
    handoff: Option<&TypedRx<bool, RawFd>>,
) -> Result<()> {
    parameters.validate()?;
    let mut pending = Vec::<Work<'_>>::new();
    let mut identifiers = BTreeSet::new();
    let mut head = 0;
    let mut tail = 0;
    let mut phase = true;
    let mut handing_off = false;
    let mut retained = false;
    let answer = {
        let receiving = receive(receiver).fuse();
        let retaining = async {
            match handoff {
                Some(handoff) => handoff.next().await,
                None => core::future::pending().await,
            }
        }
        .fuse();
        futures::pin_mut!(receiving, retaining);
        loop {
            if retained && pending.is_empty() {
                break sender.send(true, HANDOFF_READY).await;
            }
            let event = if identifiers.len() < usize::from(parameters.depth)
                && (identifiers.len() + 1) * MAX_MESSAGE
                    <= parameters.bytes as usize
            {
                let completed =
                    poll_fn(|context| poll_completed(&mut pending, context))
                        .fuse();
                futures::pin_mut!(completed);
                // 교시: "std crate 는 그 어떤 경우에도 절대 사용할 수 없다."
                core::future::poll_fn(|context| {
                    if let Poll::Ready(result) =
                        retaining.as_mut().poll(context)
                    {
                        return Poll::Ready(Event::Handoff(result));
                    }
                    if let Poll::Ready((cid, reply)) =
                        completed.as_mut().poll(context)
                    {
                        return Poll::Ready(Event::Completed(cid, reply));
                    }
                    receiving.as_mut().poll(context).map(
                        |(receiver, message)| {
                            Event::Received(receiver, message)
                        },
                    )
                })
                .await
            } else {
                let (cid, reply) =
                    poll_fn(|context| poll_completed(&mut pending, context))
                        .await;
                Event::Completed(cid, reply)
            };
            match event {
                Event::Handoff(result) => {
                    if let Err(error) = result {
                        break Err(error);
                    }
                    if let Err(error) = sender.send(true, HANDOFF_REQUEST).await
                    {
                        break Err(error);
                    }
                    handing_off = true;
                }
                Event::Received(_, Ok(None)) => break Ok(()),
                Event::Received(_, Err(error)) => break Err(error),
                Event::Received(receiver, Ok(Some(message))) => {
                    if message.text && message.bytes == QUEUE_CLOSE {
                        break Ok(());
                    }
                    if handing_off
                        && message.text
                        && message.bytes == HANDOFF_ACK
                    {
                        retained = true;
                        continue;
                    }
                    let command = if message.text {
                        Err(ErrorKind::InvalidData.into())
                    } else {
                        match namespace {
                            Some(namespace) => {
                                Command::decode_nvme(message.bytes, namespace)
                            }
                            None => Command::decode(message.bytes),
                        }
                    };
                    let command = match command {
                        Ok(command) => command,
                        Err(error) => break Err(error),
                    };
                    let cid = command.entry.cid;
                    if !identifiers.insert(cid) {
                        break Err(ErrorKind::InvalidData.into());
                    }
                    head = (head + 1) % parameters.depth;
                    pending.push(Box::pin(async move {
                        (cid, handler.execute(command).await)
                    }));
                    receiving.set(receive(receiver).fuse());
                }
                Event::Completed(cid, result) => {
                    let entry = Entry {
                        sqhead: head,
                        sqid: parameters.id,
                        cid,
                        status: u16::from(phase),
                        ..Entry::default()
                    };
                    let complete = if namespace.is_some() {
                        crate::nvme::complete
                    } else {
                        wire::complete
                    };
                    let bytes = match complete(entry, result).or_else(|_| {
                        complete(entry, Err(ErrorKind::InvalidData.into()))
                    }) {
                        Ok(bytes) => bytes,
                        Err(error) => break Err(error),
                    };
                    if let Err(error) = sender.send(false, &bytes).await {
                        break Err(error);
                    }
                    identifiers.remove(&cid);
                    tail += 1;
                    if tail == parameters.depth {
                        tail = 0;
                        phase = !phase;
                    }
                }
            }
        }
    };
    // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
    // 제공하는 것에 동의한 것이다."
    // Accepted writes finish in the owner even after a peer closes its socket.
    while !pending.is_empty() {
        let _ = poll_fn(|context| poll_completed(&mut pending, context)).await;
    }
    answer
}
