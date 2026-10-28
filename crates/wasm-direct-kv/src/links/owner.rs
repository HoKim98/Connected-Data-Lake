//! One guest task owns all mutable state and receives work through eDMA.

use alloc::format;
use core::time::Duration;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, StreamExt, TryStreamExt, stream::FuturesUnordered},
    pipe::TypedTx,
    result::Result,
};

use super::{
    consts,
    model::{Answer, Client, Config},
    raft::{Node, Rpc},
    transport::{self, Message, Reply},
};

// 교시: "wasm-direct-core task spawn + pipe2 로 ... 전용으로 만들어
// 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
enum Command {
    Tick,
    Client(Client, TypedTx<Answer>),
    Raft(Rpc, TypedTx<Rpc>),
    Received(usize, Option<Rpc>),
}

async fn connection(socket: OwnedFd, queue: TypedTx<Command, RawFd>) {
    let result: Result<()> = async {
        let reply = match transport::recv(socket.as_raw_fd()).await? {
            Message::Client(request) => {
                let response = builtins::pipe::pipe2(consts::REPLIES).await?;
                queue.send(Command::Client(request, response.tx)).await?;
                let answer = response.rx.next().await;
                let _ = response.rx.close().await;
                Reply::Client(answer?)
            }
            Message::Raft(request) => {
                let response = builtins::pipe::pipe2(consts::REPLIES).await?;
                queue.send(Command::Raft(request, response.tx)).await?;
                let answer = response.rx.next().await;
                let _ = response.rx.close().await;
                Reply::Raft(answer?)
            }
        };
        transport::send(socket.as_raw_fd(), &reply).await
    }
    .await;
    let _ = result;
    let _ = socket.close().await;
}

async fn receive(queue: TypedTx<Command, RawFd>) -> Result<()> {
    let socket = builtins::socket::bind_tcp(
        consts::OWNER.parse().map_err(|_| ErrorKind::InvalidInput)?,
    )
    .await?;
    builtins::socket::listen(socket.as_raw_fd(), consts::QUEUE).await?;
    let mut accepted =
        builtins::socket_stream::accept_multishot(socket.as_raw_fd()).await?;
    let mut workers = FuturesUnordered::new();
    loop {
        let next = accepted.try_next().fuse();
        let done = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(next, done);
        futures::select_biased! {
            _ = done => {},
            result = next => {
                let Some(socket) = result? else { break; };
                workers.push(connection(socket, queue));
            },
        }
    }
    socket.close().await
}

pub async fn run(config: Config) -> Result<()> {
    let queue = builtins::pipe::pipe2(consts::QUEUE).await?;
    let sender = queue.tx.detach();
    let interval = config.heartbeat_ms;
    // The gateway spawns this guest work. Its eDMA pipe is the owner's SQ;
    // request and transport futures submit commands without owning Raft state.
    let receiver = receive(sender);
    let timer = async move {
        loop {
            builtins::time::sleep(Duration::from_millis(interval)).await?;
            sender.send(Command::Tick).await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, wasm_direct_core::error::Error>(())
    };
    let mut node = Node::new(config, transport::now().await?).await?;
    let mut workers = FuturesUnordered::new();
    let receiver = receiver.fuse();
    let timer = timer.fuse();
    futures::pin_mut!(receiver, timer);
    loop {
        let received = queue.rx.next().fuse();
        let done = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(received, done);
        let command = futures::select_biased! {
            result = receiver => return result,
            result = timer => return result,
            _ = done => continue,
            command = received => command?,
        };
        let now = transport::now().await?;
        match command {
            Command::Tick => {},
            Command::Client(request, reply) => node.client(request, reply, now).await?,
            Command::Raft(request, reply) => {
                let response = node.incoming(request, now).await?;
                let _ = reply.send(response).await;
                let _ = reply.close().await;
            }
            Command::Received(peer, response) => {
                node.busy[peer] = false;
                if let Some(response) = response {
                    node.received(peer, response, now).await?;
                }
            }
        }
        for (peer, request) in node.tick(now).await? {
            let url = format!("{}{}", node.config.peers[peer], consts::RPC_ROUTE);
            let deadline = now + node.config.election_ms;
            workers.push(async move {
                let response = transport::post(&url, &request, deadline).await.ok();
                let _ = sender.send(Command::Received(peer, response)).await;
            });
        }
    }
}
