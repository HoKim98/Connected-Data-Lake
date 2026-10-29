//! The gateway's resident guest work owns a shard and its eDMA requests.

use alloc::{boxed::Box, format, vec};
use core::{future::Future, pin::Pin, time::Duration};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd},
    futures::{
        self, FutureExt, StreamExt, TryStreamExt, stream::FuturesUnordered,
    },
    result::Result,
};

use super::{
    consts,
    model::{Client, Config},
    raft::{Node, Rpc},
    transport::{self, ClientReply, Message, Reply},
};

enum Command {
    Tick,
    Accepted(OwnedFd),
    Client(Client, ClientReply),
    Raft(Rpc, OwnedFd),
    Received(usize, Result<Rpc>),
}

type Work = Pin<Box<dyn Future<Output = Option<Command>>>>;

pub struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "kv 에 그 어떤 종류의 host 구현도 개입할 수 없다.
// 난 분명 guest 코드를 작성하라고 했다."
// Binding the guest endpoint selects its sole state owner. Every caller
// submits complete messages through eDMA; guest memories share no state.
pub async fn bind() -> Result<Option<Listener>> {
    let address = consts::OWNER.parse().map_err(|_| ErrorKind::InvalidInput)?;
    // TCP listeners reuse ports in core. The same guest owns the exclusive
    // eDMA datagram endpoint, whose lifetime selects the one shard work.
    let endpoint = match builtins::socket::bind_udp(address).await {
        Ok(socket) => socket,
        Err(error) if *error.kind() == ErrorKind::AddrInUse => return Ok(None),
        Err(error) => return Err(error),
    };
    let socket = match builtins::socket::bind_tcp(address).await {
        Ok(socket) => socket,
        Err(error) => {
            let _ = endpoint.close().await;
            return Err(error);
        }
    };
    if let Err(error) =
        builtins::socket::listen(socket.as_raw_fd(), consts::QUEUE).await
    {
        let _ = socket.close().await;
        let _ = endpoint.close().await;
        return Err(error);
    }
    Ok(Some(Listener {
        endpoint,
        requests: socket,
    }))
}

async fn connection(socket: OwnedFd) -> Option<Command> {
    match transport::recv(socket.as_raw_fd()).await {
        Ok(Message::Client(request)) => {
            Some(Command::Client(request, ClientReply(socket)))
        }
        Ok(Message::Raft(request)) => Some(Command::Raft(request, socket)),
        Err(_) => {
            let _ = socket.close().await;
            None
        }
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// The gateway schedules this one guest work. Completion of an eDMA
// receive, peer request or clock event resumes its exclusively owned Node.
pub async fn run(config: Config, listener: Listener) -> Result<()> {
    let result = serve(config, &listener.requests).await;
    let _ = listener.requests.close().await;
    let _ = listener.endpoint.close().await;
    result
}

async fn serve(config: Config, listener: &OwnedFd) -> Result<()> {
    let interval = config.heartbeat_ms;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    let _ = wasm_direct_core::print::STDERR
        .write_str(&format!(
            "KV guest owner {}/{} started\n",
            config.shard, config.member
        ))
        .await;
    let mut failed = vec![false; config.peers.len()];
    let mut node = Node::new(config, transport::now().await?).await?;
    let mut accepted =
        builtins::socket_stream::accept_multishot(listener.as_raw_fd()).await?;
    let mut workers: FuturesUnordered<Work> = FuturesUnordered::new();
    loop {
        let command = {
            let next = accepted.try_next().fuse();
            let timer =
                builtins::time::sleep(Duration::from_millis(interval)).fuse();
            let done = async {
                if workers.is_empty() {
                    core::future::pending().await
                } else {
                    workers.next().await
                }
            }
            .fuse();
            futures::pin_mut!(next, timer, done);
            futures::select_biased! {
                command = done => command.flatten(),
                result = timer => {
                    result?;
                    Some(Command::Tick)
                },
                result = next => {
                    let Some(socket) = result? else { return Ok(()); };
                    Some(Command::Accepted(socket))
                },
            }
        };
        let now = transport::now().await?;
        match command {
            None | Some(Command::Tick) => {}
            Some(Command::Accepted(socket)) => {
                workers.push(Box::pin(connection(socket)))
            }
            Some(Command::Client(request, reply)) => {
                node.client(request, reply, now).await?
            }
            Some(Command::Raft(request, socket)) => {
                let response = node.incoming(request, now).await?;
                let _ =
                    transport::send(socket.as_raw_fd(), &Reply::Raft(response))
                        .await;
                let _ = socket.close().await;
            }
            Some(Command::Received(peer, response)) => {
                node.busy[peer] = false;
                match response {
                    Ok(response) => {
                        failed[peer] = false;
                        node.received(peer, response, now).await?;
                    }
                    Err(error) if !failed[peer] => {
                        failed[peer] = true;
                        let _ = wasm_direct_core::print::STDERR
                            .write_str(&format!(
                                "KV guest peer {peer}: {error}\n"
                            ))
                            .await;
                    }
                    Err(_) => {}
                }
            }
        }
        for (peer, request) in node.tick(now).await? {
            let url =
                format!("{}{}", node.config.peers[peer], consts::RPC_ROUTE);
            let deadline = now + node.config.election_ms;
            workers.push(Box::pin(async move {
                let response = transport::post(&url, &request, deadline).await;
                Some(Command::Received(peer, response))
            }));
        }
    }
}
