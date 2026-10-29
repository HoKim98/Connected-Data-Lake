//! The resident guest work owns Map<token, Map<key, live tunnel>>.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{future::Future, net::SocketAddr, pin::Pin};
use wasm_direct_core::{
    builtins,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{
        self, FutureExt, StreamExt, stream::FuturesUnordered,
    },
    pipe::{TypedRx, TypedTx},
    result::Result,
};

use crate::{
    consts,
    tunnel::{Link, Session},
    wire::{self, Request},
};

type Work = Pin<Box<dyn Future<Output = ()>>>;

struct Entry {
    generation: u64,
    link: Link,
}

enum Command {
    Request(Request, OwnedFd),
    Closed {
        token: String,
        key: String,
        generation: u64,
    },
}

struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "일반 token/key PolyASM 릴레이", "단일 Deployment"
// Module::spawn owns this resident work; HTTP works connect to its queue.
async fn bind(address: SocketAddr) -> Result<Listener> {
    let endpoint = builtins::socket::bind_udp(address).await?;
    let requests = match builtins::socket::bind_tcp(address).await {
        Ok(socket) => socket,
        Err(error) => {
            let _ = endpoint.close().await;
            return Err(error);
        }
    };
    if let Err(error) =
        builtins::socket::listen(requests.as_raw_fd(), consts::COMMANDS).await
    {
        let _ = requests.close().await;
        let _ = endpoint.close().await;
        return Err(error);
    }
    Ok(Listener { endpoint, requests })
}

async fn connection(socket: OwnedFd, queue: TypedTx<Command, RawFd>) {
    match wire::recv(socket.as_raw_fd()).await {
        Ok(request) => {
            let _ = queue.send(Command::Request(request, socket)).await;
        }
        Err(_) => {
            let _ = socket.close().await;
        }
    }
}

async fn accept(
    listener: &OwnedFd,
    queue: TypedTx<Command, RawFd>,
) -> Result<()> {
    let mut workers: FuturesUnordered<Work> = FuturesUnordered::new();
    let next = builtins::socket::accept(listener.as_raw_fd()).fuse();
    futures::pin_mut!(next);
    let answer = loop {
        let completed = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(completed);
        futures::select_biased! {
            _ = completed => {},
            result = next => {
                let socket = match result {
                    Ok(socket) => socket,
                    Err(error) => break Err(error),
                };
                workers.push(Box::pin(connection(socket, queue)));
                next.set(builtins::socket::accept(listener.as_raw_fd()).fuse());
            },
        }
    };
    while workers.next().await.is_some() {
    }
    answer
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Module::spawn owns the entire resident core task. The queue transfers
// owned commands while each pending socket operation retains its frame.
pub async fn run(address: SocketAddr) -> Result<()> {
    let queue = wasm_direct_guest_extension::pipe2(consts::COMMANDS).await?;
    let listener = match bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = queue.tx.close().await;
            let _ = queue.rx.close().await;
            return Err(error);
        }
    };
    let commands = queue.tx.detach();
    let receiver = async {
        let answer = accept(&listener.requests, commands).await;
        let _ = queue.tx.close().await;
        answer
    };
    let registry = async {
        let answer = serve(queue.rx.detach(), commands).await;
        let _ = queue.rx.close().await;
        answer
    };
    let (receiver, registry) = futures::join!(receiver, registry);
    let _ = listener.requests.close().await;
    let _ = listener.endpoint.close().await;
    registry.and(receiver)
}

async fn serve(
    requests: TypedRx<Command, RawFd>,
    queue: TypedTx<Command, RawFd>,
) -> Result<()> {
    let mut tokens = BTreeMap::<String, BTreeMap<String, Entry>>::new();
    let mut workers: FuturesUnordered<Work> = FuturesUnordered::new();
    let mut generation = 0_u64;
    let request = requests.next().fuse();
    futures::pin_mut!(request);
    let answer = loop {
        let completed = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(completed);
        let command = futures::select_biased! {
            _ = completed => continue,
            command = request => match command {
                Ok(command) => command,
                Err(error) => break Err(error),
            },
        };
        request.set(requests.next().fuse());
        match command {
            Command::Closed {
                token,
                key,
                generation,
            } => {
                if let Some(keys) = tokens.get_mut(&token) {
                    // 교시: "dead WS 제거", "연결 교체 시 기존 정리가 새 항목을
                    // 지우지 않게" The retiring connection
                    // names the generation it owns.
                    if keys
                        .get(&key)
                        .is_some_and(|entry| entry.generation == generation)
                    {
                        keys.remove(&key);
                    }
                    if keys.is_empty() {
                        tokens.remove(&token);
                    }
                }
            }
            Command::Request(Request::List { token }, socket) => {
                let keys: Vec<String> = tokens
                    .get(&token)
                    .into_iter()
                    .flat_map(|keys| keys.iter())
                    .filter(|(_, entry)| entry.link.is_open())
                    .map(|(key, _)| key.clone())
                    .collect();
                workers.push(Box::pin(async move {
                    for key in keys {
                        if wire::send(socket.as_raw_fd(), &key).await.is_err() {
                            let _ = socket.close().await;
                            return;
                        }
                    }
                    let _ = wire::send_bytes(socket.as_raw_fd(), &[]).await;
                    let _ = socket.close().await;
                }));
            }
            Command::Request(Request::Register { token, key, fd }, socket) => {
                let session = match Session::open().await {
                    Ok(session) => session,
                    Err(_) => {
                        workers.push(Box::pin(reject_registration(socket)));
                        continue;
                    }
                };
                let Some(next) = generation.checked_add(1) else {
                    workers.push(Box::pin(async move {
                        let _ = session.close().await;
                        reject_registration(socket).await;
                    }));
                    continue;
                };
                generation = next;
                let entry = Entry {
                    generation,
                    link: session.link(),
                };
                if let Some(old) = tokens
                    .entry(token.clone())
                    .or_default()
                    .insert(key.clone(), entry)
                {
                    workers.push(Box::pin(async move {
                        let _ = old.link.stop().await;
                    }));
                }
                workers.push(Box::pin(async move {
                    let closed = async move {
                        let _ = queue
                            .send(Command::Closed {
                                token,
                                key,
                                generation,
                            })
                            .await;
                    };
                    let _ = session.run(fd, closed).await;
                    let _ = wire::send(socket.as_raw_fd(), &true).await;
                    let _ = socket.close().await;
                }));
            }
            Command::Request(
                Request::Forward {
                    token,
                    key,
                    fd,
                    head,
                    websocket,
                },
                socket,
            ) => {
                let link = tokens
                    .get(&token)
                    .and_then(|keys| keys.get(&key))
                    .filter(|entry| entry.link.is_open())
                    .map(|entry| entry.link.clone());
                workers.push(Box::pin(async move {
                    let Some(link) = link else {
                        let _ = wire::send(
                            socket.as_raw_fd(),
                            &consts::HTTP_NOT_FOUND,
                        )
                        .await;
                        let _ = socket.close().await;
                        return;
                    };
                    let _ = forward(link, socket, fd, head, websocket).await;
                }));
            }
        }
    };
    for (_, keys) in tokens {
        for (_, entry) in keys {
            workers.push(Box::pin(async move {
                let _ = entry.link.stop().await;
            }));
        }
    }
    // Session::run joins its reader and writer; retain every session and
    // forwarding frame until their submitted eDMA operations complete.
    while workers.next().await.is_some() {
    }
    answer
}

async fn reject_registration(socket: OwnedFd) {
    let _ = wire::send(socket.as_raw_fd(), &false).await;
    let _ = socket.close().await;
}

async fn forward(
    link: Link,
    socket: OwnedFd,
    fd: RawFd,
    head: Vec<u8>,
    websocket: bool,
) -> Result<()> {
    let channel = match link.open(head).await {
        Ok(channel) => channel,
        Err(error) => {
            let _ =
                wire::send(socket.as_raw_fd(), &consts::HTTP_UNAVAILABLE).await;
            let _ = socket.close().await;
            return Err(error);
        }
    };
    if let Err(error) = wire::send(socket.as_raw_fd(), &consts::HTTP_OK).await {
        let _ = channel.close().await;
        let _ = socket.close().await;
        return Err(error);
    }
    let mut socket = Some(socket);
    let source = socket.as_ref().unwrap().as_raw_fd();
    let result = {
        let upload = async {
            loop {
                let bytes = wire::recv_bytes(source).await?;
                if bytes.is_empty() {
                    return Ok(());
                }
                channel.send(bytes).await?;
            }
        }
        .fuse();
        let download = async {
            while let Some(bytes) = channel.recv().await? {
                builtins::socket::send_exact(&bytes, fd).await?;
            }
            Ok(())
        }
        .fuse();
        futures::pin_mut!(upload, download);
        let (uploaded, answer) = futures::select_biased! {
            answer = download => (false, answer),
            answer = upload => (true, answer),
        };
        if uploaded {
            if websocket || answer.is_err() {
                let _ = channel.shutdown().await;
            }
            answer.and(download.await)
        } else {
            if websocket {
                let _ =
                    builtins::socket::send_exact(consts::WS_CLOSE, fd).await;
            }
            let _ = wire::send(source, &true).await;
            // The internal request socket belongs to this work. Closing it
            // releases the pending receive while its buffer remains alive.
            let _ = socket.take().unwrap().close().await;
            let _ = channel.shutdown().await;
            let _ = upload.await;
            answer
        }
    };
    let _ = channel.close().await;
    if let Some(socket) = socket {
        let _ = wire::send(socket.as_raw_fd(), &true).await;
        let _ = socket.close().await;
    }
    result
}
