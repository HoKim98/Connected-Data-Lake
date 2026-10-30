//! The guest owns local tunnels and submits registration values to its library.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{future::Future, net::SocketAddr, pin::Pin};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_raft::{Client, Service};
use wasm_direct_shard::Discovery;

use crate::{
    config::Config,
    consts,
    registry::{self, Generation, Record, Registry},
    tunnel::{Link, Session},
    wire::{self, Request, SessionRequest},
};

type Work = Pin<Box<dyn Future<Output = ()>>>;

struct Entry {
    generation: Generation,
    link: Link,
}

enum Command {
    Request(Request, OwnedFd),
    Session(SessionRequest, OwnedFd),
    Closed { token: String, key: String, generation: Generation },
}

struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "일반 token/key PolyASM 릴레이", "단일 Deployment"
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

async fn connection(
    socket: OwnedFd,
    queue: TypedTx<Command, RawFd>,
    session: bool,
) {
    if session {
        match wire::recv(socket.as_raw_fd()).await {
            Ok(request) => {
                let _ = queue.send(Command::Session(request, socket)).await;
            }
            Err(_) => { let _ = socket.close().await; }
        }
    } else {
        match wire::recv(socket.as_raw_fd()).await {
            Ok(request) => {
                let _ = queue.send(Command::Request(request, socket)).await;
            }
            Err(_) => { let _ = socket.close().await; }
        }
    }
}

async fn accept(
    listener: &OwnedFd,
    queue: TypedTx<Command, RawFd>,
    session: bool,
) -> Result<()> {
    let mut workers: FuturesUnordered<Work> = FuturesUnordered::new();
    let next = builtins::socket::accept(listener.as_raw_fd()).fuse();
    futures::pin_mut!(next);
    let answer = loop {
        let completed = async {
            if workers.is_empty() { core::future::pending().await }
            else { workers.next().await }
        }.fuse();
        futures::pin_mut!(completed);
        futures::select_biased! {
            _ = completed => {},
            result = next => {
                let socket = match result {
                    Ok(socket) => socket,
                    Err(error) => break Err(error),
                };
                workers.push(Box::pin(connection(socket, queue, session)));
                next.set(builtins::socket::accept(listener.as_raw_fd()).fuse());
            },
        }
    };
    while workers.next().await.is_some() {}
    answer
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub async fn run(config: Config) -> Result<()> {
    let endpoint = SocketAddr::new(
        config.shard.member.parse().map_err(|_| ErrorKind::InvalidInput)?,
        config.session_port,
    );
    let placement = Discovery::new(config.shard);
    let (client, owner) = Service::open(config.raft, Registry::default(), placement).await?;
    let queue = builtins::pipe::pipe2(consts::COMMANDS).await?;
    let listener = bind(config.owner).await?;
    let sessions = match bind(endpoint).await {
        Ok(sessions) => sessions,
        Err(error) => {
            let _ = listener.requests.close().await;
            let _ = listener.endpoint.close().await;
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
            return Err(error);
        }
    };
    // 교시: "분명히 반드시 guest 로만 작성한다고 했을텐데?"
    // The resident guest work retains the library owner's async frame.
    let work = owner.run();
    let commands = queue.tx.detach();
    let receiver = async {
        let (requests, sessions) = futures::join!(
            accept(&listener.requests, commands, false),
            accept(&sessions.requests, commands, true),
        );
        let _ = queue.tx.close().await;
        requests.and(sessions)
    };
    let registry = async {
        let answer = serve(queue.rx.detach(), commands, client, endpoint).await;
        let _ = queue.rx.close().await;
        answer
    };
    let (receiver, registry, owner) = futures::join!(receiver, registry, work);
    let _ = listener.requests.close().await;
    let _ = listener.endpoint.close().await;
    let _ = sessions.requests.close().await;
    let _ = sessions.endpoint.close().await;
    registry.and(receiver).and(owner)
}

async fn serve(
    requests: TypedRx<Command, RawFd>,
    queue: TypedTx<Command, RawFd>,
    client: Client,
    endpoint: SocketAddr,
) -> Result<()> {
    let mut tokens = BTreeMap::<String, BTreeMap<String, Entry>>::new();
    let mut workers: FuturesUnordered<Work> = FuturesUnordered::new();
    let request = requests.next().fuse();
    futures::pin_mut!(request);
    let answer = loop {
        let completed = async {
            if workers.is_empty() { core::future::pending().await }
            else { workers.next().await }
        }.fuse();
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
            Command::Closed { token, key, generation } => {
                if let Some(keys) = tokens.get_mut(&token) {
                    if keys.get(&key).is_some_and(|e| e.generation == generation) {
                        keys.remove(&key);
                    }
                    if keys.is_empty() { tokens.remove(&token); }
                }
                workers.push(Box::pin(async move {
                    let _ = registry::remove(client, &token, &key, generation).await;
                }));
            }
            Command::Request(Request::List { token }, socket) => {
                workers.push(Box::pin(async move {
                    let _ = list(client, &token, &socket).await;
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
                let mut generation = [0; consts::GENERATION_BYTES];
                let result = async {
                    builtins::clock::fill_random(&mut generation).await?;
                    let previous = registry::get(client, &token, &key).await?;
                    registry::register(client, &token, &key, Record { generation, endpoint }).await?;
                    Ok::<_, wasm_direct_core::error::Error>(previous)
                }.await;
                let previous = match result {
                    Ok(previous) => previous,
                    Err(_) => {
                        workers.push(Box::pin(async move {
                            let _ = session.close().await;
                            reject_registration(socket).await;
                        }));
                        continue;
                    }
                };
                let entry = Entry { generation, link: session.link() };
                if let Some(old) = tokens.entry(token.clone()).or_default().insert(key.clone(), entry) {
                    workers.push(Box::pin(async move { let _ = old.link.stop().await; }));
                }
                if let Some(previous) = previous.filter(|record| record.endpoint != endpoint) {
                    let token = token.clone();
                    let key = key.clone();
                    workers.push(Box::pin(async move {
                        let _ = session_command(previous.endpoint, SessionRequest::Stop {
                            token, key, generation: previous.generation,
                        }).await;
                    }));
                }
                workers.push(Box::pin(async move {
                    let closed = async move {
                        let _ = queue.send(Command::Closed { token, key, generation }).await;
                    };
                    let _ = session.run(fd, closed).await;
                    let _ = wire::send(socket.as_raw_fd(), &true).await;
                    let _ = socket.close().await;
                }));
            }
            Command::Request(Request::Forward { token, key, fd, head, websocket }, socket) => {
                let local = tokens.get(&token).and_then(|keys| keys.get(&key))
                    .filter(|entry| entry.link.is_open())
                    .map(|entry| (entry.generation, entry.link.clone()));
                workers.push(Box::pin(async move {
                    let record = registry::get(client, &token, &key).await;
                    match record {
                        Ok(Some(record)) if record.endpoint == endpoint => {
                            if let Some((_, link)) = local.filter(|(g, _)| *g == record.generation) {
                                let _ = forward(link, socket, Some(fd), head, websocket).await;
                            } else { reject_forward(socket).await; }
                        }
                        Ok(Some(record)) => {
                            let _ = forward_remote(socket, fd, token, key, record, head, websocket).await;
                        }
                        _ => reject_forward(socket).await,
                    }
                }));
            }
            Command::Session(request, socket) => {
                let (token, key, generation) = match &request {
                    SessionRequest::Open { token, key, generation, .. }
                    | SessionRequest::Alive { token, key, generation }
                    | SessionRequest::Stop { token, key, generation } => (token, key, generation),
                };
                let link = tokens.get(token).and_then(|keys| keys.get(key))
                    .filter(|entry| entry.generation == *generation && entry.link.is_open())
                    .map(|entry| entry.link.clone());
                workers.push(Box::pin(async move {
                    match request {
                        SessionRequest::Open { head, websocket, .. } => {
                            if let Some(link) = link {
                                let _ = forward(link, socket, None, head, websocket).await;
                            } else { reject_forward(socket).await; }
                        }
                        SessionRequest::Alive { .. } => {
                            let _ = wire::send(socket.as_raw_fd(), &link.is_some()).await;
                            let _ = socket.close().await;
                        }
                        SessionRequest::Stop { .. } => {
                            if let Some(link) = link { let _ = link.stop().await; }
                            let _ = wire::send(socket.as_raw_fd(), &true).await;
                            let _ = socket.close().await;
                        }
                    }
                }));
            }
        }
    };
    for (_, keys) in tokens {
        for (_, entry) in keys {
            workers.push(Box::pin(async move { let _ = entry.link.stop().await; }));
        }
    }
    while workers.next().await.is_some() {}
    answer
}

// 교시: "WS 세션이 하나라도 살아있고", "동일한 사용자 접근으로 간주한다."
async fn list(client: Client, token: &str, socket: &OwnedFd) -> Result<()> {
    for (key, generations) in registry::list(client, token).await? {
        let current = registry::get(client, token, &key).await?;
        let live = match &current {
            Some(record) => session_command(record.endpoint, SessionRequest::Alive {
                token: token.into(), key: key.clone(), generation: record.generation,
            }).await.unwrap_or(false),
            None => false,
        };
        if live {
            wire::send(socket.as_raw_fd(), &key).await?;
        } else {
            if let Some(record) = current {
                registry::remove(client, token, &key, record.generation).await?;
            }
            for record in generations {
                registry::remove(client, token, &key, record.generation).await?;
            }
        }
    }
    wire::send_bytes(socket.as_raw_fd(), &[]).await
}

async fn session_command(endpoint: SocketAddr, request: SessionRequest) -> Result<bool> {
    let socket = builtins::socket::connect_tcp(endpoint).await?;
    let answer = async {
        wire::send(socket.as_raw_fd(), &request).await?;
        wire::recv(socket.as_raw_fd()).await
    }.await;
    let _ = socket.close().await;
    answer
}

async fn reject_registration(socket: OwnedFd) {
    let _ = wire::send(socket.as_raw_fd(), &false).await;
    let _ = socket.close().await;
}

async fn reject_forward(socket: OwnedFd) {
    let _ = wire::send(socket.as_raw_fd(), &consts::HTTP_NOT_FOUND).await;
    let _ = socket.close().await;
}

// 교시: "REST API 및 WS 중계. Authorization Bearer token 헤더 필요."
// All tunnel bytes go through eDMA; a remote guest receives framed bytes
// instead of an operating-system descriptor belonging to this gateway.
async fn forward(
    link: Link,
    socket: OwnedFd,
    fd: Option<RawFd>,
    head: Vec<u8>,
    websocket: bool,
) -> Result<()> {
    let channel = match link.open(head).await {
        Ok(channel) => channel,
        Err(error) => {
            let _ = wire::send(socket.as_raw_fd(), &consts::HTTP_UNAVAILABLE).await;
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
                if bytes.is_empty() { return Ok(()); }
                channel.send(bytes).await?;
            }
        }.fuse();
        let download = async {
            while let Some(bytes) = channel.recv().await? {
                if let Some(fd) = fd { builtins::socket::send_exact(&bytes, fd).await?; }
                else { wire::send_bytes(source, &bytes).await?; }
            }
            Ok(())
        }.fuse();
        futures::pin_mut!(upload, download);
        let (uploaded, answer) = futures::select_biased! {
            answer = download => (false, answer),
            answer = upload => (true, answer),
        };
        if uploaded {
            if websocket || answer.is_err() { let _ = channel.shutdown().await; }
            answer.and(download.await)
        } else {
            if let Some(fd) = fd {
                if websocket { let _ = builtins::socket::send_exact(consts::WS_CLOSE, fd).await; }
                let _ = wire::send(source, &true).await;
            } else { let _ = wire::send_bytes(source, &[]).await; }
            let _ = socket.take().unwrap().close().await;
            let _ = channel.shutdown().await;
            let _ = upload.await;
            answer
        }
    };
    let _ = channel.close().await;
    if let Some(socket) = socket {
        if fd.is_some() { let _ = wire::send(socket.as_raw_fd(), &true).await; }
        else { let _ = wire::send_bytes(socket.as_raw_fd(), &[]).await; }
        let _ = socket.close().await;
    }
    result
}

async fn forward_remote(
    socket: OwnedFd,
    fd: RawFd,
    token: String,
    key: String,
    record: Record,
    head: Vec<u8>,
    websocket: bool,
) -> Result<()> {
    let remote = match builtins::socket::connect_tcp(record.endpoint).await {
        Ok(remote) => remote,
        Err(error) => { reject_forward(socket).await; return Err(error); }
    };
    let request = SessionRequest::Open {
        token, key, generation: record.generation, head, websocket,
    };
    let opened = async {
        wire::send(remote.as_raw_fd(), &request).await?;
        let status: u16 = wire::recv(remote.as_raw_fd()).await?;
        wire::send(socket.as_raw_fd(), &status).await?;
        Ok::<_, wasm_direct_core::error::Error>(status)
    }.await;
    if !matches!(opened, Ok(consts::HTTP_OK)) {
        let _ = remote.close().await;
        let _ = socket.close().await;
        return opened.map(|_| ());
    }
    let mut socket = Some(socket);
    let mut remote = Some(remote);
    let source = socket.as_ref().unwrap().as_raw_fd();
    let destination = remote.as_ref().unwrap().as_raw_fd();
    let answer = {
        let upload = async {
            loop {
                let bytes = wire::recv_bytes(source).await?;
                wire::send_bytes(destination, &bytes).await?;
                if bytes.is_empty() { return Ok(()); }
            }
        }.fuse();
        let download = async {
            loop {
                let bytes = wire::recv_bytes(destination).await?;
                if bytes.is_empty() { return Ok(()); }
                builtins::socket::send_exact(&bytes, fd).await?;
            }
        }.fuse();
        futures::pin_mut!(upload, download);
        let (uploaded, answer) = futures::select_biased! {
            answer = download => (false, answer),
            answer = upload => (true, answer),
        };
        if uploaded {
            if answer.is_err() { let _ = remote.take().unwrap().close().await; }
            answer.and(download.await)
        } else {
            if websocket { let _ = builtins::socket::send_exact(consts::WS_CLOSE, fd).await; }
            let _ = wire::send(source, &true).await;
            let _ = socket.take().unwrap().close().await;
            let _ = upload.await;
            answer
        }
    };
    if let Some(remote) = remote { let _ = remote.close().await; }
    if let Some(socket) = socket {
        let _ = wire::send(socket.as_raw_fd(), &true).await;
        let _ = socket.close().await;
    }
    answer
}
