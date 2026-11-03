//! The guest owns local tunnels and submits registration values to its library.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    vec::Vec,
};
use core::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, Stream, StreamExt},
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

type Work<T = ()> = Pin<Box<dyn Future<Output = T>>>;

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// Poll the owned request and session frames with the resident task's waker.
// Each frame retains its sockets and buffers through the final completion.
struct Pending<T = ()> {
    entries: VecDeque<Work<T>>,
}

impl<T> Pending<T> {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    fn push(&mut self, work: Work<T>) {
        self.entries.push_back(work);
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<T> Stream for Pending<T> {
    type Item = T;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let entries = &mut self.get_mut().entries;
        for _ in 0..entries.len() {
            let mut work = entries.pop_front().unwrap();
            if let Poll::Ready(value) = work.as_mut().poll(cx) {
                return Poll::Ready(Some(value));
            }
            entries.push_back(work);
        }
        if entries.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }
}

struct Entry {
    generation: Generation,
    link: Link,
}

struct Registration {
    token: String,
    key: String,
    fd: RawFd,
    socket: OwnedFd,
}

struct Prepared {
    request: Registration,
    session: Session,
    generation: Generation,
}

enum Command {
    Request(Request, OwnedFd),
    Session(SessionRequest, OwnedFd),
    Closed {
        token: String,
        key: String,
        generation: Generation,
    },
    Prepared(Option<Prepared>),
    Published {
        token: String,
        key: String,
        generation: Generation,
        published: bool,
    },
    Resolve {
        token: String,
        key: String,
        generation: Generation,
        reply: TypedTx<Option<Link>, RawFd>,
    },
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
            Err(_) => {
                let _ = socket.close().await;
            }
        }
    } else {
        match wire::recv(socket.as_raw_fd()).await {
            Ok(request) => {
                let _ = queue.send(Command::Request(request, socket)).await;
            }
            Err(_) => {
                let _ = socket.close().await;
            }
        }
    }
}

async fn accept(
    listener: &OwnedFd,
    queue: TypedTx<Command, RawFd>,
    session: bool,
) -> Result<()> {
    let mut workers = Pending::new();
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
        config
            .shard
            .member
            .parse()
            .map_err(|_| ErrorKind::InvalidInput)?,
        config.session_port,
    );
    let placement = Discovery::new(config.shard);
    let (client, owner) =
        Service::open(config.raft, Registry::default(), placement).await?;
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
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // A new socket owns its generation before that generation reaches the
    // shared registry. The current generation remains available meanwhile.
    let mut preparing = BTreeMap::<(String, String, Generation), Link>::new();
    let mut workers = Pending::new();
    let mut registrations = VecDeque::new();
    let mut registering = false;
    let request = requests.next().fuse();
    futures::pin_mut!(request);
    let answer = loop {
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
        // 한다." Registration commits retain their order while the session
        // owner continues polling the existing tunnels and their completions.
        if !registering && let Some(registration) = registrations.pop_front() {
            registering = true;
            workers.push(Box::pin(prepare(registration, queue)));
        }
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
                preparing.remove(&(token.clone(), key.clone(), generation));
                if let Some(keys) = tokens.get_mut(&token) {
                    if keys
                        .get(&key)
                        .is_some_and(|e| e.generation == generation)
                    {
                        keys.remove(&key);
                    }
                    if keys.is_empty() {
                        tokens.remove(&token);
                    }
                }
                workers.push(Box::pin(async move {
                    let _ = registry::remove(client, &token, &key, generation)
                        .await;
                }));
            }
            Command::Request(Request::List { token }, socket) => {
                workers.push(Box::pin(async move {
                    let _ = list(client, &token, &socket).await;
                    let _ = socket.close().await;
                }));
            }
            Command::Request(Request::Register { token, key, fd }, socket) => {
                registrations.push_back(Registration {
                    token,
                    key,
                    fd,
                    socket,
                });
            }
            Command::Prepared(prepared) => {
                let Some(Prepared {
                    request:
                        Registration {
                            token,
                            key,
                            fd,
                            socket,
                        },
                    session,
                    generation,
                }) = prepared
                else {
                    registering = false;
                    continue;
                };
                preparing.insert(
                    (token.clone(), key.clone(), generation),
                    session.link(),
                );
                workers.push(Box::pin(async move {
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
                    // 일체 연결이 끊기지 않게 하는 것을 포함한다."
                    // The request owner sends HTTP 101 after both registry
                    // commits. WebSocket frames start after that owner returns
                    // the upgrade completion through the same request queue.
                    let published = registry::register(
                        client,
                        &token,
                        &key,
                        Record {
                            generation,
                            endpoint,
                        },
                    )
                    .await
                    .is_ok();
                    let upgraded = wire::send(socket.as_raw_fd(), &published)
                        .await
                        .is_ok()
                        && published
                        && wire::recv::<bool>(socket.as_raw_fd())
                            .await
                            .unwrap_or(false);
                    let _ = queue
                        .send(Command::Published {
                            token: token.clone(),
                            key: key.clone(),
                            generation,
                            published: upgraded,
                        })
                        .await;
                    if !upgraded {
                        let _ = session.close().await;
                        let _ = socket.close().await;
                        return;
                    }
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
            Command::Published {
                token,
                key,
                generation,
                published,
            } => {
                registering = false;
                let link =
                    preparing.remove(&(token.clone(), key.clone(), generation));
                if published && link.as_ref().is_some_and(Link::is_open) {
                    let entry = Entry {
                        generation,
                        link: link.unwrap(),
                    };
                    if let Some(old) = tokens
                        .entry(token.clone())
                        .or_default()
                        .insert(key.clone(), entry)
                    {
                        workers.push(Box::pin(async move {
                            let _ = old.link.retire().await;
                        }));
                    }
                    workers.push(Box::pin(async move {
                        let _ = retire_superseded(client, &token, &key).await;
                    }));
                } else {
                    workers.push(Box::pin(async move {
                        if let Some(link) = link {
                            let _ = link.stop().await;
                        }
                        let _ =
                            registry::remove(client, &token, &key, generation)
                                .await;
                    }));
                }
            }
            Command::Resolve {
                token,
                key,
                generation,
                reply,
            } => {
                let link = tokens
                    .get(&token)
                    .and_then(|keys| keys.get(&key))
                    .filter(|entry| entry.generation == generation)
                    .map(|entry| entry.link.clone())
                    .or_else(|| {
                        preparing.get(&(token, key, generation)).cloned()
                    })
                    .filter(Link::is_open);
                workers.push(Box::pin(async move {
                    let _ = reply.send(link).await;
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
                workers.push(Box::pin(async move {
                    let record = registry::get(client, &token, &key).await;
                    match record {
                        Ok(Some(record)) if record.endpoint == endpoint => {
                            if let Ok(Some(link)) =
                                resolve(queue, token, key, record.generation)
                                    .await
                            {
                                let _ = forward(
                                    link,
                                    socket,
                                    Some(fd),
                                    head,
                                    websocket,
                                )
                                .await;
                            } else {
                                reject_forward(socket).await;
                            }
                        }
                        Ok(Some(record)) => {
                            let _ = forward_remote(
                                socket, fd, token, key, record, head, websocket,
                            )
                            .await;
                        }
                        Ok(None) => reject_forward(socket).await,
                        // 교시: "REST API 및 WS 중계."
                        // Registry failures keep their request failure status;
                        // only an absent live registration reports a missing
                        // key.
                        Err(_) => {
                            let _ = wire::send(
                                socket.as_raw_fd(),
                                &consts::HTTP_UNAVAILABLE,
                            )
                            .await;
                            let _ = socket.close().await;
                        }
                    }
                }));
            }
            Command::Session(request, socket) => {
                let (token, key, generation) = match &request {
                    SessionRequest::Open {
                        token,
                        key,
                        generation,
                        ..
                    }
                    | SessionRequest::Alive {
                        token,
                        key,
                        generation,
                    }
                    | SessionRequest::Retire {
                        token,
                        key,
                        generation,
                    }
                    | SessionRequest::Stop {
                        token,
                        key,
                        generation,
                    } => (token, key, generation),
                };
                let link = tokens
                    .get(token)
                    .and_then(|keys| keys.get(key))
                    .filter(|entry| {
                        entry.generation == *generation && entry.link.is_open()
                    })
                    .map(|entry| entry.link.clone())
                    .or_else(|| {
                        preparing
                            .get(&(token.clone(), key.clone(), *generation))
                            .filter(|link| link.is_open())
                            .cloned()
                    });
                workers.push(Box::pin(async move {
                    match request {
                        SessionRequest::Open {
                            head, websocket, ..
                        } => {
                            if let Some(link) = link {
                                let _ = forward(
                                    link, socket, None, head, websocket,
                                )
                                .await;
                            } else {
                                reject_forward(socket).await;
                            }
                        }
                        SessionRequest::Alive { .. } => {
                            let _ =
                                wire::send(socket.as_raw_fd(), &link.is_some())
                                    .await;
                            let _ = socket.close().await;
                        }
                        SessionRequest::Stop { .. } => {
                            if let Some(link) = link {
                                let _ = link.stop().await;
                            }
                            let _ = wire::send(socket.as_raw_fd(), &true).await;
                            let _ = socket.close().await;
                        }
                        SessionRequest::Retire { .. } => {
                            if let Some(link) = link {
                                let _ = link.retire().await;
                            }
                            let _ = wire::send(socket.as_raw_fd(), &true).await;
                            let _ = socket.close().await;
                        }
                    }
                }));
            }
        }
    };
    for Registration { socket, .. } in registrations {
        workers.push(Box::pin(reject_registration(socket)));
    }
    for (_, keys) in tokens {
        for (_, entry) in keys {
            workers.push(Box::pin(async move {
                let _ = entry.link.stop().await;
            }));
        }
    }
    for (_, link) in preparing {
        workers.push(Box::pin(async move {
            let _ = link.stop().await;
        }));
    }
    while workers.next().await.is_some() {}
    answer
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The owner admits the socket before publishing its generation through Raft.
async fn prepare(request: Registration, queue: TypedTx<Command, RawFd>) {
    let session = match Session::open().await {
        Ok(session) => session,
        Err(_) => {
            reject_registration(request.socket).await;
            let _ = queue.send(Command::Prepared(None)).await;
            return;
        }
    };
    let mut generation = [0; consts::GENERATION_BYTES];
    match builtins::clock::fill_random(&mut generation).await {
        Ok(()) => {
            let _ = queue
                .send(Command::Prepared(Some(Prepared {
                    request,
                    session,
                    generation,
                })))
                .await;
        }
        Err(_) => {
            let _ = session.close().await;
            reject_registration(request.socket).await;
            let _ = queue.send(Command::Prepared(None)).await;
        }
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Resolve the committed generation at the socket owner after the registry
// read, retaining the new connection while its publication completes.
async fn resolve(
    queue: TypedTx<Command, RawFd>,
    token: String,
    key: String,
    generation: Generation,
) -> Result<Option<Link>> {
    let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
    let answer = match queue
        .send(Command::Resolve {
            token,
            key,
            generation,
            reply: reply.tx.detach(),
        })
        .await
    {
        Ok(()) => reply.rx.next().await,
        Err(error) => Err(error),
    };
    let _ = reply.rx.close().await;
    let _ = reply.tx.close().await;
    answer
}

// 교시: "WS 세션이 하나라도 살아있고", "동일한 사용자 접근으로 간주한다."
async fn list(client: Client, token: &str, socket: &OwnedFd) -> Result<()> {
    for (key, generations) in registry::list(client, token).await? {
        let current = registry::get(client, token, &key).await?;
        let live = match &current {
            Some(record) => {
                session_command(
                    record.endpoint,
                    SessionRequest::Alive {
                        token: token.into(),
                        key: key.clone(),
                        generation: record.generation,
                    },
                )
                // 교시: "WS 세션이 하나라도 살아있고"
                // A failed ownership query retains the committed registration.
                .await?
            }
            None => false,
        };
        if live {
            wire::send(socket.as_raw_fd(), &key).await?;
        } else {
            if let Some(record) = current {
                registry::remove(client, token, &key, record.generation)
                    .await?;
            }
            for record in generations {
                registry::remove(client, token, &key, record.generation)
                    .await?;
            }
        }
    }
    wire::send_bytes(socket.as_raw_fd(), &[]).await
}

async fn session_command(
    endpoint: SocketAddr,
    request: SessionRequest,
) -> Result<bool> {
    let socket = builtins::socket::connect_tcp(endpoint).await?;
    let answer = async {
        wire::send(socket.as_raw_fd(), &request).await?;
        wire::recv(socket.as_raw_fd()).await
    }
    .await;
    let _ = socket.close().await;
    answer
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
// 않게 하는 것을 포함한다."
// Read the committed listing before the current generation. Every different
// listed generation has already been replaced; its owned streams drain first.
async fn retire_superseded(
    client: Client,
    token: &str,
    key: &str,
) -> Result<()> {
    let generations = registry::list(client, token)
        .await?
        .remove(key)
        .unwrap_or_default();
    let Some(current) = registry::get(client, token, key).await? else {
        return Ok(());
    };
    // Each retained generation owns its retirement. A departed endpoint
    // keeps its recorded generation while other live owners drain theirs.
    let mut retiring = Pending::new();
    for record in generations {
        if record.generation != current.generation {
            retiring.push(Box::pin(session_command(
                record.endpoint,
                SessionRequest::Retire {
                    token: token.into(),
                    key: key.into(),
                    generation: record.generation,
                },
            )));
        }
    }
    let mut result = Ok(());
    while let Some(answer) = retiring.next().await {
        result = result.and(answer.map(|_| ()));
    }
    result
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
                    if websocket {
                        return Ok(());
                    }
                    // 교시: "REST API 및 WS 중계."
                    // HTTP body completion keeps the request's cancellation
                    // queue owned until its backend response finishes.
                    continue;
                }
                channel.send(bytes).await?;
            }
        }
        .fuse();
        let download = async {
            while let Some(bytes) = channel.recv().await? {
                if let Some(fd) = fd {
                    builtins::socket::send_exact(&bytes, fd).await?;
                } else {
                    wire::send_bytes(source, &bytes).await?;
                }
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
            if fd.is_some() {
                // 교시: "REST API 및 WS 중계."
                // The backend's close frame already travelled in its DATA.
                // Completing this byte stream adds no second protocol frame.
                let _ = wire::send(source, &true).await;
            } else {
                let _ = wire::send_bytes(source, &[]).await;
            }
            let _ = socket.take().unwrap().close().await;
            let _ = channel.shutdown().await;
            let _ = upload.await;
            answer
        }
    };
    let _ = channel.close().await;
    if let Some(socket) = socket {
        if fd.is_some() {
            let _ = wire::send(socket.as_raw_fd(), &true).await;
        } else {
            let _ = wire::send_bytes(socket.as_raw_fd(), &[]).await;
        }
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
        Err(error) => {
            reject_forward(socket).await;
            return Err(error);
        }
    };
    let request = SessionRequest::Open {
        token,
        key,
        generation: record.generation,
        head,
        websocket,
    };
    let opened = async {
        wire::send(remote.as_raw_fd(), &request).await?;
        let status: u16 = wire::recv(remote.as_raw_fd()).await?;
        wire::send(socket.as_raw_fd(), &status).await?;
        Ok::<_, wasm_direct_core::error::Error>(status)
    }
    .await;
    if !matches!(opened, Ok(consts::HTTP_OK)) {
        let _ = remote.close().await;
        let _ = socket.close().await;
        return opened.map(|_| ());
    }
    let mut socket = Some(socket);
    let source = socket.as_ref().unwrap().as_raw_fd();
    let destination = remote.as_raw_fd();
    let answer = {
        let upload = async {
            loop {
                let bytes = wire::recv_bytes(source).await?;
                if bytes.is_empty() {
                    if websocket {
                        wire::send_bytes(destination, &bytes).await?;
                        return Ok(());
                    }
                    continue;
                }
                wire::send_bytes(destination, &bytes).await?;
            }
        }
        .fuse();
        let download = async {
            loop {
                let bytes = wire::recv_bytes(destination).await?;
                if bytes.is_empty() {
                    return Ok(());
                }
                builtins::socket::send_exact(&bytes, fd).await?;
            }
        }
        .fuse();
        futures::pin_mut!(upload, download);
        let (uploaded, answer) = futures::select_biased! {
            answer = download => (false, answer),
            answer = upload => (true, answer),
        };
        if uploaded {
            if answer.is_err() {
                // 교시: "REST API 및 WS 중계."
                // The peer settles its owned stream before our submitted
                // receive and descriptor are released.
                let _ = wire::cancel(destination).await;
            }
            answer.and(download.await)
        } else {
            // 교시: "REST API 및 WS 중계."
            // Forward the backend's complete WebSocket exchange unchanged.
            let _ = wire::send(source, &true).await;
            let _ = socket.take().unwrap().close().await;
            let _ = upload.await;
            answer
        }
    };
    let _ = remote.close().await;
    if let Some(socket) = socket {
        let _ = wire::send(socket.as_raw_fd(), &true).await;
        let _ = socket.close().await;
    }
    answer
}
