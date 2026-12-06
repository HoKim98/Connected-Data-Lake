//! The guest owns local tunnels and submits registration values to its library.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    rc::Rc,
    string::String,
    vec::Vec,
};
use core::{
    cell::Cell,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, Stream, StreamExt, future::FusedFuture},
    path::PathBuf,
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_raft::Placement;
use wasm_direct_shard::Discovery;
use wasm_direct_shard::{Client, Service};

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
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    Alive {
        endpoint: SocketAddr,
        request: SessionRequest,
        reply: TypedTx<Result<bool>, RawFd>,
    },
    Reuse(SocketAddr, OwnedFd),
    Receive(OwnedFd),
    Listed {
        discovery: Discovery,
        token: String,
        sockets: Vec<OwnedFd>,
        keys: Result<Vec<String>>,
    },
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
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    Drain(TypedTx<bool>),
}

struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "일반 token/key PolyASM 릴레이", "단일 Deployment"
async fn bind(address: SocketAddr, session: bool) -> Result<Listener> {
    let endpoint = builtins::socket::bind_udp(address).await?;
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    let path = PathBuf::try_from(consts::OWNER_SOCKET)?;
    let binding = async {
        if session {
            builtins::socket::bind_tcp(address).await
        } else {
            match builtins::fs::unlink(&path).await {
                Ok(()) => {}
                Err(error) if error.kind() == &ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            builtins::socket::bind_unix(&path).await
        }
    }
    .await;
    let requests = match binding {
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
        if !session {
            let _ = builtins::fs::unlink(&path).await;
        }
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
    endpoint: SocketAddr,
    queue: TypedTx<Command, RawFd>,
    session: bool,
    stopping: TypedRx<bool, RawFd>,
) -> Result<()> {
    let mut workers = Pending::new();
    let next = builtins::socket::accept(listener.as_raw_fd()).fuse();
    let stopped = stopping.next().fuse();
    futures::pin_mut!(next, stopped);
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
            _ = stopped => {
                // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는 없다."
                // Settle the admitted accept before releasing its descriptor.
                let wake = async {
                    if session {
                        builtins::socket::connect_tcp(endpoint).await
                    } else {
                        builtins::socket::connect_unix(&PathBuf::try_from(
                            consts::OWNER_SOCKET,
                        )?).await
                    }
                };
                let (accepted, wake) = futures::join!(next.as_mut(), wake);
                if let Ok(socket) = wake {
                    let _ = socket.close().await;
                }
                if let Ok(socket) = accepted {
                    workers.push(Box::pin(connection(socket, queue, session)));
                }
                break Ok(());
            },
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
        Service::open(config.raft, Registry::default(), placement.clone())
            .await?;
    let queue = builtins::pipe::pipe2(consts::COMMANDS).await?;
    let local_stop = builtins::pipe::pipe2(consts::REPLIES).await?;
    let peer_stop = builtins::pipe::pipe2(consts::REPLIES).await?;
    let settled = builtins::pipe::pipe2(consts::REPLIES).await?;
    let listener = bind(config.owner, false).await?;
    let sessions = match bind(endpoint, true).await {
        Ok(sessions) => sessions,
        Err(error) => {
            let _ = listener.requests.close().await;
            let _ =
                builtins::fs::unlink(&PathBuf::try_from(consts::OWNER_SOCKET)?)
                    .await;
            let _ = listener.endpoint.close().await;
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
            let _ = local_stop.rx.close().await;
            let _ = local_stop.tx.close().await;
            let _ = peer_stop.rx.close().await;
            let _ = peer_stop.tx.close().await;
            let _ = settled.rx.close().await;
            let _ = settled.tx.close().await;
            return Err(error);
        }
    };
    // 교시: "분명히 반드시 guest 로만 작성한다고 했을텐데?"
    // The resident guest work retains the library owner's async frame.
    let commands = queue.tx.detach();
    let local_close = local_stop.tx.detach();
    let peer_close = peer_stop.tx.detach();
    let completion = settled.rx.detach();
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    let work = owner.run_with_shutdown(async move {
        let drained = builtins::pipe::pipe2(consts::REPLIES).await?;
        commands.send(Command::Drain(drained.tx)).await?;
        let answer = drained.rx.next().await;
        let closed = drained.rx.close().await;
        answer?;
        closed?;
        local_close.send(true).await?;
        peer_close.send(true).await?;
        completion.next().await.map(|_: bool| ())
    });
    let receiver = async {
        let (requests, sessions) = futures::join!(
            accept(
                &listener.requests,
                config.owner,
                commands,
                false,
                local_stop.rx.detach()
            ),
            accept(
                &sessions.requests,
                endpoint,
                commands,
                true,
                peer_stop.rx.detach()
            ),
        );
        let _ = queue.tx.close().await;
        requests.and(sessions)
    };
    let registry = async {
        let answer = serve(
            queue.rx.detach(),
            commands,
            client,
            placement,
            endpoint,
            config.request_milliseconds,
            config.request_bytes,
        )
        .await;
        let _ = queue.rx.close().await;
        answer
    };
    let application = async {
        let (receiver, registry) = futures::join!(receiver, registry);
        let result = registry.and(receiver);
        let completed = settled.tx.send(true).await;
        result.and(completed)
    };
    let (application, owner) = futures::join!(application, work);
    let _ = listener.requests.close().await;
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    let _ =
        builtins::fs::unlink(&PathBuf::try_from(consts::OWNER_SOCKET)?).await;
    let _ = listener.endpoint.close().await;
    let _ = sessions.requests.close().await;
    let _ = sessions.endpoint.close().await;
    let _ = local_stop.rx.close().await;
    let _ = local_stop.tx.close().await;
    let _ = peer_stop.rx.close().await;
    let _ = peer_stop.tx.close().await;
    let _ = settled.rx.close().await;
    let _ = settled.tx.close().await;
    let departure = owner?;
    application?;
    departure.complete().await
}

async fn serve(
    requests: TypedRx<Command, RawFd>,
    queue: TypedTx<Command, RawFd>,
    client: Client,
    mut discovery: Discovery,
    endpoint: SocketAddr,
    request_milliseconds: u64,
    request_bytes: u64,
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
    let mut draining = false;
    let mut drained: Option<TypedTx<bool>> = None;
    let mut listings = BTreeMap::<String, Vec<OwnedFd>>::new();
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다." The resident owner exclusively holds idle descriptors and returns
    // each completed exchange before admitting its next fresh ownership query.
    let mut peers = BTreeMap::<SocketAddr, Vec<OwnedFd>>::new();
    let mut receiving = BTreeMap::<RawFd, OwnedFd>::new();
    let mut incoming = Pending::new();
    let request = requests.next().fuse();
    futures::pin_mut!(request);
    let answer = loop {
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다." Every session and its registry
        // removal finishes before the accept owners close admission and
        // the library acknowledges departure.
        if tokens.is_empty()
            && preparing.is_empty()
            && registrations.is_empty()
            && !registering
            && listings.is_empty()
            && workers.is_empty()
            && let Some(reply) = drained.take()
        {
            for (_, sockets) in core::mem::take(&mut peers) {
                for socket in sockets {
                    let _ = socket.close().await;
                }
            }
            for (_, socket) in core::mem::take(&mut receiving) {
                let _ = socket.close().await;
            }
            while incoming.next().await.is_some() {}
            let _ = reply.send(true).await;
            let _ = reply.close().await;
        }
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
        // 한다." Registration commits retain their order while the session
        // owner continues polling the existing tunnels and their completions.
        if !registering && let Some(registration) = registrations.pop_front() {
            registering = true;
            workers.push(Box::pin(prepare(registration, queue)));
        }
        let command = {
            let completed = async {
                if workers.is_empty() {
                    core::future::pending().await
                } else {
                    workers.next().await
                }
            }
            .fuse();
            let received = async {
                if incoming.is_empty() {
                    core::future::pending().await
                } else {
                    incoming.next().await
                }
            }
            .fuse();
            futures::pin_mut!(completed, received);
            let command = futures::select_biased! {
                _ = completed => continue,
                received = received => {
                    let Some((fd, received)) = received else { continue; };
                    let Some(socket) = receiving.remove(&fd) else { continue; };
                    match received {
                        Ok(request) => Ok(Command::Session(request, socket)),
                        Err(_) => {
                            let _ = socket.close().await;
                            continue;
                        }
                    }
                },
                command = request => command,
            };
            if request.is_terminated() {
                request.set(requests.next().fuse());
            }
            command
        };
        let command = match command {
            Ok(command) => command,
            Err(_) if draining => break Ok(()),
            Err(error) => break Err(error),
        };
        match command {
            Command::Alive {
                endpoint,
                request,
                reply,
            } => {
                let socket = peers.get_mut(&endpoint).and_then(Vec::pop);
                workers.push(Box::pin(async move {
                    let socket = match socket {
                        Some(socket) => Ok(socket),
                        None => builtins::socket::connect_tcp(endpoint).await,
                    };
                    let answer = match socket {
                        Ok(socket) => {
                            let answer = async {
                                wire::send(socket.as_raw_fd(), &request)
                                    .await?;
                                wire::recv(socket.as_raw_fd()).await
                            }
                            .await;
                            if answer.is_ok() {
                                let _ = queue
                                    .send(Command::Reuse(endpoint, socket))
                                    .await;
                            } else {
                                let _ = socket.close().await;
                            }
                            answer
                        }
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(answer).await;
                }));
            }
            Command::Reuse(endpoint, socket) => {
                if draining {
                    workers.push(Box::pin(async move {
                        let _ = socket.close().await;
                    }));
                } else {
                    peers.entry(endpoint).or_default().push(socket);
                }
            }
            Command::Receive(socket) => {
                if draining {
                    workers.push(Box::pin(async move {
                        let _ = socket.close().await;
                    }));
                } else {
                    let fd = socket.as_raw_fd();
                    receiving.insert(fd, socket);
                    incoming.push(Box::pin(async move {
                        (fd, wire::recv::<SessionRequest>(fd).await)
                    }));
                }
            }
            Command::Drain(reply) => {
                draining = true;
                drained = Some(reply);
                for entry in tokens.values().flat_map(BTreeMap::values) {
                    let link = entry.link.clone();
                    workers.push(Box::pin(async move {
                        let _ = link.handoff().await;
                    }));
                }
            }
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
                // 교시: "Relay 는 항상 20 쓰레드에서 60초간 무한한 동시
                // 부하 요청에서도 90% 가 20ms 내에, 99% 가 40ms 내에,
                // 최악의 경우가 160ms 내에 반응할 수 있도록 실시간성을
                // 보장해라."
                // Requests admitted during a read wait for the next fresh
                // quorum and live-owner observation. Only requests admitted
                // before that next read starts share its answer.
                if let Some(waiting) = listings.get_mut(&token) {
                    waiting.push(socket);
                } else {
                    listings.insert(token.clone(), Vec::new());
                    workers.push(Box::pin(listed(
                        client,
                        queue,
                        discovery.clone(),
                        token,
                        Vec::from([socket]),
                    )));
                }
            }
            Command::Listed {
                discovery: refreshed,
                token,
                sockets,
                keys,
            } => {
                discovery = refreshed;
                let waiting = listings.remove(&token).unwrap_or_default();
                if !waiting.is_empty() {
                    listings.insert(token.clone(), Vec::new());
                    workers.push(Box::pin(listed(
                        client,
                        queue,
                        discovery.clone(),
                        token,
                        waiting,
                    )));
                }
                for socket in sockets {
                    let keys = keys.as_ref().ok().cloned();
                    workers.push(Box::pin(async move {
                        if let Some(keys) = keys {
                            let _ = wire::send(socket.as_raw_fd(), &keys).await;
                        }
                        let _ = socket.close().await;
                    }));
                }
            }
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            Command::Request(Request::Handoff { token, key }, socket) => {
                workers.push(Box::pin(async move {
                    let submitted =
                        match registry::get(client, &token, &key).await {
                            Ok(Some(record)) => session_command(
                                record.endpoint,
                                SessionRequest::Handoff {
                                    token,
                                    key,
                                    generation: record.generation,
                                },
                            )
                            .await
                            .unwrap_or(false),
                            _ => false,
                        };
                    let _ = wire::send(socket.as_raw_fd(), &submitted).await;
                    let _ = socket.close().await;
                }));
            }
            Command::Request(Request::Register { token, key, fd }, socket) => {
                if draining {
                    workers.push(Box::pin(reject_registration(socket)));
                } else {
                    registrations.push_back(Registration {
                        token,
                        key,
                        fd,
                        socket,
                    });
                }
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
                    if draining {
                        let link = entry.link.clone();
                        workers.push(Box::pin(async move {
                            let _ = link.handoff().await;
                        }));
                    }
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
                                    request_milliseconds,
                                    request_bytes,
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
                    }
                    | SessionRequest::Handoff {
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
                                    link,
                                    socket,
                                    None,
                                    head,
                                    websocket,
                                    request_milliseconds,
                                    request_bytes,
                                )
                                .await;
                            } else {
                                reject_forward(socket).await;
                            }
                        }
                        SessionRequest::Alive { .. } => {
                            // 교시: "WS 세션이 하나라도 살아있고"
                            // Every frame resolves the current owned
                            // generation.
                            if wire::send(socket.as_raw_fd(), &link.is_some())
                                .await
                                .is_ok()
                            {
                                let _ =
                                    queue.send(Command::Receive(socket)).await;
                            } else {
                                let _ = socket.close().await;
                            }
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
                        SessionRequest::Handoff { .. } => {
                            let submitted = match link {
                                Some(link) => link.handoff().await.is_ok(),
                                None => false,
                            };
                            let _ = wire::send(socket.as_raw_fd(), &submitted)
                                .await;
                            let _ = socket.close().await;
                        }
                    }
                }));
            }
        }
    };
    for (_, sockets) in peers {
        for socket in sockets {
            let _ = socket.close().await;
        }
    }
    for (_, socket) in receiving {
        let _ = socket.close().await;
    }
    while incoming.next().await.is_some() {}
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

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
async fn listed(
    client: Client,
    queue: TypedTx<Command, RawFd>,
    mut discovery: Discovery,
    token: String,
    sockets: Vec<OwnedFd>,
) {
    let keys = list(client, queue, &token, &mut discovery).await;
    let _ = queue
        .send(Command::Listed {
            discovery,
            token,
            sockets,
            keys,
        })
        .await;
}

// 교시: "WS 세션이 하나라도 살아있고", "동일한 사용자 접근으로 간주한다."
async fn list(
    client: Client,
    queue: TypedTx<Command, RawFd>,
    token: &str,
    discovery: &mut Discovery,
) -> Result<Vec<String>> {
    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // Independent keys share the existing owner queue. Each still reads its
    // committed generation and asks that generation's actual socket owner.
    let entries = registry::list(client, token).await?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let owners: Rc<BTreeSet<IpAddr>> = Rc::new(
        discovery
            .members()
            .await?
            .into_iter()
            .map(|member| member.endpoint.ip())
            .collect(),
    );
    let mut pending = Pending::new();
    for (key, generations) in entries {
        pending.push(Box::pin(list_entry(
            client,
            queue,
            token.into(),
            key,
            generations,
            owners.clone(),
        )));
    }
    let mut keys = Vec::new();
    let mut result = Ok(());
    while let Some(answer) = pending.next().await {
        match answer {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(error) => result = result.and(Err(error)),
        }
    }
    result?;
    keys.sort_unstable();
    Ok(keys)
}

async fn list_entry(
    client: Client,
    queue: TypedTx<Command, RawFd>,
    token: String,
    key: String,
    generations: Vec<Record>,
    owners: Rc<BTreeSet<IpAddr>>,
) -> Result<Option<String>> {
    // 교시: "WS 세션이 하나라도 살아있고", "20 쓰레드에서 60초간 무한한
    // 동시 부하 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에, 최악의
    // 경우가 80ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // The listed generation's live socket and the fresh committed generation
    // are independent reads. Use the socket answer only for that exact
    // committed generation; a replacement retains its own ownership query.
    let listed = generations.last();
    let alive = async {
        match listed {
            Some(record) if owners.contains(&record.endpoint.ip()) => {
                alive_command(
                    queue,
                    record.endpoint,
                    SessionRequest::Alive {
                        token: token.clone(),
                        key: key.clone(),
                        generation: record.generation,
                    },
                )
                .await
            }
            _ => Ok(false),
        }
    };
    // 교시: "Relay 는 항상 20 쓰레드에서 60초간 무한한 동시 부하 요청에서도
    // 90% 가 30ms 내에, 99% 가 60ms 내에, 최악의 경우가 240ms 내에 반응할
    // 수 있도록 실시간성을 보장해라."
    // A live session of the listed committed generation answers the listing;
    // the fresh per-key generation is read once that session has ended.
    let alive = alive.await;
    if matches!(alive, Ok(true)) {
        return Ok(Some(key));
    }
    let current = registry::get(client, &token, &key).await?;
    let live = match &current {
        // Discovery can lag a newly registered Pod. Omit an undiscovered
        // owner for this listing and preserve its committed generation.
        Some(record) if !owners.contains(&record.endpoint.ip()) => {
            return Ok(None);
        }
        Some(record)
            if listed.is_some_and(|listed| {
                listed.generation == record.generation
                    && listed.endpoint == record.endpoint
            }) =>
        {
            alive?
        }
        Some(record) => {
            alive_command(
                queue,
                record.endpoint,
                SessionRequest::Alive {
                    token: token.clone(),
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
        return Ok(Some(key));
    }
    if let Some(record) = current {
        registry::remove(client, &token, &key, record.generation).await?;
    }
    for record in generations {
        registry::remove(client, &token, &key, record.generation).await?;
    }
    Ok(None)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
async fn alive_command(
    queue: TypedTx<Command, RawFd>,
    endpoint: SocketAddr,
    request: SessionRequest,
) -> Result<bool> {
    let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
    let answer = match queue
        .send(Command::Alive {
            endpoint,
            request,
            reply: reply.tx.detach(),
        })
        .await
    {
        Ok(()) => reply.rx.next().await.and_then(core::convert::identity),
        Err(error) => Err(error),
    };
    let _ = reply.rx.close().await;
    let _ = reply.tx.close().await;
    answer
}

async fn session_command(
    endpoint: SocketAddr,
    request: SessionRequest,
) -> Result<bool> {
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    // Report slow ownership queries without account or registration contents.
    let started = builtins::clock::wall_clock_now().await?.as_millisecond();
    let socket = builtins::socket::connect_tcp(endpoint).await?;
    let connected = builtins::clock::wall_clock_now().await?.as_millisecond();
    let answer = async {
        wire::send(socket.as_raw_fd(), &request).await?;
        wire::recv(socket.as_raw_fd()).await
    }
    .await;
    let _ = socket.close().await;
    let finished = builtins::clock::wall_clock_now().await?.as_millisecond();
    if finished - started > consts::SESSION_DIAGNOSTIC_MILLISECONDS {
        let message = format!(
            "Relay session latency: connect={} ms, exchange={} ms\n",
            connected - started,
            finished - connected,
        );
        let mut bytes = message.as_bytes();
        while !bytes.is_empty() {
            match builtins::pipe::write(
                bytes,
                consts::DIAGNOSTIC_FD,
                bytes.len() as u64,
                false,
            )
            .await
            {
                Ok(0) | Err(_) => break,
                Ok(count) => bytes = &bytes[count as usize..],
            }
        }
    }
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
    request_milliseconds: u64,
    request_bytes: u64,
) -> Result<()> {
    // 교시: "시간 제한을 넘기거나 예기치 못한 대용량 전송이 오가는 경우에
    // 강제로 연결을 끊으며, 이러한 설정과 임계치 등 일체를 helm values 로
    // 설정한다." Both directions spend this request's allowance in the
    // existing owner.
    let remaining = Cell::new(request_bytes);
    let stopped = Cell::new(false);
    let admitted = |length: usize| -> Result<()> {
        if stopped.get() {
            return Err(ErrorKind::Interrupted.into());
        }
        let length =
            u64::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
        let Some(next) = remaining.get().checked_sub(length) else {
            stopped.set(true);
            return Err(ErrorKind::InvalidData.into());
        };
        remaining.set(next);
        Ok(())
    };
    if let Err(error) = admitted(head.len()) {
        let _ = socket.close().await;
        return Err(error);
    }
    let deadline = async {
        let now = builtins::clock::wall_clock_now().await?;
        let now = u64::try_from(now.as_millisecond())
            .map_err(|_| ErrorKind::InvalidData)?;
        Ok::<_, wasm_direct_core::error::Error>(
            now.saturating_add(request_milliseconds),
        )
    }
    .await;
    let deadline = match deadline {
        Ok(deadline) => deadline,
        Err(error) => {
            let _ = socket.close().await;
            return Err(error);
        }
    };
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
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // Finish every submitted timer before releasing the request's frame.
        let finished = Cell::new(false);
        let expiry = async {
            while !finished.get() {
                let now = builtins::clock::wall_clock_now().await?;
                let now = u64::try_from(now.as_millisecond())
                    .map_err(|_| ErrorKind::InvalidData)?;
                let rest = deadline.saturating_sub(now);
                if rest == 0 {
                    return Err(ErrorKind::TimedOut.into());
                }
                builtins::time::sleep(Duration::from_millis(
                    rest.min(consts::REQUEST_CLOSE_MILLISECONDS),
                ))
                .await?;
            }
            Ok(())
        }
        .fuse();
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
                admitted(bytes.len())?;
                channel.send(bytes).await?;
            }
        }
        .fuse();
        let download = async {
            while let Some(bytes) = channel.recv().await? {
                admitted(bytes.len())?;
                if let Some(fd) = fd {
                    builtins::socket::send_exact(&bytes, fd).await?;
                } else {
                    wire::send_bytes(source, &bytes).await?;
                }
            }
            Ok(())
        }
        .fuse();
        futures::pin_mut!(upload, download, expiry);
        let (uploaded, answer) = futures::select_biased! {
            answer = expiry => (None, answer),
            answer = download => (Some(false), answer),
            answer = upload => (Some(true), answer),
        };
        finished.set(true);
        stopped.set(true);
        let answer = if uploaded == Some(true) {
            if websocket || answer.is_err() {
                let _ = channel.shutdown().await;
            }
            answer.and(download.await)
        } else {
            // 교시: "시간 제한을 넘기거나 예기치 못한 대용량 전송이
            // 오가는 경우에 강제로 연결을 끊으며"
            // A deadline cancels this reverse stream, preserving its
            // registration and every unrelated stream in the same
            // session owner.
            if uploaded.is_none() {
                let _ = channel.shutdown().await;
            }
            if fd.is_some() {
                // 교시: "REST API 및 WS 중계."
                // This completion belongs to one request. Its edge retains
                // the descriptor through its admitted eDMA receives.
                let _ = wire::send(source, &true).await;
            } else {
                let _ = wire::send_bytes(source, &[]).await;
            }
            let _ = socket.take().unwrap().close().await;
            let _ = channel.shutdown().await;
            let _ = upload.await;
            if uploaded.is_none() {
                let _ = download.await;
            }
            answer
        };
        if uploaded.is_some() {
            let _ = expiry.await;
        }
        answer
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
