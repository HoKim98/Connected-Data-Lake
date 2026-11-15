//! A resident guest work owns the links through an eDMA pipe2 queue.

use alloc::{boxed::Box, collections::VecDeque, format, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use serde_json::json;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, Stream, StreamExt},
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_shard::Discovery;
use wasm_direct_shard::{
    Client as Library, Connection, Operation, Request, Service,
};

use super::{
    consts,
    model::{Answer, BatchMutation, Client, Config, Mutation},
    store::Store,
    transport,
};

struct Command {
    request: Client,
    reply: TypedTx<Result<Vec<u8>>, RawFd>,
}

type Replies = TypedPipe2<Result<Vec<u8>>>;
type Work = Pin<Box<dyn Future<Output = Option<Replies>>>>;

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// Each eDMA wake polls the admitted request frames with the owner's waker.
// Frames retain their sockets through consensus completion and reply close.
struct Pending<F> {
    entries: VecDeque<Pin<Box<F>>>,
}

impl<F> Pending<F> {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    fn push(&mut self, future: F) {
        self.entries.push_back(Box::pin(future));
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<F: Future> Stream for Pending<F> {
    type Item = F::Output;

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

struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "kv 에 그 어떤 종류의 host 구현도 개입할 수 없다.
// 난 분명 guest 코드를 작성하라고 했다."
// The resident guest service owns the endpoint for its entire lifetime.
async fn bind() -> Result<Listener> {
    let address = consts::OWNER.parse().map_err(|_| ErrorKind::InvalidInput)?;
    let endpoint = builtins::socket::bind_udp(address).await?;
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    // The resident ownership marker precedes stale-path cleanup and binding.
    let path = PathBuf::try_from(consts::OWNER_SOCKET)?;
    let binding = async {
        match builtins::fs::unlink(&path).await {
            Ok(()) => {}
            Err(error) if error.kind() == &ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        builtins::socket::bind_unix(&path).await
    }
    .await;
    let socket = match binding {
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
        let _ = builtins::fs::unlink(&path).await;
        let _ = endpoint.close().await;
        return Err(error);
    }
    Ok(Listener {
        endpoint,
        requests: socket,
    })
}

async fn connection(
    socket: OwnedFd,
    queue: TypedTx<Command, RawFd>,
    idle: Option<Replies>,
) -> Option<Replies> {
    // 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
    // One connection owns its reply pipe and complete framed exchanges.
    // The next request follows completion of the preceding response.
    let replies = match idle {
        Some(replies) => Ok(replies),
        None => builtins::pipe::pipe2(consts::DRAIN_QUEUE).await,
    };
    let mut returned = None;
    if let Ok(replies) = replies {
        let mut reusable = true;
        loop {
            let exchange: transport::Exchange =
                match transport::recv(socket.as_raw_fd()).await {
                    Ok(request) => request,
                    Err(_) => break,
                };
            if queue
                .send(Command {
                    request: exchange.request,
                    reply: replies.tx.detach(),
                })
                .await
                .is_err()
            {
                break;
            }
            let answer = match replies.rx.next().await {
                Ok(Ok(answer)) => answer,
                Ok(Err(error)) => {
                    diagnostic(&error).await;
                    break;
                }
                Err(_) => {
                    reusable = false;
                    break;
                }
            };
            if transport::send_encoded(socket.as_raw_fd(), &answer)
                .await
                .is_err()
            {
                break;
            }
            if !exchange.keep_alive {
                break;
            }
        }
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
        // The listener reuses only a fully settled stream's reply pipe.
        if reusable {
            returned = Some(replies);
        } else {
            let _ = replies.rx.close().await;
            let _ = replies.tx.close().await;
        }
    }
    let _ = socket.close().await;
    returned
}

async fn accept(
    listener: &OwnedFd,
    queue: TypedTx<Command, RawFd>,
    stopping: TypedRx<bool, RawFd>,
) -> Result<()> {
    let mut workers: Pending<Work> = Pending::new();
    let mut idle = Vec::<Replies>::new();
    let next = builtins::socket::accept(listener.as_raw_fd()).fuse();
    let stopped = stopping.next().fuse();
    futures::pin_mut!(next, stopped);
    let answer = loop {
        let done = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(done);
        futures::select_biased! {
            _ = stopped => {
                // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                // 통해서만 가능하고, 예외는 없다."
                // Finish the pending accept through its owned socket before
                // closing admission. Previously accepted requests still
                // submit through the queue and retain their response owner.
                let endpoint = PathBuf::try_from(consts::OWNER_SOCKET)?;
                let (accepted, wake) = futures::join!(
                    next.as_mut(),
                    builtins::socket::connect_unix(&endpoint),
                );
                if let Ok(socket) = wake {
                    let _ = socket.close().await;
                }
                if let Ok(socket) = accepted {
                    workers.push(Box::pin(connection(socket, queue, idle.pop())));
                }
                break Ok(());
            },
            reply = done => {
                if let Some(Some(reply)) = reply {
                    idle.push(reply);
                }
            },
            result = next => {
                let socket = match result {
                    Ok(socket) => socket,
                    Err(error) => break Err(error),
                };
                workers.push(Box::pin(connection(socket, queue, idle.pop())));
                next.set(builtins::socket::accept(listener.as_raw_fd()).fuse());
            },
        }
    };
    // Each submitted eDMA operation keeps its owning async frame pinned
    // until completion, including the receiver's terminal error path.
    while let Some(reply) = workers.next().await {
        if let Some(reply) = reply {
            idle.push(reply);
        }
    }
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    // Every admitted stream settles before the listener closes its pipes.
    let mut answer = answer;
    for reply in idle {
        let read = reply.rx.close().await;
        let write = reply.tx.close().await;
        answer = answer.and(read).and(write);
    }
    answer
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The resident core task receives owned request frames through pipe2.
pub async fn run(config: Config) -> Result<()> {
    // 교시: "shard raft 는 라이브러리라고"
    let placement = Discovery::new(config.shard.clone());
    let (client, owner) =
        Service::open(config.raft.clone(), Store::new(&config), placement)
            .await?;
    let queue = builtins::pipe::pipe2(consts::QUEUE).await?;
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다."
    let stopping = builtins::pipe::pipe2(consts::DRAIN_QUEUE).await?;
    let settled = builtins::pipe::pipe2(consts::DRAIN_QUEUE).await?;
    // Listening announces readiness after the store and queue are owned.
    let listener = match bind().await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
            let _ = stopping.rx.close().await;
            let _ = stopping.tx.close().await;
            let _ = settled.rx.close().await;
            let _ = settled.tx.close().await;
            return Err(error);
        }
    };
    // 교시: "분명히 반드시 guest 로만 작성한다고 했을텐데?"
    // The resident guest work retains the library owner's async frame.
    let stop = stopping.tx.detach();
    let completion = settled.rx.detach();
    let work = async {
        let result = owner
            .run_with_shutdown(async move {
                stop.send(true).await?;
                completion.next().await.map(|_: bool| ())
            })
            .await;
        let _ = stopping.tx.close().await;
        let _ = settled.rx.close().await;
        result
    };
    let requests = async {
        let answer =
            accept(&listener.requests, queue.tx.detach(), stopping.rx.detach())
                .await;
        let _ = listener.requests.close().await;
        let _ = queue.tx.close().await;
        let _ = stopping.rx.close().await;
        answer
    };
    let links = async {
        let answer = serve(config, client, queue.rx.detach()).await;
        let _ = queue.rx.close().await;
        answer
    };
    let application = async {
        let (requests, links) = futures::join!(requests, links);
        let result = links.and(requests);
        let completed = settled.tx.send(true).await;
        let _ = settled.tx.close().await;
        result.and(completed)
    };
    let (application, owner) = futures::join!(application, work);
    // 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지 않는다."
    // The socket is a resident-lifetime endpoint and leaves with its owner.
    let _ =
        builtins::fs::unlink(&PathBuf::try_from(consts::OWNER_SOCKET)?).await;
    let _ = listener.endpoint.close().await;
    let departure = owner?;
    application?;
    departure.complete().await
}

async fn serve(
    config: Config,
    client: Library,
    requests: TypedRx<Command, RawFd>,
) -> Result<()> {
    // 교시: "모든 기능이 바로 수행되고"
    // Pending consensus work retains its response socket while the queue
    // dispatches independent requests to the same exclusive RAFT owner.
    let mut workers = Pending::new();
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
    // Only a completed request returns its connection to this owner.
    let mut idle = Vec::<Connection>::new();
    let next = requests.next().fuse();
    futures::pin_mut!(next);
    let result = loop {
        let done = async {
            if workers.is_empty() {
                core::future::pending().await
            } else {
                workers.next().await
            }
        }
        .fuse();
        futures::pin_mut!(done);
        futures::select_biased! {
            result = done => {
                if let Some(connection) = result {
                    idle.push(connection);
                }
            },
            command = next => {
                let command = match command {
                    Ok(command) => command,
                    // Admission closes its sole writer after all accepted
                    // request frames have reached this queue.
                    Err(error)
                        if matches!(error.kind(), ErrorKind::ConnectionReset) => {
                        break Ok(());
                    },
                    Err(error) => break Err(error),
                };
                let connection = idle.pop().unwrap_or_else(|| client.connect());
                workers.push(respond(&config, connection, command));
                next.set(requests.next().fuse());
            },
        }
    };
    while let Some(connection) = workers.next().await {
        idle.push(connection);
    }
    let mut result = result;
    for connection in idle {
        result = result.and(connection.close().await);
    }
    result
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
async fn respond(
    config: &Config,
    mut client: Connection,
    Command { request, reply }: Command,
) -> Connection {
    let answer = async {
        let now = transport::now().await?;
        apply(config, &mut client, request, now).await
    }
    .await;
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
    // The connection retains its descriptor until this complete outcome.
    let _ = reply.send(answer).await;
    client
}

async fn apply(
    config: &Config,
    client: &mut Connection,
    request: Client,
    now: u64,
) -> Result<Vec<u8>> {
    match request {
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Namespace placement is opaque to the application.
        // Mixed batches reach the library's commit path; read-only
        // batches confirm a quorum.
        Client::Batch(namespace, batch) => {
            let count = batch.puts.len() + batch.gets.len();
            if count == 0
                || count > consts::BATCH_OPERATIONS
                || batch.puts.iter().any(|(key, _, expiry)| {
                    key.is_empty()
                        || key.len() > consts::KEY_MAXIMUM
                        || *expiry <= now
                        || *expiry
                            > now.saturating_add(config.maximum_ttl_seconds)
                })
                || batch.gets.iter().any(|key| {
                    key.is_empty() || key.len() > consts::KEY_MAXIMUM
                })
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            let read = batch.puts.is_empty();
            let identity = batch.client;
            let sequence = batch.sequence;
            let operation = Operation {
                namespace: consts::VALUES_NAMESPACE.to_vec(),
                key: namespace.into_bytes(),
                // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
                // 실시간성을 보장해라." The queue owns the complete command.
                payload: serde_json::to_vec(&BatchMutation { now, batch })?,
            };
            let bytes = if read {
                client.request(Request::Read(operation)).await?
            } else {
                client
                    .request(Request::Sequence {
                        operation,
                        client: identity,
                        sequence,
                    })
                    .await?
            };
            Ok(bytes)
        }
        // 교시: "모든 기능이 바로 수행되고"
        // The resident owner answers its liveness request through this
        // queue. Link reads and writes retain their durable RAFT operations.
        Client::Health => Ok(serde_json::to_vec(&Answer::new(
            consts::HTTP_OK,
            json!({(consts::FIELD_GUEST): consts::GUEST}),
        ))?),
        Client::Get(key) => read(client, key.into_bytes(), now).await,
        Client::Put(key, link) => {
            put(client, key.into_bytes(), Mutation { now, link }).await
        }
        Client::Create(create) => {
            let (key, expires_at) = loop {
                let key = Store::key().await?;
                let link = Store::link(config, &create, &key, now);
                let expires_at = link.expires_at;
                let bytes = put(
                    client,
                    key.clone().into_bytes(),
                    Mutation { now, link },
                )
                .await?;
                let answer: Answer = serde_json::from_slice(&bytes)?;
                if answer.status == consts::HTTP_CONFLICT {
                    continue;
                }
                if answer.status != consts::HTTP_OK {
                    return Ok(bytes);
                }
                break (key, expires_at);
            };
            Ok(serde_json::to_vec(&Answer::new(
                consts::HTTP_CREATED,
                json!({
                    (consts::FIELD_URL): format!("{}/{}", config.public_origin, key),
                    (consts::FIELD_KEY): key, (consts::FIELD_EXPIRY): expires_at,
                }),
            ))?)
        }
    }
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
async fn read(
    client: &mut Connection,
    key: Vec<u8>,
    now: u64,
) -> Result<Vec<u8>> {
    client
        .request(Request::Read(Operation {
            namespace: Vec::new(),
            key,
            payload: serde_json::to_vec(&now)?,
        }))
        .await
}

async fn put(
    client: &mut Connection,
    key: Vec<u8>,
    mutation: Mutation,
) -> Result<Vec<u8>> {
    client
        .request(Request::Commit(Operation {
            namespace: Vec::new(),
            key,
            payload: serde_json::to_vec(&mutation)?,
        }))
        .await
}

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
// A failed request leaves one plain line on the resident's error stream.
async fn diagnostic(error: &wasm_direct_core::error::Error) {
    let message = format!("{}{}\n", consts::REQUEST_DIAGNOSTIC, error);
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
