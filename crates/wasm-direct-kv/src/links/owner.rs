//! A resident guest work owns the links through an eDMA pipe2 queue.

use alloc::{boxed::Box, format, vec::Vec};
use core::{future::Future, pin::Pin};
use serde_json::json;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_raft::{Client as Library, Operation, Service};
use wasm_direct_shard::Discovery;

use super::{
    consts,
    model::{Answer, Client, Config, Mutation},
    store::Store,
    transport,
};

struct Command {
    request: Client,
    reply: RawFd,
}

type Work = Pin<Box<dyn Future<Output = ()>>>;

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
    Ok(Listener {
        endpoint,
        requests: socket,
    })
}

async fn connection(socket: OwnedFd, queue: TypedTx<Command, RawFd>) {
    match transport::recv(socket.as_raw_fd()).await {
        Ok(request) => {
            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
            // 가능하고, 예외는 없다."
            // Retain ownership until submission completes. A closed queue
            // returns the descriptor to this async receiver for eDMA close.
            let submitted = queue
                .send(Command {
                    request,
                    reply: socket.as_raw_fd(),
                })
                .await;
            match submitted {
                Ok(()) => {
                    let _ = socket.into_raw_fd();
                }
                Err(_) => {
                    let _ = socket.close().await;
                }
            }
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
            _ = done => {},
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
    // Each submitted eDMA operation keeps its owning async frame pinned
    // until completion, including the receiver's terminal error path.
    while workers.next().await.is_some() {}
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
    // Listening announces readiness after the store and queue are owned.
    let listener = match bind().await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
            return Err(error);
        }
    };
    // 교시: "분명히 반드시 guest 로만 작성한다고 했을텐데?"
    // The resident guest work retains the library owner's async frame.
    let work = owner.run();
    let requests = async {
        let answer = accept(&listener.requests, queue.tx.detach()).await;
        let _ = queue.tx.close().await;
        answer
    };
    let links = async {
        let answer = serve(config, client, queue.rx.detach()).await;
        let _ = queue.rx.close().await;
        answer
    };
    let (requests, links, owner) = futures::join!(requests, links, work);
    let _ = listener.requests.close().await;
    let _ = listener.endpoint.close().await;
    links.and(requests).and(owner)
}

async fn serve(
    config: Config,
    client: Library,
    requests: TypedRx<Command, RawFd>,
) -> Result<()> {
    loop {
        let Command { request, reply } = requests.next().await?;
        // SAFETY: The receiver submitted this open descriptor and released
        // its owner after the queue accepted the command.
        let reply = unsafe { OwnedFd::from_raw_fd(reply)? };
        // 교시: "모든 기능이 바로 수행되고"
        // Each request retains its socket through the application result;
        // the resident queue continues accepting subsequent requests.
        let answer = async {
            let now = transport::now().await?;
            apply(&config, client, request, now).await
        }
        .await;
        if let Ok(answer) = &answer {
            let _ = transport::send(reply.as_raw_fd(), answer).await;
        }
        let _ = reply.close().await;
    }
}

async fn apply(
    config: &Config,
    client: Library,
    request: Client,
    now: u64,
) -> Result<Answer> {
    match request {
        Client::Health => read(client, Vec::new(), now).await,
        Client::Get(key) => read(client, key.into_bytes(), now).await,
        Client::Put(key, link) => {
            put(client, key.into_bytes(), Mutation { now, link }).await
        }
        Client::Create(create) => {
            let (key, expires_at) = loop {
                let key = Store::key().await?;
                let link = Store::link(config, &create, &key, now);
                let expires_at = link.expires_at;
                let answer = put(
                    client,
                    key.clone().into_bytes(),
                    Mutation { now, link },
                )
                .await?;
                if answer.status == consts::HTTP_CONFLICT {
                    continue;
                }
                if answer.status != consts::HTTP_OK {
                    return Ok(answer);
                }
                break (key, expires_at);
            };
            Ok(Answer::new(
                consts::HTTP_CREATED,
                json!({
                    (consts::FIELD_URL): format!("{}/{}", config.public_origin, key),
                    (consts::FIELD_KEY): key, (consts::FIELD_EXPIRY): expires_at,
                }),
            ))
        }
    }
}

// 교시: "kv 와 relay 에 shard 와 raft 코드가 존재할 수 없다."
async fn read(client: Library, key: Vec<u8>, now: u64) -> Result<Answer> {
    let bytes = client
        .read(Operation {
            namespace: Vec::new(),
            key,
            payload: serde_json::to_vec(&now)?,
        })
        .await?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn put(
    client: Library,
    key: Vec<u8>,
    mutation: Mutation,
) -> Result<Answer> {
    let bytes = client
        .commit(Operation {
            namespace: Vec::new(),
            key,
            payload: serde_json::to_vec(&mutation)?,
        })
        .await?;
    Ok(serde_json::from_slice(&bytes)?)
}
