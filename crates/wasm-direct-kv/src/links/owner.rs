//! A resident guest work owns the links through an eDMA pipe2 queue.

use alloc::{boxed::Box, format};
use core::{future::Future, pin::Pin};
use serde_json::json;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{
        self, FutureExt, StreamExt, stream::FuturesUnordered,
    },
    pipe::{TypedRx, TypedTx},
    result::Result,
};

use super::{
    consts,
    model::{Answer, Client, Config},
    store::Store,
    transport,
};

struct Command {
    request: Client,
    reply: OwnedFd,
}

type Work = Pin<Box<dyn Future<Output = ()>>>;

struct Listener {
    endpoint: OwnedFd,
    requests: OwnedFd,
}

// 교시: "kv 에 그 어떤 종류의 host 구현도 개입할 수 없다.
// 난 분명 guest 코드를 작성하라고 했다."
// Module::spawn starts this service once. The endpoint belongs to that work.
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
            let _ = queue
                .send(Command {
                    request,
                    reply: socket,
                })
                .await;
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
    while workers.next().await.is_some() {
    }
    answer
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Module::spawn schedules the resident core task. Its owned request frames
// send commands through pipe2 to the exclusive link owner.
pub async fn run(config: Config) -> Result<()> {
    let store = Store::open(transport::now().await?).await?;
    let queue = wasm_direct_guest_extension::pipe2(consts::QUEUE).await?;
    // Listening announces readiness after the store and queue are owned.
    let listener = match bind().await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = queue.rx.close().await;
            let _ = queue.tx.close().await;
            return Err(error);
        }
    };
    let requests = async {
        let answer = accept(&listener.requests, queue.tx.detach()).await;
        let _ = queue.tx.close().await;
        answer
    };
    let links = async {
        let answer = serve(config, store, queue.rx.detach()).await;
        let _ = queue.rx.close().await;
        answer
    };
    let (requests, links) = futures::join!(requests, links);
    let _ = listener.requests.close().await;
    let _ = listener.endpoint.close().await;
    links.and(requests)
}

async fn serve(
    config: Config,
    mut store: Store,
    requests: TypedRx<Command, RawFd>,
) -> Result<()> {
    loop {
        let Command { request, reply } = requests.next().await?;
        let now = transport::now().await?;
        let count = store.links.len();
        store.expire(now);
        if store.links.len() != count {
            store.save().await?;
        }
        let answer = apply(&config, &mut store, request, now).await?;
        let _ = transport::send(reply.as_raw_fd(), &answer).await;
        let _ = reply.close().await;
    }
}

async fn apply(
    config: &Config,
    store: &mut Store,
    request: Client,
    now: u64,
) -> Result<Answer> {
    match request {
        Client::Health => Ok(Answer::new(
            200,
            json!({"guest":"polyasm32","links":store.links.len()}),
        )),
        Client::Get(key) => Ok(match store.get(&key, now) {
            Some(link) => Answer::new(200, serde_json::to_value(link)?),
            None => Answer::new(404, json!({"error":"Link expired"})),
        }),
        Client::Put(key, link) => {
            if let Some(existing) = store.links.get(&key) {
                return Ok(if existing == &link {
                    Answer::new(200, serde_json::to_value(existing)?)
                } else {
                    Answer::new(409, json!({"error":"Link key already exists"}))
                });
            }
            if link.expires_at <= now {
                return Ok(Answer::new(200, serde_json::to_value(link)?));
            }
            if store.links.len() >= config.capacity
                || store.bytes + Store::size(&key, &link) > config.memory_bytes
            {
                return Ok(Answer::new(
                    429,
                    json!({"error":"Link capacity reached"}),
                ));
            }
            let answer = serde_json::to_value(&link)?;
            store.put(key, link);
            store.save().await?;
            Ok(Answer::new(200, answer))
        }
        Client::Create(create) => {
            let key = store.key().await?;
            let link = Store::link(config, create, now);
            if store.links.len() >= config.capacity
                || store.bytes + Store::size(&key, &link) > config.memory_bytes
            {
                return Ok(Answer::new(
                    429,
                    json!({"error":"Link capacity reached"}),
                ));
            }
            let expires_at = link.expires_at;
            store.put(key.clone(), link);
            store.save().await?;
            Ok(Answer::new(
                201,
                json!({
                    "url":format!("{}/{}", config.public_origin, key),
                    "key":key,"expiresAt":expires_at,
                }),
            ))
        }
    }
}
