//! The request queue owns operation starts and the resident update handoff.

use super::State;
#[cfg(all(windows, feature = "lifecycle"))]
use super::handoff;
#[cfg(all(windows, feature = "lifecycle"))]
use alloc::collections::{BTreeMap, btree_map::Entry};
use alloc::{rc::Rc, string::String, vec::Vec};
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    future::{LocalJoinHandle, spawn_local},
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedRx, TypedTx},
    result::Result,
};

use super::consts::{REPLIES, REQUESTS};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(super) struct Requests {
    commands: TypedTx<Command>,
}

pub(super) enum Operation {
    Stop,
    Local {
        path: String,
        method: String,
        token: String,
        body: Vec<u8>,
    },
    Remote {
        user: User,
        path: String,
        method: String,
        body: Vec<u8>,
    },
}

pub(super) enum Command {
    Execute(Operation, TypedTx<Result<Value>>),
    #[cfg(all(windows, feature = "lifecycle"))]
    Browser {
        key: String,
        token: String,
        request: handoff::Request,
        reply: TypedTx<Result<handoff::Reply>>,
    },
    Close(TypedTx<bool>),
}

enum Event {
    Command(Result<Command>),
    Completed(Completed),
}

enum Completed {
    Direct,
    #[cfg(all(windows, feature = "lifecycle"))]
    Browser(String, handoff::Reply),
}

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
#[derive(Default)]
struct Pending {
    #[cfg(all(windows, feature = "lifecycle"))]
    browser: BTreeMap<String, Vec<TypedTx<Result<handoff::Reply>>>>,
}

impl Pending {
    async fn finish(&mut self, completed: Completed) {
        match completed {
            Completed::Direct => (),
            #[cfg(all(windows, feature = "lifecycle"))]
            Completed::Browser(key, answer) => {
                if let Some(replies) = self.browser.remove(&key) {
                    for reply in replies {
                        complete(reply, Ok(answer.clone())).await;
                    }
                }
            }
        }
    }
}

impl Requests {
    pub(super) async fn open() -> Result<(Self, TypedRx<Command>)> {
        let commands = builtins::pipe::pipe2(REQUESTS).await?;
        Ok((
            Self {
                commands: commands.tx,
            },
            commands.rx,
        ))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(super) async fn execute(&self, operation: Operation) -> Result<Value> {
        self.request(|reply| Command::Execute(operation, reply))
            .await?
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    pub(super) async fn browser(
        &self,
        key: String,
        token: String,
        request: handoff::Request,
    ) -> Result<handoff::Reply> {
        self.request(|reply| Command::Browser {
            key,
            token,
            request,
            reply,
        })
        .await?
    }

    pub(super) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await.map(|_| ())
    }
}

async fn complete<T: Send + Unpin>(reply: TypedTx<T>, value: T) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

pub(super) async fn run(
    state: Rc<State>,
    commands: TypedRx<Command>,
) -> Result<()> {
    let mut workers = FuturesUnordered::<LocalJoinHandle<Completed>>::new();
    let mut pending = Pending::default();
    let (answer, close) = {
        let command = commands.next().fuse();
        futures::pin_mut!(command);
        loop {
            let event = {
                let completed = async {
                    if workers.is_empty() {
                        core::future::pending().await
                    } else {
                        workers.next().await.unwrap()
                    }
                }
                .fuse();
                futures::pin_mut!(completed);
                futures::select! {
                    value = command => Event::Command(value),
                    value = completed => Event::Completed(value),
                }
            };
            match event {
                Event::Command(Ok(Command::Execute(operation, reply))) => {
                    if state.settings.shutdown.stopped().await? {
                        complete(reply, Err(ErrorKind::Interrupted.into()))
                            .await;
                    } else {
                        let state = state.clone();
                        workers.push(spawn_local(async move {
                            let answer = match operation {
                                Operation::Stop => {
                                    state
                                        .settings
                                        .shutdown
                                        .request().await.map(|_| serde_json::json!({"shutdown": true}))
                                }
                                Operation::Local {
                                    path,
                                    method,
                                    token,
                                    body,
                                } => {
                                    state
                                        .dispatch(&path, &method, &token, &body)
                                        .await
                                }
                                Operation::Remote {
                                    user,
                                    path,
                                    method,
                                    body,
                                } => {
                                    state
                                        .execute(
                                            &user, &path, &method, None, &body,
                                        )
                                        .await
                                }
                            };
                            complete(reply, answer).await;
                            Completed::Direct
                        }));
                    }
                    command.set(commands.next().fuse());
                }
                #[cfg(all(windows, feature = "lifecycle"))]
                Event::Command(Ok(Command::Browser {
                    key,
                    token,
                    request,
                    reply,
                })) => {
                    if state.settings.shutdown.stopped().await? {
                        complete(reply, Ok(handoff::Reply::Resume)).await;
                    } else {
                        match pending.browser.entry(key.clone()) {
                            Entry::Occupied(mut entry) => {
                                entry.get_mut().push(reply);
                            }
                            Entry::Vacant(entry) => {
                                entry.insert(alloc::vec![reply]);
                                let state = state.clone();
                                workers.push(spawn_local(async move {
                                    let answer = handoff::execute(
                                        &state, &key, &token, request,
                                    )
                                    .await;
                                    Completed::Browser(key, answer)
                                }));
                            }
                        }
                    }
                    command.set(commands.next().fuse());
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    break (Ok(()), Some(reply));
                }
                Event::Command(Err(error)) => break (Err(error), None),
                Event::Completed(value) => pending.finish(value).await,
            }
        }
    };
    while let Some(value) = workers.next().await {
        pending.finish(value).await;
    }
    if let Some(reply) = close {
        complete(reply, true).await;
    }
    answer.and(commands.close().await)
}
