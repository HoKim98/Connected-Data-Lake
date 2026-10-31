//! The request queue owns operation starts and the resident update handoff.
mod consts;

use super::State;
#[cfg(feature = "lifecycle")]
use super::handoff;
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    future::DynFuture,
    futures::{self, FutureExt, StreamExt, stream::FuturesUnordered},
    pipe::{TypedRx, TypedTx},
    result::Result,
};

use super::consts::{REPLIES, REQUESTS};
use consts::{CACHE_BYTES, CACHE_ENTRIES};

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
        local: bool,
    },
    Remote {
        user: User,
        path: String,
        method: String,
        body: Vec<u8>,
    },
}

impl Operation {
    async fn run(self, state: &Rc<State>) -> Result<Value> {
        match self {
            Self::Stop => state
                .settings
                .shutdown
                .request()
                .await
                .map(|_| serde_json::json!({"shutdown": true})),
            Self::Local {
                path,
                method,
                token,
                body,
                local,
            } => state.dispatch(&path, &method, &token, &body, local).await,
            Self::Remote {
                user,
                path,
                method,
                body,
            } => state.execute(&user, &path, &method, None, &body).await,
        }
    }
}

pub(super) enum Command {
    Execute(Operation, TypedTx<Result<Value>>),
    Remote {
        key: String,
        operation: Operation,
        reply: TypedTx<Result<Value>>,
    },
    #[cfg(feature = "lifecycle")]
    Browser {
        key: String,
        token: String,
        request: handoff::Request,
        local: bool,
        reply: TypedTx<Result<handoff::Reply>>,
    },
    Close(TypedTx<bool>),
}

enum Event {
    Command(Result<Command>),
    Completed(Result<Completed>),
}

enum Completed {
    Direct,
    Remote(String, Result<Value>),
    #[cfg(feature = "lifecycle")]
    Browser {
        key: String,
        answer: handoff::Reply,
        retained: bool,
    },
}

struct Cache<T> {
    entries: BTreeMap<String, (T, usize)>,
    order: VecDeque<String>,
    bytes: usize,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            bytes: 0,
        }
    }
}

impl<T: Clone> Cache<T> {
    fn get(&mut self, key: &str) -> Option<T> {
        let answer = self.entries.get(key)?.0.clone();
        self.order.retain(|entry| entry != key);
        self.order.push_back(key.into());
        Some(answer)
    }

    fn insert(&mut self, key: String, answer: T, size: usize) {
        let size = size.saturating_add(key.len());
        if size > CACHE_BYTES {
            return;
        }
        if let Some((_, size)) = self.entries.remove(&key) {
            self.bytes -= size;
            self.order.retain(|entry| entry != &key);
        }
        while self.entries.len() >= CACHE_ENTRIES
            || self.bytes + size > CACHE_BYTES
        {
            let Some(retired) = self.order.pop_front() else {
                break;
            };
            if let Some((_, bytes)) = self.entries.remove(&retired) {
                self.bytes -= bytes;
            }
        }
        self.bytes += size;
        self.order.push_back(key.clone());
        self.entries.insert(key, (answer, size));
    }
}

#[derive(Default)]
struct Pending {
    remote: BTreeMap<String, Vec<TypedTx<Result<Value>>>>,
    remote_completed: Cache<Result<Value>>,
    #[cfg(feature = "lifecycle")]
    browser: BTreeMap<String, Vec<TypedTx<Result<handoff::Reply>>>>,
    #[cfg(feature = "lifecycle")]
    browser_completed: Cache<handoff::Reply>,
}

impl Pending {
    async fn finish(&mut self, completed: Completed) {
        match completed {
            Completed::Direct => (),
            Completed::Remote(key, answer) => {
                let size = match &answer {
                    Ok(value) => serde_json::to_vec(value)
                        .map(|bytes| bytes.len())
                        .unwrap_or(CACHE_BYTES + 1),
                    Err(error) => error.to_string().len(),
                };
                self.remote_completed
                    .insert(key.clone(), answer.clone(), size);
                if let Some(replies) = self.remote.remove(&key) {
                    for reply in replies {
                        complete(reply, answer.clone()).await;
                    }
                }
            }
            #[cfg(feature = "lifecycle")]
            Completed::Browser {
                key,
                answer,
                retained,
            } => {
                if retained && let Ok(bytes) = serde_json::to_vec(&answer) {
                    self.browser_completed.insert(
                        key.clone(),
                        answer.clone(),
                        bytes.len(),
                    );
                }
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

    pub(super) async fn remote(
        &self,
        key: String,
        operation: Operation,
    ) -> Result<Value> {
        self.request(|reply| Command::Remote {
            key,
            operation,
            reply,
        })
        .await?
    }

    #[cfg(feature = "lifecycle")]
    pub(super) async fn browser(
        &self,
        key: String,
        token: String,
        request: handoff::Request,
        local: bool,
    ) -> Result<handoff::Reply> {
        self.request(|reply| Command::Browser {
            key,
            token,
            request,
            local,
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
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // Active operations wake this owner through completion pipes.
    let mut workers =
        FuturesUnordered::<DynFuture<'static, Result<Completed>>>::new();
    let mut pending = Pending::default();
    let (mut answer, close) = {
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
                        workers.push(Box::pin(crate::task::run(async move {
                            let answer = operation.run(&state).await;
                            complete(reply, answer).await;
                            Ok(Completed::Direct)
                        })));
                    }
                    command.set(commands.next().fuse());
                }
                Event::Command(Ok(Command::Remote {
                    key,
                    operation,
                    reply,
                })) => {
                    if state.settings.shutdown.stopped().await? {
                        complete(reply, Err(ErrorKind::Interrupted.into()))
                            .await;
                    } else if let Some(answer) =
                        pending.remote_completed.get(&key)
                    {
                        complete(reply, answer).await;
                    } else {
                        match pending.remote.entry(key.clone()) {
                            Entry::Occupied(mut entry) => {
                                entry.get_mut().push(reply);
                            }
                            Entry::Vacant(entry) => {
                                entry.insert(alloc::vec![reply]);
                                let state = state.clone();
                                workers.push(Box::pin(crate::task::run(
                                    async move {
                                        Ok(Completed::Remote(
                                            key,
                                            operation.run(&state).await,
                                        ))
                                    },
                                )));
                            }
                        }
                    }
                    command.set(commands.next().fuse());
                }
                #[cfg(feature = "lifecycle")]
                Event::Command(Ok(Command::Browser {
                    key,
                    token,
                    request,
                    local,
                    reply,
                })) => {
                    if state.settings.shutdown.stopped().await? {
                        complete(reply, Ok(handoff::Reply::Resume)).await;
                    } else if let Some(answer) =
                        pending.browser_completed.get(&key)
                    {
                        complete(reply, Ok(answer)).await;
                    } else {
                        match pending.browser.entry(key.clone()) {
                            Entry::Occupied(mut entry) => {
                                entry.get_mut().push(reply);
                            }
                            Entry::Vacant(entry) => {
                                entry.insert(alloc::vec![reply]);
                                let state = state.clone();
                                workers.push(Box::pin(crate::task::run(
                                    async move {
                                        let retained = request.retained();
                                        let answer = handoff::execute(
                                            &state, &token, request, local,
                                        )
                                        .await;
                                        Ok(Completed::Browser {
                                            key,
                                            answer,
                                            retained,
                                        })
                                    },
                                )));
                            }
                        }
                    }
                    command.set(commands.next().fuse());
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    break (Ok(()), Some(reply));
                }
                Event::Command(Err(error)) => break (Err(error), None),
                Event::Completed(Ok(value)) => pending.finish(value).await,
                Event::Completed(Err(error)) => break (Err(error), None),
            }
        }
    };
    while let Some(value) = workers.next().await {
        match value {
            Ok(value) => pending.finish(value).await,
            Err(error) => answer = answer.and(Err(error)),
        }
    }
    if let Some(reply) = close {
        complete(reply, true).await;
    }
    answer.and(commands.close().await)
}
