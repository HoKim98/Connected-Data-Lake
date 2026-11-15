//! The request queue owns operation starts and the resident update handoff.
mod consts;

use super::State;
#[cfg(feature = "lifecycle")]
use super::handoff;
use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::future::Future;
#[cfg(feature = "lifecycle")]
use core::time::Duration;
use serde_json::Value;
use wasm_direct_console::User;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    futures::{self, FutureExt, future::FusedFuture},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use super::consts::{REPLIES, REQUESTS};
use consts::{CACHE_BYTES, CACHE_ENTRIES};

pub(super) struct Requests {
    commands: TypedTx<Command, RawFd>,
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
}

pub(super) struct Remote {
    pub(super) user: User,
    pub(super) path: String,
    pub(super) method: String,
    pub(super) body: Vec<u8>,
}

impl Remote {
    async fn run(self, state: &Rc<State>) -> Result<Value> {
        admitted(
            state,
            state.execute(
                &self.user,
                &self.path,
                &self.method,
                None,
                &self.body,
            ),
        )
        .await?
        .unwrap_or_else(|| Err(ErrorKind::Interrupted.into()))
    }
}

impl Operation {
    async fn run(self, state: &Rc<State>) -> Result<Vec<u8>> {
        match self {
            Self::Stop => {
                admit(state).await?;
                state.settings.shutdown.request().await?;
                Ok(serde_json::to_vec(&serde_json::json!({"shutdown": true}))?)
            }
            Self::Local {
                path,
                method,
                token,
                body,
                local,
            } => admitted(
                state,
                state.dispatch_bytes(&path, &method, &token, &body, local),
            )
            .await?
            .unwrap_or_else(|| Err(ErrorKind::Interrupted.into())),
        }
    }
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// An admitted operation ends at the resident stop through its own stop
// watch, so the stopping resident closes this owner at once and hands the
// operation to its successor.
pub(super) async fn admitted<F: Future>(
    state: &Rc<State>,
    operation: F,
) -> Result<Option<F::Output>> {
    let stop = crate::task::observe(
        state.settings.diagnostics.as_ref(),
        consts::ADMISSION,
        state.settings.shutdown.watch(),
    )
    .await?;
    let answer = {
        let operation = operation.fuse();
        let stopped = stop.wait().fuse();
        futures::pin_mut!(operation, stopped);
        let answer = futures::select_biased! {
            _ = stopped => None,
            answer = operation => Some(answer),
        };
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
        // 예외는 없다."
        // Settle the submitted stop wait before releasing its descriptor.
        if !stopped.is_terminated() && stop.release().await.is_ok() {
            let _ = stopped.await;
        }
        answer
    };
    let _ = stop.close().await;
    Ok(answer)
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Admission errors complete this request through its own reply.
async fn admit(state: &Rc<State>) -> Result<()> {
    if crate::task::observe(
        state.settings.diagnostics.as_ref(),
        consts::ADMISSION,
        state.settings.shutdown.stopped(),
    )
    .await?
    {
        return Err(ErrorKind::Interrupted.into());
    }
    Ok(())
}

enum Command {
    Execute(Operation, TypedTx<Result<Vec<u8>>>),
    Remote {
        key: String,
        operation: Remote,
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
    Completed(u64, Completed),
    Close(TypedTx<bool>),
}

enum Completed {
    Direct,
    Remote(String, Result<Value>),
    #[cfg(feature = "lifecycle")]
    Browser {
        key: String,
        answer: Result<handoff::Reply>,
    },
    #[cfg(feature = "lifecycle")]
    Resume(String, Result<handoff::Reply>),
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
    browser_completed: Cache<Result<handoff::Reply>>,
}

impl Pending {
    fn finish(
        &mut self,
        completed: Completed,
        retiring: &mut crate::task::Retiring,
    ) {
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
                    retiring.push(async move {
                        for reply in replies {
                            complete(reply, answer.clone()).await;
                        }
                        Ok(())
                    });
                }
            }
            #[cfg(feature = "lifecycle")]
            Completed::Browser { key, answer } => {
                // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은
                // 존재할 수 없다."
                // A resumed read consumes the same completed operation.
                let size = match &answer {
                    Ok(reply) => reply.len(),
                    Err(error) => error.to_string().len(),
                };
                self.browser_completed.insert(
                    key.clone(),
                    answer.clone(),
                    size,
                );
                if let Some(replies) = self.browser.remove(&key) {
                    retiring.push(async move {
                        for reply in replies {
                            complete(reply, answer.clone()).await;
                        }
                        Ok(())
                    });
                }
            }
            #[cfg(feature = "lifecycle")]
            Completed::Resume(key, answer) => {
                if let Some(replies) = self.browser.get_mut(&key) {
                    for reply in core::mem::take(replies) {
                        retiring.complete(reply, answer.clone());
                    }
                }
            }
        }
    }
}

impl Requests {
    pub(super) async fn open() -> Result<(Self, crate::task::Start<Rc<State>>)>
    {
        let (commands, work) = crate::task::deferred(REQUESTS, run).await?;
        Ok((Self { commands }, work))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => crate::task::receive(&response.rx).await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(super) async fn execute(
        &self,
        operation: Operation,
    ) -> Result<Vec<u8>> {
        self.request(|reply| Command::Execute(operation, reply))
            .await?
    }

    pub(super) async fn remote(
        &self,
        key: String,
        operation: Remote,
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
    commands: TypedPipe2<Command>,
) -> Result<()> {
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
    // 식으로 작업 큐를 구성해 처리해야 한다."
    // Each operation receives its own eDMA completions. Its final result
    // enters this owner's SQ while a separate task retains its final join.
    let mut workers = BTreeMap::<u64, LocalJoinHandle<Result<()>>>::new();
    let mut retiring = crate::task::Retiring::new();
    let mut serial = 0;
    let mut pending = Pending::default();
    let mut close = None;
    let mut answer = Ok(());
    #[cfg(feature = "lifecycle-trace")]
    let mut labels = BTreeMap::<u64, String>::new();
    loop {
        retiring.reap().await;
        match commands.rx.next().await {
            // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\"
            // 을 순서대로 두어야 한다."
            // After Close, each new submission completes at once through its
            // own reply, so admitted operations alone decide the close.
            Ok(Command::Execute(_, reply)) if close.is_some() => {
                retiring.push(async move {
                    complete(reply, Err(ErrorKind::Interrupted.into())).await;
                    Ok(())
                });
            }
            Ok(Command::Remote { reply, .. }) if close.is_some() => {
                retiring.push(async move {
                    complete(reply, Err(ErrorKind::Interrupted.into())).await;
                    Ok(())
                });
            }
            #[cfg(feature = "lifecycle")]
            Ok(Command::Browser { reply, .. }) if close.is_some() => {
                retiring.push(async move {
                    complete(reply, Err(ErrorKind::Interrupted.into())).await;
                    Ok(())
                });
            }
            Ok(Command::Execute(operation, reply)) => {
                // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                // 구성해 처리해야 한다."
                // Lifecycle admission belongs to this request's task;
                // the submission owner keeps receiving other requests.
                #[cfg(feature = "lifecycle-trace")]
                labels.insert(
                    serial,
                    match &operation {
                        Operation::Stop => "execute stop".into(),
                        Operation::Local { path, method, .. } => {
                            alloc::format!("execute {method} {path}")
                        }
                    },
                );
                let state = state.clone();
                start(
                    &mut workers,
                    &mut serial,
                    commands.tx.detach(),
                    async move {
                        let answer = operation.run(&state).await;
                        complete(reply, answer).await;
                        Completed::Direct
                    },
                );
            }
            Ok(Command::Remote {
                key,
                operation,
                reply,
            }) => {
                if let Some(answer) = pending.remote_completed.get(&key) {
                    retiring.push(async move {
                        complete(reply, answer).await;
                        Ok(())
                    });
                } else {
                    match pending.remote.entry(key.clone()) {
                        Entry::Occupied(mut entry) => {
                            entry.get_mut().push(reply);
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(alloc::vec![reply]);
                            #[cfg(feature = "lifecycle-trace")]
                            labels.insert(
                                serial,
                                alloc::format!(
                                    "remote {key} {} {}",
                                    operation.method,
                                    operation.path
                                ),
                            );
                            let state = state.clone();
                            start(
                                &mut workers,
                                &mut serial,
                                commands.tx.detach(),
                                async move {
                                    let answer = operation.run(&state).await;
                                    Completed::Remote(key, answer)
                                },
                            );
                        }
                    }
                }
            }
            #[cfg(feature = "lifecycle")]
            Ok(Command::Browser {
                key,
                token,
                request,
                local,
                reply,
            }) => {
                if let Some(answer) = pending.browser_completed.get(&key) {
                    retiring.push(async move {
                        complete(reply, answer).await;
                        Ok(())
                    });
                } else {
                    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
                    // The operation keeps its owner while a pending browser
                    // reply releases the HTTP connection for local controls.
                    let resume_key = key.clone();
                    start(
                        &mut workers,
                        &mut serial,
                        commands.tx.detach(),
                        async move {
                            let answer =
                                crate::time::sleep(Duration::from_millis(
                                    handoff::RESUME_MILLISECONDS,
                                ))
                                .await
                                .map(|_| handoff::Reply::Resume);
                            Completed::Resume(resume_key, answer)
                        },
                    );
                    match pending.browser.entry(key.clone()) {
                        Entry::Occupied(mut entry) => {
                            entry.get_mut().push(reply);
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(alloc::vec![reply]);
                            #[cfg(feature = "lifecycle-trace")]
                            labels.insert(
                                serial,
                                alloc::format!("browser {key}"),
                            );
                            let state = state.clone();
                            // 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가
                            // 자동으로 busy-poll 을 하므로"
                            // The browser operation counts as a served request
                            // until it completes, so the resident turns run at
                            // once while a resumed browser request works.
                            start(
                                &mut workers,
                                &mut serial,
                                commands.tx.detach(),
                                crate::http::request(async move {
                                    let answer = handoff::execute(
                                        &state, &token, request, local,
                                    )
                                    .await;
                                    Completed::Browser { key, answer }
                                }),
                            );
                        }
                    }
                }
            }
            Ok(Command::Completed(id, value)) => {
                #[cfg(feature = "lifecycle-trace")]
                labels.remove(&id);
                if let Some(work) = workers.remove(&id) {
                    retiring.push(async move { work.busy_join().await });
                }
                pending.finish(value, &mut retiring);
            }
            Ok(Command::Close(reply)) => {
                #[cfg(feature = "lifecycle-trace")]
                {
                    use wasm_direct_core::primitive::U64Primitive;
                    for label in labels.values() {
                        let line = alloc::format!(
                            "controller close: open request {label}\n"
                        );
                        let _ = builtins::pipe::write(
                            line.as_bytes(),
                            2,
                            line.len().to_u64(),
                            false,
                        )
                        .await;
                    }
                }
                close = Some(reply);
            }
            Err(error) => {
                answer = answer.and(Err(error));
                break;
            }
        }
        if close.is_some() && workers.is_empty() {
            break;
        }
    }
    answer = answer.and(retiring.close().await);
    if let Some(reply) = close {
        complete(reply, true).await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(read).and(write)
}

fn start<F>(
    workers: &mut BTreeMap<u64, LocalJoinHandle<Result<()>>>,
    serial: &mut u64,
    commands: TypedTx<Command, RawFd>,
    operation: F,
) where
    F: Future<Output = Completed> + 'static,
{
    let id = *serial;
    *serial += 1;
    workers.insert(
        id,
        spawn_local(async move {
            let answer = operation.await;
            commands.send(Command::Completed(id, answer)).await
        }),
    );
}
