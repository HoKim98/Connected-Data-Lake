//! Release discovery and command-engine activation share one eDMA owner.

mod consts;

use crate::{
    Settings, driver,
    engine::{
        Process,
        command::{Plan, Request},
    },
};
use alloc::{boxed::Box, collections::VecDeque, string::String, vec::Vec};
use serde::Serialize;
use sha2::{Digest, Sha256};
use wasm_direct_console::{config::Driver, io};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, error},
    future::{LocalJoinHandle, spawn_local},
    futures::{self, FutureExt},
    pipe::{TypedRx, TypedTx},
    result::Result,
};

use consts::{COMMANDS, KIND, REPLIES};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) struct Updates {
    commands: TypedTx<Command>,
}

enum Command {
    Poll(Box<Settings>, Reply<()>),
    Refresh(Box<Settings>, Reply<Release>),
    Plan(Request, Reply<Plan>),
    Read(Reply<Release>),
    Close(Reply<()>),
}

enum Event {
    Command(Result<Command>),
    Prepared(Result<Prepared>),
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Release {
    pub updated: bool,
    pub version: String,
    pub resident_version: String,
    pub process: u32,
    #[serde(skip)]
    pub drivers: Vec<Driver>,
}

struct State {
    process: Process,
    diagnostics: Option<crate::platform::Diagnostics>,
    resident: String,
    drivers: Vec<Driver>,
    work: Option<LocalJoinHandle<Result<Prepared>>>,
    replies: Vec<Reply<Release>>,
    queued: VecDeque<(Settings, Reply<Release>)>,
}

struct Prepared {
    process: Option<Process>,
    drivers: Vec<Driver>,
}

impl Updates {
    pub(crate) async fn open(
        settings: &Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let executable = crate::platform::executable().await?;
        let current =
            wasm_direct_fs::hex(&Sha256::digest(io::read(&executable).await?));
        let process = Process::open(settings, &executable, &current).await?;
        let commands = builtins::pipe::pipe2(COMMANDS).await?;
        let work = spawn_local(run(
            State {
                process,
                diagnostics: settings.diagnostics.clone(),
                resident: current,
                drivers: settings.config.drivers.clone(),
                work: None,
                replies: Vec::new(),
                queued: VecDeque::new(),
            },
            commands.rx,
        ));
        Ok((
            Self {
                commands: commands.tx,
            },
            work,
        ))
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T> {
        let response = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(command(response.tx)).await {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn poll(&self, settings: &Settings) -> Result<()> {
        self.request(|reply| Command::Poll(Box::new(settings.clone()), reply))
            .await
    }

    // 교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다."
    pub(crate) async fn refresh(
        &self,
        settings: &Settings,
        drivers: Vec<Driver>,
    ) -> Result<Release> {
        let mut settings = settings.clone();
        settings.config.drivers = drivers;
        settings.config.validate()?;
        self.request(|reply| Command::Refresh(Box::new(settings), reply))
            .await
    }

    pub(crate) async fn plan(&self, request: Request) -> Result<Plan> {
        self.request(|reply| Command::Plan(request, reply)).await
    }

    pub(crate) async fn read(&self) -> Result<Release> {
        self.request(Command::Read).await
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.request(Command::Close).await
    }
}

async fn complete<T: Send + Unpin>(reply: Reply<T>, value: Result<T>) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(mut state: State, commands: TypedRx<Command>) -> Result<()> {
    let (answer, close) = {
        let command = commands.next().fuse();
        futures::pin_mut!(command);
        loop {
            let event = {
                let prepared = async {
                    match state.work.as_mut() {
                        Some(work) => work.await,
                        None => core::future::pending().await,
                    }
                }
                .fuse();
                futures::pin_mut!(prepared);
                futures::select! {
                    value = command => Event::Command(value),
                    value = prepared => Event::Prepared(value),
                }
            };
            match event {
                Event::Command(Ok(Command::Poll(settings, reply))) => {
                    state.prepare(*settings, true);
                    complete(reply, Ok(())).await;
                }
                Event::Command(Ok(Command::Refresh(settings, reply))) => {
                    state.queued.push_back((*settings, reply));
                    state.next();
                }
                Event::Command(Ok(Command::Plan(request, reply))) => {
                    complete(reply, state.process.plan(request).await).await;
                }
                Event::Command(Ok(Command::Read(reply))) => {
                    complete(reply, Ok(state.release(false))).await;
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    break (Ok(()), Some(reply));
                }
                Event::Command(Err(error)) => break (Err(error), None),
                Event::Prepared(prepared) => {
                    state.work.take();
                    let result = state.activate(prepared).await;
                    for reply in core::mem::take(&mut state.replies) {
                        let result = match &result {
                            Ok(release) => Ok(release.clone()),
                            Err(failure) => {
                                Err(error!(ConnectionAborted, "{failure}"))
                            }
                        };
                        complete(reply, result).await;
                    }
                    if let Err(error) = result {
                        if let Some(diagnostics) = &state.diagnostics {
                            let _ = diagnostics
                                .write(
                                    crate::platform::DiagnosticLevel::Error,
                                    alloc::format!(
                                        "controller rollout: {error}"
                                    ),
                                )
                                .await;
                        }
                        crate::relay::trace(alloc::format!(
                            "controller rollout: {error}"
                        ));
                    }
                    state.next();
                    continue;
                }
            }
            command.set(commands.next().fuse());
        }
    };
    if let Some(work) = state.work.take() {
        if let Ok(Prepared {
            process: Some(process),
            ..
        }) = work.await
        {
            let _ = process.close().await;
        }
    }
    for reply in state.replies {
        complete(reply, Err(ErrorKind::Interrupted.into())).await;
    }
    for (_, reply) in state.queued {
        complete(reply, Err(ErrorKind::Interrupted.into())).await;
    }
    let cleaned = state.process.close().await;
    if let Some(reply) = close {
        complete(reply, cleaned).await;
    } else {
        cleaned?;
    }
    answer.and(commands.close().await)
}

impl State {
    fn next(&mut self) {
        if self.work.is_none()
            && let Some((settings, reply)) = self.queued.pop_front()
        {
            self.replies.push(reply);
            self.prepare(settings, false);
        }
    }

    fn prepare(&mut self, settings: Settings, discover: bool) {
        if self.work.is_some() {
            return;
        }
        let current = self.process.sha256.clone();
        self.work = Some(spawn_local(async move {
            let settings = if discover {
                driver::refresh(&settings).await?
            } else {
                settings
            };
            let release = settings
                .config
                .drivers
                .iter()
                .find(|release| driver::matches(release, KIND))
                .ok_or(ErrorKind::NotFound)?;
            let process = if release.sha256.eq_ignore_ascii_case(&current) {
                None
            } else {
                let source = if discover {
                    driver::ensure(&settings, KIND).await?
                } else {
                    driver::bundled(&settings, KIND).await?
                };
                Some(
                    Process::open(
                        &settings,
                        &source.to_string_lossy(),
                        &release.sha256,
                    )
                    .await?,
                )
            };
            Ok(Prepared {
                process,
                drivers: settings.config.drivers,
            })
        }));
    }

    // 교시: "사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다. 즉, 로컬
    // 컨트롤러의 무중단 롤아웃이 가능해야 한다."
    // This SQ admits complete plans. A new engine is already listening before
    // selection changes, and the old engine has no outstanding plan reply.
    async fn activate(
        &mut self,
        prepared: Result<Prepared>,
    ) -> Result<Release> {
        let prepared = prepared?;
        let updated = prepared.process.is_some();
        if let Some(process) = prepared.process {
            let retired = core::mem::replace(&mut self.process, process);
            retired.close().await?;
            crate::relay::trace(alloc::format!(
                "command engine activated: {} process {}",
                self.process.sha256,
                self.process.process,
            ));
        }
        self.drivers = prepared.drivers;
        Ok(self.release(updated))
    }

    fn release(&self, updated: bool) -> Release {
        Release {
            updated,
            version: self.process.sha256.clone(),
            resident_version: self.resident.clone(),
            process: self.process.process,
            drivers: self.drivers.clone(),
        }
    }
}
