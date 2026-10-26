//! Release admission pins each controller generation through its active calls.

mod consts;

use crate::{Settings, driver, engine::Process};
use alloc::{
    boxed::Box, collections::VecDeque, string::String, sync::Arc, vec::Vec,
};
use core::time::Duration;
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

use consts::{COMMANDS, KIND, REPLIES, RETIRE_MILLISECONDS};

type Reply<T> = TypedTx<Result<T>>;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) struct Updates {
    commands: TypedTx<Command>,
}

enum Command {
    Poll(Box<Settings>, Reply<()>),
    Refresh(Box<Settings>, Reply<Release>),
    Acquire(Reply<Arc<Process>>),
    Read(Reply<Release>),
    Close(Reply<()>),
}

enum Event {
    Command(Result<Command>),
    Prepared(Result<Prepared>),
    Retire(Result<()>),
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Release {
    pub updated: bool,
    pub version: String,
    pub resident_version: String,
    pub process: u64,
    pub draining: Vec<u64>,
    #[serde(skip)]
    pub drivers: Vec<Driver>,
}

struct State {
    process: Arc<Process>,
    retired: Vec<Arc<Process>>,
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
                process: Arc::new(process),
                retired: Vec::new(),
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

    pub(crate) async fn acquire(&self) -> Result<Arc<Process>> {
        self.request(Command::Acquire).await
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
                let retired = async {
                    if state.retired.is_empty() {
                        core::future::pending().await
                    } else {
                        builtins::time::sleep(Duration::from_millis(
                            RETIRE_MILLISECONDS,
                        ))
                        .await
                    }
                }
                .fuse();
                futures::pin_mut!(prepared, retired);
                futures::select! {
                    value = command => Event::Command(value),
                    value = prepared => Event::Prepared(value),
                    value = retired => Event::Retire(value),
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
                Event::Command(Ok(Command::Acquire(reply))) => {
                    complete(reply, Ok(state.process.clone())).await;
                }
                Event::Command(Ok(Command::Read(reply))) => {
                    complete(reply, Ok(state.release(false))).await;
                }
                Event::Command(Ok(Command::Close(reply))) => {
                    break (Ok(()), Some(reply));
                }
                Event::Command(Err(error)) => break (Err(error), None),
                Event::Retire(result) => {
                    if let Err(error) = result {
                        break (Err(error), None);
                    }
                    if let Err(error) = state.retire().await {
                        if let Some(diagnostics) = &state.diagnostics {
                            let _ = diagnostics
                                .write(
                                    crate::platform::DiagnosticLevel::Error,
                                    alloc::format!(
                                        "controller retirement: {error}"
                                    ),
                                )
                                .await;
                        }
                    }
                    continue;
                }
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
    state.retired.push(state.process);
    let cleaned = async {
        while !state.retired.is_empty() {
            retire(&mut state.retired).await?;
            if !state.retired.is_empty() {
                builtins::time::sleep(Duration::from_millis(
                    RETIRE_MILLISECONDS,
                ))
                .await?;
            }
        }
        Ok(())
    }
    .await;
    if let Some(reply) = close {
        complete(reply, cleaned).await;
    } else {
        cleaned?;
    }
    answer.and(commands.close().await)
}

impl State {
    async fn retire(&mut self) -> Result<()> {
        retire(&mut self.retired).await
    }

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

    // Selection changes after readiness; existing calls retain their owner.
    async fn activate(
        &mut self,
        prepared: Result<Prepared>,
    ) -> Result<Release> {
        let prepared = prepared?;
        let updated = prepared.process.is_some();
        if let Some(process) = prepared.process {
            let retired =
                core::mem::replace(&mut self.process, Arc::new(process));
            self.retired.push(retired);
            crate::relay::trace(alloc::format!(
                "controller generation activated: {} process {}",
                self.process.sha256,
                self.process.process,
            ));
        }
        self.drivers = prepared.drivers;
        self.retire().await?;
        Ok(self.release(updated))
    }

    fn release(&self, updated: bool) -> Release {
        Release {
            updated,
            version: self.process.sha256.clone(),
            resident_version: self.resident.clone(),
            process: self.process.process,
            draining: self
                .retired
                .iter()
                .map(|process| process.process)
                .collect(),
            drivers: self.drivers.clone(),
        }
    }
}

async fn retire(generations: &mut Vec<Arc<Process>>) -> Result<()> {
    let mut index = 0;
    while index < generations.len() {
        if Arc::strong_count(&generations[index]) == 1 {
            let generation = generations.swap_remove(index);
            match Arc::try_unwrap(generation) {
                Ok(process) => process.close().await?,
                Err(generation) => generations.push(generation),
            }
        } else {
            index += 1;
        }
    }
    Ok(())
}
