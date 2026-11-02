//! One core task owns the resident stop state and answers lifecycle requests.
mod consts;
#[cfg(windows)]
mod windows;

use crate::task::LocalJoinHandle;
#[cfg(windows)]
use alloc::collections::BTreeMap;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
#[cfg(windows)]
use wasm_direct_core::{
    fd::AsRawFd,
    futures::{self, FutureExt},
    pipe::TypedRx,
};

#[derive(Clone, Default)]
pub struct Signal {
    commands: Option<TypedTx<Command, RawFd>>,
    #[cfg(unix)]
    legacy: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}

enum Command {
    Read(TypedTx<bool>),
    Request(Option<TypedTx<bool>>),
    #[cfg(windows)]
    Watch(RawFd, TypedTx<bool>, TypedTx<bool>),
    #[cfg(windows)]
    Unwatch(RawFd, TypedTx<bool>),
    Close(TypedTx<bool>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
#[cfg(windows)]
pub(crate) struct Watch {
    owner: Signal,
    key: RawFd,
    stopped: TypedRx<bool>,
}

#[cfg(windows)]
impl Watch {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    pub async fn wait(&self) -> Result<()> {
        self.stopped.next().await.map(|_| ())
    }

    pub fn ready(&self) -> bool {
        windows::ready(self.stopped.as_raw_fd())
    }

    pub async fn close(self) -> Result<()> {
        let removed = self
            .owner
            .submit(|reply| Command::Unwatch(self.key, reply))
            .await;
        let closed = self.stopped.close().await;
        removed?;
        closed
    }
}

impl Signal {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    pub async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        Self::default().attach().await
    }

    pub(crate) async fn attach(
        &self,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, run).await?;
        let signal = Self {
            commands: Some(commands),
            #[cfg(unix)]
            legacy: self.legacy.clone(),
        };
        Ok((signal, work))
    }

    async fn submit(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Command,
    ) -> Result<bool> {
        let commands = self.commands.ok_or(ErrorKind::NotConnected)?;
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub async fn stopped(&self) -> Result<bool> {
        #[cfg(unix)]
        if self.legacy.load(core::sync::atomic::Ordering::Acquire) {
            return Ok(true);
        }
        self.submit(Command::Read).await
    }

    // 교시: "트레이 `Stop`과 `POST /v1/lifecycle` 종료는 마운트를 먼저
    // 해제하고 상주 컨트롤러와 드라이버를 종료한다."
    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
    // 제거되도록 하라."
    // The tray Stop and the POST /v1/lifecycle and /v1/shutdown routes flip
    // this stop state. The resident close path releases every active mount
    // first through the mount owner: mount::stop signals each driver to
    // unmount and exit and mount::release frees its process handle over core
    // eDMA, and the released volume lands in the ledger, before the resident
    // tasks, HTTP owners and the ledger close.
    pub async fn request(&self) -> Result<bool> {
        #[cfg(unix)]
        self.legacy
            .store(true, core::sync::atomic::Ordering::Release);
        self.submit(|reply| Command::Request(Some(reply))).await
    }

    pub async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await.map(|_| ())
    }

    #[cfg(windows)]
    pub(crate) async fn watch(&self) -> Result<Watch> {
        let pipe = builtins::pipe::pipe2(consts::REPLIES).await?;
        let key = pipe.tx.as_raw_fd();
        let result = self
            .submit(|reply| Command::Watch(key, pipe.tx, reply))
            .await;
        if let Err(error) = result {
            let _ = pipe.rx.close().await;
            return Err(error);
        }
        Ok(Watch {
            owner: self.clone(),
            key,
            stopped: pipe.rx,
        })
    }

    #[cfg(unix)]
    pub(crate) fn legacy(
        &self,
    ) -> &alloc::sync::Arc<core::sync::atomic::AtomicBool> {
        &self.legacy
    }

    #[cfg(unix)]
    pub(crate) fn load(&self, order: core::sync::atomic::Ordering) -> bool {
        self.legacy.load(order)
    }

    #[cfg(unix)]
    pub(crate) fn store(
        &self,
        value: bool,
        order: core::sync::atomic::Ordering,
    ) {
        self.legacy.store(value, order);
    }
}

// 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다."
// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
// 제거되도록 하라."
// A requested stop ends every owner, release and engine generation within
// its deadline. Every mount driver observes its owner's exit and removes its
// volume.
#[cfg(windows)]
pub(crate) struct Deadline {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // A nonempty message keeps completion pending until the owner sends it.
    finished: TypedTx<bool, RawFd>,
    completed: TypedRx<Result<()>>,
    work: LocalJoinHandle<Result<()>>,
}

#[cfg(windows)]
impl Deadline {
    pub(crate) async fn open(
        signal: &Signal,
        diagnostics: crate::platform::Diagnostics,
    ) -> Result<Self> {
        let signal = signal.clone();
        let completed = builtins::pipe::pipe2(consts::REPLIES).await?;
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // Both stop and completion waits originate in this deadline owner.
        let (finished, work) =
            crate::task::owner(consts::REPLIES, move |done| async move {
                let answer = async {
                    let watch = signal.watch().await?;
                    let expired = {
                        let expired = async {
                            watch.wait().await?;
                            builtins::time::sleep(
                                core::time::Duration::from_secs(
                                    crate::consts::STOP_SECONDS,
                                ),
                            )
                            .await
                        }
                        .fuse();
                        let finished = done.rx.next().fuse();
                        futures::pin_mut!(expired, finished);
                        futures::select! {
                            result = expired => result.is_ok(),
                            _ = finished => false,
                        }
                    };
                    if expired {
                        let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!(
                            "Data Pond controller stop exceeded {} seconds",
                            crate::consts::STOP_SECONDS
                        ),
                    )
                    .await;
                        // SAFETY: the requested stop releases every native
                        // owner with this process.
                        unsafe {
                            windows_sys::Win32::System::Threading::ExitProcess(
                                crate::consts::STOP_EXIT_CODE,
                            )
                        }
                    }
                    watch.close().await
                }
                .await;
                let read = done.rx.close().await;
                let write = done.tx.close().await;
                let sent = completed.tx.send(answer.and(read).and(write)).await;
                let closed = completed.tx.close().await;
                sent.and(closed)
            })
            .await?;
        Ok(Self {
            finished,
            completed: completed.rx,
            work,
        })
    }

    pub(crate) async fn close(self) -> Result<()> {
        let sent = self.finished.send(true).await;
        let answer = self.completed.next().await;
        let closed = self.completed.close().await;
        let joined = self.work.busy_join().await;
        sent.and(answer?).and(closed).and(joined)
    }
}

async fn complete(reply: TypedTx<bool>, value: bool) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut stopped = false;
    let mut retiring = crate::task::Retiring::new();
    #[cfg(windows)]
    let mut watchers = BTreeMap::<RawFd, TypedTx<bool>>::new();
    let result = async {
        loop {
            retiring.reap().await;
            match commands.rx.next().await? {
                Command::Read(reply) => {
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // A caller's completion owns its own write and close;
                    // lifecycle admission continues on the stop owner's SQ.
                    retiring.push(async move {
                        complete(reply, stopped).await;
                        Ok(())
                    });
                }
                Command::Request(reply) => {
                    let previous = core::mem::replace(&mut stopped, true);
                    #[cfg(windows)]
                    let watched = core::mem::take(&mut watchers);
                    retiring.push(async move {
                        #[cfg(windows)]
                        for (_, watched) in watched {
                            complete(watched, true).await;
                        }
                        if let Some(reply) = reply {
                            complete(reply, previous).await;
                        }
                        Ok(())
                    });
                }
                #[cfg(windows)]
                Command::Watch(key, watched, reply) => {
                    if stopped {
                        retiring.push(async move {
                            complete(watched, true).await;
                            Ok(())
                        });
                    } else {
                        watchers.insert(key, watched);
                    }
                    retiring.push(async move {
                        complete(reply, true).await;
                        Ok(())
                    });
                }
                #[cfg(windows)]
                Command::Unwatch(key, reply) => {
                    let watched = watchers.remove(&key);
                    retiring.push(async move {
                        if let Some(watched) = watched {
                            let _ = watched.close().await;
                        }
                        complete(reply, true).await;
                        Ok(())
                    });
                }
                Command::Close(reply) => {
                    #[cfg(windows)]
                    for (_, watched) in core::mem::take(&mut watchers) {
                        complete(watched, true).await;
                    }
                    complete(reply, stopped).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(retired).and(read).and(write)
}
