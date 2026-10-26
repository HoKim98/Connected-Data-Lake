//! One core task owns the resident stop state and answers lifecycle requests.
mod consts;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
use alloc::collections::BTreeMap;
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
#[cfg(windows)]
use wasm_direct_core::{fd::AsRawFd, pipe::TypedRx};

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
        let commands = builtins::pipe::pipe2(consts::REQUESTS).await?;
        let signal = Self {
            commands: Some(commands.tx.detach()),
            #[cfg(unix)]
            legacy: self.legacy.clone(),
        };
        let work = spawn_local(run(commands));
        Ok((signal, work))
    }

    async fn submit(
        &self,
        command: impl FnOnce(TypedTx<bool>) -> Command,
    ) -> Result<bool> {
        let commands = self.commands.ok_or(ErrorKind::NotConnected)?;
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match commands.send(command(reply.tx)).await {
            Ok(()) => reply.rx.next().await,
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

    #[cfg(windows)]
    pub(crate) fn request_native(&self) -> core::result::Result<(), u32> {
        windows::request(
            self.commands.ok_or(
                windows_sys::Win32::Foundation::ERROR_PIPE_NOT_CONNECTED,
            )?,
        )
    }
}

async fn complete(reply: TypedTx<bool>, value: bool) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut stopped = false;
    #[cfg(windows)]
    let mut watchers = BTreeMap::<RawFd, TypedTx<bool>>::new();
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Read(reply) => complete(reply, stopped).await,
                Command::Request(reply) => {
                    let previous = core::mem::replace(&mut stopped, true);
                    #[cfg(windows)]
                    for (_, watched) in core::mem::take(&mut watchers) {
                        complete(watched, true).await;
                    }
                    if let Some(reply) = reply {
                        complete(reply, previous).await;
                    }
                }
                #[cfg(windows)]
                Command::Watch(key, watched, reply) => {
                    if stopped {
                        complete(watched, true).await;
                    } else {
                        watchers.insert(key, watched);
                    }
                    complete(reply, true).await;
                }
                #[cfg(windows)]
                Command::Unwatch(key, reply) => {
                    if let Some(watched) = watchers.remove(&key) {
                        let _ = watched.close().await;
                    }
                    complete(reply, true).await;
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
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
