//! One core task owns the resident stop state and answers lifecycle requests.
mod consts;

use crate::task::LocalJoinHandle;
use alloc::collections::BTreeMap;
#[cfg(any(
    all(feature = "host", unix),
    all(unix, not(target_os = "macos")),
    windows
))]
use wasm_direct_core::futures::{self, FutureExt};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

#[derive(Clone, Default)]
pub struct Signal {
    commands: Option<TypedTx<Command, RawFd>>,
    #[cfg(target_os = "macos")]
    legacy: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}

enum Command {
    Read(TypedTx<bool>),
    Request(Option<TypedTx<bool>>),
    #[cfg(any(windows, target_os = "linux"))]
    Succeed(alloc::string::String, TypedTx<bool>),
    #[cfg(any(windows, target_os = "linux"))]
    Successor(TypedTx<Option<alloc::string::String>>),
    #[cfg(any(all(feature = "host", unix), windows))]
    Reach(&'static str),
    #[cfg(any(all(feature = "host", unix), windows))]
    Stage(TypedTx<&'static str>),
    Watch(RawFd, TypedTx<bool>, TypedTx<bool>),
    Unwatch(RawFd, TypedTx<bool>),
    Close(TypedTx<bool>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다."
pub(crate) struct Watch {
    owner: Signal,
    key: RawFd,
    stopped: TypedRx<bool>,
    released: core::cell::Cell<bool>,
}

impl Watch {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    pub async fn wait(&self) -> Result<()> {
        self.stopped.next().await.map(|_| ())
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    // The owner closes the watched end once, so a submitted wait completes at
    // that end and its caller settles it before the receiving end closes;
    // the watch keeps its release in its own state.
    pub async fn release(&self) -> Result<()> {
        if self.released.replace(true) {
            return Ok(());
        }
        self.owner
            .submit(|reply| Command::Unwatch(self.key, reply))
            .await
            .map(|_| ())
    }

    pub async fn close(self) -> Result<()> {
        let removed = self.release().await;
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
            #[cfg(target_os = "macos")]
            legacy: self.legacy.clone(),
        };
        Ok((signal, work))
    }

    async fn submit<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let commands = self.commands.ok_or(ErrorKind::NotConnected)?;
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        #[cfg(feature = "lifecycle-trace")]
        label(alloc::format!(
            "submit {} to {}",
            reply.rx.as_raw_fd(),
            commands.as_raw_fd()
        ))
        .await;
        let answer = match commands.send(command(reply.tx)).await {
            Ok(()) => {
                #[cfg(feature = "lifecycle-trace")]
                label(alloc::format!("sent {}", reply.rx.as_raw_fd())).await;
                crate::task::receive(&reply.rx).await
            }
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub async fn stopped(&self) -> Result<bool> {
        #[cfg(target_os = "macos")]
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
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // Each stop owner serves its request as one counted request, so the
    // cancellation owners of served requests return their count on answer and
    // the resident close holds its own count from the HTTP owner onward.
    pub async fn request(&self) -> Result<bool> {
        #[cfg(target_os = "macos")]
        self.legacy
            .store(true, core::sync::atomic::Ordering::Release);
        crate::http::request(self.submit(|reply| Command::Request(Some(reply))))
            .await
    }

    pub async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await.map(|_| ())
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라."
    // The release owner names its successor before it requests the stop, so
    // a stop that reaches its deadline still starts that successor.
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) async fn succeed(
        &self,
        program: alloc::string::String,
    ) -> Result<()> {
        self.submit(|reply| Command::Succeed(program, reply))
            .await
            .map(|_| ())
    }

    #[cfg(any(windows, target_os = "linux"))]
    async fn successor(&self) -> Result<Option<alloc::string::String>> {
        self.submit(Command::Successor).await
    }

    // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
    // Every close stage of the resident reaches this owner as one queued
    // command without a reply, so the deadline names the stage that holds
    // the stop.
    #[cfg(any(all(feature = "host", unix), windows))]
    pub(crate) async fn reach(&self, stage: &'static str) {
        if let Some(commands) = self.commands {
            let _ = commands.send(Command::Reach(stage)).await;
        }
    }

    #[cfg(any(all(feature = "host", unix), windows))]
    async fn stage(&self) -> Result<&'static str> {
        self.submit(Command::Stage).await
    }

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
            released: core::cell::Cell::new(false),
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn legacy(
        &self,
    ) -> &alloc::sync::Arc<core::sync::atomic::AtomicBool> {
        &self.legacy
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn load(&self, order: core::sync::atomic::Ordering) -> bool {
        self.legacy.load(order)
    }

    #[cfg(target_os = "macos")]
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
#[cfg(any(all(feature = "host", unix), windows))]
pub(crate) struct Deadline {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // A nonempty message keeps completion pending until the owner sends it.
    finished: TypedTx<bool, RawFd>,
    completed: TypedRx<Result<()>>,
    work: LocalJoinHandle<Result<()>>,
}

#[cfg(any(all(feature = "host", unix), windows))]
impl Deadline {
    pub(crate) async fn open(
        signal: &Signal,
        diagnostics: crate::platform::Diagnostics,
        settings: &crate::Settings,
    ) -> Result<Self> {
        let signal = signal.clone();
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // The successor runs the subsystems and state of this resident.
        cfg_select! {
            windows => {
                let subsystems: alloc::vec::Vec<alloc::string::String> =
                    serde_json::from_value(serde_json::to_value(
                        &settings.subsystems,
                    )?)?;
                let start = (
                    settings.processes.clone(),
                    alloc::format!(
                        "{}={}",
                        crate::consts::ARGUMENT_SUBSYSTEMS,
                        subsystems.join(",")
                    ),
                    alloc::string::String::from(&**settings.state),
                );
            }
            all(target_os = "linux", feature = "lifecycle") => {
                let subsystems: alloc::vec::Vec<alloc::string::String> =
                    serde_json::from_value(serde_json::to_value(
                        &settings.subsystems,
                    )?)?;
                let start = (
                    settings.processes.clone(),
                    alloc::vec![
                        alloc::format!(
                            "{}={}",
                            crate::consts::ARGUMENT_SUBSYSTEMS,
                            subsystems.join(",")
                        ),
                        alloc::format!(
                            "{}={}",
                            crate::consts::ARGUMENT_CONFIG,
                            settings.config_path.to_string()
                        ),
                        alloc::format!(
                            "{}={}",
                            crate::consts::ARGUMENT_STATE,
                            &**settings.state
                        ),
                        alloc::string::String::from(
                            crate::consts::COMMAND_DAEMON,
                        ),
                    ],
                    alloc::string::String::from(&**settings.state),
                    settings.environment.notify_socket.clone(),
                );
            }
            _ => {
                let _ = settings;
            }
        }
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
                            crate::time::delay(core::time::Duration::from_secs(
                                crate::consts::STOP_SECONDS,
                            ))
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
                        let stage = signal
                            .stage()
                            .await
                            .unwrap_or(consts::STOP_START);
                        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                        // 기능으로 컨트롤러를 무중단 배포하라."
                        // The deadline line takes at most the successor
                        // window, so the process ends on every path.
                        let line = alloc::format!(
                            "Data Pond controller stop exceeded {} seconds after close stage {stage}",
                            crate::consts::STOP_SECONDS
                        );
                        let written = diagnostics
                            .write(crate::platform::DiagnosticLevel::Error, line)
                            .fuse();
                        let waited = crate::time::delay(
                            core::time::Duration::from_secs(
                                consts::SUCCESSOR_SECONDS,
                            ),
                        )
                        .fuse();
                        futures::pin_mut!(written, waited);
                        futures::select! {
                            _ = written => {}
                            _ = waited => {}
                        }
                        cfg_select! {
                            windows => {
                                // 교시: "자동 업데이트 기능 구현 후에는
                                // 자동 업데이트 기능으로 컨트롤러를 무중단
                                // 배포하라."
                                // A release stop that reaches its deadline
                                // starts the successor its release owner
                                // named, so the machine keeps its resident.
                                if let Ok(Some(program)) =
                                    signal.successor().await
                                {
                                    let (processes, subsystems, directory) =
                                        &start;
                                    let arguments = [
                                        subsystems.as_str(),
                                        crate::consts::COMMAND_DAEMON,
                                    ];
                                    let started = processes
                                        .spawn(
                                            &program, &arguments, directory,
                                            "", "",
                                        )
                                        .fuse();
                                    let waited = crate::time::delay(
                                        core::time::Duration::from_secs(
                                            consts::SUCCESSOR_SECONDS,
                                        ),
                                    )
                                    .fuse();
                                    futures::pin_mut!(started, waited);
                                    futures::select! {
                                        _ = started => {}
                                        _ = waited => {}
                                    }
                                }
                                // SAFETY: the requested stop releases every
                                // native owner with this process.
                                unsafe {
                                    windows_sys::Win32::System::Threading::ExitProcess(
                                        crate::consts::STOP_EXIT_CODE,
                                    )
                                }
                            }
                            target_os = "linux" => {
                                // 교시: "자동 업데이트 기능 구현 후에는
                                // 자동 업데이트 기능으로 컨트롤러를 무중단
                                // 배포하라."
                                // A release stop that reaches its deadline
                                // starts the successor its release owner
                                // named and hands the service over to it,
                                // so the machine keeps its resident on the
                                // new release. A stop that keeps the service
                                // ends with the failure status, so the
                                // service starts its resident again.
                                let code = match signal.successor().await {
                                    Ok(Some(program)) => cfg_select! {
                                        feature = "lifecycle" => {{
                                            let (
                                                processes,
                                                arguments,
                                                directory,
                                                socket,
                                            ) = &start;
                                            if crate::process::successor(
                                                &program,
                                            )
                                            .await
                                            .is_err()
                                            {
                                                let arguments = arguments
                                                    .iter()
                                                    .map(alloc::string::String::as_str)
                                                    .collect::<alloc::vec::Vec<_>>();
                                                let started = processes
                                                    .spawn(
                                                        &program,
                                                        &arguments,
                                                        directory,
                                                        "",
                                                        "",
                                                    )
                                                    .fuse();
                                                let waited = crate::time::delay(
                                                    core::time::Duration::from_secs(
                                                        consts::SUCCESSOR_SECONDS,
                                                    ),
                                                )
                                                .fuse();
                                                futures::pin_mut!(started, waited);
                                                futures::select! {
                                                    _ = started => {}
                                                    _ = waited => {}
                                                }
                                            }
                                            match socket {
                                                Some(socket)
                                                    if crate::process::follow(
                                                        socket, &program,
                                                    )
                                                    .await
                                                    .is_ok() =>
                                                {
                                                    crate::consts::STOP_EXIT_CODE
                                                }
                                                _ => {
                                                    crate::consts::RELEASE_STOP_EXIT_CODE
                                                }
                                            }
                                        }}
                                        _ => {{
                                            let _ = program;
                                            crate::consts::RELEASE_STOP_EXIT_CODE
                                        }}
                                    },
                                    _ => crate::consts::STOP_EXIT_CODE,
                                };
                                // SAFETY: the requested stop releases every
                                // native owner with this process.
                                unsafe { libc::_exit(code as libc::c_int) }
                            }
                            _ => {
                                // SAFETY: the requested stop releases every
                                // native owner with this process.
                                unsafe {
                                    libc::_exit(
                                        crate::consts::STOP_EXIT_CODE as libc::c_int,
                                    )
                                }
                            }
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

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
// 없으면 스케줄러가 CPU를 할당하지 않고"
// A Unix stop signal reaches this owner's queue, and the owner submits the
// stop request, so every stop watch of the resident completes at the signal.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) struct Interrupt {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // A nonempty message keeps completion pending until the owner sends it.
    finished: TypedTx<bool, RawFd>,
    completed: TypedRx<Result<()>>,
    work: LocalJoinHandle<Result<()>>,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl Interrupt {
    pub(crate) async fn open(signal: &Signal) -> Result<Self> {
        let signal = signal.clone();
        let completed = builtins::pipe::pipe2(consts::REPLIES).await?;
        let queue = builtins::pipe::pipe2::<bool>(consts::REPLIES).await?;
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // The stop signal, the stop watch and completion reach this owner.
        let (finished, work) =
            crate::task::owner(consts::REPLIES, move |done| async move {
                crate::platform::interrupts(queue.tx.as_raw_fd());
                let mut interrupt = alloc::vec::Vec::<u8>::new();
                let received = builtins::pipe::read(
                    queue.rx.as_raw_fd(),
                    &mut interrupt,
                    consts::INTERRUPT_BYTES,
                    false,
                )
                .fuse();
                futures::pin_mut!(received);
                let answer = async {
                    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이
                    // 아니라 wasm-direct-core task spawn + pipe2 로"
                    // The stop signal handler starts once this owner's queue
                    // is published, so every stop signal reaches this queue.
                    crate::platform::install_stop_handler(&signal)?;
                    let watch = signal.watch().await?;
                    let finished = done.rx.next().fuse();
                    futures::pin_mut!(finished);
                    let interrupted = {
                        let stopped = watch.wait().fuse();
                        futures::pin_mut!(stopped);
                        let interrupted = futures::select! {
                            result = received => result.is_ok(),
                            _ = stopped => false,
                            _ = finished => false,
                        };
                        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                        // 통해서만 가능하고, 예외는 없다."
                        // Settle the submitted stop wait before releasing its
                        // descriptor.
                        if !futures::future::FusedFuture::is_terminated(
                            &stopped,
                        ) && watch.release().await.is_ok()
                        {
                            let _ = stopped.await;
                        }
                        interrupted
                    };
                    let requested = if interrupted {
                        signal.request().await.map(|_| ())
                    } else {
                        Ok(())
                    };
                    let unwatched = watch.close().await;
                    let finished =
                        if futures::future::FusedFuture::is_terminated(
                            &finished,
                        ) {
                            Ok(())
                        } else {
                            finished.await.map(|_| ())
                        };
                    requested.and(unwatched).and(finished)
                }
                .await;
                crate::platform::interrupts(-1);
                let signals = queue.tx.close().await;
                // Settle the submitted interrupt read before releasing its
                // descriptor.
                if !futures::future::FusedFuture::is_terminated(&received) {
                    let _ = received.await;
                }
                let interrupts = queue.rx.close().await;
                let read = done.rx.close().await;
                let write = done.tx.close().await;
                let answer = answer.and(interrupts).and(signals);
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

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
#[cfg(feature = "lifecycle-trace")]
async fn label(stage: alloc::string::String) {
    let message = alloc::format!("shutdown owner: {stage}\n");
    let _ = builtins::pipe::write(
        message.as_bytes(),
        consts::STDERR,
        message.len() as u64,
        false,
    )
    .await;
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Each one-shot CQ completes on its own retirement task, so a submitter that
// reads its CQ late keeps this owner receiving its next SQ.
fn complete<T: Send + Unpin + 'static>(
    retiring: &mut crate::task::Retiring,
    reply: TypedTx<T>,
    value: T,
) {
    retiring.push(async move {
        let _ = reply.send(value).await;
        let _ = reply.close().await;
        Ok(())
    });
}

async fn run(commands: TypedPipe2<Command>) -> Result<()> {
    let mut stopped = false;
    let mut watchers = BTreeMap::<RawFd, TypedTx<bool>>::new();
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
    // 한다."
    // Each watcher receives its stop on its own completion task, so a watcher
    // that reads its CQ late keeps neither this owner nor any other watcher
    // waiting.
    let mut retiring = crate::task::Retiring::new();
    #[cfg(any(windows, target_os = "linux"))]
    let mut successor = None;
    #[cfg(any(all(feature = "host", unix), windows))]
    let mut stage = consts::STOP_START;
    #[cfg(feature = "lifecycle-trace")]
    label(alloc::format!(
        "queue rx {} tx {}",
        commands.rx.as_raw_fd(),
        commands.tx.as_raw_fd()
    ))
    .await;
    let result = async {
        loop {
            #[cfg(feature = "lifecycle-trace")]
            label(alloc::format!("next watchers {}", watchers.len())).await;
            retiring.reap().await;
            let command = commands.rx.next().await?;
            #[cfg(feature = "lifecycle-trace")]
            label(alloc::format!(
                "{} watchers {}",
                match &command {
                    Command::Read(_) => "read",
                    Command::Request(_) => "request",
                    #[cfg(any(windows, target_os = "linux"))]
                    Command::Succeed(..) => "succeed",
                    #[cfg(any(windows, target_os = "linux"))]
                    Command::Successor(_) => "successor",
                    #[cfg(any(all(feature = "host", unix), windows))]
                    Command::Reach(_) => "reach",
                    #[cfg(any(all(feature = "host", unix), windows))]
                    Command::Stage(_) => "stage",
                    Command::Watch(..) => "watch",
                    Command::Unwatch(..) => "unwatch",
                    Command::Close(_) => "close",
                },
                watchers.len()
            ))
            .await;
            match command {
                Command::Read(reply) => {
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // Each one-shot CQ completes on its own retirement task
                    // while the owner receives its next SQ.
                    complete(&mut retiring, reply, stopped);
                }
                Command::Request(reply) => {
                    let previous = core::mem::replace(&mut stopped, true);
                    for (_, watched) in core::mem::take(&mut watchers) {
                        retiring.complete(watched, true);
                    }
                    if let Some(reply) = reply {
                        complete(&mut retiring, reply, previous);
                    }
                }
                #[cfg(any(windows, target_os = "linux"))]
                Command::Succeed(program, reply) => {
                    successor = Some(program);
                    complete(&mut retiring, reply, true);
                }
                #[cfg(any(windows, target_os = "linux"))]
                Command::Successor(reply) => {
                    complete(&mut retiring, reply, successor.clone());
                }
                #[cfg(any(all(feature = "host", unix), windows))]
                Command::Reach(name) => {
                    stage = name;
                }
                #[cfg(any(all(feature = "host", unix), windows))]
                Command::Stage(reply) => {
                    complete(&mut retiring, reply, stage);
                }
                Command::Watch(key, watched, reply) => {
                    if stopped {
                        retiring.complete(watched, true);
                    } else {
                        watchers.insert(key, watched);
                    }
                    complete(&mut retiring, reply, true);
                }
                Command::Unwatch(key, reply) => {
                    if let Some(watched) = watchers.remove(&key) {
                        let _ = watched.close().await;
                    }
                    complete(&mut retiring, reply, true);
                }
                Command::Close(reply) => {
                    for (_, watched) in core::mem::take(&mut watchers) {
                        retiring.complete(watched, true);
                    }
                    let _ = reply.send(stopped).await;
                    let _ = reply.close().await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    #[cfg(feature = "lifecycle-trace")]
    label(alloc::format!(
        "exit {result:?} watchers {}",
        watchers.len()
    ))
    .await;
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(retired).and(read).and(write)
}
