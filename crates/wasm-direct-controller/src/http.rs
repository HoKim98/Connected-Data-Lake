//! One eDMA task owns listeners, accepted sockets and their handler joins.

mod consts;

use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, collections::BTreeMap};
use core::{
    future::{Future, pending},
    pin::Pin,
    task::{Context, Poll},
};
use wasm_direct_core::{
    builtins,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::DynFuture,
    futures::{self, FutureExt},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_http::{HttpServer, StaticHttpRouter};

use self::consts::{COMMANDS, REPLIES};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) struct Connections {
    commands: TypedTx<Command, RawFd>,
    ended: TypedRx<Result<()>>,
    finished: TypedRx<Result<()>>,
}

enum Command {
    Seal(TypedTx<Result<()>>),
    Completed(RawFd),
    Close,
}

enum Event {
    Command(Result<Command>),
    Accepted(Result<Option<OwnedFd>>),
}

type Worker = LocalJoinHandle<(OwnedFd, Result<()>)>;

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The HTTP pool retains its handler slot. Release the completed request's
// owner and submitted-operation storage before that slot returns to the pool.
pub(crate) struct Request<F> {
    work: Option<Pin<Box<F>>>,
}

pub(crate) fn request<F: Future>(work: F) -> Request<F> {
    Request {
        work: Some(Box::pin(work)),
    }
}

impl<F: Future> Future for Request<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let result = this.work.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            this.work.take();
        }
        result
    }
}

impl Connections {
    pub(crate) async fn open<F>(
        server: F,
        once: bool,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)>
    where
        F: Future<Output = Result<HttpServer<StaticHttpRouter>>> + 'static,
    {
        let ended = builtins::pipe::pipe2(REPLIES).await?;
        let finished = builtins::pipe::pipe2(REPLIES).await?;
        let started = builtins::pipe::pipe2(REPLIES).await?;
        // 교시: "비동기 엔진, 문법 체계, 정렬 체계, 코딩 체계는
        // wasm-direct-core 의 eDMA 체계를 따르라."
        // Accept submission and completion belong to this same core task.
        // Constructing the server here keeps its multishot CQ with its owner.
        let work = spawn_local(async move {
            // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // This task retains both SQ endpoints from creation to close.
            let commands = match builtins::pipe::pipe2(COMMANDS).await {
                Ok(commands) => commands,
                Err(error) => {
                    complete(started.tx, Err(error)).await;
                    return Ok(());
                }
            };
            let server = match server.await {
                Ok(server) => server,
                Err(error) => {
                    let read = commands.rx.close().await;
                    let write = commands.tx.close().await;
                    complete(started.tx, Err(error)).await;
                    return read.and(write);
                }
            };
            complete(started.tx, Ok(commands.tx.detach())).await;
            run(server, once, commands, ended.tx, finished.tx).await
        });
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let commands = answer??;
        closed?;
        Ok((
            Self {
                commands,
                ended: ended.rx,
                finished: finished.rx,
            },
            work,
        ))
    }

    pub(crate) async fn next(&self) -> Result<()> {
        crate::task::receive(&self.ended).await?
    }

    pub(crate) async fn seal(&self) -> Result<()> {
        let response = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match self.commands.send(Command::Seal(response.tx)).await
        {
            Ok(()) => crate::task::receive(&response.rx).await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        answer??;
        closed
    }

    // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
    // 연결되어있어야 한다."
    pub(crate) async fn close(self) -> Result<()> {
        let sent = self.commands.send(Command::Close).await;
        let answer = crate::task::receive(&self.finished).await;
        let ended = self.ended.close().await;
        let finished = self.finished.close().await;
        sent.and(answer?).and(ended).and(finished)
    }
}

async fn complete<T: Send + Unpin>(
    reply: TypedTx<Result<T>>,
    value: Result<T>,
) {
    let _ = reply.send(value).await;
    let _ = reply.close().await;
}

async fn run(
    server: HttpServer<StaticHttpRouter>,
    once: bool,
    commands: TypedPipe2<Command>,
    ended: TypedTx<Result<()>>,
    finished: TypedTx<Result<()>>,
) -> Result<()> {
    let mut server = Some(server);
    let mut ended = Some(ended);
    let mut workers = BTreeMap::<RawFd, Worker>::new();
    let mut retiring = crate::task::Retiring::new();
    let mut answer = Ok(());
    let completions = commands.tx.detach();
    {
        let command = commands.rx.next().fuse();
        futures::pin_mut!(command);
        loop {
            retiring.reap().await;
            let event = {
                let accepted = async {
                    match server.as_mut() {
                        Some(server) => server.accept().await,
                        None => pending().await,
                    }
                }
                .fuse();
                futures::pin_mut!(accepted);
                futures::select! {
                    value = command => Event::Command(value),
                    value = accepted => Event::Accepted(value),
                }
            };
            match event {
                Event::Command(Ok(Command::Seal(reply))) => {
                    let closed = match server.take() {
                        Some(server) => server.close().await,
                        None => Ok(()),
                    };
                    if let Some(ended) = ended.take() {
                        complete(ended, Ok(())).await;
                    }
                    complete(reply, closed).await;
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Ok(Command::Close)) => break,
                Event::Command(Ok(Command::Completed(fd))) => {
                    if let Some(work) = workers.remove(&fd) {
                        // 교시: "작업을 비동기 제출+대기하는 식으로 작업
                        // 큐를 구성해 처리해야 한다."
                        // Keep accept and SQ reception independent of the
                        // finished handler's final CQ and socket close.
                        retiring.push(async move {
                            let (socket, completed) = work.busy_join().await;
                            completed.and(socket.close().await)
                        });
                    }
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Err(error)) => {
                    answer = Err(error);
                    break;
                }
                Event::Accepted(Ok(Some(socket))) => {
                    let server = server.as_ref().unwrap();
                    let fd = socket.as_raw_fd();
                    let response: DynFuture<'static, ()> = if once {
                        Box::pin(server.handle_raw_once(fd))
                    } else {
                        Box::pin(server.handle_raw_many(fd))
                    };
                    // 교시: "wasm-direct-core task spawn + pipe2 로"
                    // The core task owns every submitted request operation.
                    // Completion enters this owner's SQ without a separate
                    // future collection between eDMA and the task scheduler.
                    let work = spawn_local(async move {
                        response.await;
                        let completed =
                            completions.send(Command::Completed(fd)).await;
                        (socket, completed)
                    });
                    workers.insert(fd, work);
                }
                Event::Accepted(result) => {
                    if let Some(server) = server.take() {
                        let closed = server.close().await;
                        if let Some(ended) = ended.take() {
                            complete(ended, result.map(|_| ()).and(closed))
                                .await;
                        }
                    }
                }
            }
        }
    }
    if let Some(server) = server {
        answer = answer.and(server.close().await);
    }
    if let Some(ended) = ended {
        complete(ended, Ok(())).await;
    }
    // The worker retains the descriptor until the owner receives its join.
    // A completed handler therefore cannot leave a reused raw descriptor here.
    for fd in workers.keys() {
        shutdown(*fd);
    }
    while !workers.is_empty() {
        match commands.rx.next().await {
            Ok(Command::Completed(fd)) => {
                if let Some(work) = workers.remove(&fd) {
                    retiring.push(async move {
                        let (socket, completed) = work.busy_join().await;
                        completed.and(socket.close().await)
                    });
                }
            }
            Ok(Command::Seal(reply)) => complete(reply, Ok(())).await,
            Ok(Command::Close) => (),
            Err(error) => {
                answer = answer.and(Err(error));
                break;
            }
        }
    }
    for work in workers.into_values() {
        let (socket, completed) = work.busy_join().await;
        answer = answer.and(completed).and(socket.close().await);
    }
    answer = answer.and(retiring.close().await);
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let answer = answer.and(read).and(write);
    complete(finished, answer).await;
    Ok(())
}

// 교시: "비동기 엔진, 문법 체계, 정렬 체계, 코딩 체계는 wasm-direct-core 의
// eDMA 체계를 따르라."
pub(crate) fn shutdown(fd: RawFd) {
    cfg_select! {
        unix => {
            // SAFETY: the caller retains this accepted socket through its
            // handler.
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
        windows => {
            // SAFETY: the caller retains this accepted socket through its
            // handler.
            unsafe {
                windows_sys::Win32::Networking::WinSock::shutdown(
                    fd as usize,
                    windows_sys::Win32::Networking::WinSock::SD_BOTH,
                );
                // 교시: "모든 기능이 바로 수행되고"
                // The owner retains the socket and receive storage until the
                // submitted receive consumes its IOCP cancellation and joins.
                windows_sys::Win32::System::IO::CancelIoEx(
                    fd as usize as _,
                    core::ptr::null(),
                );
            }
        }
    }
}
