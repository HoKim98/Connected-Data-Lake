//! One eDMA task owns listeners, accepted sockets and their handler joins.

mod consts;

use crate::task::{LocalJoinHandle, spawn_local};
use alloc::{boxed::Box, collections::BTreeMap};
use core::{
    cell::Cell,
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

// 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을
// 하므로"
// The route handlers of the resident count the requests they serve; an idle
// keep-alive connection holds no request.
#[cfg(target_os = "macos")]
static SERVING: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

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
    Turns(Result<()>),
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
    #[cfg(target_os = "macos")]
    SERVING.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Request {
        work: Some(Box::pin(work)),
    }
}

// 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을
// 하므로"
// A requested stop serves the close of the resident, so every turn from the
// request onward runs at once.
pub(crate) fn closing() {
    #[cfg(target_os = "macos")]
    SERVING.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

impl<F> Request<F> {
    fn retire(&mut self) {
        cfg_select! {
            target_os = "macos" => {
                if self.work.take().is_some() {
                    SERVING.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                }
            }
            _ => {
                self.work.take();
            }
        }
    }
}

impl<F> Drop for Request<F> {
    fn drop(&mut self) {
        self.retire();
    }
}

impl<F: Future> Future for Request<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let result = this.work.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            this.retire();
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

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
// 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에 닥쳐 바쁠 땐
// 스케줄러가 자동으로 busy-poll 을 하므로"
// The local owner (many requests per connection) holds the resident turns;
// the peer routes count their requests into the same total.
async fn turns(once: bool, connections: &Cell<usize>) -> Result<()> {
    if once {
        return pending().await;
    }
    cfg_select! {
        target_os = "macos" => {
            // 교시: "모두 즉각 반응하고"
            // The local owner keeps the count of its open connections in its
            // own state; a console keep-alive connection keeps the quiet
            // slice at its first step, so its next request meets the
            // resident within one slice.
            // 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할
            // 권한이 없다."
            // While the routes serve no request, the local owner awaits one
            // slice per resident turn through the timer owner, one step
            // longer per quiet turn up to the last step, so the resident
            // thread keeps serving every other owner and every arriving
            // request during the slice; a served request keeps every turn at
            // once. The owner then yields one turn, so the resident polls its
            // other owners between two slices.
            let mut quiet = 0;
            loop {
                if SERVING.load(core::sync::atomic::Ordering::Relaxed) == 0 {
                    let steps = if connections.get() == 0 {
                        self::consts::SLICE_STEPS
                    } else {
                        self::consts::OPEN_STEPS
                    };
                    quiet = steps.min(quiet + 1);
                    crate::time::delay(core::time::Duration::from_millis(
                        self::consts::SLICE_MILLISECONDS * quiet,
                    ))
                    .await?;
                } else {
                    quiet = 0;
                }
                let mut turn = true;
                core::future::poll_fn(|context| {
                    if core::mem::take(&mut turn) {
                        context.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
            }
        }
        _ => {
            let _ = connections;
            pending().await
        }
    }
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
    let connections = Cell::new(0);
    let mut answer = Ok(());
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
    // 식으로 작업 큐를 구성해 처리해야 한다."
    // The owner's queue lives until Close arrives, so a seal after an ended
    // server meets this owner and receives its answer at once.
    let mut open = true;
    let completions = commands.tx.detach();
    {
        let command = commands.rx.next().fuse();
        let turns = turns(once, &connections).fuse();
        futures::pin_mut!(command, turns);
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
                    value = turns => Event::Turns(value),
                }
            };
            match event {
                Event::Command(Ok(Command::Seal(reply))) => {
                    // 교시: "여러 작업이 동시에 닥쳐 바쁠 땐 스케줄러가
                    // 자동으로 busy-poll 을 하므로"
                    // The sealed owner serves the close of the resident, so
                    // every later turn runs at once.
                    #[cfg(target_os = "macos")]
                    SERVING.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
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
                Event::Command(Ok(Command::Close)) => {
                    open = false;
                    break;
                }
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
                    #[cfg(target_os = "macos")]
                    connections.set(workers.len());
                    command.set(commands.rx.next().fuse());
                }
                Event::Command(Err(error)) => {
                    answer = Err(error);
                    open = false;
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
                    #[cfg(target_os = "macos")]
                    connections.set(workers.len());
                }
                Event::Turns(result) => {
                    answer = result;
                    break;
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
    while open || !workers.is_empty() {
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
            Ok(Command::Close) => open = false,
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
