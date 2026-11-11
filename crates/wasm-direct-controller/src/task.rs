//! Resident task completion is delivered through its eDMA receive queue.

use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::{
    cell::OnceCell,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
pub(crate) use wasm_direct_core::future::{LocalJoinHandle, spawn_local};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    futures::{Stream, future::FusedFuture},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
// eDMA wakes its owning core task. Poll every admitted completion on that
// wake so nested waker filtering cannot hide an owner's ready I/O.
pub(crate) struct Pending<F> {
    entries: Vec<Pin<Box<F>>>,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// A completion notification precedes its sender's final write completion.
// Retirement owns that join while the submission owner receives its next SQ.
pub(crate) struct Retiring {
    entries: Vec<LocalJoinHandle<Result<()>>>,
    answer: Result<()>,
}

impl Retiring {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            answer: Ok(()),
        }
    }

    pub(crate) fn push<F>(&mut self, future: F)
    where
        F: Future<Output = Result<()>> + 'static,
    {
        self.entries.push(spawn_local(future));
    }

    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다." State stays in its subsystem; its reply owns only CQ.
    pub(crate) fn complete<T: Send + Unpin + 'static>(
        &mut self,
        reply: TypedTx<T>,
        value: T,
    ) {
        self.push(async move {
            let sent = reply.send(value).await;
            let closed = reply.close().await;
            sent.and(closed)
        });
    }

    pub(crate) async fn reap(&mut self) {
        let mut index = 0;
        while index < self.entries.len() {
            if self.entries[index].is_terminated() {
                if let Err(error) = self.entries.swap_remove(index).await
                    && self.answer.is_ok()
                {
                    self.answer = Err(error);
                }
            } else {
                index += 1;
            }
        }
    }

    pub(crate) async fn close(mut self) -> Result<()> {
        for work in self.entries {
            self.answer = self.answer.and(work.busy_join().await);
        }
        self.answer
    }
}

impl<F> Pending<F> {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, future: F) {
        self.entries.push(Box::pin(future));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<F: Future> Stream for Pending<F> {
    type Item = F::Output;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let entries = &mut self.get_mut().entries;
        for index in 0..entries.len() {
            if let Poll::Ready(value) = entries[index].as_mut().poll(cx) {
                drop(entries.swap_remove(index));
                return Poll::Ready(Some(value));
            }
        }
        if entries.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// A one-shot CQ keeps its receiving endpoint alive until the sender has
// completed its write and closed the transmitting endpoint.
pub(crate) async fn receive<T: Send + Unpin>(reply: &TypedRx<T>) -> Result<T> {
    let value = reply.next().await?;
    let mut end = Vec::<u8>::new();
    builtins::pipe::read(
        reply.as_raw_fd(),
        &mut end,
        crate::consts::TASK_COMPLETION_END_BYTES,
        false,
    )
    .await?;
    Ok(value)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
// 없으면 스케줄러가 CPU를 할당하지 않고, 여러 작업이 동시에 닥쳐 바쁠 땐
// 스케줄러가 자동으로 busy-poll 을 하므로"
// A worker thread owner receives its next request. On the Darwin eDMA kind
// an idle queue sleeps its own worker thread one slice between receives, as
// the timer owner does, and a queued request answers at once.
pub(crate) async fn next<T: Send + Unpin>(requests: &TypedRx<T>) -> Result<T> {
    cfg_select! {
        target_os = "macos" => loop {
            match wasm_direct_core::futures::future::select(
                core::pin::pin!(requests.next()),
                core::pin::pin!(builtins::time::sleep(
                    core::time::Duration::from_millis(
                        crate::consts::TIMER_SLICE_MILLISECONDS,
                    ),
                )),
            )
            .await
            {
                wasm_direct_core::futures::future::Either::Left((
                    request,
                    _,
                )) => break request,
                wasm_direct_core::futures::future::Either::Right((
                    slept,
                    _,
                )) => slept?,
            }
        },
        _ => requests.next().await,
    }
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The subsystem creates, receives and closes its own submission queue. Its
// caller receives only a borrowed submission endpoint through an eDMA reply.
pub(crate) async fn owner<C, F, W>(
    capacity: i32,
    run: F,
) -> Result<(TypedTx<C, RawFd>, LocalJoinHandle<Result<()>>)>
where
    C: Send + Unpin + 'static,
    F: FnOnce(TypedPipe2<C>) -> W + 'static,
    W: Future<Output = Result<()>> + 'static,
{
    let started =
        builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    let work = spawn_local(async move {
        let commands = builtins::pipe::pipe2(capacity).await;
        let result = commands.as_ref().map(|queue| queue.tx.detach());
        let sent = started.tx.send(result.map_err(Clone::clone)).await;
        let closed = started.tx.close().await;
        match commands {
            Ok(commands) => {
                if let Err(error) = sent.and(closed) {
                    let _ = commands.rx.close().await;
                    let _ = commands.tx.close().await;
                    return Err(error);
                }
                run(commands).await
            }
            Err(error) => Err(error),
        }
    });
    let answer = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let commands = answer??;
    closed?;
    Ok((commands, work))
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The resident publishes its immutable state once. The owner waits for that
// publication through eDMA before receiving any subsystem requests.
pub(crate) struct Start<S> {
    state: Rc<OnceCell<S>>,
    ready: TypedTx<bool, RawFd>,
    work: LocalJoinHandle<Result<()>>,
}

impl<S> Start<S> {
    pub(crate) async fn start(
        self,
        state: S,
    ) -> Result<LocalJoinHandle<Result<()>>> {
        self.state
            .set(state)
            .map_err(|_| ErrorKind::AlreadyExists)?;
        self.ready.send(true).await?;
        Ok(self.work)
    }
}

pub(crate) async fn deferred<C, S, F, W>(
    capacity: i32,
    run: F,
) -> Result<(TypedTx<C, RawFd>, Start<S>)>
where
    C: Send + Unpin + 'static,
    S: Clone + 'static,
    F: FnOnce(S, TypedPipe2<C>) -> W + 'static,
    W: Future<Output = Result<()>> + 'static,
{
    let state = Rc::new(OnceCell::<S>::new());
    let published = state.clone();
    let started =
        builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    let (commands, work) = owner(capacity, move |commands| async move {
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        // The owner creates its publication wait as well as its request SQ.
        let ready =
            builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await;
        let endpoint = ready.as_ref().map(|queue| queue.tx.detach());
        let sent = started.tx.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.tx.close().await;
        let ready = match ready {
            Ok(ready) => ready,
            Err(error) => {
                let _ = commands.rx.close().await;
                let _ = commands.tx.close().await;
                return Err(error);
            }
        };
        if let Err(error) = sent.and(closed) {
            let _ = ready.rx.close().await;
            let _ = ready.tx.close().await;
            let _ = commands.rx.close().await;
            let _ = commands.tx.close().await;
            return Err(error);
        }
        let started = ready.rx.next().await;
        let read = ready.rx.close().await;
        let write = ready.tx.close().await;
        if let Err(error) = started.map(|_| ()).and(read).and(write) {
            let _ = commands.rx.close().await;
            let _ = commands.tx.close().await;
            return Err(error);
        }
        let state = published.get().ok_or(ErrorKind::NotConnected)?.clone();
        run(state, commands).await
    })
    .await?;
    let ready = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let ready = ready??;
    closed?;
    Ok((commands, Start { state, ready, work }))
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// A delayed subsystem initialization names the actual pending future in the
// resident's existing diagnostic owner while retaining that initialization.
pub(crate) async fn initialize<F, T>(
    diagnostics: Option<&crate::platform::Diagnostics>,
    future: F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let operation = core::any::type_name::<F>();
    let result = observe(diagnostics, operation, future).await;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    // Initialization errors return before the service's normal error owner.
    // Retain their actual cause in the same bounded resident log.
    if let Err(error) = &result {
        if let Some(diagnostics) = diagnostics {
            let _ = diagnostics
                .write(
                    crate::platform::DiagnosticLevel::Error,
                    format_args!(
                        "controller initialization {operation}: {error}"
                    ),
                )
                .await;
        }
    }
    result
}

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
// A delayed owner keeps its admitted request and eDMA storage while the
// resident records the operation awaiting its completion.
pub(crate) async fn observe<F, T>(
    diagnostics: Option<&crate::platform::Diagnostics>,
    operation: &str,
    future: F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다."
    // Linux retires an operation only after its submitted I/O completes.
    // Diagnostics retain the returned error without a competing timer SQE.
    cfg_select! {
        windows => {
            use core::{pin::pin, time::Duration};
            use wasm_direct_core::futures::future::{Either, select};

            let future = pin!(future);
            let deadline = pin!(crate::time::delay(Duration::from_secs(
                crate::consts::REQUEST_WAIT_SECONDS,
            )));
            match select(future, deadline).await {
                Either::Left((result, _)) => result,
                Either::Right((_, future)) => {
                    if let Some(diagnostics) = diagnostics {
                        let _ = diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!(
                                    "controller response awaiting {operation}"
                                ),
                            )
                            .await;
                    }
                    future.await
                }
            }
        }
        _ => {
            let result = future.await;
            if let Err(error) = &result
                && let Some(diagnostics) = diagnostics
            {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!("controller operation {operation}: {error}"),
                    )
                    .await;
            }
            result
        }
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Await the completion pipe before joining the finished task. Polling a live
// LocalJoinHandle continuously keeps its caller runnable while the task waits.
pub(crate) async fn run<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + 'static,
    T: Send + Unpin + 'static,
{
    let completion =
        builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    let work = spawn_local(async move {
        let result = future.await;
        let sent = completion.tx.send(result).await;
        let closed = completion.tx.close().await;
        sent.and(closed)
    });
    let result = crate::task::receive(&completion.rx).await;
    let closed = completion.rx.close().await;
    // The receive can finish before the child's final send completion.
    // Its task remains scheduled through that completion and final return.
    let joined = work.busy_join().await;
    let value = result??;
    closed?;
    joined?;
    Ok(value)
}
