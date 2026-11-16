//! Native queue tasks own their sockets and exchange owned pipe messages.
mod consts;

#[cfg(unix)]
use crate::Client;
use crate::{
    Completion, Parameters,
    consts::{
        HANDOFF_ACK, HANDOFF_FIELD, HANDOFF_READY, HANDOFF_REQUEST, QUEUE_CLOSE,
    },
    wire,
};
use alloc::{boxed::Box, string::String, vec::Vec};
use consts::*;
use core::{future::Future, pin::Pin, time::Duration};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{Error, ErrorKind, bail},
    fd::RawFd,
    futures::FutureExt,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};
use wasm_direct_tls::websocket::{Client as Socket, Message, Receiver};

#[cfg(unix)]
pub mod local;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Connection {
    pub url: String,
    pub authentication: Value,
    pub parameters: Parameters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<crate::nvme::Namespace>,
    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
    // A local console client names the console origin the controller admits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl Connection {
    pub fn validate(&self) -> Result<()> {
        self.parameters.validate()?;
        if let Some(namespace) = &self.namespace {
            namespace.validate()?;
        }
        if self.url.len() > MAX_URL
            || !self.authentication.is_object()
            || serde_json::to_vec(&self.authentication)?.len()
                > MAX_AUTHENTICATION
        {
            bail!(InvalidInput, "invalid native filesystem connection");
        }
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        if self.namespace.is_some() {
            crate::nvme::PROTOCOL
        } else {
            wire::PROTOCOL
        }
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// A queue publishes its handoff pause and the owner that serves its next
// connection. The mounted volume follows that owner's process lifetime.
#[derive(Clone, Copy)]
pub enum Lifetime {
    Paused,
    Resumed(Option<u32>),
}

struct Start {
    index: usize,
    connection: Connection,
    ready: TypedTx<(usize, Result<TypedTx<Option<Request>, RawFd>>), RawFd>,
    finished: TypedTx<Result<()>, RawFd>,
    lifetime: Option<TypedTx<Lifetime, RawFd>>,
}

struct Request {
    metadata: Value,
    entry: Option<wire::Submission>,
    data: Vec<u8>,
    completion: TypedTx<Result<Completion>>,
}

struct Route {
    ready: TypedTx<Result<TypedTx<Option<Request>, RawFd>>>,
    senders: Vec<TypedTx<Option<Request>, RawFd>>,
    finished: TypedTx<Result<()>>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// Handles carry only pipe descriptors. Socket state and queue selection
// belong to their respective tasks.
pub struct Remote {
    sender: TypedTx<Option<Request>, RawFd>,
}

impl Clone for Remote {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.detach(),
        }
    }
}

impl Remote {
    pub async fn execute(
        &self,
        metadata: &Value,
        data: &[u8],
    ) -> Result<Completion> {
        if !metadata.is_object()
            || data.len() > wire::MAX_DATA
            || serde_json::to_vec(metadata)?.len() > wire::MAX_METADATA
        {
            bail!(InvalidInput, "invalid native filesystem command");
        }
        self.submit(metadata, None, data).await
    }

    pub async fn nvme(
        &self,
        entry: wire::Submission,
        data: &[u8],
    ) -> Result<Completion> {
        self.submit(&Value::Null, Some(entry), data).await
    }

    async fn submit(
        &self,
        metadata: &Value,
        entry: Option<wire::Submission>,
        data: &[u8],
    ) -> Result<Completion> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let submitted = self
            .sender
            .send(Some(Request {
                metadata: metadata.clone(),
                entry,
                data: data.to_vec(),
                completion: reply.tx,
            }))
            .await;
        let result = match submitted {
            Ok(()) => reply.rx.next().await?,
            Err(error) => Err(error),
        };
        reply.rx.close().await?;
        result
    }
}

/// Owns the queue workers and submitting task for one native mount.
/// Close after the dispatcher has joined every callback.
pub struct Session {
    workers: ThreadPool<Start>,
    router: ThreadPool<Route>,
    requests: TypedTx<Option<Request>, RawFd>,
    finished: TypedRx<Result<()>>,
    completed: TypedPipe2<Result<()>>,
    count: usize,
}

impl Session {
    pub async fn open(
        runtime: RuntimeBuilder,
        connections: Vec<Connection>,
    ) -> Result<Self> {
        Self::owned(runtime, connections, None).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // A mounted volume's owner receives each queue's handoff pause and the
    // owner that serves its next connection.
    pub async fn owned(
        runtime: RuntimeBuilder,
        connections: Vec<Connection>,
        lifetime: Option<TypedTx<Lifetime, RawFd>>,
    ) -> Result<Self> {
        if connections.is_empty() || connections.len() > MAX_QUEUES {
            bail!(InvalidInput, "invalid native filesystem queue count");
        }
        for connection in &connections {
            connection.validate()?;
        }
        let count = connections.len();
        let ready = builtins::pipe::pipe2(count as i32).await?;
        let completed = builtins::pipe::pipe2(count as i32).await?;
        let workers = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: count,
            rt: runtime.clone(),
        }
        .build(worker)
        .await?;
        for (index, connection) in connections.into_iter().enumerate() {
            workers
                .send(Start {
                    index,
                    connection,
                    ready: ready.tx.detach(),
                    finished: completed.tx.detach(),
                    lifetime,
                })
                .await?;
        }
        let mut opened = Vec::new();
        let mut error = None;
        for _ in 0..count {
            let (index, result) = ready.rx.next().await?;
            match result {
                Ok(sender) => opened.push((index, sender)),
                Err(failure) => error = Some(failure),
            }
        }
        ready.rx.close().await?;
        ready.tx.close().await?;
        if let Some(error) = error {
            for (_, sender) in opened {
                let _ = sender.send(None).await;
            }
            for _ in 0..count {
                let _ = completed.rx.next().await;
            }
            let _ = completed.rx.close().await;
            let _ = completed.tx.close().await;
            drop(workers);
            return Err(error);
        }
        opened.sort_by_key(|(index, _)| *index);
        let senders = opened
            .into_iter()
            .map(|(_, sender)| sender)
            .collect::<Vec<_>>();
        let ready = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let finished = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let router = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: ROUTER_THREADS,
            rt: runtime,
        }
        .build(route_worker)
        .await?;
        router
            .send(Route {
                ready: ready.tx,
                senders,
                finished: finished.tx,
            })
            .await?;
        let requests = ready.rx.next().await;
        let closed = ready.rx.close().await;
        let requests = requests??;
        closed?;
        Ok(Self {
            workers,
            router,
            requests,
            finished: finished.rx,
            completed,
            count,
        })
    }

    pub fn remote(&self) -> Remote {
        Remote {
            sender: self.requests.detach(),
        }
    }

    pub async fn close(self) -> Result<()> {
        let Self {
            workers,
            router,
            requests,
            finished,
            completed,
            count,
        } = self;
        let stopped = requests.send(None).await;
        let result = finished.next().await?;
        // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
        // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
        // Each socket owner finishes its close before its runtime is released.
        let mut queues = Ok(());
        for _ in 0..count {
            queues = queues.and(completed.rx.next().await?);
        }
        let read = completed.rx.close().await;
        let write = completed.tx.close().await;
        drop(router);
        drop(workers);
        finished.close().await?;
        stopped.and(result).and(queues).and(read).and(write)
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
// Native dispatcher startup and shutdown may synchronously wait for file
// callbacks. The routing task keeps its own core runtime during those calls.
async fn route_worker(args: ThreadArgs<Route>) -> Result<()> {
    let Route {
        ready,
        senders,
        finished,
    } = args.signal.next().await?;
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // This worker creates, receives and closes its own routing queue.
    let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await;
    let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
    let sent = ready.send(endpoint.map_err(Clone::clone)).await;
    let closed = ready.close().await;
    let result = match requests {
        Ok(requests) if sent.and(closed).is_ok() => {
            route(requests, senders).await
        }
        Ok(requests) => {
            for sender in senders {
                let _ = sender.send(None).await;
            }
            let _ = requests.rx.close().await;
            let _ = requests.tx.close().await;
            Err(ErrorKind::BrokenPipe.into())
        }
        Err(error) => {
            for sender in senders {
                let _ = sender.send(None).await;
            }
            Err(error)
        }
    };
    let sent = finished.send(result).await;
    let closed = finished.close().await;
    let signal = args.signal.close().await;
    sent.and(closed).and(signal)
}

async fn route(
    requests: TypedPipe2<Option<Request>>,
    senders: Vec<TypedTx<Option<Request>, RawFd>>,
) -> Result<()> {
    let mut index = 0;
    let result = async {
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        while let Some(request) = requests.rx.next().await? {
            senders[index].send(Some(request)).await?;
            index = (index + 1) % senders.len();
        }
        Ok::<(), Error>(())
    }
    .await;
    for sender in senders {
        let _ = sender.send(None).await;
    }
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    result.and(read).and(write)
}

// 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
async fn sleep(duration: Duration) -> Result<()> {
    cfg_select! {
        target_os = "macos" => timer::wait(duration).await,
        _ => builtins::time::sleep(duration).await,
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
// The Darwin eDMA kind sleeps on its calling thread, so the deadlines of the
// crate belong to one timer owner on a core worker thread. A caller submits
// its wait to the owner queue and receives the answer through an eDMA reply
// while its own thread keeps serving the other works.
#[cfg(target_os = "macos")]
mod timer {
    use super::consts::{
        TIMER_QUEUE_EMPTY, TIMER_QUEUE_OPENING, TIMER_REPLIES,
        TIMER_REPLY_END_BYTES, TIMER_REQUESTS, TIMER_SLICE_MILLISECONDS,
        TIMER_THREADS,
    };
    use alloc::vec::Vec;
    use core::{
        future::poll_fn,
        pin::pin,
        sync::atomic::{AtomicI32, Ordering},
        task::Poll,
        time::Duration,
    };
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        fd::{AsRawFd, FromRawFd, RawFd},
        futures::future::{Either, select},
        pipe::{TypedRx, TypedTx},
        result::Result,
        thread::pool::{PoolBuilder, ThreadArgs},
    };

    // The owner publishes its submission descriptor once for the process.
    static QUEUE: AtomicI32 = AtomicI32::new(TIMER_QUEUE_EMPTY);

    struct Start(TypedTx<Result<TypedTx<Wait, RawFd>>>);

    struct Wait {
        duration: Duration,
        reply: TypedTx<Result<()>>,
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The submission retains the owner opening and its reply through
    // completion when a request finishes first. Core wakes the parent after
    // its child retires. The caller holds only the join, so dropping a
    // deadline cannot cancel the opening or release its reply descriptor.
    pub(super) async fn wait(duration: Duration) -> Result<()> {
        let mut work = wasm_direct_core::future::spawn_local(submit(duration));
        poll_fn(move |context| {
            if wasm_direct_core::futures::future::FusedFuture::is_terminated(
                &work,
            ) {
                Future::poll(core::pin::Pin::new(&mut work), context)
            } else {
                Poll::Pending
            }
        })
        .await
    }

    async fn submit(duration: Duration) -> Result<()> {
        let queue = queue().await?;
        let reply = builtins::pipe::pipe2(TIMER_REPLIES).await?;
        let answer = match queue
            .send(Wait {
                duration,
                reply: reply.tx,
            })
            .await
        {
            Ok(()) => receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }

    async fn queue() -> Result<TypedTx<Wait, RawFd>> {
        loop {
            match QUEUE.compare_exchange(
                TIMER_QUEUE_EMPTY,
                TIMER_QUEUE_OPENING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let opened = open().await;
                    QUEUE.store(
                        opened
                            .as_ref()
                            .map_or(TIMER_QUEUE_EMPTY, AsRawFd::as_raw_fd),
                        Ordering::Release,
                    );
                    return opened;
                }
                Err(TIMER_QUEUE_OPENING) => {
                    // The first caller opens the owner, and the others take
                    // one cooperative turn per poll until it publishes.
                    let mut turn = true;
                    poll_fn(|context| {
                        if core::mem::take(&mut turn) {
                            context.waker().wake_by_ref();
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    })
                    .await;
                }
                // SAFETY: the timer owner keeps its submission descriptor
                // open for the lifetime of the process.
                Err(queue) => return unsafe { TypedTx::from_raw_fd(queue) },
            }
        }
    }

    async fn open() -> Result<TypedTx<Wait, RawFd>> {
        let started = builtins::pipe::pipe2(TIMER_REPLIES).await?;
        // The owner serves every deadline of the process, so its worker
        // thread stays attached until the process ends.
        let worker = core::mem::ManuallyDrop::new(
            PoolBuilder {
                cpu_affinity: false,
                max_local_threads: TIMER_THREADS,
                rt: RuntimeBuilder::try_default()?,
            }
            .build(run)
            .await?,
        );
        worker.send(Start(started.tx)).await?;
        let answer = receive(&started.rx).await;
        let closed = started.rx.close().await;
        let queue = answer??;
        closed?;
        Ok(queue)
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
    // 없으면 스케줄러가 CPU를 할당하지 않고"
    // Between the eDMA receives of new waits the owner sleeps on its own
    // thread until the earliest deadline, one slice at most, and answers each
    // passed deadline through its reply.
    async fn run(args: ThreadArgs<Start>) -> Result<()> {
        let Start(started) = args.signal.next().await?;
        let requests = builtins::pipe::pipe2(TIMER_REQUESTS).await;
        let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let requests = requests?;
        sent.and(closed)?;
        let mut waits = Vec::<(i128, TypedTx<Result<()>>)>::new();
        loop {
            let now = clock().await?;
            let mut index = 0;
            while let Some(&(deadline, _)) = waits.get(index) {
                if deadline <= now {
                    let (_, reply) = waits.swap_remove(index);
                    // A caller that dropped its deadline closed its end.
                    let _ = reply.send(Ok(())).await;
                    let _ = reply.close().await;
                } else {
                    index += 1;
                }
            }
            let slice = waits.iter().fold(
                Duration::from_millis(TIMER_SLICE_MILLISECONDS),
                |slice, &(deadline, _)| {
                    slice.min(Duration::from_nanos(
                        u64::try_from(deadline.saturating_sub(now))
                            .unwrap_or(u64::MAX),
                    ))
                },
            );
            match select(
                pin!(requests.rx.next()),
                pin!(builtins::time::sleep(slice)),
            )
            .await
            {
                Either::Left((wait, _)) => {
                    let Wait { duration, reply } = wait?;
                    let deadline = clock().await?.saturating_add(
                        i128::try_from(duration.as_nanos())
                            .unwrap_or(i128::MAX),
                    );
                    waits.push((deadline, reply));
                }
                Either::Right((slept, _)) => slept?,
            }
        }
    }

    async fn receive<T: Send + Unpin>(reply: &TypedRx<T>) -> Result<T> {
        let value = reply.next().await?;
        let mut end = Vec::<u8>::new();
        builtins::pipe::read(
            reply.as_raw_fd(),
            &mut end,
            TIMER_REPLY_END_BYTES,
            false,
        )
        .await?;
        Ok(value)
    }

    async fn clock() -> Result<i128> {
        Ok(builtins::clock::wall_clock_now().await?.as_nanosecond())
    }
}

// 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
// One deadline spans every phase of a queue connection. A phase that meets
// it interrupts its socket and retires the admitted receive, so the queue
// worker ends with zero operations in flight and its pool joins at once.
struct Deadline {
    at: u64,
}

impl wasm_direct_tls::Halt for Deadline {
    fn halted(&self) -> bool {
        false
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let remaining = self.at.saturating_sub(now_ms().await);
            let _ = sleep(Duration::from_millis(remaining)).await;
        })
    }
}

async fn now_ms() -> u64 {
    builtins::clock::wall_clock_now()
        .await
        .map(|now| u64::try_from(now.as_millisecond()).unwrap_or(0))
        .unwrap_or(0)
}

async fn connect(connection: &Connection) -> Result<(Socket, Option<u32>)> {
    let deadline = Deadline {
        at: now_ms().await.saturating_add(CONNECT_MILLIS),
    };
    let origin = connection.origin.as_deref().map(|origin| [(ORIGIN, origin)]);
    let mut socket = Socket::connect_with_headers_halting(
        &connection.url,
        None,
        origin.as_ref().map_or(&[][..], |headers| &headers[..]),
        &deadline,
    )
    .await?
    .ok_or(ErrorKind::TimedOut)?;
    let result = async {
        let (_, sender) = socket.split();
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
        let mut authentication = connection.authentication.clone();
        authentication[HANDOFF_FIELD] = Value::Bool(true);
        sender
            .send(true, &serde_json::to_vec(&authentication)?)
            .await?;
        let message = socket
            .recv_limit_halting(MAX_AUTHENTICATION, &deadline)
            .await?
            .ok_or(ErrorKind::TimedOut)?
            .ok_or(ErrorKind::UnexpectedEof)?;
        let reply: Value = serde_json::from_slice(&message.bytes)?;
        if !message.text
            || reply["type"] != "connected"
            || reply["queue"].as_u64()
                != Some(u64::from(connection.parameters.id))
            || reply["protocol"] != connection.protocol()
        {
            bail!(PermissionDenied, "filesystem queue was not authenticated");
        }
        // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
        // 제거되도록 하라."
        // The serving resident names itself when it owns this mount.
        Ok(reply["owner"]
            .as_u64()
            .and_then(|id| u32::try_from(id).ok()))
    }
    .await;
    match result {
        Ok(owner) => Ok((socket, owner)),
        Err(error) => {
            socket.close().await?;
            Err(error)
        }
    }
}

struct Queue {
    connection: Connection,
    next: u16,
    head: u16,
    phase: bool,
}

impl Queue {
    fn submission(&mut self, request: &Request) -> Result<(u16, Vec<u8>)> {
        let cid = self.next;
        let bytes = match (&self.connection.namespace, request.entry) {
            (Some(namespace), Some(entry)) => {
                let length = namespace.transfer(&entry)?;
                let write = entry.opcode == crate::nvme::WRITE;
                if request.data.len() != if write { length } else { 0 } {
                    bail!(
                        InvalidInput,
                        "NVMe payload differs from its block count"
                    );
                }
                wire::Command::encode_nvme(cid, entry, &request.data)
            }
            (None, None) => {
                wire::Command::encode(cid, &request.metadata, &request.data)?
            }
            _ => bail!(InvalidInput, "command does not name its native queue"),
        };
        self.next = cid.wrapping_add(1);
        Ok((cid, bytes))
    }

    fn completion(
        &mut self,
        message: Message,
        cid: u16,
        request: &Request,
    ) -> Result<Completion> {
        if message.text {
            bail!(InvalidData, "filesystem queues require binary completions");
        }
        let completion = if self.connection.namespace.is_some() {
            Completion::decode_nvme(message.bytes)?
        } else {
            Completion::decode(message.bytes)?
        };
        let entry = completion.entry;
        if entry.sqid != self.connection.parameters.id
            || entry.sqhead >= self.connection.parameters.depth
            || entry.status & 1 != u16::from(self.phase)
            || entry.cid != cid
        {
            bail!(
                InvalidData,
                "filesystem completion differs from its command"
            );
        }
        self.head = (self.head + 1) % self.connection.parameters.depth;
        self.phase ^= self.head == 0;
        completion.result()?;
        if let (Some(namespace), Some(entry)) =
            (&self.connection.namespace, request.entry)
        {
            let length = if entry.opcode == crate::nvme::READ {
                namespace.transfer(&entry)?
            } else {
                0
            };
            if completion.data().len() != length {
                bail!(
                    InvalidData,
                    "NVMe completion differs from its block count"
                );
            }
        }
        Ok(completion)
    }
}

enum Event<'a, 'b> {
    Request(Result<Option<Request>>),
    Received(&'a mut Receiver<'b>, Result<Option<Message>>),
}

async fn receive<'a, 'b>(
    receiver: &'a mut Receiver<'b>,
) -> (&'a mut Receiver<'b>, Result<Option<Message>>) {
    let result = receiver.recv_limit(wire::MAX_MESSAGE).await;
    (receiver, result)
}

async fn complete(request: Request, result: Result<Completion>) {
    let _ = request.completion.send(result).await;
    let _ = request.completion.close().await;
}

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// Only an acknowledged handoff reconnects a queue. No submitted write is
// replayed: every CQ arrives before the driver acknowledges the pause.
async fn run_queue(
    mut socket: Socket,
    connection: Connection,
    requests: &TypedRx<Option<Request>>,
    lifetime: Option<TypedTx<Lifetime, RawFd>>,
) -> Result<()> {
    let request = requests.next().fuse();
    wasm_direct_core::futures::pin_mut!(request);
    let answer = loop {
        let mut queue = Queue {
            connection: connection.clone(),
            next: 0,
            head: 0,
            phase: true,
        };
        let mut active: Option<(u16, Request)> = None;
        let mut pausing = false;
        let mut closing = false;
        let result = {
            let (mut receiver, sender) = socket.split();
            let receiving = receive(&mut receiver).fuse();
            wasm_direct_core::futures::pin_mut!(receiving);
            loop {
                let event = {
                    let submitting = async {
                        if active.is_none() && !pausing && !closing {
                            request.as_mut().await
                        } else {
                            core::future::pending().await
                        }
                    }
                    .fuse();
                    wasm_direct_core::futures::pin_mut!(submitting);
                    wasm_direct_core::futures::select! {
                        value = submitting => Event::Request(value),
                        (receiver, value) = receiving => Event::Received(receiver, value),
                    }
                };
                match event {
                    Event::Request(Ok(Some(value))) => {
                        request.set(requests.next().fuse());
                        let (cid, bytes) = match queue.submission(&value) {
                            Ok(value) => value,
                            Err(error) => {
                                complete(value, Err(error)).await;
                                continue;
                            }
                        };
                        active = Some((cid, value));
                        if let Err(error) = sender.send(false, &bytes).await {
                            break Err(error);
                        }
                    }
                    Event::Request(Ok(None)) => {
                        closing = true;
                        if let Err(error) = sender.send(true, QUEUE_CLOSE).await
                        {
                            break Err(error);
                        }
                    }
                    Event::Request(Err(error)) => {
                        closing = true;
                        break Err(error);
                    }
                    Event::Received(_, Ok(None)) if closing => break Ok(false),
                    Event::Received(_, Ok(None)) => {
                        break Err(ErrorKind::UnexpectedEof.into());
                    }
                    Event::Received(_, Err(error)) => break Err(error),
                    Event::Received(receiver, Ok(Some(message))) => {
                        if message.text && message.bytes == HANDOFF_REQUEST {
                            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속
                            // 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
                            // The volume keeps its owner watch paused until
                            // the successor serves this queue.
                            if let Some(lifetime) = &lifetime
                                && let Err(error) =
                                    lifetime.send(Lifetime::Paused).await
                            {
                                break Err(error);
                            }
                            pausing = true;
                            if active.is_none() {
                                if let Err(error) =
                                    sender.send(true, HANDOFF_ACK).await
                                {
                                    break Err(error);
                                }
                            }
                        } else if pausing
                            && active.is_none()
                            && message.text
                            && message.bytes == HANDOFF_READY
                        {
                            break Ok(true);
                        } else {
                            let Some((cid, value)) = active.take() else {
                                break Err(ErrorKind::InvalidData.into());
                            };
                            let result = queue.completion(message, cid, &value);
                            complete(value, result).await;
                            if pausing {
                                if let Err(error) =
                                    sender.send(true, HANDOFF_ACK).await
                                {
                                    break Err(error);
                                }
                            }
                        }
                        receiving.set(receive(receiver).fuse());
                    }
                }
            }
        };
        if let Some((_, active)) = active {
            complete(active, Err(ErrorKind::ConnectionAborted.into())).await;
        }
        match result {
            Ok(true) => {
                socket.close().await?;
                socket = loop {
                    match connect(&connection).await {
                        Ok((socket, owner)) => {
                            if let Some(lifetime) = &lifetime {
                                lifetime.send(Lifetime::Resumed(owner)).await?;
                            }
                            break socket;
                        }
                        Err(_) => {
                            sleep(Duration::from_millis(RECONNECT_MILLIS))
                                .await?
                        }
                    }
                };
            }
            Ok(false) => break Ok(()),
            Err(error) => {
                // Release queued OS callbacks before the dispatcher exits.
                if !closing {
                    while let Ok(Some(value)) = request.as_mut().await {
                        complete(
                            value,
                            Err(ErrorKind::ConnectionAborted.into()),
                        )
                        .await;
                        request.set(requests.next().fuse());
                    }
                }
                break Err(error);
            }
        }
    };
    answer.and(socket.close().await)
}

async fn worker(args: ThreadArgs<Start>) -> Result<()> {
    let Start {
        index,
        connection,
        ready,
        finished,
        lifetime,
    } = args.signal.next().await?;
    let socket = match connect(&connection).await {
        Ok((socket, _)) => socket,
        Err(error) => {
            ready.send((index, Err(error))).await?;
            finished.send(Ok(())).await?;
            return args.signal.close().await;
        }
    };
    let pair = match builtins::pipe::pipe2(REQUEST_DEPTH).await {
        Ok(pair) => pair,
        Err(error) => {
            let _ = socket.close().await;
            ready.send((index, Err(error))).await?;
            finished.send(Ok(())).await?;
            return args.signal.close().await;
        }
    };
    ready.send((index, Ok(pair.tx.detach()))).await?;
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    // The socket and SQ remain in this worker through their last completion.
    let result = run_queue(socket, connection, &pair.rx, lifetime).await;
    let read = pair.rx.close().await;
    let write = pair.tx.close().await;
    let signal = args.signal.close().await;
    finished.send(result.and(read).and(write).and(signal)).await
}
