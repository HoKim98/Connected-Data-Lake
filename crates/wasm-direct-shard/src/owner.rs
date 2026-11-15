use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    format,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{
    cell::Cell,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    fs,
    futures::{self, FutureExt, Stream, StreamExt, future::FusedFuture},
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_raft::Control;

use crate::{
    Application, Assignment, Client, Config, Operation, Request, Service,
    application::{Departure, Submission},
    consts, coordinator, lookup,
    plan::{Connection, Plan, Reader},
    shared::{self, Shared},
    topology, wire,
};

type Shutdown = Pin<Box<dyn Future<Output = Result<()>>>>;
type Work = Pin<Box<dyn Future<Output = Event>>>;
type SlotId = (usize, Access);

// 교시: "KV 가 항상 20 쓰레드 이상에서 60초간 무한한 동시 부하 요청에서도"
// Readers consume complete atomic shared publications while the separate
// mutation queue prepares the next publication and its exact outcome.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Access {
    Read(usize),
    Write,
}

enum Event {
    Located(Submission, Result<Location>, Connection),
    Finished,
    SlotClosed(SlotId, Result<()>),
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// The request carries its freshly read assignment through the slot queue.
// The shared owner fences the completed operation against a fresh plan.
enum Location {
    Local(Arc<Assignment>),
    Forward(SocketAddr),
}

struct Execution {
    submission: Submission,
    assignment: Arc<Assignment>,
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
struct Pending {
    entries: VecDeque<Work>,
}

impl Pending {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    fn push(&mut self, work: impl Future<Output = Event> + 'static) {
        self.entries.push_back(Box::pin(work));
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Stream for Pending {
    type Item = Event;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Event>> {
        let entries = &mut self.get_mut().entries;
        for _ in 0..entries.len() {
            let mut work = entries.pop_front().unwrap();
            if let Poll::Ready(event) = work.as_mut().poll(cx) {
                return Poll::Ready(Some(event));
            }
            entries.push_back(work);
        }
        if entries.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }
}

struct Slot {
    queue: TypedTx<Execution>,
}

pub(crate) async fn run<A: Application>(
    service: Service<A>,
    shutdown: Option<Shutdown>,
) -> Result<Departure> {
    let Service {
        config,
        application,
        mut discovery,
        queue,
    } = service;
    let shard = discovery.config.clone();
    // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
    let incarnation = core::str::from_utf8(
        &fs::read(&PathBuf::try_from(shard.identity.as_str())?).await?,
    )?
    .trim()
    .to_string();
    let replica = discovery.local().await?;
    let local = replica.id;
    let endpoint = SocketAddr::new(
        shard.member.parse().map_err(|_| ErrorKind::InvalidInput)?,
        shard.request_port,
    );
    let listener = builtins::socket::bind_tcp(endpoint).await?;
    builtins::socket::listen(listener.as_raw_fd(), config.queue_capacity)
        .await?;
    adopt(&config.storage, replica.endpoint, &incarnation).await?;
    let (voter, control) = Control::open(config.clone(), discovery).await?;
    let stopping = builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?;
    let settled = builtins::pipe::pipe2(consts::REPLY_CAPACITY).await?;
    let plans = builtins::pipe::pipe2(config.queue_capacity).await?;
    let lookups = builtins::pipe::pipe2(config.queue_capacity).await?;
    let plan_reader = Reader::new(plans.tx.detach());
    let lookup_reader = lookup::Reader::new(lookups.tx.detach());
    let plan_root = shard.storage.clone();
    let stopped = Rc::new(Cell::new(false));
    let control_stopped = stopped.clone();
    let complete = settled.rx.detach();
    let stop = stopping.tx.detach();
    let election = async {
        let result = control
            .run_with_shutdown(async move {
                // The product first drains admitted requests and registered
                // sessions. Its data queues stay live until that drain
                // completes.
                if let Some(shutdown) = shutdown {
                    shutdown.await?;
                }
                control_stopped.set(true);
                stop.send(true).await?;
                complete.next().await.map(|_: bool| ())
            })
            .await;
        if !stopped.replace(true) {
            let _ = stopping.tx.send(true).await;
        }
        let _ = stopping.tx.close().await;
        let _ = settled.rx.close().await;
        result
    };
    let routing =
        coordinator::run(shard.clone(), local, voter, stopped.clone());
    let publications = Plan::owner(
        &plan_root,
        plans.rx.detach(),
        lookup_reader,
        local,
        &incarnation,
    );
    let directories = lookup::run(lookups.rx.detach());
    let data = async {
        let result = serve(
            application,
            shard,
            local,
            incarnation.clone(),
            endpoint,
            listener,
            queue,
            stopping.rx.detach(),
            config.queue_capacity,
            config.frame_bytes,
            plan_reader,
            lookup_reader,
        )
        .await;
        let _ = stopping.rx.close().await;
        let _ = plans.tx.close().await;
        let _ = lookups.tx.close().await;
        let _ = settled.tx.send(true).await;
        let _ = settled.tx.close().await;
        result
    };
    let (election, routing, publications, directories, data) =
        futures::join!(election, routing, publications, directories, data);
    let _ = plans.rx.close().await;
    let _ = lookups.rx.close().await;
    let departure = election?;
    routing?;
    publications?;
    directories?;
    data?;
    // The election library owns the readiness/drain sockets through their
    // final acknowledgement; the application completes them normally.
    departure.complete().await?;
    Ok(Departure {
        replies: Vec::new(),
    })
}

// 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어 업무 공간이
// 달라지더라도 즉시 새로운 업무를 맡을 수 있도록 하는 것을 원칙으로 함"
// A pod on a reused address opens its own election journal. A journal that
// an earlier pod left at this address leaves before the election opens.
async fn adopt(
    storage: &str,
    endpoint: SocketAddr,
    incarnation: &str,
) -> Result<()> {
    let root = format!("{}/{}", storage.trim_end_matches('/'), endpoint);
    builtins::fs::mkdir(
        &PathBuf::try_from(root.as_str())?,
        wasm_direct_raft::consts::DIRECTORY_MODE,
        true,
    )
    .await?;
    let marker =
        PathBuf::try_from(format!("{}/{}", root, consts::INCARNATION_FILE))?;
    match fs::read(&marker).await {
        Ok(bytes) if bytes.trim_ascii() == incarnation.as_bytes() => {
            return Ok(());
        }
        Ok(_) => {}
        Err(error) if error.kind() == &ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    for name in [
        wasm_direct_raft::consts::JOURNAL_FILE,
        wasm_direct_raft::consts::JOURNAL_PENDING,
    ] {
        match builtins::fs::unlink(&PathBuf::try_from(format!(
            "{}/{}",
            root, name,
        ))?)
        .await
        {
            Ok(()) => {}
            Err(error) if error.kind() == &ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    shared::publish(&marker, incarnation.as_bytes()).await
}

async fn serve<A: Application>(
    application: A,
    config: Config,
    local: u64,
    incarnation: String,
    endpoint: SocketAddr,
    listener: OwnedFd,
    queue: TypedPipe2<Submission>,
    stopping: TypedRx<bool, RawFd>,
    capacity: i32,
    maximum: usize,
    plans: Reader,
    lookups: lookup::Reader,
) -> Result<()> {
    let client = Client::from_queue(queue.tx.detach());
    let mut pending = Pending::new();
    let mut slots = BTreeMap::<SlotId, Slot>::new();
    let mut reads = alloc::vec![0; consts::SHARD_SLOTS];
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리"
    // Each admitted lookup exclusively owns its reusable reply connection
    // until the complete placement answer returns to this owner.
    let mut admission = Vec::<Connection>::new();
    let accepted = builtins::socket::accept(listener.as_raw_fd()).fuse();
    let receiver = queue.rx.detach();
    let submitted = receiver.next().fuse();
    let stopped = stopping.next().fuse();
    futures::pin_mut!(accepted, submitted, stopped);
    let result = loop {
        let completed = async {
            if pending.is_empty() {
                core::future::pending().await
            } else {
                pending.next().await
            }
        }
        .fuse();
        futures::pin_mut!(completed);
        futures::select_biased! {
            _ = stopped => break Ok(()),
            event = completed => {
                if let Some(event) = event {
                    if let Err(error) = dispatch(event, &application, &config, plans, lookups, local, &incarnation,
                        capacity, maximum, &mut reads, &mut admission, &mut slots, &mut pending).await { break Err(error); }
                }
            },
            request = submitted => {
                match request {
                    Ok(request) => locate(request, &config, plans, local, &incarnation, &mut admission, &mut pending),
                    Err(error) => break Err(error),
                }
                submitted.set(receiver.next().fuse());
            },
            socket = accepted => {
                let socket = match socket { Ok(socket) => socket, Err(error) => break Err(error) };
                let root = config.storage.clone();
                let incarnation = incarnation.clone();
                pending.push(async move {
                    let result = async {
                        let Some(submitted) = wire::request(socket.as_raw_fd(), maximum,
                            &root, local, &incarnation, plans).await? else { return Ok(()); };
                        let answer = wire::Answer::capture(client.submit(submitted).await);
                        wire::send(socket.as_raw_fd(), &answer, maximum).await
                    }.await;
                    let _ = socket.close().await;
                    let _ = result;
                    Event::Finished
                });
                accepted.set(builtins::socket::accept(listener.as_raw_fd()).fuse());
            },
        }
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
        // 처리해야 한다."
        // Ready data completions yield to the joined placement and election
        // owners before this queue admits another request.
        wasm_direct_core::future::yield_now().await;
    };
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    // Complete each submitted accept and receive before releasing its frame.
    if !accepted.is_terminated() {
        let (accepted, wake) =
            futures::join!(accepted, builtins::socket::connect_tcp(endpoint));
        if let Ok(socket) = accepted {
            let _ = socket.close().await;
        }
        if let Ok(socket) = wake {
            let _ = socket.close().await;
        }
    }
    let _ = listener.close().await;
    let _ = queue.tx.close().await;
    if !submitted.is_terminated() {
        if let Ok(request) = submitted.await {
            locate(
                request,
                &config,
                plans,
                local,
                &incarnation,
                &mut admission,
                &mut pending,
            );
        }
    }
    while let Ok(request) = receiver.next().await {
        locate(
            request,
            &config,
            plans,
            local,
            &incarnation,
            &mut admission,
            &mut pending,
        );
    }
    let _ = queue.rx.close().await;
    while pending.entries.len() > slots.len() {
        if let Some(event) = pending.next().await {
            dispatch(
                event,
                &application,
                &config,
                plans,
                lookups,
                local,
                &incarnation,
                capacity,
                maximum,
                &mut reads,
                &mut admission,
                &mut slots,
                &mut pending,
            )
            .await?;
        }
    }
    for (_, slot) in slots {
        slot.queue.close().await?;
    }
    while let Some(event) = pending.next().await {
        if let Event::SlotClosed(_, answer) = event {
            answer?;
        }
    }
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능"
    // All admitted lookups have settled before their retained pipes close.
    for connection in admission {
        connection.close().await?;
    }
    result
}

fn locate(
    request: Submission,
    config: &Config,
    plans: Reader,
    local: u64,
    incarnation: &str,
    admission: &mut Vec<Connection>,
    pending: &mut Pending,
) {
    let config = config.clone();
    let incarnation = incarnation.to_string();
    let mut connection = admission.pop().unwrap_or_else(|| plans.connect());
    pending.push(async move {
        let located = async {
            let slot =
                operation_slot(request.submitted.request.operation(), &config);
            let plan = connection.current(slot).await?;
            let assigned = &plan.assignment;
            if assigned.instance == local {
                if assigned.incarnation != incarnation {
                    return Err(ErrorKind::Interrupted.into());
                }
                Ok(Location::Local(plan.assignment))
            } else {
                Ok(Location::Forward(SocketAddr::new(
                    plan.instance
                        .address
                        .parse()
                        .map_err(|_| ErrorKind::InvalidData)?,
                    config.request_port,
                )))
            }
        }
        .await;
        Event::Located(request, located, connection)
    });
}

async fn dispatch<A: Application>(
    event: Event,
    application: &A,
    config: &Config,
    plans: Reader,
    lookups: lookup::Reader,
    local: u64,
    incarnation: &str,
    capacity: i32,
    maximum: usize,
    reads: &mut [usize],
    admission: &mut Vec<Connection>,
    slots: &mut BTreeMap<SlotId, Slot>,
    pending: &mut Pending,
) -> Result<()> {
    let (submission, located) = match event {
        Event::Located(submission, located, connection) => {
            admission.push(connection);
            (submission, located)
        }
        Event::SlotClosed(slot, answer) => {
            if let Some(slot) = slots.remove(&slot) {
                slot.queue.close().await?;
            }
            return answer;
        }
        Event::Finished => return Ok(()),
    };
    match located {
        Err(error) => pending.push(async move {
            let _ = submission.reply.send(Err(error)).await;
            Event::Finished
        }),
        Ok(Location::Forward(endpoint)) => pending.push(async move {
            let answer =
                wire::exchange(endpoint, &submission.submitted, maximum)
                    .await
                    .map_err(|error| match error.kind() {
                        ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::BrokenPipe
                        | ErrorKind::UnexpectedEof
                        | ErrorKind::NotConnected => {
                            ErrorKind::Interrupted.into()
                        }
                        _ => error,
                    });
            let _ = submission.reply.send(answer).await;
            Event::Finished
        }),
        // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
        // wasm-direct-core task spawn + pipe2 로"
        // Each slot has bounded read queues and one mutation queue. All
        // queues restore fresh shared bytes before reading their workspace.
        Ok(Location::Local(assignment)) => {
            let operation = submission.submitted.request.operation();
            let partition = operation_slot(operation, config);
            // 교시: "KV 가 항상 20 쓰레드 이상에서 60초간 무한한 동시
            // 부하 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에"
            // Independent reads of the same key share the bounded lanes
            // cyclically. Every lane restores fresh shared bytes; mutations
            // retain their single ordered queue.
            let access =
                if matches!(submission.submitted.request, Request::Read(_)) {
                    let lane = reads[partition];
                    reads[partition] = (lane + 1) % consts::SHARED_READ_LANES;
                    Access::Read(lane)
                } else {
                    Access::Write
                };
            let slot = (partition, access);
            if !slots.contains_key(&slot) {
                let queue = builtins::pipe::pipe2(capacity).await?;
                let application = application.clone();
                let shared = Shared::new(
                    plans,
                    lookups,
                    local,
                    incarnation.to_string(),
                    !config.header.is_empty(),
                );
                pending.push(async move {
                    let result =
                        execute(application, shared, queue.rx.detach()).await;
                    let closed = queue.rx.close().await;
                    Event::SlotClosed(slot, result.and(closed))
                });
                slots.insert(slot, Slot { queue: queue.tx });
            }
            let queue = slots[&slot].queue.detach();
            pending.push(async move {
                let reply = submission.reply;
                if let Err(error) = queue
                    .send(Execution {
                        submission,
                        assignment,
                    })
                    .await
                {
                    let _ = reply.send(Err(error)).await;
                }
                Event::Finished
            });
        }
    }
    Ok(())
}

// 교시: "각 task 는 ... 각각의 전문분야를 가지는 서브시스템"
// A bounded set of slot tasks serializes operations. Distinct absent keys
// reuse these slot queues and create no private data partition.
async fn execute<A: Application>(
    mut application: A,
    mut shared: Shared,
    queue: TypedRx<Execution, RawFd>,
) -> Result<()> {
    let initial = application.snapshot().await?;
    let result = loop {
        let Execution {
            submission,
            assignment,
        } = match queue.next().await {
            Ok(execution) => execution,
            Err(error) if error.kind() == &ErrorKind::ConnectionReset => {
                break Ok(());
            }
            Err(error) => break Err(error),
        };
        let answer = shared
            .execute(
                &mut application,
                &initial,
                &submission.submitted,
                &assignment,
            )
            .await;
        let _ = submission.reply.send(answer).await;
    };
    let closed = shared.close().await;
    result.and(closed)
}

fn operation_slot(operation: &Operation, config: &Config) -> usize {
    topology::slot(if config.header.is_empty() {
        &operation.key
    } else {
        &operation.namespace
    })
}
