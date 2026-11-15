use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    vec::Vec,
};
use core::{
    future::Future,
    mem,
    net::{IpAddr, SocketAddr},
    ops::Bound::{Excluded, Unbounded},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{self, FutureExt, Stream, StreamExt, future::FusedFuture},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use crate::{
    Application, Config, Configuration, Envelope, Message, NodeId, Partition,
    Placement, Position, Replica, Request, Service, Term, consts,
};
use crate::{
    engine::{
        Bootstrap, Command, Failure, Node, Outcome, Record, RequestId, Role,
        membership,
    },
    service::{Departure, Submission},
    storage::Storage,
    transport::{self, Catalog, Connection, Packet, Response},
};

type Work = Pin<Box<dyn Future<Output = Event>>>;
type Discovery<P> = Pin<Box<dyn Future<Output = (P, Result<Vec<Replica>>)>>>;
pub(crate) type Shutdown = Pin<Box<dyn Future<Output = Result<()>>>>;

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// eDMA wakes the owning core task. Poll its admitted frames directly so each
// socket completion reaches that owner without a second wake queue.
struct WorkQueue {
    entries: VecDeque<Work>,
}

impl WorkQueue {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    fn push(&mut self, work: Work) {
        self.entries.push_back(work);
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Stream for WorkQueue {
    type Item = Event;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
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

enum Event {
    Exchanged {
        endpoint: SocketAddr,
        socket: Option<Connection>,
        event: Box<Event>,
    },
    Probe {
        socket: OwnedFd,
        received: bool,
        drain: bool,
        handoff: bool,
    },
    Departure {
        peer: NodeId,
        complete: bool,
        response: Result<Response>,
    },
    Catalog {
        round: u64,
        peer: NodeId,
        response: Result<Response>,
    },
    // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
    Lookup {
        id: RequestId,
        round: u64,
        peer: NodeId,
        response: Result<Response>,
    },
    Placement(Vec<u64>),
    Withdrawal {
        member: NodeId,
        partitions: Vec<u64>,
    },
    Received {
        socket: OwnedFd,
        packet: Result<Packet>,
    },
    Peer {
        partition: u64,
        from: NodeId,
        to: NodeId,
        response: Result<Response>,
    },
    Read {
        partition: u64,
        round: u64,
        from: NodeId,
        to: NodeId,
        response: Result<Response>,
    },
    Forward {
        id: RequestId,
        endpoint: SocketAddr,
        response: Result<Response>,
    },
    Finished,
    Responded(Option<OwnedFd>),
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
    // 처리해야 한다."
    Shutdown(Result<()>),
}

enum Reply {
    Local(TypedTx<Result<Vec<u8>>, RawFd>),
    Remote(OwnedFd),
}

// 교시: "견고성(RAFT)"
// Replies remain owned values until the consensus journal reaches storage.
enum Delivery {
    Local(TypedTx<Result<Vec<u8>>, RawFd>, Outcome),
    Remote(OwnedFd, Response),
}

struct Pending {
    id: RequestId,
    partition: Partition,
    request: Request,
    reply: Reply,
    expires: u64,
    forwarding: BTreeSet<SocketAddr>,
    redirect: Option<SocketAddr>,
    attempted: BTreeSet<SocketAddr>,
    discovery: u64,
    lookup: Option<Lookup>,
}

// 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
// Point discovery requires fresh replies from every current member.
// Existing partition metadata remains present throughout that membership.
// Unanimous absence therefore reads the application's initial state; any
// located partition retains its ordinary durable quorum and current state.
struct Lookup {
    round: u64,
    remaining: BTreeSet<NodeId>,
    sent: bool,
}

// 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
// 반응할 수 있도록 실시간성을 보장해라."
// Only requests admitted before these heartbeats share their confirmation.
// Later reads obtain a fresh round; no response or leadership lease is cached.
struct ReadRound {
    id: u64,
    term: Term,
    position: Position,
    configuration: Configuration,
    requests: BTreeSet<RequestId>,
    acknowledgements: Vec<NodeId>,
    active: BTreeSet<NodeId>,
    attempted: BTreeSet<NodeId>,
    retry: u64,
}

struct Scan {
    replica: Replica,
    after: Option<u64>,
    busy: bool,
    complete: bool,
    retry: u64,
}

// 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// Each destination retains its ordered replication submissions while its
// current eDMA exchanges finish. A slow peer keeps only its own queue busy.
struct Replication {
    partition: u64,
    endpoint: SocketAddr,
    bootstrap: Bootstrap,
    envelope: Envelope,
}

// 교시: "고가용성(샤딩)과 견고성(RAFT)"
struct DrainPeer {
    replica: Replica,
    busy: bool,
    prepared: bool,
    complete: bool,
    retry: u64,
}

struct Drain {
    member: Replica,
    peers: BTreeMap<NodeId, DrainPeer>,
    replies: Vec<OwnedFd>,
    handed_over: bool,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2"
// The resident guest owns this future. Every Client submission reaches its
// eDMA queue; only this owner mutates elections, logs and application values.
struct Owner<A, P> {
    config: Config,
    endpoint: SocketAddr,
    application: A,
    initial: Vec<u8>,
    placement: P,
    discovery: Option<Discovery<P>>,
    storage: Storage,
    nodes: BTreeMap<u64, Node>,
    pending: Vec<Pending>,
    reads: BTreeMap<u64, ReadRound>,
    read_sequence: u64,
    busy: BTreeSet<(u64, NodeId)>,
    replication: VecDeque<Replication>,
    active: BTreeMap<NodeId, usize>,
    connections: BTreeMap<SocketAddr, Vec<Connection>>,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // A completed remote request identifies a reusable route, not a cached
    // result or a consensus leader. Every later operation still reaches
    // quorum.
    routes: BTreeMap<u64, SocketAddr>,
    work: WorkQueue,
    // 교시: "모든 기능이 바로 수행되고"
    // Readiness and completed replies retain their own admission queue while
    // membership RPCs continue to use the same exclusive consensus owner.
    control: WorkQueue,
    deliveries: Vec<Delivery>,
    ticks: u64,
    members: Vec<Replica>,
    membership: u64,
    catalog_membership: u64,
    placing: bool,
    scans: BTreeMap<NodeId, Scan>,
    round: u64,
    discovered: u64,
    expected: BTreeMap<u64, Position>,
    catalogued: BTreeMap<u64, (Position, Configuration)>,
    startup: Option<BTreeMap<u64, Position>>,
    ready: bool,
    departing: BTreeSet<NodeId>,
    withdrawing: BTreeSet<NodeId>,
    departed: BTreeSet<NodeId>,
    departures: Vec<(NodeId, OwnedFd)>,
    drain: Option<Drain>,
    handoff: Option<Vec<OwnedFd>>,
    responses: usize,
    shutdown: Option<Shutdown>,
    settled: bool,
    stopping: bool,
    stopped: bool,
}

pub(crate) async fn run<A: Application, P: Placement>(
    service: Service<A, P>,
    shutdown: Option<Shutdown>,
) -> Result<Departure> {
    let Service {
        config,
        mut application,
        placement,
        queue,
    } = service;
    let endpoint = endpoint(&config)?;
    if config.queue_capacity <= 0
        || config.ready_port == 0
        || config.ready_port == config.peer_port
        || config.heartbeat_ticks == 0
        || config.election_ticks <= config.heartbeat_ticks
        || config.tick_milliseconds == 0
        || config.request_ticks == 0
        || config.placement_ticks == 0
        || config.frame_bytes < consts::FRAME_PAYLOAD_DIVISOR
    {
        let _ = queue.tx.close().await;
        let _ = queue.rx.close().await;
        return Err(ErrorKind::InvalidInput.into());
    }
    let initial = application.snapshot().await?;
    let (storage, records) = Storage::open(&config, endpoint).await?;
    let mut nodes = BTreeMap::new();
    for record in records {
        let id = local_id(&record.bootstrap, endpoint);
        let election = election(&config).await?;
        let partition = record.bootstrap.partition;
        if nodes
            .insert(partition, Node::new(id, record, election)?)
            .is_some()
        {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    let listener = builtins::socket::bind_tcp(endpoint).await?;
    if let Err(error) =
        builtins::socket::listen(listener.as_raw_fd(), config.queue_capacity)
            .await
    {
        let _ = listener.close().await;
        let _ = queue.tx.close().await;
        let _ = queue.rx.close().await;
        return Err(error);
    }
    let readiness = builtins::socket::bind_tcp(SocketAddr::new(
        endpoint.ip(),
        config.ready_port,
    ))
    .await?;
    builtins::socket::listen(readiness.as_raw_fd(), config.queue_capacity)
        .await?;
    let settled = shutdown.is_none();
    let mut owner = Owner {
        config,
        endpoint,
        application,
        initial,
        placement,
        discovery: None,
        storage,
        nodes,
        pending: Vec::new(),
        reads: BTreeMap::new(),
        read_sequence: consts::INITIAL_SEQUENCE,
        busy: BTreeSet::new(),
        replication: VecDeque::new(),
        active: BTreeMap::new(),
        connections: BTreeMap::new(),
        routes: BTreeMap::new(),
        work: WorkQueue::new(),
        control: WorkQueue::new(),
        deliveries: Vec::new(),
        ticks: 0,
        members: Vec::new(),
        membership: 0,
        catalog_membership: 0,
        placing: false,
        scans: BTreeMap::new(),
        round: 0,
        discovered: 0,
        expected: BTreeMap::new(),
        catalogued: BTreeMap::new(),
        startup: None,
        ready: false,
        departing: BTreeSet::new(),
        withdrawing: BTreeSet::new(),
        departed: BTreeSet::new(),
        departures: Vec::new(),
        drain: None,
        handoff: None,
        responses: 0,
        shutdown,
        settled,
        stopping: false,
        stopped: false,
    };
    let (placement, members) = owner.discovery().await;
    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    // Recovered local records join the first discovered placement as well.
    if owner.discovered_members(placement, members) {
        owner.placing = true;
        let partitions = owner.nodes.keys().copied().collect();
        owner
            .work
            .push(Box::pin(core::future::ready(Event::Placement(partitions))));
    }
    owner.serve(listener, readiness, queue).await
}

impl<A: Application, P: Placement> Owner<A, P> {
    async fn serve(
        &mut self,
        listener: OwnedFd,
        readiness: OwnedFd,
        queue: TypedPipe2<Submission>,
    ) -> Result<Departure> {
        let fd = listener.as_raw_fd();
        let receiver = queue.rx.detach();
        let accepted = builtins::socket::accept(fd).fuse();
        let ready_fd = readiness.as_raw_fd();
        let probe = builtins::socket::accept(ready_fd).fuse();
        let submitted = receiver.next().fuse();
        let duration = Duration::from_millis(self.config.tick_milliseconds);
        let tick = builtins::time::sleep(duration).fuse();
        futures::pin_mut!(accepted, probe, submitted, tick);
        let mut admission = 0;
        let mut advance = true;
        let result = 'serving: loop {
            if advance {
                if let Err(error) = self.drive().await {
                    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                    diagnostic(&format!(
                        "{}: {}\n",
                        consts::OWNER_DRIVE_DIAGNOSTIC,
                        error,
                    ))
                    .await;
                    break Err(error);
                }
            }
            if self.stopped {
                break Ok(());
            }
            enum Ready<P> {
                Socket(Result<OwnedFd>),
                Probe(Result<OwnedFd>),
                Submission(Result<Submission>),
                Tick(Result<()>),
                Work(Event),
                Discovery(P, Result<Vec<Replica>>),
            }
            let ready = {
                let next_work = async {
                    if self.work.is_empty() {
                        core::future::pending().await
                    } else {
                        self.work.next().await.unwrap_or(Event::Finished)
                    }
                }
                .fuse();
                let next_control = async {
                    if self.control.is_empty() {
                        core::future::pending().await
                    } else {
                        self.control.next().await.unwrap_or(Event::Finished)
                    }
                }
                .fuse();
                let next_discovery = async {
                    if let Some(discovery) = self.discovery.as_mut() {
                        discovery.await
                    } else {
                        core::future::pending().await
                    }
                }
                .fuse();
                futures::pin_mut!(next_work, next_control, next_discovery);
                // 교시: "모든 기능이 바로 수행되고"
                // Replication completions share admission with peer requests
                // and readiness while membership changes remain active.
                core::future::poll_fn(|cx| {
                    for _ in 0..consts::ADMISSION_SOURCES {
                        let source = admission;
                        admission = (admission + 1) % consts::ADMISSION_SOURCES;
                        let ready = match source {
                            consts::ADMISSION_TICK => {
                                tick.as_mut().poll(cx).map(Ready::Tick)
                            }
                            consts::ADMISSION_PROBE => {
                                probe.as_mut().poll(cx).map(Ready::Probe)
                            }
                            consts::ADMISSION_SOCKET => {
                                accepted.as_mut().poll(cx).map(Ready::Socket)
                            }
                            consts::ADMISSION_SUBMISSION => submitted
                                .as_mut()
                                .poll(cx)
                                .map(Ready::Submission),
                            consts::ADMISSION_CONTROL => {
                                next_control.as_mut().poll(cx).map(Ready::Work)
                            }
                            consts::ADMISSION_DISCOVERY => next_discovery
                                .as_mut()
                                .poll(cx)
                                .map(|(placement, members)| {
                                    Ready::Discovery(placement, members)
                                }),
                            _ => next_work.as_mut().poll(cx).map(Ready::Work),
                        };
                        if ready.is_ready() {
                            return ready;
                        }
                    }
                    Poll::Pending
                })
                .await
            };
            // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한
            // 동시 부하 요청에서도 5ms 내에 반응할 수 있도록 실시간성을
            // 보장해라."
            // Accepting a descriptor and finishing a sent response change no
            // consensus state. All received packets, submissions and timers
            // still advance through persistence before their replies leave.
            advance = self.drain.is_some()
                || self.handoff.is_some()
                || self.stopping
                || !matches!(
                    &ready,
                    Ready::Socket(Ok(_))
                        | Ready::Probe(Ok(_))
                        | Ready::Work(Event::Finished | Event::Responded(_))
                );
            let outcome = match ready {
                Ready::Probe(Ok(socket)) => {
                    self.control.push(Box::pin(async move {
                        let mut request = Vec::<u8>::new();
                        // eDMA blocking receive fills the requested buffer.
                        // HTTP readiness consumes the available request bytes.
                        let received = loop {
                            if request
                                .windows(consts::PROBE_LINE_END.len())
                                .any(|bytes| bytes == consts::PROBE_LINE_END)
                            {
                                break true;
                            }
                            if request.len() == consts::PROBE_BYTES {
                                break false;
                            }
                            let remaining = consts::PROBE_BYTES - request.len();
                            match builtins::socket::recv(
                                socket.as_raw_fd(),
                                &mut request,
                                remaining as u64,
                                true,
                            )
                            .await
                            {
                                Ok(0) => break false,
                                Ok(_) => {}
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        ErrorKind::WouldBlock
                                            | ErrorKind::Interrupted
                                    ) =>
                                {
                                    if builtins::time::sleep(
                                        Duration::from_millis(
                                            consts::IO_MILLISECONDS,
                                        ),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break false;
                                    }
                                }
                                Err(_) => break false,
                            }
                        };
                        let drain = request.starts_with(consts::DRAIN_REQUEST);
                        let handoff =
                            request.starts_with(consts::HANDOFF_REQUEST);
                        Event::Probe {
                            socket,
                            received,
                            drain,
                            handoff,
                        }
                    }));
                    probe.set(builtins::socket::accept(ready_fd).fuse());
                    Ok(())
                }
                Ready::Socket(Ok(socket)) => {
                    self.receive_socket(socket);
                    accepted.set(builtins::socket::accept(fd).fuse());
                    Ok(())
                }
                Ready::Submission(Ok(submission)) => {
                    self.submit(submission).await;
                    submitted.set(receiver.next().fuse());
                    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하
                    // 요청에서도 5ms 내에 반응할 수 있도록 실시간성을
                    // 보장해라."
                    // Admit already queued operations before the next durable
                    // group write. Every operation retains its own identity,
                    // quorum completion and reply owner; admission never waits
                    // for a future request to fill the group.
                    for _ in 1..consts::SUBMISSION_BATCH {
                        match submitted.as_mut().now_or_never() {
                            Some(Ok(submission)) => {
                                self.submit(submission).await;
                                submitted.set(receiver.next().fuse());
                            }
                            Some(Err(error)) => break 'serving Err(error),
                            None => break,
                        }
                    }
                    Ok(())
                }
                Ready::Tick(Ok(())) => {
                    tick.set(builtins::time::sleep(duration).fuse());
                    self.tick().await
                }
                Ready::Discovery(placement, members) => {
                    self.discovery = None;
                    let refreshed = self.discovered_members(placement, members);
                    if refreshed && !self.placing {
                        self.placing = true;
                        let partitions = self.nodes.keys().copied().collect();
                        self.work.push(Box::pin(core::future::ready(
                            Event::Placement(partitions),
                        )));
                    }
                    Ok(())
                }
                Ready::Work(event) => self.event(event).await,
                Ready::Socket(Err(error))
                | Ready::Probe(Err(error))
                | Ready::Submission(Err(error))
                | Ready::Tick(Err(error)) => Err(error),
            };
            if let Err(error) = outcome {
                break Err(error);
            }
            // 교시: "모든 기능이 바로 수행되고"
            // Consume a bounded set of completed RPCs before advancing the
            // partitions together. Peer replies still follow their durable
            // flush, and control admission remains separate from this queue.
            for _ in 0..consts::ADMISSION_BATCH {
                let Some(event) = self.control.next().now_or_never().flatten()
                else {
                    break;
                };
                advance |=
                    !matches!(&event, Event::Finished | Event::Responded(_));
                if let Err(error) = self.event(event).await {
                    break 'serving Err(error);
                }
            }
            for _ in 0..consts::ADMISSION_BATCH {
                let Some(event) = self.work.next().now_or_never().flatten()
                else {
                    break;
                };
                advance |=
                    !matches!(&event, Event::Finished | Event::Responded(_));
                if let Err(error) = self.event(event).await {
                    break 'serving Err(error);
                }
            }
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
            // 처리해야 한다."
            // A completed batch returns to the eDMA scheduler before the
            // owner admits another one. Ready RPCs can otherwise retain this
            // poll while newly submitted accepts and receives need progress.
            wasm_direct_core::future::yield_now().await;
        };

        // Keep every pending eDMA buffer pinned through its completion.
        // Closing the submission writer lets the owner drain queued values.
        let _ = queue.tx.close().await;
        if !submitted.is_terminated() {
            if let Ok(submission) = submitted.await {
                self.fail(Reply::Local(submission.reply), Failure::Interrupted);
            }
            while let Ok(submission) = receiver.next().await {
                self.fail(Reply::Local(submission.reply), Failure::Interrupted);
            }
        }
        let _ = queue.rx.close().await;
        // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
        // 가능하고, 예외는 없다."
        // An owned loopback connection completes each pending accept before
        // its listening descriptor and pinned future are released.
        if !probe.is_terminated() {
            let endpoint =
                SocketAddr::new(self.endpoint.ip(), self.config.ready_port);
            let (accepted, wake) =
                futures::join!(probe, builtins::socket::connect_tcp(endpoint),);
            if let Ok(socket) = accepted {
                let _ = socket.close().await;
            }
            if let Ok(socket) = wake {
                let _ = socket.close().await;
            }
        }
        let _ = readiness.close().await;
        if !accepted.is_terminated() {
            let (accepted, wake) = futures::join!(
                accepted,
                builtins::socket::connect_tcp(self.endpoint),
            );
            if let Ok(socket) = accepted {
                let _ = socket.close().await;
            }
            if let Ok(socket) = wake {
                let _ = socket.close().await;
            }
        }
        let _ = listener.close().await;
        if !tick.is_terminated() {
            let _ = tick.await;
        }
        if let Some(discovery) = self.discovery.take() {
            let _ = discovery.await;
        }
        for pending in mem::take(&mut self.pending) {
            self.fail(pending.reply, Failure::Interrupted);
        }
        for delivery in mem::take(&mut self.deliveries) {
            match delivery {
                Delivery::Local(reply, _) => {
                    let _ =
                        reply.send(Err(ErrorKind::Interrupted.into())).await;
                }
                Delivery::Remote(socket, _) => {
                    let _ = socket.close().await;
                }
            }
        }
        for (_, socket) in mem::take(&mut self.departures) {
            let _ = socket.close().await;
        }
        for socket in self.handoff.take().unwrap_or_default() {
            let _ = socket.close().await;
        }
        for (_, sockets) in mem::take(&mut self.connections) {
            for socket in sockets {
                let _ = socket.socket.close().await;
            }
        }
        while let Some(event) = self.work.next().await {
            close_event(event).await;
        }
        while let Some(event) = self.control.next().await {
            close_event(event).await;
        }
        let replies = self
            .drain
            .as_mut()
            .map(|drain| mem::take(&mut drain.replies))
            .unwrap_or_default();
        let closed = self.storage.close().await;
        match result.and(closed) {
            Ok(()) => Ok(Departure { replies }),
            Err(error) => {
                for socket in replies {
                    let _ = socket.close().await;
                }
                Err(error)
            }
        }
    }

    async fn submit(&mut self, submission: Submission) {
        let Submission { request, reply } = submission;
        let result = async {
            request.control()?;
            if serde_json::to_vec(&request)?.len()
                > self.config.frame_bytes / consts::FRAME_PAYLOAD_DIVISOR
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            let partition = self.placement.locate().await?;
            let lookup = self.lookup(&partition, &request);
            let discovery = if lookup.is_some() {
                self.discovered
            } else {
                self.ensure(&partition, request.operation())?
            };
            let mut id = [0; consts::RANDOM_BYTES];
            builtins::clock::fill_random(&mut id).await?;
            Ok((partition, id, discovery, lookup))
        }
        .await;
        match result {
            Ok((partition, id, discovery, lookup)) => {
                self.pending.push(Pending {
                    id,
                    partition,
                    request,
                    reply: Reply::Local(reply),
                    expires: self
                        .ticks
                        .saturating_add(self.config.request_ticks),
                    forwarding: BTreeSet::new(),
                    redirect: None,
                    attempted: BTreeSet::new(),
                    discovery,
                    lookup,
                })
            }
            Err(error) => {
                self.fail(Reply::Local(reply), Failure::capture(&error))
            }
        }
    }

    // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
    // A complete catalog for the current membership locates every existing
    // partition. Recovery of another shard and refresh pagination leave that
    // discovery intact. The located shard still owns its durable election,
    // committed prefix and fresh read quorum before returning a value.
    fn lookup_ready(&self) -> bool {
        self.discovered != 0
            && self.catalog_membership == self.membership
            && self.departing.is_empty()
            && self.departures.is_empty()
            && self.drain.is_none()
            && self.handoff.is_none()
            && !self.stopping
    }

    fn lookup(
        &self,
        partition: &Partition,
        request: &Request,
    ) -> Option<Lookup> {
        if !matches!(request, Request::Read(_))
            || request.operation().namespace == consts::CONTROL_NAMESPACE
            || self.nodes.contains_key(&partition.id)
            || !self.lookup_ready()
        {
            return None;
        }
        Some(Lookup {
            round: self.membership,
            remaining: self
                .members
                .iter()
                .filter(|member| member.endpoint != self.endpoint)
                .map(|member| member.id)
                .collect(),
            sent: false,
        })
    }

    async fn lookup_work(&mut self) -> Result<()> {
        let mut waiting = Vec::new();
        for mut pending in mem::take(&mut self.pending) {
            if let Some(lookup) = &mut pending.lookup {
                if !self.lookup_ready() || lookup.round != self.membership {
                    pending.lookup = None;
                    match self
                        .ensure(&pending.partition, pending.request.operation())
                    {
                        Ok(discovery) => pending.discovery = discovery,
                        Err(error) => {
                            self.fail(pending.reply, Failure::capture(&error));
                            continue;
                        }
                    }
                } else if pending.expires > self.ticks {
                    if lookup.remaining.is_empty() {
                        // 교시: "이때 존재하지 않는 링크에 대한 처리 등도
                        // 포함한다."
                        // Every current member answered this request after
                        // submission. Partition metadata is retained, so
                        // unanimous absence includes every possible voting
                        // quorum. A concurrent creation observed locally
                        // follows its real partition instead. Membership
                        // changes above invalidate the entire lookup round.
                        if !self.nodes.contains_key(&pending.partition.id)
                            && let Request::Read(operation) = &pending.request
                        {
                            self.application
                                .restore(self.initial.clone())
                                .await?;
                            let result =
                                self.application.read(operation.clone()).await;
                            self.respond(
                                pending.reply,
                                Outcome::capture(result),
                            );
                            continue;
                        }
                        pending.lookup = None;
                        pending.discovery = self.discovered;
                    } else if !lookup.sent {
                        let member = self
                            .members
                            .iter()
                            .find(|member| member.endpoint == self.endpoint)
                            .cloned()
                            .ok_or(ErrorKind::NotFound)?;
                        let destinations: Vec<_> = self
                            .members
                            .iter()
                            .filter(|member| {
                                lookup.remaining.contains(&member.id)
                            })
                            .cloned()
                            .collect();
                        for destination in destinations {
                            let id = pending.id;
                            let round = lookup.round;
                            let peer = destination.id;
                            let packet = Packet::Lookup {
                                member: member.clone(),
                                members: self
                                    .members
                                    .iter()
                                    .map(|member| member.id)
                                    .collect(),
                                partition: pending.partition.id,
                            };
                            self.exchange(
                                destination.endpoint,
                                packet,
                                move |response| Event::Lookup {
                                    id,
                                    round,
                                    peer,
                                    response,
                                },
                            );
                        }
                        lookup.sent = true;
                    }
                }
            }
            waiting.push(pending);
        }
        self.pending = waiting;
        Ok(())
    }

    fn ensure(
        &mut self,
        partition: &Partition,
        operation: &crate::Operation,
    ) -> Result<u64> {
        if let Some(node) = self.nodes.get(&partition.id) {
            if node.record.bootstrap.namespace != operation.namespace
                || node.record.bootstrap.key != operation.key
            {
                return Err(ErrorKind::InvalidData.into());
            }
            return Ok(self.discovered);
        }
        // 교시: "견고성(RAFT)"
        // Discover an existing partition before electing its first voters.
        // The owner keeps receiving peer requests while these RPCs run.
        if self.round == self.discovered {
            self.scan();
        }
        Ok(self.round)
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
    // 요청에서도 90% 가 10ms 내에, 99% 가 20ms 내에, 최악의 경우가
    // 80ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // DNS owns its buffers while the existing owner continues serving its
    // committed view. Only this owner installs a completed discovery result.
    fn discovery(&self) -> Discovery<P> {
        let mut placement = self.placement.clone();
        Box::pin(async move {
            let members = placement.members().await;
            (placement, members)
        })
    }

    fn discovered_members(
        &mut self,
        placement: P,
        members: Result<Vec<Replica>>,
    ) -> bool {
        let Ok(mut members) = members else {
            return false;
        };
        members.sort_unstable_by_key(|replica| replica.id);
        if !members
            .iter()
            .any(|replica| replica.endpoint == self.endpoint)
            && self.drain.is_none()
        {
            return false;
        }
        self.placement = placement;
        let changed = members != self.members;
        if changed {
            self.membership = self.membership.saturating_add(1);
            self.routes.clear();
        }
        let departing: Vec<_> = self.departing.iter().copied().collect();
        for node in self.nodes.values_mut() {
            node.retain_learners(&members, &departing);
        }
        self.departing
            .retain(|id| members.iter().any(|member| member.id == *id));
        self.departed.retain(|id| self.departing.contains(id));
        self.placement
            .exclude(&self.departing.iter().copied().collect::<Vec<_>>());
        if changed
            || ((!self.ready || self.departing.len() != self.departed.len())
                && self.scans.values().all(|scan| scan.complete))
        {
            self.members = members;
            self.scan();
        }
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
        // 실시간성을 보장해라."
        // Recovery repeats the catalog until live peers have admitted this
        // learner and its committed prefix has arrived. An active catalog
        // keeps its pagination and in-flight replies across discovery ticks.
        // Pending departures refresh committed catalog positions as well.
        // Every operation still uses its current durable quorum and state.
        // 교시: "물론 이 역할은 제어 평면이므로 대표가 함"
        // A representative can publish new voting roles without changing
        // the endpoint catalog. Reconcile those roles on every accepted
        // discovery through the existing bounded placement queue.
        true
    }

    fn scan(&mut self) {
        self.round = self.round.saturating_add(1);
        self.scans = self
            .members
            .iter()
            .filter(|replica| {
                replica.endpoint != self.endpoint
                    && !self.departed.contains(&replica.id)
                    && !self
                        .departures
                        .iter()
                        .any(|(member, _)| *member == replica.id)
            })
            .map(|replica| {
                (
                    replica.id,
                    Scan {
                        replica: replica.clone(),
                        after: None,
                        busy: false,
                        complete: false,
                        retry: self.ticks,
                    },
                )
            })
            .collect();
    }

    fn scan_work(&mut self) {
        let Some(member) = self
            .members
            .iter()
            .find(|replica| replica.endpoint == self.endpoint)
            .cloned()
            .or_else(|| self.drain.as_ref().map(|drain| drain.member.clone()))
        else {
            return;
        };
        if self.scans.values().all(|scan| scan.complete) {
            self.discovered = self.round;
            self.catalog_membership = self.membership;
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
            // 연결이 끊기지 않게 하는 것을 포함한다."
            // A complete startup catalog fixes the recovery prefix. Later
            // committed requests keep replicating while this owner joins.
            self.startup.get_or_insert_with(|| self.expected.clone());
        }
        for scan in self.scans.values_mut() {
            if scan.busy || scan.complete || self.ticks < scan.retry {
                continue;
            }
            scan.busy = true;
            let packet = Packet::Catalog {
                member: member.clone(),
                recovering: !self.ready,
                after: scan.after,
            };
            let round = self.round;
            let peer = scan.replica.id;
            let endpoint = scan.replica.endpoint;
            let maximum = self.config.frame_bytes;
            let storage = self.config.storage.clone();
            self.work.push(Box::pin(async move {
                // 교시: "모든 기능이 바로 수행되고"
                // A live peer answers from its resident catalog through its
                // handover. Its complete durable catalog remains available
                // after the peer connection closes. Initial recovery still
                // introduces every learner and receives every member's
                // complete catalog before electing the first voters.
                let response = match transport::exchange(
                    endpoint, packet, maximum,
                )
                .await
                {
                    Ok(response) => Ok(response),
                    Err(error) => {
                        match Storage::catalog(&storage, endpoint).await {
                            Ok(entries) => Ok(Response::Catalog {
                                entries,
                                next: None,
                            }),
                            Err(_) => Err(error),
                        }
                    }
                };
                Event::Catalog {
                    round,
                    peer,
                    response,
                }
            }));
        }
    }

    async fn recovered(
        &mut self,
        peer: NodeId,
        entries: Vec<Catalog>,
    ) -> Result<()> {
        let local = self
            .members
            .iter()
            .find(|replica| replica.endpoint == self.endpoint)
            .cloned()
            .or_else(|| self.drain.as_ref().map(|drain| drain.member.clone()))
            .ok_or(ErrorKind::NotFound)?;
        for entry in entries {
            let id = entry.bootstrap.partition;
            // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만 맡는다."
            // Retired catalogs retain their durable election records. Their
            // older membership cannot replace newer applied routing metadata
            // when an address is reused by a subsequent instance.
            let applied = self
                .nodes
                .get(&id)
                .map(|node| node.record.journal.base().index)
                .unwrap_or(consts::INITIAL_INDEX);
            let expected = self
                .expected
                .get(&id)
                .map(|position| position.index)
                .unwrap_or(consts::INITIAL_INDEX);
            if entry.committed.index < applied.max(expected) {
                continue;
            }
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // A current voter reports its applied durable membership. Keep
            // this catalog separate from the local term, vote and journal:
            // metadata owners never rewrite consensus from discovery.
            if entry.bootstrap.configuration.contains(peer)
                && self.catalogued.get(&id).is_none_or(|(position, _)| {
                    entry.committed.index > position.index
                })
            {
                self.catalogued.insert(
                    id,
                    (entry.committed, entry.bootstrap.configuration.clone()),
                );
            }
            let previous = self.expected.get(&id).copied();
            let expected = self.expected.entry(id).or_default();
            if entry.committed.index > expected.index {
                *expected = entry.committed;
            }
            // A partition first discovered after that catalog still owns
            // its initial committed recovery prefix before readiness.
            if let Some(startup) = &mut self.startup {
                startup.entry(id).or_insert(entry.committed);
            }
            if !self.nodes.contains_key(&id) {
                let mut record = Record::from_bootstrap(
                    entry.bootstrap.clone(),
                    self.initial.clone(),
                )?;
                record.merge(core::slice::from_ref(&local))?;
                let mut node =
                    Node::new(local.id, record, election(&self.config).await?)?;
                if self.handoff.is_some() {
                    node.handoff()?;
                }
                // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는
                // 구조다." An initial voter can elect the first leader when the
                // discovered partition has no committed prefix to recover.
                node.recovering = entry.committed.index > consts::INITIAL_INDEX;
                node.dirty = true;
                // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
                // The first configured voter starts the initial durable
                // election. Other fresh voters receive its RequestVote
                // before starting competing self-votes. Ordinary randomized
                // election timers, persistence and quorum remain intact.
                if !node.recovering
                    && node.record.bootstrap.configuration.incoming().first()
                        == Some(&node.id)
                    && self.handoff.is_none()
                    && self.drain.is_none()
                {
                    node.campaign()?;
                }
                self.nodes.insert(id, node);
            }
            let node = self.nodes.get_mut(&id).ok_or(ErrorKind::NotFound)?;
            if node.record.bootstrap.namespace != entry.bootstrap.namespace
                || node.record.bootstrap.key != entry.bootstrap.key
            {
                return Err(ErrorKind::InvalidData.into());
            }
            // 교시: "견고성(RAFT)"
            // A retired voter keeps its durable term, vote and journal while
            // catching up with the current committed prefix. Current voters
            // retain the ordinary up-to-date-log rule for granting votes.
            if node.record.journal.last().index < expected.index
                && !entry.bootstrap.configuration.contains(node.id)
            {
                node.recovering = true;
            }
            // A fresh learner follows the newest committed membership until
            // its first snapshot arrives, retaining its own term and vote.
            if node.recovering
                && node.record.hard.commit == consts::INITIAL_INDEX
                && node.record.journal.last().index == consts::INITIAL_INDEX
                && previous.is_none_or(|position| {
                    entry.committed.index > position.index
                })
                && node.record.bootstrap.configuration
                    != entry.bootstrap.configuration
            {
                node.record.bootstrap.configuration =
                    entry.bootstrap.configuration;
                node.dirty = true;
            }
            node.dirty |= node.record.merge(&entry.bootstrap.replicas)?;
            let partition = self.placement.locate().await?;
            if partition.id != id {
                return Err(ErrorKind::InvalidData.into());
            }
            let node = self.nodes.get_mut(&id).ok_or(ErrorKind::NotFound)?;
            node.dirty |= node.record.merge(&partition.replicas)?;
            node.desired = partition.replicas;
        }
        Ok(())
    }

    fn catalog(
        &mut self,
        member: Replica,
        recovering: bool,
        after: Option<u64>,
    ) -> Result<Response> {
        // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는
        // 구조다."
        // A joining owner learns completed departures from the same catalog
        // peers that retain the committed records. It can finish discovery
        // while the retired Pod completes its container shutdown.
        if recovering && after.is_none() {
            for retired in self
                .members
                .iter()
                .filter(|replica| self.departed.contains(&replica.id))
            {
                let endpoint = member.endpoint;
                let maximum = self.config.frame_bytes;
                let packet = Packet::Depart {
                    member: retired.clone(),
                    complete: true,
                };
                self.work.push(Box::pin(async move {
                    let _ =
                        transport::exchange(endpoint, packet, maximum).await;
                    Event::Finished
                }));
            }
        }
        let mut entries = Vec::<Catalog>::new();
        let mut size = 0;
        let mut next = None;
        // 교시: "이때 존재하지 않는 링크에 대한 처리 등도 포함한다."
        // Resume at the cursor without visiting earlier partitions again.
        // Every catalog entry and its recovery side effects stay ordered.
        let start = after.map_or(Unbounded, Excluded);
        for (_, node) in self.nodes.range_mut((start, Unbounded)) {
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
            // 실시간성을 보장해라."
            // Existing catalog cursors bound one owner's background work.
            // The next page retains every partition and committed position
            // while ordinary request admission runs between pages.
            if entries.len() == consts::CATALOG_ENTRIES {
                next = entries.last().map(|entry| entry.bootstrap.partition);
                break;
            }
            let entry = Catalog {
                bootstrap: node.bootstrap(None)?,
                committed: node.record.journal.base(),
            };
            let bytes = serde_json::to_vec(&entry)?.len();
            if bytes > self.config.frame_bytes / consts::FRAME_PAYLOAD_DIVISOR {
                return Err(ErrorKind::InvalidData.into());
            }
            if size + bytes
                > self.config.frame_bytes / consts::FRAME_PAYLOAD_DIVISOR
            {
                next = entries.last().map(|entry| entry.bootstrap.partition);
                break;
            }
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // Withdrawal retains the member's existing replication owners
            // through its final commit acknowledgement. Catalog reads leave
            // that ownership intact until the departure completes.
            if !self.departing.contains(&member.id) {
                // 교시: "고가용성(샤딩)과 견고성(RAFT)"
                // Catalog metadata locates every shard. Only its current
                // voters and assigned successors recover application bytes;
                // other members forward through the ordinary quorum path.
                let assigned =
                    node.record.bootstrap.configuration.contains(member.id)
                        || node.record.configuration()?.contains(member.id)
                        || node.desired.iter().any(|peer| peer.id == member.id);
                node.learner(member.clone(), recovering && assigned)?;
            }
            size += bytes;
            entries.push(entry);
        }
        Ok(Response::Catalog { entries, next })
    }

    async fn prepare(&mut self) -> Result<()> {
        let requests: Vec<_> = self
            .pending
            .iter()
            .filter(|pending| {
                pending.lookup.is_none()
                    && pending.discovery <= self.discovered
                    && self.discovered != 0
                    && !self.nodes.contains_key(&pending.partition.id)
            })
            .map(|pending| pending.request.operation().clone())
            .collect();
        for operation in requests {
            let partition = self.placement.locate().await?;
            if self.nodes.contains_key(&partition.id) {
                continue;
            }
            let record = Record::new(
                partition.clone(),
                &operation,
                self.initial.clone(),
            )?;
            let id = local_id(&record.bootstrap, self.endpoint);
            let mut node =
                Node::new(id, record, election(&self.config).await?)?;
            if self.handoff.is_some() {
                node.handoff()?;
            }
            node.dirty = true;
            // 교시: "모든 기능이 바로 수행되고"
            // All creation paths select the same initial candidate. Its
            // term and vote still reach storage before any election RPC.
            if node.record.configuration()?.incoming().first() == Some(&node.id)
            {
                node.campaign()?;
            }
            self.nodes.insert(partition.id, node);
        }
        Ok(())
    }

    fn readiness(&mut self) -> Result<()> {
        // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시
        // 부하 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
        // Established, recovered members retain their accepted readiness.
        // A newly recovering partition still follows the complete check.
        if self.ready
            && self.nodes.iter().all(|(id, node)| {
                !node.recovering
                    || (!node.record.bootstrap.configuration.contains(node.id)
                        && !node.desired.iter().any(|peer| peer.id == node.id))
                    || remote_configuration(
                        node,
                        self.expected.get(id),
                        self.catalogued.get(id),
                    )
                    .is_some()
            })
        {
            return Ok(());
        }
        let mut recovered = self.discovered != 0;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
        // 연결이 끊기지 않게 하는 것을 포함한다."
        // A joining replica completes known departures before its first
        // readiness response lets the Deployment retire another owner.
        // Established replicas keep serving through these transitions.
        recovered &= self
            .departing
            .iter()
            .all(|member| self.departed.contains(member));
        for (id, node) in &mut self.nodes {
            let reached = self
                .startup
                .as_ref()
                .and_then(|startup| startup.get(id))
                .is_none_or(|position| {
                    node.record.journal.base().index >= position.index
                });
            // 교시: "견고성(RAFT)"
            // Elections use the durable log, including entries awaiting a
            // commit notification. Service readiness still requires replay.
            let durable = self.expected.get(id).is_none_or(|position| {
                node.record.journal.last().index >= position.index
            });
            let configuration = &node.record.bootstrap.configuration;
            let mut desired: Vec<_> =
                node.desired.iter().map(|replica| replica.id).collect();
            desired.sort_unstable();
            let committed = configuration.outgoing().is_empty()
                && configuration.incoming() == desired;
            if durable
                && node.record.journal.last().index > consts::INITIAL_INDEX
            {
                node.recovering = false;
            }
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // Readiness waits for each locally owned shard's durable prefix
            // and membership. Metadata-only shards keep forwarding to their
            // real voters; existing local records remain intact on disk.
            if (configuration.contains(node.id) || desired.contains(&node.id))
                && remote_configuration(
                    node,
                    self.expected.get(id),
                    self.catalogued.get(id),
                )
                .is_none()
            {
                recovered &= reached && committed;
            }
        }
        // 교시: "견고성(RAFT)"
        // The readiness endpoint opens the product's traffic only after the
        // discovered state and the new voting membership reach stable storage.
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." The next existing catalog round announces
        // completed recovery. Peers release temporary learner
        // replication while retaining every voter, pending departure
        // and the ordinary configured replication factor.
        if !self.ready && recovered {
            for scan in self.scans.values_mut() {
                if !scan.busy {
                    scan.complete = false;
                    scan.after = None;
                }
            }
        }
        self.ready |= recovered;
        Ok(())
    }

    async fn tick(&mut self) -> Result<()> {
        self.ticks = self.ticks.saturating_add(1);
        let mut random = [0; consts::ENTROPY_BYTES];
        builtins::clock::fill_random(&mut random).await?;
        let random = u64::from_le_bytes(random);
        for (partition, node) in &mut self.nodes {
            node.tick(&self.config, random ^ partition ^ node.id)?;
        }
        if self.ticks % self.config.placement_ticks == 0 {
            if self.discovery.is_none() {
                self.discovery = Some(self.discovery());
            }
        }
        Ok(())
    }

    async fn event(&mut self, event: Event) -> Result<()> {
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        // Retain the failing control event without exposing application data.
        let kind = match &event {
            Event::Exchanged { event, .. } => mem::discriminant(&**event),
            event => mem::discriminant(event),
        };
        let result = self.process_event(event).await;
        if let Err(error) = &result {
            diagnostic(&format!(
                "{} {:?}: {}\n",
                consts::OWNER_EVENT_DIAGNOSTIC,
                kind,
                error,
            ))
            .await;
        }
        result
    }

    async fn process_event(&mut self, event: Event) -> Result<()> {
        // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
        // wasm-direct-core task spawn + pipe2"
        // Only this owner receives, lends and retires peer connections.
        let event = match event {
            Event::Exchanged {
                endpoint,
                socket,
                event,
            } => {
                if let Some(socket) = socket {
                    let retired = self.members.iter().any(|member| {
                        member.endpoint == endpoint
                            && self.departed.contains(&member.id)
                    });
                    let connections =
                        self.connections.entry(endpoint).or_default();
                    if !self.stopping
                        && !retired
                        && connections.len() < consts::WORKERS_PER_QUEUE
                    {
                        connections.push(socket);
                    } else {
                        self.control.push(Box::pin(async move {
                            let _ = socket.socket.close().await;
                            Event::Finished
                        }));
                    }
                }
                *event
            }
            event => event,
        };
        match event {
            Event::Exchanged { .. } => unreachable!(),
            Event::Probe {
                socket,
                received,
                drain,
                handoff,
            } => {
                if !received {
                    let _ = socket.close().await;
                } else if drain {
                    self.begin_drain(socket)?;
                } else if handoff {
                    self.handoff.get_or_insert_with(Vec::new).push(socket);
                } else {
                    self.probe_response(
                        socket,
                        self.ready
                            && self.drain.is_none()
                            && self.handoff.is_none(),
                    );
                }
                Ok(())
            }
            Event::Shutdown(result) => {
                result?;
                self.settled = true;
                Ok(())
            }
            Event::Lookup {
                id,
                round,
                peer,
                response,
            } => {
                let Some(index) = self.pending.iter().position(|pending| {
                    pending.id == id
                        && pending
                            .lookup
                            .as_ref()
                            .is_some_and(|lookup| lookup.round == round)
                }) else {
                    return Ok(());
                };
                match response {
                    Ok(Response::Lookup { entry, ready: true }) => {
                        if let Some(entry) = entry {
                            let pending = &self.pending[index];
                            let operation = pending.request.operation();
                            if entry.bootstrap.partition != pending.partition.id
                                || entry.bootstrap.namespace
                                    != operation.namespace
                                || entry.bootstrap.key != operation.key
                            {
                                let pending = self.pending.remove(index);
                                self.fail(pending.reply, Failure::InvalidData);
                                return Ok(());
                            }
                            self.recovered(peer, Vec::from([entry])).await?;
                        }
                        self.pending[index]
                            .lookup
                            .as_mut()
                            .unwrap()
                            .remaining
                            .remove(&peer);
                    }
                    _ => {
                        let mut pending = self.pending.remove(index);
                        pending.lookup = None;
                        match self.ensure(
                            &pending.partition,
                            pending.request.operation(),
                        ) {
                            Ok(discovery) => {
                                pending.discovery = discovery;
                                self.pending.push(pending);
                            }
                            Err(error) => self
                                .fail(pending.reply, Failure::capture(&error)),
                        }
                    }
                }
                Ok(())
            }
            Event::Departure {
                peer,
                complete,
                response,
            } => {
                if let Some(drain) = &mut self.drain
                    && let Some(peer) = drain.peers.get_mut(&peer)
                {
                    peer.busy = false;
                    peer.retry =
                        self.ticks.saturating_add(consts::PEER_RETRY_TICKS);
                    if matches!(response, Ok(Response::Departed)) {
                        peer.prepared = true;
                        peer.complete |= complete;
                    }
                }
                Ok(())
            }
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
            // 구성해 처리해야 한다."
            // Placement shares the owner's bounded admission with submitted
            // requests. Each partition still commits its own membership;
            // one queued pass retains all remaining partitions.
            Event::Placement(mut partitions) => {
                if partitions.len() > consts::ADMISSION_BATCH {
                    let remaining =
                        partitions.split_off(consts::ADMISSION_BATCH);
                    self.work.push(Box::pin(core::future::ready(
                        Event::Placement(remaining),
                    )));
                } else {
                    self.placing = false;
                }
                for id in partitions {
                    if let Ok(partition) = self.placement.locate().await {
                        if partition.id != id {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        // 교시: "언제든지 다른 인스턴스가 생성 혹은 삭제되어
                        // 업무 공간이 달라지더라도 즉시 새로운 업무를 맡을 수
                        // 있도록 하는 것을 원칙으로 함"
                        // A configuration whose discovered voters hold no
                        // quorum has lost every owner able to commit it. The
                        // current cohort opens the partition again from its
                        // placement and keeps the durable term.
                        let present: Vec<_> = self
                            .members
                            .iter()
                            .map(|member| member.id)
                            .collect();
                        let node = self
                            .nodes
                            .get_mut(&id)
                            .ok_or(ErrorKind::NotFound)?;
                        if !node.record.configuration()?.has_quorum(&present) {
                            let mut record = Record::from_bootstrap(
                                Bootstrap {
                                    partition: id,
                                    namespace: node
                                        .record
                                        .bootstrap
                                        .namespace
                                        .clone(),
                                    key: node.record.bootstrap.key.clone(),
                                    configuration: membership(
                                        &partition.replicas,
                                        Vec::new(),
                                    )?,
                                    replicas: partition.replicas.clone(),
                                },
                                self.initial.clone(),
                            )?;
                            record.hard.term = node.record.hard.term;
                            let local =
                                local_id(&record.bootstrap, self.endpoint);
                            let mut fresh = Node::new(
                                local,
                                record,
                                election(&self.config).await?,
                            )?;
                            fresh.dirty = true;
                            if fresh.record.configuration()?.incoming().first()
                                == Some(&fresh.id)
                                && self.handoff.is_none()
                                && self.drain.is_none()
                            {
                                fresh.campaign()?;
                            }
                            self.expected.remove(&id);
                            self.catalogued.remove(&id);
                            if let Some(startup) = &mut self.startup {
                                startup.remove(&id);
                            }
                            self.nodes.insert(id, fresh);
                            continue;
                        }
                        if node.desired != partition.replicas {
                            node.dirty |=
                                node.record.merge(&partition.replicas)?;
                            node.desired = partition.replicas;
                            node.id =
                                local_id(&node.record.bootstrap, self.endpoint);
                        }
                    }
                }
                Ok(())
            }
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
            // 구성해 처리해야 한다."
            // Withdrawal shares bounded admission with live requests. Its
            // completion still waits for every partition's durable membership.
            Event::Withdrawal {
                member,
                mut partitions,
            } => {
                if partitions.len() > consts::ADMISSION_BATCH {
                    let remaining =
                        partitions.split_off(consts::ADMISSION_BATCH);
                    self.work.push(Box::pin(core::future::ready(
                        Event::Withdrawal {
                            member,
                            partitions: remaining,
                        },
                    )));
                } else {
                    self.withdrawing.remove(&member);
                }
                for id in partitions {
                    let partition = self.placement.locate().await?;
                    if partition.id != id {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    let node =
                        self.nodes.get_mut(&id).ok_or(ErrorKind::NotFound)?;
                    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
                    // The retiring voter remains a replication recipient until
                    // it acknowledges its final committed configuration.
                    if let Some(replica) = node
                        .record
                        .bootstrap
                        .replicas
                        .iter()
                        .find(|replica| replica.id == member)
                        .cloned()
                    {
                        node.learner(replica, true)?;
                    }
                    node.dirty |= node.record.merge(&partition.replicas)?;
                    node.desired = partition.replicas;
                }
                Ok(())
            }
            Event::Catalog {
                round,
                peer,
                response,
            } => {
                if round != self.round {
                    return Ok(());
                }
                let Some(scan) = self.scans.get_mut(&peer) else {
                    return Ok(());
                };
                scan.busy = false;
                scan.retry =
                    self.ticks.saturating_add(consts::PEER_RETRY_TICKS);
                if let Ok(Response::Catalog { mut entries, next }) = response {
                    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
                    // 구성해 처리해야 한다."
                    // Catalog recovery shares bounded owner admission with
                    // requests and peer messages. Keep this scan busy until
                    // its final entry reaches the same exclusive owner.
                    if entries.len() > consts::ADMISSION_BATCH {
                        let remaining =
                            entries.split_off(consts::ADMISSION_BATCH);
                        scan.busy = true;
                        self.work.push(Box::pin(core::future::ready(
                            Event::Catalog {
                                round,
                                peer,
                                response: Ok(Response::Catalog {
                                    entries: remaining,
                                    next,
                                }),
                            },
                        )));
                    } else {
                        scan.after = next;
                        scan.complete = next.is_none();
                        scan.retry = self.ticks;
                    }
                    self.recovered(peer, entries).await?;
                }
                Ok(())
            }
            Event::Received {
                socket,
                packet: Ok(packet),
            } => self.receive(socket, packet).await,
            Event::Received {
                socket,
                packet: Err(error),
            } => {
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::ConnectionReset
                        | ErrorKind::TimedOut
                ) {
                    let _ = socket.close().await;
                } else {
                    self.response(
                        socket,
                        Response::Failure(Failure::capture(&error)),
                    );
                }
                Ok(())
            }
            Event::Peer {
                partition,
                from,
                to,
                response,
            } => {
                self.busy.remove(&(partition, to));
                if let Some(active) = self.active.get_mut(&to) {
                    *active -= 1;
                }
                if let Some(node) = self.nodes.get_mut(&partition) {
                    if let Ok(Response::Peer(envelope)) = response {
                        if envelope.to == from && envelope.from == to {
                            node.handle(
                                to,
                                envelope.message,
                                self.config.snapshot_bytes,
                            )?;
                        }
                    }
                }
                Ok(())
            }
            Event::Read {
                partition,
                round,
                from,
                to,
                response,
            } => {
                let mut acknowledged = None;
                if let Some(node) = self.nodes.get_mut(&partition)
                    && let Ok(Response::Peer(envelope)) = response
                    && envelope.to == from
                    && envelope.from == to
                {
                    // A higher term takes effect even after its read has
                    // completed. The normal owner persists it before replying.
                    acknowledged = node.read_reply(envelope.message);
                }
                if let Some(read) = self.reads.get_mut(&partition)
                    && read.id == round
                {
                    read.active.remove(&to);
                    if acknowledged == Some(read.term)
                        && !read.acknowledgements.contains(&to)
                    {
                        read.acknowledgements.push(to);
                    }
                }
                Ok(())
            }
            Event::Forward {
                id,
                endpoint,
                response,
            } => {
                let Some(index) =
                    self.pending.iter().position(|pending| pending.id == id)
                else {
                    return Ok(());
                };
                self.pending[index].forwarding.remove(&endpoint);
                let disconnected =
                    response.as_ref().err().is_some_and(|error| {
                        matches!(
                            error.kind(),
                            ErrorKind::ConnectionRefused
                                | ErrorKind::ConnectionReset
                                | ErrorKind::BrokenPipe
                                | ErrorKind::UnexpectedEof
                        )
                    });
                match response {
                    Ok(Response::Redirect(endpoint)) => {
                        let pending = &mut self.pending[index];
                        self.routes.remove(&pending.partition.id);
                        pending.redirect = endpoint
                            .filter(|endpoint| *endpoint != self.endpoint);
                    }
                    Ok(Response::Result(outcome)) => {
                        let pending = self.pending.remove(index);
                        self.routes.insert(pending.partition.id, endpoint);
                        self.respond(pending.reply, outcome);
                    }
                    // 교시: "견고성(RAFT)"
                    // A peer's uncommitted failure keeps the original request
                    // identity, payload and deadline with its submitting owner.
                    Ok(Response::Failure(
                        Failure::TimedOut
                        | Failure::Interrupted
                        | Failure::BrokenPipe,
                    ))
                    | Err(_) => {
                        let pending = &mut self.pending[index];
                        if self.routes.get(&pending.partition.id)
                            == Some(&endpoint)
                        {
                            self.routes.remove(&pending.partition.id);
                        }
                        pending.redirect = None;
                        // 교시: "모든 기능이 바로 수행되고"
                        // A lost connection to the still-known leader starts
                        // the ordinary election for this submitted request.
                        // Persisted votes and both joint quorums still decide
                        // it.
                        if disconnected
                            && let Some(node) =
                                self.nodes.get_mut(&pending.partition.id)
                            && node.role == Role::Follower
                            && !node.recovering
                            && node.record.configuration()?.contains(node.id)
                            && node
                                .leader
                                .and_then(|id| node.record.endpoint(id))
                                == Some(endpoint)
                        {
                            node.campaign()?;
                        }
                    }
                    Ok(Response::Failure(error)) => {
                        let pending = self.pending.remove(index);
                        self.fail(pending.reply, error);
                    }
                    Ok(
                        Response::Peer(_)
                        | Response::Catalog { .. }
                        | Response::Lookup { .. }
                        | Response::Departed,
                    ) => {
                        let pending = self.pending.remove(index);
                        self.fail(pending.reply, Failure::InvalidData);
                    }
                }
                Ok(())
            }
            Event::Finished => Ok(()),
            Event::Responded(socket) => {
                self.responses -= 1;
                if let Some(socket) = socket {
                    if self.stopping {
                        let _ = socket.close().await;
                    } else {
                        self.receive_socket(socket);
                    }
                }
                Ok(())
            }
        }
    }

    async fn receive(&mut self, socket: OwnedFd, packet: Packet) -> Result<()> {
        match packet {
            Packet::Depart { member, complete } => {
                self.withdraw(member.id);
                if complete {
                    // 교시: "견고성(RAFT)"
                    // The completed sender has handed over its catalog.
                    // Remaining peers supply that catalog, while this owner
                    // still waits for its own committed exclusion before ACK.
                    self.scans.remove(&member.id);
                    self.departures.push((member.id, socket));
                } else {
                    self.response(socket, Response::Departed);
                }
                Ok(())
            }
            Packet::Catalog {
                member,
                recovering,
                after,
            } => {
                let response = match self.catalog(member, recovering, after) {
                    Ok(response) => response,
                    Err(error) => Response::Failure(Failure::capture(&error)),
                };
                self.response(socket, response);
                Ok(())
            }
            Packet::Request {
                id,
                partition,
                request,
            } => {
                if let Err(error) = request.control() {
                    self.response(
                        socket,
                        Response::Failure(Failure::capture(&error)),
                    );
                    return Ok(());
                }
                let lookup = self.lookup(&partition, &request);
                let discovery = if lookup.is_some() {
                    Ok(self.discovered)
                } else {
                    self.ensure(&partition, request.operation())
                };
                match discovery {
                    Err(error) => {
                        self.response(
                            socket,
                            Response::Failure(Failure::capture(&error)),
                        );
                    }
                    Ok(discovery) => {
                        self.pending.push(Pending {
                            id,
                            partition,
                            request,
                            reply: Reply::Remote(socket),
                            expires: self
                                .ticks
                                .saturating_add(self.config.request_ticks),
                            forwarding: BTreeSet::new(),
                            redirect: None,
                            attempted: BTreeSet::new(),
                            discovery,
                            lookup,
                        });
                    }
                }
                Ok(())
            }
            Packet::Lookup {
                member,
                members,
                partition,
            } => {
                let ready = self.lookup_ready()
                    && members
                        .iter()
                        .copied()
                        .eq(self.members.iter().map(|member| member.id));
                let entry = if let Some(node) = self.nodes.get_mut(&partition) {
                    let entry = Catalog {
                        bootstrap: node.bootstrap(None)?,
                        committed: node.record.journal.base(),
                    };
                    // Preserve the ordinary catalog's learner registration
                    // for this already recovered requesting member only.
                    if !self.departing.contains(&member.id) {
                        node.learner(member, false)?;
                    }
                    Some(entry)
                } else {
                    None
                };
                self.response(socket, Response::Lookup { entry, ready });
                Ok(())
            }
            Packet::Peer {
                bootstrap,
                envelope,
            } => {
                let response = self.peer(bootstrap, envelope).await;
                match response {
                    Ok(response) => {
                        // 교시: "견고성(RAFT)"
                        // The owned reply waits in deliveries. drive persists
                        // term, vote, entries, commit and snapshot before
                        // releasing any of these replies to the eDMA queue.
                        self.response(socket, response);
                    }
                    Err(error) => {
                        self.flush().await?;
                        self.response(
                            socket,
                            Response::Failure(Failure::capture(&error)),
                        );
                    }
                }
                Ok(())
            }
        }
    }

    async fn peer(
        &mut self,
        bootstrap: Bootstrap,
        envelope: Envelope,
    ) -> Result<Response> {
        let partition = bootstrap.partition;
        let id = local_id(&bootstrap, self.endpoint);
        if id == 0 || id != envelope.to {
            return Err(ErrorKind::InvalidInput.into());
        }
        if !self.nodes.contains_key(&partition) {
            let record = Record::from_bootstrap(
                bootstrap.clone(),
                self.initial.clone(),
            )?;
            let mut node =
                Node::new(id, record, election(&self.config).await?)?;
            node.dirty = true;
            self.nodes.insert(partition, node);
        }
        let node = self.nodes.get_mut(&partition).ok_or(ErrorKind::NotFound)?;
        if self.handoff.is_some() {
            node.handoff()?;
        }
        if node.record.bootstrap.namespace != bootstrap.namespace
            || node.record.bootstrap.key != bootstrap.key
        {
            return Err(ErrorKind::InvalidData.into());
        }
        node.dirty |= node.record.merge(&bootstrap.replicas)?;
        node.id = id;
        let reply = node
            .handle(
                envelope.from,
                envelope.message,
                self.config.snapshot_bytes,
            )?
            .ok_or(ErrorKind::InvalidInput)?;
        Ok(Response::Peer(Envelope {
            from: id,
            to: envelope.from,
            message: reply,
        }))
    }

    async fn flush(&mut self) -> Result<()> {
        if self.nodes.values().any(|node| node.dirty) {
            // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해
            // 처리해야 한다."
            // Submitted transport work retains its buffers and keeps polling
            // while the journal is written. Its completed events reach the
            // owner only after persistence, before later consensus responses.
            let mut completed = Vec::new();
            let mut controls = Vec::new();
            let saved = {
                let saved = self.storage.save(&self.nodes).fuse();
                futures::pin_mut!(saved);
                loop {
                    let work = async {
                        if self.work.is_empty() {
                            core::future::pending().await
                        } else {
                            self.work.next().await.unwrap_or(Event::Finished)
                        }
                    }
                    .fuse();
                    let control = async {
                        if self.control.is_empty() {
                            core::future::pending().await
                        } else {
                            self.control.next().await.unwrap_or(Event::Finished)
                        }
                    }
                    .fuse();
                    futures::pin_mut!(work, control);
                    futures::select_biased! {
                        result = saved => break result,
                        event = control => controls.push(event),
                        event = work => completed.push(event),
                    }
                }
            };
            for event in completed {
                self.work.push(Box::pin(core::future::ready(event)));
            }
            for event in controls {
                self.control.push(Box::pin(core::future::ready(event)));
            }
            saved?;
            for node in self.nodes.values_mut() {
                node.persisted = node.record.hard;
                node.dirty = false;
            }
        }
        Ok(())
    }

    async fn apply(&mut self) -> Result<()> {
        for node in self.nodes.values_mut() {
            while node.record.journal.base().index < node.record.hard.commit {
                let index =
                    node.record.journal.base().index + consts::FIRST_INDEX;
                let entry = node
                    .record
                    .journal
                    .entry(index)
                    .ok_or(ErrorKind::InvalidData)?
                    .clone();
                match serde_json::from_slice::<Command>(&entry.payload)? {
                    Command::Barrier => {}
                    Command::Configure {
                        configuration,
                        replicas,
                    } => {
                        node.record.merge(&replicas)?;
                        node.record.bootstrap.configuration = configuration;
                    }
                }
                node.retain_applied(entry);
                node.record
                    .journal
                    .compact(index)
                    .map_err(|_| ErrorKind::InvalidData)?;
                node.dirty = true;
            }
            node.acknowledge_applied()?;
        }
        Ok(())
    }

    async fn drive(&mut self) -> Result<()> {
        self.scan_work();
        self.lookup_work().await?;
        self.prepare().await?;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A departing voter keeps voting and replicating its durable log while
        // the successor's ordinary election owns all further proposals.
        if self.handoff.is_some() || self.drain.is_some() {
            for node in self.nodes.values_mut() {
                node.handoff()?;
            }
        }
        loop {
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
            // 실시간성을 보장해라."
            // The committed state transition updates this owner's memory.
            // Persist its term, vote, log, applied state and outcome together
            // before releasing any queued reply. Established-term append I/O
            // can overlap the next local journal write below.
            self.apply().await?;
            self.flush().await?;
            self.complete_reads().await?;
            self.dispatch()?;
            for node in self.nodes.values_mut() {
                node.reconfigure()?;
            }
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
            // 실시간성을 보장해라."
            // An established term submits peer appends alongside its local
            // journal write. flush retains received acknowledgements until
            // local persistence completes; committed responses still follow
            // the durable applied state. A new term waits for its vote flush.
            if self.nodes.values().any(|node| node.dirty) {
                self.queue_replication(true)?;
                self.replicate()?;
            }
            self.flush().await?;
            if self.nodes.values().all(|node| {
                node.record.journal.base().index == node.record.hard.commit
            }) {
                break;
            }
        }
        self.readiness()?;
        self.finish_departures()?;
        self.drain_work()?;
        self.handoff_work();
        self.confirm_reads()?;
        self.complete_reads().await?;
        self.deliver();
        self.queue_replication(false)?;
        self.replicate()?;
        Ok(())
    }

    fn queue_replication(&mut self, stable_term: bool) -> Result<()> {
        let maximum = self.config.frame_bytes;
        for (partition, node) in &mut self.nodes {
            if stable_term
                && (node.record.hard.term != node.persisted.term
                    || node.record.hard.voted_for != node.persisted.voted_for)
            {
                continue;
            }
            for mut envelope in node.outbound(maximum, |to| {
                !self.busy.contains(&(*partition, to))
            })? {
                // 교시: "견고성(RAFT)"
                // Overlapped appends advertise only the persisted commit.
                // New entries still require the complete configured quorum
                // and local journal flush before application replies leave.
                if stable_term
                    && let Message::Append { commit, .. } =
                        &mut envelope.message
                {
                    *commit = (*commit).min(node.persisted.commit);
                }
                let key = (*partition, envelope.to);
                let endpoint = node
                    .record
                    .endpoint(envelope.to)
                    .ok_or(ErrorKind::NotFound)?;
                self.busy.insert(key);
                self.replication.push_back(Replication {
                    partition: *partition,
                    endpoint,
                    bootstrap: node.bootstrap(Some(envelope.to))?,
                    envelope,
                });
            }
        }
        Ok(())
    }

    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    // The consensus owner submits each peer's queue independently. This keeps
    // simultaneous partition handovers within the receiving owner's admission
    // queue while preserving every queued message and its durable prefix.
    fn replicate(&mut self) -> Result<()> {
        if self.replication.is_empty() {
            return Ok(());
        }
        let capacity =
            consts::WORKERS_PER_QUEUE.min(self.config.queue_capacity as usize);
        // 교시: "모든 기능이 바로 수행되고"
        // Submitted requests keep their original response owners during
        // handover. Admit their queued replication before background catch-up;
        // every already-submitted eDMA exchange retains its owned frame.
        // The successor's transfer and election also precede catch-up while
        // the original requester still belongs to the retiring leader.
        let requests: BTreeSet<_> = self
            .pending
            .iter()
            .map(|pending| pending.partition.id)
            .collect();
        self.replication
            .make_contiguous()
            .sort_by_key(|replication| {
                (
                    !requests.contains(&replication.partition),
                    !matches!(
                        replication.envelope.message,
                        Message::RequestVote { .. } | Message::Transfer { .. }
                    ),
                )
            });
        let mut waiting = VecDeque::new();
        while let Some(replication) = self.replication.pop_front() {
            let from = replication.envelope.from;
            let to = replication.envelope.to;
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // Unsubmitted work follows the owner's current role and peers.
            // Submitted eDMA exchanges keep their descriptors until completion.
            if !self
                .nodes
                .get(&replication.partition)
                .ok_or(ErrorKind::NotFound)?
                .replication_target(to)?
            {
                self.busy.remove(&(replication.partition, to));
                continue;
            }
            let active = self.active.entry(to).or_default();
            if *active >= capacity {
                waiting.push_back(replication);
                continue;
            }
            *active += 1;
            self.exchange(
                replication.endpoint,
                Packet::Peer {
                    bootstrap: replication.bootstrap,
                    envelope: replication.envelope,
                },
                move |response| Event::Peer {
                    partition: replication.partition,
                    from,
                    to,
                    response,
                },
            );
        }
        self.replication = waiting;
        Ok(())
    }

    fn dispatch(&mut self) -> Result<()> {
        let mut waiting = Vec::new();
        for mut pending in mem::take(&mut self.pending) {
            let Some(node) = self.nodes.get_mut(&pending.partition.id) else {
                if self.ticks >= pending.expires {
                    self.fail(pending.reply, Failure::TimedOut);
                } else {
                    waiting.push(pending);
                }
                continue;
            };
            if self.ticks >= pending.expires {
                self.fail(pending.reply, Failure::TimedOut);
                continue;
            }
            // 교시: "모든 기능이 바로 수행되고"
            // A retiring non-voter can discover this empty partition first.
            // Its forwarded request starts the initial voter's ordinary
            // election; drive persists the term and vote before sending RPCs.
            if node.record.hard.term == consts::INITIAL_TERM
                && node.record.journal.last().index == consts::INITIAL_INDEX
                && !node.recovering
                && node.record.configuration()?.incoming().first()
                    == Some(&node.id)
            {
                node.campaign()?;
            }
            if node.role == Role::Leader {
                // 교시: "래프트 알고리즘은 ... 임기를 부여하는 역할"
                // The elected owner answers after its fresh quorum round.
                waiting.push(pending);
                continue;
            } else {
                // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
                // 보장해라." A current voter's committed
                // catalog already identifies a retired metadata
                // copy. Route that copy to those voters without
                // changing its durable term, vote, log or membership.
                let routing = remote_configuration(
                    node,
                    self.expected.get(&pending.partition.id),
                    self.catalogued.get(&pending.partition.id),
                );
                let current = |endpoint: &SocketAddr| {
                    routing.is_none_or(|configuration| {
                        node.record.bootstrap.replicas.iter().any(|replica| {
                            replica.endpoint == *endpoint
                                && configuration.contains(replica.id)
                        })
                    })
                };
                let route = self
                    .routes
                    .get(&pending.partition.id)
                    .copied()
                    .filter(current);
                let leader = node
                    .leader
                    .and_then(|id| node.record.endpoint(id))
                    .filter(current);
                if matches!(&pending.reply, Reply::Remote(_)) {
                    if let Some(leader) = route.or(leader) {
                        let Reply::Remote(socket) = pending.reply else {
                            unreachable!()
                        };
                        self.response(socket, Response::Redirect(Some(leader)));
                        continue;
                    }
                } else if node.role == Role::Follower {
                    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
                    // A completed failed exchange or redirect advances to
                    // another existing replica. The submitting owner retains
                    // the original request, deadline and response queue.
                    // 교시: "모든 기능이 바로 수행되고"
                    // A current follower asks its peers before learning the
                    // new leader. Each copy retains the submitted identity;
                    // remote followers redirect without forwarding it again.
                    let configuration = match routing {
                        Some(configuration) => configuration.clone(),
                        None => node.record.configuration()?,
                    };
                    let destinations: Vec<_> = route
                        .into_iter()
                        .chain(pending.redirect)
                        .chain(leader)
                        .chain(
                            node.record
                                .bootstrap
                                .replicas
                                .iter()
                                .filter(|replica| {
                                    configuration.contains(replica.id)
                                })
                                .map(|replica| replica.endpoint),
                        )
                        .chain(
                            node.desired.iter().map(|replica| replica.endpoint),
                        )
                        .filter(|endpoint| *endpoint != self.endpoint)
                        .filter(current)
                        .collect();
                    let destination = if pending.forwarding.is_empty() {
                        destinations
                            .iter()
                            .copied()
                            .find(|endpoint| {
                                !pending.attempted.contains(endpoint)
                            })
                            .or_else(|| {
                                pending.attempted.clear();
                                destinations.first().copied()
                            })
                    } else if pending.redirect.or(route).or(leader).is_some_and(
                        |endpoint| {
                            node.desired
                                .iter()
                                .any(|replica| replica.endpoint == endpoint)
                                && pending.forwarding.contains(&endpoint)
                        },
                    ) {
                        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
                        // 실시간성을 보장해라."
                        // The current assigned leader owns this in-flight
                        // request. Its response, failure or changed leadership
                        // advances the original request without duplicate work.
                        None
                    } else {
                        // 교시: "모든 기능이 바로 수행되고"
                        // Current replicas can locate the successor while
                        // an earlier exchange retains its eDMA buffers.
                        // Every copy retains the same request identity;
                        // consensus decides its one result and absolute expiry.
                        destinations.iter().copied().find(|endpoint| {
                            !pending.attempted.contains(endpoint)
                        })
                    };
                    if let Some(destination) = destination {
                        let id = pending.id;
                        let packet = Packet::Request {
                            id,
                            partition: pending.partition.clone(),
                            request: pending.request.clone(),
                        };
                        pending.forwarding.insert(destination);
                        pending.attempted.insert(destination);
                        self.exchange(destination, packet, move |response| {
                            Event::Forward {
                                id,
                                endpoint: destination,
                                response,
                            }
                        });
                    }
                }
            }
            waiting.push(pending);
        }
        self.pending = waiting;
        Ok(())
    }

    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // Confirm the current leader after admitting this group. The existing
    // Append exchange preserves term persistence and both joint majorities.
    fn confirm_reads(&mut self) -> Result<()> {
        let mut exchanges = Vec::new();
        // The owner confirms only partitions with admitted read operations.
        // Other partitions retain their independent replication and timers.
        let partitions: BTreeSet<_> = self
            .pending
            .iter()
            .filter(|pending| matches!(&pending.request, Request::Read(_)))
            .map(|pending| pending.partition.id)
            .collect();
        for partition in &partitions {
            let Some(node) = self.nodes.get(partition) else {
                continue;
            };
            let Some(configuration) = node.read_configuration()? else {
                continue;
            };
            if !self.reads.contains_key(partition) {
                let requests: BTreeSet<_> = self
                    .pending
                    .iter()
                    .filter(|pending| {
                        pending.partition.id == *partition
                            && pending.expires > self.ticks
                            && matches!(&pending.request, Request::Read(_))
                    })
                    .map(|pending| pending.id)
                    .collect();
                if requests.is_empty() {
                    continue;
                }
                let id = self.read_sequence;
                self.read_sequence = self
                    .read_sequence
                    .checked_add(consts::FIRST_INDEX)
                    .ok_or(ErrorKind::InvalidData)?;
                self.reads.insert(
                    *partition,
                    ReadRound {
                        id,
                        term: node.record.hard.term,
                        position: node.record.journal.base(),
                        configuration,
                        requests,
                        acknowledgements: Vec::from([node.id]),
                        active: BTreeSet::new(),
                        attempted: BTreeSet::new(),
                        retry: self
                            .ticks
                            .saturating_add(consts::READ_RETRY_TICKS),
                    },
                );
            }
            let read = self.reads.get_mut(partition).unwrap();
            if self.ticks >= read.retry {
                read.attempted.clear();
                read.retry =
                    self.ticks.saturating_add(consts::READ_RETRY_TICKS);
            }
            for replica in &node.record.bootstrap.replicas {
                if replica.id == node.id
                    || !read.configuration.contains(replica.id)
                    || read.acknowledgements.contains(&replica.id)
                    || read.active.contains(&replica.id)
                    || !read.attempted.insert(replica.id)
                {
                    continue;
                }
                read.active.insert(replica.id);
                let partition = *partition;
                let round = read.id;
                let from = node.id;
                let to = replica.id;
                let endpoint = replica.endpoint;
                let packet = Packet::Peer {
                    bootstrap: node.bootstrap(Some(to))?,
                    envelope: Envelope {
                        from,
                        to,
                        message: Message::Append {
                            term: read.term,
                            previous: read.position,
                            entries: Vec::new(),
                            commit: read.position.index,
                        },
                    },
                };
                exchanges.push((endpoint, packet, partition, round, from, to));
            }
        }
        for (endpoint, packet, partition, round, from, to) in exchanges {
            self.exchange(endpoint, packet, move |response| Event::Read {
                partition,
                round,
                from,
                to,
                response,
            });
        }
        Ok(())
    }

    async fn complete_reads(&mut self) -> Result<()> {
        for (partition, read) in mem::take(&mut self.reads) {
            let Some(node) = self.nodes.get(&partition) else {
                continue;
            };
            if node.record.hard.term != read.term
                || node.read_configuration()?.as_ref()
                    != Some(&read.configuration)
                || node.record.journal.base().index < read.position.index
            {
                continue;
            }
            if !read.configuration.has_quorum(&read.acknowledgements) {
                if self.pending.iter().any(|pending| {
                    read.requests.contains(&pending.id)
                        && pending.expires > self.ticks
                }) {
                    self.reads.insert(partition, read);
                }
                continue;
            }
            // This snapshot is the committed application state after the
            // fresh quorum confirmation. Previous durable records remain
            // intact; an immutable read adds no state mutation to the log.
            self.application
                .restore(node.record.snapshot.application.clone())
                .await?;
            let representative = node.id;
            let term = node.record.hard.term;
            let mut desired: Vec<_> =
                node.desired.iter().map(|replica| replica.id).collect();
            desired.sort_unstable();
            let established = read.configuration.outgoing().is_empty()
                && node.record.bootstrap.configuration == read.configuration
                && read.configuration.incoming() == desired;
            let mut waiting = Vec::new();
            for pending in mem::take(&mut self.pending) {
                if pending.partition.id == partition
                    && pending.expires > self.ticks
                    && read.requests.contains(&pending.id)
                    && let Request::Read(operation) = &pending.request
                {
                    // 교시: "대표가 사라졌을 때 즉시 재선출하는 역할만
                    // 맡는다." Placement readiness confirms the committed
                    // replacement voters through this same fresh quorum.
                    let result = async {
                        if !operation.payload.is_empty() {
                            let expected: Vec<crate::NodeId> =
                                serde_json::from_slice(&operation.payload)?;
                            if !established
                                || read.configuration.incoming() != expected
                            {
                                return Err(ErrorKind::Interrupted.into());
                            }
                        }
                        self.application
                            .read_at(operation.clone(), representative, term)
                            .await
                    }
                    .await;
                    self.respond(pending.reply, Outcome::capture(result));
                } else {
                    waiting.push(pending);
                }
            }
            self.pending = waiting;
        }
        Ok(())
    }

    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    fn withdraw(&mut self, member: NodeId) {
        if self.departing.insert(member) {
            self.placement
                .exclude(&self.departing.iter().copied().collect::<Vec<_>>());
            self.withdrawing.insert(member);
            let partitions = self.nodes.keys().copied().collect();
            self.work
                .push(Box::pin(core::future::ready(Event::Withdrawal {
                    member,
                    partitions,
                })));
        }
    }

    fn withdrawn(&self, member: NodeId) -> Result<bool> {
        if self.withdrawing.contains(&member) {
            return Ok(false);
        }
        for (id, node) in &self.nodes {
            let committed = &node.record.bootstrap.configuration;
            let current = node.record.configuration()?;
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // A shard's actual voters commit retirement. An owner retaining
            // only routing metadata waits for that durable catalog position;
            // its old local record remains intact. Current or assigned voters
            // still require their own applied log below before acknowledging.
            if remote_configuration(
                node,
                self.expected.get(id),
                self.catalogued.get(id),
            )
            .is_some_and(|configuration| !configuration.contains(member))
            {
                continue;
            }
            // Both sides of any committed joint membership must exclude the
            // retiring member. A later join has its own durable quorum and
            // does not extend that member's request ownership.
            if committed.contains(member)
                || current.contains(member)
                || node.record.journal.base().index != node.record.hard.commit
            {
                return Ok(false);
            }
        }
        Ok(self.discovered != 0)
    }

    fn begin_drain(&mut self, socket: OwnedFd) -> Result<()> {
        if self.drain.is_none() {
            let member = self
                .members
                .iter()
                .find(|member| member.endpoint == self.endpoint)
                .cloned()
                .ok_or(ErrorKind::NotFound)?;
            self.withdraw(member.id);
            self.drain = Some(Drain {
                member,
                peers: BTreeMap::new(),
                replies: Vec::new(),
                handed_over: false,
            });
        }
        self.drain.as_mut().unwrap().replies.push(socket);
        Ok(())
    }

    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    // Keep membership and journal ownership unchanged. The HTTP completion
    // follows the successor's election, applied durable prefix and every
    // request already owned by this member. Later follower entries belong
    // to that elected successor and keep replicating during the handover.
    fn handoff_work(&mut self) {
        if !self.ready
            || !self.pending.is_empty()
            || self.responses != 0
            || self.nodes.values().any(|node| {
                node.role != Role::Follower
                    || node.leader.is_none_or(|leader| leader == node.id)
                    || node.record.journal.base().index
                        != node.record.hard.commit
            })
        {
            return;
        }
        if let Some(replies) = &mut self.handoff {
            for socket in mem::take(replies) {
                self.probe_response(socket, true);
            }
        }
    }

    fn finish_departures(&mut self) -> Result<()> {
        let mut waiting = Vec::new();
        for (member, socket) in mem::take(&mut self.departures) {
            if self.withdrawn(member)? {
                // The final membership has already reached durable storage.
                // Only then may catalog discovery stop contacting this peer.
                self.departed.insert(member);
                self.scans.remove(&member);
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                // Release only idle consensus RPC transports after the
                // member's durable exclusion. In-flight RPCs keep ownership
                // until their reply; application sessions belong elsewhere.
                if let Some(endpoint) = self
                    .members
                    .iter()
                    .find(|replica| replica.id == member)
                    .map(|replica| replica.endpoint)
                    && let Some(connections) =
                        self.connections.remove(&endpoint)
                {
                    for connection in connections {
                        self.control.push(Box::pin(async move {
                            let _ = connection.socket.close().await;
                            Event::Finished
                        }));
                    }
                }
                for node in self.nodes.values_mut() {
                    node.retire(member);
                }
                self.response(socket, Response::Departed);
            } else {
                waiting.push((member, socket));
            }
        }
        self.departures = waiting;
        Ok(())
    }

    fn drain_work(&mut self) -> Result<()> {
        let Some(member) = self.drain.as_ref().map(|drain| drain.member.id)
        else {
            return Ok(());
        };
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
        // 연결이 끊기지 않게 하는 것을 포함한다."
        // Final durable exclusion and every peer acknowledgement complete
        // this handover. Later joins belong to the remaining owners while
        // this member settles its already accepted requests and queues.
        if !self.drain.as_ref().unwrap().handed_over {
            let withdrawn = self.withdrawn(member)?;
            let drain = self.drain.as_mut().unwrap();
            // A peer that has already left discovery owns no live catalog
            // route. Durable membership still governs every quorum above.
            drain.peers.retain(|id, _| {
                self.members.iter().any(|replica| replica.id == *id)
                    && !self.departed.contains(id)
            });
            for replica in &self.members {
                if replica.id != member && !self.departed.contains(&replica.id)
                {
                    drain.peers.entry(replica.id).or_insert_with(|| {
                        DrainPeer {
                            replica: replica.clone(),
                            busy: false,
                            prepared: false,
                            complete: false,
                            retry: self.ticks,
                        }
                    });
                }
            }
            let complete =
                withdrawn && drain.peers.values().all(|peer| peer.prepared);
            for (id, peer) in &mut drain.peers {
                if peer.busy
                    || peer.complete
                    || self.ticks < peer.retry
                    || (peer.prepared && !complete)
                {
                    continue;
                }
                peer.busy = true;
                let endpoint = peer.replica.endpoint;
                let maximum = self.config.frame_bytes;
                let packet = Packet::Depart {
                    member: drain.member.clone(),
                    complete,
                };
                let peer = *id;
                self.work.push(Box::pin(async move {
                    Event::Departure {
                        peer,
                        complete,
                        response: transport::exchange(
                            endpoint, packet, maximum,
                        )
                        .await,
                    }
                }));
            }
            drain.handed_over =
                complete && drain.peers.values().all(|peer| peer.complete);
        }
        let handed_over = self.drain.as_ref().unwrap().handed_over;
        // 교시: "고가용성(샤딩)과 견고성(RAFT)"
        // Keep accepting application requests while peers take ownership.
        // Close admission only after the committed handover has completed;
        // the application then settles every request it already accepted.
        if handed_over && let Some(shutdown) = self.shutdown.take() {
            self.stopping = true;
            self.control
                .push(Box::pin(async move { Event::Shutdown(shutdown.await) }));
        }
        if handed_over
            && self.settled
            && self.pending.is_empty()
            && self.responses == 0
            && self.busy.is_empty()
        {
            self.departed.insert(member);
            if self.stopping {
                // The application owns the final HTTP acknowledgement after
                // the library has settled every transport and queue future.
                self.stopped = true;
            } else {
                let drain = self.drain.as_mut().unwrap();
                for socket in mem::take(&mut drain.replies) {
                    self.probe_response(socket, true);
                }
            }
        }
        Ok(())
    }

    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
    // 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // Reuse transport only. Each request still submits its own message and
    // observes its own full reply, term and quorum outcome.
    fn exchange(
        &mut self,
        endpoint: SocketAddr,
        packet: Packet,
        complete: impl FnOnce(Result<Response>) -> Event + 'static,
    ) {
        let socket = self.connections.get_mut(&endpoint).and_then(Vec::pop);
        let maximum = self.config.frame_bytes;
        self.work.push(Box::pin(async move {
            let (response, socket) =
                transport::exchange_owned(endpoint, packet, maximum, socket)
                    .await;
            Event::Exchanged {
                endpoint,
                socket,
                event: Box::new(complete(response)),
            }
        }));
    }

    fn receive_socket(&mut self, socket: OwnedFd) {
        let maximum = self.config.frame_bytes;
        self.work.push(Box::pin(async move {
            let packet =
                transport::receive_request(socket.as_raw_fd(), maximum).await;
            Event::Received { socket, packet }
        }));
    }

    fn probe_response(&mut self, socket: OwnedFd, ready: bool) {
        self.control.push(Box::pin(async move {
            let response = if ready {
                consts::READY_RESPONSE
            } else {
                consts::RECOVERING_RESPONSE
            };
            let _ = builtins::socket::send_exact(response, socket.as_raw_fd())
                .await;
            let _ = socket.close().await;
            Event::Finished
        }));
    }

    // 교시: "견고성(RAFT)"
    // Forwarding failures carry no committed application result. A stored
    // completion retains its exact result and settles the submitted identity.
    fn fail(&mut self, reply: Reply, error: Failure) {
        match reply {
            Reply::Local(reply) => {
                self.respond(Reply::Local(reply), Outcome::Failure(error));
            }
            Reply::Remote(socket) => {
                self.response(socket, Response::Failure(error));
            }
        }
    }

    fn respond(&mut self, reply: Reply, outcome: Outcome) {
        match reply {
            Reply::Local(reply) => {
                self.responses += 1;
                self.deliveries.push(Delivery::Local(reply, outcome));
            }
            Reply::Remote(socket) => {
                self.response(socket, Response::Result(outcome))
            }
        }
    }

    fn response(&mut self, socket: OwnedFd, response: Response) {
        self.responses += 1;
        self.deliveries.push(Delivery::Remote(socket, response));
    }

    // 교시: "견고성(RAFT)"
    // drive calls this only after every dirty journal record is persisted.
    fn deliver(&mut self) {
        let maximum = self.config.frame_bytes;
        for delivery in mem::take(&mut self.deliveries) {
            self.control.push(Box::pin(async move {
                match delivery {
                    Delivery::Local(reply, outcome) => {
                        // The caller owns both pipe ends. This detached writer
                        // completes its value and leaves release to the caller.
                        let _ = reply.send(outcome.result()).await;
                        Event::Responded(None)
                    }
                    Delivery::Remote(socket, response) => {
                        let sent = transport::send(
                            socket.as_raw_fd(),
                            &response,
                            maximum,
                        )
                        .await;
                        if sent.is_ok() {
                            Event::Responded(Some(socket))
                        } else {
                            let _ = socket.close().await;
                            Event::Responded(None)
                        }
                    }
                }
            }));
        }
    }
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
async fn diagnostic(message: &str) {
    let mut bytes = message.as_bytes();
    while !bytes.is_empty() {
        match builtins::pipe::write(
            bytes,
            consts::DIAGNOSTIC_FD,
            bytes.len() as u64,
            false,
        )
        .await
        {
            Ok(0) | Err(_) => break,
            Ok(count) => bytes = &bytes[count as usize..],
        }
    }
}

async fn close_event(mut event: Event) {
    loop {
        match event {
            Event::Exchanged {
                socket,
                event: inner,
                ..
            } => {
                if let Some(socket) = socket {
                    let _ = socket.socket.close().await;
                }
                event = *inner;
            }
            Event::Received { socket, .. }
            | Event::Probe { socket, .. }
            | Event::Responded(Some(socket)) => {
                let _ = socket.close().await;
                break;
            }
            _ => break,
        }
    }
}

// 교시: "고가용성(샤딩)과 견고성(RAFT)"
// A current voter's applied catalog identifies a former owner's routing-only
// copy after its removal commits. Keep that copy's term, vote and journal
// intact; assigned owners still recover and apply their own durable prefix.
fn remote_configuration<'a>(
    node: &Node,
    expected: Option<&Position>,
    catalogued: Option<&'a (Position, Configuration)>,
) -> Option<&'a Configuration> {
    let (position, configuration) = catalogued?;
    (!node.desired.iter().any(|peer| peer.id == node.id)
        && !configuration.contains(node.id)
        && position.index >= node.record.hard.commit
        && expected.is_none_or(|expected| position.index >= expected.index))
    .then_some(configuration)
}

fn endpoint(config: &Config) -> Result<SocketAddr> {
    if let Ok(endpoint) = config.member.parse::<SocketAddr>() {
        return Ok(endpoint);
    }
    let address = config
        .member
        .parse::<IpAddr>()
        .map_err(|_| ErrorKind::InvalidInput)?;
    Ok(SocketAddr::new(address, config.peer_port))
}

fn local_id(bootstrap: &Bootstrap, endpoint: SocketAddr) -> NodeId {
    bootstrap
        .replicas
        .iter()
        .find(|replica| replica.endpoint == endpoint)
        .map_or(0, |replica| replica.id)
}

async fn election(config: &Config) -> Result<u64> {
    let mut bytes = [0; consts::ENTROPY_BYTES];
    builtins::clock::fill_random(&mut bytes).await?;
    Ok(config.election_ticks
        + u64::from_le_bytes(bytes) % config.election_jitter_ticks.max(1))
}
