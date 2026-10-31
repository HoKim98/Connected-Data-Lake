use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{
    future::Future,
    mem,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::{
        self, FutureExt, StreamExt, future::FusedFuture,
        stream::FuturesUnordered,
    },
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use crate::{
    Application, Config, Envelope, NodeId, Partition, Placement, Position,
    Replica, Request, Service, consts,
};
use crate::{
    engine::{
        Bootstrap, Command, Completion, Failure, Node, Outcome, Record,
        RequestId, Role,
    },
    service::Submission,
    storage::Storage,
    transport::{self, Catalog, Packet, Response},
};

type Work = Pin<Box<dyn Future<Output = Event>>>;

enum Event {
    Catalog {
        round: u64,
        peer: NodeId,
        response: Result<Response>,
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
    Forward {
        id: RequestId,
        response: Result<Response>,
    },
    Finished,
}

enum Reply {
    Local(TypedTx<Result<Vec<u8>>, RawFd>),
    Remote(OwnedFd),
}

struct Pending {
    id: RequestId,
    partition: Partition,
    request: Request,
    reply: Reply,
    expires: u64,
    forwarding: bool,
    redirect: Option<SocketAddr>,
    proposed: Option<u64>,
    discovery: u64,
}

struct Scan {
    replica: Replica,
    after: Option<u64>,
    busy: bool,
    complete: bool,
    retry: u64,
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
    storage: Storage,
    nodes: BTreeMap<u64, Node>,
    pending: Vec<Pending>,
    busy: BTreeSet<(u64, NodeId)>,
    work: FuturesUnordered<Work>,
    ticks: u64,
    members: Vec<Replica>,
    scans: BTreeMap<NodeId, Scan>,
    round: u64,
    discovered: u64,
    expected: BTreeMap<u64, Position>,
    ready: bool,
}

pub(crate) async fn run<A: Application, P: Placement>(
    service: Service<A, P>,
) -> Result<()> {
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
    let mut owner = Owner {
        config,
        endpoint,
        application,
        initial,
        placement,
        storage,
        nodes,
        pending: Vec::new(),
        busy: BTreeSet::new(),
        work: FuturesUnordered::new(),
        ticks: 0,
        members: Vec::new(),
        scans: BTreeMap::new(),
        round: 0,
        discovered: 0,
        expected: BTreeMap::new(),
        ready: false,
    };
    owner.discover().await?;
    owner.serve(listener, readiness, queue).await
}

impl<A: Application, P: Placement> Owner<A, P> {
    async fn serve(
        &mut self,
        listener: OwnedFd,
        readiness: OwnedFd,
        queue: TypedPipe2<Submission>,
    ) -> Result<()> {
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
        let result = loop {
            if let Err(error) = self.drive().await {
                break Err(error);
            }
            enum Ready {
                Socket(Result<OwnedFd>),
                Probe(Result<OwnedFd>),
                Submission(Result<Submission>),
                Tick(Result<()>),
                Work(Event),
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
                futures::pin_mut!(next_work);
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
            let outcome = match ready {
                Ready::Probe(Ok(socket)) => {
                    let ready = self.ready;
                    self.work.push(Box::pin(async move {
                        let mut request = Vec::<u8>::new();
                        // eDMA blocking receive fills the requested buffer.
                        // HTTP readiness consumes the available request bytes.
                        let received = loop {
                            match builtins::socket::recv(
                                socket.as_raw_fd(),
                                &mut request,
                                consts::PROBE_BYTES as u64,
                                true,
                            )
                            .await
                            {
                                Ok(count) => break count > 0,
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
                        if received {
                            let response = if ready {
                                consts::READY_RESPONSE
                            } else {
                                consts::RECOVERING_RESPONSE
                            };
                            let _ = builtins::socket::send_exact(
                                response,
                                socket.as_raw_fd(),
                            )
                            .await;
                        }
                        let _ = socket.close().await;
                        Event::Finished
                    }));
                    probe.set(builtins::socket::accept(ready_fd).fuse());
                    Ok(())
                }
                Ready::Socket(Ok(socket)) => {
                    let maximum = self.config.frame_bytes;
                    self.work.push(Box::pin(async move {
                        let packet =
                            transport::receive(socket.as_raw_fd(), maximum)
                                .await;
                        Event::Received { socket, packet }
                    }));
                    accepted.set(builtins::socket::accept(fd).fuse());
                    Ok(())
                }
                Ready::Submission(Ok(submission)) => {
                    self.submit(submission).await;
                    submitted.set(receiver.next().fuse());
                    Ok(())
                }
                Ready::Tick(Ok(())) => {
                    tick.set(builtins::time::sleep(duration).fuse());
                    self.tick().await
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
        };

        // Keep every pending eDMA buffer pinned through its completion.
        // Closing the submission writer lets the owner drain queued values.
        let _ = queue.tx.close().await;
        if !submitted.is_terminated() {
            if let Ok(submission) = submitted.await {
                self.respond(
                    Reply::Local(submission.reply),
                    Outcome::Failure(Failure::Interrupted),
                );
            }
            while let Ok(submission) = receiver.next().await {
                self.respond(
                    Reply::Local(submission.reply),
                    Outcome::Failure(Failure::Interrupted),
                );
            }
        }
        let _ = queue.rx.close().await;
        let _ = listener.close().await;
        let _ = readiness.close().await;
        if !probe.is_terminated()
            && let Ok(socket) = probe.await
        {
            let _ = socket.close().await;
        }
        if !accepted.is_terminated()
            && let Ok(socket) = accepted.await
        {
            let _ = socket.close().await;
        }
        if !tick.is_terminated() {
            let _ = tick.await;
        }
        for pending in mem::take(&mut self.pending) {
            self.respond(pending.reply, Outcome::Failure(Failure::Interrupted));
        }
        while let Some(event) = self.work.next().await {
            if let Event::Received { socket, .. } = event {
                let _ = socket.close().await;
            }
        }
        result
    }

    async fn submit(&mut self, submission: Submission) {
        let Submission { request, reply } = submission;
        let result = async {
            if serde_json::to_vec(&request)?.len()
                > self.config.frame_bytes / consts::FRAME_PAYLOAD_DIVISOR
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            let partition = self.placement.locate(request.operation()).await?;
            let discovery = self.ensure(&partition, request.operation())?;
            let mut id = [0; consts::RANDOM_BYTES];
            builtins::clock::fill_random(&mut id).await?;
            Ok((partition, id, discovery))
        }
        .await;
        match result {
            Ok((partition, id, discovery)) => self.pending.push(Pending {
                id,
                partition,
                request,
                reply: Reply::Local(reply),
                expires: self.ticks.saturating_add(self.config.request_ticks),
                forwarding: false,
                redirect: None,
                proposed: None,
                discovery,
            }),
            Err(error) => self.respond(
                Reply::Local(reply),
                Outcome::Failure(Failure::capture(&error)),
            ),
        }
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
    async fn discover(&mut self) -> Result<()> {
        let Ok(mut members) = self.placement.members().await else {
            return Ok(());
        };
        members.sort_unstable_by_key(|replica| replica.id);
        if !members
            .iter()
            .any(|replica| replica.endpoint == self.endpoint)
        {
            return Ok(());
        }
        if members != self.members {
            self.members = members;
            self.scan();
        } else if self.round == self.discovered {
            self.scan();
        }
        Ok(())
    }

    fn scan(&mut self) {
        self.round = self.round.saturating_add(1);
        self.scans = self
            .members
            .iter()
            .filter(|replica| replica.endpoint != self.endpoint)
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
        else {
            return;
        };
        if self.scans.values().all(|scan| scan.complete) {
            self.discovered = self.round;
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
            self.work.push(Box::pin(async move {
                Event::Catalog {
                    round,
                    peer,
                    response: transport::exchange(endpoint, packet, maximum)
                        .await,
                }
            }));
        }
    }

    async fn recovered(&mut self, entries: Vec<Catalog>) -> Result<()> {
        let local = self
            .members
            .iter()
            .find(|replica| replica.endpoint == self.endpoint)
            .cloned()
            .ok_or(ErrorKind::NotFound)?;
        for entry in entries {
            let id = entry.bootstrap.partition;
            let previous = self.expected.get(&id).copied();
            let expected = self.expected.entry(id).or_default();
            if entry.committed.index > expected.index {
                *expected = entry.committed;
            }
            if !self.nodes.contains_key(&id) {
                let mut record = Record::from_bootstrap(
                    entry.bootstrap.clone(),
                    self.initial.clone(),
                )?;
                record.merge(core::slice::from_ref(&local))?;
                let mut node =
                    Node::new(local.id, record, election(&self.config).await?)?;
                // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는
                // 구조다." An initial voter can elect the first leader when the
                // discovered partition has no committed prefix to recover.
                node.recovering = entry.committed.index > consts::INITIAL_INDEX;
                node.dirty = true;
                self.nodes.insert(id, node);
            }
            let node = self.nodes.get_mut(&id).ok_or(ErrorKind::NotFound)?;
            if node.record.bootstrap.namespace != entry.bootstrap.namespace
                || node.record.bootstrap.key != entry.bootstrap.key
            {
                return Err(ErrorKind::InvalidData.into());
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
            let operation = node.record.operation();
            let partition = self.placement.locate(&operation).await?;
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
        let mut entries = Vec::<Catalog>::new();
        let mut size = 0;
        let mut next = None;
        for (id, node) in &mut self.nodes {
            if after.is_some_and(|after| *id <= after) {
                continue;
            }
            let entry = Catalog {
                bootstrap: node.record.bootstrap.clone(),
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
            node.learner(member.clone(), recovering)?;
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
                pending.discovery <= self.discovered
                    && self.discovered != 0
                    && !self.nodes.contains_key(&pending.partition.id)
            })
            .map(|pending| pending.request.operation().clone())
            .collect();
        for operation in requests {
            let partition = self.placement.locate(&operation).await?;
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
            node.dirty = true;
            // 교시: "모든 기능이 바로 수행되고"
            // A newly discovered partition starts its first election with
            // the request. Its term and vote still reach storage before RPC.
            if node.record.configuration()?.contains(node.id) {
                node.campaign()?;
            }
            self.nodes.insert(partition.id, node);
        }
        Ok(())
    }

    fn readiness(&mut self) -> Result<()> {
        let mut recovered = self.discovered != 0;
        for (id, node) in &mut self.nodes {
            let reached = self.expected.get(id).is_none_or(|position| {
                node.record.journal.base().index >= position.index
            });
            let configuration = &node.record.bootstrap.configuration;
            let mut desired: Vec<_> =
                node.desired.iter().map(|replica| replica.id).collect();
            desired.sort_unstable();
            let committed = configuration.outgoing().is_empty()
                && configuration.incoming() == desired;
            if reached
                && node.record.journal.base().index > consts::INITIAL_INDEX
            {
                node.recovering = false;
            }
            recovered &= reached && committed;
        }
        // 교시: "견고성(RAFT)"
        // The readiness endpoint opens the product's traffic only after the
        // discovered state and the new voting membership reach stable storage.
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
            self.discover().await?;
            let partitions: Vec<_> = self.nodes.keys().copied().collect();
            for id in partitions {
                let operation = self.nodes[&id].record.operation();
                if let Ok(partition) = self.placement.locate(&operation).await {
                    if partition.id != id {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    let node =
                        self.nodes.get_mut(&id).ok_or(ErrorKind::NotFound)?;
                    if node.desired != partition.replicas {
                        node.dirty |= node.record.merge(&partition.replicas)?;
                        node.desired = partition.replicas;
                        node.id =
                            local_id(&node.record.bootstrap, self.endpoint);
                    }
                }
            }
        }
        Ok(())
    }

    async fn event(&mut self, event: Event) -> Result<()> {
        match event {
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
                if let Ok(Response::Catalog { entries, next }) = response {
                    scan.after = next;
                    scan.complete = next.is_none();
                    scan.retry = self.ticks;
                    self.recovered(entries).await?;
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
                self.response(
                    socket,
                    Response::Failure(Failure::capture(&error)),
                );
                Ok(())
            }
            Event::Peer {
                partition,
                from,
                to,
                response,
            } => {
                self.busy.remove(&(partition, to));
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
            Event::Forward { id, response } => {
                let Some(index) =
                    self.pending.iter().position(|pending| pending.id == id)
                else {
                    return Ok(());
                };
                match response {
                    Ok(Response::Redirect(endpoint)) => {
                        let pending = &mut self.pending[index];
                        pending.forwarding = false;
                        pending.redirect = endpoint
                            .filter(|endpoint| *endpoint != self.endpoint);
                    }
                    Ok(Response::Result(outcome)) => {
                        let pending = self.pending.remove(index);
                        self.respond(pending.reply, outcome);
                    }
                    Ok(Response::Failure(error)) => {
                        let pending = self.pending.remove(index);
                        self.respond(pending.reply, Outcome::Failure(error));
                    }
                    Ok(Response::Peer(_) | Response::Catalog { .. }) => {
                        let pending = self.pending.remove(index);
                        self.respond(
                            pending.reply,
                            Outcome::Failure(Failure::InvalidData),
                        );
                    }
                    Err(_) => {
                        // 교시: "견고성(RAFT)"
                        // Keep the submitted identity across leader changes.
                        // A committed completion settles the repeated request
                        // without applying its mutation or expiry twice.
                        let pending = &mut self.pending[index];
                        pending.forwarding = false;
                        pending.redirect = None;
                    }
                }
                Ok(())
            }
            Event::Finished => Ok(()),
        }
    }

    async fn receive(&mut self, socket: OwnedFd, packet: Packet) -> Result<()> {
        match packet {
            Packet::Catalog {
                member,
                recovering,
                after,
            } => {
                let response = match self.catalog(member, recovering, after) {
                    Ok(response) => response,
                    Err(error) => Response::Failure(Failure::capture(&error)),
                };
                self.flush().await?;
                self.response(socket, response);
                Ok(())
            }
            Packet::Request {
                id,
                partition,
                request,
            } => {
                match self.ensure(&partition, request.operation()) {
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
                            forwarding: false,
                            redirect: None,
                            proposed: None,
                            discovery,
                        });
                    }
                }
                Ok(())
            }
            Packet::Peer {
                bootstrap,
                envelope,
            } => {
                let response = self.peer(bootstrap, envelope).await;
                match response {
                    Ok(response) => {
                        // Term, vote and accepted log entries reach stable
                        // storage before the peer observes an affirmative
                        // reply.
                        if let Err(error) = self.flush().await {
                            let _ = socket.close().await;
                            return Err(error);
                        }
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
            self.storage.save(&self.nodes).await?;
            for node in self.nodes.values_mut() {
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
                    Command::Request { id, request } => {
                        let operation = request.operation();
                        if operation.namespace
                            != node.record.bootstrap.namespace
                            || operation.key != node.record.bootstrap.key
                        {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        if node.record.outcome(&id).is_none() {
                            let previous =
                                node.record.snapshot.application.clone();
                            self.application.restore(previous.clone()).await?;
                            let result = match request {
                                Request::Read(operation) => {
                                    self.application.read(operation).await
                                }
                                Request::Commit(operation) => {
                                    self.application.apply(operation).await
                                }
                            };
                            // 교시: "견고성(RAFT)과 휘발성 등이 보장되어야
                            // 한다." Committed reads can retire expired
                            // application values. Catch-up retains that same
                            // applied state.
                            let result = if result.is_ok() {
                                let snapshot =
                                    self.application.snapshot().await?;
                                if snapshot.len() > self.config.snapshot_bytes {
                                    self.application.restore(previous).await?;
                                    Err(ErrorKind::InvalidInput.into())
                                } else {
                                    node.record.snapshot.application = snapshot;
                                    result
                                }
                            } else {
                                self.application.restore(previous).await?;
                                result
                            };
                            node.record.snapshot.completed.push(Completion {
                                id,
                                outcome: Outcome::capture(result),
                            });
                        }
                    }
                }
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
        self.prepare().await?;
        loop {
            self.flush().await?;
            self.apply().await?;
            self.flush().await?;
            self.dispatch()?;
            for node in self.nodes.values_mut() {
                node.reconfigure()?;
            }
            self.flush().await?;
            if self.nodes.values().all(|node| {
                node.record.journal.base().index == node.record.hard.commit
            }) {
                break;
            }
        }
        self.readiness()?;
        let maximum = self.config.frame_bytes;
        for (partition, node) in &mut self.nodes {
            for envelope in node.outbound(maximum)? {
                let key = (*partition, envelope.to);
                if self.busy.contains(&key) {
                    continue;
                }
                let endpoint = node
                    .record
                    .endpoint(envelope.to)
                    .ok_or(ErrorKind::NotFound)?;
                let bootstrap = node.record.bootstrap.clone();
                let partition = *partition;
                let from = envelope.from;
                let to = envelope.to;
                self.busy.insert(key);
                self.work.push(Box::pin(async move {
                    let response = transport::exchange(
                        endpoint,
                        Packet::Peer {
                            bootstrap,
                            envelope,
                        },
                        maximum,
                    )
                    .await;
                    Event::Peer {
                        partition,
                        from,
                        to,
                        response,
                    }
                }));
            }
        }
        Ok(())
    }

    fn dispatch(&mut self) -> Result<()> {
        let mut waiting = Vec::new();
        for mut pending in mem::take(&mut self.pending) {
            let Some(node) = self.nodes.get_mut(&pending.partition.id) else {
                if self.ticks >= pending.expires {
                    self.respond(
                        pending.reply,
                        Outcome::Failure(Failure::TimedOut),
                    );
                } else {
                    waiting.push(pending);
                }
                continue;
            };
            if let Some(outcome) = node.record.outcome(&pending.id).cloned() {
                self.respond(pending.reply, outcome);
                continue;
            }
            if self.ticks >= pending.expires {
                self.respond(
                    pending.reply,
                    Outcome::Failure(Failure::TimedOut),
                );
                continue;
            }
            if node.role == Role::Leader {
                if pending.proposed != Some(node.record.hard.term) {
                    match node.propose(pending.id, pending.request.clone()) {
                        Ok(_) => pending.proposed = Some(node.record.hard.term),
                        Err(error) => {
                            self.respond(
                                pending.reply,
                                Outcome::Failure(Failure::capture(&error)),
                            );
                            continue;
                        }
                    }
                }
            } else {
                pending.proposed = None;
                let leader =
                    node.leader.and_then(|id| node.record.endpoint(id));
                if matches!(&pending.reply, Reply::Remote(_)) {
                    if let Some(leader) = leader {
                        let Reply::Remote(socket) = pending.reply else {
                            unreachable!()
                        };
                        self.response(socket, Response::Redirect(Some(leader)));
                        continue;
                    }
                } else if !pending.forwarding {
                    let destination =
                        pending.redirect.or(leader).or_else(|| {
                            if !node
                                .record
                                .configuration()
                                .ok()?
                                .contains(node.id)
                            {
                                node.desired
                                    .first()
                                    .map(|replica| replica.endpoint)
                            } else {
                                None
                            }
                        });
                    if let Some(destination) = destination
                        .filter(|endpoint| *endpoint != self.endpoint)
                    {
                        let id = pending.id;
                        let packet = Packet::Request {
                            id,
                            partition: pending.partition.clone(),
                            request: pending.request.clone(),
                        };
                        let maximum = self.config.frame_bytes;
                        pending.forwarding = true;
                        self.work.push(Box::pin(async move {
                            let response = transport::exchange(
                                destination,
                                packet,
                                maximum,
                            )
                            .await;
                            Event::Forward { id, response }
                        }));
                    }
                }
            }
            waiting.push(pending);
        }
        self.pending = waiting;
        Ok(())
    }

    fn respond(&mut self, reply: Reply, outcome: Outcome) {
        match reply {
            Reply::Local(reply) => self.work.push(Box::pin(async move {
                // The caller owns both pipe ends; this detached writer only
                // completes the value and leaves descriptor release to it.
                let _ = reply.send(outcome.result()).await;
                Event::Finished
            })),
            Reply::Remote(socket) => {
                self.response(socket, Response::Result(outcome))
            }
        }
    }

    fn response(&mut self, socket: OwnedFd, response: Response) {
        let maximum = self.config.frame_bytes;
        self.work.push(Box::pin(async move {
            let _ =
                transport::send(socket.as_raw_fd(), &response, maximum).await;
            let _ = socket.close().await;
            Event::Finished
        }));
    }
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
