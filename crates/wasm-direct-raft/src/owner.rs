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
    Application, Config, Envelope, NodeId, Partition, Placement, Request,
    Service, consts,
};
use crate::{
    engine::{
        Bootstrap, Command, Completion, Failure, Node, Outcome, Record,
        RequestId, Role,
    },
    service::Submission,
    storage::Storage,
    transport::{self, Packet, Response},
};

type Work = Pin<Box<dyn Future<Output = Event>>>;

enum Event {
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
    };
    owner.serve(listener, queue).await
}

impl<A: Application, P: Placement> Owner<A, P> {
    async fn serve(
        &mut self,
        listener: OwnedFd,
        queue: TypedPipe2<Submission>,
    ) -> Result<()> {
        let fd = listener.as_raw_fd();
        let receiver = queue.rx.detach();
        let accepted = builtins::socket::accept(fd).fuse();
        let submitted = receiver.next().fuse();
        let duration = Duration::from_millis(self.config.tick_milliseconds);
        let tick = builtins::time::sleep(duration).fuse();
        futures::pin_mut!(accepted, submitted, tick);
        let result = loop {
            if let Err(error) = self.drive().await {
                break Err(error);
            }
            enum Ready {
                Socket(Result<OwnedFd>),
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
                futures::select_biased! {
                    result = tick => Ready::Tick(result),
                    event = next_work => Ready::Work(event),
                    result = accepted => Ready::Socket(result),
                    result = submitted => Ready::Submission(result),
                }
            };
            let outcome = match ready {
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
            self.ensure(&partition, request.operation()).await?;
            let mut id = [0; consts::RANDOM_BYTES];
            builtins::clock::fill_random(&mut id).await?;
            Ok((partition, id))
        }
        .await;
        match result {
            Ok((partition, id)) => self.pending.push(Pending {
                id,
                partition,
                request,
                reply: Reply::Local(reply),
                expires: self.ticks.saturating_add(self.config.request_ticks),
                forwarding: false,
                redirect: None,
                proposed: None,
            }),
            Err(error) => self.respond(
                Reply::Local(reply),
                Outcome::Failure(Failure::capture(&error)),
            ),
        }
    }

    async fn ensure(
        &mut self,
        partition: &Partition,
        operation: &crate::Operation,
    ) -> Result<()> {
        if let Some(node) = self.nodes.get(&partition.id) {
            if node.record.bootstrap.namespace != operation.namespace
                || node.record.bootstrap.key != operation.key
            {
                return Err(ErrorKind::InvalidData.into());
            }
        } else {
            let record = Record::new(
                partition.clone(),
                operation,
                self.initial.clone(),
            )?;
            let id = local_id(&record.bootstrap, self.endpoint);
            let mut node =
                Node::new(id, record, election(&self.config).await?)?;
            node.dirty = true;
            self.nodes.insert(partition.id, node);
        }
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
                        node.record.merge(&partition.replicas)?;
                        node.desired = partition.replicas;
                        node.id =
                            local_id(&node.record.bootstrap, self.endpoint);
                        node.dirty = true;
                    }
                }
            }
        }
        Ok(())
    }

    async fn event(&mut self, event: Event) -> Result<()> {
        match event {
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
                    Ok(Response::Peer(_)) => {
                        let pending = self.pending.remove(index);
                        self.respond(
                            pending.reply,
                            Outcome::Failure(Failure::InvalidData),
                        );
                    }
                    Err(error) => {
                        // A lost answer can follow a committed mutation. The
                        // caller receives that outcome uncertainty directly.
                        let pending = self.pending.remove(index);
                        self.respond(
                            pending.reply,
                            Outcome::Failure(Failure::capture(&error)),
                        );
                    }
                }
                Ok(())
            }
            Event::Finished => Ok(()),
        }
    }

    async fn receive(&mut self, socket: OwnedFd, packet: Packet) -> Result<()> {
        match packet {
            Packet::Request {
                id,
                partition,
                request,
            } => {
                if let Err(error) =
                    self.ensure(&partition, request.operation()).await
                {
                    self.response(
                        socket,
                        Response::Failure(Failure::capture(&error)),
                    );
                } else {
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
                    });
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
        node.record.merge(&bootstrap.replicas)?;
        node.id = id;
        node.dirty = true;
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
                                    let result =
                                        self.application.apply(operation).await;
                                    if result.is_ok() {
                                        let snapshot =
                                            self.application.snapshot().await?;
                                        if snapshot.len()
                                            > self.config.snapshot_bytes
                                        {
                                            self.application
                                                .restore(previous)
                                                .await?;
                                            Err(ErrorKind::InvalidInput.into())
                                        } else {
                                            node.record.snapshot.application =
                                                snapshot;
                                            result
                                        }
                                    } else {
                                        self.application
                                            .restore(previous)
                                            .await?;
                                        result
                                    }
                                }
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
                self.respond(
                    pending.reply,
                    Outcome::Failure(Failure::NotFound),
                );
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
                            if node.id == 0 {
                                pending
                                    .partition
                                    .replicas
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
