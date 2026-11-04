use alloc::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};
use core::{
    cell::{Ref, RefCell},
    net::SocketAddr,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    Config, Configuration, Entry, Envelope, HardState, Index, Journal, Message,
    NodeId, Operation, Partition, Position, Replica, Request, Term, consts,
};

pub(crate) type RequestId = [u8; consts::RANDOM_BYTES];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) enum Failure {
    InvalidInput,
    InvalidData,
    NotFound,
    AlreadyExists,
    OutOfMemory,
    TimedOut,
    Interrupted,
    BrokenPipe,
}

impl Failure {
    pub(crate) fn capture(error: &wasm_direct_core::error::Error) -> Self {
        match error.kind() {
            ErrorKind::InvalidInput => Self::InvalidInput,
            ErrorKind::InvalidData => Self::InvalidData,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            ErrorKind::OutOfMemory => Self::OutOfMemory,
            ErrorKind::TimedOut => Self::TimedOut,
            ErrorKind::Interrupted => Self::Interrupted,
            _ => Self::BrokenPipe,
        }
    }

    pub(crate) fn error(self) -> wasm_direct_core::error::Error {
        match self {
            Self::InvalidInput => ErrorKind::InvalidInput,
            Self::InvalidData => ErrorKind::InvalidData,
            Self::NotFound => ErrorKind::NotFound,
            Self::AlreadyExists => ErrorKind::AlreadyExists,
            Self::OutOfMemory => ErrorKind::OutOfMemory,
            Self::TimedOut => ErrorKind::TimedOut,
            Self::Interrupted => ErrorKind::Interrupted,
            Self::BrokenPipe => ErrorKind::BrokenPipe,
        }
        .into()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) enum Outcome {
    Value(
        #[serde(deserialize_with = "crate::bytes::deserialize")]
        #[cfg_attr(
            feature = "compact",
            serde(serialize_with = "crate::bytes::serialize")
        )]
        Vec<u8>,
    ),
    Failure(Failure),
}

impl Outcome {
    pub(crate) fn capture(result: Result<Vec<u8>>) -> Self {
        match result {
            Ok(value) => Self::Value(value),
            Err(error) => Self::Failure(Failure::capture(&error)),
        }
    }

    pub(crate) fn result(self) -> Result<Vec<u8>> {
        match self {
            Self::Value(value) => Ok(value),
            Self::Failure(error) => Err(error.error()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Completion {
    pub(crate) id: RequestId,
    pub(crate) outcome: Outcome,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Snapshot {
    #[serde(deserialize_with = "crate::bytes::deserialize")]
    #[cfg_attr(
        feature = "compact",
        serde(serialize_with = "crate::bytes::serialize")
    )]
    pub(crate) application: Vec<u8>,
    pub(crate) completed: Vec<Completion>,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sequences: Vec<Sequence>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Sequence {
    pub(crate) client: RequestId,
    pub(crate) sequence: u64,
    pub(crate) outcome: Outcome,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) enum Command {
    Barrier,
    Request {
        id: RequestId,
        request: Request,
    },
    Configure {
        configuration: Configuration,
        replicas: Vec<Replica>,
    },
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Membership and duplicate lookup consume an admitted entry's control fields.
// Its request body remains intact for durable replication and application.
#[derive(Clone, Debug, Deserialize)]
enum CommandMetadata {
    Barrier,
    Request { id: RequestId },
    Configure {
        configuration: Configuration,
        replicas: Vec<Replica>,
    },
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Only the consensus owner accesses these decoded immutable log fields.
// A journal mutation invalidates them; quorum confirmation and persistence
// continue for every operation. No borrow crosses an asynchronous call.
#[derive(Clone, Debug)]
pub(crate) struct Commands {
    revision: u64,
    base: Position,
    last: Position,
    entries: Vec<CommandMetadata>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Bootstrap {
    pub(crate) partition: u64,
    pub(crate) namespace: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) configuration: Configuration,
    pub(crate) replicas: Vec<Replica>,
}

// 교시: "샤딩과 RAFT의 경우, 각각 wasm-direct-shard, wasm-direct-raft
// crate 로 library 를 만들어 의존성으로 사용한다."
// Each partition owns its application snapshot. Restoring one replica never
// replaces the application values belonging to another partition.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Record {
    pub(crate) bootstrap: Bootstrap,
    pub(crate) hard: HardState,
    pub(crate) journal: Journal,
    pub(crate) snapshot: Snapshot,
    #[serde(skip)]
    pub(crate) commands: RefCell<Option<Commands>>,
}

impl Record {
    pub(crate) fn new(
        partition: Partition,
        operation: &Operation,
        application: Vec<u8>,
    ) -> Result<Self> {
        let configuration = membership(&partition.replicas, Vec::new())?;
        Self::from_bootstrap(
            Bootstrap {
                partition: partition.id,
                namespace: operation.namespace.clone(),
                key: operation.key.clone(),
                configuration,
                replicas: partition.replicas,
            },
            application,
        )
    }

    pub(crate) fn from_bootstrap(
        bootstrap: Bootstrap,
        application: Vec<u8>,
    ) -> Result<Self> {
        check_bootstrap(&bootstrap)?;
        Ok(Self {
            bootstrap,
            hard: HardState::default(),
            journal: Journal::default(),
            snapshot: Snapshot {
                application,
                completed: Vec::new(),
                sequences: Vec::new(),
            },
            commands: RefCell::default(),
        })
    }

    pub(crate) fn operation(&self) -> Operation {
        Operation {
            namespace: self.bootstrap.namespace.clone(),
            key: self.bootstrap.key.clone(),
            payload: Vec::new(),
        }
    }

    pub(crate) fn configuration(&self) -> Result<Configuration> {
        let mut configuration = self.bootstrap.configuration.clone();
        for command in &self.commands()?.entries {
            if let CommandMetadata::Configure {
                configuration: next,
                ..
            } = command
            {
                configuration = checked_configuration(next.clone())?;
            }
        }
        Ok(configuration)
    }

    fn commands(&self) -> Result<Ref<'_, Commands>> {
        let revision = self.journal.revision();
        let base = self.journal.base();
        let last = self.journal.last();
        if !self.commands.borrow().as_ref().is_some_and(|commands| {
            commands.revision == revision
                && commands.base == base
                && commands.last == last
        }) {
            let entries = self
                .journal
                .entries_from(base.index + consts::FIRST_INDEX)
                .unwrap_or_default()
                .iter()
                .map(|entry| serde_json::from_slice(&entry.payload))
                .collect::<core::result::Result<_, _>>()?;
            *self.commands.borrow_mut() = Some(Commands {
                revision,
                base,
                last,
                entries,
            });
        }
        Ok(Ref::map(self.commands.borrow(), |commands| {
            commands.as_ref().unwrap()
        }))
    }

    pub(crate) fn outcome(&self, id: &RequestId) -> Option<&Outcome> {
        self.snapshot
            .completed
            .iter()
            .find(|entry| &entry.id == id)
            .map(|entry| &entry.outcome)
    }

    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Advancing a client sequence acknowledges its previous complete reply.
    // The watermark prevents an old retransmission from applying again;
    // the current sequence retains its exact durable response for retries.
    pub(crate) fn result(
        &self,
        id: &RequestId,
        request: &Request,
    ) -> Option<Outcome> {
        let Request::Sequence {
            client, sequence, ..
        } = request
        else {
            return self.outcome(id).cloned();
        };
        if *sequence == 0 {
            return Some(Outcome::Failure(Failure::InvalidInput));
        }
        match self
            .snapshot
            .sequences
            .iter()
            .find(|entry| &entry.client == client)
        {
            Some(entry) if entry.sequence == *sequence => {
                Some(entry.outcome.clone())
            }
            Some(entry) if entry.sequence > *sequence => {
                Some(Outcome::Failure(Failure::AlreadyExists))
            }
            // A follower may still be applying the preceding acknowledged
            // entry. The leader checks the next sequence when proposing it.
            _ => None,
        }
    }

    pub(crate) fn complete(
        &mut self,
        id: RequestId,
        request: &Request,
        outcome: Outcome,
    ) {
        if let Request::Sequence {
            client, sequence, ..
        } = request
        {
            let entry = Sequence {
                client: *client,
                sequence: *sequence,
                outcome,
            };
            if let Some(previous) = self
                .snapshot
                .sequences
                .iter_mut()
                .find(|previous| previous.client == *client)
            {
                *previous = entry;
            } else {
                self.snapshot.sequences.push(entry);
            }
        } else {
            self.snapshot.completed.push(Completion { id, outcome });
        }
    }

    pub(crate) fn endpoint(&self, id: NodeId) -> Option<SocketAddr> {
        self.bootstrap
            .replicas
            .iter()
            .find(|replica| replica.id == id)
            .map(|replica| replica.endpoint)
    }

    pub(crate) fn merge(&mut self, replicas: &[Replica]) -> Result<bool> {
        let mut changed = false;
        for replica in replicas {
            if replica.id == 0 {
                return Err(ErrorKind::InvalidData.into());
            }
            if let Some(previous) = self
                .bootstrap
                .replicas
                .iter_mut()
                .find(|previous| previous.id == replica.id)
            {
                if previous.endpoint != replica.endpoint {
                    return Err(ErrorKind::InvalidData.into());
                }
            } else {
                self.bootstrap.replicas.push(replica.clone());
                changed = true;
            }
        }
        Ok(changed)
    }

    pub(crate) fn check(&self) -> Result<()> {
        check_bootstrap(&self.bootstrap)?;
        let journal = Journal::restore(
            self.journal.base(),
            self.journal
                .entries_from(self.journal.base().index + consts::FIRST_INDEX)
                .unwrap_or_default()
                .to_vec(),
            self.hard.commit,
        )
        .map_err(|_| ErrorKind::InvalidData)?;
        if journal.committed() != self.journal.committed()
            || self.hard.term < journal.last().term
        {
            return Err(ErrorKind::InvalidData.into());
        }
        for entry in journal
            .entries_from(journal.base().index + consts::FIRST_INDEX)
            .unwrap_or_default()
        {
            serde_json::from_slice::<Command>(&entry.payload)?;
        }
        self.configuration()?;
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Role {
    Follower,
    Candidate,
    Leader,
}

struct Transfer {
    last: Position,
    configuration: Configuration,
    bytes: Vec<u8>,
    offset: usize,
}

struct Progress {
    next: Index,
    matched: Index,
    snapshot: Option<Transfer>,
}

struct Receiving {
    from: NodeId,
    term: Term,
    transfer: Transfer,
}

pub(crate) struct Node {
    pub(crate) id: NodeId,
    pub(crate) record: Record,
    pub(crate) role: Role,
    pub(crate) leader: Option<NodeId>,
    pub(crate) successor: Option<NodeId>,
    pub(crate) dirty: bool,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // Stable hard state permits concurrent local journal and peer append I/O.
    pub(crate) persisted: HardState,
    pub(crate) desired: Vec<Replica>,
    pub(crate) recovering: bool,
    handing_off: bool,
    learners: Vec<Replica>,
    catch_up: Option<(Vec<NodeId>, Index)>,
    votes: Vec<NodeId>,
    progress: BTreeMap<NodeId, Progress>,
    elapsed: u64,
    election: u64,
    heartbeat: u64,
    send_ready: bool,
    receiving: Option<Receiving>,
    // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
    // The durable snapshot remains authoritative. Recent committed entries
    // let an existing peer catch up without resending that complete snapshot.
    retained: VecDeque<Entry>,
    retained_base: Position,
    retained_bytes: usize,
}

impl Node {
    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시
    // 부하 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // Wire discovery includes the committed and pending voters, current
    // learners and both RPC endpoints. Stored replica identities stay intact.
    pub(crate) fn bootstrap(&self, peer: Option<NodeId>) -> Result<Bootstrap> {
        let stored = &self.record.bootstrap;
        let current = self.record.configuration()?;
        let replicas = stored
            .replicas
            .iter()
            .filter(|replica| {
                replica.id == self.id
                    || Some(replica.id) == peer
                    || stored.configuration.contains(replica.id)
                    || current.contains(replica.id)
                    || self.desired.iter().any(|member| member.id == replica.id)
                    || self
                        .learners
                        .iter()
                        .any(|member| member.id == replica.id)
            })
            .cloned()
            .collect();
        Ok(Bootstrap {
            partition: stored.partition,
            namespace: stored.namespace.clone(),
            key: stored.key.clone(),
            configuration: stored.configuration.clone(),
            replicas,
        })
    }

    pub(crate) fn new(
        id: NodeId,
        record: Record,
        election: u64,
    ) -> Result<Self> {
        record.check()?;
        let configuration = record.configuration()?;
        let desired = record
            .bootstrap
            .replicas
            .iter()
            .filter(|replica| configuration.incoming().contains(&replica.id))
            .cloned()
            .collect();
        let retained_base = record.journal.base();
        let persisted = record.hard;
        Ok(Self {
            id,
            record,
            role: Role::Follower,
            leader: None,
            successor: None,
            dirty: false,
            persisted,
            desired,
            recovering: false,
            handing_off: false,
            learners: Vec::new(),
            catch_up: None,
            votes: Vec::new(),
            progress: BTreeMap::new(),
            elapsed: 0,
            election,
            heartbeat: 0,
            send_ready: false,
            receiving: None,
            retained: VecDeque::new(),
            retained_base,
            retained_bytes: 0,
        })
    }

    pub(crate) fn retain_applied(&mut self, entry: Entry) {
        if self.retained.is_empty() {
            self.retained_base = self.record.journal.base();
        }
        self.retained_bytes += entry.payload.len();
        self.retained.push_back(entry);
        while self.retained.len() > consts::RETAINED_LOG_ENTRIES
            || self.retained_bytes > consts::RETAINED_LOG_BYTES
        {
            let entry = self.retained.pop_front().unwrap();
            self.retained_bytes -= entry.payload.len();
            self.retained_base = entry.position;
        }
    }

    pub(crate) fn tick(&mut self, config: &Config, random: u64) -> Result<()> {
        self.elapsed = self.elapsed.saturating_add(1);
        self.heartbeat = self.heartbeat.saturating_add(1);
        if self.role == Role::Leader || self.role == Role::Candidate {
            if self.heartbeat >= config.heartbeat_ticks {
                self.heartbeat = 0;
                self.send_ready = true;
            }
        }
        if self.role != Role::Leader
            && !self.recovering
            && self.elapsed >= self.election
            && self.record.configuration()?.contains(self.id)
        {
            self.election = config.election_ticks
                + random % config.election_jitter_ticks.max(1);
            self.campaign()?;
        }
        Ok(())
    }

    pub(crate) fn campaign(&mut self) -> Result<()> {
        // 교시: "견고성(RAFT)"
        // A retiring voter still participates in ordinary elections until
        // the committed membership removes it. Its latest durable suffix
        // may be the only one that can bring the successor up to date.
        self.record.hard.term = self
            .record
            .hard
            .term
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?;
        self.record.hard.voted_for = Some(self.id);
        self.role = Role::Candidate;
        self.leader = None;
        self.successor = None;
        self.votes = vec![self.id];
        self.elapsed = 0;
        self.receiving = None;
        self.catch_up = None;
        self.dirty = true;
        self.send_ready = true;
        self.elect()
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // An in-place replacement retains this voter and its durable vote while
    // a caught-up peer wins the existing configuration's ordinary election.
    pub(crate) fn handoff(&mut self) -> Result<()> {
        self.handing_off = true;
        self.reconfigure()
    }

    fn elect(&mut self) -> Result<()> {
        // 교시: "견고성(RAFT)"
        // A final membership entry retains both voting majorities until its
        // commit, just as replication retains them for that same entry.
        if self.role == Role::Candidate
            && self.quorum()?.has_quorum(&self.votes)
        {
            self.role = Role::Leader;
            self.leader = Some(self.id);
            self.progress.clear();
            self.append(Command::Barrier)?;
        }
        Ok(())
    }

    fn follow(&mut self, term: Term, leader: Option<NodeId>) {
        if term > self.record.hard.term {
            self.record.hard.term = term;
            self.record.hard.voted_for = None;
            self.dirty = true;
        }
        self.role = Role::Follower;
        self.leader = leader;
        self.successor = None;
        self.votes.clear();
        self.progress.clear();
        self.receiving = None;
        self.catch_up = None;
    }

    fn append(&mut self, command: Command) -> Result<Index> {
        let previous = self.record.journal.last();
        let index = previous
            .index
            .checked_add(1)
            .ok_or(ErrorKind::InvalidData)?;
        self.record
            .journal
            .append(
                previous,
                vec![Entry {
                    position: Position {
                        index,
                        term: self.record.hard.term,
                    },
                    payload: serde_json::to_vec(&command)?,
                }],
                self.record.hard.commit,
            )
            .map_err(|_| ErrorKind::InvalidData)?;
        self.dirty = true;
        self.send_ready = true;
        self.commit()?;
        Ok(index)
    }

    pub(crate) fn propose(
        &mut self,
        id: RequestId,
        request: Request,
    ) -> Result<Index> {
        if self.role != Role::Leader {
            return Err(ErrorKind::Interrupted.into());
        }
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라."
        if let Request::Sequence {
            client, sequence, ..
        } = &request
        {
            let previous = self
                .record
                .snapshot
                .sequences
                .iter()
                .find(|entry| &entry.client == client)
                .map_or(consts::INITIAL_INDEX, |entry| entry.sequence);
            if previous.checked_add(1) != Some(*sequence) {
                return Err(ErrorKind::InvalidInput.into());
            }
        }
        for (offset, command) in
            self.record.commands()?.entries.iter().enumerate()
        {
            if let CommandMetadata::Request { id: previous } =
                command
                && *previous == id
            {
                return Ok(self.record.journal.base().index
                    + consts::FIRST_INDEX
                    + offset as u64);
            }
        }
        self.append(Command::Request { id, request })
    }

    // 교시: "KV 와 Relay 가 항상 20 쓰레드 동시 부하 요청에서도 5ms 내에
    // 반응할 수 있도록 실시간성을 보장해라."
    // The current term's committed entry establishes the read index. The
    // owner additionally confirms this exact voting configuration through
    // fresh heartbeat replies for each admitted group of reads.
    pub(crate) fn read_configuration(&self) -> Result<Option<Configuration>> {
        if self.role != Role::Leader
            || self.successor.is_some()
            || self.recovering
            || self.record.journal.base().term != self.record.hard.term
            || self.record.journal.base().index != self.record.hard.commit
        {
            return Ok(None);
        }
        Ok(Some(self.quorum()?))
    }

    pub(crate) fn read_reply(&mut self, message: Message) -> Option<Term> {
        let Message::Appended { term, .. } = message else {
            return None;
        };
        if term > self.record.hard.term {
            self.follow(term, None);
        }
        // A read heartbeat confirms leadership. Its older read index never
        // rewinds the independent log-replication progress for this peer.
        Some(term)
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    // A joint entry uses both quorums immediately. The final entry is appended
    // only after that joint entry commits, and also commits with both quorums.
    pub(crate) fn reconfigure(&mut self) -> Result<()> {
        if self.role != Role::Leader {
            return Ok(());
        }
        // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시
        // 부하 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
        // A fully applied, unchanged membership requires no new transition.
        // Pending entries and handovers retain both ordinary quorum checks.
        let current = &self.record.bootstrap.configuration;
        if !self.handing_off
            && self.successor.is_none()
            && self.catch_up.is_none()
            && self.record.journal.last() == self.record.journal.base()
            && current.outgoing().is_empty()
            && current.incoming().len() == self.desired.len()
            && self
                .desired
                .iter()
                .all(|member| current.contains(member.id))
        {
            return Ok(());
        }
        // 교시: "모든 기능이 바로 수행되고"
        // The departing leader freezes its log while a remaining voter
        // receives its complete durable suffix. That voter then starts an
        // ordinary election using the configured voting majorities.
        let quorum = self.quorum()?;
        let successor = if !self.handing_off
            && self.desired.iter().any(|replica| replica.id == self.id)
        {
            None
        } else {
            self.desired
                .iter()
                .map(|replica| replica.id)
                .filter(|id| *id != self.id && quorum.contains(*id))
                .min()
        };
        if self.successor != successor {
            self.successor = successor;
            self.send_ready = true;
        }
        if self.successor.is_some() {
            return Ok(());
        }
        let configuration = self.record.configuration()?;
        let pending = self.record.commands()?.entries.iter().any(|command| {
            matches!(command, CommandMetadata::Configure { .. })
        });
        if pending {
            return Ok(());
        }
        if !configuration.outgoing().is_empty() {
            let incoming = configuration.incoming().to_vec();
            let configuration = Configuration::new(incoming, Vec::new())
                .map_err(|_| ErrorKind::InvalidData)?;
            self.append(Command::Configure {
                configuration,
                replicas: self.record.bootstrap.replicas.clone(),
            })?;
        } else {
            let next = membership(&self.desired, Vec::new())?;
            if next.incoming() != configuration.incoming() {
                // 교시: "견고성(RAFT)"
                // Capture the committed prefix when this target is selected.
                // Concurrent requests keep using the old quorum while learners
                // reach that fixed prefix. The joint entry then commits through
                // both quorums, including every intervening request.
                let committed = match &self.catch_up {
                    Some((members, committed))
                        if members.as_slice() == next.incoming() =>
                    {
                        *committed
                    }
                    _ => {
                        let committed = self.record.hard.commit;
                        self.catch_up =
                            Some((next.incoming().to_vec(), committed));
                        committed
                    }
                };
                if next.incoming().iter().any(|id| {
                    !configuration.contains(*id)
                        && *id != self.id
                        && self
                            .progress
                            .get(id)
                            .is_none_or(|progress| progress.matched < committed)
                }) {
                    return Ok(());
                }
                let configuration = Configuration::new(
                    next.incoming().to_vec(),
                    configuration.incoming().to_vec(),
                )
                .map_err(|_| ErrorKind::InvalidData)?;
                let replicas = self.desired.clone();
                self.record.merge(&replicas)?;
                self.append(Command::Configure {
                    configuration,
                    replicas,
                })?;
                self.catch_up = None;
            } else {
                self.catch_up = None;
            }
        }
        Ok(())
    }

    fn quorum(&self) -> Result<Configuration> {
        // Retain the joint quorum while the final configuration awaits commit.
        // This conservative transition also covers the final entry itself.
        let mut configuration = self.record.bootstrap.configuration.clone();
        for (offset, command) in
            self.record.commands()?.entries.iter().enumerate()
        {
            if let CommandMetadata::Configure {
                configuration: next,
                ..
            } = command
            {
                if next.outgoing().is_empty()
                    && !configuration.outgoing().is_empty()
                    && self.record.journal.base().index
                        + consts::FIRST_INDEX
                        + offset as u64
                        > self.record.hard.commit
                {
                    break;
                }
                configuration = checked_configuration(next.clone())?;
            }
        }
        Ok(configuration)
    }

    fn commit(&mut self) -> Result<()> {
        if self.role == Role::Leader {
            let mut matches = vec![(self.id, self.record.journal.last().index)];
            matches.extend(
                self.progress
                    .iter()
                    .map(|(id, progress)| (*id, progress.matched)),
            );
            let index = self.quorum()?.replicated_index(&matches);
            if self.record.journal.commit(index, self.record.hard.term) {
                self.record.hard.commit = index;
                self.dirty = true;
                self.send_ready = true;
            }
        }
        Ok(())
    }

    pub(crate) fn acknowledge_applied(&mut self) -> Result<()> {
        let configuration = &self.record.bootstrap.configuration;
        // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시
        // 부하 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
        // A fully applied journal already owns the current configuration.
        // Allocate a derived view only while entries remain unapplied.
        let pending =
            if self.record.journal.last() == self.record.journal.base() {
                None
            } else {
                Some(self.record.configuration()?)
            };
        let current = pending.as_ref().unwrap_or(configuration);
        // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
        // A voter introduced by the pending joint configuration can become
        // leader and must finish committing that configuration. Removal
        // takes effect after both committed and current memberships exclude it.
        let removed = self.role == Role::Leader
            && !configuration.contains(self.id)
            && !current.contains(self.id)
            && self.record.journal.base().index == self.record.hard.commit;
        // 교시: "모든 기능이 바로 수행되고"
        // A membership change already names the replacement voters. Its
        // first caught-up voter starts the ordinary election when that
        // configuration removes the leader. Term, vote and quorum handling
        // remain the same as a timer-started election.
        let successor = self.role == Role::Follower
            && !self.recovering
            && current.incoming().first() == Some(&self.id)
            && self.leader.is_some_and(|leader| !current.contains(leader));
        if removed {
            self.follow(self.record.hard.term, None);
        }
        if successor {
            self.campaign()?;
        }
        self.reconfigure()
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    pub(crate) fn learner(
        &mut self,
        replica: Replica,
        recovering: bool,
    ) -> Result<()> {
        self.dirty |= self.record.merge(core::slice::from_ref(&replica))?;
        self.learners.retain(|member| member.id != replica.id);
        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을
        // 보장해라." Recovery owns a temporary learner. Configured
        // voters and desired successors remain replication targets
        // through peers() independently. A recovered member outside
        // this shard retains its durable copy and forwards requests to
        // the shard's voters instead of replaying writes.
        if recovering {
            self.learners.push(replica);
            self.send_ready = true;
        }
        Ok(())
    }

    // 교시: "고가용성(샤딩)과 견고성(RAFT)"
    // The owner calls this after the member's final exclusion is durable.
    // Its journal and already submitted RPCs retain their existing owners.
    pub(crate) fn retire(&mut self, member: NodeId) {
        self.learners.retain(|replica| replica.id != member);
        self.progress.remove(&member);
    }

    // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
    // Discovery releases absent learners; the durable voting configuration
    // independently retains every peer needed by the current quorum.
    pub(crate) fn retain_learners(
        &mut self,
        members: &[Replica],
        departing: &[NodeId],
    ) {
        self.learners.retain(|replica| {
            members.iter().any(|member| member.id == replica.id)
                || departing.contains(&replica.id)
        });
    }

    pub(crate) fn replication_target(&self, member: NodeId) -> Result<bool> {
        Ok(self.role != Role::Follower && self.peers()?.contains(&member))
    }

    pub(crate) fn handle(
        &mut self,
        from: NodeId,
        message: Message,
        snapshot_bytes: usize,
    ) -> Result<Option<Message>> {
        let term = message_term(&message);
        // 교시: "Deployment 의 Pod 들이 자동으로 샤딩과 RAFT 를 이루는 구조다."
        // A lagging member accepts a current leader's term and committed
        // snapshot even when its local membership predates that leader.
        // Elections and commits retain their configured quorum rules.
        // An outdated candidate's rejected vote request preserves the local
        // election deadline so a member with the current log can campaign.
        if term > self.record.hard.term {
            self.follow(term, None);
        }
        match message {
            Message::RequestVote { term, last } => {
                // 교시: "견고성(RAFT)"
                // A promoted replica may still have its learner configuration.
                // Persist its ordinary vote so a candidate carrying the new
                // configuration can become leader and replicate that entry.
                // The candidate counts only its own configured voters; joint
                // elections still require both majorities.
                let granted = term == self.record.hard.term
                    && self.record.hard.voted_for.is_none_or(|id| id == from)
                    && last.at_least(self.record.journal.last());
                if granted {
                    self.dirty |= self.record.hard.voted_for != Some(from);
                    self.record.hard.voted_for = Some(from);
                    self.elapsed = 0;
                }
                Ok(Some(Message::Vote {
                    term: self.record.hard.term,
                    granted,
                }))
            }
            Message::Vote { term, granted } => {
                if term == self.record.hard.term
                    && granted
                    && self.role == Role::Candidate
                    && self.quorum()?.contains(from)
                    && !self.votes.contains(&from)
                {
                    self.votes.push(from);
                    self.elect()?;
                }
                Ok(None)
            }
            // 교시: "고가용성(샤딩)과 견고성(RAFT)"
            // The transfer request never assigns leadership. The caught-up
            // voter persists its term and self-vote before asking its peers.
            Message::Transfer { term, last } => {
                if term == self.record.hard.term
                    && self.role == Role::Follower
                    && self.leader == Some(from)
                    && !self.recovering
                    && self.quorum()?.contains(self.id)
                    && self.record.journal.position(last.index) == Some(last)
                {
                    self.campaign()?;
                }
                Ok(Some(Message::Transferred {
                    term: self.record.hard.term,
                }))
            }
            Message::Transferred { term } => {
                // 교시: "모든 기능이 바로 수행되고"
                // The old leader gives the successor its ordinary election
                // interval after observing that successor's durable term.
                if term == self.record.hard.term {
                    self.elapsed = 0;
                }
                Ok(None)
            }
            Message::Append {
                term,
                previous,
                entries,
                commit,
            } => {
                let mut accepted = None;
                if term == self.record.hard.term {
                    if self.role != Role::Follower || self.leader != Some(from)
                    {
                        self.follow(term, Some(from));
                    }
                    self.leader = Some(from);
                    self.elapsed = 0;
                    let mut replicas = Vec::new();
                    for entry in &entries {
                        if entry.position.term > term {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
                        // 실시간성을 보장해라."
                        // Append admission consumes membership metadata only.
                        // The exact operation bytes remain in the durable log
                        // and are decoded once when that entry is applied.
                        if let CommandMetadata::Configure {
                            configuration,
                            replicas: next,
                        } =
                            serde_json::from_slice::<CommandMetadata>(
                                &entry.payload,
                            )?
                        {
                            checked_configuration(configuration)?;
                            replicas.extend(next);
                        }
                    }
                    // 교시: "모든 기능이 바로 수행되고"
                    // An unchanged heartbeat keeps the durable state already
                    // acknowledged. Actual entries, votes and commits still
                    // reach storage before their reply.
                    let changed = entries.iter().any(|entry| {
                        self.record
                            .journal
                            .entry(entry.position.index)
                            .is_none_or(|previous| {
                                previous.position.term != entry.position.term
                                    || previous.payload != entry.payload
                            })
                    });
                    if let Ok(index) =
                        self.record.journal.append(previous, entries, commit)
                    {
                        self.dirty |= self.record.merge(&replicas)?;
                        self.dirty |= changed
                            || self.record.hard.commit
                                != self.record.journal.committed();
                        self.record.hard.commit =
                            self.record.journal.committed();
                        accepted = Some(index);
                    }
                }
                Ok(Some(Message::Appended {
                    term: self.record.hard.term,
                    accepted,
                    next: self
                        .record
                        .journal
                        .last()
                        .index
                        .saturating_add(consts::FIRST_INDEX),
                }))
            }
            Message::Appended {
                term,
                accepted,
                next,
            } => {
                if term == self.record.hard.term
                    && self.role == Role::Leader
                    && let Some(progress) = self.progress.get_mut(&from)
                {
                    if let Some(index) = accepted {
                        if index > self.record.journal.last().index {
                            return Err(ErrorKind::InvalidData.into());
                        }
                        progress.matched = progress.matched.max(index);
                        progress.next = progress
                            .matched
                            .saturating_add(consts::FIRST_INDEX);
                    } else {
                        progress.next = progress
                            .next
                            .saturating_sub(1)
                            .min(next)
                            .max(consts::FIRST_INDEX);
                    }
                    self.send_ready |= progress.next
                        <= self.record.journal.last().index
                        || self.successor == Some(from);
                    self.commit()?;
                }
                Ok(None)
            }
            Message::Snapshot {
                term,
                last,
                configuration,
                data,
            } => {
                self.install(
                    from,
                    term,
                    last,
                    configuration,
                    data,
                    snapshot_bytes,
                )?;
                Ok(Some(Message::Installed {
                    term: self.record.hard.term,
                    last,
                }))
            }
            Message::SnapshotChunk {
                term,
                last,
                configuration,
                offset,
                data,
                done,
            } => self
                .chunk(
                    from,
                    term,
                    last,
                    configuration,
                    offset,
                    data,
                    done,
                    snapshot_bytes,
                )
                .map(Some),
            Message::Installed { term, last } => {
                self.installed(from, term, last, None, true)?;
                Ok(None)
            }
            Message::ChunkInstalled {
                term,
                last,
                next,
                complete,
            } => {
                self.installed(from, term, last, Some(next), complete)?;
                Ok(None)
            }
        }
    }

    fn installed(
        &mut self,
        from: NodeId,
        term: Term,
        last: Position,
        next: Option<u64>,
        complete: bool,
    ) -> Result<()> {
        if term == self.record.hard.term
            && self.role == Role::Leader
            && let Some(progress) = self.progress.get_mut(&from)
            && let Some(snapshot) = &mut progress.snapshot
            && snapshot.last == last
        {
            if complete {
                progress.matched = progress.matched.max(last.index);
                progress.next = progress.matched.saturating_add(1);
                progress.snapshot = None;
                self.commit()?;
            } else if let Some(next) = next {
                let offset = usize::try_from(next)
                    .map_err(|_| ErrorKind::InvalidData)?;
                if offset > snapshot.bytes.len() {
                    return Err(ErrorKind::InvalidData.into());
                }
                snapshot.offset = offset;
            }
            self.send_ready = true;
        }
        Ok(())
    }

    fn install(
        &mut self,
        from: NodeId,
        term: Term,
        last: Position,
        configuration: Configuration,
        data: Vec<u8>,
        maximum: usize,
    ) -> Result<()> {
        if term != self.record.hard.term
            || last.term > term
            || data.len() > maximum
        {
            return Err(ErrorKind::InvalidData.into());
        }
        self.follow(term, Some(from));
        self.elapsed = 0;
        if last.index <= self.record.hard.commit {
            return Ok(());
        }
        let snapshot: Snapshot = serde_json::from_slice(&data)?;
        let configuration = checked_configuration(configuration)?;
        let suffix = if self.record.journal.position(last.index) == Some(last) {
            self.record
                .journal
                .entries_from(last.index.saturating_add(1))
                .unwrap_or_default()
                .to_vec()
        } else {
            Vec::new()
        };
        self.record.journal = Journal::restore(last, suffix, last.index)
            .map_err(|_| ErrorKind::InvalidData)?;
        self.record.hard.commit = last.index;
        self.record.bootstrap.configuration = configuration;
        self.record.snapshot = snapshot;
        self.retained.clear();
        self.retained_base = last;
        self.retained_bytes = 0;
        self.dirty = true;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn chunk(
        &mut self,
        from: NodeId,
        term: Term,
        last: Position,
        configuration: Configuration,
        offset: u64,
        data: Vec<u8>,
        done: bool,
        maximum: usize,
    ) -> Result<Message> {
        let reply = |term, next, complete| Message::ChunkInstalled {
            term,
            last,
            next,
            complete,
        };
        if term != self.record.hard.term {
            return Ok(reply(self.record.hard.term, 0, false));
        }
        if self.role != Role::Follower || self.leader != Some(from) {
            self.follow(term, Some(from));
        }
        self.elapsed = 0;
        if last.index <= self.record.hard.commit {
            return Ok(reply(term, 0, true));
        }
        if offset == 0 {
            self.receiving = Some(Receiving {
                from,
                term,
                transfer: Transfer {
                    last,
                    configuration: checked_configuration(configuration)?,
                    bytes: Vec::new(),
                    offset: 0,
                },
            });
        }
        let Some(receiving) = &mut self.receiving else {
            return Ok(reply(term, 0, false));
        };
        if receiving.from != from
            || receiving.term != term
            || receiving.transfer.last != last
        {
            return Ok(reply(term, 0, false));
        }
        let transfer = &mut receiving.transfer;
        if offset != transfer.bytes.len() as u64 {
            return Ok(reply(term, transfer.bytes.len() as u64, false));
        }
        if transfer.bytes.len().saturating_add(data.len()) > maximum {
            self.receiving = None;
            return Err(ErrorKind::InvalidData.into());
        }
        transfer.bytes.extend(data);
        let next = transfer.bytes.len() as u64;
        if done {
            let received =
                self.receiving.take().ok_or(ErrorKind::InvalidData)?;
            self.install(
                from,
                term,
                last,
                received.transfer.configuration,
                received.transfer.bytes,
                maximum,
            )?;
        }
        Ok(reply(term, next, done))
    }

    fn peers(&self) -> Result<Vec<NodeId>> {
        let configuration = self.record.configuration()?;
        let mut peers = configuration.incoming().to_vec();
        peers.extend(configuration.outgoing());
        // 교시: "고가용성(샤딩)과 견고성(RAFT)"
        // A pending final configuration still elects through both voting
        // majorities. Its candidate sends vote requests to those same
        // outgoing voters before the final configuration commits.
        if self.role != Role::Follower {
            peers.extend(self.quorum()?.outgoing());
        }
        if self.role == Role::Leader {
            peers.extend(self.desired.iter().map(|replica| replica.id));
            peers.extend(self.learners.iter().map(|replica| replica.id));
        }
        peers.sort_unstable();
        peers.dedup();
        Ok(peers)
    }

    pub(crate) fn outbound(
        &mut self,
        frame_bytes: usize,
        available: impl Fn(NodeId) -> bool,
    ) -> Result<Vec<Envelope>> {
        if !self.send_ready {
            return Ok(Vec::new());
        }
        self.send_ready = false;
        // 교시: "20 쓰레드에서 60초간 무한한 동시 부하 요청에서도 90% 가
        // 10ms 내에, 99% 가 20ms 내에, 최악의 경우가 80ms 내에 반응할 수
        // 있도록 실시간성을 보장해라."
        // A background snapshot yields between bounded chunks while the
        // same owner admits live requests. Every byte keeps its original
        // committed position and normal peer acknowledgement.
        let payload_bytes = (frame_bytes / consts::FRAME_PAYLOAD_DIVISOR)
            .min(consts::REPLICATION_PAYLOAD_BYTES);
        let peers = self.peers()?;
        let mut messages = Vec::new();
        for id in peers.into_iter().filter(|id| *id != self.id) {
            // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
            // 실시간성을 보장해라."
            // An active exchange already owns this peer's frame. Retain the
            // next send until it completes, then encode the current commit
            // and payload once for the newly available peer.
            if !available(id) {
                self.send_ready = true;
                continue;
            }
            let message = match self.role {
                Role::Follower => continue,
                Role::Candidate => Message::RequestVote {
                    term: self.record.hard.term,
                    last: self.record.journal.last(),
                },
                Role::Leader => {
                    let progress =
                        self.progress.entry(id).or_insert_with(|| Progress {
                            next: self
                                .record
                                .journal
                                .last()
                                .index
                                .saturating_add(1),
                            matched: consts::INITIAL_INDEX,
                            snapshot: None,
                        });
                    let previous = self
                        .record
                        .journal
                        .position(progress.next.saturating_sub(1))
                        .or_else(|| {
                            self.retained
                                .iter()
                                .find(|entry| {
                                    entry.position.index
                                        == progress.next.saturating_sub(1)
                                })
                                .map(|entry| entry.position)
                        })
                        .or_else(|| {
                            (self.retained_base.index
                                == progress.next.saturating_sub(1))
                            .then_some(self.retained_base)
                        });
                    if self.successor == Some(id)
                        && progress.matched >= self.record.journal.last().index
                    {
                        Message::Transfer {
                            term: self.record.hard.term,
                            last: self.record.journal.last(),
                        }
                    } else if previous.is_none() || progress.snapshot.is_some()
                    {
                        if progress.snapshot.is_none() {
                            progress.snapshot = Some(Transfer {
                                last: self.record.journal.base(),
                                configuration: self
                                    .record
                                    .bootstrap
                                    .configuration
                                    .clone(),
                                bytes: serde_json::to_vec(
                                    &self.record.snapshot,
                                )?,
                                offset: 0,
                            });
                        }
                        let snapshot = progress
                            .snapshot
                            .as_ref()
                            .ok_or(ErrorKind::InvalidData)?;
                        let end = snapshot
                            .offset
                            .saturating_add(payload_bytes)
                            .min(snapshot.bytes.len());
                        Message::SnapshotChunk {
                            term: self.record.hard.term,
                            last: snapshot.last,
                            configuration: snapshot.configuration.clone(),
                            offset: snapshot.offset as u64,
                            data: snapshot.bytes[snapshot.offset..end].to_vec(),
                            done: end == snapshot.bytes.len(),
                        }
                    } else {
                        let previous = previous.ok_or(ErrorKind::InvalidData)?;
                        let mut entries = Vec::new();
                        let mut size = 0;
                        for entry in self
                            .retained
                            .iter()
                            .filter(|entry| entry.position.index >= progress.next)
                            .chain(
                                self.record
                                    .journal
                                    .entries_from(progress.next.max(
                                        self.record.journal.base().index
                                            + consts::FIRST_INDEX,
                                    ))
                                    .unwrap_or_default(),
                            )
                        {
                            size += entry.payload.len();
                            if size
                                > frame_bytes / consts::FRAME_PAYLOAD_DIVISOR
                            {
                                break;
                            }
                            entries.push(entry.clone());
                        }
                        Message::Append {
                            term: self.record.hard.term,
                            previous,
                            entries,
                            commit: self.record.hard.commit,
                        }
                    }
                }
            };
            messages.push(Envelope {
                from: self.id,
                to: id,
                message,
            });
        }
        Ok(messages)
    }
}

pub(crate) fn membership(
    replicas: &[Replica],
    outgoing: Vec<NodeId>,
) -> Result<Configuration> {
    Configuration::new(
        replicas.iter().map(|replica| replica.id).collect(),
        outgoing,
    )
    .map_err(|_| ErrorKind::InvalidData.into())
}

fn checked_configuration(
    configuration: Configuration,
) -> Result<Configuration> {
    Configuration::new(
        configuration.incoming().to_vec(),
        configuration.outgoing().to_vec(),
    )
    .map_err(|_| ErrorKind::InvalidData.into())
}

fn check_bootstrap(bootstrap: &Bootstrap) -> Result<()> {
    checked_configuration(bootstrap.configuration.clone())?;
    membership(&bootstrap.replicas, Vec::new())?;
    for id in bootstrap
        .configuration
        .incoming()
        .iter()
        .chain(bootstrap.configuration.outgoing())
    {
        if !bootstrap.replicas.iter().any(|replica| replica.id == *id) {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    Ok(())
}

pub(crate) fn message_term(message: &Message) -> Term {
    match message {
        Message::RequestVote { term, .. }
        | Message::Vote { term, .. }
        | Message::Transfer { term, .. }
        | Message::Transferred { term, .. }
        | Message::Append { term, .. }
        | Message::Appended { term, .. }
        | Message::Snapshot { term, .. }
        | Message::Installed { term, .. }
        | Message::SnapshotChunk { term, .. }
        | Message::ChunkInstalled { term, .. } => *term,
    }
}
