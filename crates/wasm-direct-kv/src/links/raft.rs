//! Fixed membership Raft with an eDMA queue as the state owner.

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_direct_core::{builtins, result::Result};

use super::{
    consts,
    model::{Answer, Client, Config, Link},
    store::Store,
    transport::ClientReply,
};

// 교시: "고가용성(샤딩)과 견고성(RAFT)과 휘발성 등이 보장되어야 한다."
#[derive(Clone, Deserialize, Serialize)]
pub enum Operation {
    Put(String, Link),
    Barrier,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Entry {
    pub term: u64,
    pub operation: Operation,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Snapshot {
    pub index: u64,
    pub term: u64,
    pub store: Store,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Recovery {
    pub term: u64,
    pub snapshot: Snapshot,
    pub entries: Vec<Entry>,
    pub committed: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub enum Rpc {
    Probe,
    State(Recovery),
    Vote {
        term: u64,
        candidate: usize,
        index: u64,
        last_term: u64,
    },
    Voted {
        term: u64,
        granted: bool,
    },
    Append {
        term: u64,
        leader: usize,
        previous: u64,
        previous_term: u64,
        entries: Vec<Entry>,
        committed: u64,
    },
    Appended {
        term: u64,
        accepted: bool,
        index: u64,
    },
    Install {
        term: u64,
        leader: usize,
        snapshot: Snapshot,
    },
    Installed {
        term: u64,
        index: u64,
    },
}

enum Role {
    Recovering,
    Follower,
    Candidate,
    Leader,
}

enum Waiting {
    Create { key: String, expires_at: u64 },
    Get(String),
}

struct Pending {
    operation: Waiting,
    reply: ClientReply,
    deadline: u64,
}

pub struct Node {
    pub config: Config,
    term: u64,
    voted_for: Option<usize>,
    leader: Option<usize>,
    role: Role,
    snapshot: Snapshot,
    entries: Vec<Entry>,
    committed: u64,
    applied: u64,
    store: Store,
    votes: Vec<bool>,
    next: Vec<u64>,
    matched: Vec<u64>,
    pub busy: Vec<bool>,
    recovery: BTreeMap<usize, Recovery>,
    pending: BTreeMap<u64, Pending>,
    election: u64,
    heartbeat: u64,
}

impl Node {
    pub async fn new(config: Config, now: u64) -> Result<Self> {
        let count = config.peers.len();
        let mut node = Self {
            config,
            term: 0,
            voted_for: None,
            leader: None,
            role: Role::Recovering,
            snapshot: Snapshot::default(),
            entries: Vec::new(),
            committed: 0,
            applied: 0,
            store: Store::default(),
            votes: vec![false; count],
            next: vec![1; count],
            matched: vec![0; count],
            busy: vec![false; count],
            recovery: BTreeMap::new(),
            pending: BTreeMap::new(),
            election: now,
            heartbeat: now,
        };
        node.recovery.insert(node.config.member, node.state());
        node.recover(now).await?;
        Ok(node)
    }

    fn last_index(&self) -> u64 {
        self.snapshot.index + u64::try_from(self.entries.len()).unwrap()
    }

    fn term_at(&self, index: u64) -> Option<u64> {
        if index == self.snapshot.index {
            Some(self.snapshot.term)
        } else {
            index
                .checked_sub(self.snapshot.index + 1)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| self.entries.get(index))
                .map(|entry| entry.term)
        }
    }

    fn last_term(&self) -> u64 {
        self.term_at(self.last_index()).unwrap()
    }

    fn majority(&self, count: usize) -> bool {
        count > self.config.peers.len() / 2
    }

    fn state(&self) -> Recovery {
        Recovery {
            term: self.term,
            snapshot: self.snapshot.clone(),
            entries: self.entries.clone(),
            committed: self.committed,
        }
    }

    async fn reset_election(&mut self, now: u64) -> Result<()> {
        let mut bytes = [0_u8; 8];
        builtins::clock::fill_random(&mut bytes).await?;
        self.election = now
            + self.config.election_ms
            + u64::from_le_bytes(bytes) % self.config.election_ms;
        Ok(())
    }

    async fn follow(&mut self, term: u64, now: u64) -> Result<()> {
        if term > self.term {
            self.term = term;
            self.voted_for = None;
        }
        self.role = Role::Follower;
        self.leader = None;
        // 교시: "고가용성(샤딩)과 견고성(RAFT)과 휘발성 등이 보장되어야 한다."
        // A displaced leader's replies belong to its own log entries.
        for (_, pending) in core::mem::take(&mut self.pending) {
            let _ = pending.reply.send(Answer::leader(None)).await;
            let _ = pending.reply.close().await;
        }
        self.reset_election(now).await
    }

    async fn recover(&mut self, now: u64) -> Result<()> {
        // A replacement first hears every fixed member. This carries the
        // previous incarnation's election term across its volatile restart.
        // Existing members keep their quorum while the replacement catches up.
        if self.recovery.len() != self.config.peers.len() {
            return Ok(());
        }
        let term = self
            .recovery
            .values()
            .map(|state| state.term)
            .max()
            .unwrap();
        let state = self
            .recovery
            .values()
            .max_by_key(|state| {
                let last_term = state
                    .entries
                    .last()
                    .map(|entry| entry.term)
                    .unwrap_or(state.snapshot.term);
                (last_term, state.snapshot.index + state.entries.len() as u64)
            })
            .unwrap()
            .clone();
        self.snapshot = state.snapshot;
        self.entries = state.entries;
        self.committed = state.committed;
        self.applied = self.snapshot.index;
        self.store = self.snapshot.store.clone();
        self.recovery.clear();
        self.follow(term + 1, now).await?;
        self.apply(now).await;
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        let _ = wasm_direct_core::print::STDERR
            .write_str(&alloc::format!(
                "KV guest {}/{} recovered term {}\n",
                self.config.shard,
                self.config.member,
                self.term
            ))
            .await;
        Ok(())
    }

    async fn become_leader(&mut self, now: u64) {
        self.role = Role::Leader;
        self.leader = Some(self.config.member);
        let next = self.last_index() + 1;
        self.next.fill(next);
        self.matched.fill(0);
        self.entries.push(Entry {
            term: self.term,
            operation: Operation::Barrier,
        });
        self.matched[self.config.member] = self.last_index();
        self.heartbeat = now;
        self.advance(now).await;
        let _ = wasm_direct_core::print::STDERR
            .write_str(&alloc::format!(
                "KV guest {}/{} leads term {}\n",
                self.config.shard,
                self.config.member,
                self.term
            ))
            .await;
    }

    pub async fn incoming(&mut self, rpc: Rpc, now: u64) -> Result<Rpc> {
        if matches!(rpc, Rpc::Probe) {
            return Ok(Rpc::State(self.state()));
        }
        match rpc {
            Rpc::Vote {
                term,
                candidate,
                index,
                last_term,
            } => {
                let recovered = !matches!(self.role, Role::Recovering);
                if recovered && term > self.term {
                    self.follow(term, now).await?;
                }
                let granted = recovered
                    && term == self.term
                    && self.voted_for.is_none_or(|voted| voted == candidate)
                    && (last_term, index)
                        >= (self.last_term(), self.last_index());
                if granted {
                    self.voted_for = Some(candidate);
                    self.reset_election(now).await?;
                }
                Ok(Rpc::Voted {
                    term: self.term,
                    granted,
                })
            }
            Rpc::Append {
                term,
                leader,
                previous,
                previous_term,
                entries,
                committed,
            } => {
                let acknowledged = previous + entries.len() as u64;
                let active =
                    !matches!(self.role, Role::Recovering) && term >= self.term;
                if active {
                    self.follow(term, now).await?;
                    self.leader = Some(leader);
                }
                let accepted =
                    active && self.term_at(previous) == Some(previous_term);
                if accepted {
                    for (offset, entry) in entries.into_iter().enumerate() {
                        let index = previous + 1 + offset as u64;
                        if self
                            .term_at(index)
                            .is_some_and(|term| term != entry.term)
                        {
                            self.entries.truncate(
                                (index - self.snapshot.index - 1) as usize,
                            );
                        }
                        if index > self.last_index() {
                            self.entries.push(entry);
                        }
                    }
                    self.committed =
                        self.committed.max(committed.min(self.last_index()));
                    self.apply(now).await;
                }
                Ok(Rpc::Appended {
                    term: self.term,
                    accepted,
                    index: if accepted {
                        acknowledged
                    } else {
                        self.last_index()
                    },
                })
            }
            Rpc::Install {
                term,
                leader,
                snapshot,
            } => {
                if !matches!(self.role, Role::Recovering) && term >= self.term {
                    self.follow(term, now).await?;
                    self.leader = Some(leader);
                    if snapshot.index > self.committed {
                        if self.term_at(snapshot.index) == Some(snapshot.term) {
                            self.entries.drain(
                                ..(snapshot.index - self.snapshot.index)
                                    as usize,
                            );
                        } else {
                            self.entries.clear();
                        }
                        self.committed = snapshot.index;
                        self.applied = snapshot.index;
                        self.store = snapshot.store.clone();
                        self.snapshot = snapshot;
                    }
                }
                Ok(Rpc::Installed {
                    term: self.term,
                    index: self.snapshot.index,
                })
            }
            _ => Ok(Rpc::State(self.state())),
        }
    }

    pub async fn received(
        &mut self,
        peer: usize,
        rpc: Rpc,
        now: u64,
    ) -> Result<()> {
        match rpc {
            Rpc::State(state) if matches!(self.role, Role::Recovering) => {
                self.recovery.insert(peer, state);
                self.recover(now).await?;
            }
            Rpc::Voted { term, granted } => {
                if term > self.term {
                    self.follow(term, now).await?;
                }
                if term == self.term
                    && matches!(self.role, Role::Candidate)
                    && granted
                {
                    self.votes[peer] = true;
                    if self.majority(
                        self.votes.iter().filter(|vote| **vote).count(),
                    ) {
                        self.become_leader(now).await;
                    }
                }
            }
            Rpc::Appended {
                term,
                accepted,
                index,
            } => {
                if term > self.term {
                    self.follow(term, now).await?;
                }
                if term == self.term && matches!(self.role, Role::Leader) {
                    if accepted {
                        self.matched[peer] = self.matched[peer].max(index);
                        self.next[peer] = index + 1;
                        self.advance(now).await;
                    } else {
                        self.next[peer] = self.next[peer]
                            .saturating_sub(1)
                            .min(index + 1)
                            .max(1);
                    }
                }
            }
            Rpc::Installed { term, index } => {
                if term > self.term {
                    self.follow(term, now).await?;
                }
                if term == self.term && matches!(self.role, Role::Leader) {
                    self.matched[peer] = index;
                    self.next[peer] = index + 1;
                    self.advance(now).await;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn tick(&mut self, now: u64) -> Result<Vec<(usize, Rpc)>> {
        self.store.expire(now / 1000);
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(index, _)| *index)
            .collect();
        for index in expired {
            let pending = self.pending.remove(&index).unwrap();
            let _ = pending.reply.send(Answer::leader(self.leader)).await;
            let _ = pending.reply.close().await;
        }
        if matches!(self.role, Role::Follower | Role::Candidate)
            && now >= self.election
        {
            self.role = Role::Candidate;
            self.term += 1;
            self.voted_for = Some(self.config.member);
            self.leader = None;
            self.votes.fill(false);
            self.votes[self.config.member] = true;
            self.reset_election(now).await?;
            if self.majority(1) {
                self.become_leader(now).await;
            }
        }
        if now < self.heartbeat {
            return Ok(Vec::new());
        }
        self.heartbeat = now + self.config.heartbeat_ms;
        let mut requests = Vec::new();
        for peer in 0..self.config.peers.len() {
            if peer == self.config.member || self.busy[peer] {
                continue;
            }
            let request = match self.role {
                Role::Recovering => Some(Rpc::Probe),
                Role::Candidate => Some(Rpc::Vote {
                    term: self.term,
                    candidate: self.config.member,
                    index: self.last_index(),
                    last_term: self.last_term(),
                }),
                Role::Leader if self.next[peer] <= self.snapshot.index => {
                    Some(Rpc::Install {
                        term: self.term,
                        leader: self.config.member,
                        snapshot: self.snapshot.clone(),
                    })
                }
                Role::Leader => {
                    let previous = self.next[peer] - 1;
                    let start = (previous - self.snapshot.index) as usize;
                    let end =
                        (start + consts::LOG_BATCH).min(self.entries.len());
                    Some(Rpc::Append {
                        term: self.term,
                        leader: self.config.member,
                        previous,
                        previous_term: self.term_at(previous).unwrap(),
                        entries: self.entries[start..end].to_vec(),
                        committed: self.committed,
                    })
                }
                Role::Follower => None,
            };
            if let Some(request) = request {
                self.busy[peer] = true;
                requests.push((peer, request));
            }
        }
        Ok(requests)
    }

    pub async fn client(
        &mut self,
        request: Client,
        reply: ClientReply,
        now: u64,
    ) -> Result<()> {
        if matches!(request, Client::Health) {
            let answer = Answer::new(
                if matches!(self.role, Role::Recovering) {
                    503
                } else {
                    200
                },
                json!({"guest":"polyasm32","member":self.config.member,
                    "shard":self.config.shard,"term":self.term,"leader":self.leader,
                    "committed":self.committed,"links":self.store.links.len()}),
            );
            let result = reply.send(answer).await;
            let _ = reply.close().await;
            return result;
        }
        if !matches!(self.role, Role::Leader) {
            let result = reply.send(Answer::leader(self.leader)).await;
            let _ = reply.close().await;
            return result;
        }
        if self.last_index() - self.applied >= self.config.capacity as u64 {
            let result = reply
                .send(Answer::new(
                    429,
                    json!({"error":"Link capacity reached"}),
                ))
                .await;
            let _ = reply.close().await;
            return result;
        }
        let (operation, waiting) = match request {
            Client::Create(create) => {
                self.store.expire(now / 1000);
                if self.store.links.len() + self.pending.len()
                    >= self.config.capacity
                {
                    let result = reply
                        .send(Answer::new(
                            429,
                            json!({"error":"Link capacity reached"}),
                        ))
                        .await;
                    let _ = reply.close().await;
                    return result;
                }
                let key = loop {
                    let key = Store::key(&self.config).await?;
                    let pending = self.entries.iter().any(|entry| {
                        matches!(&entry.operation, Operation::Put(existing, _) if existing == &key)
                    });
                    if !pending && !self.store.links.contains_key(&key) {
                        break key;
                    }
                };
                let link = Store::link(&self.config, create, now / 1000);
                let queued_bytes: usize = self
                    .entries
                    .iter()
                    .skip((self.applied - self.snapshot.index) as usize)
                    .map(|entry| match &entry.operation {
                        Operation::Put(key, link) => Store::size(key, link),
                        Operation::Barrier => 0,
                    })
                    .sum();
                if self.store.bytes + queued_bytes + Store::size(&key, &link)
                    > self.config.memory_bytes
                {
                    let result = reply
                        .send(Answer::new(
                            429,
                            json!({"error":"Link capacity reached"}),
                        ))
                        .await;
                    let _ = reply.close().await;
                    return result;
                }
                let expires_at = link.expires_at;
                (
                    Operation::Put(key.clone(), link),
                    Waiting::Create { key, expires_at },
                )
            }
            Client::Get(key) => (Operation::Barrier, Waiting::Get(key)),
            Client::Health => unreachable!(),
        };
        self.entries.push(Entry {
            term: self.term,
            operation,
        });
        let index = self.last_index();
        self.matched[self.config.member] = index;
        self.pending.insert(
            index,
            Pending {
                operation: waiting,
                reply,
                deadline: now + self.config.request_ms,
            },
        );
        self.heartbeat = now;
        self.advance(now).await;
        Ok(())
    }

    async fn advance(&mut self, now: u64) {
        let mut matched = self.matched.clone();
        matched.sort_unstable();
        let candidate = matched[matched.len() / 2];
        if candidate > self.committed
            && self.term_at(candidate) == Some(self.term)
        {
            self.committed = candidate;
            self.apply(now).await;
        }
    }

    async fn apply(&mut self, now: u64) {
        while self.applied < self.committed {
            self.applied += 1;
            let entry = &self.entries
                [(self.applied - self.snapshot.index - 1) as usize];
            if let Operation::Put(key, link) = &entry.operation {
                if link.expires_at > now / 1000 {
                    self.store.put(key.clone(), link.clone());
                }
            }
            if let Some(pending) = self.pending.remove(&self.applied) {
                let answer = match pending.operation {
                    Waiting::Create { key, expires_at } => Answer::new(
                        201,
                        json!({
                            "url":alloc::format!("{}/{}", self.config.public_origin, key),
                            "key":key,"expiresAt":expires_at,
                        }),
                    ),
                    Waiting::Get(key) => match self.store.get(&key, now / 1000)
                    {
                        Some(link) => Answer::new(
                            200,
                            serde_json::to_value(link).unwrap(),
                        ),
                        None => {
                            Answer::new(404, json!({"error":"Link expired"}))
                        }
                    },
                };
                let _ = pending.reply.send(answer).await;
                let _ = pending.reply.close().await;
            }
        }
        if self.applied - self.snapshot.index >= consts::SNAPSHOT_ENTRIES {
            let term = self.term_at(self.applied).unwrap();
            self.store.expire(now / 1000);
            self.entries
                .drain(..(self.applied - self.snapshot.index) as usize);
            self.snapshot = Snapshot {
                index: self.applied,
                term,
                store: self.store.clone(),
            };
        }
    }
}
