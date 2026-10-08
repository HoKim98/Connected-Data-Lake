//! The online placement measurement: every query stream replayed under every
//! policy, one session per stream, policy and repetition.
//!
//! A session serves the generated relations from a source medium over
//! loopback TCP ([`::wasm_direct_example_placement_cost_guest::service`]) and
//! keeps one replica medium of the same kind, empty at first. Each query
//! pushes its delta to the source, then runs at the site the policy names:
//!
//! - **pull** moves the full snapshot into the replica and joins there;
//! - **offload** joins at the source and returns the result rows;
//! - **sync** moves the snapshot once and then the deltas after the replica
//!   cursor, or the snapshot again once the source journal folds past it;
//! - **myopic** and **credit** ask [`Rent`] under [`Horizon::Myopic`] and
//!   [`Horizon::Credit`], held as the placement of a `polytime::Runtime`.
//!
//! The adaptive policies predict the result bytes of a query from the last
//! query under the same minimum, and the refresh bytes from the committed
//! metadata: the encoded deltas after the replica cursor while the source
//! journal (named by the push acknowledgement) holds them, the snapshot
//! otherwise. Each query writes one [`Observation`] JSON line with the bytes
//! the placement moved in the PCD1 encoding (result rows, snapshot or
//! deltas), the bytes each direction carried on the wire, and the
//! nanoseconds of the push, the transfer and the join.

use alloc::{collections::BTreeMap, format, vec::Vec};
use core::{fmt, str::FromStr};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

use ::polylogy_graph::placement::{Horizon, Rent, Site};
use ::polytime::Runtime;
use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::U64Primitive,
    result::Result,
};
use ::wasm_direct_example_placement_cost_guest::{
    disk_store::DiskStore,
    durable::DurableReplica,
    engine::{self, Delta, Joined, Row, Side, Store, Summary},
    files,
    link::Traffic,
    measure::nanoseconds,
    medium::{Kind, Medium, Retention, Volatile},
    service::{self, Client},
    snapshot,
    workload::{self, Dimensions},
};

use crate::{
    consts::online::{
        EMPTY_SNAPSHOT, INITIAL_SNAPSHOT, REPLICA, RUN_LABEL, SOURCE,
    },
    scenario::Scenario,
};

/// How one session places its queries.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// The full snapshot moves to the replica before every query.
    #[default]
    Pull,
    /// Every query runs at the source.
    Offload,
    /// The replica catches up before every query.
    Sync,
    /// [`Rent`] under [`Horizon::Myopic`].
    Myopic,
    /// [`Rent`] under [`Horizon::Credit`].
    Credit,
}

impl Policy {
    /// Every policy, in the default order.
    pub const ALL: [Self; 5] = [
        Self::Pull,
        Self::Offload,
        Self::Sync,
        Self::Myopic,
        Self::Credit,
    ];

    /// Answers the name this policy is spelled as.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Offload => "offload",
            Self::Sync => "sync",
            Self::Myopic => "myopic",
            Self::Credit => "credit",
        }
    }

    /// Answers the horizon of an adaptive policy.
    #[inline]
    pub const fn horizon(self) -> Option<Horizon> {
        match self {
            Self::Pull | Self::Offload | Self::Sync => None,
            Self::Myopic => Some(Horizon::Myopic),
            Self::Credit => Some(Horizon::Credit),
        }
    }
}

impl fmt::Display for Policy {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Policy {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match Self::ALL.into_iter().find(|policy| policy.name() == name) {
            Some(policy) => Ok(policy),
            None => bail!(
                InvalidInput,
                "policy {name:?}: pull, offload, sync, myopic, credit"
            ),
        }
    }
}

/// The request of one online placement measurement.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Settings {
    /// The generated relations.
    pub dimensions: Dimensions,
    /// The query streams, in order.
    pub scenarios: Vec<Scenario>,
    /// The policies; repetition `r` starts at policy `r` and wraps.
    pub policies: Vec<Policy>,
    /// Queries of one stream.
    pub queries: u64,
    /// Repetitions of every stream under every policy.
    pub repetitions: u64,
    /// The medium source and replica keep.
    pub medium: Kind,
    /// Joined rows per batch.
    pub batch: usize,
    /// Operator bytes of a disk join.
    pub budget: usize,
    /// The journal each durable or disk medium retains.
    pub retention: Retention,
    /// The directory the measurement creates its own directory in.
    pub root: PathBuf,
    /// The observation file; `None` selects standard output.
    pub output: Option<PathBuf>,
}

/// One query of one session.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct Observation {
    /// The medium both ends keep.
    pub medium: Kind,
    /// The query stream.
    pub scenario: Scenario,
    /// The policy.
    pub policy: Policy,
    /// The repetition.
    pub repetition: u64,
    /// The query within its stream.
    pub query: u64,
    /// The sequence the source commits before the query.
    pub sequence: u64,
    /// The oldest cursor the source journal replays from.
    pub oldest: u64,
    /// The minimum the query reads.
    pub minimum: i64,
    /// Where the query runs.
    pub site: Site,
    /// Whether the replica received the full snapshot.
    pub full: bool,
    /// The sequence the replica holds before the query; `None` while the
    /// replica is empty.
    pub cursor: Option<u64>,
    /// The result bytes an adaptive policy predicts.
    pub predicted_remote: u64,
    /// The bytes that bring the replica to the committed state.
    pub predicted_refresh: u64,
    /// The rent [`Rent`] holds before the query.
    pub saved: u64,
    /// Encoded bytes of the delta.
    pub delta_bytes: u64,
    /// Encoded bytes of the committed snapshot.
    pub snapshot_bytes: u64,
    /// Encoded bytes of the result rows.
    pub result_bytes: u64,
    /// Encoded bytes the placement moved: the result, the snapshot or the
    /// deltas.
    pub moved_bytes: u64,
    /// Nanoseconds from the push through the last consumed row.
    pub total_ns: u64,
    /// Nanoseconds of the push round trip.
    pub mutation_ns: u64,
    /// Nanoseconds the source spent committing, inside the push.
    pub commit_ns: u64,
    /// Nanoseconds of the transfer into the replica and its installation.
    pub sync_ns: u64,
    /// Nanoseconds of the join and the consumption of every row.
    pub query_ns: u64,
    /// Bytes the push carried.
    pub mutation_traffic: Traffic,
    /// Bytes the transfer and the query carried.
    pub query_traffic: Traffic,
    /// Joined rows.
    pub result_rows: u64,
    /// The sum of every joined value.
    pub result_sum: i128,
}

/// The deltas of one stream and the encoded bytes each state moves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Stream {
    scenario: Scenario,
    deltas: Vec<Delta>,
    /// Encoded bytes of each delta.
    delta_bytes: Vec<u64>,
    /// Encoded snapshot bytes of the state each delta commits.
    snapshot_bytes: Vec<u64>,
}

impl Stream {
    /// Answers the stream of `scenario` over the relations of `store`.
    fn new(
        scenario: Scenario,
        store: &Store,
        dimensions: &Dimensions,
        queries: u64,
    ) -> Result<Self> {
        let header = engine::encode(&Delta::default()).len().to_u64();
        let row = engine::encode_upsert(Side::Left, &Row::default())
            .len()
            .to_u64();
        let mut state = store.clone();
        let mut stream = Self {
            scenario,
            ..Self::default()
        };
        for query in 0..queries {
            let delta = scenario.delta(&state.header, dimensions, query)?;
            state.apply(&delta)?;
            let rows = state.left.len().saturating_add(state.right.len());
            stream
                .delta_bytes
                .push(engine::encode(&delta).len().to_u64());
            stream
                .snapshot_bytes
                .push(header.saturating_add(row.saturating_mul(rows.to_u64())));
            stream.deltas.push(delta);
        }
        Ok(stream)
    }

    /// Answers the bytes that bring a replica at `cursor` to the state of
    /// query `index`, while the source journal replays from `oldest`.
    fn refresh(&self, cursor: Option<u64>, oldest: u64, index: usize) -> u64 {
        let snapshot = self.snapshot_bytes[index];
        let Some(cursor) = cursor.filter(|&cursor| cursor >= oldest) else {
            return snapshot;
        };
        usize::try_from(cursor)
            .ok()
            .and_then(|from| self.delta_bytes.get(from..=index))
            .map_or(snapshot, |deltas| deltas.iter().sum())
    }
}

/// The snapshot files a disk session opens its media from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Snapshots {
    initial: PathBuf,
    empty: PathBuf,
}

/// Runs every stream under every policy and writes one line per query to
/// `sink`; answers the lines.
pub fn run(settings: &Settings, sink: &mut dyn Write) -> Result<u64> {
    if settings.scenarios.is_empty() || settings.policies.is_empty() {
        bail!(InvalidInput, "a measurement runs a stream under a policy")
    }
    let store = workload::generate(&settings.dimensions)?;
    let streams = settings
        .scenarios
        .iter()
        .map(|&scenario| {
            Stream::new(
                scenario,
                &store,
                &settings.dimensions,
                settings.queries,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let root = match settings.medium {
        Kind::Memory => None,
        Kind::Durable | Kind::Disk => {
            Some(files::fresh_directory(&settings.root, RUN_LABEL)?)
        }
    };
    let snapshots = match (&root, settings.medium) {
        (Some(root), Kind::Disk) => {
            let snapshots = Snapshots {
                initial: root.join(INITIAL_SNAPSHOT),
                empty: root.join(EMPTY_SNAPSHOT),
            };
            snapshot::publish_store(&snapshots.initial, &store)?;
            snapshot::publish_store(&snapshots.empty, &Store::new())?;
            snapshots
        }
        _ => Snapshots::default(),
    };
    let row_bytes = engine::encode_rows(&[Joined::default()]).len().to_u64();
    let mut observations = 0_u64;
    for repetition in 0..settings.repetitions {
        let start = usize::try_from(repetition).unwrap_or(0);
        for stream in &streams {
            for offset in 0..settings.policies.len() {
                let policy = settings.policies
                    [start.wrapping_add(offset) % settings.policies.len()];
                let session = Session {
                    settings,
                    stream,
                    policy,
                    repetition,
                    row_bytes,
                };
                let directory =
                    root.as_deref().map_or_else(PathBuf::new, |root| {
                        root.join(format!(
                            "{}-{policy}-{repetition}",
                            stream.scenario
                        ))
                    });
                let lines =
                    session.open(&store, &snapshots, &directory, sink)?;
                observations = observations.saturating_add(lines);
            }
        }
    }
    sink.flush()?;
    Ok(observations)
}

/// One stream under one policy.
struct Session<'a> {
    settings: &'a Settings,
    stream: &'a Stream,
    policy: Policy,
    repetition: u64,
    /// Encoded bytes of one joined row.
    row_bytes: u64,
}

impl Session<'_> {
    /// Opens the source and the replica of the session medium under
    /// `directory` and runs the session.
    fn open(
        &self,
        store: &Store,
        snapshots: &Snapshots,
        directory: &Path,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        let retention = self.settings.retention;
        match self.settings.medium {
            Kind::Memory => self.drive(
                Volatile::new(store.clone()),
                Volatile::new(Store::new()),
                sink,
            ),
            Kind::Durable => self.drive(
                DurableReplica::open(
                    &directory.join(SOURCE),
                    Some(store),
                    retention,
                )?,
                DurableReplica::open(
                    &directory.join(REPLICA),
                    Some(&Store::new()),
                    retention,
                )?,
                sink,
            ),
            Kind::Disk => self.drive(
                DiskStore::open(
                    &directory.join(SOURCE),
                    Some(&snapshots.initial),
                    retention,
                )?,
                DiskStore::open(
                    &directory.join(REPLICA),
                    Some(&snapshots.empty),
                    retention,
                )?,
                sink,
            ),
        }
    }

    /// Serves `source` on loopback TCP and runs every query against it and
    /// `replica`.
    fn drive<M: Medium + Send + 'static>(
        &self,
        source: M,
        mut replica: M,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        let observations =
            service::on_loopback(source, self.policy, |client| {
                self.queries(client, &mut replica, sink)
            })?;
        ::wasm_direct_core::tracing::debug!(
            scenario = %self.stream.scenario,
            policy = %self.policy,
            repetition = self.repetition,
            observations,
            "the online placement session completed",
        );
        Ok(observations)
    }

    /// Runs every query of the stream.
    fn queries<M: Medium>(
        &self,
        client: &mut Client,
        replica: &mut M,
        sink: &mut dyn Write,
    ) -> Result<u64> {
        let Settings {
            batch,
            budget,
            medium,
            ..
        } = *self.settings;
        let runtime = Runtime::new(
            (),
            (),
            (),
            Rent::new(self.policy.horizon().unwrap_or_default()),
        );
        let rent = runtime.placement();
        let mut results = BTreeMap::<i64, u64>::new();
        let mut cached = false;
        let mut observations = 0_u64;
        for (index, delta) in self.stream.deltas.iter().enumerate() {
            client.take_traffic();
            let start = Instant::now();
            let ack = client.push(delta)?;
            let mutation_ns = nanoseconds(start);
            let mutation_traffic = client.take_traffic();
            let oldest = ack.sequence.saturating_sub(ack.retained.segments);
            let minimum = delta.header.minimum;
            let delta_bytes = self.stream.delta_bytes[index];
            let snapshot_bytes = self.stream.snapshot_bytes[index];
            let cursor = cached.then(|| replica.header().sequence);
            let refresh = self.stream.refresh(cursor, oldest, index);
            let predicted = results.get(&minimum).copied().unwrap_or(0);
            let saved = rent.saved();
            let site = match self.policy {
                Policy::Pull | Policy::Sync => Site::Replica,
                Policy::Offload => Site::Remote,
                Policy::Myopic | Policy::Credit => {
                    rent.choose(predicted, refresh, cached)
                }
            };
            let full = site == Site::Replica
                && (!cached || self.policy == Policy::Pull);
            let mut summary = Summary::default();
            let mut sync_ns = 0;
            let query_ns = match site {
                Site::Remote => {
                    let query_start = Instant::now();
                    client.query(batch, budget, &mut |rows| {
                        summary.consume(rows)
                    })?;
                    nanoseconds(query_start)
                }
                Site::Replica => {
                    let sync_start = Instant::now();
                    client.synchronize(replica, full)?;
                    sync_ns = nanoseconds(sync_start);
                    cached = true;
                    let query_start = Instant::now();
                    replica.query(batch, budget, &mut |rows| {
                        summary.consume(&engine::decode_rows(
                            &engine::encode_rows(rows),
                        )?)
                    })?;
                    nanoseconds(query_start)
                }
            };
            let total_ns = nanoseconds(start);
            let result_bytes = summary.rows.saturating_mul(self.row_bytes);
            let moved_bytes = match site {
                Site::Remote => result_bytes,
                Site::Replica if full => snapshot_bytes,
                Site::Replica => refresh,
            };
            results.insert(minimum, result_bytes);
            rent.observe(site, result_bytes, delta_bytes);
            let observation = Observation {
                medium,
                scenario: self.stream.scenario,
                policy: self.policy,
                repetition: self.repetition,
                query: index.to_u64(),
                sequence: ack.sequence,
                oldest,
                minimum,
                site,
                full,
                cursor,
                predicted_remote: predicted,
                predicted_refresh: refresh,
                saved,
                delta_bytes,
                snapshot_bytes,
                result_bytes,
                moved_bytes,
                total_ns,
                mutation_ns,
                commit_ns: ack.commit_ns,
                sync_ns,
                query_ns,
                mutation_traffic,
                query_traffic: client.take_traffic(),
                result_rows: summary.rows,
                result_sum: summary.sum,
            };
            ::serde_json::to_writer(&mut *sink, &observation)?;
            sink.write_all(b"\n")?;
            observations = observations.saturating_add(1);
        }
        Ok(observations)
    }
}
