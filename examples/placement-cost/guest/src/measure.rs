//! The placement measurement: one query placed next to its data, or its
//! data moved next to the query, cycle after cycle of committed changes.
//!
//! For each [`Strategy`] in order, a source medium serves the bootstrap
//! relations over loopback TCP ([`crate::service`]). Cycle zero queries the
//! bootstrap; each later cycle first pushes one delta to the source and then
//! queries the committed state:
//!
//! - **pull** moves the full snapshot into the replica and joins there;
//! - **offload** runs the join at the source and returns its rows;
//! - **sync** moves the snapshot once and then the deltas alone.
//!
//! Every cycle writes one [`Observation`] JSON line: the nanoseconds of the
//! push, of the source commit, of the transfer into the replica and of the
//! query, the bytes each direction carried, the journal both media retain,
//! and the rows, groups and value sum of the answer. A local join hands its
//! rows through the same row encoding a returned row travels in, so both
//! placements pay for one encoding of the result.

use alloc::{format, vec::Vec};
use core::{fmt, str::FromStr};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    consts::durable::SEGMENT_LIMIT,
    disk_store::DiskStore,
    durable::DurableReplica,
    engine::{self, Delta, Header, Store, Summary},
    files,
    link::Traffic,
    medium::{Kind, Medium, Retained, Retention, Volatile},
    service::{self, Ack, Client},
    snapshot,
    workload::{self, Dimensions, Extent, Mutations},
};

/// Where one query runs relative to its data.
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
pub enum Strategy {
    /// Moves the full snapshot to the query each cycle.
    #[default]
    Pull,
    /// Runs the query next to the data and returns its rows.
    Offload,
    /// Moves the snapshot once, then the deltas alone.
    Sync,
}

impl Strategy {
    /// Every strategy, in the default order.
    pub const ALL: [Self; 3] = [Self::Pull, Self::Offload, Self::Sync];

    /// Answers the name this strategy is spelled as.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Offload => "offload",
            Self::Sync => "sync",
        }
    }
}

impl fmt::Display for Strategy {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Strategy {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "pull" => Ok(Self::Pull),
            "offload" => Ok(Self::Offload),
            "sync" => Ok(Self::Sync),
            _ => bail!(InvalidInput, "strategy {name:?}: pull, offload, sync"),
        }
    }
}

/// The bootstrap relations.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Input {
    /// Relations [`workload::generate`] builds.
    Generated(Dimensions),
    /// The relations of one PCD1 snapshot file.
    Snapshot(PathBuf),
}

impl Input {
    /// Answers the relations in memory.
    pub fn store(&self) -> Result<Store> {
        match self {
            Self::Generated(dimensions) => workload::generate(dimensions),
            Self::Snapshot(path) => Store::from_snapshot(&engine::decode(
                &files::read_limited(path, SEGMENT_LIMIT)?,
            )?),
        }
    }

    /// Answers a snapshot file of the relations, writing generated ones to
    /// `<root>/initial.pcd`.
    pub fn snapshot_file(&self, root: &Path) -> Result<PathBuf> {
        match self {
            Self::Generated(dimensions) => {
                let path = root.join("initial.pcd");
                snapshot::publish_store(
                    &path,
                    &workload::generate(dimensions)?,
                )?;
                Ok(path)
            }
            Self::Snapshot(path) => Ok(path.clone()),
        }
    }
}

/// The deltas every strategy replays.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Changes {
    /// `cycles` deltas [`workload::mutation`] answers.
    Generated {
        /// How each cycle changes the relations.
        mutations: Mutations,
        /// Cycles after the bootstrap.
        cycles: u64,
    },
    /// The PCD1 delta files, one per cycle.
    Files(Vec<PathBuf>),
}

impl Changes {
    /// Answers the deltas after `header` over relations of `extent`.
    pub fn deltas(
        &self,
        header: &Header,
        extent: &Extent,
    ) -> Result<Vec<Delta>> {
        match self {
            Self::Generated { mutations, cycles } => {
                workload::mutations(mutations, header, extent, *cycles)
            }
            Self::Files(paths) => paths
                .iter()
                .map(|path| files::read_delta(path, SEGMENT_LIMIT))
                .collect(),
        }
    }
}

/// The request of one placement measurement.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Settings {
    /// The bootstrap relations.
    pub input: Input,
    /// The deltas of the cycles.
    pub changes: Changes,
    /// The strategies, in the order they run.
    pub order: Vec<Strategy>,
    /// Joined rows per batch.
    pub batch: usize,
    /// Operator bytes of a disk join.
    pub budget: usize,
    /// The journal each durable or disk medium retains.
    pub retention: Retention,
    /// The directory the measurement creates its own directory in.
    pub root: PathBuf,
    /// The observation file; absent selects standard output.
    pub output: Option<PathBuf>,
}

/// One cycle of one strategy.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct Observation {
    /// The medium both ends keep.
    pub medium: Kind,
    /// The strategy.
    pub strategy: Strategy,
    /// The cycle; zero names the bootstrap.
    pub cycle: u64,
    /// Left rows of the bootstrap.
    pub left_rows: u64,
    /// Right rows of the bootstrap.
    pub right_rows: u64,
    /// Joined rows per batch.
    pub batch_rows: usize,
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
    /// The journal the source retains.
    pub source: Retained,
    /// The journal the replica retains.
    pub replica: Retained,
    /// The operator buffer bound of the join.
    pub buffer_bound: u64,
    /// Joined rows.
    pub result_rows: u64,
    /// Distinct keys among them.
    pub result_groups: u64,
    /// The sum of every joined value.
    pub result_sum: i128,
}

/// Answers the nanoseconds since `start`.
#[inline]
pub fn nanoseconds(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// What every strategy of one measurement shares.
struct Plan<'a> {
    kind: Kind,
    settings: &'a Settings,
    extent: Extent,
    deltas: Vec<Delta>,
}

/// Runs the measurement over `kind` and writes one line per strategy and
/// cycle to `sink`; answers the lines.
pub fn run(
    kind: Kind,
    settings: &Settings,
    sink: &mut dyn Write,
) -> Result<u64> {
    if settings.order.is_empty() {
        bail!(InvalidInput, "a measurement runs at least one strategy")
    }
    let observations = match kind {
        Kind::Memory => {
            let store = settings.input.store()?;
            let plan = plan(kind, settings, &store)?;
            drive(
                &plan,
                |_| Ok(Volatile::new(store.clone())),
                |_| Ok(Volatile::new(Store::new())),
                sink,
            )
        }
        Kind::Durable => {
            let root = files::fresh_directory(&settings.root, kind.name())?;
            let store = settings.input.store()?;
            let plan = plan(kind, settings, &store)?;
            let retention = settings.retention;
            drive(
                &plan,
                |name| {
                    DurableReplica::open(
                        &root.join(name),
                        Some(&store),
                        retention,
                    )
                },
                |name| {
                    DurableReplica::open(
                        &root.join(name),
                        Some(&Store::new()),
                        retention,
                    )
                },
                sink,
            )
        }
        Kind::Disk => {
            let root = files::fresh_directory(&settings.root, kind.name())?;
            let initial = settings.input.snapshot_file(&root)?;
            let metadata = snapshot::scan(&initial)?;
            let empty = root.join("empty.pcd");
            snapshot::publish_store(&empty, &Store::new())?;
            let plan = Plan {
                kind,
                settings,
                extent: metadata.extent(),
                deltas: settings
                    .changes
                    .deltas(&metadata.header, &metadata.extent())?,
            };
            let retention = settings.retention;
            drive(
                &plan,
                |name| {
                    DiskStore::open(&root.join(name), Some(&initial), retention)
                },
                |name| {
                    DiskStore::open(&root.join(name), Some(&empty), retention)
                },
                sink,
            )
        }
    }?;
    sink.flush()?;
    Ok(observations)
}

/// Answers the plan over the in-memory relations `store`.
fn plan<'a>(
    kind: Kind,
    settings: &'a Settings,
    store: &Store,
) -> Result<Plan<'a>> {
    let extent = Extent {
        left: store.left.len().to_u64(),
        right: store.right.len().to_u64(),
    };
    Ok(Plan {
        kind,
        settings,
        extent,
        deltas: settings.changes.deltas(&store.header, &extent)?,
    })
}

/// Runs every strategy of `plan`: `source` opens the source medium of one
/// strategy and `replica` its replica, each by directory name.
fn drive<M: Medium + Send + 'static>(
    plan: &Plan<'_>,
    source: impl Fn(&str) -> Result<M>,
    replica: impl Fn(&str) -> Result<M>,
    sink: &mut dyn Write,
) -> Result<u64> {
    let mut observations = 0_u64;
    for &strategy in &plan.settings.order {
        let medium = source(&format!("{strategy}-source"))?;
        let measured = service::on_loopback(medium, strategy, |client| {
            cycles(
                plan,
                strategy,
                client,
                || replica(&format!("{strategy}-replica")),
                sink,
            )
        })?;
        observations = observations.saturating_add(measured);
    }
    Ok(observations)
}

/// Runs every cycle of one strategy.
fn cycles<M: Medium>(
    plan: &Plan<'_>,
    strategy: Strategy,
    client: &mut Client,
    open: impl Fn() -> Result<M>,
    sink: &mut dyn Write,
) -> Result<u64> {
    let Settings { batch, budget, .. } = *plan.settings;
    let mut replica: Option<M> = None;
    let mut observations = 0_u64;
    let pushes = core::iter::once(None).chain(plan.deltas.iter().map(Some));
    for (cycle, delta) in (0_u64..).zip(pushes) {
        client.take_traffic();
        let start = Instant::now();
        let ack = match delta {
            Some(delta) => client.push(delta)?,
            None => Ack::default(),
        };
        let mutation_ns = nanoseconds(start);
        let mutation_traffic = client.take_traffic();
        let mut summary = Summary::default();
        let mut sync_ns = 0;
        let mut buffer_bound = 0;
        let mut replica_retained = Retained::default();
        let query_ns;
        match strategy {
            Strategy::Offload => {
                let query_start = Instant::now();
                client
                    .query(batch, budget, &mut |rows| summary.consume(rows))?;
                query_ns = nanoseconds(query_start);
            }
            Strategy::Pull | Strategy::Sync => {
                let sync_start = Instant::now();
                let held = match replica {
                    Some(ref mut held) => held,
                    None => replica.insert(open()?),
                };
                client.synchronize(
                    held,
                    strategy == Strategy::Pull || cycle == 0,
                )?;
                sync_ns = nanoseconds(sync_start);
                let query_start = Instant::now();
                let answered = held.query(batch, budget, &mut |rows| {
                    summary.consume(&engine::decode_rows(
                        &engine::encode_rows(rows),
                    )?)
                })?;
                query_ns = nanoseconds(query_start);
                buffer_bound = answered.buffer_bound;
                replica_retained = held.retained();
            }
        }
        let observation = Observation {
            medium: plan.kind,
            strategy,
            cycle,
            left_rows: plan.extent.left,
            right_rows: plan.extent.right,
            batch_rows: batch,
            total_ns: nanoseconds(start),
            mutation_ns,
            commit_ns: ack.commit_ns,
            sync_ns,
            query_ns,
            mutation_traffic,
            query_traffic: client.take_traffic(),
            source: ack.retained,
            replica: replica_retained,
            buffer_bound,
            result_rows: summary.rows,
            result_groups: summary.groups.len().to_u64(),
            result_sum: summary.sum,
        };
        ::serde_json::to_writer(&mut *sink, &observation)?;
        sink.write_all(b"\n")?;
        observations = observations.saturating_add(1);
    }
    Ok(observations)
}
