//! The store commands: snapshot and delta files, a store served as a TCP
//! source, and the clients that push to it, synchronize from it, query it
//! and stop it.

use std::{
    fs::{self, File},
    io::{BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::json;
use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_example_placement_cost_guest::{
    disk_store::DiskStore,
    durable::DurableReplica,
    engine::{self, Delta, Header, Store},
    files,
    medium::{Kind, Medium, Volatile},
    service::{self, Client},
    snapshot,
};

use crate::{
    Journal,
    consts::{DEFAULT_ADDRESS, DEFAULT_BATCH, DEFAULT_BUDGET},
};

/// Writes one JSON line to `report`.
fn line(report: &mut dyn Write, value: &serde_json::Value) -> Result<()> {
    serde_json::to_writer(&mut *report, value)?;
    report.write_all(b"\n")?;
    Ok(())
}

/// The options of `import`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Import {
    /// Left relation: `id`, `key` or `NULL`, `value` per line.
    #[arg(long)]
    left: PathBuf,

    /// Right relation: `id`, `key` or `NULL`, `value` per line.
    #[arg(long)]
    right: PathBuf,

    /// New snapshot file.
    #[arg(long)]
    output: PathBuf,
}

impl Import {
    /// Writes the snapshot and reports its row counts.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let mut store = Store::new();
        store.left = files::relation(BufReader::new(File::open(&self.left)?))?;
        store.right =
            files::relation(BufReader::new(File::open(&self.right)?))?;
        let metadata = snapshot::publish_store(&self.output, &store)?;
        line(
            report,
            &json!({
                "snapshot": self.output,
                "left_rows": metadata.left,
                "right_rows": metadata.right,
            }),
        )
    }
}

/// The options of `delta`.
#[derive(Clone, Debug, Args)]
pub(crate) struct DeltaFile {
    /// The sequence the delta commits.
    #[arg(long)]
    sequence: u64,

    /// The pipeline the delta commits.
    #[arg(long)]
    pipeline: u64,

    /// The predicate `left.value >= minimum` the delta commits.
    #[arg(long, allow_negative_numbers = true)]
    minimum: i64,

    /// Changes: `upsert`, `left` or `right`, `id`, `key` or `NULL`, `value`;
    /// or `delete`, `left` or `right`, `id`; one per line.
    #[arg(long)]
    changes: PathBuf,

    /// New delta file.
    #[arg(long)]
    output: PathBuf,
}

impl DeltaFile {
    /// Writes the delta and reports its change count.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let delta = Delta {
            header: Header {
                sequence: self.sequence,
                pipeline: self.pipeline,
                minimum: self.minimum,
            },
            changes: files::changes(BufReader::new(File::open(
                &self.changes,
            )?))?,
        };
        let bytes = engine::encode(&delta);
        files::publish(&self.output, |out| Ok(out.write_all(&bytes)?))?;
        line(
            report,
            &json!({
                "delta": self.output,
                "sequence": delta.header.sequence,
                "changes": delta.changes.len(),
            }),
        )
    }
}

/// Opens the durable replica of `directory`, bootstrapping it empty.
fn open_durable(directory: &Path, journal: &Journal) -> Result<DurableReplica> {
    DurableReplica::open(directory, Some(&Store::new()), journal.retention())
}

/// Opens the disk store of `directory`, bootstrapping it empty.
fn open_disk(directory: &Path, journal: &Journal) -> Result<DiskStore> {
    let parent = files::parent(directory);
    fs::create_dir_all(parent)?;
    let empty = files::pending(parent, "empty");
    snapshot::publish_store(&empty, &Store::new())?;
    let store = DiskStore::open(directory, Some(&empty), journal.retention());
    fs::remove_file(&empty)?;
    store
}

/// The options of `serve`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Serve {
    /// Medium of the store: memory, durable or disk.
    #[arg(long, env = "PLACEMENT_MEDIUM", default_value = "durable")]
    medium: Kind,

    /// Store directory of a durable or disk medium.
    #[arg(long)]
    store: Option<PathBuf>,

    /// Snapshot file bootstrapping an empty store.
    #[arg(long)]
    snapshot: Option<PathBuf>,

    /// Address the source listens on.
    #[arg(long, env = "PLACEMENT_ADDRESS", default_value = DEFAULT_ADDRESS)]
    address: String,

    /// The journal the store retains.
    #[command(flatten)]
    journal: Journal,
}

impl Serve {
    /// Serves the store until a stop request.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let listener = TcpListener::bind(&self.address)?;
        ::wasm_direct_core::tracing::info!(
            address = %service::address(&listener)?,
            medium = %self.medium,
            "the placement source serves",
        );
        let header = match self.medium {
            Kind::Memory => {
                let store = match &self.snapshot {
                    Some(path) => Store::from_snapshot(&engine::decode(
                        &fs::read(path)?,
                    )?)?,
                    None => Store::new(),
                };
                service::serve(listener, Volatile::new(store))?.header()
            }
            Kind::Durable => {
                let directory = self.directory()?;
                let initial = match &self.snapshot {
                    Some(path) => Store::from_snapshot(&engine::decode(
                        &fs::read(path)?,
                    )?)?,
                    None => Store::new(),
                };
                let replica = DurableReplica::open(
                    directory,
                    Some(&initial),
                    self.journal.retention(),
                )?;
                service::serve(listener, replica)?.header()
            }
            Kind::Disk => {
                let directory = self.directory()?;
                let store = match &self.snapshot {
                    Some(path) => DiskStore::open(
                        directory,
                        Some(path),
                        self.journal.retention(),
                    )?,
                    None => open_disk(directory, &self.journal)?,
                };
                service::serve(listener, store)?.header()
            }
        };
        line(report, &json!({ "stopped_at": header.sequence }))
    }

    /// Answers the store directory a durable or disk medium needs.
    fn directory(&self) -> Result<&Path> {
        match &self.store {
            Some(directory) => Ok(directory),
            None => bail!(InvalidInput, "--store names the store directory"),
        }
    }
}

/// The options of `push`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Push {
    /// Address of the source.
    #[arg(long, env = "PLACEMENT_ADDRESS", default_value = DEFAULT_ADDRESS)]
    address: String,

    /// Delta file to commit.
    #[arg(long)]
    delta: PathBuf,
}

impl Push {
    /// Commits the delta and reports the acknowledgement.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let delta = engine::decode(&fs::read(&self.delta)?)?;
        let ack = Client::new(self.address.as_str()).push(&delta)?;
        line(report, &serde_json::to_value(ack)?)
    }
}

/// The options of `sync`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Sync {
    /// Address of the source.
    #[arg(long, env = "PLACEMENT_ADDRESS", default_value = DEFAULT_ADDRESS)]
    address: String,

    /// Medium of the replica: durable or disk.
    #[arg(long, env = "PLACEMENT_MEDIUM", default_value = "durable")]
    medium: Kind,

    /// Replica directory; an empty one bootstraps from the snapshot.
    #[arg(long)]
    store: PathBuf,

    /// Moves the full snapshot rather than the deltas after the cursor.
    #[arg(long)]
    full: bool,

    /// The journal the replica retains.
    #[command(flatten)]
    journal: Journal,
}

impl Sync {
    /// Synchronizes the replica and reports its header.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let mut client = Client::new(self.address.as_str());
        let header = match self.medium {
            Kind::Memory => {
                bail!(InvalidInput, "a replica keeps a durable or disk medium")
            }
            Kind::Durable => {
                let mut replica = open_durable(&self.store, &self.journal)?;
                client.synchronize(&mut replica, self.full)?;
                replica.header()
            }
            Kind::Disk => {
                let mut replica = open_disk(&self.store, &self.journal)?;
                client.synchronize(&mut replica, self.full)?;
                replica.header()
            }
        };
        line(
            report,
            &json!({
                "sequence": header.sequence,
                "pipeline": header.pipeline,
                "minimum": header.minimum,
                "traffic": client.traffic(),
            }),
        )
    }
}

/// The options of `query`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Query {
    /// Address of a source; the join runs there.
    #[arg(long)]
    address: Option<String>,

    /// Medium of a local store: durable or disk.
    #[arg(long, env = "PLACEMENT_MEDIUM", default_value = "durable")]
    medium: Kind,

    /// Directory of a local store; the join runs here.
    #[arg(long)]
    store: Option<PathBuf>,

    /// Joined rows per batch.
    #[arg(long, env = "PLACEMENT_BATCH", default_value_t = DEFAULT_BATCH)]
    batch: usize,

    /// Operator bytes of a disk join.
    #[arg(
        long,
        env = "PLACEMENT_OPERATOR_BYTES",
        default_value_t = DEFAULT_BUDGET
    )]
    budget: usize,

    /// Row file: `left id`, `right id`, `key`, `value` per line; its absence
    /// writes to the report.
    #[arg(long)]
    output: Option<PathBuf>,

    /// The journal of a local store.
    #[command(flatten)]
    journal: Journal,
}

impl Query {
    /// Runs the join and writes its rows.
    pub(crate) fn run(&self, report: &mut dyn Write) -> Result<()> {
        let mut out = files::observations(self.output.as_deref(), report)?;
        let mut emit =
            |rows: &[engine::Joined]| files::write_rows(&mut out, rows);
        let rows = match (&self.address, &self.store, self.medium) {
            (Some(address), None, _) => Client::new(address.as_str()).query(
                self.batch,
                self.budget,
                &mut emit,
            )?,
            (None, Some(directory), Kind::Durable) => {
                DurableReplica::open(directory, None, self.journal.retention())?
                    .query(self.batch, self.budget, &mut emit)?
                    .rows
            }
            (None, Some(directory), Kind::Disk) => {
                DiskStore::open(directory, None, self.journal.retention())?
                    .query(self.budget, self.batch, &mut emit)?
                    .result_rows
            }
            _ => bail!(
                InvalidInput,
                "--address names a source, or --store a durable or disk store",
            ),
        };
        out.flush()?;
        ::wasm_direct_core::tracing::info!(rows, "the join returned its rows");
        Ok(())
    }
}

/// The options of `stop`.
#[derive(Clone, Debug, Args)]
pub(crate) struct Stop {
    /// Address of the source.
    #[arg(long, env = "PLACEMENT_ADDRESS", default_value = DEFAULT_ADDRESS)]
    address: String,
}

impl Stop {
    /// Stops the source.
    pub(crate) fn run(&self) -> Result<()> {
        Client::new(self.address.as_str()).stop()
    }
}
