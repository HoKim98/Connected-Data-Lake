//! The disk-partitioned join under a fixed operator budget.
//!
//! Both relations of one snapshot partition by a multiplicative spread of
//! their keys into 16 files each, NULL keys leaving at once. Each right
//! partition then loads in chunks of as many rows as the budget holds, sorted
//! by key, and its left partition streams past every chunk. A key hotter than
//! the budget costs one more left pass per chunk and keeps the row buffer at
//! its bound, so the operator trades I/O for a fixed memory budget.
//!
//! The budget covers the 34 partition buffers of the partitioning pass, the
//! parser and control bytes, one output batch and the build chunk; what is
//! left after the fixed part sizes the chunk. [`Stats::buffer_bound`]
//! reports the bytes the operator holds at most.

use alloc::{format, vec::Vec};
use core::mem::size_of;
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    consts::{
        link::BATCH_LIMIT,
        spill::{
            BUFFER, CONTROL_BYTES, PARTITION_SHIFT, PARTITIONS, ROW_BYTES,
            SPREAD,
        },
    },
    engine::{Joined, Side, Summary},
    files,
    measure::{Input, nanoseconds},
    medium::Emit,
    snapshot::{self, Metadata},
};

/// What one disk-partitioned join did.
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
pub struct Stats {
    /// Left rows of the snapshot.
    pub left_rows: u64,
    /// Right rows of the snapshot.
    pub right_rows: u64,
    /// Joined rows.
    pub result_rows: u64,
    /// Right chunks the build loaded.
    pub right_chunks: u64,
    /// Left rows the lookup passes read.
    pub left_rows_read: u64,
    /// The most rows one build chunk held.
    pub max_build_rows: u64,
    /// The operator buffer bytes the join holds at most.
    pub buffer_bound: u64,
}

/// One partitioned row; NULL keys stay out of every partition.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DiskRow {
    id: u64,
    key: u64,
    value: i64,
}

/// Answers the partition of `key`.
#[inline]
fn partition(key: u64) -> usize {
    usize::try_from(key.wrapping_mul(SPREAD) >> PARTITION_SHIFT).unwrap_or(0)
}

/// Writes one partitioned row.
fn write_row(out: &mut impl Write, row: &DiskRow) -> Result<()> {
    let mut bytes = [0; ROW_BYTES];
    bytes[..8].copy_from_slice(&row.id.to_le_bytes());
    bytes[8..16].copy_from_slice(&row.key.to_le_bytes());
    bytes[16..].copy_from_slice(&row.value.to_le_bytes());
    out.write_all(&bytes)?;
    Ok(())
}

/// Reads one partitioned row, or `None` at the end of the partition.
fn read_row(input: &mut impl Read) -> Result<Option<DiskRow>> {
    let mut bytes = [0; ROW_BYTES];
    let mut filled = 0;
    while filled < ROW_BYTES {
        let read = input.read(&mut bytes[filled..])?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            bail!(UnexpectedEof, "a partial partitioned row")
        }
        filled = filled.saturating_add(read);
    }
    let word = |at: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(word)
    };
    Ok(Some(DiskRow {
        id: word(0),
        key: word(8),
        value: word(16).cast_signed(),
    }))
}

/// Answers the partition file of `side` number `index`.
fn partition_path(root: &Path, side: Side, index: usize) -> PathBuf {
    let side = match side {
        Side::Left => "left",
        Side::Right => "right",
    };
    root.join(format!("{side}-{index}.rows"))
}

/// Opens the partition writers of `side`.
fn writers(root: &Path, side: Side) -> Result<Vec<BufWriter<File>>> {
    (0..PARTITIONS)
        .map(|index| {
            let file = File::create_new(partition_path(root, side, index))?;
            Ok(BufWriter::with_capacity(BUFFER, file))
        })
        .collect()
}

/// Flushes and syncs every partition writer.
fn finish(writers: Vec<BufWriter<File>>) -> Result<()> {
    for mut writer in writers {
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    Ok(())
}

/// Partitions the snapshot at `input` into `root`.
fn partition_snapshot(input: &Path, root: &Path) -> Result<Metadata> {
    let file = BufReader::with_capacity(BUFFER, File::open(input)?);
    let mut reader = snapshot::Reader::new(file)?;
    let mut left = writers(root, Side::Left)?;
    let mut right = writers(root, Side::Right)?;
    let mut metadata = Metadata {
        header: reader.header(),
        left: 0,
        right: 0,
    };
    while let Some((side, row)) = reader.next_row()? {
        let (writers, count) = match side {
            Side::Left => (&mut left, &mut metadata.left),
            Side::Right => (&mut right, &mut metadata.right),
        };
        *count = count.saturating_add(1);
        if let Some(key) = row.key {
            let row = DiskRow {
                id: row.id,
                key,
                value: row.value,
            };
            write_row(&mut writers[partition(key)], &row)?;
        }
    }
    reader.finish()?;
    finish(left)?;
    finish(right)?;
    Ok(metadata)
}

/// Answers the build chunk rows and the buffer bound of `budget` bytes with
/// `batch`-row output batches.
pub fn sizes(budget: usize, batch: usize) -> Result<(usize, u64)> {
    if batch == 0 || batch > BATCH_LIMIT {
        bail!(InvalidInput, "a batch of {batch} rows")
    }
    let output = batch.saturating_mul(size_of::<Joined>());
    let buffers = PARTITIONS
        .saturating_mul(2)
        .saturating_add(2)
        .saturating_mul(BUFFER);
    let fixed = buffers.saturating_add(CONTROL_BYTES).saturating_add(output);
    let Some(available) = budget.checked_sub(fixed) else {
        bail!(InvalidInput, "a budget of {budget} bytes under {fixed}")
    };
    let rows = available / size_of::<DiskRow>();
    if rows == 0 {
        bail!(InvalidInput, "a budget of {budget} bytes holds zero rows")
    }
    let bound = fixed.saturating_add(rows.saturating_mul(size_of::<DiskRow>()));
    Ok((rows, bound.to_u64()))
}

/// Looks every left row of `root` up in its right chunks and hands the
/// joined rows to `emit`.
fn lookup(
    root: &Path,
    minimum: i64,
    budget: usize,
    batch: usize,
    emit: Emit<'_>,
) -> Result<Stats> {
    let (capacity, buffer_bound) = sizes(budget, batch)?;
    let mut build = Vec::with_capacity(capacity);
    let mut output = Vec::with_capacity(batch);
    let mut stats = Stats {
        buffer_bound,
        ..Stats::default()
    };
    for index in 0..PARTITIONS {
        let file = File::open(partition_path(root, Side::Right, index))?;
        let mut right = BufReader::with_capacity(BUFFER, file);
        loop {
            build.clear();
            while build.len() < capacity {
                match read_row(&mut right)? {
                    Some(row) => build.push(row),
                    None => break,
                }
            }
            if build.is_empty() {
                break;
            }
            stats.right_chunks = stats.right_chunks.saturating_add(1);
            stats.max_build_rows =
                stats.max_build_rows.max(build.len().to_u64());
            build.sort_unstable_by_key(|row| (row.key, row.id));
            let file = File::open(partition_path(root, Side::Left, index))?;
            let mut left = BufReader::with_capacity(BUFFER, file);
            while let Some(row) = read_row(&mut left)? {
                stats.left_rows_read = stats.left_rows_read.saturating_add(1);
                if row.value < minimum {
                    continue;
                }
                let low = build.partition_point(|built| built.key < row.key);
                let high = build.partition_point(|built| built.key <= row.key);
                for built in &build[low..high] {
                    let value = row.value.checked_mul(built.value).ok_or_else(
                        || error!(InvalidData, "join product overflow"),
                    )?;
                    output.push(Joined {
                        left_id: row.id,
                        right_id: built.id,
                        key: row.key,
                        value,
                    });
                    stats.result_rows = stats.result_rows.saturating_add(1);
                    if output.len() == batch {
                        emit(&output)?;
                        output.clear();
                    }
                }
            }
        }
    }
    if !output.is_empty() {
        emit(&output)?;
    }
    Ok(stats)
}

/// Joins the snapshot at `input` through the new scratch directory
/// `scratch` under `budget` operator bytes, handing batches of at most
/// `batch` rows to `emit`.
pub fn join(
    input: &Path,
    scratch: &Path,
    budget: usize,
    batch: usize,
    emit: Emit<'_>,
) -> Result<Stats> {
    sizes(budget, batch)?;
    fs::create_dir(scratch)?;
    let metadata = partition_snapshot(input, scratch)?;
    let stats = lookup(scratch, metadata.header.minimum, budget, batch, emit)?;
    Ok(Stats {
        left_rows: metadata.left,
        right_rows: metadata.right,
        ..stats
    })
}

/// The request of one spill measurement.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Settings {
    /// The relations.
    pub input: Input,
    /// Operator bytes.
    pub budget: usize,
    /// Joined rows per batch.
    pub batch: usize,
    /// The directory the measurement creates its own directory in.
    pub root: PathBuf,
    /// The observation file; absent selects standard output.
    pub output: Option<PathBuf>,
}

/// One spill observation.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct Observation {
    /// Nanoseconds of partitioning, probing and consuming every row.
    pub elapsed_ns: u64,
    /// What the join did.
    pub stats: Stats,
    /// Distinct keys among the joined rows.
    pub result_groups: u64,
    /// The sum of every joined value.
    pub result_sum: i128,
    /// Operator bytes.
    pub budget: usize,
    /// Joined rows per batch.
    pub batch: usize,
}

/// Measures one spill join and writes its observation line to `sink`.
pub fn measure(settings: &Settings, sink: &mut dyn Write) -> Result<()> {
    let root = files::fresh_directory(&settings.root, "spill")?;
    let input = settings.input.snapshot_file(&root)?;
    let scratch = root.join("partitions");
    let mut summary = Summary::default();
    let start = Instant::now();
    let stats = join(
        &input,
        &scratch,
        settings.budget,
        settings.batch,
        &mut |rows| summary.consume(rows),
    )?;
    let elapsed_ns = nanoseconds(start);
    fs::remove_dir_all(&scratch)?;
    let observation = Observation {
        elapsed_ns,
        stats,
        result_groups: summary.groups.len().to_u64(),
        result_sum: summary.sum,
        budget: settings.budget,
        batch: settings.batch,
    };
    ::serde_json::to_writer(&mut *sink, &observation)?;
    sink.write_all(b"\n")?;
    sink.flush()?;
    Ok(())
}
