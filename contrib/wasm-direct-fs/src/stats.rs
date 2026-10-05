//! Append-only Parquet record of every command, partitioned by UTC date
//! under `stats/date=YYYY-MM-DD/`. Each flush publishes one file under a
//! unique name, and every published file stays immutable.
//!
//! The buffered rows live column by column: numbers in vectors, texts
//! packed into one buffer per column, and outcomes as error kinds that
//! become text only when a batch goes out. Two batches take turns: each
//! starts with room for [`BATCH`] rows, and a published batch comes back
//! cleared as the spare of the next turn, so a buffered row lands in room
//! that stands already and the heap stays where the commands left it.

use alloc::{collections::BTreeMap, format, vec::Vec};

use spin::Mutex;
use wasm_direct_core::{error::ErrorKind, result::Result};

use crate::{
    clock,
    parquet::{self, Column, Kind, Packed},
    stage::{Hold, Staged},
};

const SCHEMA: [(&str, Kind); 9] = [
    ("at", Kind::Micros),
    ("command", Kind::Text),
    ("name", Kind::Text),
    ("destination", Kind::Text),
    ("offset", Kind::Integer),
    ("length", Kind::Integer),
    ("elapsed", Kind::Integer),
    ("outcome", Kind::Text),
    ("object", Kind::Text),
];
const BATCH: usize = 256;
const AGE: i64 = 1_000_000;
/// The bytes of room for each text column of a batch: [`BATCH`] names or
/// object keys of 64 bytes.
const TEXT_ROOM: usize = BATCH * 64;

/// How one command ended.
#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Ok,
    Failed(ErrorKind),
}

/// One command row, borrowing its texts from the command.
pub(crate) struct Event<'a> {
    pub(crate) at: i64,
    pub(crate) command: &'static str,
    pub(crate) name: &'a str,
    pub(crate) destination: &'a str,
    pub(crate) offset: i64,
    pub(crate) length: i64,
    pub(crate) elapsed: i64,
    pub(crate) outcome: Outcome,
    pub(crate) object: &'a str,
}

/// Buffered command rows, column by column.
#[derive(Default)]
struct Batch {
    at: Vec<i64>,
    command: Vec<&'static str>,
    name: Packed,
    destination: Packed,
    offset: Vec<i64>,
    length: Vec<i64>,
    elapsed: Vec<i64>,
    outcome: Vec<Outcome>,
    object: Packed,
}

impl Batch {
    /// A batch with room for [`BATCH`] rows.
    fn with_room() -> Self {
        let mut batch = Self::default();
        batch.at.reserve(BATCH);
        batch.command.reserve(BATCH);
        batch.name.reserve(BATCH, TEXT_ROOM);
        batch.destination.reserve(BATCH, 0);
        batch.offset.reserve(BATCH);
        batch.length.reserve(BATCH);
        batch.elapsed.reserve(BATCH);
        batch.outcome.reserve(BATCH);
        batch.object.reserve(BATCH, TEXT_ROOM);
        batch
    }

    /// Drops every row and keeps the room.
    fn clear(&mut self) {
        self.at.clear();
        self.command.clear();
        self.name.clear();
        self.destination.clear();
        self.offset.clear();
        self.length.clear();
        self.elapsed.clear();
        self.outcome.clear();
        self.object.clear();
    }

    fn push(&mut self, event: &Event<'_>) {
        self.at.push(event.at);
        self.command.push(event.command);
        self.name.push(event.name.as_bytes());
        self.destination.push(event.destination.as_bytes());
        self.offset.push(event.offset);
        self.length.push(event.length);
        self.elapsed.push(event.elapsed);
        self.outcome.push(event.outcome);
        self.object.push(event.object.as_bytes());
    }

    const fn len(&self) -> usize {
        self.at.len()
    }

    /// Moves every row of `other` behind the rows of `self`.
    fn append(&mut self, other: &mut Self) {
        self.at.append(&mut other.at);
        self.command.append(&mut other.command);
        self.name.append(&mut other.name);
        self.destination.append(&mut other.destination);
        self.offset.append(&mut other.offset);
        self.length.append(&mut other.length);
        self.elapsed.append(&mut other.elapsed);
        self.outcome.append(&mut other.outcome);
        self.object.append(&mut other.object);
    }

    fn encode(&self) -> Vec<u8> {
        let mut command = Packed::default();
        for text in &self.command {
            command.push(text.as_bytes());
        }
        let mut outcome = Packed::default();
        for result in &self.outcome {
            match result {
                Outcome::Ok => outcome.push(b"ok"),
                Outcome::Failed(kind) => outcome.push(format!("{kind:?}").as_bytes()),
            }
        }
        parquet::encode(
            &SCHEMA,
            &[
                Column::Numbers(&self.at),
                Column::Packed(&command),
                Column::Packed(&self.name),
                Column::Packed(&self.destination),
                Column::Numbers(&self.offset),
                Column::Numbers(&self.length),
                Column::Numbers(&self.elapsed),
                Column::Packed(&outcome),
                Column::Packed(&self.object),
            ],
            self.len(),
        )
    }
}

struct Pending {
    batch: Batch,
    /// A published batch, cleared, that the next publish swaps in.
    spare: Option<Batch>,
    flushed: i64,
}

impl Pending {
    fn new() -> Self {
        Self { batch: Batch::with_room(), spare: None, flushed: 0 }
    }

    /// Hands out the buffered rows and swaps in the spare batch.
    fn take(&mut self) -> Batch {
        let next = self.spare.take().unwrap_or_else(Batch::with_room);
        core::mem::replace(&mut self.batch, next)
    }
}

static PENDING: Mutex<BTreeMap<&'static str, Pending>> = Mutex::new(BTreeMap::new());

async fn publish(root: &str, batch: &Batch) -> Result<()> {
    let first = batch.at.first().copied().unwrap_or_default();
    let (date, time) = clock::civil(first);
    let directory = format!("{root}/stats/date={date}");
    let token = clock::token().await?;
    let name = format!(
        "{directory}/{time}-{:06}-{token}.parquet",
        first.rem_euclid(1_000_000)
    );
    Staged::write(&directory, &token, &batch.encode(), Hold::Closed).await?.publish(&name).await
}

/// Puts a batch that failed to publish back in front of the rows buffered
/// since.
fn restore(root: &'static str, mut batch: Batch) {
    let mut pending = PENDING.lock();
    let state = pending.entry(root).or_insert_with(Pending::new);
    batch.append(&mut state.batch);
    state.batch = batch;
}

/// Keeps a published batch, cleared, as the spare of `root`.
fn reuse(root: &'static str, mut batch: Batch) {
    batch.clear();
    let mut pending = PENDING.lock();
    let state = pending.entry(root).or_insert_with(Pending::new);
    state.spare.get_or_insert(batch);
}

/// Publishes `batch`, then keeps it as the spare, or puts its rows back
/// after a failed publish.
async fn hand_out(root: &'static str, batch: Batch) -> Result<()> {
    let published = publish(root, &batch).await;
    if published.is_ok() {
        reuse(root, batch);
    } else {
        restore(root, batch);
    }
    published
}

/// Publishes every buffered event of `root`; a failed publish keeps them.
pub(crate) async fn flush(root: &'static str) -> Result<()> {
    let batch = {
        let mut pending = PENDING.lock();
        let state = pending.entry(root).or_insert_with(Pending::new);
        if state.batch.len() == 0 {
            return Ok(());
        }
        state.take()
    };
    hand_out(root, batch).await
}

/// Buffers one event and publishes the batch when it holds [`BATCH`] rows,
/// when its first row reaches [`AGE`], or when a mutation arrives [`AGE`]
/// after the last publish. A failed publish keeps the batch.
pub(crate) async fn record(root: &'static str, event: Event<'_>, mutation: bool) {
    let now = event.at + event.elapsed;
    let batch = {
        let mut pending = PENDING.lock();
        let state = pending.entry(root).or_insert_with(Pending::new);
        state.batch.push(&event);
        let first = state.batch.at.first().copied().unwrap_or(now);
        let due = state.batch.len() >= BATCH
            || now - first >= AGE
            || (mutation && now - state.flushed >= AGE);
        if !due {
            return;
        }
        state.flushed = now;
        state.take()
    };
    let _ = hand_out(root, batch).await;
}
