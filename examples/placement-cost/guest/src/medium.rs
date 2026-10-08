//! The media a source serves from and a replica keeps: memory, a durable
//! journal and a disk snapshot.
//!
//! [`Medium`] is what [`crate::service`] serves and what a replica
//! synchronizes into. Each medium commits deltas, replays the deltas after a
//! cursor while its journal retains them, hands out its committed snapshot
//! as a byte stream, installs a streamed snapshot it receives, and runs the
//! join next to its rows. [`Volatile`] keeps everything in memory,
//! [`crate::durable::DurableReplica`] keeps the relations in memory over a
//! synced journal, and [`crate::disk_store::DiskStore`] keeps them in a
//! snapshot file it merges deltas into.

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::{fmt, str::FromStr};
use std::io::{Cursor, Read, Write};

use ::serde::{Deserialize, Serialize};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    consts::durable::{DEFAULT_RETAINED_BYTES, DEFAULT_RETAINED_SEGMENTS},
    engine::{self, Delta, Header, Joined, Store},
};

/// The medium one measurement runs over.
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
pub enum Kind {
    /// Relations and journal in memory.
    #[default]
    Memory,
    /// Relations in memory over a synced journal and snapshot.
    Durable,
    /// Relations in a snapshot file, merged per delta.
    Disk,
}

impl Kind {
    /// Answers the name this kind is spelled as.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Durable => "durable",
            Self::Disk => "disk",
        }
    }
}

impl fmt::Display for Kind {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "memory" => Ok(Self::Memory),
            "durable" => Ok(Self::Durable),
            "disk" => Ok(Self::Disk),
            _ => bail!(InvalidInput, "medium {name:?}: memory, durable, disk"),
        }
    }
}

/// How much journal one medium keeps before it folds the journal into its
/// snapshot.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
pub struct Retention {
    /// Journal segments.
    pub segments: usize,
    /// Journal bytes.
    pub bytes: u64,
}

impl Default for Retention {
    #[inline]
    fn default() -> Self {
        Self {
            segments: DEFAULT_RETAINED_SEGMENTS,
            bytes: DEFAULT_RETAINED_BYTES,
        }
    }
}

/// The journal one medium retains.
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
pub struct Retained {
    /// Journal segments.
    pub segments: u64,
    /// Journal bytes.
    pub bytes: u64,
    /// The sequence of the snapshot the journal follows.
    pub base: u64,
}

/// What one join run next to a medium's rows reports.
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
pub struct Answered {
    /// Joined rows.
    pub rows: u64,
    /// The operator buffer bytes the join holds at most; zero for the
    /// in-memory join, whose relations already sit in memory.
    pub buffer_bound: u64,
}

/// The emitter one join hands its batches to.
pub type Emit<'a> = &'a mut dyn FnMut(&[Joined]) -> Result<()>;

/// A store a source serves from and a replica synchronizes into.
pub trait Medium {
    /// Where a streamed snapshot lands before [`Medium::install`].
    type Landing: Write;

    /// Answers the committed header.
    fn header(&self) -> Header;

    /// Answers the oldest cursor the journal replays from.
    fn oldest_cursor(&self) -> u64;

    /// Answers the journal this medium retains.
    fn retained(&self) -> Retained;

    /// Answers an error once a commit left this medium uncertain.
    fn healthy(&self) -> Result<()>;

    /// Commits one delta; answers `false` for an exact replay.
    fn commit(&mut self, delta: &Delta) -> Result<bool>;

    /// Hands every committed delta after `cursor` to `emit`, in order.
    fn visit(
        &self,
        cursor: u64,
        emit: &mut dyn FnMut(&Delta) -> Result<()>,
    ) -> Result<()>;

    /// Answers the committed snapshot as its length and its PCD1 bytes.
    fn snapshot(&self) -> Result<(u64, Box<dyn Read + '_>)>;

    /// Opens the landing of a streamed snapshot of `bytes` bytes.
    fn land(&mut self, bytes: u64) -> Result<Self::Landing>;

    /// Installs the landed snapshot, whose header names `sequence`.
    fn install(&mut self, landing: Self::Landing, sequence: u64) -> Result<()>;

    /// Runs the join next to the rows under an operator budget of `budget`
    /// bytes, in batches of `batch` rows.
    fn query(
        &self,
        batch: usize,
        budget: usize,
        emit: Emit<'_>,
    ) -> Result<Answered>;
}

/// The medium that keeps the relations and the journal in memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Volatile {
    store: Store,
    journal: BTreeMap<u64, Delta>,
    bytes: u64,
    base: u64,
}

impl Volatile {
    /// Answers the medium holding `store`.
    #[inline]
    pub fn new(store: Store) -> Self {
        let base = store.header.sequence;
        Self {
            store,
            journal: BTreeMap::new(),
            bytes: 0,
            base,
        }
    }

    /// Answers the relations.
    #[inline]
    pub const fn store(&self) -> &Store {
        &self.store
    }
}

impl Medium for Volatile {
    type Landing = Vec<u8>;

    #[inline]
    fn header(&self) -> Header {
        self.store.header
    }

    #[inline]
    fn oldest_cursor(&self) -> u64 {
        self.base
    }

    #[inline]
    fn retained(&self) -> Retained {
        Retained {
            segments: self.journal.len().to_u64(),
            bytes: self.bytes,
            base: self.base,
        }
    }

    #[inline]
    fn healthy(&self) -> Result<()> {
        Ok(())
    }

    fn commit(&mut self, delta: &Delta) -> Result<bool> {
        if !self.store.apply(delta)? {
            return Ok(false);
        }
        let bytes = engine::encode(delta).len().to_u64();
        self.bytes = self.bytes.saturating_add(bytes);
        self.journal.insert(delta.header.sequence, delta.clone());
        Ok(true)
    }

    fn visit(
        &self,
        cursor: u64,
        emit: &mut dyn FnMut(&Delta) -> Result<()>,
    ) -> Result<()> {
        if cursor < self.base || cursor > self.store.header.sequence {
            bail!(
                InvalidInput,
                "cursor {cursor} outside {}..={}",
                self.base,
                self.store.header.sequence,
            )
        }
        for delta in self.journal.range(cursor.saturating_add(1)..).map(|e| e.1)
        {
            emit(delta)?;
        }
        Ok(())
    }

    fn snapshot(&self) -> Result<(u64, Box<dyn Read + '_>)> {
        let bytes = engine::encode(&self.store.snapshot());
        Ok((bytes.len().to_u64(), Box::new(Cursor::new(bytes))))
    }

    fn land(&mut self, bytes: u64) -> Result<Self::Landing> {
        Ok(Vec::with_capacity(usize::try_from(bytes).unwrap_or(0)))
    }

    fn install(&mut self, landing: Vec<u8>, sequence: u64) -> Result<()> {
        let snapshot = engine::decode(&landing)?;
        if snapshot.header.sequence != sequence
            || sequence < self.store.header.sequence
        {
            bail!(
                InvalidData,
                "snapshot {sequence} over committed {}",
                self.store.header.sequence,
            )
        }
        *self = Self::new(Store::from_snapshot(&snapshot)?);
        Ok(())
    }

    fn query(
        &self,
        batch: usize,
        _budget: usize,
        emit: Emit<'_>,
    ) -> Result<Answered> {
        let rows = self.store.join(batch, emit)?;
        Ok(Answered {
            rows,
            buffer_bound: 0,
        })
    }
}
