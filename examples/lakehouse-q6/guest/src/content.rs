//! The Q6 column buffers that stay resident between queries of the
//! `/q6-fs` route (feature `gateway-fs`), keyed by the object key of each
//! file's contents.
//!
//! A query looks up the key of every file of its directory
//! ([`Filesystem::stat`]): a key that stands answers its four Q6 columns
//! from guest memory, and a new key (a new or rewritten file) reads them
//! from the table once ([`Filesystem::columns`], [`Filesystem::read_column`]).
//! The keys a query leaves out drop their buffers at its end.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{future::Future, ops::Range, pin::Pin};

use wasm_direct_core::{futures::TryStreamExt, result::Result};
use wasm_direct_fs::Filesystem;

use crate::{columns, invalid_data, scan};

/// The four Q6 columns of one stored file, as [`scan::q6`] takes them.
pub struct Resident {
    pub rows: u64,
    pub bytes: u64,
    pub bounds: scan::Bounds,
    buffers: [Vec<u8>; 4],
    ranges: [Range<usize>; 4],
}

impl Resident {
    /// The PLAIN values of the ship date, discount, quantity and price
    /// columns.
    pub fn columns(&self) -> [&[u8]; 4] {
        core::array::from_fn(|index| {
            &self.buffers[index][self.ranges[index].clone()]
        })
    }

    /// Reads the four Q6 columns of `path` side by side, at most `width`
    /// reads in flight, and answers them with the object key they belong to.
    pub async fn load(
        fs: Filesystem,
        path: &str,
        width: usize,
    ) -> Result<(String, Self)> {
        let found = fs.columns(path).await?;
        let mut extents = Vec::with_capacity(columns::COLUMNS.len());
        for wanted in columns::COLUMNS {
            extents.push(columns::extent(&found, wanted)?);
        }
        let bounds =
            scan::Bounds::new(extents[1].1, extents[2].1, extents[3].1)?;
        let mut buffers: [Vec<u8>; 4] = Default::default();
        let reads: Vec<
            Pin<Box<dyn Future<Output = Result<Range<usize>>> + '_>>,
        > = extents
            .iter()
            .zip(buffers.iter_mut())
            .map(|((extent, _), buffer)| {
                Box::pin(fs.read_column(&found, extent, buffer))
                    as Pin<Box<dyn Future<Output = _> + '_>>
            })
            .collect();
        let ranges: Vec<Range<usize>> =
            Filesystem::side_by_side(reads, width).try_collect().await?;
        let ranges: [Range<usize>; 4] = ranges
            .try_into()
            .map_err(|_| invalid_data("Q6 column count"))?;
        let resident = Self {
            rows: extents[0].0.rows,
            bytes: extents.iter().map(|(extent, _)| extent.length).sum(),
            bounds,
            buffers,
            ranges,
        };
        Ok((found.object, resident))
    }
}

/// The resident columns of one table root, by object key.
pub struct Content {
    pub root: &'static str,
    pub by_key: BTreeMap<String, Resident>,
}

/// The content the last query left, taken by each query for its pass and
/// put back at its end: a query that runs beside another reads its own.
static CONTENT: spin::Mutex<Option<Content>> = spin::Mutex::new(None);

impl Content {
    /// The resident columns of `root`: what the last query of the same
    /// root left, or none for another root or when `evict` asks to read
    /// every file again.
    pub fn take(root: String, evict: bool) -> Self {
        match CONTENT.lock().take() {
            Some(content) if content.root == root && !evict => content,
            Some(content) if content.root == root => Self {
                root: content.root,
                by_key: BTreeMap::new(),
            },
            _ => Self {
                root: root.leak(),
                by_key: BTreeMap::new(),
            },
        }
    }

    /// Keeps these columns for the next query.
    pub fn keep(self) {
        *CONTENT.lock() = Some(self);
    }
}
