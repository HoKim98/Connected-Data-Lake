//! The Q6 column buffers that stay resident between queries of the
//! `/q6-fs` route (feature `gateway-fs`), keyed by the object key of each
//! file's contents.
//!
//! A query looks up the key of every file of its directory
//! ([`Filesystem::stat`]): a key that stands answers its four Q6 columns
//! from guest memory, and a new key (a new or rewritten file) reads them
//! from the table once ([`Filesystem::columns`], [`Filesystem::read_column`]).
//! The keys a query leaves out drop their buffers at its end.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::ops::Range;

use wasm_direct_core::result::Result;
use wasm_direct_fs::Filesystem;

use crate::{columns, scan};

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
        let (extents, bounds) = columns::q6_extents(&found)?;
        let mut buffers: [Vec<u8>; 4] = Default::default();
        let ranges =
            columns::read_q6(fs, &found, &extents, &mut buffers, width).await?;
        let resident = Self {
            rows: extents[0].rows,
            bytes: extents.iter().map(|extent| extent.length).sum(),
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
    /// root left, or an empty set for another root or when `evict` asks to
    /// read every file again.
    pub fn take(root: String, evict: bool) -> Self {
        match CONTENT.lock().take() {
            Some(content) if content.root == root && !evict => content,
            Some(content) if content.root == root => Self {
                root: content.root,
                by_key: BTreeMap::new(),
            },
            _ => Self {
                root: crate::interned(root),
                by_key: BTreeMap::new(),
            },
        }
    }

    /// Keeps these columns for the next query.
    pub fn keep(self) {
        *CONTENT.lock() = Some(self);
    }
}
