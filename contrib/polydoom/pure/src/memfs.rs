//! The engine's filesystem, served from memory.
//!
//! `polydoom_boot` serves the IWAD in place from the mailbox `wad_ptr` /
//! `wad_len` bytes, so every engine read is a plain copy out of linear memory.
//! The CPU work stages PWADs and demo files before boot with [`stage`]. Files
//! the engine writes (savegames, screenshots, recorded demos) stay in the
//! [`Store`] and wait in its pending set; the CPU work writes them into its
//! wasm-direct-fs store.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};

use polydoom_engine::{DoomFileSystem, FileId, GameState};
use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SplitPrimitive, U64Primitive,
};

/// The bytes of one file: borrowed from linear memory the backend owns, or
/// owned by the guest heap.
#[derive(Clone)]
pub enum Bytes {
    Linear(&'static [u8]),
    Owned(Rc<Vec<u8>>),
}

impl Bytes {
    /// The file's bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Linear(data) => data,
            Self::Owned(data) => data,
        }
    }
}

/// Every file and directory the engine sees, keyed by normalized path.
#[derive(Default)]
pub struct Store {
    files: BTreeMap<String, Bytes>,
    dirs: BTreeSet<String>,
    pending: BTreeSet<String>,
}

impl Store {
    /// Adds a file served in place from linear memory.
    #[inline]
    pub fn insert_linear(&mut self, path: &str, data: &'static [u8]) {
        self.files
            .insert(normalize(path).to_string(), Bytes::Linear(data));
    }

    /// Adds a file the guest heap owns.
    #[inline]
    pub fn insert(&mut self, path: &str, data: Vec<u8>) {
        self.files
            .insert(normalize(path).to_string(), Bytes::Owned(Rc::new(data)));
    }

    /// Hands out the files the engine wrote since the last call, with their
    /// data.
    #[inline]
    pub fn take_pending(&mut self) -> Vec<(String, Bytes)> {
        let names = ::core::mem::take(&mut self.pending);
        names
            .into_iter()
            .filter_map(|name| {
                let data = self.files.get(&name)?.clone();
                Some((name, data))
            })
            .collect()
    }

    /// Answers whether the engine wrote files the CPU work has yet to store.
    #[inline]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

/// Files the CPU work loaded for the next boot: `(name, bytes)`.
static mut STAGED: Vec<(String, Vec<u8>)> = Vec::new();

/// Queues one file for the next `polydoom_boot`, which adds it to the store.
#[inline]
pub fn stage(name: &str, data: Vec<u8>) {
    let staged = &raw mut STAGED;
    // SAFETY: the guest runs on one thread, and the staged list lives only
    // between the CPU work's preload and the boot entry.
    unsafe { (*staged).push((name.to_string(), data)) };
}

/// Takes every staged file.
#[inline]
pub fn take_staged() -> Vec<(String, Vec<u8>)> {
    let staged = &raw mut STAGED;
    // SAFETY: as in `stage`.
    unsafe { ::core::mem::take(&mut *staged) }
}

/// Drops `./` prefixes and trailing slashes, so `./doom1.wad` and `doom1.wad`
/// name one file.
#[inline]
fn normalize(path: &str) -> &str {
    let mut path = path;
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    while path.len() > 1 && path.ends_with('/') {
        path = &path[..path.len() - 1];
    }
    path
}

/// [`DoomFileSystem`] over a [`Store`].
pub struct MemFs {
    pub store: Store,
    open: Vec<Option<Bytes>>,
}

impl MemFs {
    /// A file system over `store` with zero open files.
    #[inline]
    pub const fn new(store: Store) -> Self {
        Self {
            store,
            open: Vec::new(),
        }
    }

    /// The guest filesystem inside a game state the guest built.
    #[inline]
    pub fn of(state: &mut GameState) -> &mut Self {
        let fs: *mut dyn DoomFileSystem = &mut *state.assets.fs;
        // SAFETY: `polydoom_boot` builds every game state with a `MemFs`.
        unsafe { &mut *fs.cast::<Self>() }
    }

    /// The bytes of an open file.
    #[inline]
    fn data(&self, file: FileId) -> Option<&Bytes> {
        self.open.get(file.0.to_usize())?.as_ref()
    }
}

impl DoomFileSystem for MemFs {
    #[inline]
    fn open(&mut self, path: &str) -> Option<FileId> {
        let data = self.store.files.get(normalize(path))?.clone();
        let slot = match self.open.iter().position(Option::is_none) {
            Some(slot) => {
                self.open[slot] = Some(data);
                slot
            }
            None => {
                self.open.push(Some(data));
                self.open.len() - 1
            }
        };
        Some(FileId(slot.to_u64().low_half()))
    }

    #[inline]
    fn close(&mut self, file: FileId) {
        if let Some(slot) = self.open.get_mut(file.0.to_usize()) {
            *slot = None;
        }
    }

    #[inline]
    fn len(&self, file: FileId) -> u64 {
        self.data(file)
            .map_or(0, |data| data.as_slice().len().to_u64())
    }

    #[inline]
    fn read_at(&self, file: FileId, offset: u64, buf: &mut [u8]) -> usize {
        let Some(data) = self.data(file) else {
            return 0;
        };
        let data = data.as_slice();
        let start = offset.min(data.len().to_u64()).to_usize_or_max();
        let count = buf.len().min(data.len() - start);
        buf[..count].copy_from_slice(&data[start..start + count]);
        count
    }

    #[inline]
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool {
        let name = normalize(path).to_string();
        self.store
            .files
            .insert(name.clone(), Bytes::Owned(Rc::new(data.to_vec())));
        self.store.pending.insert(name);
        true
    }

    #[inline]
    fn remove_file(&mut self, path: &str) -> bool {
        let name = normalize(path);
        self.store.pending.remove(name);
        self.store.files.remove(name).is_some()
    }

    #[inline]
    fn rename(&mut self, from: &str, to: &str) -> bool {
        let (from, to) = (normalize(from), normalize(to).to_string());
        let Some(data) = self.store.files.remove(from) else {
            return false;
        };
        self.store.pending.remove(from);
        self.store.files.insert(to.clone(), data);
        self.store.pending.insert(to);
        true
    }

    #[inline]
    fn exists(&self, path: &str) -> bool {
        let name = normalize(path);
        name.is_empty()
            || name == "."
            || self.store.files.contains_key(name)
            || self.store.dirs.contains(name)
    }

    #[inline]
    fn create_dir(&mut self, path: &str) {
        let name = normalize(path).to_string();
        self.store.dirs.insert(name);
    }

    #[inline]
    fn temp_path(&self, name: &str) -> String {
        name.to_string()
    }
}
