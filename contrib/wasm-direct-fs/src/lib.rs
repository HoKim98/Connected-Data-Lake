//! A content-addressed filesystem.
//!
//! Under one root, `table/` mirrors the user's namespace with one Parquet
//! row per file (`table/<b>/<name>.parquet`: name, algorithm, object, size,
//! created, modified, and the contents of a file up to 4 KiB; `<b>` is the
//! one-character bucket of each name segment), `objects/` stores each
//! distinct larger content once under the SHA-256 of its bytes, and
//! `stats/` keeps an append-only Parquet record of every command. Every
//! row names the SHA-256 of its contents. Each command publishes its effect
//! with one atomic rename.
//!
//! Every host operation goes through `wasm-direct-core` (`fs`, `fs_stream`,
//! `pipe`, `clock`, `time`); the same source builds for PolyASM guests and,
//! with `std`, for the host.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod clock;
mod consts;
mod group;
mod host;
mod key;
mod layout;
mod lock;
#[cfg(feature = "memory")]
mod memory;
mod object;
mod parquet;
mod rows;
mod side;
mod stage;
mod stats;
#[cfg(feature = "store")]
pub mod store;
mod table;
mod thrift;
#[cfg(feature = "works")]
mod works;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::Range;

use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{Error, bail},
    fd::IntoRawFd,
    fs::FileOptions,
    result::Result,
};

use self::consts::TAIL;
pub use self::{
    clock::hex,
    host::{read_host, write_host},
    key::ContentKey,
    layout::missing,
    parquet::{ColumnExtent, Physical},
    rows::{Values, encode_rows},
    side::Ordered,
};
use self::{
    lock::Lock,
    parquet::Extents,
    stats::{Event, Outcome},
};

/// The table row of one file.
#[derive(Clone, Debug)]
pub struct Stat {
    /// The object key of its contents.
    pub object: String,
    /// Its size in bytes.
    pub size: u64,
    /// The first write, in milliseconds since the epoch (UTC).
    pub created: i64,
    /// The latest write, in milliseconds since the epoch (UTC).
    pub modified: i64,
}

impl From<table::Row> for Stat {
    fn from(row: table::Row) -> Self {
        Self {
            object: row.object,
            size: row.size,
            created: row.created,
            modified: row.modified,
        }
    }
}

/// The columns of one stored Parquet file: the object key of its bytes,
/// its size, where each column's values live inside it, and the bytes
/// themselves for a file its row carries.
#[derive(Clone, Debug)]
pub struct Columns {
    pub object: String,
    pub size: u64,
    pub extents: Vec<ColumnExtent>,
    /// The bytes of a file whose row carries them; `None` for a file under
    /// `objects/`.
    pub contents: Option<Vec<u8>>,
}

/// The content-addressed filesystem rooted at one directory.
#[derive(Copy, Clone, Debug)]
pub struct Filesystem {
    root: &'static str,
}

struct Note<'a> {
    command: &'static str,
    name: &'a str,
    destination: &'a str,
    offset: u64,
    length: u64,
    object: String,
}

impl<'a> Note<'a> {
    const fn new(command: &'static str, name: &'a str) -> Self {
        Self {
            command,
            name,
            destination: "",
            offset: 0,
            length: 0,
            object: String::new(),
        }
    }
}

fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn widen(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn size(bytes: &[u8]) -> u64 {
    widen(bytes.len())
}

/// The JSON row of the one file of a group commit under `name`, `null`
/// for a row the commit left standing.
fn first_json(rows: &[Option<table::Row>], name: &str) -> Value {
    rows.first()
        .and_then(Option::as_ref)
        .map_or(Value::Null, |row| row.json(name))
}

/// Up to `length` bytes of `bytes` from `offset`, clamped to its end.
fn window(bytes: &[u8], offset: u64, length: Option<u64>) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let count = length.map_or(usize::MAX, |length| {
        usize::try_from(length).unwrap_or(usize::MAX)
    });
    &bytes[start..start + count.min(bytes.len() - start)]
}

impl Filesystem {
    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    #[cfg(feature = "memory")]
    pub async fn memory()
    -> Result<(Self, wasm_direct_core::future::LocalJoinHandle<Result<()>>)>
    {
        memory::open().await
    }

    #[cfg(feature = "memory")]
    fn memory_client(&self) -> Option<memory::Client> {
        memory::Client::at(self.root)
    }

    #[cfg(feature = "memory")]
    pub async fn close_memory(&self) -> Result<()> {
        if let Some(client) = self.memory_client() {
            client
                .call(
                    json!({"operation":memory::Operation::Close.name()}),
                    Vec::new(),
                )
                .await?;
        }
        Ok(())
    }

    /// Creates a logical directory, including its parents.
    pub async fn mkdir(&self, name: &str) -> Result<()> {
        let name = layout::directory(name)?;
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            client
                .call(json!({"operation":memory::Operation::Mkdir.name(),"name":name}), Vec::new())
                .await?;
            return Ok(());
        }
        layout::mkdir(&layout::table(self.root, name)).await
    }

    /// Answers whether the logical directory exists.
    pub async fn is_directory(&self, name: &str) -> Result<bool> {
        let name = layout::directory(name)?;
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client
                .call(json!({"operation":memory::Operation::Directory.name(),"name":name}), Vec::new())
                .await?;
            return Ok(reply.value == true);
        }
        match builtins::fs::statx(&layout::path(&layout::table(
            self.root, name,
        ))?)
        .await
        {
            Ok(metadata) => Ok(metadata.is_dir()),
            Err(error) if layout::missing(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Opens the filesystem stored under `root`.
    pub const fn new(root: &'static str) -> Self {
        Self { root }
    }

    /// The directory this filesystem lives under.
    pub const fn root(&self) -> &'static str {
        self.root
    }

    /// The object key a host path names when the path is a published object
    /// of this root, `<root>/objects/<first two key digits>/<key>`.
    pub fn object_key<'a>(&self, path: &'a str) -> Option<&'a str> {
        let rest = path.strip_prefix(self.root)?.strip_prefix("/objects/")?;
        let (shard, key) = rest.split_once('/')?;
        (object::is_key(key) && key.get(..2) == Some(shard)).then_some(key)
    }

    /// The host directory of the table rows of the fs directory `directory`,
    /// each name segment inside its bucket: what a host watcher of that
    /// directory's rows watches.
    pub fn table_path(&self, directory: &str) -> String {
        layout::table(self.root, directory)
    }

    /// Whether a host path names a table row of this root.
    pub fn is_row(&self, path: &str) -> bool {
        path.strip_prefix(self.root).is_some_and(|rest| {
            rest.starts_with("/table/") && rest.ends_with(layout::SUFFIX)
        })
    }

    /// The host path of the published object `key`: an immutable file whose
    /// bytes have the SHA-256 `key`, for `dlopen`, file mappings and the edge
    /// to a host tool. `None` when the store holds zero objects under `key`,
    /// contents a table row carries itself included.
    #[cfg(feature = "std")]
    pub fn object_path(&self, key: &str) -> Option<String> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return None;
        }
        if !object::is_key(key) {
            return None;
        }
        let path = layout::object(self.root, key);
        std::path::Path::new(&path).is_file().then_some(path)
    }

    /// Publishes the contents behind `name` as an immutable object for a
    /// host loader, and answers the captured row with its object path.
    /// Contents carried by the row use the same staged publication as a
    /// larger object. The row keeps its existing representation.
    pub async fn materialize(&self, name: &str) -> Result<(Stat, String)> {
        let started = clock::micros().await?;
        let mut note = Note::new("materialize", name);
        let result = async {
            let row = table::load(self.root, layout::file(name)?, true).await?;
            note.object.clone_from(&row.object);
            note.length = row.size;
            if let Some(contents) = &row.contents {
                let token = clock::token().await?;
                let stem = stage::stem(&token, 'o', 0);
                let pending = object::prepare(
                    self.root,
                    row.object.clone(),
                    contents,
                    started,
                    &stem,
                    stage::Hold::Open,
                )
                .await?;
                object::commit(
                    self.root,
                    pending.into_iter().collect(),
                    Vec::new(),
                )
                .await?;
            }
            let path = layout::object(self.root, &row.object);
            Ok((Stat::from(row), path))
        }
        .await;
        self.finish(started, note, &result, false).await;
        result
    }

    async fn finish<T>(
        &self,
        started: i64,
        note: Note<'_>,
        result: &Result<T>,
        mutation: bool,
    ) {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return;
        }
        let finished = clock::micros().await.unwrap_or(started);
        let outcome = match result {
            Ok(_) => Outcome::Ok,
            Err(error) => Outcome::Failed(*error.kind()),
        };
        let event = Event {
            at: started,
            command: note.command,
            name: note.name,
            destination: note.destination,
            offset: signed(note.offset),
            length: signed(note.length),
            elapsed: finished - started,
            outcome,
            object: &note.object,
        };
        stats::record(self.root, event, mutation).await;
    }

    /// The outputs of `futures` in order, at most `width` of them started
    /// and unanswered at once, each future run under the awaiting task's
    /// own waker: the `buffered` of `futures` for host operations, with
    /// the task parked while the host works.
    pub fn side_by_side<I>(futures: I, width: usize) -> Ordered<I::IntoIter>
    where
        I: IntoIterator,
        I::Item: core::future::Future,
        I::IntoIter: Unpin,
    {
        Ordered::new(futures.into_iter(), width)
    }

    /// Publishes the buffered stats rows of this root as one file: the end
    /// of a short-lived instance hands its last rows to `stats/` here.
    pub async fn flush(&self) -> Result<()> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return Ok(());
        }
        stats::flush(self.root).await
    }

    /// Lists one directory: `[{name, directory, file, symlink}]` by name.
    pub async fn list(&self, directory: &str) -> Result<Vec<Value>> {
        Ok(self
            .entries(directory)
            .await?
            .into_iter()
            .map(|(name, directory)| {
                json!({
                    "name": name,
                    "directory": directory,
                    "file": !directory,
                    "symlink": false,
                })
            })
            .collect())
    }

    /// Lists one directory as `(name, is_directory)` by name: the lean form
    /// of [`Filesystem::list`].
    pub(crate) async fn entries(
        &self,
        directory: &str,
    ) -> Result<Vec<(String, bool)>> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client.call(json!({"operation":memory::Operation::List.name(),"name":layout::directory(directory)?}), Vec::new()).await?;
            return Ok(serde_json::from_value(reply.value)?);
        }
        let started = clock::micros().await?;
        let result = async {
            table::children(self.root, layout::directory(directory)?).await
        }
        .await;
        let mut note = Note::new("list", directory);
        note.length = result.as_ref().map_or(0, |entries| widen(entries.len()));
        self.finish(started, note, &result, false).await;
        result
    }

    /// Lists the file names of one directory by name: the lean form of
    /// [`Filesystem::list`] for callers that read file names only.
    pub async fn names(&self, directory: &str) -> Result<Vec<String>> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return Ok(self
                .entries(directory)
                .await?
                .into_iter()
                .filter_map(|(name, directory)| (!directory).then_some(name))
                .collect());
        }
        let started = clock::micros().await?;
        let result = async {
            table::stems(self.root, layout::directory(directory)?)
                .await?
                .sorted()
        }
        .await;
        let mut note = Note::new("list", directory);
        note.length = result.as_ref().map_or(0, |names| widen(names.len()));
        self.finish(started, note, &result, false).await;
        result
    }

    /// The file names of one directory at byte-order positions
    /// `start..start + count` beside the count of all its file names: the
    /// window of [`Filesystem::names`] that one page of a large directory
    /// reads, with a `String` for each name inside the window alone.
    pub async fn names_window(
        &self,
        directory: &str,
        start: usize,
        count: usize,
    ) -> Result<(usize, Vec<String>)> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            let names = self.names(directory).await?;
            return Ok((
                names.len(),
                names.into_iter().skip(start).take(count).collect(),
            ));
        }
        let started = clock::micros().await?;
        let result = async {
            let stems =
                table::stems(self.root, layout::directory(directory)?).await?;
            Ok((stems.len(), stems.window(start, count)?))
        }
        .await;
        let mut note = Note::new("list", directory);
        note.length = result.as_ref().map_or(0, |(total, _)| widen(*total));
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads a whole file.
    pub async fn read(&self, name: &str) -> Result<Vec<u8>> {
        let started = clock::micros().await?;
        let mut note = Note::new("read", name);
        let result = self.read_object(name, 0, None, &mut note).await;
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads a whole file with the object key of its table row: the key of
    /// exactly the bytes answered (objects stay immutable under their key).
    pub async fn read_keyed(&self, name: &str) -> Result<(Vec<u8>, String)> {
        let started = clock::micros().await?;
        let mut note = Note::new("read", name);
        let result = self.read_object(name, 0, None, &mut note).await;
        let result = result.map(|bytes| (bytes, note.object.clone()));
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads up to `length` bytes starting at `offset`.
    pub async fn read_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        let started = clock::micros().await?;
        let mut note = Note::new("read_range", name);
        note.offset = offset;
        let result = self
            .read_object(name, offset, Some(length), &mut note)
            .await;
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads a whole file part by part: `visit` takes each part of at most
    /// 1 MiB in order, so memory holds one part. Answers the object key of
    /// the bytes read (the key of exactly the bytes visited).
    pub async fn read_parts(
        &self,
        name: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<String> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            let (bytes, key) = self.read_keyed(name).await?;
            for part in bytes.chunks(object::PART as usize) {
                visit(part)?;
            }
            return Ok(key);
        }
        let started = clock::micros().await?;
        let mut note = Note::new("read", name);
        let result = async {
            let row = table::load(self.root, layout::file(name)?, true).await?;
            note.object.clone_from(&row.object);
            note.length = match &row.contents {
                Some(contents) => {
                    visit(contents)?;
                    size(contents)
                }
                None => {
                    object::read_parts(self.root, &row.object, visit).await?
                }
            };
            Ok(row.object)
        }
        .await;
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads the stored object `key` under `objects/` part by part, as
    /// [`Filesystem::read_parts`] reads a file: the same bytes a read that
    /// answered `key` met. Contents above 4 KiB live there; a row carries
    /// smaller contents itself, and a read by name serves them.
    pub async fn read_object_parts(
        &self,
        key: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client
                .call(json!({"operation":memory::Operation::Object.name(),"key":key}), Vec::new())
                .await?;
            for part in reply.data.chunks(object::PART as usize) {
                visit(part)?;
            }
            return Ok(());
        }
        let started = clock::micros().await?;
        let mut note = Note::new("read_object", "");
        note.object = key.to_string();
        let result = async {
            if !object::is_key(key) {
                bail!(InvalidInput, "an object key requires 64 hex digits");
            }
            note.length = object::read_parts(self.root, key, visit).await?;
            Ok(())
        }
        .await;
        self.finish(started, note, &result, false).await;
        result
    }

    /// [`Filesystem::write_if`] with the contents produced part by part:
    /// each `fill` call appends the next part to the buffer it gets and
    /// answers `true` with the last one. The object store takes the parts
    /// one by one, so memory holds one part.
    pub async fn write_parts_if(
        &self,
        name: &str,
        expected: Option<&str>,
        fill: &mut dyn FnMut(&mut Vec<u8>) -> bool,
    ) -> Result<Value> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            let mut bytes = Vec::new();
            while !fill(&mut bytes) {}
            return self.write_if(name, &bytes, expected).await;
        }
        let started = clock::micros().await?;
        let mut note = Note::new("write_if", name);
        let result = async {
            let name = layout::file(name)?;
            let token = clock::token().await?;
            let mut buffer = Vec::with_capacity(
                usize::try_from(object::PART).unwrap_or_default() + 65_536,
            );
            let last = fill(&mut buffer);
            let carried = last && size(&buffer) <= table::INLINE;
            let (key, length, objects) = if carried {
                (object::key(&buffer), size(&buffer), Vec::new())
            } else {
                let mut stream = object::Stream::open(
                    self.root,
                    &stage::stem(&token, 'o', 0),
                )
                .await?;
                let streamed = async {
                    stream.append(&buffer).await?;
                    let mut last = last;
                    while !last {
                        buffer.clear();
                        last = fill(&mut buffer);
                        stream.append(&buffer).await?;
                    }
                    Ok::<_, Error>(())
                }
                .await;
                if let Err(error) = streamed {
                    stream.discard().await;
                    return Err(error);
                }
                buffer = Vec::new();
                let (staged, key, length) = stream.finish();
                let pending = object::adopt(
                    self.root,
                    key.clone(),
                    length,
                    staged,
                    started,
                )
                .await?;
                (key, length, pending.into_iter().collect())
            };
            note.object.clone_from(&key);
            note.length = length;
            let entry = group::Entry {
                name,
                key,
                size: length,
                modified: started.div_euclid(1000),
                expected: Some(expected),
                keep: false,
                contents: carried.then_some(buffer.as_slice()),
            };
            let rows = group::commit(
                self.root,
                &token,
                async { Ok(objects) },
                &[entry],
            )
            .await?;
            Ok(first_json(&rows, name))
        }
        .await;
        self.finish(started, note, &result, true).await;
        result
    }

    async fn read_object(
        &self,
        name: &str,
        offset: u64,
        length: Option<u64>,
        note: &mut Note<'_>,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client.call(json!({"operation":memory::Operation::Read.name(),"name":layout::file(name)?,"offset":offset,"length":length}), Vec::new()).await?;
            note.object = reply.value["object"]
                .as_str()
                .ok_or(wasm_direct_core::error::ErrorKind::InvalidData)?
                .to_string();
            note.length = size(&reply.data);
            return Ok(reply.data);
        }
        let (key, bytes) = table::load_then(
            self.root,
            layout::file(name)?,
            |row| async move {
                let bytes = match row.contents {
                    Some(contents)
                        if offset == 0
                            && length
                                .is_none_or(|length| length >= row.size) =>
                    {
                        contents
                    }
                    Some(contents) => {
                        window(&contents, offset, length).to_vec()
                    }
                    None => {
                        object::read_known(
                            self.root,
                            &row.object,
                            row.size,
                            offset,
                            length,
                        )
                        .await?
                    }
                };
                Ok((row.object, bytes))
            },
        )
        .await?;
        note.length = size(&bytes);
        note.object = key;
        Ok(bytes)
    }

    /// Reads the table row: `{name, algorithm, object, size, created,
    /// modified}`.
    pub async fn metadata(&self, name: &str) -> Result<Value> {
        let started = clock::micros().await?;
        let mut note = Note::new("metadata", name);
        let result = self.row(name, &mut note).await.map(|row| row.json(name));
        self.finish(started, note, &result, false).await;
        result
    }

    /// Reads the table row as a [`Stat`].
    pub async fn stat(&self, name: &str) -> Result<Stat> {
        let started = clock::micros().await?;
        let mut note = Note::new("stat", name);
        let result = self.row(name, &mut note).await.map(Stat::from);
        self.finish(started, note, &result, false).await;
        result
    }

    async fn row(&self, name: &str, note: &mut Note<'_>) -> Result<table::Row> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client
                .call(
                    json!({"operation":memory::Operation::Read.name(),"name":layout::file(name)?}),
                    Vec::new(),
                )
                .await?;
            let row = memory::row(name, reply)?;
            note.object.clone_from(&row.object);
            return Ok(row);
        }
        let row = table::load(self.root, layout::file(name)?, false).await?;
        note.object.clone_from(&row.object);
        Ok(row)
    }

    /// Finds where each column of the stored Parquet file `name` lives:
    /// one read of the last [`TAIL`] bytes of its object, and a second one
    /// only for a larger footer. The values stay unread; files of one row
    /// group, required flat columns, the UNCOMPRESSED codec and zero
    /// dictionary pages answer, other layouts answer `Unsupported`.
    pub async fn columns(&self, name: &str) -> Result<Columns> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            let (contents, key) = self.read_keyed(name).await?;
            let size = size(&contents);
            let extents = match parquet::extents(&contents, size)? {
                Extents::Ready(extents) => extents,
                Extents::Footer { .. } => bail!(InvalidData, "parquet footer"),
            };
            return Ok(Columns {
                object: key,
                size,
                extents,
                contents: Some(contents),
            });
        }
        let started = clock::micros().await?;
        let mut note = Note::new("columns", name);
        let result = async {
            let row = table::load(self.root, layout::file(name)?, true).await?;
            note.object.clone_from(&row.object);
            let extents = match &row.contents {
                Some(contents) => match parquet::extents(contents, row.size)? {
                    Extents::Ready(extents) => extents,
                    Extents::Footer { .. } => {
                        bail!(InvalidData, "parquet footer")
                    }
                },
                None => self.extents(&row.object, row.size).await?,
            };
            note.length = widen(extents.len());
            Ok(Columns {
                object: row.object,
                size: row.size,
                extents,
                contents: row.contents,
            })
        }
        .await;
        self.finish(started, note, &result, false).await;
        result
    }

    async fn extents(&self, key: &str, size: u64) -> Result<Vec<ColumnExtent>> {
        let fd = builtins::fs::open_file(
            &layout::path(&layout::object(self.root, key))?,
            FileOptions::default().read_only(),
        )
        .await?
        .into_raw_fd();
        let result = async {
            let mut tail = Vec::new();
            let span = size.min(TAIL);
            object::read_fd(fd, size - span, span, &mut tail).await?;
            match parquet::extents(&tail, size)? {
                Extents::Ready(extents) => Ok(extents),
                Extents::Footer { offset, length } => {
                    tail.clear();
                    object::read_fd(fd, offset, length, &mut tail).await?;
                    match parquet::extents(&tail, size)? {
                        Extents::Ready(extents) => Ok(extents),
                        Extents::Footer { .. } => {
                            bail!(InvalidData, "parquet footer")
                        }
                    }
                }
            }
        }
        .await;
        let closed = builtins::pipe::close(fd).await;
        let extents = result?;
        closed?;
        Ok(extents)
    }

    /// Reads the values of one column of `columns` into `buffer` with one
    /// read of its column chunk, and answers the range of `buffer` that
    /// holds its PLAIN values back to back: little-endian numbers of
    /// [`Physical::width`] bytes each, or length-prefixed byte arrays.
    pub async fn read_column(
        &self,
        columns: &Columns,
        extent: &ColumnExtent,
        buffer: &mut Vec<u8>,
    ) -> Result<Range<usize>> {
        let started = clock::micros().await?;
        let mut note = Note::new("read_column", &extent.name);
        note.object.clone_from(&columns.object);
        note.offset = extent.offset;
        let result = async {
            buffer.clear();
            let read = match &columns.contents {
                Some(contents) => {
                    let chunk =
                        window(contents, extent.offset, Some(extent.length));
                    buffer.extend_from_slice(chunk);
                    size(chunk)
                }
                None => {
                    object::read_into(
                        self.root,
                        &columns.object,
                        extent.offset,
                        extent.length,
                        buffer,
                    )
                    .await?
                }
            };
            note.length = read;
            if read != extent.length {
                bail!(UnexpectedEof, "object ended inside a column chunk");
            }
            parquet::values(buffer, extent.physical, extent.rows)
        }
        .await;
        self.finish(started, note, &result, false).await;
        result
    }

    /// Appends up to `length` bytes of the stored object `key` under
    /// `objects/` from `offset` to `buffer` and answers how many it
    /// appended: fewer at the end of the object. Contents above 4 KiB live
    /// there; a row carries smaller contents itself.
    pub async fn read_object_into(
        &self,
        key: &str,
        offset: u64,
        length: u64,
        buffer: &mut Vec<u8>,
    ) -> Result<u64> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client.call(json!({"operation":memory::Operation::Object.name(),"key":key,"offset":offset,"length":length}), Vec::new()).await?;
            let length = size(&reply.data);
            buffer.extend_from_slice(&reply.data);
            return Ok(length);
        }
        let started = clock::micros().await?;
        let mut note = Note::new("read_object", "");
        note.object = key.to_string();
        note.offset = offset;
        let result = async {
            if !object::is_key(key) {
                bail!(InvalidInput, "an object key requires 64 hex digits");
            }
            object::read_into(self.root, key, offset, length, buffer).await
        }
        .await;
        note.length = *result.as_ref().unwrap_or(&0);
        self.finish(started, note, &result, false).await;
        result
    }

    /// Replaces the file contents and returns the resulting metadata.
    pub async fn write(&self, name: &str, bytes: &[u8]) -> Result<Value> {
        self.write_command("write", name, bytes, None).await
    }

    /// Replaces the file contents only while the row's object equals
    /// `expected`; `None` requires an absent name.
    pub async fn write_if(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<&str>,
    ) -> Result<Value> {
        self.write_command("write_if", name, bytes, Some(expected))
            .await
    }

    async fn write_command(
        &self,
        command: &'static str,
        name: &str,
        bytes: &[u8],
        expected: Option<Option<&str>>,
    ) -> Result<Value> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let reply = client.call(json!({"operation":memory::Operation::Write.name(),"name":layout::file(name)?,"conditional":expected.is_some(),"expected":expected.flatten()}), bytes.to_vec()).await?;
            return Ok(reply.value);
        }
        let started = clock::micros().await?;
        let mut note = Note::new(command, name);
        note.length = size(bytes);
        let result = async {
            let name = layout::file(name)?;
            let key = object::key(bytes);
            note.object.clone_from(&key);
            let token = clock::token().await?;
            let inline = size(bytes) <= table::INLINE;
            let entry = group::Entry {
                name,
                key: key.clone(),
                size: size(bytes),
                modified: started.div_euclid(1000),
                expected,
                keep: false,
                contents: inline.then_some(bytes),
            };
            let objects = async {
                if inline {
                    return Ok(Vec::new());
                }
                let stem = stage::stem(&token, 'o', 0);
                Ok(object::prepare(
                    self.root,
                    key,
                    bytes,
                    started,
                    &stem,
                    stage::Hold::Open,
                )
                .await?
                .into_iter()
                .collect())
            };
            let rows =
                group::commit(self.root, &token, objects, &[entry]).await?;
            Ok(first_json(&rows, name))
        }
        .await;
        self.finish(started, note, &result, true).await;
        result
    }

    /// Writes every `(name, contents)` pair as [`Filesystem::write`] does,
    /// as one group commit: every object and row gets staged, one barrier
    /// makes all of them durable, then each publishes with one rename, the
    /// rows under the lock of their table directories. Contents up to 4 KiB
    /// ride inside their rows. Answers the rows in order; a batch names
    /// each file once.
    pub async fn write_batch(
        &self,
        files: &[(&str, &[u8])],
    ) -> Result<Vec<Value>> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            let mut data = Vec::new();
            let mut entries = Vec::with_capacity(files.len());
            for (name, bytes) in files {
                entries.push(
                    json!({"name":layout::file(name)?,"size":bytes.len()}),
                );
                data.extend_from_slice(bytes);
            }
            let reply = client
                .call(json!({"operation":memory::Operation::Batch.name(),"entries":entries}), data)
                .await?;
            return Ok(serde_json::from_value(reply.value)?);
        }
        let started = clock::micros().await?;
        let keys: Vec<String> =
            files.iter().map(|(_, bytes)| object::key(bytes)).collect();
        let result = self.write_group(files, &keys, started).await;
        for ((name, bytes), key) in files.iter().zip(&keys) {
            let mut note = Note::new("write", name);
            note.length = size(bytes);
            note.object.clone_from(key);
            self.finish(started, note, &result, true).await;
        }
        result
    }

    async fn write_group(
        &self,
        files: &[(&str, &[u8])],
        keys: &[String],
        started: i64,
    ) -> Result<Vec<Value>> {
        let mut names = BTreeSet::new();
        for (name, _) in files {
            if !names.insert(layout::file(name)?) {
                bail!(InvalidInput, "a batch names one file twice");
            }
        }
        let mut first = BTreeMap::new();
        for (index, key) in keys.iter().enumerate() {
            if size(files[index].1) > table::INLINE {
                first.entry(key.as_str()).or_insert(index);
            }
        }
        let token = clock::token().await?;
        let objects = async {
            let prepared = stage::side(
                first.values().enumerate().map(|(rank, &index)| {
                    let hold = if rank < group::OPEN {
                        stage::Hold::Open
                    } else {
                        stage::Hold::Synced
                    };
                    let stem = stage::stem(&token, 'o', rank);
                    async move {
                        object::prepare(
                            self.root,
                            keys[index].clone(),
                            files[index].1,
                            started,
                            &stem,
                            hold,
                        )
                        .await
                    }
                }),
                object::WIDTH,
            )
            .await;
            let (prepared, failure) = stage::split(prepared);
            let objects = prepared.into_iter().flatten();
            if let Some(error) = failure {
                for pending in objects {
                    pending.staged.discard().await;
                }
                return Err(error);
            }
            Ok(objects.collect())
        };
        let entries: Vec<group::Entry<'_>> = files
            .iter()
            .zip(keys)
            .map(|((name, bytes), key)| group::Entry {
                name,
                key: key.clone(),
                size: size(bytes),
                modified: started.div_euclid(1000),
                expected: None,
                keep: false,
                contents: (size(bytes) <= table::INLINE).then_some(*bytes),
            })
            .collect();
        let rows = group::commit(self.root, &token, objects, &entries).await?;
        Ok(rows
            .iter()
            .zip(files)
            .map(|(row, (name, _))| {
                row.as_ref().map_or(Value::Null, |row| row.json(name))
            })
            .collect())
    }

    /// Moves a file, or a whole directory, to another name; a file at the
    /// destination takes the moved contents.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let started = clock::micros().await?;
        let mut note = Note::new("rename", from);
        note.destination = to;
        let result = self.rename_entry(from, to, &mut note).await;
        self.finish(started, note, &result, true).await;
        result
    }

    async fn rename_entry(
        &self,
        from: &str,
        to: &str,
        note: &mut Note<'_>,
    ) -> Result<()> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            client.call(json!({"operation":memory::Operation::Rename.name(),"name":layout::file(from)?,"destination":layout::file(to)?}), Vec::new()).await?;
            return Ok(());
        }
        let from = layout::file(from)?;
        let to = layout::file(to)?;
        let mut parents = [
            layout::table(self.root, layout::parent(from)),
            layout::table(self.root, layout::parent(to)),
        ];
        parents.sort();
        let first = Lock::directory(&parents[0]).await?;
        let second = if parents[0] == parents[1] {
            None
        } else {
            match Lock::directory(&parents[1]).await {
                Ok(lock) => Some(lock),
                Err(error) => {
                    if let Err(error) = first.release().await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to release a lock: {error}"
                        );
                    }
                    return Err(error);
                }
            }
        };
        let result = async {
            match table::find(self.root, from, true).await? {
                Some(mut row) => {
                    note.object.clone_from(&row.object);
                    layout::mkdir(&layout::holder(self.root, to)).await?;
                    layout::relocate(
                        &layout::row(self.root, from),
                        &layout::row(self.root, to),
                    )
                    .await?;
                    row.name = to.to_string();
                    table::store(self.root, &row).await
                }
                None => {
                    let source = layout::table(self.root, from);
                    let metadata =
                        builtins::fs::statx(&layout::path(&source)?).await?;
                    if !metadata.is_dir() {
                        return Err(table::not_found());
                    }
                    layout::mkdir(&layout::holder(self.root, to)).await?;
                    layout::relocate(&source, &layout::table(self.root, to))
                        .await
                }
            }
        }
        .await;
        let mut released = Ok(());
        if let Some(lock) = second {
            released = lock.release().await;
        }
        let released = released.and(first.release().await);
        result?;
        released
    }

    /// Removes a file, or a whole directory of files, from the namespace.
    pub async fn delete(&self, name: &str) -> Result<()> {
        let started = clock::micros().await?;
        let mut note = Note::new("delete", name);
        let result = self.delete_entry(name, None, &mut note).await;
        self.finish(started, note, &result, true).await;
        result
    }

    /// Removes a file only while the row's object equals `expected`, and
    /// returns `ResourceBusy` on a mismatch.
    pub async fn delete_if(&self, name: &str, expected: &str) -> Result<()> {
        let started = clock::micros().await?;
        let mut note = Note::new("delete_if", name);
        let result = self.delete_entry(name, Some(expected), &mut note).await;
        self.finish(started, note, &result, true).await;
        result
    }

    async fn delete_entry(
        &self,
        name: &str,
        expected: Option<&str>,
        note: &mut Note<'_>,
    ) -> Result<()> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            client.call(json!({"operation":memory::Operation::Delete.name(),"name":layout::file(name)?,"expected":expected}), Vec::new()).await?;
            return Ok(());
        }
        let name = layout::file(name)?;
        let lock =
            Lock::directory(&layout::table(self.root, layout::parent(name)))
                .await?;
        let result = async {
            if let Some(row) = table::find(self.root, name, false).await? {
                if expected.is_some_and(|expected| expected != row.object) {
                    bail!(ResourceBusy, "file changed since it was read");
                }
                note.object = row.object;
                builtins::fs::unlink(&layout::path(&layout::row(
                    self.root, name,
                ))?)
                .await?;
                return Ok(None);
            }
            if expected.is_some() {
                return Err(table::not_found());
            }
            let source = layout::table(self.root, name);
            let metadata = builtins::fs::statx(&layout::path(&source)?).await?;
            if !metadata.is_dir() {
                return Err(table::not_found());
            }
            let parent = layout::table(self.root, layout::parent(name));
            let detached = format!("{parent}/.{}.tmp", clock::token().await?);
            layout::relocate(&source, &detached).await?;
            Ok::<_, Error>(Some(detached))
        }
        .await;
        let released = lock.release().await;
        let detached = result?;
        released?;
        if let Some(detached) = detached {
            remove_tree(&detached).await?;
        }
        Ok(())
    }

    /// Copies a host file or directory tree into the table under `name`.
    /// Entries whose file name matches a `skip` pattern (`exact`, `*suffix`,
    /// `prefix*`) stay behind; `remove` deletes each host file after its row
    /// is published. Returns `{files, bytes, skipped}`.
    pub async fn import(
        &self,
        source: &str,
        name: &str,
        skip: &[&str],
        remove: bool,
    ) -> Result<Value> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return memory::import(*self, source, name, skip, remove).await;
        }
        let started = clock::micros().await?;
        let mut note = Note::new("import", source);
        note.destination = name;
        let result =
            host::import(self.root, source, name, skip, remove, started).await;
        note.length = result.as_ref().map_or(0, |tally| tally.bytes);
        let result = result.map(|tally| {
            json!({"files": tally.files, "bytes": tally.bytes, "skipped": tally.skipped})
        });
        self.finish(started, note, &result, true).await;
        result
    }

    /// Copies a file, or a directory of files, from the table to a host
    /// path. Returns `{files, bytes}`.
    pub async fn export(&self, name: &str, destination: &str) -> Result<Value> {
        #[cfg(feature = "memory")]
        if self.memory_client().is_some() {
            return memory::export(*self, name, destination).await;
        }
        let started = clock::micros().await?;
        let mut note = Note::new("export", name);
        note.destination = destination;
        let result = host::export(self.root, name, destination).await;
        note.length = result.as_ref().map_or(0, |tally| tally.bytes);
        let result = result
            .map(|tally| json!({"files": tally.files, "bytes": tally.bytes}));
        self.finish(started, note, &result, false).await;
        result
    }

    /// Removes unreferenced objects whose age exceeds the retention window:
    /// `{objects, bytes, referenced}`.
    pub async fn collect(&self) -> Result<Value> {
        #[cfg(feature = "memory")]
        if let Some(client) = self.memory_client() {
            return Ok(client
                .call(
                    json!({"operation":memory::Operation::Collect.name()}),
                    Vec::new(),
                )
                .await?
                .value);
        }
        let started = clock::micros().await?;
        let mut note = Note::new("collect", "");
        let result = self.collect_objects(started, &mut note).await;
        self.finish(started, note, &result, true).await;
        result
    }

    async fn collect_objects(
        &self,
        started: i64,
        note: &mut Note<'_>,
    ) -> Result<Value> {
        let mut referenced = BTreeSet::new();
        let mut pending = alloc::vec![layout::join(self.root, "table", "")];
        while let Some(directory) = pending.pop() {
            for (name, is_directory) in raw_entries(&directory).await? {
                let path = format!("{directory}/{name}");
                if is_directory {
                    pending.push(path);
                } else if name.ends_with(layout::SUFFIX) {
                    match table::load_path(&path, false).await {
                        Ok(row) => {
                            referenced.insert(row.object);
                        }
                        Err(error) if layout::missing(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        let mut removed = 0u64;
        let mut freed = 0u64;
        let objects = layout::join(self.root, "objects", "");
        for (shard, is_directory) in raw_entries(&objects).await? {
            if !is_directory || shard.starts_with('.') {
                continue;
            }
            for (key, is_directory) in
                raw_entries(&format!("{objects}/{shard}")).await?
            {
                if is_directory
                    || !object::is_key(&key)
                    || referenced.contains(&key)
                {
                    continue;
                }
                match object::remove(self.root, &key, started - object::RETAIN)
                    .await
                {
                    Ok(0) => {}
                    Ok(bytes) => {
                        removed += 1;
                        freed += bytes;
                    }
                    Err(error) if layout::missing(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        note.length = freed;
        Ok(json!({
            "objects": removed,
            "bytes": freed,
            "referenced": referenced.len(),
        }))
    }
}

/// Removes a detached directory tree of table rows.
async fn remove_tree(root: &str) -> Result<()> {
    let mut pending = alloc::vec![(root.to_string(), false)];
    while let Some((directory, visited)) = pending.pop() {
        if visited {
            builtins::fs::rmdir(&layout::path(&directory)?).await?;
            continue;
        }
        pending.push((directory.clone(), true));
        for (name, is_directory) in raw_entries(&directory).await? {
            let path = format!("{directory}/{name}");
            if is_directory {
                pending.push((path, false));
            } else {
                builtins::fs::unlink(&layout::path(&path)?).await?;
            }
        }
    }
    Ok(())
}

/// Lists raw directory entries, or an empty list for a missing directory.
async fn raw_entries(directory: &str) -> Result<Vec<(String, bool)>> {
    let mut entries = Vec::new();
    layout::list(directory, |name, is_directory, _| {
        if name != "." && name != ".." {
            entries.push((name.to_string(), is_directory));
        }
    })
    .await?;
    Ok(entries)
}
