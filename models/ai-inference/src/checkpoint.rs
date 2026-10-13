//! The checkpoint one container decodes with.
//!
//! [`inspect`] reads `model.safetensors.index.json` (or the single
//! `model.safetensors`, or Furiosa's `artifact.json` parameter files) and every
//! shard header through `dynmodel`'s JSON cursor, and records each tensor's
//! shard, data type, shape and byte range from the headers alone. [`place`]
//! then reads every tensor whole into resident memory by positioned reads of
//! its own byte range, reads the tokenizer, the config and the
//! completion-ending tokens, and binds the model; the placement stays resident
//! for the process lifetime.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use dynmodel::{
    consts::SAFETENSORS_PREFIX_BYTES,
    json::{Cursor, Text},
};
use wasm_direct_core::{
    builtins::pipe,
    error::Error,
    fd::AsRawFd,
    fs::{File, FileOptions},
    math::{kernel::code, op::View},
    path::{Path, PathBuf},
};

use crate::{
    config::{self, Config, Value},
    consts::{VALUE_FALSE, VALUE_NULL, VALUE_TRUE, checkpoint::*},
    error::Rejection,
    model::{Model, Tensors},
    template::Template,
    tokenizer::Tokenizer,
};

/// Why the checkpoint directory stopped an inventory.
#[derive(Debug)]
pub enum AssetError {
    /// A file failed to open, read or close.
    Io,
    /// A header or the index carries another layout.
    Format,
}

impl From<Error> for AssetError {
    fn from(_: Error) -> Self {
        Self::Io
    }
}

/// One tensor of one shard.
pub struct Entry {
    /// The shard that holds it.
    pub shard: usize,
    /// The encoding code of its safetensors data type; `None` for a type
    /// the operators read through another tensor.
    pub encoding: Option<u64>,
    /// The extents, outermost first.
    pub shape: Vec<usize>,
    /// The payload's absolute byte offset in the shard file.
    pub offset: u64,
    /// The payload's byte length.
    pub bytes: u64,
}

/// Every tensor of the checkpoint, and the open shard files.
pub struct Inventory {
    files: Vec<File>,
    tensors: BTreeMap<String, Entry>,
    payload: u64,
}

impl Inventory {
    /// Closes every shard file; the first close that fails names the
    /// answer once every file closed.
    pub async fn close(mut self) -> Result<(), AssetError> {
        let mut closed = Ok(());
        for file in self.files.drain(..) {
            if let Err(error) = file.close().await
                && closed.is_ok()
            {
                closed = Err(AssetError::from(error));
            }
        }
        closed
    }

    /// The bytes of every tensor payload together.
    pub const fn payload_bytes(&self) -> u64 {
        self.payload
    }

    /// Every tensor, in name order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.tensors
            .iter()
            .map(|(name, entry)| (name.as_str(), entry))
    }

    /// The whole payload of one tensor.
    pub async fn read(&self, entry: &Entry) -> Result<Vec<u8>, AssetError> {
        let file = self.files.get(entry.shard).ok_or(AssetError::Format)?;
        read_exact_at(file, entry.offset, entry.bytes).await
    }
}

/// The encoding code of one safetensors data type.
fn encoding(dtype: Text<'_>) -> Option<u64> {
    [
        ("BF16", code::BF16),
        ("F16", code::F16),
        ("F32", code::F32),
        ("F64", code::F64),
        ("F8_E4M3", code::F8E4M3),
        ("F8_E5M2", code::F8E5M2),
        ("I8", code::I8),
        ("U8", code::U8),
        ("I16", code::I16),
        ("I32", code::I32),
        ("I64", code::I64),
        ("BOOL", code::BOOL8),
    ]
    .into_iter()
    .find(|(name, _)| dtype.is(name))
    .map(|(_, encoding)| encoding)
}

/// Passes over one JSON value of any kind.
fn skip(cursor: &mut Cursor<'_>) -> Option<()> {
    if cursor.literal(VALUE_NULL)
        || cursor.literal(VALUE_TRUE)
        || cursor.literal(VALUE_FALSE)
        || cursor.integer().is_some()
        || cursor.text().is_some()
    {
        return Some(());
    }
    cursor
        .object(|cursor, _| skip(cursor))
        .or_else(|| cursor.array(skip))
}

/// Reads `bytes` bytes at `offset` of `file`.
pub(crate) async fn read_exact_at(
    file: &File,
    offset: u64,
    bytes: u64,
) -> Result<Vec<u8>, AssetError> {
    let length = usize::try_from(bytes).map_err(|_| AssetError::Format)?;
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        let done = u64::try_from(out.len()).map_err(|_| AssetError::Format)?;
        let at =
            i64::try_from(offset + done).map_err(|_| AssetError::Format)?;
        if file.read_buf(&mut out, at, bytes - done).await? == 0 {
            return Err(AssetError::Io);
        }
    }
    Ok(out)
}

/// Opens `name` in `directory` for reading.
async fn open(directory: &Path, name: &str) -> Result<File, AssetError> {
    let path = directory.to_path_buf().join(name);
    Ok(File::open(&path, FileOptions::default().read_only()).await?)
}

/// The JSON text of one bounded document region.
fn document(bytes: &[u8]) -> Result<&str, AssetError> {
    core::str::from_utf8(bytes).map_err(|_| AssetError::Format)
}

/// The shard files the index of the checkpoint in `directory` names, in
/// order.
async fn shards(directory: &Path) -> Result<Vec<String>, AssetError> {
    let Ok(index) = open(directory, INDEX_FILE).await else {
        // 원문 artifact.json:/model/pipelines/*/param_files/*/{format,path}.
        // CPU: 공식 shard 경로를 읽는다. 가중치는 shard, RNGD 명령은 forward에서 정의한다.
        if let Some(artifact) = json(directory, "artifact.json").await {
            let mut names = Vec::new();
            for pipeline in artifact["model"]["pipelines"]
                .as_array()
                .into_iter()
                .flatten()
            {
                for parameter in pipeline["param_files"]
                    .as_object()
                    .into_iter()
                    .flat_map(|files| files.values())
                {
                    if parameter["format"].as_str() == Some("safetensors") {
                        names.push(
                            parameter["path"]
                                .as_str()
                                .ok_or(AssetError::Format)?
                                .to_string(),
                        );
                    }
                }
            }
            names.sort();
            names.dedup();
            if !names.is_empty() {
                return Ok(names);
            }
        }
        return Ok(alloc::vec![SINGLE_FILE.to_string()]);
    };
    let size = index.metadata.size;
    let bytes = if size <= MAX_HEADER_BYTES {
        read_exact_at(&index, 0, size).await
    } else {
        Err(AssetError::Format)
    };
    index.close().await?;
    let bytes = bytes?;
    let mut names = Vec::new();
    let mut cursor = Cursor::new(document(&bytes)?);
    cursor
        .object(|cursor, key| {
            if !key.is(WEIGHT_MAP) {
                return skip(cursor);
            }
            cursor.object(|cursor, _| {
                names.push(cursor.text()?.chars().collect::<String>());
                Some(())
            })
        })
        .ok_or(AssetError::Format)?;
    names.sort();
    names.dedup();
    if names.is_empty() {
        return Err(AssetError::Format);
    }
    Ok(names)
}

/// Reads one tensor descriptor: its data type, its shape and its data
/// offsets.
fn descriptor(
    cursor: &mut Cursor<'_>,
) -> Option<(Option<u64>, Vec<usize>, u64, u64)> {
    let mut dtype = None;
    let mut shape = Vec::new();
    let mut range = None;
    cursor.object(|cursor, field| {
        if field.is("dtype") {
            dtype = Some(encoding(cursor.text()?));
        } else if field.is("shape") {
            cursor.array(|cursor| {
                shape.push(cursor.integer()?);
                Some(())
            })?;
        } else if field.is("data_offsets") {
            cursor.require('[')?;
            let start = cursor.integer()?;
            cursor.require(',')?;
            let end = cursor.integer()?;
            cursor.require(']')?;
            range = Some((start, end));
        } else {
            skip(cursor)?;
        }
        Some(())
    })?;
    let (start, end) = range?;
    let start = u64::try_from(start).ok()?;
    let end = u64::try_from(end).ok()?;
    Some((dtype?, shape, start, end.checked_sub(start)?))
}

/// Reads the index and every shard header of the checkpoint in
/// `directory`. Every shard file it opened closes before an error answers.
pub async fn inspect(directory: &Path) -> Result<Inventory, AssetError> {
    let shards = shards(directory).await?;
    let mut inventory = Inventory {
        files: Vec::with_capacity(shards.len()),
        tensors: BTreeMap::new(),
        payload: 0,
    };
    for (shard, name) in shards.iter().enumerate() {
        let read = match open(directory, name).await {
            Ok(file) => {
                let read = header(&file, shard, &mut inventory).await;
                inventory.files.push(file);
                read
            }
            Err(error) => Err(error),
        };
        if let Err(error) = read {
            inventory.close().await?;
            return Err(error);
        }
    }
    if inventory.tensors.is_empty() {
        inventory.close().await?;
        return Err(AssetError::Format);
    }
    Ok(inventory)
}

/// Records every tensor the header of shard `shard`, open as `file`, names
/// into `inventory`.
async fn header(
    file: &File,
    shard: usize,
    inventory: &mut Inventory,
) -> Result<(), AssetError> {
    let prefix = u64::try_from(SAFETENSORS_PREFIX_BYTES)
        .map_err(|_| AssetError::Format)?;
    let head = read_exact_at(file, 0, prefix).await?;
    let size = u64::from_le_bytes(
        head.as_slice().try_into().map_err(|_| AssetError::Format)?,
    );
    if size > MAX_HEADER_BYTES {
        return Err(AssetError::Format);
    }
    let header = read_exact_at(file, prefix, size).await?;
    let mut cursor = Cursor::new(document(&header)?);
    let Inventory {
        tensors, payload, ..
    } = inventory;
    cursor
        .object(|cursor, tensor| {
            if tensor.is(METADATA) {
                return skip(cursor);
            }
            let (encoding, shape, begin, bytes) = descriptor(cursor)?;
            *payload = payload.checked_add(bytes)?;
            let name = tensor.chars().collect::<String>();
            let entry = Entry {
                shard,
                encoding,
                shape,
                offset: prefix.checked_add(size)?.checked_add(begin)?,
                bytes,
            };
            tensors.insert(name, entry).is_none().then_some(())
        })
        .ok_or(AssetError::Format)
}

/// The bytes the host still offers new allocations (`MemAvailable`).
async fn host_resident_budget() -> Option<u64> {
    let path = PathBuf::try_from(MEMINFO_FILE).ok()?;
    let file = File::open(&path, FileOptions::default().read_only())
        .await
        .ok()?;
    // Procfs supplies live counters through reads while its stat size is
    // zero.
    let mut bytes = Vec::with_capacity(MEMINFO_BYTES);
    let read = pipe::pread(
        file.fd.as_raw_fd(),
        0,
        &mut bytes,
        u64::try_from(MEMINFO_BYTES).ok()?,
        false,
    )
    .await;
    file.close().await.ok()?;
    read.ok()?;
    let text = core::str::from_utf8(&bytes).ok()?;
    let available = text.lines().find_map(|line| {
        let value = line.strip_prefix(MEMINFO_AVAILABLE)?;
        value.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    available.checked_mul(MEMINFO_UNIT)
}

/// One parsed JSON document of the checkpoint in `directory`.
async fn json(directory: &Path, name: &str) -> Option<Value> {
    let file = open(directory, name).await.ok()?;
    let bytes = file.read().await;
    file.close().await.ok()?;
    serde_json::from_slice(&bytes.ok()?).ok()
}

/// One placed checkpoint, shared read-only by serving requests.
pub struct Placement<M, G> {
    /// The decoder over the resident tensors.
    pub model: M,
    /// The published vocabulary and merges.
    pub tokenizer: Tokenizer,
    /// The completion-ending tokens: `eos_token_id` of
    /// `generation_config.json`, else of `config.json`.
    pub stops: Vec<usize>,
    /// The grammar position before the first generated token.
    pub grammar: Option<G>,
}

/// Places the checkpoint in `directory`: every published tensor in resident
/// memory, the tokenizer, the stops, the bound model and the template's
/// grammar. The shard files close on every answer.
pub async fn place<M: Model, T: Template>(
    directory: &Path,
    template: &T,
) -> Result<Placement<M, T::Grammar>, Rejection> {
    let inventory = inspect(directory)
        .await
        .map_err(|_| Rejection::CheckpointRejected)?;
    let placed = bind::<M, T>(&inventory, directory, template).await;
    let closed = inventory.close().await;
    let placed = placed?;
    closed.map_err(|_| Rejection::CheckpointRejected)?;
    Ok(placed)
}

/// Binds the checkpoint `inventory` describes: every published tensor in
/// resident memory, the tokenizer, the stops, the model and the template's
/// grammar.
async fn bind<M: Model, T: Template>(
    inventory: &Inventory,
    directory: &Path,
    template: &T,
) -> Result<Placement<M, T::Grammar>, Rejection> {
    let tokenizer = Tokenizer::load(directory)
        .await
        .map_err(|_| Rejection::CheckpointRejected)?;
    let required = inventory
        .payload_bytes()
        .checked_add(RESIDENT_MARGIN)
        .ok_or(Rejection::CheckpointRejected)?;
    if host_resident_budget()
        .await
        .is_none_or(|budget| budget < required)
    {
        return Err(Rejection::CheckpointAbsent);
    }
    let value = json(directory, CONFIG_FILE)
        .await
        .ok_or(Rejection::CheckpointRejected)?;
    let config =
        M::Config::parse(&value).ok_or(Rejection::CheckpointRejected)?;
    let stops = json(directory, GENERATION_CONFIG_FILE)
        .await
        .and_then(|generation| config::tokens(&generation, EOS_TOKEN_ID))
        .or_else(|| config::tokens(&value, EOS_TOKEN_ID))
        .ok_or(Rejection::CheckpointRejected)?;
    let mut placed = Tensors::new();
    for (name, entry) in inventory.entries() {
        let Some(encoding) = entry.encoding else {
            continue;
        };
        let bytes = inventory
            .read(entry)
            .await
            .map_err(|_| Rejection::CheckpointRejected)?;
        // The resident payload lives as long as the published placement.
        let resident: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let address = u64::try_from(resident.as_ptr().addr())
            .map_err(|_| Rejection::CheckpointRejected)?;
        placed.insert(
            name.to_string(),
            View::dense(address, encoding, &entry.shape),
        );
    }
    let model = M::new(config, &placed).ok_or(Rejection::CheckpointRejected)?;
    let grammar = template.grammar(&tokenizer)?;
    Ok(Placement {
        model,
        tokenizer,
        stops,
        grammar,
    })
}
