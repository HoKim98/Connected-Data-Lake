//! Source coordinates of the line notes: in safetensors 0.8.0, SAFE =
//! `safetensors/torch.py` and SAFEPYI = `safetensors/__init__.pyi`; in
//! transformers 5.1.0, CONFIG = `configuration_utils.py`, FAST =
//! `tokenization_utils_tokenizers.py`, HUB = `utils/hub.py`, MODELING =
//! `modeling_utils.py` and UTILSINIT = `utils/__init__.py`; in furiosa-llm
//! 2026.3.0 `furiosa_llm/`, APP = `server/app.py`, CHAT =
//! `server/serving_chat.py`, GENCONFIG = `generation_config.py` and MODELS =
//! `server/models.py`; `artifact.json` names a path in the official
//! artifact. The second line of each note names where the call runs: `CPU`
//! is the host, which places the checkpoint once.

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
    math::dense::{Operand, consts::Code},
    path::{Path, PathBuf},
};

use crate::{
    config::{self, Config, Value},
    consts::{VALUE_FALSE, VALUE_NULL, VALUE_TRUE, checkpoint::*},
    error::Rejection,
    model::{Model, Tensors},
    template::Template,
    tensor::Layout,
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
    pub encoding: Option<Code>,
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
        // SAFEPYI:185 def __exit__(self, _exc_type, _exc_value, …)
        // CPU: no close failure yet.
        let mut closed = Ok(());
        // MODELING:4169 for file in checkpoint_files:
        // CPU: each open shard.
        for file in self.files.drain(..) {
            // SAFEPYI:185 def __exit__(self, _exc_type, _exc_value, …)
            // CPU: the shard closed.
            if let Err(error) = file.close().await
                // SAFEPYI:185 def __exit__
                // CPU: the first failure kept.
                && closed.is_ok()
            {
                // SAFEPYI:185 def __exit__
                // CPU: the failure.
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
            // SAFEPYI:261 def keys(self)
            // CPU: the tensors in name order.
            .iter()
            // SAFEPYI:261 def keys(self)
            // CPU: each name beside its entry.
            .map(|(name, entry)| (name.as_str(), entry))
    }

    /// The whole payload of one tensor.
    pub async fn read(&self, entry: &Entry) -> Result<Vec<u8>, AssetError> {
        // MODELING:4170 file_pointer = safe_open(file, framework="pt", …)
        // CPU: the tensor's shard.
        let file = self.files.get(entry.shard).ok_or(AssetError::Format)?;
        // SAFEPYI:213 def get_tensor(self, name)
        // CPU: the payload bytes by a positioned read.
        read_exact_at(file, entry.offset, entry.bytes).await
    }
}

/// The encoding code of one safetensors data type.
fn encoding(dtype: Text<'_>) -> Option<Code> {
    [
        ("BF16", Code::Bf16),
        ("F16", Code::F16),
        ("F32", Code::F32),
        ("F64", Code::F64),
        ("F8_E4M3", Code::F8e4m3),
        ("F8_E5M2", Code::F8e5m2),
        ("I8", Code::I8),
        ("U8", Code::U8),
        ("I16", Code::I16),
        ("I32", Code::I32),
        ("I64", Code::I64),
        ("BOOL", Code::Bool8),
    ]
    // SAFE:427-443 _TYPES = {"F64": torch.float64, …}
    // CPU: the type table.
    .into_iter()
    // SAFE:455 def _getdtype(dtype_str: str)
    // CPU: the type the header names.
    .find(|(name, _)| dtype.is(name))
    // SAFE:456 return _TYPES[dtype_str]
    // CPU: its encoding code.
    .map(|(_, encoding)| encoding)
}

/// Passes over one JSON value of any kind.
fn skip(cursor: &mut Cursor<'_>) -> Option<()> {
    // SAFEPYI:19 def deserialize(bytes)  (the JSON header)
    // CPU: a null.
    if cursor.literal(VALUE_NULL)
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: true.
        || cursor.literal(VALUE_TRUE)
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: false.
        || cursor.literal(VALUE_FALSE)
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: an integer.
        || cursor.integer().is_some()
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: a string.
        || cursor.text().is_some()
    {
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: the value passed over.
        return Some(());
    }
    cursor
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: an object's values passed over.
        .object(|cursor, _| skip(cursor))
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: an array's values passed over.
        .or_else(|| cursor.array(skip))
}

/// Reads `bytes` bytes at `offset` of `file`.
pub(crate) async fn read_exact_at(
    file: &File,
    offset: u64,
    bytes: u64,
) -> Result<Vec<u8>, AssetError> {
    // SAFEPYI:213 def get_tensor(self, name)
    // CPU: the length as usize.
    let length = usize::try_from(bytes).map_err(|_| AssetError::Format)?;
    // SAFEPYI:213 def get_tensor(self, name)
    // CPU: room for the bytes.
    let mut out = Vec::with_capacity(length);
    // SAFEPYI:213 def get_tensor(self, name)
    // CPU: until every byte arrives.
    while out.len() < length {
        // SAFEPYI:213 def get_tensor(self, name)
        // CPU: the bytes read so far.
        let done = u64::try_from(out.len()).map_err(|_| AssetError::Format)?;
        let at =
            // SAFEPYI:213 def get_tensor(self, name)
            // CPU: the file offset.
            i64::try_from(offset + done).map_err(|_| AssetError::Format)?;
        // SAFEPYI:213 def get_tensor(self, name)
        // CPU: one positioned read through wasm-direct-fs.
        if file.read_buf(&mut out, at, bytes - done).await? == 0 {
            // SAFEPYI:213 def get_tensor(self, name)
            // CPU: a short file fails.
            return Err(AssetError::Io);
        }
    }
    // SAFEPYI:213 def get_tensor(self, name)
    // CPU: the bytes.
    Ok(out)
}

/// Opens `name` in `directory` for reading.
async fn open(directory: &Path, name: &str) -> Result<File, AssetError> {
    // MODELING:544 os.path.join(pretrained_model_name_or_path, …)
    // CPU: the file path.
    let path = directory.to_path_buf().join(name);
    // SAFEPYI:176 safe_open(filename, framework, …)
    // CPU: the file opened read-only.
    Ok(File::open(&path, FileOptions::default().read_only()).await?)
}

/// The JSON text of one bounded document region.
fn document(bytes: &[u8]) -> Result<&str, AssetError> {
    // SAFEPYI:19 def deserialize(bytes)  (the JSON header)
    // CPU: the header text.
    core::str::from_utf8(bytes).map_err(|_| AssetError::Format)
}

/// The shard files the index of the checkpoint in `directory` names, in
/// order.
async fn shards(directory: &Path) -> Result<Vec<String>, AssetError> {
    // MODELING:544 SAFE_WEIGHTS_INDEX_NAME
    // CPU: the index file, where it stands.
    let Ok(index) = open(directory, INDEX_FILE).await else {
        // artifact.json /model/pipelines/*/param_files/*/{format,path}
        // CPU: the shard paths of the official artifact.
        if let Some(artifact) = json(directory, "artifact.json").await {
            // artifact.json /model/pipelines/*/param_files/*/path
            // CPU: the empty name list.
            let mut names = Vec::new();
            for pipeline in artifact["model"]["pipelines"]
                // artifact.json /model/pipelines
                // CPU: the pipeline list.
                .as_array()
                // artifact.json /model/pipelines
                // CPU: the list's items.
                .into_iter()
                // artifact.json /model/pipelines/*
                // CPU: each pipeline.
                .flatten()
            {
                for parameter in pipeline["param_files"]
                    // artifact.json /model/pipelines/*/param_files
                    // CPU: the parameter files.
                    .as_object()
                    // artifact.json /model/pipelines/*/param_files
                    // CPU: the map's items.
                    .into_iter()
                    // artifact.json /model/pipelines/*/param_files/*
                    // CPU: each parameter file.
                    .flat_map(|files| files.values())
                {
                    // artifact.json …/param_files/*/format
                    // CPU: a safetensors file.
                    if parameter["format"].as_str() == Some("safetensors") {
                        // artifact.json …/param_files/*/path
                        // CPU: its path kept.
                        names.push(
                            parameter["path"]
                                // artifact.json …/param_files/*/path
                                // CPU: the path string.
                                .as_str()
                                // artifact.json …/param_files/*/path
                                // CPU: a file without a path fails.
                                .ok_or(AssetError::Format)?
                                // artifact.json …/param_files/*/path
                                // CPU: the path owned.
                                .to_string(),
                        );
                    }
                }
            }
            // HUB:857 shard_filenames = sorted(set(index[…].values()))
            // CPU: the names sorted.
            names.sort();
            // HUB:857 set(index["weight_map"].values())
            // CPU: each name once.
            names.dedup();
            // HUB:857 shard_filenames
            // CPU: an artifact with safetensors files.
            if !names.is_empty() {
                // HUB:857 shard_filenames
                // CPU: its files.
                return Ok(names);
            }
        }
        // UTILSINIT:262 SAFE_WEIGHTS_NAME = "model.safetensors"
        // CPU: the single-file checkpoint.
        return Ok(alloc::vec![SINGLE_FILE.to_string()]);
    };
    let size = index.metadata.size;
    let bytes = if size <= MAX_HEADER_BYTES {
        // HUB:854-855 with open(index_filename) as f: … f.read()
        // CPU: the whole index.
        read_exact_at(&index, 0, size).await
    } else {
        // HUB:854-855 json.loads(f.read())
        // CPU: an index past the bound fails.
        Err(AssetError::Format)
    };
    // HUB:854 with open(index_filename) as f:
    // CPU: the index closed.
    index.close().await?;
    let bytes = bytes?;
    // HUB:857 shard_filenames = sorted(set(…))
    // CPU: the empty name list.
    let mut names = Vec::new();
    // HUB:855 index = json.loads(f.read())
    // CPU: a JSON cursor over the index.
    let mut cursor = Cursor::new(document(&bytes)?);
    cursor
        // HUB:855 index = json.loads(f.read())
        // CPU: each top-level key.
        .object(|cursor, key| {
            // HUB:857 index["weight_map"]
            // CPU: the other keys.
            if !key.is(WEIGHT_MAP) {
                // HUB:858 sharded_metadata = index["metadata"]
                // CPU: passed over.
                return skip(cursor);
            }
            // HUB:857 index["weight_map"].values()
            // CPU: each tensor's shard name.
            cursor.object(|cursor, _| {
                // HUB:857 index["weight_map"].values()
                // CPU: the decoded name.
                names.push(cursor.text()?.chars().collect::<String>());
                // HUB:857 index["weight_map"].values()
                // CPU: the name read.
                Some(())
            })
        })
        // HUB:855 index = json.loads(f.read())
        // CPU: a malformed index fails.
        .ok_or(AssetError::Format)?;
    // HUB:857 sorted(set(…))
    // CPU: the names sorted.
    names.sort();
    // HUB:857 set(…)
    // CPU: each name once.
    names.dedup();
    // HUB:857 shard_filenames
    // CPU: an empty map.
    if names.is_empty() {
        // HUB:857 shard_filenames
        // CPU: an empty map fails.
        return Err(AssetError::Format);
    }
    // HUB:857 shard_filenames
    // CPU: the shard names.
    Ok(names)
}

/// Reads one tensor descriptor: its data type, its shape and its data
/// offsets.
fn descriptor(
    cursor: &mut Cursor<'_>,
) -> Option<(Option<Code>, Vec<usize>, u64, u64)> {
    let mut dtype = None;
    // SAFEPYI:146 def shape(self) -> List[int]
    // CPU: the empty shape.
    let mut shape = Vec::new();
    let mut range = None;
    // SAFEPYI:93-146 class TensorSpec  (dtype, shape, data)
    // CPU: each descriptor field.
    cursor.object(|cursor, field| {
        // SAFEPYI:137 def dtype(self) -> str
        // CPU: the dtype field.
        if field.is("dtype") {
            // SAFE:455-456 def _getdtype(dtype_str: str)
            // CPU: its encoding code.
            dtype = Some(encoding(cursor.text()?));
        // SAFEPYI:146 def shape(self) -> List[int]
        // CPU: the shape field.
        } else if field.is("shape") {
            // SAFEPYI:146 def shape(self) -> List[int]
            // CPU: each extent.
            cursor.array(|cursor| {
                // SAFEPYI:146 def shape(self) -> List[int]
                // CPU: the extent kept.
                shape.push(cursor.integer()?);
                // SAFEPYI:146 def shape(self) -> List[int]
                // CPU: the extent read.
                Some(())
            })?;
        // SAFEPYI:123-130 def data_len / def data_ptr
        // CPU: the offsets field.
        } else if field.is("data_offsets") {
            // SAFEPYI:123-130 def data_len / def data_ptr
            // CPU: the opening bracket.
            cursor.require('[')?;
            // SAFEPYI:130 def data_ptr(self) -> int
            // CPU: the start offset.
            let start = cursor.integer()?;
            // SAFEPYI:123-130 def data_len / def data_ptr
            // CPU: the separator.
            cursor.require(',')?;
            // SAFEPYI:123 def data_len(self) -> int
            // CPU: the end offset.
            let end = cursor.integer()?;
            // SAFEPYI:123-130 def data_len / def data_ptr
            // CPU: the closing bracket.
            cursor.require(']')?;
            // SAFEPYI:123-130 def data_len / def data_ptr
            // CPU: the range.
            range = Some((start, end));
        } else {
            // SAFEPYI:93 class TensorSpec
            // CPU: another field passed over.
            skip(cursor)?;
        }
        // SAFEPYI:93 class TensorSpec
        // CPU: the field read.
        Some(())
    })?;
    let (start, end) = range?;
    // SAFEPYI:130 def data_ptr(self) -> int
    // CPU: the start as u64.
    let start = u64::try_from(start).ok()?;
    // SAFEPYI:123 def data_len(self) -> int
    // CPU: the end as u64.
    let end = u64::try_from(end).ok()?;
    // SAFEPYI:123 def data_len(self) -> int
    // CPU: the descriptor and its byte length.
    Some((dtype?, shape, start, end.checked_sub(start)?))
}

/// Reads the index and every shard header of the checkpoint in
/// `directory`. Every shard file it opened closes before an error answers.
pub async fn inspect(directory: &Path) -> Result<Inventory, AssetError> {
    // MODELING:4169 for file in checkpoint_files:
    // CPU: the shard names.
    let shards = shards(directory).await?;
    let mut inventory = Inventory {
        // MODELING:4164 all_pointer = set()
        // CPU: room for the open shards.
        files: Vec::with_capacity(shards.len()),
        // MODELING:4168 merged_state_dict = {}
        // CPU: the empty tensor table.
        tensors: BTreeMap::new(),
        payload: 0,
    };
    // MODELING:4169 for file in checkpoint_files:
    // CPU: each shard.
    for (shard, name) in shards.iter().enumerate() {
        // MODELING:4170 file_pointer = safe_open(file, framework="pt", …)
        // CPU: the shard opened.
        let read = match open(directory, name).await {
            Ok(file) => {
                // MODELING:4172-4173 for k in file_pointer.keys(): …
                // CPU: the shard's descriptors.
                let read = header(&file, shard, &mut inventory).await;
                // MODELING:4171 all_pointer.add(file_pointer)
                // CPU: the shard kept open.
                inventory.files.push(file);
                read
            }
            // MODELING:4170 safe_open(file, …)
            // CPU: an open failure.
            Err(error) => Err(error),
        };
        if let Err(error) = read {
            // SAFEPYI:185 def __exit__
            // CPU: every opened shard closed.
            inventory.close().await?;
            // SAFEPYI:185 def __exit__
            // CPU: the failure.
            return Err(error);
        }
    }
    // MODELING:4168-4173 merged_state_dict
    // CPU: a checkpoint without tensors.
    if inventory.tensors.is_empty() {
        // SAFEPYI:185 def __exit__
        // CPU: every opened shard closed.
        inventory.close().await?;
        // MODELING:4168-4173 merged_state_dict
        // CPU: it fails.
        return Err(AssetError::Format);
    }
    // MODELING:4168-4173 merged_state_dict
    // CPU: the inventory.
    Ok(inventory)
}

/// Records every tensor the header of shard `shard`, open as `file`, names
/// into `inventory`.
async fn header(
    file: &File,
    shard: usize,
    inventory: &mut Inventory,
) -> Result<(), AssetError> {
    // SAFEPYI:19 def deserialize(bytes)  (8-byte header length)
    // CPU: the prefix length.
    let prefix = u64::try_from(SAFETENSORS_PREFIX_BYTES)
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: a prefix past u64 fails.
        .map_err(|_| AssetError::Format)?;
    // SAFEPYI:176 safe_open(filename, …)  (the header length)
    // CPU: the prefix bytes.
    let head = read_exact_at(file, 0, prefix).await?;
    // SAFEPYI:19 def deserialize(bytes)
    // CPU: the header length, little-endian.
    let size = u64::from_le_bytes(
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: the eight bytes.
        head.as_slice().try_into().map_err(|_| AssetError::Format)?,
    );
    if size > MAX_HEADER_BYTES {
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: a header past the bound fails.
        return Err(AssetError::Format);
    }
    // SAFEPYI:176 safe_open(filename, …)  (the JSON header)
    // CPU: the header bytes.
    let header = read_exact_at(file, prefix, size).await?;
    // SAFEPYI:19 def deserialize(bytes)
    // CPU: a JSON cursor over the header.
    let mut cursor = Cursor::new(document(&header)?);
    let Inventory {
        tensors, payload, ..
    } = inventory;
    cursor
        // SAFEPYI:261 def keys(self)
        // CPU: each tensor name.
        .object(|cursor, tensor| {
            // SAFEPYI:271 def metadata(self)
            // CPU: the __metadata__ entry.
            if tensor.is(METADATA) {
                // SAFEPYI:271 def metadata(self)
                // CPU: passed over.
                return skip(cursor);
            }
            // SAFEPYI:191 def get_slice(self, name)
            // CPU: the tensor's descriptor.
            let (encoding, shape, begin, bytes) = descriptor(cursor)?;
            // SAFEPYI:123 def data_len(self) -> int
            // CPU: the payload total.
            *payload = payload.checked_add(bytes)?;
            // SAFEPYI:261 def keys(self)
            // CPU: the decoded name.
            let name = tensor.chars().collect::<String>();
            let entry = Entry {
                shard,
                encoding,
                shape,
                // SAFEPYI:130 def data_ptr(self) -> int
                // CPU: the payload's absolute offset.
                offset: prefix.checked_add(size)?.checked_add(begin)?,
                bytes,
            };
            // MODELING:4173 merged_state_dict[k] = file_pointer.get_slice(k)
            // CPU: each name once.
            tensors.insert(name, entry).is_none().then_some(())
        })
        // SAFEPYI:19 def deserialize(bytes)
        // CPU: a malformed header fails.
        .ok_or(AssetError::Format)
}

/// The bytes the host still offers new allocations (`MemAvailable`).
async fn host_resident_budget() -> Option<u64> {
    // MODELS:50 max_io_memory_mb=args.max_io_memory_mb
    // CPU: the path of /proc/meminfo.
    let path = PathBuf::try_from(MEMINFO_FILE).ok()?;
    // MODELS:50 max_io_memory_mb=args.max_io_memory_mb
    // CPU: the file opened read-only.
    let file = File::open(&path, FileOptions::default().read_only())
        .await
        // MODELS:50 max_io_memory_mb
        // CPU: an open failure reads no budget.
        .ok()?;
    // MODELS:50 max_io_memory_mb
    // CPU: room for the counters.
    // Procfs supplies live counters through reads while its stat size is
    // zero.
    let mut bytes = Vec::with_capacity(MEMINFO_BYTES);
    // MODELS:50 max_io_memory_mb
    // CPU: one read of the live counters.
    let read = pipe::pread(
        // MODELS:50 max_io_memory_mb
        // CPU: the file's descriptor.
        file.fd.as_raw_fd(),
        0,
        &mut bytes,
        // MODELS:50 max_io_memory_mb
        // CPU: the read length.
        u64::try_from(MEMINFO_BYTES).ok()?,
        false,
    )
    .await;
    // MODELS:50 max_io_memory_mb
    // CPU: the file closed.
    file.close().await.ok()?;
    // MODELS:50 max_io_memory_mb
    // CPU: a read failure reads no budget.
    read.ok()?;
    // MODELS:50 max_io_memory_mb
    // CPU: the counters as text.
    let text = core::str::from_utf8(&bytes).ok()?;
    // MODELS:50 max_io_memory_mb
    // CPU: the MemAvailable line.
    let available = text.lines().find_map(|line| {
        // MODELS:50 max_io_memory_mb
        // CPU: its value.
        let value = line.strip_prefix(MEMINFO_AVAILABLE)?;
        // MODELS:50 max_io_memory_mb
        // CPU: the kB count.
        value.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    // MODELS:50 max_io_memory_mb
    // CPU: the count in bytes.
    available.checked_mul(MEMINFO_UNIT)
}

/// One parsed JSON document of the checkpoint in `directory`.
async fn json(directory: &Path, name: &str) -> Option<Value> {
    // CONFIG:765 with open(json_file, encoding="utf-8") as reader:
    // CPU: the document opened.
    let file = open(directory, name).await.ok()?;
    // CONFIG:766 text = reader.read()
    // CPU: its bytes.
    let bytes = file.read().await;
    // CONFIG:765 with open(json_file, …) as reader:
    // CPU: the document closed.
    file.close().await.ok()?;
    // CONFIG:767 config_dict = json.loads(text)
    // CPU: the parsed value.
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
    // MODELING:4168-4173 merged_state_dict[k] = …get_slice(k)
    // CPU: every shard header read.
    let inventory = inspect(directory)
        .await
        // MODELING:4168-4173 merged_state_dict
        // CPU: a malformed checkpoint answers 503.
        .map_err(|_| Rejection::CheckpointRejected)?;
    // MODELS:41-56 return LLM(model, fxb=fxb, …)
    // CPU: the tensors, the tokenizer and the model bound.
    let placed = bind::<M, T>(&inventory, directory, template).await;
    // SAFEPYI:185 def __exit__
    // CPU: every shard closed.
    let closed = inventory.close().await;
    let placed = placed?;
    // SAFEPYI:185 def __exit__
    // CPU: a close failure answers 503.
    closed.map_err(|_| Rejection::CheckpointRejected)?;
    // MODELS:41 return LLM(model, …)
    // CPU: the placement.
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
    // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
    // CPU: the tokenizer (tokenizer.rs notes).
    let tokenizer = Tokenizer::load(directory)
        .await
        // FAST:115 TokenizerFast.from_file(fast_tokenizer_file)
        // CPU: a tokenizer failure answers 503.
        .map_err(|_| Rejection::CheckpointRejected)?;
    let required = inventory
        // MODELS:50 max_io_memory_mb=args.max_io_memory_mb
        // CPU: the payload size.
        .payload_bytes()
        // MODELS:50 max_io_memory_mb
        // CPU: plus the resident margin.
        .checked_add(RESIDENT_MARGIN)
        // MODELS:50 max_io_memory_mb
        // CPU: an overflow answers 503.
        .ok_or(Rejection::CheckpointRejected)?;
    // MODELS:50 max_io_memory_mb
    // CPU: the host budget.
    if host_resident_budget()
        .await
        // MODELS:50 max_io_memory_mb
        // CPU: short memory.
        .is_none_or(|budget| budget < required)
    {
        // APP:130 return Response(status_code=503)
        // CPU: 503 until memory frees.
        return Err(Rejection::CheckpointAbsent);
    }
    // UTILSINIT:264 CONFIG_NAME = "config.json"
    // CPU: config.json.
    let value = json(directory, CONFIG_FILE)
        .await
        // CONFIG:767 config_dict = json.loads(text)
        // CPU: a missing config answers 503.
        .ok_or(Rejection::CheckpointRejected)?;
    let config =
        // CONFIG:711 config = cls(**config_dict)
        // CPU: the model's config (config.rs notes).
        M::Config::parse(&value).ok_or(Rejection::CheckpointRejected)?;
    // UTILSINIT:270 GENERATION_CONFIG_NAME = "generation_config.json"
    // CPU: generation_config.json.
    let stops = json(directory, GENERATION_CONFIG_FILE)
        .await
        // GENCONFIG:53-57 eos_token_id = diff.get("eos_token_id")
        // CPU: its stop ids.
        .and_then(|generation| config::tokens(&generation, EOS_TOKEN_ID))
        // GENCONFIG:53-57 eos_token_id  (config.json)
        // CPU: config.json's stop ids otherwise.
        .or_else(|| config::tokens(&value, EOS_TOKEN_ID))
        // GENCONFIG:53-57 eos_token_id
        // CPU: no stop id answers 503.
        .ok_or(Rejection::CheckpointRejected)?;
    // MODELING:4168 merged_state_dict = {}
    // CPU: the empty tensor table.
    let mut placed = Tensors::new();
    // MODELING:4172 for k in file_pointer.keys():
    // CPU: each tensor.
    for (name, entry) in inventory.entries() {
        let Some(encoding) = entry.encoding else {
            continue;
        };
        let bytes = inventory
            // SAFEPYI:213 def get_tensor(self, name)
            // CPU: the payload read whole.
            .read(entry)
            .await
            // SAFEPYI:213 def get_tensor(self, name)
            // CPU: a read failure answers 503.
            .map_err(|_| Rejection::CheckpointRejected)?;
        // SAFEPYI:213 def get_tensor(self, name)
        // CPU: the payload resident for the process.
        // The resident payload lives as long as the published placement.
        let resident: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        // SAFEPYI:130 def data_ptr(self) -> int
        // CPU: its address.
        let address = u64::try_from(resident.as_ptr().addr())
            // SAFEPYI:130 def data_ptr(self) -> int
            // CPU: an address past u64 fails.
            .map_err(|_| Rejection::CheckpointRejected)?;
        // MODELING:4173 merged_state_dict[k] = …
        // CPU: the named view.
        placed.insert(
            // MODELING:4173 merged_state_dict[k]
            // CPU: the name owned.
            name.to_string(),
            // SAFE:455-456 def _getdtype(dtype_str: str)
            // CPU: a dense view of the bytes.
            Operand::dense(address, encoding, &entry.shape),
        );
    }
    // MODELING:4182 convert_and_load_state_dict_in_model(
    // CPU: the model bound (model.rs notes).
    let model = M::new(config, &placed).ok_or(Rejection::CheckpointRejected)?;
    // CHAT:146-147 self.output_refiner_cls = …("gpt_oss")
    // CPU: the template's grammar.
    let grammar = template.grammar(&tokenizer)?;
    // MODELS:41-56 return LLM(model, fxb=fxb, …)
    // CPU: the placement.
    Ok(Placement {
        model,
        tokenizer,
        stops,
        grammar,
    })
}
