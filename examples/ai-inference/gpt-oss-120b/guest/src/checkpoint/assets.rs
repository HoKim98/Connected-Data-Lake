//! Access to the published safetensors shards of a checkpoint directory.
//!
//! [`inspect`] reads `model.safetensors.index.json` (or the single
//! `model.safetensors`) and every shard header, and records each tensor's
//! shard, data type, shape and byte range from the headers alone.
//! [`Inventory::read_tensor`] then reads one whole tensor with positioned
//! reads through the guest file builtins.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::Value;
use wasm_direct_core::{
    error::Error,
    fs::{File, FileOptions},
    path::Path,
};

const INDEX_FILE: &str = "model.safetensors.index.json";
const SINGLE_FILE: &str = "model.safetensors";
const MAX_INDEX_BYTES: u64 = 1 << 24;
const MAX_HEADER_BYTES: u64 = 1 << 24;

/// Why the checkpoint directory rejected an inventory.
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
pub struct Tensor {
    /// The shard that holds it.
    pub shard: usize,
    /// The safetensors data type name.
    pub dtype: String,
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
    tensors: BTreeMap<String, Tensor>,
    payload: u64,
}

impl Inventory {
    /// Closes every shard file.
    pub async fn close(mut self) -> Result<(), AssetError> {
        for file in self.files.drain(..) {
            file.close().await?;
        }
        Ok(())
    }

    /// The bytes of every tensor payload together.
    pub const fn payload_bytes(&self) -> u64 {
        self.payload
    }

    /// One tensor by name.
    pub fn tensor(&self, name: &str) -> Option<&Tensor> {
        self.tensors.get(name)
    }

    /// Every tensor name, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.tensors.keys().map(String::as_str)
    }

    /// The whole payload of one tensor.
    pub async fn read_tensor(&self, name: &str) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensors.get(name).ok_or(AssetError::Format)?;
        let file = self.files.get(tensor.shard).ok_or(AssetError::Format)?;
        read_exact_at(file, tensor.offset, tensor.bytes).await
    }
}

/// Reads `bytes` bytes at `offset` of `file`.
async fn read_exact_at(
    file: &File,
    offset: u64,
    bytes: u64,
) -> Result<Vec<u8>, AssetError> {
    let length = usize::try_from(bytes).map_err(|_| AssetError::Format)?;
    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        let (at, left) =
            (offset + out.len() as u64, (length - out.len()) as u64);
        let read = file.read_buf(&mut out, at as i64, left).await?;
        if read == 0 {
            return Err(AssetError::Io);
        }
    }
    Ok(out)
}

async fn open(directory: &Path, name: &str) -> Result<File, AssetError> {
    let path = directory.to_path_buf().join(name);
    Ok(File::open(&path, FileOptions::default().read_only()).await?)
}

/// Reads the index and every shard header of the checkpoint in `directory`.
pub async fn inspect(directory: &Path) -> Result<Inventory, AssetError> {
    let shards: Vec<String> = match open(directory, INDEX_FILE).await {
        Ok(index) => {
            let size = index.metadata.size;
            let bytes = if size <= MAX_INDEX_BYTES {
                read_exact_at(&index, 0, size).await
            } else {
                Err(AssetError::Format)
            };
            index.close().await?;
            let value: Value = serde_json::from_slice(&bytes?)
                .map_err(|_| AssetError::Format)?;
            let map = value
                .get("weight_map")
                .and_then(Value::as_object)
                .ok_or(AssetError::Format)?;
            let mut names: Vec<String> = map
                .values()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
            names.sort();
            names.dedup();
            names
        }
        Err(_) => alloc::vec![SINGLE_FILE.to_string()],
    };
    let mut files = Vec::with_capacity(shards.len());
    let mut tensors = BTreeMap::new();
    let mut payload = 0_u64;
    for (shard, name) in shards.iter().enumerate() {
        let file = open(directory, name).await?;
        let head = read_exact_at(&file, 0, 8).await?;
        let size = u64::from_le_bytes(
            head.as_slice().try_into().map_err(|_| AssetError::Format)?,
        );
        if size > MAX_HEADER_BYTES {
            return Err(AssetError::Format);
        }
        let header: Value =
            serde_json::from_slice(&read_exact_at(&file, 8, size).await?)
                .map_err(|_| AssetError::Format)?;
        for (tensor, entry) in header.as_object().ok_or(AssetError::Format)? {
            if tensor == "__metadata__" {
                continue;
            }
            let dtype = entry
                .get("dtype")
                .and_then(Value::as_str)
                .ok_or(AssetError::Format)?
                .to_string();
            let shape = entry
                .get("shape")
                .and_then(Value::as_array)
                .ok_or(AssetError::Format)?
                .iter()
                .map(|size| size.as_u64().map(|size| size as usize))
                .collect::<Option<Vec<_>>>()
                .ok_or(AssetError::Format)?;
            let offsets = entry
                .get("data_offsets")
                .and_then(Value::as_array)
                .ok_or(AssetError::Format)?;
            let begin = offsets
                .first()
                .and_then(Value::as_u64)
                .ok_or(AssetError::Format)?;
            let end = offsets
                .get(1)
                .and_then(Value::as_u64)
                .ok_or(AssetError::Format)?;
            payload += end - begin;
            tensors.insert(
                tensor.clone(),
                Tensor {
                    shard,
                    dtype,
                    shape,
                    offset: 8 + size + begin,
                    bytes: end - begin,
                },
            );
        }
        files.push(file);
    }
    if tensors.is_empty() {
        return Err(AssetError::Format);
    }
    Ok(Inventory {
        files,
        tensors,
        payload,
    })
}
