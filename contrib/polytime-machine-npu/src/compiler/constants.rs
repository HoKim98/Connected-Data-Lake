//! Named constants of one checkpoint directory of a wasm-direct-fs root:
//! each tensor's element type, shape and [`Origin`] (the object key of its
//! file and the byte offset of its data), read from the safetensors headers
//! through a [`Store`]. Tensor bytes stream from their origins.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::Arc,
};

use serde_json::Value;

use crate::compiler::store::{Origin, Store};
use crate::consts::compiler::constants::PART;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tensor {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    /// The first data byte in its file.
    pub origin: Origin,
    pub byte_len: u64,
}

impl Tensor {
    pub fn element_bytes(&self) -> Result<u64, String> {
        dtype_bytes(&self.dtype)
    }

    pub fn element_count(&self) -> Result<u64, String> {
        self.shape.iter().try_fold(1_u64, |count, &dimension| {
            count.checked_mul(dimension).ok_or_else(|| {
                format!("tensor {} element count overflows", self.name)
            })
        })
    }

    /// The origin and byte count of `element_count` elements from
    /// `first_element`.
    pub(crate) fn byte_range(
        &self,
        first_element: u64,
        element_count: u64,
    ) -> Result<(Origin, u64), String> {
        let width = self.element_bytes()?;
        let last =
            first_element.checked_add(element_count).ok_or_else(|| {
                format!("tensor {} element range overflows", self.name)
            })?;
        if last > self.element_count()? || element_count == 0 {
            return Err(format!(
                "tensor {} element range leaves its shape",
                self.name
            ));
        }
        let start = self
            .origin
            .offset()
            .checked_add(
                first_element
                    .checked_mul(width)
                    .ok_or("tensor byte displacement overflows")?,
            )
            .ok_or("tensor absolute byte offset overflows")?;
        let bytes = element_count
            .checked_mul(width)
            .ok_or("tensor byte count overflows")?;
        Ok((self.origin.at(start), bytes))
    }

    /// Streams the bytes of `element_count` elements from `first_element`
    /// to `output`, one part at a time.
    pub fn copy_elements(
        &self,
        store: &dyn Store,
        first_element: u64,
        element_count: u64,
        output: &mut impl Write,
    ) -> Result<u64, String> {
        let (origin, byte_len) =
            self.byte_range(first_element, element_count)?;
        let mut done = 0;
        while done < byte_len {
            let amount = PART.min(byte_len - done);
            let bytes = store
                .read_origin(&origin.at(origin.offset() + done), amount)?;
            if bytes.len() as u64 != amount {
                return Err(format!(
                    "tensor {} ends inside its file",
                    self.name
                ));
            }
            output
                .write_all(&bytes)
                .map_err(|error| error.to_string())?;
            done += amount;
        }
        Ok(byte_len)
    }
}

/// The tensors of one checkpoint directory, by name.
#[derive(Clone)]
pub struct Constants {
    tensors: BTreeMap<String, Tensor>,
    files: Vec<String>,
    store: Arc<dyn Store>,
}

impl std::fmt::Debug for Constants {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Constants")
            .field("tensors", &self.tensors.len())
            .field("files", &self.files)
            .finish()
    }
}

impl Constants {
    /// An empty table: the constants of a lowering whose stages name zero
    /// tensors.
    pub fn empty(store: Arc<dyn Store>) -> Self {
        Self {
            tensors: BTreeMap::new(),
            files: Vec::new(),
            store,
        }
    }

    /// The tensors of the safetensors files of the fs directory `model`: the
    /// files `model.safetensors.index.json` names, else every
    /// `.safetensors` file below it.
    pub fn discover(
        store: Arc<dyn Store>,
        model: &str,
    ) -> Result<Self, String> {
        let index = format!("{model}/model.safetensors.index.json");
        let mut declared = BTreeMap::new();
        let mut files = BTreeSet::new();
        if let Ok(bytes) = store.read(&index) {
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|error| format!("{index}: {error}"))?;
            let map = value
                .get("weight_map")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{index} lacks weight_map"))?;
            for (name, relative) in map {
                let relative = relative.as_str().ok_or_else(|| {
                    format!("checkpoint file for {name} needs a string")
                })?;
                if relative
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
                    || !relative.ends_with(".safetensors")
                {
                    return Err(format!(
                        "checkpoint file for {name} leaves the model"
                    ));
                }
                let file = format!("{model}/{relative}");
                files.insert(file.clone());
                declared.insert(name.clone(), file);
            }
        } else {
            collect_files(store.as_ref(), model, &mut files, 0)?;
        }
        if files.is_empty() {
            return Err(format!("model {model} holds zero safetensors files"));
        }
        let mut tensors = BTreeMap::new();
        let mut origins = BTreeMap::new();
        for file in &files {
            let origin = store.origin(file)?;
            read_header(store.as_ref(), file, &origin, &mut tensors)?;
            origins.insert(file.clone(), origin);
        }
        if !declared.is_empty() {
            if declared.len() != tensors.len() {
                return Err(String::from(
                    "checkpoint index omits tensor headers",
                ));
            }
            for (name, file) in declared {
                let key = origins.get(&file).and_then(Origin::key);
                if tensors
                    .get(&name)
                    .is_none_or(|tensor: &Tensor| tensor.origin.key() != key)
                {
                    return Err(format!(
                        "checkpoint index disagrees with tensor {name}"
                    ));
                }
            }
        }
        Ok(Self {
            tensors,
            files: files.into_iter().collect(),
            store,
        })
    }

    pub fn get(&self, name: &str) -> Option<&Tensor> {
        self.tensors.get(name)
    }

    pub fn len(&self) -> usize {
        self.tensors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tensors.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Tensor)> {
        self.tensors
            .iter()
            .map(|(name, tensor)| (name.as_str(), tensor))
    }

    /// The fs names of the checkpoint files.
    pub fn files(&self) -> &[String] {
        &self.files
    }

    /// The store the tensor bytes come from.
    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TensorSlice {
    pub name: String,
    pub first_element: u64,
    pub element_count: u64,
    pub dtype: String,
    pub shape: Vec<u64>,
}

fn collect_files(
    store: &dyn Store,
    directory: &str,
    files: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > 6 {
        return Err(String::from("checkpoint directory nesting exceeds six"));
    }
    for (name, is_directory) in store.entries(directory)? {
        let path = format!("{directory}/{name}");
        if is_directory {
            collect_files(store, &path, files, depth + 1)?;
        } else if name.ends_with(".safetensors") {
            files.insert(path);
        }
    }
    Ok(())
}

fn dtype_bytes(dtype: &str) -> Result<u64, String> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => Ok(1),
        "U16" | "I16" | "F16" | "BF16" => Ok(2),
        "U32" | "I32" | "F32" => Ok(4),
        "U64" | "I64" | "F64" => Ok(8),
        other => Err(format!("checkpoint dtype {other} lacks a byte width")),
    }
}

fn read_header(
    store: &dyn Store,
    file: &str,
    origin: &Origin,
    tensors: &mut BTreeMap<String, Tensor>,
) -> Result<(), String> {
    let file_bytes = store.stat(file)?.1;
    let header_size = store.read_range(file, 0, 8)?;
    let header_size = u64::from_le_bytes(
        header_size
            .get(..8)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("{file} ends inside its header size"))?,
    );
    let data_start = 8_u64
        .checked_add(header_size)
        .ok_or("checkpoint header extent overflows")?;
    if data_start > file_bytes || header_size > 128 * 1024 * 1024 {
        return Err(format!("{file} has an invalid header extent"));
    }
    let header = store.read_range(file, 8, header_size)?;
    let value: Value = serde_json::from_slice(&header)
        .map_err(|error| format!("{file}: {error}"))?;
    let members = value
        .as_object()
        .ok_or("checkpoint header lacks tensor map")?;
    for (name, row) in members {
        if name == "__metadata__" {
            continue;
        }
        let dtype = row
            .get("dtype")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("tensor {name} lacks dtype"))?;
        let shape = row
            .get("shape")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("tensor {name} lacks shape"))?
            .iter()
            .map(|dimension| {
                dimension.as_u64().ok_or_else(|| {
                    format!("tensor {name} has an invalid dimension")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let offsets = row
            .get("data_offsets")
            .and_then(Value::as_array)
            .filter(|offsets| offsets.len() == 2)
            .ok_or_else(|| format!("tensor {name} lacks two byte offsets"))?;
        let start = offsets[0]
            .as_u64()
            .ok_or_else(|| format!("tensor {name} start is invalid"))?;
        let end = offsets[1]
            .as_u64()
            .ok_or_else(|| format!("tensor {name} end is invalid"))?;
        let element_bytes = dtype_bytes(dtype)?;
        let elements = shape.iter().try_fold(1_u64, |count, &dimension| {
            count.checked_mul(dimension).ok_or("tensor shape overflows")
        })?;
        let bytes = elements
            .checked_mul(element_bytes)
            .ok_or("tensor byte extent overflows")?;
        if end < start
            || end - start != bytes
            || data_start
                .checked_add(end)
                .is_none_or(|last| last > file_bytes)
        {
            return Err(format!(
                "tensor {name} has an invalid physical byte extent"
            ));
        }
        let tensor = Tensor {
            name: name.clone(),
            dtype: dtype.into(),
            shape,
            origin: origin.at(data_start + start),
            byte_len: bytes,
        };
        if tensors.insert(name.clone(), tensor).is_some() {
            return Err(format!(
                "tensor {name} appears in multiple checkpoint shards"
            ));
        }
    }
    Ok(())
}
