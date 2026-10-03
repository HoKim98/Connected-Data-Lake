//! Safetensors catalog, tensor byte access, and basic tensor slices.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tensor {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub file: PathBuf,
    pub data_offset: u64,
    pub byte_len: u64,
}

impl Tensor {
    pub fn element_bytes(&self) -> Result<u64, String> { dtype_bytes(&self.dtype) }

    pub fn element_count(&self) -> Result<u64, String> {
        self.shape.iter().try_fold(1_u64, |count, &dimension|
            count.checked_mul(dimension).ok_or_else(||
                format!("tensor {} element count overflows", self.name)))
    }

    pub fn byte_range(&self, first_element: u64, element_count: u64)
        -> Result<(u64, u64), String> {
        let width = self.element_bytes()?;
        let last = first_element.checked_add(element_count)
            .ok_or_else(|| format!("tensor {} element range overflows", self.name))?;
        if last > self.element_count()? || element_count == 0 {
            return Err(format!("tensor {} element range leaves its shape", self.name));
        }
        let start = self.data_offset.checked_add(first_element.checked_mul(width)
            .ok_or("tensor byte displacement overflows")?)
            .ok_or("tensor absolute byte offset overflows")?;
        let bytes = element_count.checked_mul(width)
            .ok_or("tensor byte count overflows")?;
        Ok((start, bytes))
    }

    /// Stream source checkpoint bytes with bounded host memory.
    pub fn copy_elements(&self, first_element: u64, element_count: u64,
        output: &mut impl Write) -> Result<u64, String> {
        let (start, byte_len) = self.byte_range(first_element, element_count)?;
        let mut input = fs::File::open(&self.file)
            .map_err(|error| format!("{}: {error}", self.file.display()))?;
        input.seek(SeekFrom::Start(start))
            .map_err(|error| format!("{}: {error}", self.file.display()))?;
        let mut remaining = byte_len;
        let mut buffer = vec![0_u8; 1024 * 1024];
        while remaining > 0 {
            let amount = remaining.min(buffer.len() as u64) as usize;
            input.read_exact(&mut buffer[..amount])
                .map_err(|error| format!("{}: {error}", self.file.display()))?;
            output.write_all(&buffer[..amount]).map_err(|error| error.to_string())?;
            remaining -= amount as u64;
        }
        Ok(byte_len)
    }
}

#[derive(Clone, Debug)]
pub struct CheckpointCatalog {
    tensors: BTreeMap<String, Tensor>,
    files: Vec<PathBuf>,
}

impl CheckpointCatalog {
    /// A catalog of no tensors: the checkpoint of a lowering whose stages
    /// name no constant tensor.
    pub fn empty() -> Self { Self { tensors: BTreeMap::new(), files: Vec::new() } }

    pub fn discover(model: &Path) -> Result<Self, String> {
        let index = model.join("model.safetensors.index.json");
        let mut declared = BTreeMap::new();
        let mut files = BTreeSet::new();
        if index.is_file() {
            let value: Value = serde_json::from_slice(&fs::read(&index)
                .map_err(|error| format!("{}: {error}", index.display()))?)
                .map_err(|error| format!("{}: {error}", index.display()))?;
            let map = value.get("weight_map").and_then(Value::as_object)
                .ok_or_else(|| format!("{} has no weight_map", index.display()))?;
            for (name, relative) in map {
                let relative = relative.as_str()
                    .ok_or_else(|| format!("checkpoint path for {name} has no string"))?;
                let relative = Path::new(relative);
                if relative.components().any(|part| !matches!(part, Component::Normal(_)))
                    || relative.extension().is_none_or(|ext| ext != "safetensors") {
                    return Err(format!("checkpoint path for {name} leaves the model"));
                }
                let file = model.join(relative);
                if !file.is_file() {
                    return Err(format!("checkpoint shard {} is absent", file.display()));
                }
                files.insert(file.clone());
                declared.insert(name.clone(), file);
            }
        } else {
            collect_files(model, &mut files, 0)?;
        }
        if files.is_empty() {
            return Err(format!("model {} has no safetensors checkpoint", model.display()));
        }
        let mut tensors = BTreeMap::new();
        for file in &files { read_header(file, &mut tensors)?; }
        if !declared.is_empty() {
            if declared.len() != tensors.len() {
                return Err(String::from("checkpoint index omits tensor headers"));
            }
            for (name, file) in declared {
                if tensors.get(&name).is_none_or(|tensor| tensor.file != file) {
                    return Err(format!("checkpoint index disagrees with tensor {name}"));
                }
            }
        }
        Ok(Self { tensors, files: files.into_iter().collect() })
    }

    pub fn get(&self, name: &str) -> Option<&Tensor> { self.tensors.get(name) }
    pub fn len(&self) -> usize { self.tensors.len() }
    pub fn is_empty(&self) -> bool { self.tensors.is_empty() }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Tensor)> {
        self.tensors.iter().map(|(name, tensor)| (name.as_str(), tensor))
    }
    pub fn files(&self) -> &[PathBuf] { &self.files }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TensorSlice {
    pub name: String,
    pub first_element: u64,
    pub element_count: u64,
    pub dtype: String,
    pub shape: Vec<u64>,
}

fn collect_files(directory: &Path, files: &mut BTreeSet<PathBuf>,
    depth: usize) -> Result<(), String> {
    if depth > 6 { return Err(String::from("checkpoint directory nesting exceeds six")); }
    for item in fs::read_dir(directory)
        .map_err(|error| format!("{}: {error}", directory.display()))? {
        let item = item.map_err(|error| error.to_string())?;
        let path = item.path();
        let kind = fs::metadata(&path).map_err(|error| error.to_string())?.file_type();
        if kind.is_dir() { collect_files(&path, files, depth + 1)?; }
        else if kind.is_file() && path.extension().is_some_and(|ext| ext == "safetensors") {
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
        other => Err(format!("checkpoint dtype {other} has no byte width")),
    }
}

fn read_header(file: &Path, tensors: &mut BTreeMap<String, Tensor>)
    -> Result<(), String> {
    let mut input = fs::File::open(file)
        .map_err(|error| format!("{}: {error}", file.display()))?;
    let file_bytes = input.metadata().map_err(|error| error.to_string())?.len();
    let mut header_size = [0_u8; 8];
    input.read_exact(&mut header_size).map_err(|error| error.to_string())?;
    let header_size = u64::from_le_bytes(header_size);
    let data_start = 8_u64.checked_add(header_size)
        .ok_or("checkpoint header extent overflows")?;
    if data_start > file_bytes || header_size > 128 * 1024 * 1024 {
        return Err(format!("{} has an invalid header extent", file.display()));
    }
    let mut header = vec![0; usize::try_from(header_size)
        .map_err(|_| "checkpoint header exceeds host address width")?];
    input.read_exact(&mut header).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_slice(&header)
        .map_err(|error| format!("{}: {error}", file.display()))?;
    let members = value.as_object().ok_or("checkpoint header lacks tensor map")?;
    for (name, row) in members {
        if name == "__metadata__" { continue; }
        let dtype = row.get("dtype").and_then(Value::as_str)
            .ok_or_else(|| format!("tensor {name} lacks dtype"))?;
        let shape = row.get("shape").and_then(Value::as_array)
            .ok_or_else(|| format!("tensor {name} lacks shape"))?
            .iter().map(|dimension| dimension.as_u64()
                .ok_or_else(|| format!("tensor {name} has an invalid dimension")))
            .collect::<Result<Vec<_>, _>>()?;
        let offsets = row.get("data_offsets").and_then(Value::as_array)
            .filter(|offsets| offsets.len() == 2)
            .ok_or_else(|| format!("tensor {name} lacks two byte offsets"))?;
        let start = offsets[0].as_u64()
            .ok_or_else(|| format!("tensor {name} start is invalid"))?;
        let end = offsets[1].as_u64()
            .ok_or_else(|| format!("tensor {name} end is invalid"))?;
        let element_bytes = dtype_bytes(dtype)?;
        let elements = shape.iter().try_fold(1_u64, |count, &dimension|
            count.checked_mul(dimension).ok_or("tensor shape overflows"))?;
        let bytes = elements.checked_mul(element_bytes)
            .ok_or("tensor byte extent overflows")?;
        if end < start || end - start != bytes
            || data_start.checked_add(end).is_none_or(|last| last > file_bytes) {
            return Err(format!("tensor {name} has an invalid physical byte extent"));
        }
        let tensor = Tensor { name:name.clone(), dtype:dtype.into(), shape,
            file:file.to_owned(), data_offset:data_start + start, byte_len:bytes };
        if tensors.insert(name.clone(), tensor).is_some() {
            return Err(format!("tensor {name} appears in multiple checkpoint shards"));
        }
    }
    Ok(())
}
