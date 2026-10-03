//! Checked access to the published GPT-OSS-120B safetensors shards.
//!
//! This module checks every tensor named by the published index against
//! every shard header without copying any shard payload. It then reads one
//! whole named tensor at a time, with one positioned read per tensor, through
//! the guest file builtins.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, marker::PhantomData};

use serde::{
    Deserialize,
    de::{Error as _, MapAccess, Visitor},
};
use wasm_direct_core::{
    error::Error,
    fs::{File, FileOptions},
    path::Path,
};

use crate::config;

const SHARDS: usize = 15;
const TENSORS: usize = config::LAYERS * 19 + 3;
const MAX_INDEX_BYTES: u64 = 1 << 20;
const MAX_HEADER_BYTES: u64 = 1 << 20;
const INDEX_FILE: &str = "model.safetensors.index.json";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dtype {
    Bf16,
    U8,
}

impl Dtype {
    const fn name(self) -> &'static str {
        match self {
            Self::Bf16 => "BF16",
            Self::U8 => "U8",
        }
    }

    const fn bytes(self) -> u64 {
        match self {
            Self::Bf16 => 2,
            Self::U8 => 1,
        }
    }
}

#[derive(Copy, Clone)]
struct Spec {
    dtype: Dtype,
    shape: [u64; 4],
    rank: usize,
}

const fn bf16_1(a: u64) -> Spec {
    Spec {
        dtype: Dtype::Bf16,
        shape: [a, 0, 0, 0],
        rank: 1,
    }
}

const fn bf16_2(a: u64, b: u64) -> Spec {
    Spec {
        dtype: Dtype::Bf16,
        shape: [a, b, 0, 0],
        rank: 2,
    }
}

const fn u8_3(a: u64, b: u64, c: u64) -> Spec {
    Spec {
        dtype: Dtype::U8,
        shape: [a, b, c, 0],
        rank: 3,
    }
}

const fn u8_4(a: u64, b: u64, c: u64, d: u64) -> Spec {
    Spec {
        dtype: Dtype::U8,
        shape: [a, b, c, d],
        rank: 4,
    }
}

const GLOBAL: [(&str, Spec); 3] = [
    ("model.embed_tokens.weight", bf16_2(201_088, 2_880)),
    ("model.norm.weight", bf16_1(2_880)),
    ("lm_head.weight", bf16_2(201_088, 2_880)),
];

const LAYER: [(&str, Spec); 19] = [
    ("mlp.experts.gate_up_proj_blocks", u8_4(128, 5_760, 90, 16)),
    ("mlp.experts.gate_up_proj_scales", u8_3(128, 5_760, 90)),
    ("mlp.experts.down_proj_bias", bf16_2(128, 2_880)),
    ("mlp.experts.down_proj_blocks", u8_4(128, 2_880, 90, 16)),
    ("mlp.experts.down_proj_scales", u8_3(128, 2_880, 90)),
    ("post_attention_layernorm.weight", bf16_1(2_880)),
    ("input_layernorm.weight", bf16_1(2_880)),
    ("self_attn.o_proj.bias", bf16_1(2_880)),
    ("self_attn.o_proj.weight", bf16_2(2_880, 4_096)),
    ("self_attn.q_proj.bias", bf16_1(4_096)),
    ("self_attn.k_proj.bias", bf16_1(512)),
    ("self_attn.v_proj.bias", bf16_1(512)),
    ("self_attn.q_proj.weight", bf16_2(4_096, 2_880)),
    ("self_attn.k_proj.weight", bf16_2(512, 2_880)),
    ("self_attn.v_proj.weight", bf16_2(512, 2_880)),
    ("self_attn.sinks", bf16_1(64)),
    ("mlp.router.bias", bf16_1(128)),
    ("mlp.router.weight", bf16_2(128, 2_880)),
    ("mlp.experts.gate_up_proj_bias", bf16_2(128, 5_760)),
];

const _: () = {
    assert!(config::LAYERS == 36);
    assert!(config::WIDTH == 2_880);
    assert!(config::VOCAB == 201_088);
    assert!(config::EXPERTS == 128);
    assert!(config::EXPERT_HIDDEN == 2_880);
    assert!(TENSORS == 687);
};

#[derive(Debug)]
pub enum AssetError {
    Io(Error),
    Capacity,
    Index,
    Header,
    Tensor,
    ShortRead,
}

impl From<Error> for AssetError {
    fn from(value: Error) -> Self {
        Self::Io(value)
    }
}

/// A descriptor checked against the index, shard header and model shape.
#[derive(Clone, Debug)]
pub struct Tensor {
    pub dtype: Dtype,
    pub shape: [u64; 4],
    pub rank: usize,
    pub shard: usize,
    pub start: u64,
    pub end: u64,
}

struct Shard {
    header: Vec<u8>,
    payload_start: u64,
    file_size: u64,
}

/// The checked source of the model's 687 published tensors.
pub struct Inventory {
    tensors: BTreeMap<String, Tensor>,
    shards: Vec<Shard>,
    files: Vec<File>,
    payload_bytes: u64,
}

impl Inventory {
    /// Releases checkpoint descriptors through the caller's async task.
    pub async fn close(mut self) -> Result<(), AssetError> {
        while let Some(file) = self.files.pop() {
            file.close().await?;
        }
        Ok(())
    }

    pub const fn payload_bytes(&self) -> u64 {
        self.payload_bytes
    }

    pub fn tensor(&self, name: &str) -> Option<&Tensor> {
        self.tensors.get(name)
    }

    pub fn len(&self) -> usize {
        self.tensors.len()
    }

    /// The published tensor names, in ascending order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.tensors.keys().map(String::as_str)
    }

    /// Reads one byte range of a tensor after checking its shard header and
    /// file size against the checked inventory.
    pub async fn read_tensor_range(
        &self,
        name: &str,
        start: u64,
        count: u64,
    ) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        let tensor_bytes = tensor.end - tensor.start;
        if start.checked_add(count).is_none_or(|end| end > tensor_bytes) {
            return Err(AssetError::Capacity);
        }
        let shard = self.shards.get(tensor.shard).ok_or(AssetError::Index)?;
        let file = self.files.get(tensor.shard).ok_or(AssetError::Index)?;
        if file.metadata.size != shard.file_size {
            return Err(AssetError::Header);
        }
        let prefix = read_exact_at(file, 0, 8).await?;
        if u64::from_le_bytes(
            prefix.try_into().map_err(|_| AssetError::Header)?,
        ) != u64::try_from(shard.header.len())
            .map_err(|_| AssetError::Capacity)?
        {
            return Err(AssetError::Header);
        }
        let header = read_exact_at(
            file,
            8,
            u64::try_from(shard.header.len())
                .map_err(|_| AssetError::Capacity)?,
        )
        .await?;
        if header != shard.header {
            return Err(AssetError::Header);
        }
        let offset = shard
            .payload_start
            .checked_add(tensor.start)
            .and_then(|offset| offset.checked_add(start))
            .ok_or(AssetError::Capacity)?;
        read_exact_at(file, offset, count).await
    }

    /// Reads one complete tensor.
    pub async fn read_tensor(&self, name: &str) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        self.read_tensor_range(name, 0, tensor.end - tensor.start)
            .await
    }
}


/// Reads the index and each bounded shard header, checking exact names,
/// dtypes, shapes, byte ranges, full payload coverage and total size.
pub async fn inspect(directory: &Path) -> Result<Inventory, AssetError> {
    let directory = directory.to_path_buf();
    let index_path = directory.join(INDEX_FILE);
    let index_file =
        File::open(&index_path, FileOptions::default().read_only()).await?;
    let index_bytes = async {
        if index_file.metadata.size > MAX_INDEX_BYTES {
            return Err(AssetError::Index);
        }
        read_exact_at(&index_file, 0, index_file.metadata.size).await
    }
    .await;
    index_file.close().await?;
    let (mut expected, total_size) = parse_index(&index_bytes?)?;

    let mut shards = Vec::new();
    shards
        .try_reserve_exact(SHARDS)
        .map_err(|_| AssetError::Capacity)?;
    let mut files = Vec::new();
    files
        .try_reserve_exact(SHARDS)
        .map_err(|_| AssetError::Capacity)?;
    let mut payload_bytes = 0_u64;
    for shard_index in 0..SHARDS {
        let filename = shard_name(shard_index);
        let path = directory.join(filename.as_str());
        let file =
            File::open(&path, FileOptions::default().read_only()).await?;
        let result = async {
            let prefix = read_exact_at(&file, 0, 8).await?;
            let header_size = u64::from_le_bytes(
                prefix.try_into().map_err(|_| AssetError::Header)?,
            );
            if header_size == 0 || header_size > MAX_HEADER_BYTES {
                return Err(AssetError::Header);
            }
            let payload_start =
                8_u64.checked_add(header_size).ok_or(AssetError::Header)?;
            if payload_start > file.metadata.size {
                return Err(AssetError::Header);
            }
            let header = read_exact_at(&file, 8, header_size).await?;
            check_shard(
                shard_index,
                header,
                payload_start,
                file.metadata.size,
                &mut expected,
            )
        }
        .await;
        let (shard, bytes) = match result {
            Ok(checked) => checked,
            Err(error) => {
                file.close().await?;
                return Err(error);
            }
        };
        payload_bytes = payload_bytes
            .checked_add(bytes)
            .ok_or(AssetError::Capacity)?;
        shards.push(shard);
        files.push(file);
    }
    if payload_bytes != total_size {
        return Err(AssetError::Index);
    }
    let mut tensors = BTreeMap::new();
    for (name, pending) in expected {
        tensors.insert(name, pending.tensor.ok_or(AssetError::Index)?);
    }
    Ok(Inventory {
        tensors,
        shards,
        files,
        payload_bytes,
    })
}

struct Pending {
    spec: Spec,
    shard: Option<usize>,
    tensor: Option<Tensor>,
}

fn expected_tensors() -> BTreeMap<String, Pending> {
    let mut expected = BTreeMap::new();
    for (name, spec) in GLOBAL {
        expected.insert(
            name.to_string(),
            Pending {
                spec,
                shard: None,
                tensor: None,
            },
        );
    }
    for layer in 0..config::LAYERS {
        for (suffix, spec) in LAYER {
            expected.insert(
                format!("model.layers.{layer}.{suffix}"),
                Pending {
                    spec,
                    shard: None,
                    tensor: None,
                },
            );
        }
    }
    expected
}

fn parse_index(
    index_bytes: &[u8],
) -> Result<(BTreeMap<String, Pending>, u64), AssetError> {
    let index: IndexFile =
        serde_json::from_slice(index_bytes).map_err(|_| AssetError::Index)?;
    if index.weight_map.0.len() != TENSORS {
        return Err(AssetError::Index);
    }
    let mut expected = expected_tensors();
    for (name, filename) in index.weight_map.0 {
        let pending = expected.get_mut(&name).ok_or(AssetError::Index)?;
        pending.shard =
            Some(parse_shard_name(&filename).ok_or(AssetError::Index)?);
    }
    if expected.values().any(|value| value.shard.is_none()) {
        return Err(AssetError::Index);
    }
    Ok((expected, index.metadata.total_size))
}

fn check_shard(
    shard_index: usize,
    header: Vec<u8>,
    payload_start: u64,
    file_size: u64,
    expected: &mut BTreeMap<String, Pending>,
) -> Result<(Shard, u64), AssetError> {
    let descriptors: UniqueMap<HeaderValue> =
        serde_json::from_slice(&header).map_err(|_| AssetError::Header)?;
    let mut ranges = Vec::new();
    for (name, value) in descriptors.0 {
        if name == "__metadata__" {
            let HeaderValue::Metadata(metadata) = value else {
                return Err(AssetError::Header);
            };
            let _ = metadata.0.len();
            continue;
        }
        let HeaderValue::Tensor(value) = value else {
            return Err(AssetError::Header);
        };
        let pending = expected.get_mut(&name).ok_or(AssetError::Index)?;
        if pending.shard != Some(shard_index) || pending.tensor.is_some() {
            return Err(AssetError::Index);
        }
        let spec = pending.spec;
        if value.dtype != spec.dtype.name()
            || value.shape.as_slice() != &spec.shape[..spec.rank]
        {
            return Err(AssetError::Tensor);
        }
        let count = spec.shape[..spec.rank]
            .iter()
            .try_fold(1_u64, |n, &axis| n.checked_mul(axis))
            .ok_or(AssetError::Tensor)?;
        let byte_count = count
            .checked_mul(spec.dtype.bytes())
            .ok_or(AssetError::Tensor)?;
        let [start, end] = value.data_offsets;
        if end.checked_sub(start) != Some(byte_count) {
            return Err(AssetError::Tensor);
        }
        ranges.push((start, end));
        pending.tensor = Some(Tensor {
            dtype: spec.dtype,
            shape: spec.shape,
            rank: spec.rank,
            shard: shard_index,
            start,
            end,
        });
    }
    if ranges.is_empty() {
        return Err(AssetError::Header);
    }
    ranges.sort_unstable();
    let mut covered = 0_u64;
    for (start, end) in ranges {
        if start != covered {
            return Err(AssetError::Header);
        }
        covered = end;
    }
    if payload_start.checked_add(covered) != Some(file_size) {
        return Err(AssetError::Header);
    }
    Ok((
        Shard {
            header,
            payload_start,
            file_size,
        },
        covered,
    ))
}

fn shard_name(index: usize) -> String {
    format!("model-{index:05}-of-00014.safetensors")
}

fn parse_shard_name(value: &str) -> Option<usize> {
    (0..SHARDS).find(|&index| value == shard_name(index))
}

async fn read_exact_at(
    file: &File,
    offset: u64,
    count: u64,
) -> Result<Vec<u8>, AssetError> {
    let capacity = usize::try_from(count).map_err(|_| AssetError::Capacity)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| AssetError::Capacity)?;
    let mut read_total = 0_u64;
    while read_total < count {
        let at = offset.checked_add(read_total).ok_or(AssetError::Capacity)?;
        let at = i64::try_from(at).map_err(|_| AssetError::Capacity)?;
        let read = file.read_buf(&mut bytes, at, count - read_total).await?;
        if read == 0 {
            return Err(AssetError::ShortRead);
        }
        read_total =
            read_total.checked_add(read).ok_or(AssetError::Capacity)?;
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexMetadata {
    total_size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexFile {
    metadata: IndexMetadata,
    weight_map: UniqueMap<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TensorHeader {
    dtype: String,
    shape: Vec<u64>,
    data_offsets: [u64; 2],
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HeaderValue {
    Tensor(TensorHeader),
    Metadata(UniqueMap<String>),
}

struct UniqueMap<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for UniqueMap<T> {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        struct UniqueVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for UniqueVisitor<T> {
            type Value = UniqueMap<T>;

            fn expecting(
                &self,
                formatter: &mut fmt::Formatter<'_>,
            ) -> fmt::Result {
                formatter.write_str("an object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, T>()? {
                    if values.contains_key(&key) {
                        return Err(A::Error::custom("duplicate key"));
                    }
                    values.insert(key, value);
                }
                Ok(UniqueMap(values))
            }
        }
        deserializer.deserialize_map(UniqueVisitor(PhantomData))
    }
}
