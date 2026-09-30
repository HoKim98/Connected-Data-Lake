//! Checked, bounded access to the published GPT-OSS-120B safetensors shards.
//!
//! This module validates every tensor named by the published index against
//! every shard header without copying any shard payload. It then reads one
//! named tensor at a time through the guest file builtins. The returned bytes
//! are an input to model binding; constructing the decoder's borrowed model
//! and installing it with checkpoint::hold is a separate operation.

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
    math::quantized::Mxfp4Planes,
    math::weights::{BFloat16, Weights},
    path::Path,
};

use crate::{config, contraction::InterleavedMxfp4, decoder::Expert};

const SHARDS: usize = 15;
const TENSORS: usize = config::LAYERS * 19 + 3;
const MAX_INDEX_BYTES: u64 = 1 << 20;
const MAX_HEADER_BYTES: u64 = 1 << 20;
const MAX_READ_BYTES: u64 = 1 << 24;
const MAX_ASSEMBLED_BYTES: u64 = 1 << 25;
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

/// The validated source of the model's 687 published tensors.
pub struct Inventory {
    tensors: BTreeMap<String, Tensor>,
    shards: Vec<Shard>,
    files: Vec<File>,
    payload_bytes: u64,
}

/// The six published payload ranges needed for one expert.
///
/// The code and scale planes retain their original byte layout. Each read is
/// bounded by `MAX_READ_BYTES`, and the decoder borrows these buffers through
/// [`ExpertAssets::view`] while their owner remains live.
pub struct ExpertAssets {
    pub(crate) gate_up_blocks: Vec<u8>,
    pub(crate) gate_up_scales: Vec<u8>,
    pub(crate) down_blocks: Vec<u8>,
    pub(crate) down_scales: Vec<u8>,
    pub(crate) gate_bias: Vec<f32>,
    pub(crate) up_bias: Vec<f32>,
    pub(crate) down_bias: Vec<f32>,
}

/// Owned attention and router tensors for one published decoder layer.
///
/// Expert tensors stay in their own bounded [`ExpertAssets`] windows. This
/// owner keeps each BF16 matrix in the released byte layout and converts only
/// the small normalization and bias vectors to f32.
pub struct LayerAssets {
    pub(crate) input_norm: Vec<f32>,
    pub(crate) post_attention_norm: Vec<f32>,
    pub(crate) query: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
    pub(crate) output: Vec<u8>,
    pub(crate) query_bias: Vec<f32>,
    pub(crate) key_bias: Vec<f32>,
    pub(crate) value_bias: Vec<f32>,
    pub(crate) output_bias: Vec<f32>,
    pub(crate) sinks: Vec<f32>,
    pub(crate) router: Vec<u8>,
    pub(crate) router_bias: Vec<f32>,
}

/// Borrowed view of one checked layer's attention and routing weights.
pub struct LayerBase<'a> {
    pub input_norm: &'a [f32],
    pub post_attention_norm: &'a [f32],
    pub query: Weights<'a, BFloat16>,
    pub key: Weights<'a, BFloat16>,
    pub value: Weights<'a, BFloat16>,
    pub output: Weights<'a, BFloat16>,
    pub query_bias: &'a [f32],
    pub key_bias: &'a [f32],
    pub value_bias: &'a [f32],
    pub output_bias: &'a [f32],
    pub sinks: &'a [f32],
    pub router: Weights<'a, BFloat16>,
    pub router_bias: &'a [f32],
}

impl LayerAssets {
    /// Validates all field lengths before exposing a decoder view.
    pub fn view(&self) -> Option<LayerBase<'_>> {
        let query = Weights::new(&self.query, BFloat16)?;
        let key = Weights::new(&self.key, BFloat16)?;
        let value = Weights::new(&self.value, BFloat16)?;
        let output = Weights::new(&self.output, BFloat16)?;
        let router = Weights::new(&self.router, BFloat16)?;
        if self.input_norm.len() != config::WIDTH
            || self.post_attention_norm.len() != config::WIDTH
            || query.len() != config::QUERY_HEADS * config::HEAD * config::WIDTH
            || key.len() != config::KEY_HEADS * config::HEAD * config::WIDTH
            || value.len() != config::KEY_HEADS * config::HEAD * config::WIDTH
            || output.len()
                != config::WIDTH * config::QUERY_HEADS * config::HEAD
            || self.query_bias.len() != config::QUERY_HEADS * config::HEAD
            || self.key_bias.len() != config::KEY_HEADS * config::HEAD
            || self.value_bias.len() != config::KEY_HEADS * config::HEAD
            || self.output_bias.len() != config::WIDTH
            || self.sinks.len() != config::QUERY_HEADS
            || router.len() != config::EXPERTS * config::WIDTH
            || self.router_bias.len() != config::EXPERTS
        {
            return None;
        }
        Some(LayerBase {
            input_norm: &self.input_norm,
            post_attention_norm: &self.post_attention_norm,
            query,
            key,
            value,
            output,
            query_bias: &self.query_bias,
            key_bias: &self.key_bias,
            value_bias: &self.value_bias,
            output_bias: &self.output_bias,
            sinks: &self.sinks,
            router,
            router_bias: &self.router_bias,
        })
    }
}

impl ExpertAssets {
    /// Borrows the validated official gate, up and down planes as one expert.
    pub fn view(&self) -> Option<Expert<'_>> {
        let down_blocks = config::EXPERT_HIDDEN
            .checked_mul(config::WIDTH)?
            .checked_div(2)?;
        let down_scales = config::EXPERT_HIDDEN
            .checked_mul(config::WIDTH)?
            .checked_div(32)?;
        if self.gate_up_blocks.len() != down_blocks.checked_mul(2)?
            || self.gate_up_scales.len() != down_scales.checked_mul(2)?
            || self.down_blocks.len() != down_blocks
            || self.down_scales.len() != down_scales
            || self.gate_bias.len() != config::EXPERT_HIDDEN
            || self.up_bias.len() != config::EXPERT_HIDDEN
            || self.down_bias.len() != config::WIDTH
        {
            return None;
        }
        let both =
            Mxfp4Planes::new(&self.gate_up_blocks, &self.gate_up_scales)?;
        Some(Expert {
            gate: InterleavedMxfp4::new(
                both,
                config::EXPERT_HIDDEN,
                config::WIDTH,
                0,
            )?,
            up: InterleavedMxfp4::new(
                both,
                config::EXPERT_HIDDEN,
                config::WIDTH,
                1,
            )?,
            down: Mxfp4Planes::new(&self.down_blocks, &self.down_scales)?,
            gate_bias: &self.gate_bias,
            up_bias: &self.up_bias,
            down_bias: &self.down_bias,
        })
    }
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

    /// Reads the published attention and router tensors of one layer.
    ///
    /// Each individual transfer remains at most 16 MiB. The two larger
    /// projections are assembled from checked chunks and remain below the
    /// 32 MiB per-tensor owner cap. Experts are read separately after routing
    /// selects their indices.
    pub async fn read_layer_base(
        &self,
        layer: usize,
    ) -> Result<LayerAssets, AssetError> {
        if layer >= config::LAYERS {
            return Err(AssetError::Tensor);
        }
        let prefix = format!("model.layers.{layer}");
        let name = |suffix: &str| format!("{prefix}.{suffix}");
        let answer = LayerAssets {
            input_norm: self
                .read_bf16_f32(&name("input_layernorm.weight"))
                .await?,
            post_attention_norm: self
                .read_bf16_f32(&name("post_attention_layernorm.weight"))
                .await?,
            query: self
                .read_tensor_assembled(&name("self_attn.q_proj.weight"))
                .await?,
            key: self
                .read_tensor_assembled(&name("self_attn.k_proj.weight"))
                .await?,
            value: self
                .read_tensor_assembled(&name("self_attn.v_proj.weight"))
                .await?,
            output: self
                .read_tensor_assembled(&name("self_attn.o_proj.weight"))
                .await?,
            query_bias: self
                .read_bf16_f32(&name("self_attn.q_proj.bias"))
                .await?,
            key_bias: self
                .read_bf16_f32(&name("self_attn.k_proj.bias"))
                .await?,
            value_bias: self
                .read_bf16_f32(&name("self_attn.v_proj.bias"))
                .await?,
            output_bias: self
                .read_bf16_f32(&name("self_attn.o_proj.bias"))
                .await?,
            sinks: self.read_bf16_f32(&name("self_attn.sinks")).await?,
            router: self
                .read_tensor_assembled(&name("mlp.router.weight"))
                .await?,
            router_bias: self.read_bf16_f32(&name("mlp.router.bias")).await?,
        };
        answer.view().ok_or(AssetError::Tensor)?;
        Ok(answer)
    }

    /// Reads one published BF16 embedding row for a token.
    pub async fn read_embedding_row(
        &self,
        token: usize,
    ) -> Result<Vec<f32>, AssetError> {
        if token >= config::VOCAB {
            return Err(AssetError::Tensor);
        }
        let row_bytes =
            config::WIDTH.checked_mul(2).ok_or(AssetError::Capacity)?;
        let start = token.checked_mul(row_bytes).ok_or(AssetError::Capacity)?;
        let bytes = self
            .read_tensor_range(
                "model.embed_tokens.weight",
                u64::try_from(start).map_err(|_| AssetError::Capacity)?,
                u64::try_from(row_bytes).map_err(|_| AssetError::Capacity)?,
            )
            .await?;
        bf16_to_f32(&bytes)
    }

    /// Reads at most 512 contiguous output-head rows in published BF16 form.
    ///
    /// A full 201,088-row head exceeds the 32-bit guest address space.
    /// Callers scan bounded row windows and retain the current winning logit.
    pub async fn read_head_rows(
        &self,
        first: usize,
        rows: usize,
    ) -> Result<Vec<u8>, AssetError> {
        if rows == 0
            || rows > 512
            || first
                .checked_add(rows)
                .is_none_or(|end| end > config::VOCAB)
        {
            return Err(AssetError::Tensor);
        }
        let row_bytes =
            config::WIDTH.checked_mul(2).ok_or(AssetError::Capacity)?;
        let start = first.checked_mul(row_bytes).ok_or(AssetError::Capacity)?;
        let count = rows.checked_mul(row_bytes).ok_or(AssetError::Capacity)?;
        self.read_tensor_range(
            "lm_head.weight",
            u64::try_from(start).map_err(|_| AssetError::Capacity)?,
            u64::try_from(count).map_err(|_| AssetError::Capacity)?,
        )
        .await
    }

    /// Assembles one published embedding or output table from bounded reads.
    ///
    /// Each transfer remains at most 16 MiB. The returned owner is suitable
    /// only for a 64-bit placement that can retain the whole checkpoint;
    /// smaller placements use `read_embedding_row` and `read_head_rows`.
    pub async fn read_full_table(
        &self,
        name: &str,
    ) -> Result<Vec<u8>, AssetError> {
        if name != "model.embed_tokens.weight" && name != "lm_head.weight" {
            return Err(AssetError::Tensor);
        }
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        let expected = config::VOCAB
            .checked_mul(config::WIDTH)
            .and_then(|elements| elements.checked_mul(2))
            .ok_or(AssetError::Capacity)?;
        let length = tensor.end - tensor.start;
        if tensor.dtype != Dtype::Bf16
            || tensor.rank != 2
            || tensor.shape[..2] != [config::VOCAB as u64, config::WIDTH as u64]
            || u64::try_from(expected).ok() != Some(length)
        {
            return Err(AssetError::Tensor);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected)
            .map_err(|_| AssetError::Capacity)?;
        let mut start = 0;
        while start < length {
            let count = (length - start).min(MAX_READ_BYTES);
            bytes.extend_from_slice(
                &self.read_tensor_range(name, start, count).await?,
            );
            start += count;
        }
        if bytes.len() != expected {
            return Err(AssetError::ShortRead);
        }
        Ok(bytes)
    }

    /// Reads the final 2,880-element BF16 normalization vector as f32.
    pub async fn read_final_norm(&self) -> Result<Vec<f32>, AssetError> {
        let norm = self.read_bf16_f32("model.norm.weight").await?;
        if norm.len() != config::WIDTH {
            return Err(AssetError::Tensor);
        }
        Ok(norm)
    }

    /// Assembles a checked tensor of at most 32 MiB from bounded reads.
    async fn read_tensor_assembled(
        &self,
        name: &str,
    ) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        let length = tensor.end - tensor.start;
        if length > MAX_ASSEMBLED_BYTES {
            return Err(AssetError::Capacity);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(
                usize::try_from(length).map_err(|_| AssetError::Capacity)?,
            )
            .map_err(|_| AssetError::Capacity)?;
        let mut start = 0;
        while start < length {
            let count = (length - start).min(MAX_READ_BYTES);
            bytes.extend_from_slice(
                &self.read_tensor_range(name, start, count).await?,
            );
            start += count;
        }
        if u64::try_from(bytes.len()).ok() != Some(length) {
            return Err(AssetError::ShortRead);
        }
        Ok(bytes)
    }

    /// Reads exactly one published expert from the validated shard inventory.
    ///
    /// The largest transfer is its 8,294,400-byte gate/up code range. All
    /// offsets derive from the checked tensor shapes and the requested
    /// `(layer, expert)` indices. The result owns its buffers; `view` creates
    /// only borrows into those buffers.
    pub async fn read_expert(
        &self,
        layer: usize,
        expert: usize,
    ) -> Result<ExpertAssets, AssetError> {
        if layer >= config::LAYERS || expert >= config::EXPERTS {
            return Err(AssetError::Tensor);
        }
        let gate_up_elements = config::EXPERT_HIDDEN
            .checked_mul(2)
            .and_then(|rows| rows.checked_mul(config::WIDTH))
            .ok_or(AssetError::Capacity)?;
        let down_elements = config::WIDTH
            .checked_mul(config::EXPERT_HIDDEN)
            .ok_or(AssetError::Capacity)?;
        let gate_up_block_bytes = gate_up_elements / 2;
        let gate_up_scale_bytes = gate_up_elements / 32;
        let down_block_bytes = down_elements / 2;
        let down_scale_bytes = down_elements / 32;
        let gate_up_bias_bytes = config::EXPERT_HIDDEN * 2 * 2;
        let down_bias_bytes = config::WIDTH * 2;
        let prefix = format!("model.layers.{layer}.mlp.experts");
        let read = |suffix: &str| format!("{prefix}.{suffix}");
        let gate_up_blocks = self
            .read_expert_bytes(
                &read("gate_up_proj_blocks"),
                expert,
                gate_up_block_bytes,
            )
            .await?;
        let gate_up_scales = self
            .read_expert_bytes(
                &read("gate_up_proj_scales"),
                expert,
                gate_up_scale_bytes,
            )
            .await?;
        let down_blocks = self
            .read_expert_bytes(
                &read("down_proj_blocks"),
                expert,
                down_block_bytes,
            )
            .await?;
        let down_scales = self
            .read_expert_bytes(
                &read("down_proj_scales"),
                expert,
                down_scale_bytes,
            )
            .await?;
        let gate_up_bias = bf16_to_f32(
            &self
                .read_expert_bytes(
                    &read("gate_up_proj_bias"),
                    expert,
                    gate_up_bias_bytes,
                )
                .await?,
        )?;
        let mut gate_bias = Vec::new();
        let mut up_bias = Vec::new();
        gate_bias
            .try_reserve_exact(config::EXPERT_HIDDEN)
            .map_err(|_| AssetError::Capacity)?;
        up_bias
            .try_reserve_exact(config::EXPERT_HIDDEN)
            .map_err(|_| AssetError::Capacity)?;
        for pair in gate_up_bias.chunks_exact(2) {
            gate_bias.push(pair[0]);
            up_bias.push(pair[1]);
        }
        let down_bias = bf16_to_f32(
            &self
                .read_expert_bytes(
                    &read("down_proj_bias"),
                    expert,
                    down_bias_bytes,
                )
                .await?,
        )?;
        let answer = ExpertAssets {
            gate_up_blocks,
            gate_up_scales,
            down_blocks,
            down_scales,
            gate_bias,
            up_bias,
            down_bias,
        };
        answer.view().ok_or(AssetError::Tensor)?;
        Ok(answer)
    }

    async fn read_expert_bytes(
        &self,
        name: &str,
        expert: usize,
        bytes: usize,
    ) -> Result<Vec<u8>, AssetError> {
        let count = u64::try_from(bytes).map_err(|_| AssetError::Capacity)?;
        let start = u64::try_from(expert)
            .ok()
            .and_then(|expert| expert.checked_mul(count))
            .ok_or(AssetError::Capacity)?;
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        if Some(tensor.end - tensor.start)
            != count.checked_mul(config::EXPERTS as u64)
        {
            return Err(AssetError::Tensor);
        }
        self.read_tensor_range(name, start, count).await
    }

    /// Reads one bounded byte range from a tensor after checking its shard
    /// header and file size against the validated inventory.
    pub async fn read_tensor_range(
        &self,
        name: &str,
        start: u64,
        count: u64,
    ) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        let tensor_bytes = tensor.end - tensor.start;
        if count > MAX_READ_BYTES
            || start
                .checked_add(count)
                .is_none_or(|end| end > tensor_bytes)
        {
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

    /// Reads a complete tensor when it fits the bounded transfer size.
    pub async fn read_tensor(&self, name: &str) -> Result<Vec<u8>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        self.read_tensor_range(name, 0, tensor.end - tensor.start)
            .await
    }

    /// Decodes one BF16 tensor to an owned f32 buffer for the decoder's norm
    /// and bias fields.
    pub async fn read_bf16_f32(
        &self,
        name: &str,
    ) -> Result<Vec<f32>, AssetError> {
        let tensor = self.tensor(name).ok_or(AssetError::Tensor)?;
        if tensor.dtype != Dtype::Bf16 {
            return Err(AssetError::Tensor);
        }
        bf16_to_f32(&self.read_tensor(name).await?)
    }
}

fn bf16_to_f32(bytes: &[u8]) -> Result<Vec<f32>, AssetError> {
    if bytes.len() % 2 != 0 {
        return Err(AssetError::Tensor);
    }
    let mut floats = Vec::new();
    floats
        .try_reserve_exact(bytes.len() / 2)
        .map_err(|_| AssetError::Capacity)?;
    for pair in bytes.chunks_exact(2) {
        let bits = u16::from_le_bytes([pair[0], pair[1]]);
        floats.push(f32::from_bits(u32::from(bits) << 16));
    }
    Ok(floats)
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
            validate_shard(
                shard_index,
                header,
                payload_start,
                file.metadata.size,
                &mut expected,
            )
        }
        .await;
        let (shard, bytes) = match result {
            Ok(validated) => validated,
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

fn validate_shard(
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use std::{fs::File as StdFile, io::Read};

    /// Validates the complete published index and all fifteen shard headers
    /// while reading only the bounded metadata at the start of each file.
    #[test]
    fn cached_checkpoint_metadata_matches_the_decoder_contract() {
        let Ok(directory) = std::env::var("GPT_OSS_CHECKPOINT_DIR") else {
            return;
        };
        let root = std::path::Path::new(&directory);
        let index = std::fs::read(root.join(INDEX_FILE)).unwrap();
        let (mut expected, total_size) = parse_index(&index).unwrap();
        let mut payload_bytes = 0_u64;
        for shard_index in 0..SHARDS {
            let mut file =
                StdFile::open(root.join(shard_name(shard_index))).unwrap();
            let file_size = file.metadata().unwrap().len();
            let mut prefix = [0_u8; 8];
            file.read_exact(&mut prefix).unwrap();
            let header_size = u64::from_le_bytes(prefix);
            assert!(header_size <= MAX_HEADER_BYTES);
            let mut header = vec![0_u8; usize::try_from(header_size).unwrap()];
            file.read_exact(&mut header).unwrap();
            let (_, payload) = validate_shard(
                shard_index,
                header,
                8 + header_size,
                file_size,
                &mut expected,
            )
            .unwrap();
            payload_bytes += payload;
        }
        assert_eq!(payload_bytes, total_size);
        assert_eq!(expected.len(), TENSORS);
        assert!(expected.values().all(|entry| entry.tensor.is_some()));
    }

    #[test]
    fn duplicate_index_keys_are_rejected() {
        let repeated = br#"{"metadata":{"total_size":0},"weight_map":{"x":"model-00000-of-00014.safetensors","x":"model-00000-of-00014.safetensors"}}"#;
        assert!(matches!(parse_index(repeated), Err(AssetError::Index)));
    }
}
