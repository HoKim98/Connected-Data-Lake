//! Architecture-general BF16 decoder driver for published safetensors
//! checkpoints.
//!
//! The command line, the per-token timing output and the JSON manifest match
//! the dense driver this replaces, and the forward pass now comes from
//! [`polytime_machine_npu::arch::furiosa::rngd::decoder`], so every
//! configuration in `model::ARCHITECTURES` decodes through one path. Host code
//! reads `config.json`, selects the architecture its family names, derives the
//! shapes and constants, translates canonical tensor names into the
//! HuggingFace names the checkpoint carries, and streams BF16 rows out of the
//! shards. Every contraction, normalization, activation and softmax executes
//! on RNGD through the library decoder.
use polytime_machine_npu::{
    Error as NpuError, Result as NpuResult,
    arch::furiosa::rngd::{
        decoder::{self, Decode, Plan},
        model::{
            self, AttentionLogits, AttentionScale, AttentionShape,
            FeedForward, HeadNorm, LogitPolicy, Mask, Mixer, Normalization,
            ProjectionBias, ResidualForm, Rotary, VocabularyHead,
        },
        runtime::Session,
        tensor::{Constants, Dimensions, LongRope},
    },
};
use std::{
    collections::BTreeMap,
    error::Error,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Largest tensor the reader keeps in memory after one read, in values.
const CACHE_ENTRY: usize = 1 << 16;
/// Total budget the reader spends on retained tensors, in values.
const CACHE_TOTAL: usize = 1 << 23;
/// Largest prompt and generation span one run decodes.
const CONTEXT: usize = 1024;
/// Frequency base a decoder without rotation carries, so the constants stay
/// positive where no rotation reads them.
const DEFAULT_THETA: f64 = 10000.0;

/// One safetensors shard, read lazily through checked extents.
struct Shard {
    file: File,
    path: PathBuf,
    header: serde_json::Value,
    base: u64,
    length: u64,
}
impl Shard {
    fn open(path: &Path) -> NpuResult<Self> {
        let mut file = File::open(path).map_err(|source| NpuError::Io {
            path: path.to_owned(),
            source,
        })?;
        let length = file
            .metadata()
            .map_err(|source| NpuError::Io {
                path: path.to_owned(),
                source,
            })?
            .len();
        let mut size = [0; 8];
        file.read_exact(&mut size).map_err(|source| NpuError::Io {
            path: path.to_owned(),
            source,
        })?;
        let size = u64::from_le_bytes(size);
        if size > 64 * 1024 * 1024 || size + 8 > length {
            return Err(NpuError::Invalid(
                "the safetensors header extent leaves its shard",
            ));
        }
        let mut bytes = vec![
            0;
            usize::try_from(size).map_err(|_| NpuError::Invalid(
                "the safetensors header exceeds host addressing"
            ))?
        ];
        file.read_exact(&mut bytes).map_err(|source| NpuError::Io {
            path: path.to_owned(),
            source,
        })?;
        let header = serde_json::from_slice(&bytes).map_err(|_| {
            NpuError::Invalid("the safetensors header carries invalid JSON")
        })?;
        Ok(Self {
            file,
            path: path.to_owned(),
            header,
            base: 8 + size,
            length,
        })
    }

    /// The file offset and value count of one BF16 tensor whose published
    /// shape answers `shape`. An open request accepts a longer leading
    /// extent, which the token tables of wrapped decoders carry. Any other
    /// entry answers as absent, so a caller walks its remaining candidates.
    fn locate(
        &self,
        name: &str,
        shape: &[usize],
        open: bool,
    ) -> Option<(u64, usize)> {
        let entry = self.header.get(name)?;
        if entry["dtype"] != "BF16" {
            return None;
        }
        let published: Vec<usize> = entry["shape"]
            .as_array()?
            .iter()
            .map(|value| value.as_u64().and_then(|v| usize::try_from(v).ok()))
            .collect::<Option<_>>()?;
        if published.len() != shape.len() || published.is_empty() {
            return None;
        }
        if published[1..] != shape[1..] {
            return None;
        }
        if published[0] != shape[0] && !(open && published[0] > shape[0]) {
            return None;
        }
        let start = entry["data_offsets"][0].as_u64()?;
        let end = entry["data_offsets"][1].as_u64()?;
        let count =
            published.iter().try_fold(1_usize, |a, &b| a.checked_mul(b))?;
        let bytes = u64::try_from(count.checked_mul(2)?).ok()?;
        if end.checked_sub(start) != Some(bytes)
            || self.base.checked_add(end).is_none_or(|end| end > self.length)
        {
            return None;
        }
        Some((self.base + start, count))
    }

    fn read(&mut self, start: u64, count: usize) -> NpuResult<Vec<u16>> {
        self.file.seek(SeekFrom::Start(start)).map_err(|source| {
            NpuError::Io {
                path: self.path.clone(),
                source,
            }
        })?;
        let mut bytes = vec![
            0;
            count.checked_mul(2).ok_or(NpuError::Invalid(
                "a tensor extent exceeds host addressing"
            ))?
        ];
        self.file.read_exact(&mut bytes).map_err(|source| NpuError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(bytes
            .chunks_exact(2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
            .collect())
    }
}

/// Resolves single-file and indexed BF16 checkpoints without loading every
/// shard into memory. Each tensor still passes the checked shape/extent reader.
struct Weights {
    root: PathBuf,
    index: Option<serde_json::Value>,
    shards: BTreeMap<String, Shard>,
}
impl Weights {
    fn open(root: &Path) -> NpuResult<Self> {
        let index_path = root.join("model.safetensors.index.json");
        let index = if index_path.exists() {
            let bytes = std::fs::read(&index_path).map_err(|source| {
                NpuError::Io {
                    path: index_path.clone(),
                    source,
                }
            })?;
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| {
                    NpuError::Invalid("the checkpoint index carries invalid JSON")
                })?;
            if !value["weight_map"].is_object() {
                return Err(NpuError::Invalid(
                    "the checkpoint index carries no weight map",
                ));
            }
            Some(value)
        } else {
            None
        };
        Ok(Self {
            root: root.to_owned(),
            index,
            shards: BTreeMap::new(),
        })
    }

    /// The shard filename one tensor lives in, when the checkpoint names it.
    fn file_for(&self, tensor: &str) -> Option<String> {
        match &self.index {
            Some(index) => {
                index["weight_map"].get(tensor)?.as_str().map(str::to_owned)
            }
            None => Some(String::from("model.safetensors")),
        }
    }

    /// Open one shard once, keeping it for every later tensor it carries.
    fn ensure(&mut self, file: &str) -> NpuResult<()> {
        if !file.ends_with(".safetensors")
            || file.contains("..")
            || !file.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(NpuError::Invalid(
                "the checkpoint shard filename leaves its directory",
            ));
        }
        if !self.shards.contains_key(file) {
            let shard = Shard::open(&self.root.join(file))?;
            self.shards.insert(file.to_owned(), shard);
        }
        Ok(())
    }

    fn locate(
        &mut self,
        tensor: &str,
        shape: &[usize],
        open: bool,
    ) -> NpuResult<Option<(String, u64, usize)>> {
        let Some(file) = self.file_for(tensor) else {
            return Ok(None);
        };
        self.ensure(&file)?;
        let Some(shard) = self.shards.get(&file) else {
            return Ok(None);
        };
        Ok(shard
            .locate(tensor, shape, open)
            .map(|(start, count)| (file.clone(), start, count)))
    }

    fn read(
        &mut self,
        file: &str,
        start: u64,
        count: usize,
    ) -> NpuResult<Vec<u16>> {
        let shard = self.shards.get_mut(file).ok_or(NpuError::Invalid(
            "the checkpoint shard left the open set",
        ))?;
        shard.read(start, count)
    }
}

fn widen(v: &[u16]) -> Vec<f32> {
    v.iter()
        .map(|&v| f32::from_bits(u32::from(v) << 16))
        .collect()
}

/// The feed-forward branch one canonical name belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Branch {
    Dense,
    Shared,
    Expert(usize),
}

/// The tensor one canonical name selects, independent of the family naming.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    InputNorm,
    PostAttentionNorm,
    PreFeedforwardNorm,
    PostFeedforwardNorm,
    Query,
    Key,
    Value,
    Output,
    QueryGate,
    QueryNorm,
    KeyNorm,
    LatentDown,
    LatentNorm,
    LatentKey,
    LatentValue,
    RopeKey,
    Sink,
    Router,
    QueryLatent,
    QueryLatentNorm,
    QueryWide,
    AltUpRouter,
    AltUpRouterNorm,
    AltUpPrediction,
    AltUpCorrection,
    AltUpOutputScale,
    LaurelDown,
    LaurelUp,
    LaurelNorm,
    PerLayerGate,
    PerLayerOut,
    PerLayerNorm,
    Forget,
    Intake,
    Carry,
    Release,
    LinearQkvz,
    LinearBa,
    LinearConv,
    LinearA,
    LinearDt,
    LinearNorm,
    LinearOut,
    ScanIn,
    ScanConv,
    ScanA,
    ScanD,
    ScanDt,
    ScanNorm,
    ScanOut,
    ShortConvIn,
    ShortConvKernel,
    ShortConvOut,
    CrossQuery,
    CrossKey,
    CrossValue,
    CrossOutput,
    CrossQueryNorm,
    CrossKeyNorm,
    CrossAttentionGate,
    CrossBranchGate,
    SharedGate,
    Up(Branch),
    Gate(Branch),
    Down(Branch),
}

/// How the values one source gathers form the canonical matrix the decoder
/// reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// The gathered values are the canonical rows already.
    Rows,
    /// The gathered values form `rows` rows of `columns` values, and the
    /// canonical matrix takes `take` of those columns, starting at `first`
    /// and stepping by `stride`, each column becoming one canonical row.
    Columns {
        rows: usize,
        columns: usize,
        first: usize,
        stride: usize,
        take: usize,
    },
}

/// One published tensor a canonical name reads from, whole or in blocks. A
/// checkpoint that fuses several projections into one matrix answers through
/// the value ranges the canonical tensor takes from it, and a checkpoint that
/// stores the transpose answers through a column layout.
#[derive(Clone, Debug)]
struct Source {
    /// The published tensor name.
    name: String,
    /// The published BF16 shape.
    shape: Vec<usize>,
    /// True when a published tensor with a longer leading extent answers.
    open: bool,
    /// The value ranges the canonical tensor gathers, as (first, count).
    ranges: Vec<(usize, usize)>,
    /// How the gathered values form the canonical matrix.
    layout: Layout,
}

impl Source {
    /// The published tensor one canonical name reads whole.
    fn whole(name: &str, shape: Vec<usize>) -> Self {
        let count = shape.iter().product();
        Self {
            name: name.to_owned(),
            shape,
            open: false,
            ranges: vec![(0, count)],
            layout: Layout::Rows,
        }
    }

    /// The same source, accepting a longer leading extent.
    fn opened(mut self) -> Self {
        self.open = true;
        self
    }

    /// Row blocks of one published matrix, in canonical order.
    fn blocks(name: &str, shape: Vec<usize>, blocks: &[(usize, usize)]) -> Self {
        let columns = shape.get(1).copied().unwrap_or(1);
        let ranges = blocks
            .iter()
            .map(|&(skip, take)| (skip * columns, take * columns))
            .collect();
        Self {
            name: name.to_owned(),
            shape,
            open: false,
            ranges,
            layout: Layout::Rows,
        }
    }

    /// Row blocks of one slice of a published stack of matrices.
    fn stack(
        name: &str,
        shape: Vec<usize>,
        index: usize,
        blocks: &[(usize, usize)],
    ) -> Self {
        let rows = shape.get(1).copied().unwrap_or(1);
        let columns = shape.get(2).copied().unwrap_or(1);
        let base = index * rows * columns;
        let ranges = blocks
            .iter()
            .map(|&(skip, take)| (base + skip * columns, take * columns))
            .collect();
        Self {
            name: name.to_owned(),
            shape,
            open: false,
            ranges,
            layout: Layout::Rows,
        }
    }

    /// Columns of one published matrix, or of one slice of a published stack,
    /// each selected column becoming one canonical row.
    fn columns(
        name: &str,
        shape: Vec<usize>,
        index: Option<usize>,
        first: usize,
        stride: usize,
        take: usize,
    ) -> Self {
        let stacked = usize::from(index.is_some());
        let rows = shape[stacked];
        let columns = shape[stacked + 1];
        let base = index.unwrap_or(0) * rows * columns;
        Self::column_block(name, shape, base, rows, columns, first, stride, take)
    }

    /// Columns of one block of a published matrix, each selected column
    /// becoming one canonical row.
    #[expect(clippy::too_many_arguments, reason = "one block descriptor")]
    fn column_block(
        name: &str,
        shape: Vec<usize>,
        base: usize,
        rows: usize,
        columns: usize,
        first: usize,
        stride: usize,
        take: usize,
    ) -> Self {
        Self {
            name: name.to_owned(),
            shape,
            open: false,
            ranges: vec![(base, rows * columns)],
            layout: Layout::Columns {
                rows,
                columns,
                first,
                stride,
                take,
            },
        }
    }

    /// The count of canonical values this source answers with.
    fn values(&self) -> usize {
        match self.layout {
            Layout::Rows => {
                self.ranges.iter().map(|&(_, count)| count).sum()
            }
            Layout::Columns { rows, take, .. } => rows * take,
        }
    }
}

/// Every name the token embedding table answers to.
fn embedding_sources(shape: &[usize]) -> Vec<Source> {
    [
        "model.embed_tokens.weight",
        "model.language_model.embed_tokens.weight",
        "language_model.model.embed_tokens.weight",
        "bert.embeddings.word_embeddings.weight",
        "model.embeddings.word_embeddings.weight",
        "transformer.wte.weight",
        "transformer.word_embeddings.weight",
        "backbone.embeddings.weight",
        "embed_tokens.weight",
    ]
    .iter()
    .map(|name| Source::whole(name, shape.to_vec()).opened())
    .collect()
}

/// Every name the vocabulary projection answers to.
fn head_sources(shape: &[usize]) -> Vec<Source> {
    let mut sources: Vec<Source> = [
        "lm_head.weight",
        "output.weight",
        "cls.predictions.decoder.weight",
        "transformer.lm_head.weight",
        "language_model.lm_head.weight",
    ]
    .iter()
    .map(|name| Source::whole(name, shape.to_vec()).opened())
    .collect();
    sources.extend(embedding_sources(shape));
    sources
}

/// Every name the learned position table answers to.
fn position_sources(shape: &[usize]) -> Vec<Source> {
    [
        "bert.embeddings.position_embeddings.weight",
        "model.embeddings.position_embeddings.weight",
        "transformer.wpe.weight",
        "model.embed_positions.weight",
        "model.wpe.weight",
    ]
    .iter()
    .map(|name| Source::whole(name, shape.to_vec()).opened())
    .collect()
}

/// Every name the final normalization answers to.
fn final_sources(suffix: &str, shape: &[usize]) -> Vec<Source> {
    [
        "model.norm",
        "model.language_model.norm",
        "language_model.model.norm",
        "model.final_layernorm",
        "transformer.ln_f",
        "transformer.norm_f",
        "model.norm_f",
        "backbone.norm_f",
        "model.embedding_norm",
        "cls.predictions.transform.LayerNorm",
        "norm",
    ]
    .iter()
    .map(|base| Source::whole(&format!("{base}.{suffix}"), shape.to_vec()))
    .collect()
}

/// Every name the learned token-type table answers to.
fn segment_sources(shape: &[usize]) -> Vec<Source> {
    [
        "bert.embeddings.token_type_embeddings.weight",
        "model.embeddings.token_type_embeddings.weight",
        "embeddings.token_type_embeddings.weight",
    ]
    .iter()
    .map(|name| Source::whole(name, shape.to_vec()).opened())
    .collect()
}

/// Every name the embedding normalization answers to.
fn embedding_norm_sources(suffix: &str, shape: &[usize]) -> Vec<Source> {
    [
        "bert.embeddings.LayerNorm",
        "model.embeddings.LayerNorm",
        "embeddings.LayerNorm",
    ]
    .iter()
    .map(|base| Source::whole(&format!("{base}.{suffix}"), shape.to_vec()))
    .collect()
}

/// Every name the masked language modeling transform answers to.
fn head_transform_sources(suffix: &str, shape: &[usize]) -> Vec<Source> {
    [
        "cls.predictions.transform.dense",
        "lm_head.dense",
        "mlm_head.dense",
    ]
    .iter()
    .map(|base| Source::whole(&format!("{base}.{suffix}"), shape.to_vec()))
    .collect()
}

/// The safetensors reader behind the library decoder. One instance answers
/// every canonical name the forward pass reads, for one architecture.
struct Checkpoint {
    weights: Weights,
    architecture: &'static model::Architecture,
    family: &'static str,
    dimensions: Dimensions,
    tied: bool,
    /// True when the query projection carries a per-head output gate beside
    /// the query, which the attention context reads before its projection.
    gated_attention: bool,
    cache: BTreeMap<String, Vec<u16>>,
    cached: usize,
    detail: Option<String>,
    /// One flag per layer, true where the branch routes tokens to experts.
    routed_layers: Vec<bool>,
}

impl Checkpoint {
    /// True when the checkpoint follows the encoder naming the bidirectional
    /// architectures carry.
    fn encoder(&self) -> bool {
        matches!(self.family, "bert" | "nomic-bert" | "nomic-bert-moe")
    }

    /// The layer prefixes the published checkpoints of this family use.
    fn layer_prefixes(&self) -> Vec<&'static str> {
        let mut prefixes = Vec::new();
        if self.encoder() {
            prefixes.extend([
                "bert.encoder.layer",
                "encoder.layer",
                "model.encoder.layer",
            ]);
        }
        prefixes.extend([
            "model.layers",
            "model.language_model.layers",
            "language_model.model.layers",
            "backbone.layers",
            "transformer.h",
            "transformer.blocks",
        ]);
        prefixes
    }

    /// The role one canonical layer part selects.
    fn role(&self, branch: Branch, key: &str) -> NpuResult<Role> {
        let recurrent =
            self.architecture.attention == AttentionShape::GatedRecurrent;
        Ok(match key {
            "input_norm" => Role::InputNorm,
            "post_attention_norm" => Role::PostAttentionNorm,
            "pre_feedforward_norm" => Role::PreFeedforwardNorm,
            "post_feedforward_norm" => Role::PostFeedforwardNorm,
            "q_proj" => Role::Query,
            "q_gate" => Role::QueryGate,
            "k_proj" => Role::Key,
            "v_proj" => Role::Value,
            "o_proj" => Role::Output,
            "q_norm" => Role::QueryNorm,
            "k_norm" => Role::KeyNorm,
            "kv_a" => Role::LatentDown,
            "kv_a_norm" => Role::LatentNorm,
            "kv_b_key" => Role::LatentKey,
            "kv_b_value" => Role::LatentValue,
            "k_rope" => Role::RopeKey,
            "sink" => Role::Sink,
            "router" => Role::Router,
            "linear.qkvz" => Role::LinearQkvz,
            "linear.ba" => Role::LinearBa,
            "linear.conv" => Role::LinearConv,
            "linear.a_log" => Role::LinearA,
            "linear.dt_bias" => Role::LinearDt,
            "linear.norm" => Role::LinearNorm,
            "linear.out" => Role::LinearOut,
            "scan.in" => Role::ScanIn,
            "scan.conv" => Role::ScanConv,
            "scan.a_log" => Role::ScanA,
            "scan.d" => Role::ScanD,
            "scan.dt_bias" => Role::ScanDt,
            "scan.norm" => Role::ScanNorm,
            "scan.out" => Role::ScanOut,
            "short_conv.in" => Role::ShortConvIn,
            "short_conv.kernel" => Role::ShortConvKernel,
            "short_conv.out" => Role::ShortConvOut,
            "cross.q_proj" => Role::CrossQuery,
            "cross.k_proj" => Role::CrossKey,
            "cross.v_proj" => Role::CrossValue,
            "cross.o_proj" => Role::CrossOutput,
            "cross.q_norm" => Role::CrossQueryNorm,
            "cross.k_norm" => Role::CrossKeyNorm,
            "cross.attention_gate" => Role::CrossAttentionGate,
            "cross.branch_gate" => Role::CrossBranchGate,
            "shared_gate" => Role::SharedGate,
            "q_a" => Role::QueryLatent,
            "q_a_norm" => Role::QueryLatentNorm,
            "q_b" => Role::QueryWide,
            "altup.router" => Role::AltUpRouter,
            "altup.router_norm" => Role::AltUpRouterNorm,
            "altup.prediction" => Role::AltUpPrediction,
            "altup.correction" => Role::AltUpCorrection,
            "altup.output_scale" => Role::AltUpOutputScale,
            "laurel.down" => Role::LaurelDown,
            "laurel.up" => Role::LaurelUp,
            "laurel.norm" => Role::LaurelNorm,
            "per_layer_gate" => Role::PerLayerGate,
            "per_layer_out" => Role::PerLayerOut,
            "per_layer_norm" => Role::PerLayerNorm,
            "forget" if recurrent => Role::Forget,
            "input" if recurrent => Role::Intake,
            "value" if recurrent => Role::Carry,
            "gate" if recurrent && branch == Branch::Dense => Role::Release,
            "up" => Role::Up(branch),
            "gate" => Role::Gate(branch),
            "down" => Role::Down(branch),
            _ => {
                return Err(NpuError::Invalid(
                    "the decoder named a layer part outside the naming table",
                ));
            }
        })
    }

    /// The published tensors one role and suffix answer to, without the layer
    /// prefix. Each source names one published tensor and the values the
    /// canonical tensor takes from it, so a fused projection answers for the
    /// part it carries and a stored transpose answers by its columns.
    /// The feed-forward width one branch reads inside one decoder layer.
    fn interior(&self, layer: usize, branch: Branch) -> usize {
        let d = self.dimensions;
        match branch {
            Branch::Expert(_) => d.intermediate,
            Branch::Shared => {
                if d.shared_intermediate > 0 {
                    d.shared_intermediate
                } else {
                    d.intermediate
                }
            }
            Branch::Dense => {
                if self.routed_layers.get(layer).copied().unwrap_or(false) {
                    d.intermediate
                } else {
                    d.dense_intermediate.max(1)
                }
            }
        }
    }

    fn layer_parts(
        &self,
        role: Role,
        suffix: &str,
        interior: usize,
    ) -> Vec<Source> {
        let d = self.dimensions;
        let encoder = self.encoder();
        let sandwich =
            self.architecture.residual == ResidualForm::SandwichNorm;
        let bias = suffix == "bias";
        let weight = suffix == "weight";
        let named = |base: &str| -> String {
            if suffix.is_empty() {
                base.to_owned()
            } else {
                format!("{base}.{suffix}")
            }
        };
        // One matrix row carries `hidden` values, and one bias entry carries
        // a single value, so both answer through the same block arithmetic.
        let wide = |rows: usize, columns: usize| -> Vec<usize> {
            if bias { vec![rows] } else { vec![rows, columns] }
        };
        let plain = |bases: &[&str], shape: Vec<usize>| -> Vec<Source> {
            bases
                .iter()
                .map(|base| Source::whole(&named(base), shape.clone()))
                .collect()
        };
        let query = d.query_width();
        let key = d.key_width();
        let value = d.value_width();
        let fused_attention = query + key + value;
        let attention_blocks = |skip: usize, take: usize| -> Vec<Source> {
            [
                "self_attn.qkv_proj",
                "self_attn.query_key_value",
                "self_attention.query_key_value",
                "norm_attn_norm.attn.Wqkv",
                "attn.Wqkv",
                "attn.c_attn",
                "attn.qkv_proj",
                "self_attn.W_pack",
                "mixer.qkv_proj",
            ]
            .iter()
            .map(|base| {
                Source::blocks(
                    &named(base),
                    wide(fused_attention, d.hidden),
                    &[(skip, take)],
                )
            })
            .collect()
        };
        let sources = match role {
            Role::InputNorm => {
                if encoder {
                    plain(&["attention.output.LayerNorm"], vec![d.hidden])
                } else {
                    plain(
                        &[
                            "input_layernorm",
                            "ln_1",
                            "norm_attn_norm.norm_1",
                            "ln_attn",
                            "operator_norm",
                            "attention_norm",
                            "norm",
                        ],
                        vec![d.hidden],
                    )
                }
            }
            Role::PostAttentionNorm => {
                if encoder {
                    plain(&["attention.output.LayerNorm"], vec![d.hidden])
                } else {
                    plain(
                        &[
                            "post_attention_layernorm",
                            "ln_2",
                            "norm_attn_norm.norm_2",
                            "post_self_attn_layernorm",
                        ],
                        vec![d.hidden],
                    )
                }
            }
            Role::PreFeedforwardNorm => {
                if encoder {
                    plain(&["output.LayerNorm"], vec![d.hidden])
                } else if sandwich {
                    plain(
                        &[
                            "pre_feedforward_layernorm",
                            "post_attention_layernorm",
                        ],
                        vec![d.hidden],
                    )
                } else {
                    plain(
                        &[
                            "post_attention_layernorm",
                            "pre_feedforward_layernorm",
                            "ln_2",
                            "norm_attn_norm.norm_2",
                            "ffn_norm",
                            "ln_mlp",
                            "norm",
                        ],
                        vec![d.hidden],
                    )
                }
            }
            Role::PostFeedforwardNorm => {
                if encoder {
                    plain(&["output.LayerNorm"], vec![d.hidden])
                } else {
                    plain(
                        &[
                            "post_feedforward_layernorm",
                            "post_mlp_layernorm",
                        ],
                        vec![d.hidden],
                    )
                }
            }
            Role::Query | Role::QueryGate => {
                if encoder {
                    plain(&["attention.self.query"], wide(query, d.hidden))
                } else {
                    let bases = [
                        "self_attn.q_proj",
                        "attn.q_proj",
                        "self_attention.q_proj",
                        "norm_attn_norm.attn.q_proj",
                        "mixer.q_proj",
                    ];
                    let mut sources = Vec::new();
                    if self.gated_attention {
                        // The published fused projection carries one query
                        // block and one gate block per head.
                        let skip = usize::from(role == Role::QueryGate);
                        let blocks: Vec<(usize, usize)> = (0..d.heads)
                            .map(|head| {
                                (
                                    head * 2 * d.head_dim
                                        + skip * d.head_dim,
                                    d.head_dim,
                                )
                            })
                            .collect();
                        for base in bases {
                            sources.push(Source::blocks(
                                &named(base),
                                wide(2 * query, d.hidden),
                                &blocks,
                            ));
                        }
                        return sources;
                    }
                    sources.extend(plain(&bases, wide(query, d.hidden)));
                    sources.extend(attention_blocks(0, query));
                    sources
                }
            }
            Role::Key => {
                if encoder {
                    plain(&["attention.self.key"], wide(key, d.hidden))
                } else {
                    let mut sources = plain(
                        &[
                            "self_attn.k_proj",
                            "attn.k_proj",
                            "self_attention.k_proj",
                            "norm_attn_norm.attn.k_proj",
                            "mixer.k_proj",
                        ],
                        wide(key, d.hidden),
                    );
                    sources.extend(attention_blocks(query, key));
                    sources
                }
            }
            Role::Value => {
                if encoder {
                    plain(&["attention.self.value"], wide(value, d.hidden))
                } else {
                    let mut sources = plain(
                        &[
                            "self_attn.v_proj",
                            "attn.v_proj",
                            "self_attention.v_proj",
                            "norm_attn_norm.attn.v_proj",
                            "mixer.v_proj",
                        ],
                        wide(value, d.hidden),
                    );
                    sources.extend(attention_blocks(query + key, value));
                    sources
                }
            }
            Role::Output => {
                let context = d.context_width();
                if encoder {
                    plain(&["attention.output.dense"], wide(d.hidden, context))
                } else {
                    plain(
                        &[
                            "self_attn.o_proj",
                            "self_attn.dense",
                            "self_attn.out_proj",
                            "attn.o_proj",
                            "attn.c_proj",
                            "self_attention.dense",
                            "norm_attn_norm.attn.out_proj",
                            "mixer.o_proj",
                        ],
                        wide(d.hidden, context),
                    )
                }
            }
            Role::QueryNorm | Role::KeyNorm => {
                let bases: &[&str] = if role == Role::QueryNorm {
                    &[
                        "self_attn.q_norm",
                        "self_attn.query_layernorm",
                        "self_attn.q_layernorm",
                        "mixer.q_norm",
                    ]
                } else {
                    &[
                        "self_attn.k_norm",
                        "self_attn.key_layernorm",
                        "self_attn.k_layernorm",
                        "mixer.k_norm",
                    ]
                };
                let heads = if role == Role::QueryNorm {
                    d.heads
                } else {
                    d.kv_heads
                };
                let mut sources = plain(bases, vec![d.head_dim]);
                sources.extend(bases.iter().map(|base| {
                    Source::whole(&named(base), vec![1, d.head_dim])
                }));
                sources.extend(bases.iter().map(|base| {
                    Source::whole(&named(base), vec![heads, d.head_dim])
                }));
                sources.extend(bases.iter().map(|base| {
                    Source::whole(&named(base), vec![heads * d.head_dim])
                }));
                sources
            }
            Role::QueryLatent => plain(
                &["self_attn.q_a_proj", "self_attn.q_down_proj"],
                vec![d.query_latent, d.hidden],
            ),
            Role::QueryLatentNorm => plain(
                &["self_attn.q_a_layernorm", "self_attn.q_norm"],
                vec![d.query_latent],
            ),
            Role::QueryWide => plain(
                &["self_attn.q_b_proj", "self_attn.q_up_proj"],
                vec![query, d.query_latent],
            ),
            Role::AltUpRouter => plain(
                &["altup.modality_router"],
                vec![d.altup_inputs, d.hidden],
            ),
            Role::AltUpRouterNorm => {
                plain(&["altup.router_norm"], vec![d.hidden])
            }
            Role::AltUpPrediction => plain(
                &["altup.prediction_coefs"],
                vec![d.altup_inputs * d.altup_inputs, d.altup_inputs],
            ),
            Role::AltUpCorrection => plain(
                &["altup.correction_coefs"],
                vec![d.altup_inputs, d.altup_inputs],
            ),
            Role::AltUpOutputScale => {
                plain(&["altup.correct_output_scale"], vec![d.hidden])
            }
            Role::LaurelDown => {
                plain(&["laurel.linear_left"], vec![d.laurel_rank, d.hidden])
            }
            Role::LaurelUp => {
                plain(&["laurel.linear_right"], vec![d.hidden, d.laurel_rank])
            }
            Role::LaurelNorm => {
                plain(&["laurel.post_laurel_norm"], vec![d.hidden])
            }
            Role::PerLayerGate => plain(
                &["per_layer_input_gate"],
                vec![d.per_layer_hidden, d.hidden],
            ),
            Role::PerLayerOut => plain(
                &["per_layer_projection"],
                vec![d.hidden, d.per_layer_hidden],
            ),
            Role::PerLayerNorm => {
                plain(&["post_per_layer_input_norm"], vec![d.hidden])
            }
            Role::LatentDown => {
                let mut sources = plain(
                    &["self_attn.kv_a_proj"],
                    vec![d.latent, d.hidden],
                );
                sources.push(Source::blocks(
                    &named("self_attn.kv_a_proj_with_mqa"),
                    vec![d.latent + d.rope_dim, d.hidden],
                    &[(0, d.latent)],
                ));
                sources
            }
            Role::LatentNorm => plain(
                &["self_attn.kv_a_layernorm", "self_attn.kv_norm"],
                vec![d.latent],
            ),
            Role::RopeKey => {
                let mut sources = plain(
                    &["self_attn.k_rope_proj"],
                    vec![d.rope_dim, d.hidden],
                );
                sources.push(Source::blocks(
                    &named("self_attn.kv_a_proj_with_mqa"),
                    vec![d.latent + d.rope_dim, d.hidden],
                    &[(d.latent, d.rope_dim)],
                ));
                sources
            }
            Role::LatentKey | Role::LatentValue => {
                let nope = d.latent_nope();
                let stride = nope + d.value_dim;
                let (base, skip, take) = if role == Role::LatentKey {
                    ("self_attn.kv_b_proj_key", 0, nope)
                } else {
                    ("self_attn.kv_b_proj_value", nope, d.value_dim)
                };
                let mut sources =
                    plain(&[base], vec![d.heads * take, d.latent]);
                let blocks: Vec<(usize, usize)> = (0..d.heads)
                    .map(|head| (head * stride + skip, take))
                    .collect();
                sources.push(Source::blocks(
                    &named("self_attn.kv_b_proj"),
                    vec![d.heads * stride, d.latent],
                    &blocks,
                ));
                sources
            }
            Role::Sink => {
                plain(&["self_attn.sinks", "self_attn.sink"], vec![d.heads])
            }
            Role::Router => {
                let mut sources = plain(
                    &[
                        "mlp.gate",
                        "mlp.router",
                        "block_sparse_moe.gate",
                        "block_sparse_moe.router.layer",
                        "feed_forward.router",
                        "feed_forward.gate",
                        "ffn.router.layer",
                        "mixer.gate",
                    ],
                    wide(d.experts, d.hidden),
                );
                if bias {
                    for base in [
                        "mlp.gate.e_score_correction_bias",
                        "mixer.gate.e_score_correction_bias",
                        "feed_forward.expert_bias",
                        "mlp.expert_bias",
                    ] {
                        sources.insert(
                            0,
                            Source::whole(base, vec![d.experts]),
                        );
                    }
                }
                sources
            }
            Role::Forget | Role::Intake | Role::Carry | Role::Release => {
                let slot = match role {
                    Role::Forget => 0,
                    Role::Intake => 1,
                    Role::Carry => 2,
                    _ => 3,
                };
                let bases: &[&str] = match role {
                    Role::Forget => {
                        &["self_attn.forget_proj", "linear_attn.forget_proj"]
                    }
                    Role::Intake => {
                        &["self_attn.input_proj", "linear_attn.input_proj"]
                    }
                    Role::Carry => {
                        &["self_attn.value_proj", "linear_attn.value_proj"]
                    }
                    _ => &[
                        "self_attn.gate_proj",
                        "linear_attn.gate_proj",
                        "conv.gate_proj",
                    ],
                };
                let mut sources = plain(bases, vec![d.hidden, d.hidden]);
                sources.push(Source::blocks(
                    &named("linear_attn.in_proj_qkvz"),
                    vec![4 * d.hidden, d.hidden],
                    &[(slot * d.hidden, d.hidden)],
                ));
                if slot < 3 {
                    sources.push(Source::blocks(
                        &named("conv.in_proj"),
                        vec![3 * d.hidden, d.hidden],
                        &[(slot * d.hidden, d.hidden)],
                    ));
                }
                sources
            }
            Role::LinearQkvz => plain(
                &["linear_attn.in_proj_qkvz"],
                vec![d.linear_qkvz_width(), d.hidden],
            ),
            Role::LinearBa => plain(
                &["linear_attn.in_proj_ba"],
                vec![d.linear_ba_width(), d.hidden],
            ),
            Role::LinearConv => plain(
                &["linear_attn.conv1d"],
                vec![d.linear_conv_width(), 1, d.conv_kernel],
            ),
            Role::LinearA => {
                plain(&["linear_attn.A_log"], vec![d.linear_value_heads])
            }
            Role::LinearDt => {
                plain(&["linear_attn.dt_bias"], vec![d.linear_value_heads])
            }
            Role::LinearNorm => plain(
                &["linear_attn.norm"],
                vec![d.linear_value_head_dim],
            ),
            Role::LinearOut => plain(
                &["linear_attn.out_proj"],
                vec![d.hidden, d.linear_value_width()],
            ),
            Role::ScanIn => plain(
                &["mixer.in_proj"],
                vec![d.scan_input_width(), d.hidden],
            ),
            Role::ScanConv => {
                if bias {
                    plain(&["mixer.conv1d"], vec![d.scan_conv_width()])
                } else {
                    plain(
                        &["mixer.conv1d"],
                        vec![d.scan_conv_width(), 1, d.conv_kernel],
                    )
                }
            }
            Role::ScanA => plain(&["mixer.A_log"], vec![d.linear_value_heads]),
            Role::ScanD => plain(&["mixer.D"], vec![d.linear_value_heads]),
            Role::ScanDt => {
                plain(&["mixer.dt_bias"], vec![d.linear_value_heads])
            }
            Role::ScanNorm => plain(
                &["mixer.norm"],
                vec![d.linear_value_width() / d.state_groups.max(1)],
            ),
            Role::ScanOut => plain(
                &["mixer.out_proj"],
                vec![d.hidden, d.linear_value_width()],
            ),
            Role::ShortConvIn => {
                plain(&["conv.in_proj"], vec![3 * d.hidden, d.hidden])
            }
            Role::ShortConvKernel => {
                if bias {
                    plain(&["conv.conv"], vec![d.hidden])
                } else {
                    plain(&["conv.conv"], vec![d.hidden, 1, d.conv_kernel])
                }
            }
            Role::ShortConvOut => {
                plain(&["conv.out_proj"], vec![d.hidden, d.hidden])
            }
            Role::CrossQuery => {
                plain(&["cross_attn.q_proj"], wide(query, d.hidden))
            }
            Role::CrossKey => {
                plain(&["cross_attn.k_proj"], wide(key, d.hidden))
            }
            Role::CrossValue => {
                plain(&["cross_attn.v_proj"], wide(value, d.hidden))
            }
            Role::CrossOutput => plain(
                &["cross_attn.o_proj"],
                wide(d.hidden, d.context_width()),
            ),
            Role::CrossQueryNorm => {
                plain(&["cross_attn.q_norm"], vec![d.head_dim])
            }
            Role::CrossKeyNorm => {
                plain(&["cross_attn.k_norm"], vec![d.head_dim])
            }
            Role::CrossAttentionGate => {
                plain(&["cross_attn_attn_gate"], vec![1])
            }
            Role::CrossBranchGate => {
                plain(&["cross_attn_mlp_gate"], vec![1])
            }
            Role::SharedGate => {
                let mut sources = plain(
                    &[
                        "mlp.shared_expert_gate",
                        "mlp.shared_experts.gate",
                        "feed_forward.shared_expert_gate",
                    ],
                    vec![1, d.hidden],
                );
                sources.extend(plain(
                    &[
                        "mlp.shared_expert_gate",
                        "feed_forward.shared_expert_gate",
                    ],
                    vec![d.hidden],
                ));
                sources
            }
            Role::Up(branch) | Role::Gate(branch) | Role::Down(branch) => {
                self.branch_parts(role, branch, suffix, weight, bias, interior)
            }
        };
        sources
    }

    /// The published tensors one feed-forward projection answers to.
    #[expect(clippy::too_many_arguments, reason = "one branch descriptor")]
    fn branch_parts(
        &self,
        role: Role,
        branch: Branch,
        suffix: &str,
        weight: bool,
        bias: bool,
        interior: usize,
    ) -> Vec<Source> {
        let d = self.dimensions;
        let encoder = self.encoder();
        let named = |base: &str| -> String {
            if suffix.is_empty() {
                base.to_owned()
            } else {
                format!("{base}.{suffix}")
            }
        };
        let wide = |rows: usize, columns: usize| -> Vec<usize> {
            if bias { vec![rows] } else { vec![rows, columns] }
        };
        let down = matches!(role, Role::Down(_));
        let shape = if down {
            wide(d.hidden, interior)
        } else {
            wide(interior, d.hidden)
        };
        let fused = if down { 0 } else { usize::from(matches!(role, Role::Up(_))) };
        let mut sources = Vec::new();
        match branch {
            Branch::Dense => {
                let bases: &[&str] = match role {
                    Role::Up(_) if encoder => &["intermediate.dense"],
                    Role::Up(_) => &[
                        "mlp.up_proj",
                        "mlp.c_fc",
                        "mlp.fc1",
                        "mlp.dense_h_to_4h",
                        "feed_forward.up_proj",
                        "feed_forward.w3",
                        "mixer.up_proj",
                    ],
                    Role::Gate(_) => &[
                        "mlp.gate_proj",
                        "mlp.w1",
                        "feed_forward.gate_proj",
                        "feed_forward.w1",
                        "mixer.gate_proj",
                    ],
                    _ if encoder => &["output.dense"],
                    _ => &[
                        "mlp.down_proj",
                        "mlp.c_proj",
                        "mlp.fc2",
                        "mlp.dense_4h_to_h",
                        "feed_forward.down_proj",
                        "feed_forward.w2",
                        "mixer.down_proj",
                    ],
                };
                sources.extend(
                    bases
                        .iter()
                        .map(|base| Source::whole(&named(base), shape.clone())),
                );
                if !down {
                    for base in ["mlp.gate_up_proj", "mlp.dense_h_to_4h"] {
                        sources.push(Source::blocks(
                            &named(base),
                            wide(2 * interior, d.hidden),
                            &[(fused * interior, interior)],
                        ));
                    }
                }
            }
            Branch::Shared => {
                let part = match role {
                    Role::Up(_) => "up_proj",
                    Role::Gate(_) => "gate_proj",
                    _ => "down_proj",
                };
                for prefix in [
                    "mlp.shared_expert",
                    "mlp.shared_experts",
                    "feed_forward.shared_expert",
                    "feed_forward.shared_experts",
                    "mixer.shared_experts",
                ] {
                    sources.push(Source::whole(
                        &named(&format!("{prefix}.{part}")),
                        shape.clone(),
                    ));
                }
                if down {
                    sources.push(Source::whole(
                        &named("block_sparse_moe.shared_mlp.output_linear"),
                        shape.clone(),
                    ));
                } else {
                    sources.push(Source::blocks(
                        &named("block_sparse_moe.shared_mlp.input_linear"),
                        wide(2 * interior, d.hidden),
                        &[(fused * interior, interior)],
                    ));
                }
            }
            Branch::Expert(slot) => {
                let part = match role {
                    Role::Up(_) => ("up_proj", "w3"),
                    Role::Gate(_) => ("gate_proj", "w1"),
                    _ => ("down_proj", "w2"),
                };
                for prefix in [
                    "mlp.experts",
                    "block_sparse_moe.experts",
                    "feed_forward.experts",
                    "mixer.experts",
                ] {
                    for name in [part.0, part.1] {
                        sources.push(Source::whole(
                            &named(&format!("{prefix}.{slot}.{name}")),
                            shape.clone(),
                        ));
                    }
                }
                sources.push(Source::whole(
                    &named(&format!("experts.mlp.{slot}.{}", part.0)),
                    shape.clone(),
                ));
                if down {
                    sources.push(Source::stack(
                        &named("block_sparse_moe.output_linear"),
                        vec![d.experts, d.hidden, interior],
                        slot,
                        &[(0, d.hidden)],
                    ));
                } else {
                    sources.push(Source::stack(
                        &named("block_sparse_moe.input_linear"),
                        vec![d.experts, 2 * interior, d.hidden],
                        slot,
                        &[(fused * interior, interior)],
                    ));
                }
                if bias {
                    // Stacked expert bias tables the fused routers publish,
                    // one row per expert.
                    if down {
                        for base in [
                            "mlp.experts.down_proj_bias",
                            "feed_forward.experts.down_proj_bias",
                        ] {
                            sources.push(Source::blocks(
                                base,
                                vec![d.experts, d.hidden],
                                &[(slot, 1)],
                            ));
                        }
                    } else {
                        for base in [
                            "mlp.experts.gate_up_proj_bias",
                            "feed_forward.experts.gate_up_proj_bias",
                        ] {
                            sources.push(Source::column_block(
                                base,
                                vec![d.experts, 2 * interior],
                                slot * 2 * interior,
                                1,
                                2 * interior,
                                fused,
                                2,
                                interior,
                            ));
                            sources.push(Source::column_block(
                                base,
                                vec![d.experts, 2 * interior],
                                slot * 2 * interior,
                                1,
                                2 * interior,
                                fused * interior,
                                1,
                                interior,
                            ));
                        }
                    }
                }
                if weight {
                    // Stacked expert tables the fused routers publish, which
                    // store one matrix per expert with the columns the branch
                    // reads as its rows.
                    if down {
                        for base in [
                            "mlp.experts.down_proj",
                            "feed_forward.experts.down_proj",
                        ] {
                            sources.push(Source::columns(
                                base,
                                vec![d.experts, interior, d.hidden],
                                Some(slot),
                                0,
                                1,
                                d.hidden,
                            ));
                        }
                        sources.push(Source::column_block(
                            "ffn.experts.mlp.w2",
                            vec![d.experts * interior, d.hidden],
                            slot * interior * d.hidden,
                            interior,
                            d.hidden,
                            0,
                            1,
                            d.hidden,
                        ));
                    } else {
                        sources.push(Source::columns(
                            "mlp.experts.gate_up_proj",
                            vec![d.experts, d.hidden, 2 * interior],
                            Some(slot),
                            fused,
                            2,
                            interior,
                        ));
                        sources.push(Source::columns(
                            "feed_forward.experts.gate_up_proj",
                            vec![d.experts, d.hidden, 2 * interior],
                            Some(slot),
                            fused * interior,
                            1,
                            interior,
                        ));
                        let dbrx = if fused == 0 { "w1" } else { "v1" };
                        sources.push(Source::blocks(
                            &format!("ffn.experts.mlp.{dbrx}"),
                            vec![d.experts * interior, d.hidden],
                            &[(slot * interior, interior)],
                        ));
                    }
                }
            }
        }
        sources
    }

    /// The BF16 shape one role and suffix carry under the run dimensions.
    fn layer_shape(
        &self,
        role: Role,
        suffix: &str,
        interior: usize,
    ) -> NpuResult<Vec<usize>> {
        let d = self.dimensions;
        let bias = suffix == "bias";
        Ok(match role {
            Role::InputNorm
            | Role::PostAttentionNorm
            | Role::PreFeedforwardNorm
            | Role::PostFeedforwardNorm => vec![d.hidden],
            Role::Query | Role::QueryGate => {
                if bias {
                    vec![d.query_width()]
                } else {
                    vec![d.query_width(), d.hidden]
                }
            }
            Role::Key => {
                if bias {
                    vec![d.key_width()]
                } else {
                    vec![d.key_width(), d.hidden]
                }
            }
            Role::Value => {
                if bias {
                    vec![d.value_width()]
                } else {
                    vec![d.value_width(), d.hidden]
                }
            }
            Role::Output => {
                if bias {
                    vec![d.hidden]
                } else {
                    vec![d.hidden, d.context_width()]
                }
            }
            Role::QueryNorm => vec![d.heads * d.head_dim],
            Role::KeyNorm => vec![d.kv_heads * d.head_dim],
            Role::QueryLatent => vec![d.query_latent, d.hidden],
            Role::QueryLatentNorm => vec![d.query_latent],
            Role::QueryWide => vec![d.query_width(), d.query_latent],
            Role::AltUpRouter => vec![d.altup_inputs, d.hidden],
            Role::AltUpPrediction => {
                vec![d.altup_inputs * d.altup_inputs, d.altup_inputs]
            }
            Role::AltUpCorrection => vec![d.altup_inputs, d.altup_inputs],
            Role::AltUpRouterNorm
            | Role::AltUpOutputScale
            | Role::LaurelNorm
            | Role::PerLayerNorm => vec![d.hidden],
            Role::LaurelDown => vec![d.laurel_rank, d.hidden],
            Role::LaurelUp => vec![d.hidden, d.laurel_rank],
            Role::PerLayerGate => vec![d.per_layer_hidden, d.hidden],
            Role::PerLayerOut => vec![d.hidden, d.per_layer_hidden],
            Role::LatentDown => vec![d.latent, d.hidden],
            Role::LatentNorm => vec![d.latent],
            Role::LatentKey => {
                vec![d.heads * d.latent_nope(), d.latent]
            }
            Role::LatentValue => vec![d.heads * d.value_dim, d.latent],
            Role::RopeKey => vec![d.rope_dim, d.hidden],
            Role::Sink => vec![d.heads],
            Role::Router => {
                if bias {
                    vec![d.experts]
                } else {
                    vec![d.experts, d.hidden]
                }
            }
            Role::Forget | Role::Intake | Role::Carry | Role::Release => {
                vec![d.hidden, d.hidden]
            }
            Role::LinearQkvz => vec![d.linear_qkvz_width(), d.hidden],
            Role::LinearBa => vec![d.linear_ba_width(), d.hidden],
            Role::LinearConv => {
                vec![d.linear_conv_width(), d.conv_kernel]
            }
            Role::LinearA | Role::LinearDt | Role::ScanA | Role::ScanD
            | Role::ScanDt => vec![d.linear_value_heads],
            Role::LinearNorm => vec![d.linear_value_head_dim],
            Role::LinearOut | Role::ScanOut => {
                vec![d.hidden, d.linear_value_width()]
            }
            Role::ScanIn => vec![d.scan_input_width(), d.hidden],
            Role::ScanConv => {
                if bias {
                    vec![d.scan_conv_width()]
                } else {
                    vec![d.scan_conv_width(), d.conv_kernel]
                }
            }
            Role::ScanNorm => {
                vec![d.linear_value_width() / d.state_groups.max(1)]
            }
            Role::ShortConvIn => vec![3 * d.hidden, d.hidden],
            Role::ShortConvKernel => {
                if bias {
                    vec![d.hidden]
                } else {
                    vec![d.hidden, d.conv_kernel]
                }
            }
            Role::ShortConvOut => vec![d.hidden, d.hidden],
            Role::CrossQuery => vec![d.query_width(), d.hidden],
            Role::CrossKey => vec![d.key_width(), d.hidden],
            Role::CrossValue => vec![d.value_width(), d.hidden],
            Role::CrossOutput => vec![d.hidden, d.context_width()],
            Role::CrossQueryNorm | Role::CrossKeyNorm => vec![d.head_dim],
            Role::CrossAttentionGate | Role::CrossBranchGate => vec![1],
            Role::SharedGate => vec![d.hidden],
            Role::Up(_) | Role::Gate(_) => {
                if bias {
                    vec![interior]
                } else {
                    vec![interior, d.hidden]
                }
            }
            Role::Down(_) => {
                if bias {
                    vec![d.hidden]
                } else {
                    vec![d.hidden, interior]
                }
            }
        })
    }

    /// The published sources and BF16 shape one canonical name resolves to.
    fn request(
        &self,
        canonical: &str,
    ) -> NpuResult<(Vec<Source>, Vec<usize>)> {
        let d = self.dimensions;
        if let Some(rest) = canonical.strip_prefix("layers.") {
            let (index, tail) = rest.split_once('.').ok_or(
                NpuError::Invalid("a layer tensor name carries its index"),
            )?;
            let layer: usize = index.parse().map_err(|_| {
                NpuError::Invalid("a layer tensor index reads as a number")
            })?;
            let (body, suffix) = match tail.rsplit_once('.') {
                Some((body, last)) if last == "weight" || last == "bias" => {
                    (body, last)
                }
                _ => (tail, ""),
            };
            let (branch, key) = if let Some(rest) =
                body.strip_prefix("expert.")
            {
                let (slot, part) = rest.split_once('.').ok_or(
                    NpuError::Invalid("an expert tensor name carries its slot"),
                )?;
                let slot: usize = slot.parse().map_err(|_| {
                    NpuError::Invalid("an expert slot reads as a number")
                })?;
                (Branch::Expert(slot), part)
            } else if let Some(rest) = body.strip_prefix("shared.") {
                (Branch::Shared, rest)
            } else {
                (Branch::Dense, body)
            };
            let role = self.role(branch, key)?;
            let interior = self.interior(layer, branch);
            let parts = self.layer_parts(role, suffix, interior);
            let block = layer;
            let mut sources = Vec::with_capacity(parts.len() * 6);
            for prefix in self.layer_prefixes() {
                for part in &parts {
                    let mut source = part.clone();
                    source.name = format!("{prefix}.{block}.{}", part.name);
                    sources.push(source);
                }
            }
            return Ok((sources, self.layer_shape(role, suffix, interior)?));
        }
        match canonical {
            "embed_tokens" => {
                let shape = vec![d.vocab, d.hidden];
                Ok((embedding_sources(&shape), shape))
            }
            "lm_head" => {
                let shape = vec![d.vocab, d.hidden];
                Ok((
                    if self.tied {
                        embedding_sources(&shape)
                    } else {
                        head_sources(&shape)
                    },
                    shape,
                ))
            }
            "lm_head.bias" => {
                let shape = vec![d.vocab];
                Ok((
                    vec![
                        Source::whole("lm_head.bias", shape.clone()),
                        Source::whole("output.bias", shape.clone()),
                        Source::whole("cls.predictions.bias", shape.clone()),
                        Source::whole(
                            "cls.predictions.decoder.bias",
                            shape.clone(),
                        ),
                    ],
                    shape,
                ))
            }
            "token_type_embedding" => {
                let shape = vec![d.segments.max(1), d.hidden];
                Ok((segment_sources(&shape), shape))
            }
            "embedding_norm.weight" => {
                let shape = vec![d.hidden];
                Ok((embedding_norm_sources("weight", &shape), shape))
            }
            "embedding_norm.bias" => {
                let shape = vec![d.hidden];
                Ok((embedding_norm_sources("bias", &shape), shape))
            }
            "head_transform.weight" => {
                let shape = vec![d.hidden, d.hidden];
                Ok((head_transform_sources("weight", &shape), shape))
            }
            "head_transform.bias" => {
                let shape = vec![d.hidden];
                Ok((head_transform_sources("bias", &shape), shape))
            }
            "per_layer_embedding" => {
                let shape = vec![d.vocab_per_layer, d.per_layer_width()];
                Ok((
                    vec![
                        Source::whole(
                            "model.embed_tokens_per_layer.weight",
                            shape.clone(),
                        )
                        .opened(),
                        Source::whole(
                            "model.language_model.embed_tokens_per_layer.weight",
                            shape.clone(),
                        )
                        .opened(),
                    ],
                    shape,
                ))
            }
            "per_layer_projection_in.weight" => {
                let shape = vec![d.per_layer_width(), d.hidden];
                Ok((
                    vec![Source::whole(
                        "model.per_layer_model_projection.weight",
                        shape.clone(),
                    )],
                    shape,
                ))
            }
            "per_layer_projection_norm.weight" => {
                let shape = vec![d.per_layer_hidden];
                Ok((
                    vec![Source::whole(
                        "model.per_layer_projection_norm.weight",
                        shape.clone(),
                    )],
                    shape,
                ))
            }
            "position_embedding" => {
                let shape = vec![d.max_positions, d.hidden];
                Ok((position_sources(&shape), shape))
            }
            "final_norm.weight" => {
                let shape = vec![d.hidden];
                Ok((final_sources("weight", &shape), shape))
            }
            "final_norm.bias" => {
                let shape = vec![d.hidden];
                Ok((final_sources("bias", &shape), shape))
            }
            other => {
                let shape = vec![d.hidden, d.hidden];
                for (canonical, published) in [
                    ("altup_projection", "model.altup_projections"),
                    ("altup_unembed", "model.altup_unembed_projections"),
                ] {
                    if let Some(rest) = other
                        .strip_prefix(canonical)
                        .and_then(|rest| rest.strip_prefix('.'))
                        .and_then(|rest| rest.strip_suffix(".weight"))
                        && rest.parse::<usize>().is_ok()
                    {
                        return Ok((
                            vec![Source::whole(
                                &format!("{published}.{rest}.weight"),
                                shape.clone(),
                            )],
                            shape,
                        ));
                    }
                }
                Err(NpuError::Invalid(
                    "the decoder named a tensor outside the naming table",
                ))
            }
        }
    }

    /// The BF16 values one located source answers with, in canonical order.
    fn gather(
        &mut self,
        source: &Source,
        file: &str,
        start: u64,
    ) -> NpuResult<Vec<u16>> {
        let mut values = Vec::with_capacity(source.values());
        for &(first, count) in &source.ranges {
            let offset = u64::try_from(first.checked_mul(2).ok_or(
                NpuError::Invalid("a tensor extent exceeds host addressing"),
            )?)
            .map_err(|_| {
                NpuError::Invalid("a tensor extent exceeds host addressing")
            })?;
            values.extend(self.weights.read(file, start + offset, count)?);
        }
        Ok(match source.layout {
            Layout::Rows => values,
            Layout::Columns {
                rows,
                columns,
                first,
                stride,
                take,
            } => {
                let mut taken = Vec::with_capacity(rows * take);
                for index in 0..take {
                    let column = first + index * stride;
                    for row in 0..rows {
                        let value = values
                            .get(row * columns + column)
                            .copied()
                            .ok_or(NpuError::Invalid(
                                "a stored transpose leaves its tensor",
                            ))?;
                        taken.push(value);
                    }
                }
                taken
            }
        })
    }

    /// The per-head normalization weights one checkpoint publishes as a
    /// separate tensor per head, concatenated in head order.
    fn stacked(&mut self, canonical: &str) -> NpuResult<Option<Vec<u16>>> {
        let d = self.dimensions;
        let Some(rest) = canonical.strip_prefix("layers.") else {
            return Ok(None);
        };
        let Some((index, tail)) = rest.split_once('.') else {
            return Ok(None);
        };
        let Ok(layer) = index.parse::<usize>() else {
            return Ok(None);
        };
        let (base, heads) = match tail {
            "q_norm.weight" => ("q_layernorm", d.heads),
            "k_norm.weight" => ("k_layernorm", d.kv_heads),
            _ => return Ok(None),
        };
        let block = layer;
        for prefix in self.layer_prefixes() {
            let mut values = Vec::with_capacity(heads * d.head_dim);
            let mut whole = true;
            for head in 0..heads {
                let name = format!(
                    "{prefix}.{block}.self_attn.{base}.norms.{head}.weight"
                );
                let source = Source::whole(&name, vec![d.head_dim]);
                match self.resolve(std::slice::from_ref(&source))? {
                    Some((_, file, start)) => {
                        values.extend(self.gather(&source, &file, start)?);
                    }
                    None => {
                        whole = false;
                        break;
                    }
                }
            }
            if whole && !values.is_empty() {
                return Ok(Some(values));
            }
        }
        Ok(None)
    }

    /// The first source that the checkpoint carries with the canonical shape.
    fn resolve(
        &mut self,
        sources: &[Source],
    ) -> NpuResult<Option<(usize, String, u64)>> {
        for (index, source) in sources.iter().enumerate() {
            if let Some((file, start, _)) =
                self.weights.locate(&source.name, &source.shape, source.open)?
            {
                return Ok(Some((index, file, start)));
            }
        }
        Ok(None)
    }

    /// The BF16 rows one canonical name resolves to, streamed from the shard
    /// that carries the first source whose shape matches.
    fn fetch(
        &mut self,
        canonical: &str,
        required: bool,
    ) -> NpuResult<Option<Vec<u16>>> {
        if let Some(values) = self.cache.get(canonical) {
            return Ok(Some(values.clone()));
        }
        let (sources, shape) = self.request(canonical)?;
        if let Some((index, file, start)) = self.resolve(&sources)? {
            let source = sources[index].clone();
            let values = self.gather(&source, &file, start)?;
            let count = values.len();
            if count <= CACHE_ENTRY
                && self.cached.saturating_add(count) <= CACHE_TOTAL
            {
                self.cached += count;
                self.cache.insert(canonical.to_owned(), values.clone());
            }
            return Ok(Some(values));
        }
        if let Some(values) = self.stacked(canonical)? {
            return Ok(Some(values));
        }
        if required {
            self.detail = Some(format!(
                "the checkpoint carries no BF16 {shape:?} tensor for \
                 {canonical}; the {} naming table asked for {}",
                self.family,
                names(&sources)
            ));
            return Err(NpuError::Invalid(
                "the checkpoint lacks a tensor the architecture reads",
            ));
        }
        Ok(None)
    }

    /// One row of a table the checkpoint stores as a single matrix.
    fn row(
        &mut self,
        canonical: &str,
        index: usize,
        width: usize,
        rows: usize,
    ) -> NpuResult<Vec<u16>> {
        if index >= rows || width == 0 {
            return Err(NpuError::Invalid(
                "a table row index leaves the checkpoint table",
            ));
        }
        let (sources, shape) = self.request(canonical)?;
        let offset = u64::try_from(
            index
                .checked_mul(width)
                .and_then(|values| values.checked_mul(2))
                .ok_or(NpuError::Invalid(
                    "a table row offset exceeds host addressing",
                ))?,
        )
        .map_err(|_| {
            NpuError::Invalid("a table row offset exceeds host addressing")
        })?;
        if let Some((_, file, start)) = self.resolve(&sources)? {
            return self.weights.read(&file, start + offset, width);
        }
        self.detail = Some(format!(
            "the checkpoint carries no BF16 {shape:?} table for {canonical}; \
             the {} naming table asked for {}",
            self.family,
            names(&sources)
        ));
        Err(NpuError::Invalid(
            "the checkpoint lacks a table the architecture reads",
        ))
    }
}

/// The published names one candidate list asked for, in one line.
fn names(sources: &[Source]) -> String {
    sources
        .iter()
        .map(|source| source.name.clone())
        .collect::<Vec<_>>()
        .join(", ")
}

impl decoder::Weights for Checkpoint {
    fn tensor(&mut self, name: &str) -> NpuResult<Vec<f32>> {
        let rows = self.fetch(name, true)?.ok_or(NpuError::Invalid(
            "a required tensor answered as absent",
        ))?;
        Ok(widen(&rows))
    }

    fn optional(&mut self, name: &str) -> NpuResult<Option<Vec<f32>>> {
        Ok(self.fetch(name, false)?.map(|rows| widen(&rows)))
    }

    fn rows(&mut self, name: &str) -> NpuResult<Vec<u16>> {
        self.fetch(name, true)?.ok_or(NpuError::Invalid(
            "a required matrix answered as absent",
        ))
    }

    fn embedding(
        &mut self,
        token: usize,
        hidden: usize,
    ) -> NpuResult<Vec<f32>> {
        let vocab = self.dimensions.vocab;
        let rows = self.row("embed_tokens", token, hidden, vocab)?;
        Ok(widen(&rows))
    }

    fn position(
        &mut self,
        position: usize,
        hidden: usize,
    ) -> NpuResult<Vec<f32>> {
        let rows = self.dimensions.max_positions;
        let values = self.row("position_embedding", position, hidden, rows)?;
        Ok(widen(&values))
    }

    fn segment(
        &mut self,
        segment: usize,
        hidden: usize,
    ) -> NpuResult<Vec<f32>> {
        let rows = self.dimensions.segments;
        let values = self.row("token_type_embedding", segment, hidden, rows)?;
        Ok(widen(&values))
    }

    fn per_layer_embedding(
        &mut self,
        token: usize,
        width: usize,
    ) -> NpuResult<Vec<f32>> {
        let rows = self.dimensions.vocab_per_layer;
        let values = self.row("per_layer_embedding", token, width, rows)?;
        Ok(widen(&values))
    }
}

/// The lowercase alphanumeric core of one family label.
fn compact(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// HuggingFace model types whose compacted form differs from the Ollama
/// family label the architecture table records.
const FAMILY_ALIASES: [(&str, &str); 21] = [
    ("gpt_bigcode", "starcoder"),
    ("phi", "phi2"),
    ("cohere", "command-r"),
    ("glm", "chatglm"),
    ("glm4v_text", "glmocr"),
    ("glm4_moe", "glm4moelite"),
    ("deepseek_v2", "deepseek2"),
    ("deepseek_v3", "deepseek2"),
    ("deepseek_vl_v2", "deepseekocr"),
    ("gemma3_text", "gemma3"),
    ("mistral", "mistral3"),
    ("llama4_text", "llama4"),
    ("qwen2_vl", "qwen25vl"),
    ("mixtral", "qwen3moe"),
    ("olmo", "olmo2"),
    ("granitemoeshared", "granitemoe"),
    ("mllama_text_model", "mllama"),
    ("qwen2_5_vl_text", "qwen25vl"),
    ("qwen3_vl_text", "qwen3vl"),
    ("gemma3n_text", "gemma3n"),
    ("nemotron_h", "nemotron_h_moe"),
];

/// The Ollama family label one HuggingFace model type selects, read from the
/// `catalog_families` table every architecture carries.
fn catalog_family(model_type: &str) -> Option<&'static str> {
    let direct = compact(model_type);
    for architecture in model::ARCHITECTURES.iter() {
        for family in architecture.catalog_families {
            if compact(family) == direct {
                return Some(family);
            }
        }
    }
    let alias = FAMILY_ALIASES
        .iter()
        .find(|(key, _)| *key == model_type)
        .map(|(_, value)| *value)?;
    let target = compact(alias);
    for architecture in model::ARCHITECTURES.iter() {
        for family in architecture.catalog_families {
            if compact(family) == target {
                return Some(family);
            }
        }
    }
    None
}

/// True when two architectures agree on every axis but the rotary scheme.
fn same_but_rotary(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.feed_forward == base.feed_forward
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// True when two architectures agree on every axis but the head layout.
fn same_but_attention(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.feed_forward == base.feed_forward
        && entry.rotary == base.rotary
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// The table entry that keeps every axis but takes `attention`.
fn with_attention(
    base: &'static model::Architecture,
    attention: AttentionShape,
) -> Option<&'static model::Architecture> {
    if base.attention == attention {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| {
            entry.attention == attention && same_but_attention(entry, base)
        })
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// True when two architectures agree on every axis but the mask.
fn same_but_mask(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.feed_forward == base.feed_forward
        && entry.rotary == base.rotary
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// The table entry that keeps every axis but takes `rotary`.
fn with_rotary(
    base: &'static model::Architecture,
    rotary: Rotary,
) -> Option<&'static model::Architecture> {
    if base.rotary == rotary {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| entry.rotary == rotary && same_but_rotary(entry, base))
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// The table entry that keeps every axis but takes `mask`.
fn with_mask(
    base: &'static model::Architecture,
    mask: Mask,
) -> Option<&'static model::Architecture> {
    if base.mask == mask {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| entry.mask == mask && same_but_mask(entry, base))
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// The rotary scheme one configured `rope_type` names.
fn rotary_for(kind: &str) -> Option<Rotary> {
    match kind {
        "longrope" | "long_rope" | "su" => Some(Rotary::LongRope),
        "default" => Some(Rotary::Default),
        "linear" => Some(Rotary::Linear),
        "llama3" => Some(Rotary::Llama3),
        "yarn" => Some(Rotary::YaRN),
        "dynamic" => Some(Rotary::DynamicNtk),
        _ => None,
    }
}

/// One decoder configuration, with the causal text section reading first.
struct Config {
    root: serde_json::Value,
    text: serde_json::Value,
}
impl Config {
    fn open(root: &Path) -> Result<Self> {
        let bytes = std::fs::read(root.join("config.json"))?;
        let root: serde_json::Value = serde_json::from_slice(&bytes)?;
        let text = root["text_config"].clone();
        Ok(Self { root, text })
    }

    fn value(&self, key: &str) -> &serde_json::Value {
        let candidate = &self.text[key];
        if candidate.is_null() {
            &self.root[key]
        } else {
            candidate
        }
    }

    fn integer(&self, keys: &[&str]) -> Option<usize> {
        for key in keys {
            let entry = self.value(key);
            if let Some(value) = entry.as_u64()
                && let Ok(value) = usize::try_from(value)
            {
                return Some(value);
            }
            // A per-layer list names one width for every layer, and the
            // decoder reads that width when every entry agrees.
            if let Some(list) = entry.as_array()
                && !list.is_empty()
                && let Some(first) = list[0].as_u64()
                && list.iter().all(|value| value.as_u64() == Some(first))
                && let Ok(value) = usize::try_from(first)
            {
                return Some(value);
            }
        }
        None
    }

    /// The decoder layers one configuration carries. A hybrid stack lists one
    /// block type per sub-layer, so its decoder layers span two blocks.
    fn layers(&self) -> Option<usize> {
        if let Some(count) =
            self.integer(&["num_hidden_layers", "num_layers", "n_layer", "n_layers"])
        {
            return Some(count);
        }
        // A stack that names its block kinds one by one carries one decoder
        // block per name, and the plan carries the part each block holds.
        let blocks = self.value("layers_block_type").as_array()?.len();
        (blocks > 0).then_some(blocks)
    }

    fn decimal(&self, keys: &[&str]) -> Option<f64> {
        for key in keys {
            if let Some(value) = self.value(key).as_f64() {
                return Some(value);
            }
        }
        None
    }

    fn flag(&self, key: &str) -> Option<bool> {
        self.value(key).as_bool()
    }

    /// True when the configuration counts its layers in sub-layer blocks, so
    /// one decoder layer spans an attention block and a feed-forward block.
    /// The rotary scaling object, under either published spelling. A
    /// configuration that carries one section per layer type answers with the
    /// section `layers` names, so the full-attention layers and the windowed
    /// layers each read their own frequency base.
    fn section(&self, layers: &str) -> serde_json::Value {
        let parameters = self.value("rope_parameters").clone();
        let root = if parameters.is_object() {
            parameters
        } else {
            self.value("rope_scaling").clone()
        };
        let section = &root[layers];
        if section.is_object() {
            return section.clone();
        }
        let other = &root["full_attention"];
        if other.is_object() {
            return other.clone();
        }
        root
    }

    /// The rotary scaling object the full-attention layers read.
    fn scaling(&self) -> serde_json::Value {
        self.section("full_attention")
    }

    /// The rotary scaling object the windowed layers read.
    fn local_scaling(&self) -> serde_json::Value {
        self.section("sliding_attention")
    }

    /// The published layer type list, one entry per decoder layer.
    fn layer_types(&self) -> Vec<String> {
        self.value("layer_types")
            .as_array()
            .or_else(|| self.value("layers_block_type").as_array())
            .map(|list| {
                list.iter()
                    .map(|entry| {
                        entry.as_str().unwrap_or_default().to_owned()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The block kinds a published stack names, one per decoder block. A
    /// configuration that names its layer kinds under one spelling alone
    /// answers that list for both readers.
    fn block_types(&self) -> Vec<String> {
        self.value("layers_block_type")
            .as_array()
            .or_else(|| self.value("layer_types").as_array())
            .map(|list| {
                list.iter()
                    .map(|entry| {
                        entry.as_str().unwrap_or_default().to_owned()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The count of layers one windowed and full attention pattern repeats
    /// over, which a configuration publishes under either spelling.
    fn sliding_pattern(&self) -> usize {
        self.integer(&["sliding_window_pattern", "_sliding_window_pattern"])
            .unwrap_or(0)
    }

    /// The layer indices one configuration names in a list of numbers.
    fn indices(&self, key: &str) -> Vec<usize> {
        self.value(key)
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| {
                        entry.as_u64().and_then(|v| usize::try_from(v).ok())
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// One rotary factor vector of the scaling object, narrowed to floats.
    fn factors(&self, key: &str) -> Option<Vec<f32>> {
        let scaling = self.scaling();
        let list = scaling[key].as_array()?;
        let mut values = Vec::with_capacity(list.len());
        for entry in list {
            let value = entry.as_f64()?;
            values.push(narrow(value, "rotary factor").ok()?);
        }
        Some(values)
    }
}

/// True when two architectures agree on every axis but the head
/// normalization.
fn same_but_head_norm(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.feed_forward == base.feed_forward
        && entry.rotary == base.rotary
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// The table entry that keeps every axis but takes `head_norm`.
fn with_head_norm(
    base: &'static model::Architecture,
    head_norm: HeadNorm,
) -> Option<&'static model::Architecture> {
    if base.head_norm == head_norm {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| {
            entry.head_norm == head_norm && same_but_head_norm(entry, base)
        })
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// True when two architectures agree on every axis but the bias placement.
fn same_but_projection_bias(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.feed_forward == base.feed_forward
        && entry.rotary == base.rotary
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
}

/// The table entry that keeps every axis but takes `projection_bias`.
fn with_projection_bias(
    base: &'static model::Architecture,
    projection_bias: ProjectionBias,
) -> Option<&'static model::Architecture> {
    if base.projection_bias == projection_bias {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| {
            entry.projection_bias == projection_bias
                && same_but_projection_bias(entry, base)
        })
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// True when two architectures agree on every axis but the residual
/// arrangement.
fn same_but_residual(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.feed_forward == base.feed_forward
        && entry.rotary == base.rotary
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// The table entry that keeps every axis but takes `residual`.
fn with_residual(
    base: &'static model::Architecture,
    residual: ResidualForm,
) -> Option<&'static model::Architecture> {
    if base.residual == residual {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| {
            entry.residual == residual && same_but_residual(entry, base)
        })
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// True when two architectures agree on every axis but the feed-forward
/// branch.
fn same_but_feed_forward(
    entry: &model::Architecture,
    base: &model::Architecture,
) -> bool {
    entry.attention == base.attention
        && entry.head_norm == base.head_norm
        && entry.normalization == base.normalization
        && entry.residual == base.residual
        && entry.rotary == base.rotary
        && entry.mask == base.mask
        && entry.attention_logits == base.attention_logits
        && entry.attention_scale == base.attention_scale
        && entry.embedding == base.embedding
        && entry.vocabulary_head == base.vocabulary_head
        && entry.logit_policy == base.logit_policy
        && entry.projection_bias == base.projection_bias
}

/// The table entry that keeps every axis but takes `feed_forward`.
fn with_feed_forward(
    base: &'static model::Architecture,
    feed_forward: FeedForward,
) -> Option<&'static model::Architecture> {
    if base.feed_forward == feed_forward {
        return Some(base);
    }
    let name = model::ARCHITECTURES
        .iter()
        .find(|entry| {
            entry.feed_forward == feed_forward
                && same_but_feed_forward(entry, base)
        })
        .map(|entry| entry.name)?;
    model::architecture(name)
}

/// One numeric field of the rotary scaling object.
fn scaled(scaling: &serde_json::Value, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(value) = scaling[key].as_f64() {
            return Some(value);
        }
    }
    None
}

/// The nearest float to one double, through its decimal form.
fn narrow(value: f64, name: &'static str) -> Result<f32> {
    let text = format!("{value:e}");
    let parsed: f32 = text.parse()?;
    if !parsed.is_finite() {
        return Err(format!("nonfinite model constant: {name}").into());
    }
    Ok(parsed)
}

/// The nearest brain float to one float, which the published scales round
/// through before they reach an activation.
fn brain_float(value: f32) -> f32 {
    let bits = value.to_bits();
    let carry = ((bits >> 16) & 1) + 0x7fff;
    f32::from_bits(bits.wrapping_add(carry) & 0xffff_0000)
}

/// The largest even width at or below `width * factor`.
fn scaled_width(width: usize, factor: f64) -> Result<usize> {
    if !factor.is_finite() || factor <= 0.0 || factor > 1.0 {
        return Err("rotary fraction leaves the unit interval".into());
    }
    let target = f64::from(u16::try_from(width)?) * factor;
    let mut chosen = 0;
    for candidate in 0..=width {
        if f64::from(u16::try_from(candidate)?) <= target + 1e-6 {
            chosen = candidate;
        }
    }
    let chosen = chosen - chosen % 2;
    if chosen == 0 {
        return Err("rotary width rounds to zero".into());
    }
    Ok(chosen)
}

/// Reject configurations whose shapes leave the accelerator decoder bounds.
/// Each elementwise stage builds one floating-point program over its whole
/// vector, so the widths below keep every program inside the compute value
/// budget and every contraction inside the streaming matrix limits.
fn check_bounds(
    architecture: &model::Architecture,
    d: &Dimensions,
    context: usize,
) -> Result<()> {
    if [d.hidden, d.layers, d.heads, d.kv_heads, d.head_dim, d.vocab]
        .contains(&0)
    {
        return Err("model dimensions must be positive".into());
    }
    if d.hidden > 4096 {
        return Err("hidden width outside direct decoder bounds".into());
    }
    if d.intermediate == 0 || d.intermediate > 10240 {
        return Err("feed-forward width outside direct decoder bounds".into());
    }
    if d.layers > 256 {
        return Err("layer count outside direct decoder bounds".into());
    }
    if d.vocab > 262144 {
        return Err("vocabulary outside direct decoder bounds".into());
    }
    if architecture.logit_policy == LogitPolicy::TanhSoftCap
        && d.vocab > 262_144
    {
        return Err(
            "a treated vocabulary projection outside direct decoder bounds"
                .into(),
        );
    }
    if d.head_dim % 2 != 0 || d.head_dim > 512 {
        return Err("head width outside direct decoder bounds".into());
    }
    if d.rope_dim == 0
        || d.rope_dim % 2 != 0
        || d.rope_dim > d.head_dim
    {
        return Err("rotary width outside direct decoder bounds".into());
    }
    if d.heads % d.kv_heads != 0 {
        return Err("query heads must group over key heads".into());
    }
    if d.query_width() > 6144 || d.key_width() > 6144 {
        return Err("projection width outside direct decoder bounds".into());
    }
    if context == 0 || context > CONTEXT {
        return Err(
            "prompt and generated tokens must fit a nonempty 1024-token context"
                .into(),
        );
    }
    if context.checked_mul(d.head_dim).is_none_or(|v| v > 262144) {
        return Err("attention context outside direct decoder bounds".into());
    }
    if architecture.feed_forward.routed() {
        if d.experts == 0 || d.experts > 256 {
            return Err("expert count outside direct decoder bounds".into());
        }
        if d.top_k == 0 || d.top_k > d.experts {
            return Err("routed expert count leaves the expert table".into());
        }
    }
    if architecture.attention == AttentionShape::MultiHeadLatent
        && (d.latent == 0 || d.latent > 4096 || d.rope_dim >= d.head_dim)
    {
        return Err("latent attention widths outside decoder bounds".into());
    }
    if architecture.mask.windows() && d.window == 0 {
        return Err("a windowed architecture carries its window".into());
    }
    if architecture.residual == ResidualForm::AltUpPerLayer {
        if d.altup_inputs < 2 || d.altup_inputs > 8 {
            return Err(
                "the parallel stream count outside decoder bounds".into()
            );
        }
        if d.laurel_rank == 0 || d.laurel_rank > d.hidden {
            return Err("the low-rank branch width outside bounds".into());
        }
        if d.per_layer_hidden == 0 || d.per_layer_hidden > d.hidden {
            return Err("the per-layer input width outside bounds".into());
        }
        if d.vocab_per_layer == 0 || d.vocab_per_layer > d.vocab {
            return Err("the per-layer input table outside bounds".into());
        }
        if d.kv_shared_layers >= d.layers {
            return Err("the shared key layer count leaves the stack".into());
        }
    }
    if architecture.attention == AttentionShape::MultiHeadLatent
        && d.query_latent > 4096
    {
        return Err("the query latent width outside decoder bounds".into());
    }
    if d.value_dim == 0 || d.value_dim > 512 || d.context_width() > 6144 {
        return Err("value head width outside direct decoder bounds".into());
    }
    if architecture.mixer == Mixer::GatedDelta
        && (d.linear_key_heads == 0
            || d.linear_value_heads == 0
            || d.linear_key_head_dim == 0
            || d.linear_value_head_dim == 0
            || d.linear_value_heads % d.linear_key_heads != 0
            || d.conv_kernel == 0
            || d.conv_kernel > 8)
    {
        return Err("gated delta widths outside decoder bounds".into());
    }
    if architecture.mixer == Mixer::SelectiveScan
        && (d.linear_value_heads == 0
            || d.linear_value_head_dim == 0
            || d.state_size == 0
            || d.state_groups == 0
            || d.linear_value_heads % d.state_groups != 0
            || d.linear_value_width() % d.state_groups != 0
            || d.conv_kernel == 0
            || d.conv_kernel > 8)
    {
        return Err("selective scan widths outside decoder bounds".into());
    }
    if architecture.mixer == Mixer::ShortConv
        && (d.conv_kernel == 0 || d.conv_kernel > 8)
    {
        return Err(
            "short convolution kernel outside decoder bounds".into()
        );
    }
    if architecture.mask == Mask::Chunked && d.chunk == 0 {
        return Err("a chunked mask carries its chunk width".into());
    }
    if architecture.embedding.segments() && d.segments == 0 {
        return Err(
            "an encoder embedding carries at least one segment row".into(),
        );
    }
    if architecture.rotary == Rotary::LearnedAbsolute
        && d.max_positions < context
    {
        return Err("the learned position table is shorter than the context"
            .into());
    }
    Ok(())
}

/// The model family one configuration names, together with the catalog label
/// the architecture table carries it under.
fn family_of(config: &Config) -> Result<(String, &'static str)> {
    let family = config
        .value("model_type")
        .as_str()
        .or_else(|| config.root["model_type"].as_str())
        .ok_or("missing model family")?
        .to_owned();
    let label = catalog_family(&family).ok_or(
        "the configuration names a family outside the architecture table",
    )?;
    Ok((family, label))
}

/// The decoder plan one published configuration selects, for a run that
/// reaches `context` positions. Every shape and every constant the forward
/// pass reads comes from `config.json`, and a configuration the decoder
/// cannot execute answers with the value that names what is missing.
fn plan_for(root: &Path, context: usize) -> Result<Plan> {

    let config = Config::open(root)?;
    let family = config
        .value("model_type")
        .as_str()
        .or_else(|| config.root["model_type"].as_str())
        .ok_or("missing model family")?
        .to_owned();
    let label = catalog_family(&family)
        .ok_or("the configuration names a family outside the architecture table")?;
    let base = model::architecture_for_family(label)
        .ok_or("the family label selects no architecture")?;

    // The published block type list names the mixer each block runs, and the
    // plan carries one answer per layer.
    let types = config.layer_types();
    let blocks = config.block_types();
    let crossed = config.indices("cross_attention_layers");

    // Shapes first: the rotary and mask refinements below read them.
    let hidden = config
        .integer(&["hidden_size", "n_embd", "d_model"])
        .ok_or("missing hidden width")?;
    let layers = config.layers().ok_or("missing layer count")?;
    let heads = config
        .integer(&["num_attention_heads", "n_head", "n_heads"])
        .ok_or("missing head count")?;
    let kv_heads = config
        .integer(&[
            "num_key_value_heads",
            "num_kv_heads",
            "multi_query_group_num",
        ])
        .unwrap_or(heads);
    let vocab = config.integer(&["vocab_size"]).ok_or("missing vocabulary")?;
    let head_dim = match base.attention {
        AttentionShape::MultiHeadLatent => {
            let nope = config
                .integer(&["qk_nope_head_dim"])
                .ok_or("missing latent score width")?;
            let rope = config
                .integer(&["qk_rope_head_dim"])
                .ok_or("missing latent rotary width")?;
            nope + rope
        }
        _ => config
            .integer(&["head_dim"])
            .unwrap_or(hidden / heads.max(1)),
    };
    let scaling = config.scaling();

    // Rotary and mask refinement: the family selects the block layout, and the
    // configuration selects the position encoding and the attention span
    // inside that layout. Both answers come from the architecture table.
    let partial = config
        .decimal(&["partial_rotary_factor"])
        .or_else(|| scaled(&scaling, &["partial_rotary_factor"]))
        .unwrap_or(1.0);
    // Head layout first: a configuration that gives every query head its own
    // key and value head reads the multi-head entry of the same block layout,
    // and the table keeps the entry the family names when it carries none.
    let mut base = base;
    if base.attention == AttentionShape::GroupedQuery && kv_heads == heads {
        base = with_attention(base, AttentionShape::MultiHead).unwrap_or(base);
    }
    let mut architecture = base;
    // A gated recurrence mixes tokens without rotating, so its configuration
    // selects no rotary scheme.
    // A configuration names its own position encoding, so the refinement
    // reads the plain base and the ramped base alike.
    if matches!(base.rotary, Rotary::Default | Rotary::YaRN)
        && base.attention != AttentionShape::GatedRecurrent
    {
        let requested = if partial != 1.0 {
            Some(Rotary::Partial)
        } else {
            match scaling["rope_type"]
                .as_str()
                .or_else(|| scaling["type"].as_str())
            {
                Some(kind) => Some(
                    rotary_for(kind)
                        .ok_or("unsupported rotary scaling algorithm")?,
                ),
                None => None,
            }
        };
        if let Some(rotary) = requested {
            architecture = with_rotary(base, rotary).ok_or(
                "the configured rotary scheme leaves the architecture table",
            )?;
        }
    }
    let window = config.integer(&[
        "sliding_window",
        "attention_window_size",
        "window_size",
    ]);
    let windowed = window.is_some_and(|value| value > 0)
        && config.flag("use_sliding_window").unwrap_or(true);
    if architecture.mask.windows() && !windowed {
        architecture = with_mask(architecture, Mask::Causal)
            .ok_or("an unwindowed configuration leaves the architecture table")?;
    }
    // A configuration whose layer type list names the windowed layers drives
    // the per-layer pattern, which the parity rule reproduces for a two-layer
    // stack alone.
    let pattern = config.sliding_pattern();
    if architecture.mask == Mask::AlternatingSlidingWindow
        && (!types.is_empty() || (pattern != 0 && pattern != 2))
    {
        architecture = with_mask(architecture, Mask::SlidingWindowPattern)
            .ok_or(
                "the configuration names its windowed layers one by one, and \
                 that block layout reaches no architecture table entry",
            )?;
    }
    if config.flag("use_bidirectional_attention") == Some(true) {
        architecture = with_mask(architecture, Mask::Bidirectional).ok_or(
            "a bidirectional configuration leaves the architecture table",
        )?;
    }
    // Head normalization: a configuration that normalizes its query and key
    // heads selects the entry of the same block layout that carries it.
    let centered = architecture.normalization.centers();
    match config.flag("qk_layernorm").or_else(|| config.flag("use_qk_norm")) {
        Some(true) if architecture.head_norm == HeadNorm::Absent => {
            let wanted = if centered {
                HeadNorm::LayerNorm
            } else {
                HeadNorm::RmsNorm
            };
            architecture = with_head_norm(architecture, wanted).ok_or(
                "the configuration normalizes its query and key heads, and \
                 the head normalization this block layout takes reaches no \
                 architecture table entry",
            )?;
        }
        Some(false) if architecture.head_norm != HeadNorm::Absent => {
            architecture = with_head_norm(architecture, HeadNorm::Absent)
                .ok_or(
                    "the configuration leaves its query and key heads \
                     unnormalized, and that block layout reaches no \
                     architecture table entry",
                )?;
        }
        _ => {}
    }
    // Residual arrangement: a configuration that names whether attention and
    // the feed-forward branch share one normalization selects the entry that
    // carries that arrangement.
    match config.flag("use_parallel_residual") {
        Some(true) if architecture.residual != ResidualForm::ParallelBlock => {
            architecture =
                with_residual(architecture, ResidualForm::ParallelBlock)
                    .ok_or(
                        "the configuration shares one normalization between \
                         attention and the feed-forward branch, and that \
                         block layout reaches no architecture table entry",
                    )?;
        }
        Some(false) if architecture.residual == ResidualForm::ParallelBlock => {
            architecture = with_residual(architecture, ResidualForm::PreNorm)
                .ok_or(
                    "the configuration gives attention and the feed-forward \
                     branch one normalization each, and that block layout \
                     reaches no architecture table entry",
                )?;
        }
        _ => {}
    }
    // A parallel block that names one normalization reads the block input
    // once, and a block that names two reads its own normalization on each
    // branch.
    if architecture.residual.parallel() {
        let split = config
            .integer(&["num_ln_in_parallel_attn"])
            .map_or_else(
                || config.flag("new_decoder_architecture"),
                |count| Some(count > 1),
            );
        let wanted = match split {
            Some(true) => ResidualForm::ParallelBlockSplitNorm,
            Some(false) => ResidualForm::ParallelBlock,
            None => architecture.residual,
        };
        architecture = with_residual(architecture, wanted).ok_or(
            "the configuration names the normalizations its parallel block \
             reads, and that block layout reaches no architecture table entry",
        )?;
    }
    // Feed-forward activation: a tanh-approximated Gaussian-error unit
    // selects its own entry, and a routed model without a shared expert
    // selects the routing-only entry.
    let activation = config
        .value("hidden_act")
        .as_str()
        .or_else(|| config.value("hidden_activation").as_str())
        .or_else(|| config.value("activation_function").as_str())
        .or_else(|| config.value("activation").as_str())
        .unwrap_or_default()
        .to_owned();
    if matches!(
        activation.as_str(),
        "gelu_new" | "gelu_pytorch_tanh" | "gelu_fast"
    ) && architecture.feed_forward == FeedForward::Mlp
    {
        architecture = with_feed_forward(architecture, FeedForward::MlpGeluTanh)
            .ok_or(
                "the configuration names a tanh-approximated Gaussian-error \
                 unit, and that block layout reaches no architecture table \
                 entry",
            )?;
    }
    let shared_width = config.integer(&[
        "shared_expert_intermediate_size",
        "moe_shared_expert_intermediate_size",
        "intermediate_size_mlp",
    ]);
    let shared_experts = config
        .integer(&["n_shared_experts", "num_shared_experts"])
        .unwrap_or(0);
    if architecture.feed_forward.shared_expert()
        && shared_width.is_none()
        && shared_experts == 0
    {
        architecture =
            with_feed_forward(architecture, FeedForward::MixtureSoftmaxTopK)
                .ok_or(
                    "the configuration routes tokens without a shared \
                     expert, and that block layout reaches no architecture \
                     table entry",
                )?;
    }

    // A configuration that keeps attention to a window selects the windowed
    // entry of the same block layout, and its published layer type list names
    // which layers keep to the window.
    if windowed
        && !architecture.mask.windows()
        && architecture.mask != Mask::Bidirectional
    {
        let wanted = if types.iter().any(|kind| kind == "sliding_attention") {
            Mask::SlidingWindowPattern
        } else {
            Mask::SlidingWindow
        };
        architecture = with_mask(architecture, wanted).ok_or(
            "the configuration keeps attention to a window, and that block \
             layout reaches no architecture table entry",
        )?;
    }
    // A windowed stack whose published attention rotates its windowed layers
    // alone takes the sibling that carries that rotation.
    if label == "exaone4"
        && architecture.mask == Mask::SlidingWindowPattern
        && architecture.rotary == Rotary::Default
    {
        architecture = with_rotary(architecture, Rotary::LocalOnly).ok_or(
            "the configuration rotates its windowed layers alone, and that \
             block layout reaches no architecture table entry",
        )?;
    }
    // The local and global scheme reads one frequency base per layer kind,
    // so a configuration that also interpolates its full-attention band
    // names a step the scheme leaves open.
    if architecture.rotary == Rotary::LocalGlobal
        && scaling["rope_type"]
            .as_str()
            .or_else(|| scaling["type"].as_str())
            .is_some_and(|kind| kind != "default")
    {
        return Err(
            "the configuration interpolates the frequency band its \
             full-attention layers read, and that interpolation reaches no \
             lowering beside the local and global bases"
                .into(),
        );
    }
    // A configuration that pairs adjacent head entries inside its rotary
    // half selects the entry of the same block layout that carries that
    // pairing.
    if config.flag("rope_interleave") == Some(true) {
        let paired = match architecture.rotary {
            Rotary::Default => Some(Rotary::Interleaved),
            Rotary::YaRN => Some(Rotary::YaRNInterleaved),
            _ => None,
        };
        if let Some(rotary) = paired {
            architecture = with_rotary(architecture, rotary).ok_or(
                "the configuration pairs adjacent rotary entries, and that \
                 block layout reaches no architecture table entry",
            )?;
        }
    }
    // Bias placement: a configuration that names whether its projections
    // carry a bias selects the entry that carries that placement.
    let attention_bias = config
        .flag("attention_bias")
        .or_else(|| config.flag("qkv_bias"))
        .or_else(|| config.flag("use_qkv_bias"))
        .or_else(|| config.flag("use_bias"))
        .or_else(|| config.flag("bias"));
    let branch_bias = config
        .flag("mlp_bias")
        .or_else(|| config.flag("use_bias"))
        .or_else(|| config.flag("bias"));
    let placement = match (attention_bias, branch_bias) {
        (Some(true), Some(true)) => Some(ProjectionBias::All),
        (Some(true), _) => Some(ProjectionBias::QueryKeyValue),
        (Some(false), Some(false) | None) => Some(ProjectionBias::Absent),
        _ => None,
    };
    if let Some(placement) = placement
        && placement != architecture.projection_bias
        && (placement == ProjectionBias::Absent
            || architecture.projection_bias == ProjectionBias::Absent)
    {
        architecture = with_projection_bias(architecture, placement).ok_or(
            "the configuration names the bias placement its projections \
             carry, and that block layout reaches no architecture table entry",
        )?;
    }
    // The published GLM line pairs adjacent entries inside its rotary
    // fraction, so that family reads the paired partial scheme.
    if architecture.rotary == Rotary::Partial
        && matches!(label, "chatglm" | "glmocr" | "glm4moelite")
    {
        architecture = with_rotary(architecture, Rotary::PartialInterleaved)
            .ok_or(
                "the configuration pairs adjacent entries inside its rotary \
                 fraction, and that block layout reaches no architecture \
                 table entry",
            )?;
    }
    // Numerical details the published lineages carry that reach no lowering.
    if config.integer(&["n_group"]).is_some_and(|groups| groups > 1) {
        return Err(
            "the configuration routes its experts through groups, and the \
             grouped selection reaches no lowering"
                .into(),
        );
    }

    // A stack whose published block list names a routed block reads the
    // routed width, even where its table entry carries a dense branch.
    let routed = architecture.feed_forward.routed()
        || config.block_types().iter().any(|kind| kind == "moe");
    let intermediate = if routed {
        config
            .integer(&["moe_intermediate_size", "intermediate_size"])
            .or_else(|| {
                config.value("ffn_config")["ffn_hidden_size"]
                    .as_u64()
                    .and_then(|value| usize::try_from(value).ok())
            })
            .ok_or("missing routed feed-forward width")?
    } else {
        config
            .integer(&[
                "intermediate_size",
                "ffn_hidden_size",
                "ffn_dim",
                "n_inner",
            ])
            .unwrap_or(hidden.saturating_mul(4))
    };
    let experts = config
        .integer(&[
            "num_experts",
            "num_local_experts",
            "n_routed_experts",
            "moe_num_experts",
        ])
        .or_else(|| {
            config.value("ffn_config")["moe_num_experts"]
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
        })
        .unwrap_or(0);
    let top_k = config
        .integer(&["num_experts_per_tok", "moe_top_k", "top_k"])
        .or_else(|| {
            config.value("ffn_config")["moe_top_k"]
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
        })
        .unwrap_or(0);
    let rope_dim = match architecture.attention {
        AttentionShape::MultiHeadLatent => config
            .integer(&["qk_rope_head_dim"])
            .ok_or("missing latent rotary width")?,
        _ => match config.integer(&["rotary_dim"]) {
            Some(width) => width,
            None if partial != 1.0 => scaled_width(head_dim, partial)?,
            None => head_dim,
        },
    };
    // The compressed latent names its own value width, and every other
    // layout carries the score width into the value heads.
    let value_dim = match architecture.attention {
        AttentionShape::MultiHeadLatent => {
            config.integer(&["v_head_dim"]).unwrap_or(head_dim)
        }
        _ => head_dim,
    };
    let dimensions = Dimensions {
        hidden,
        layers,
        heads,
        kv_heads,
        head_dim,
        value_dim,
        rope_dim,
        latent: config.integer(&["kv_lora_rank"]).unwrap_or(0),
        dense_intermediate: config
            .integer(&["intermediate_size"])
            .unwrap_or(intermediate),
        altup_inputs: config.integer(&["altup_num_inputs"]).unwrap_or(0),
        // A configuration that names a shared expert count and no explicit
        // shared width builds the shared branch at the routed width times
        // that count.
        shared_intermediate: config
            .integer(&["shared_expert_intermediate_size"])
            .or_else(|| config.integer(&["moe_shared_expert_intermediate_size"]))
            .or_else(|| {
                shared_experts
                    .checked_mul(intermediate)
                    .filter(|_| shared_experts > 0)
            })
            .unwrap_or(0),
        window_period: config.integer(&["sliding_window_pattern"]).unwrap_or(2),
        query_latent: config.integer(&["q_lora_rank"]).unwrap_or(0),
        per_layer_hidden: config
            .integer(&["hidden_size_per_layer_input"])
            .unwrap_or(0),
        vocab_per_layer: config
            .integer(&["vocab_size_per_layer_input"])
            .unwrap_or(0),
        laurel_rank: config.integer(&["laurel_rank"]).unwrap_or(0),
        kv_shared_layers: config
            .integer(&["num_kv_shared_layers"])
            .unwrap_or(0),
        segments: config.integer(&["type_vocab_size"]).unwrap_or(1),
        linear_key_heads: config
            .integer(&["linear_num_key_heads"])
            .unwrap_or(0),
        linear_key_head_dim: config
            .integer(&["linear_key_head_dim"])
            .unwrap_or(0),
        // A selective scan names its head count and head width under its own
        // keys, and a gated delta names them under the linear keys.
        linear_value_heads: config
            .integer(&["linear_num_value_heads", "mamba_num_heads"])
            .unwrap_or(0),
        linear_value_head_dim: config
            .integer(&["linear_value_head_dim", "mamba_head_dim"])
            .unwrap_or(0),
        conv_kernel: config
            .integer(&[
                "linear_conv_kernel_dim",
                "conv_kernel",
                "conv_L_cache",
            ])
            .unwrap_or(0),
        state_size: config.integer(&["ssm_state_size"]).unwrap_or(0),
        state_groups: config.integer(&["n_groups"]).unwrap_or(1),
        chunk: config.integer(&["attention_chunk_size"]).unwrap_or(0),
        intermediate,
        vocab,
        experts,
        top_k,
        window: window.unwrap_or(0),
        positions: context,
        max_positions: config
            .integer(&["max_position_embeddings", "n_positions"])
            .unwrap_or(0),
    };
    check_bounds(architecture, &dimensions, context)?;

    // Numerical constants. Every value the architecture reads comes from the
    // configuration, and a treatment without its constant is a rejection.
    let time_step = {
        let published = config.value("time_step_limit");
        let read = |index: usize, fallback: f64| {
            published
                .get(index)
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(fallback)
        };
        (read(0, 0.0), read(1, 100.0))
    };
    let epsilon = narrow(
        config
            .decimal(&[
                "rms_norm_eps",
                "layer_norm_eps",
                "layer_norm_epsilon",
                "norm_epsilon",
                "norm_eps",
            ])
            // A configuration that names no stabilizer takes the value the
            // published centering operators default to.
            .unwrap_or(1e-5),
        "normalization stabilizer",
    )?;
    let base_frequency = scaled(&scaling, &["rope_theta"])
        .or_else(|| config.decimal(&["rope_theta"]))
        .or_else(|| config.value("attn_config")["rope_theta"].as_f64());
    // A decoder that carries no rotation reads no frequency base, so the
    // rejection applies to the architectures that rotate.
    let theta = narrow(
        match base_frequency {
            Some(value) => value,
            None if !architecture.rotary.rotates() => DEFAULT_THETA,
            None => return Err("missing rotary frequency base".into()),
        },
        "rotary frequency base",
    )?;
    let local = config.local_scaling();
    let local_theta = narrow(
        config
            .decimal(&["rope_local_base_freq"])
            .or_else(|| scaled(&local, &["rope_theta"]))
            .unwrap_or(f64::from(theta)),
        "local rotary frequency base",
    )?;
    let factor = narrow(
        scaled(&scaling, &["factor"]).unwrap_or(1.0),
        "rotary interpolation factor",
    )?;
    let low_frequency_factor = narrow(
        scaled(&scaling, &["low_freq_factor"]).unwrap_or(1.0),
        "low frequency factor",
    )?;
    let high_frequency_factor = narrow(
        scaled(&scaling, &["high_freq_factor"]).unwrap_or(4.0),
        "high frequency factor",
    )?;
    let original_context = narrow(
        scaled(&scaling, &["original_max_position_embeddings"])
            .or_else(|| config.decimal(&["max_position_embeddings"]))
            .unwrap_or(1.0),
        "trained context length",
    )?;
    let attention_multiplier = narrow(
        config.decimal(&["attention_multiplier"]).unwrap_or(1.0),
        "attention multiplier",
    )?;
    let query_pre_attention_scalar = narrow(
        config
            .decimal(&["query_pre_attn_scalar"])
            .unwrap_or_else(|| f64::from(u16::try_from(head_dim).unwrap_or(1))),
        "query attention scalar",
    )?;
    let logit_scale = narrow(
        match config.decimal(&["logits_scaling"]) {
            Some(divisor) if divisor != 0.0 => 1.0 / divisor,
            Some(_) => return Err("zero logits scaling divisor".into()),
            None => config.decimal(&["logit_scale"]).unwrap_or(1.0),
        },
        "logit scale",
    )?;
    let attention_cap = config.decimal(&["attn_logit_softcapping"]);
    let logit_cap = config.decimal(&["final_logit_softcapping"]);
    let soft_cap = narrow(attention_cap.unwrap_or(1.0), "attention soft cap")?;
    let logit_soft_cap =
        narrow(logit_cap.unwrap_or(1.0), "logit soft cap")?;
    let constants = Constants {
        logit_soft_cap,
        altup_floor: 0.000_01,
        routed_scale: narrow(
            config.decimal(&["routed_scaling_factor"]).unwrap_or(1.0),
            "routed scale",
        )?,
        epsilon,
        theta,
        local_theta,
        factor,
        low_frequency_factor,
        high_frequency_factor,
        original_context,
        beta_fast: narrow(
            scaled(&scaling, &["beta_fast"]).unwrap_or(32.0),
            "yarn extrapolation band",
        )?,
        beta_slow: narrow(
            scaled(&scaling, &["beta_slow"]).unwrap_or(1.0),
            "yarn interpolation band",
        )?,
        attention_multiplier,
        query_pre_attention_scalar,
        residual_multiplier: narrow(
            config.decimal(&["residual_multiplier"]).unwrap_or(1.0),
            "residual multiplier",
        )?,
        embedding_multiplier: match config.decimal(&["embedding_multiplier"])
        {
            Some(value) => narrow(value, "embedding multiplier")?,
            // The unit-offset and alternating-update lines scale the embedding
            // row by the square root of the hidden width, rounded through the
            // brain float the activation path carries.
            None if architecture.normalization
                == Normalization::RmsNormUnitOffset
                || architecture.residual == ResidualForm::AltUpPerLayer =>
            {
                brain_float(
                    f32::from(u16::try_from(hidden)?).sqrt(),
                )
            }
            None => 1.0,
        },
        logit_scale,
        soft_cap,
        dynamic_context: narrow(
            scaled(&scaling, &["original_max_position_embeddings"])
                .or_else(|| config.decimal(&["max_position_embeddings"]))
                .unwrap_or(1.0),
            "dynamic context length",
        )?,
        // A ramped band names its own magnitude scale, and the latent score
        // scale reads its square.
        yarn_mscale: narrow(
            {
                let reach = scaled(&scaling, &["factor"]).unwrap_or(1.0);
                let across =
                    scaled(&scaling, &["mscale_all_dim"]).unwrap_or(0.0);
                if reach > 1.0 {
                    0.1 * across * reach.ln() + 1.0
                } else {
                    1.0
                }
            },
            "yarn magnitude scale",
        )?,
        normalize_routing: config.flag("norm_topk_prob").unwrap_or(true),
        qkv_clip: match config.value("attn_config")["clip_qkv"].as_f64() {
            Some(limit) => narrow(limit, "projection clamp")?,
            None => 0.0,
        },
        expert_alpha: narrow(
            config.decimal(&["swiglu_alpha", "expert_alpha"]).unwrap_or(1.702),
            "expert gate multiplier",
        )?,
        expert_limit: narrow(
            config.decimal(&["swiglu_limit", "expert_limit"]).unwrap_or(7.0),
            "expert gate bound",
        )?,
        time_step_low: narrow(time_step.0, "lowest time step")?,
        time_step_high: narrow(time_step.1, "highest time step")?,
        attention_floor_scale: narrow(
            config.decimal(&["floor_scale"]).unwrap_or(8192.0),
            "attention floor scale",
        )?,
        attention_temperature_scale: narrow(
            config.decimal(&["attn_scale"]).unwrap_or(0.1),
            "attention temperature scale",
        )?,
    };
    if epsilon <= 0.0 || theta <= 0.0 || local_theta <= 0.0 || factor <= 0.0 {
        return Err("invalid normalization or rotary constant".into());
    }
    if architecture.rotary == Rotary::Llama3
        && high_frequency_factor <= low_frequency_factor
    {
        return Err("rotary frequency thresholds must increase".into());
    }
    if architecture.attention_logits == AttentionLogits::SoftCap
        && (attention_cap.is_none() || soft_cap == 0.0)
    {
        return Err("a score-capped architecture carries its cap".into());
    }
    if architecture.logit_policy == LogitPolicy::TanhSoftCap
        && (logit_cap.is_none() || logit_soft_cap == 0.0)
    {
        return Err("a logit-capped architecture carries its cap".into());
    }
    if architecture.attention_scale == AttentionScale::Explicit
        && config.decimal(&["attention_multiplier"]).is_none()
    {
        return Err("an explicit attention scale carries its multiplier".into());
    }
    if architecture.attention_scale == AttentionScale::InverseSqrtQueryScalar
        && query_pre_attention_scalar <= 0.0
    {
        return Err("the query attention scalar must be positive".into());
    }

    // Per-layer answers: the configuration names which layers window, which
    // route, how wide each branch runs and which layers read another layer's
    // keys, so one plan carries a heterogeneous stack.
    let window_layers: Vec<bool> = (0..layers)
        .map(|layer| {
            // A chunked stack names the blocks that read their own chunk,
            // and every other block of that stack reads the whole prefix.
            if architecture.mask == Mask::Chunked {
                return types
                    .get(layer)
                    .is_none_or(|kind| kind == "chunked_attention");
            }
            if !architecture.mask.windows() {
                return false;
            }
            if architecture.mask == Mask::SlidingWindow {
                return true;
            }
            match types.get(layer) {
                Some(kind) => kind == "sliding_attention",
                None => {
                    let period = if pattern > 0 { pattern } else { 2 };
                    (layer + 1) % period != 0
                }
            }
        })
        .collect();
    let dense_layers = config.indices("mlp_only_layers");
    let moe_layers = config.indices("moe_layers");
    let first_dense = config
        .integer(&["first_k_dense_replace", "num_dense_layers"])
        .unwrap_or(0);
    let sparse_step = config.integer(&["decoder_sparse_step"]).unwrap_or(1);
    let interleave =
        config.integer(&["interleave_moe_layer_step"]).unwrap_or(1);
    // A stack whose published block list names an `mlp` block and a `moe`
    // block carries one part per block, so each block runs the mixer or the
    // branch it holds.
    let split = blocks.iter().any(|kind| kind == "mlp" || kind == "moe");
    // The routed sibling a stack whose table entry carries a dense branch
    // reads on its routed blocks: a shared expert names the sigmoid router
    // the published hybrid stacks publish, and a stack without one names the
    // plain softmax router.
    let routed_kind = if architecture.feed_forward.routed() {
        architecture.feed_forward
    } else if shared_experts > 0 || shared_width.is_some() {
        if architecture.feed_forward.ungated() {
            FeedForward::MixtureSigmoidSharedRelu
        } else {
            FeedForward::MixtureSigmoidShared
        }
    } else {
        FeedForward::MixtureSoftmaxTopK
    };
    let mixer_layers: Vec<Option<Mixer>> = (0..layers)
        .map(|layer| {
            let kind = blocks.get(layer).map(String::as_str);
            if split && matches!(kind, Some("mlp" | "moe")) {
                return None;
            }
            if crossed.contains(&layer) {
                return Some(Mixer::CrossAttention);
            }
            match kind {
                Some("linear_attention" | "recurrent") => {
                    Some(architecture.mixer)
                }
                Some("mamba" | "ssm") => Some(Mixer::SelectiveScan),
                Some("conv" | "short_conv" | "convolution") => {
                    Some(Mixer::ShortConv)
                }
                _ => Some(Mixer::Attention),
            }
        })
        .collect();
    let branch_layers: Vec<bool> = (0..layers)
        .map(|layer| {
            !split
                || matches!(
                    blocks.get(layer).map(String::as_str),
                    Some("mlp" | "moe")
                )
        })
        .collect();
    let branch_kinds: Vec<FeedForward> = (0..layers)
        .map(|layer| match blocks.get(layer).map(String::as_str) {
            Some("moe") => routed_kind,
            _ => architecture.feed_forward,
        })
        .collect();
    let routed_layers: Vec<bool> = (0..layers)
        .map(|layer| {
            match blocks.get(layer).map(String::as_str) {
                Some("moe") => return true,
                Some("mlp") if split => return false,
                _ => {}
            }
            if !architecture.feed_forward.routed() {
                return false;
            }
            if types.get(layer).is_some_and(|kind| kind == "mlp") {
                return false;
            }
            if !moe_layers.is_empty() {
                return moe_layers.contains(&layer);
            }
            if dense_layers.contains(&layer) || layer < first_dense {
                return false;
            }
            if sparse_step > 1 && (layer + 1) % sparse_step != 0 {
                return false;
            }
            if interleave > 1 && (layer + 1) % interleave != 0 {
                return false;
            }
            true
        })
        .collect();
    let layer_widths: Vec<usize> = routed_layers
        .iter()
        .map(|&routes| {
            if routes {
                dimensions.intermediate
            } else {
                dimensions.dense_intermediate.max(1)
            }
        })
        .collect();
    let boundary = layers.saturating_sub(dimensions.kv_shared_layers);
    let key_sources: Vec<Option<usize>> = (0..layers)
        .map(|layer| {
            if dimensions.kv_shared_layers == 0 || layer < boundary {
                return None;
            }
            let kind = types.get(layer);
            (0..boundary).rev().find(|earlier| types.get(*earlier) == kind)
        })
        .collect();
    let long_rope = if architecture.rotary == Rotary::LongRope {
        let pairs = rope_dim / 2;
        let short = config
            .factors("short_factor")
            .ok_or("a long rotary scheme carries its factor vectors")?;
        let long = config
            .factors("long_factor")
            .ok_or("a long rotary scheme carries its factor vectors")?;
        if short.len() != pairs || long.len() != pairs {
            return Err(
                "the rotary factor vector width differs from the rotary pairs"
                    .into(),
            );
        }
        let trained = f64::from(original_context);
        let reach = config
            .decimal(&["max_position_embeddings"])
            .unwrap_or(trained);
        let attention_factor = match scaled(&scaling, &["attention_factor"]) {
            Some(value) => narrow(value, "rotary attention factor")?,
            None if reach <= trained || trained <= 1.0 => 1.0,
            None => narrow(
                (1.0 + (reach / trained).ln() / trained.ln()).sqrt(),
                "rotary attention factor",
            )?,
        };
        Some(LongRope {
            short,
            long,
            attention_factor,
        })
    } else {
        None
    };
    // The configuration names which layers rotate one by one, so the plan
    // carries one answer per layer and the forward pass reads it.
    let published_rotation = config.indices("no_rope_layers");
    let rotary_layers: Vec<bool> = (0..layers)
        .map(|layer| match published_rotation.get(layer) {
            Some(flag) => *flag != 0,
            None => architecture.rotary.rotates(),
        })
        .collect();
    let temperature = if config.flag("attn_temperature_tuning") == Some(true)
    {
        Some((
            constants.attention_temperature_scale,
            constants.attention_floor_scale,
        ))
    } else {
        None
    };
    let mut plan = Plan::uniform(architecture, dimensions, constants);
    plan.window_layers = window_layers;
    plan.routed_layers = routed_layers;
    plan.layer_widths = layer_widths;
    plan.key_sources = key_sources;
    plan.long_rope = long_rope;
    plan.mixer_layers = mixer_layers;
    plan.branch_layers = branch_layers;
    plan.branch_kinds = branch_kinds;
    plan.rotary_layers = rotary_layers;
    plan.temperature = temperature;
    // The published gated delta lineage fuses a per-head output gate into
    // its query projection, which the attention blocks of that stack read.
    plan.gated_attention = architecture.mixer == Mixer::GatedDelta;
    Ok(plan)
}

/// The prompt the offline check plans for, matching the acceptance run.
const CHECK_PROMPT: usize = 5;
/// The generated tokens the offline check plans for.
const CHECK_STEPS: usize = 3;

/// Resolve every canonical tensor the decoder reads against one checkpoint,
/// without opening a device, and answer the record the check prints.
fn check(root: &Path) -> Result<serde_json::Value> {
    let config = Config::open(root)?;
    let (model_type, label) = family_of(&config)?;
    let plan = plan_for(root, CHECK_PROMPT + CHECK_STEPS)?;
    let mut checkpoint = Checkpoint {
        weights: Weights::open(root)?,
        architecture: plan.architecture,
        family: label,
        dimensions: plan.dimensions,
        tied: config.flag("tie_word_embeddings").unwrap_or(false),
        gated_attention: plan.gated_attention,
        cache: BTreeMap::new(),
        cached: 0,
        detail: None,
        routed_layers: plan.routed_layers.clone(),
    };
    let mut resolved = 0_usize;
    for (name, presence) in decoder::tensor_names(&plan) {
        let (sources, shape) = checkpoint.request(&name)?;
        if let Some((index, _, _)) = checkpoint.resolve(&sources)? {
            if sources[index].values() == 0 {
                return Err(
                    "a naming table source answers with no value".into(),
                );
            }
            resolved += 1;
            continue;
        }
        if checkpoint.stacked(&name)?.is_some() {
            resolved += 1;
            continue;
        }
        if presence == decoder::Presence::Optional {
            continue;
        }
        let mut candidates: Vec<String> = Vec::new();
        for source in &sources {
            if !candidates.contains(&source.name) {
                candidates.push(source.name.clone());
            }
        }
        return Ok(serde_json::json!({
            "model_directory": root.display().to_string(),
            "model_type": model_type,
            "architecture": plan.architecture.name,
            "naming_table": label,
            "resolved_tensors": resolved,
            "status": "unresolved",
            "tensor": name,
            "shape": shape,
            "candidates": candidates,
        }));
    }
    Ok(serde_json::json!({
        "model_directory": root.display().to_string(),
        "model_type": model_type,
        "architecture": plan.architecture.name,
        "naming_table": label,
        "resolved_tensors": resolved,
        "status": "resolved",
    }))
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "--check" {
        let root = Path::new(&args[1]);
        let record = match check(root) {
            Ok(record) => record,
            Err(error) => serde_json::json!({
                "model_directory": root.display().to_string(),
                "model_type": Config::open(root)
                    .ok()
                    .and_then(|config| {
                        config.value("model_type").as_str().map(str::to_owned)
                    }),
                "status": "refused",
                "error": error.to_string(),
            }),
        };
        println!("{record}");
        return if record["status"] == "resolved" {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    match run(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Decode one prompt on the accelerator, with the seven-argument command line
/// the acceptance run drives.
fn run(args: &[String]) -> Result<()> {
    if args.len() != 7 {
        return Err("usage: rngd-qwen CHIP BOOT FW MODEL_DIR INPUT_TOKEN_OR_COMMA_SEPARATED_PROMPT STEPS OUTPUT_PREFIX, or rngd-qwen --check MODEL_DIR".into());
    }
    let root = Path::new(&args[3]);
    let config = Config::open(root)?;
    let (family, label) = family_of(&config)?;
    let prompt: Vec<usize> = args[4]
        .split(',')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let steps: usize = args[5].parse()?;
    if prompt.is_empty() || steps == 0 {
        return Err(
            "prompt and generated tokens must fit a nonempty 1024-token context"
                .into(),
        );
    }
    let context = prompt
        .len()
        .checked_add(steps)
        .ok_or("prompt and generated tokens overflow the context")?;
    let plan = plan_for(root, context)?;
    let vocab = plan.dimensions.vocab;
    let layers = plan.dimensions.layers;
    if prompt.iter().any(|&token| token >= vocab) {
        return Err("a prompt token leaves the vocabulary".into());
    }
    let mut checkpoint = Checkpoint {
        weights: Weights::open(root)?,
        architecture: plan.architecture,
        family: label,
        dimensions: plan.dimensions,
        tied: config.flag("tie_word_embeddings").unwrap_or(false),
        gated_attention: plan.gated_attention,
        cache: BTreeMap::new(),
        cached: 0,
        detail: None,
        routed_layers: plan.routed_layers.clone(),
    };
    let mut session = Session::open(
        args[0].parse()?,
        &std::fs::read(&args[1])?,
        &std::fs::read(&args[2])?,
        Duration::from_secs(10),
    )?;
    let mut decode = Decode::new(layers);
    // A bidirectional mask lets a later token change every earlier position,
    // so each step reads the whole token vector instead of one cached step.
    let whole = plan.architecture.mask == Mask::Bidirectional;
    // The receipt names the contract the reference then matches: the head
    // that produces the logits and the positions each query reads.
    let head = match plan.architecture.vocabulary_head {
        VocabularyHead::TransformProjection => "masked-language-modeling",
        VocabularyHead::Projection => "causal-language-modeling",
    };
    let mask = plan.architecture.mask.label();
    let mut tokens = prompt.clone();
    let request_start = std::time::Instant::now();
    let mut token_times = Vec::with_capacity(steps);
    for position in 0..prompt.len() + steps - 1 {
        let token = tokens[position];
        let start = std::time::Instant::now();
        let answer = if whole {
            decoder::logits(
                &mut session,
                &plan,
                &mut checkpoint,
                &tokens[..=position],
            )
        } else {
            decode.step(&mut session, &plan, &mut checkpoint, token)
        };
        let logits =
            match answer {
                Ok(values) => values,
                Err(error) => {
                    return Err(match checkpoint.detail.take() {
                        Some(detail) => detail.into(),
                        None => error.into(),
                    });
                }
            };
        if position + 1 < prompt.len() {
            continue;
        }
        let decode_index = position + 1 - prompt.len();
        if logits.len() != vocab || logits.iter().any(|v| !v.is_finite()) {
            return Err("nonfinite decoder logits".into());
        }
        let token = logits
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| b.0.cmp(&a.0)))
            .ok_or("empty logits")?
            .0;
        tokens.push(token);
        std::fs::write(
            format!("{}-{decode_index}.f32", args[6]),
            logits
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )?;
        token_times.push(if decode_index == 0 {
            request_start.elapsed().as_millis()
        } else {
            start.elapsed().as_millis()
        });
        std::fs::write(
            format!("{}.json", args[6]),
            serde_json::to_vec_pretty(
                &serde_json::json!({"model":family,"tokens":tokens,"position":position,"prompt_tokens":prompt.len(),"generated_tokens":decode_index + 1,"head":head,"mask":mask,"token_elapsed_ms":token_times,"request_elapsed_ms":request_start.elapsed().as_millis(),"elapsed_ms":start.elapsed().as_millis(),"arithmetic":"RNGD direct DPE/FP/commit tasks"}),
            )?,
        )?;
        println!(
            "position={position} next_token={token} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    }
    Ok(())
}
