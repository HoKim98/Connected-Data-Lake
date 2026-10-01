//! Kernelwise deployment derived from the NPU-hinted call sites of one
//! PolyASM image.
//!
//! Every input comes from the image or from files the image names:
//! - the model directory is the path in the image's constant data that holds
//!   a `config.json` and a safetensors checkpoint;
//! - roles bind to hinted callees through the kernelwise role vocabulary of
//!   [`KernelRole`];
//! - ports and buckets come from [`KernelwisePlan`] over that `config.json`;
//! - each role's argument words follow the kernelwise word contract below,
//!   which the stage functions implement, and the caller's stores into every
//!   hinted call's argument array confirm that contract site by site.
//!
//! A site whose stores disagree with the contract keeps its source body.

use std::{collections::{BTreeMap, BTreeSet}, fs, path::{Path, PathBuf}, sync::Arc};

use polyasm_format::{executable::Opcode, register::Register};
use polytime::RuntimeImage;
use polytime_machine_npu::model_binary::{FxbVersion, ParallelConfig};
use serde_json::{Value, json};

use crate::{
    checkpoint::CheckpointCatalog,
    manifest::{KernelBucket, KernelPort, KernelRole, KernelwiseOptions, KernelwisePlan,
        ManifestIdentity, ModelConfig, PortSource},
    source::{MarkedCallsite, SourcePlan},
};

/// Bucket ladder of the kernelwise scheduler, capped by the model's
/// `max_position_embeddings`.
const BUCKET_LADDER: [u64; 5] = [128, 1024, 2048, 3072, 4096];
const DECODE_BATCH: u64 = 128;
const CACHE_MARGIN_BLOCKS: u64 = 100;
const BUCKET_SYMBOLS: [&str; 5] = ["T", "B", "Q", "A", "K"];

/// Scalar expression over `config.json` fields and bucket symbols.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Number(f64),
    Symbol(&'static str),
    Add(Vec<Expr>),
    Mul(Vec<Expr>),
    Max(Vec<Expr>),
    Min(Vec<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Align(Box<Expr>, Box<Expr>),
    Rsqrt(Box<Expr>),
}

impl Expr {
    fn json(&self) -> Value {
        match self {
            Self::Number(value) => json!(value),
            Self::Symbol(name) => json!(name),
            Self::Add(values) => json!({"add": values.iter().map(Self::json).collect::<Vec<_>>()}),
            Self::Mul(values) => json!({"mul": values.iter().map(Self::json).collect::<Vec<_>>()}),
            Self::Max(values) => json!({"max": values.iter().map(Self::json).collect::<Vec<_>>()}),
            Self::Min(values) => json!({"min": values.iter().map(Self::json).collect::<Vec<_>>()}),
            Self::Div(left, right) => json!({"div": [left.json(), right.json()]}),
            Self::Align(left, right) => json!({"align": [left.json(), right.json()]}),
            Self::Rsqrt(value) => json!({"rsqrt": value.json()}),
        }
    }

    pub fn evaluate(&self, symbols: &BTreeMap<String, f64>) -> Result<f64, String> {
        let all = |values: &[Expr]| values.iter().map(|value| value.evaluate(symbols))
            .collect::<Result<Vec<_>, _>>();
        let value = match self {
            Self::Number(value) => *value,
            Self::Symbol(name) => *symbols.get(*name).ok_or_else(|| format!("symbol {name}"))?,
            Self::Add(values) => all(values)?.into_iter().sum(),
            Self::Mul(values) => all(values)?.into_iter().product(),
            Self::Max(values) => all(values)?.into_iter().fold(f64::NEG_INFINITY, f64::max),
            Self::Min(values) => all(values)?.into_iter().fold(f64::INFINITY, f64::min),
            Self::Div(left, right) => left.evaluate(symbols)? / right.evaluate(symbols)?,
            Self::Align(left, right) => {
                let unit = right.evaluate(symbols)?;
                (left.evaluate(symbols)? / unit).ceil() * unit
            }
            Self::Rsqrt(value) => 1.0 / value.evaluate(symbols)?.sqrt(),
        };
        value.is_finite().then_some(value).ok_or_else(|| format!("expression {self:?} is not finite"))
    }

    /// True when the value follows the bucket.
    pub fn uses_bucket(&self) -> bool {
        match self {
            Self::Number(_) => false,
            Self::Symbol(name) => BUCKET_SYMBOLS.contains(name),
            Self::Add(values) | Self::Mul(values) | Self::Max(values) | Self::Min(values) =>
                values.iter().any(Self::uses_bucket),
            Self::Div(left, right) | Self::Align(left, right) =>
                left.uses_bucket() || right.uses_bucket(),
            Self::Rsqrt(value) => value.uses_bucket(),
        }
    }
}

fn n(value: f64) -> Expr { Expr::Number(value) }
fn s(name: &'static str) -> Expr { Expr::Symbol(name) }
fn add(values: Vec<Expr>) -> Expr { Expr::Add(values) }
fn mul(values: Vec<Expr>) -> Expr { Expr::Mul(values) }
fn align(value: Expr, unit: f64) -> Expr { Expr::Align(Box::new(value), Box::new(n(unit))) }

/// One argument word of a role's kernelwise word contract.
#[derive(Clone, Debug, PartialEq)]
pub enum Word {
    Input(usize),
    Output(usize),
    /// Checkpoint tensor placed in the EDF weight block.
    Tensor(String),
    Scratch(Expr),
    U64(Expr),
    F32(Expr),
}

impl Word {
    fn json(&self, symbols: &BTreeMap<String, f64>) -> Result<Value, String> {
        Ok(match self {
            Self::Input(index) => json!({"input": index}),
            Self::Output(index) => json!({"output": index}),
            Self::Tensor(name) => json!({"constant_tensor": name}),
            Self::Scratch(value) => json!({"scratch": value.json()}),
            // Bucket-independent integers enter the layout as their values.
            Self::U64(value) if !value.uses_bucket() => json!(whole(value.evaluate(symbols)?)?),
            Self::U64(value) => json!({"u64": value.json()}),
            Self::F32(value) => json!({"f32": value.json()}),
        })
    }

    pub fn pointer(&self) -> bool {
        matches!(self, Self::Input(_) | Self::Output(_) | Self::Tensor(_) | Self::Scratch(_))
    }
}

fn whole(value: f64) -> Result<u64, String> {
    (value >= 0.0 && value.fract() == 0.0 && value <= u64::MAX as f64).then_some(value as u64)
        .ok_or_else(|| format!("value {value} requires a nonnegative integer"))
}

/// Argument words, scratch extent and extra contraction widths of one role.
#[derive(Clone, Debug)]
pub struct RoleContract {
    pub words: Vec<Word>,
    pub scratch_bytes: Expr,
    pub contraction_widths: Vec<Expr>,
}

/// The kernelwise word contract: input ports in plan order, output ports in
/// plan order, checkpoint tensors the plan keeps out of its ports, scratch
/// regions, then the dimension and scalar words.
pub fn role_contract(role: KernelRole, inputs: usize, outputs: usize,
    catalog: &CheckpointCatalog) -> RoleContract
{
    let (hidden, intermediate, head, heads, kv_heads) = (s("hidden_size"),
        s("intermediate_size"), s("head_dim"), s("num_attention_heads"), s("num_key_value_heads"));
    let rows = || s("T");
    let row_bytes = || mul(vec![n(2.0), rows(), hidden.clone()]);
    let mlp = add(vec![mul(vec![n(2.0), rows(), intermediate.clone()]),
        mul(vec![n(4.0), rows(), Expr::Max(vec![intermediate.clone(), hidden.clone()])])]);
    let tokenwise_scratch = vec![Word::Scratch(n(0.0)), Word::Scratch(row_bytes()),
        Word::Scratch(add(vec![row_bytes(), row_bytes()])),
        Word::Scratch(add(vec![row_bytes(), row_bytes(), mlp.clone()]))];
    let projected = mul(vec![n(4.0), rows(), heads.clone(), head.clone()]);
    let mut words = (0..inputs).map(Word::Input).chain((0..outputs).map(Word::Output))
        .collect::<Vec<_>>();
    let epsilon = Word::F32(s("rms_norm_eps"));
    match role {
        KernelRole::First => {
            for projection in ["k_proj", "v_proj"] {
                let name = format!("model.layers.0.self_attn.{projection}.bias");
                if catalog.get(&name).is_some() { words.push(Word::Tensor(name)); }
            }
            words.extend([Word::Scratch(n(0.0)), Word::Scratch(row_bytes()), Word::U64(rows()),
                Word::U64(hidden.clone()), Word::U64(heads.clone()), Word::U64(kv_heads.clone()),
                Word::U64(head.clone()), epsilon]);
            RoleContract { words, scratch_bytes: add(vec![row_bytes(), projected]),
                contraction_widths: Vec::new() }
        }
        KernelRole::Mid => {
            words.extend(tokenwise_scratch);
            words.extend([Word::U64(rows()), Word::U64(hidden.clone()),
                Word::U64(intermediate.clone()), Word::U64(heads.clone()),
                Word::U64(kv_heads.clone()), Word::U64(head.clone()), epsilon]);
            RoleContract { words,
                scratch_bytes: add(vec![row_bytes(), row_bytes(), mlp, projected]),
                contraction_widths: Vec::new() }
        }
        KernelRole::Last => {
            words.extend(tokenwise_scratch);
            words.extend([Word::U64(rows()), Word::U64(hidden.clone()),
                Word::U64(intermediate.clone()), Word::U64(mul(vec![heads.clone(), head.clone()])),
                Word::U64(s("vocab_size")), epsilon]);
            RoleContract { words,
                scratch_bytes: add(vec![row_bytes(), row_bytes(), mlp, row_bytes()]),
                contraction_widths: Vec::new() }
        }
        KernelRole::Prefill | KernelRole::Decode => {
            let attention = s("A");
            let group = Expr::Div(Box::new(heads.clone()), Box::new(kv_heads.clone()));
            let scratch = add(vec![align(mul(vec![n(4.0), group.clone(), attention.clone()]), 64.0),
                align(mul(vec![n(2.0), attention.clone(), head.clone()]), 64.0),
                align(mul(vec![n(2.0), attention.clone(), head.clone()]), 64.0),
                align(mul(vec![n(2.0), group.clone(), attention.clone()]), 64.0),
                align(mul(vec![group, attention.clone()]), 64.0)]);
            words.extend([Word::Scratch(n(0.0)), Word::U64(s("B")), Word::U64(attention.clone()),
                Word::U64(heads.clone()), Word::U64(kv_heads.clone()), Word::U64(head.clone()),
                Word::F32(Expr::Rsqrt(Box::new(head.clone()))), Word::U64(n(1.0))]);
            if role == KernelRole::Decode {
                return RoleContract { words, scratch_bytes: scratch, contraction_widths: Vec::new() };
            }
            // Single-sequence prefill keeps a dense workspace of R = min(A, 128) rows.
            let dense_rows = Expr::Min(vec![attention.clone(), n(128.0)]);
            let dense = add(vec![
                align(mul(vec![dense_rows.clone(), heads.clone(), dense_rows.clone(),
                    kv_heads.clone(), n(4.0)]), 256.0),
                align(mul(vec![dense_rows.clone(), heads, kv_heads.clone(), dense_rows.clone(),
                    n(2.0)]), 256.0),
                align(mul(vec![head, kv_heads.clone(), dense_rows, n(2.0)]), 256.0)]);
            words.push(Word::U64(dense.clone()));
            RoleContract { words, scratch_bytes: Expr::Max(vec![scratch, dense]),
                contraction_widths: vec![mul(vec![kv_heads, attention])] }
        }
    }
}

/// What the caller stores into one word of a hinted call's argument array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallWord { Constant(u64), Computed }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held { Entry(Register), Constant(i64), Load(Register, i64), Offset(Register, i64), Unknown }

fn transfers(opcode: Opcode) -> bool {
    let name = format!("{opcode:?}");
    ["Br", "Jump", "Call", "Return", "Trap", "Switch", "Tail"].iter().any(|prefix| name.starts_with(prefix))
}

/// The words the caller stores into the argument array of one hinted call,
/// read from the straight-line steps that end at the call. An empty answer
/// means the array comes from elsewhere (for example a forwarded argument).
pub fn call_words(image: &RuntimeImage, call: &MarkedCallsite)
    -> Result<Vec<Option<CallWord>>, String>
{
    let program = image.program();
    let function = program.function_by_record(call.caller_record)
        .ok_or_else(|| format!("PolyASM record {} is absent", call.caller_record))?;
    let step = |index: u32| function.first.checked_add(index).and_then(|at| program.at(at))
        .ok_or_else(|| format!("PolyASM step {}:{index} is absent", call.caller_record));
    let mut site = None;
    for index in 0..function.count {
        if step(index)?.pc == call.call_pc { site = Some(index); break; }
    }
    let site = site.ok_or_else(|| format!("call {}:{} is absent", call.caller_record, call.call_pc))?;
    let argument = step(site)?.regs[0].ok_or("hinted call requires an argument register")?;
    let mut start = site;
    while start > 0 && !transfers(step(start - 1)?.opcode) { start -= 1; }
    let mut held = BTreeMap::<Register, Held>::new();
    let value = |held: &BTreeMap<Register, Held>, register: Register|
        held.get(&register).copied().unwrap_or(Held::Entry(register));
    let mut stores = Vec::new();
    for index in start..site {
        let instruction = step(index)?;
        let name = format!("{:?}", instruction.opcode);
        let registers = instruction.regs;
        match name.as_str() {
            "Xconst8" | "Xconst16" | "Xconst32" | "Xconst64" => if let Some(target) = registers[0] {
                held.insert(target, Held::Constant(instruction.immediate));
            },
            "Xmov" => if let (Some(target), Some(source)) = (registers[0], registers[1]) {
                let copied = value(&held, source);
                held.insert(target, copied);
            },
            "XLoad64LeO64" => if let (Some(target), Some(base)) = (registers[0], registers[1]) {
                let loaded = match value(&held, base) {
                    Held::Entry(base) => Held::Load(base, instruction.immediate),
                    _ => Held::Unknown,
                };
                held.insert(target, loaded);
            },
            "Xadd64U32" => if let (Some(target), Some(base)) = (registers[0], registers[1]) {
                let offset = match value(&held, base) {
                    Held::Entry(base) => Held::Offset(base, i64::from(instruction.aux)),
                    _ => Held::Unknown,
                };
                held.insert(target, offset);
            },
            "XStore64LeO64" => if let (Some(stored), Some(base)) = (registers[0], registers[1]) {
                stores.push((value(&held, base), instruction.immediate, value(&held, stored)));
            },
            _ if name.contains("Store") => {}
            _ => if let Some(target) = registers[0] { held.insert(target, Held::Unknown); },
        }
    }
    let base = value(&held, argument);
    if matches!(base, Held::Unknown | Held::Entry(_)) { return Ok(Vec::new()); }
    let mut words = Vec::new();
    for (address, offset, stored) in stores {
        if address != base || offset < 0 || offset % 8 != 0 { continue; }
        let index = usize::try_from(offset / 8).map_err(|_| "argument word index")?;
        if words.len() <= index { words.resize(index + 1, None); }
        words[index] = Some(match stored {
            Held::Constant(value) => CallWord::Constant(value as u64),
            _ => CallWord::Computed,
        });
    }
    Ok(words)
}

/// Final Rust identifier of a symbol in v0 or legacy mangling, or the
/// symbol itself when it carries no mangling.
pub fn identifier(symbol: &str) -> &str {
    let path = symbol.strip_suffix('E').and_then(|path| {
        // Legacy mangling closes with a 17-byte `h` + 16 hex-digit element.
        let (head, tail) = path.split_at_checked(path.len().checked_sub(19)?)?;
        (tail.starts_with("17h") && tail[3..].bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then_some(head)
    }).unwrap_or(symbol);
    if !(symbol.starts_with("_R") || symbol.starts_with("_ZN") || symbol.starts_with("__ZN")) {
        return symbol;
    }
    let bytes = path.as_bytes();
    for split in (1..bytes.len()).rev() {
        if !bytes[split - 1].is_ascii_digit() { continue; }
        let mut first = split - 1;
        while first > 0 && bytes[first - 1].is_ascii_digit() { first -= 1; }
        let length = path[first..split].parse::<usize>().ok();
        if length == Some(bytes.len() - split) {
            let name = &path[split..];
            return name.strip_prefix('_').filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
                .unwrap_or(name);
        }
    }
    symbol
}

/// Role vocabulary stem: the role key without its loader qualifier.
fn role_stem(role: KernelRole) -> &'static str {
    let key = role.key();
    key.strip_suffix("_with_lm_head").unwrap_or(key)
}

/// One kernelwise role bound to a hinted callee.
#[derive(Clone, Debug)]
pub struct HintedRole {
    pub role: KernelRole,
    pub callee_record: u32,
    /// Source identifier of the callee.
    pub callee: String,
    pub contract: RoleContract,
}

/// Port handling of one actual call against a compiled bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortFill {
    /// Bucket rows beyond the actual rows hold zero.
    Zero,
    /// Bucket elements beyond the actual extent hold -1 (no cache slot).
    Index,
    /// Bucket rows beyond the actual rows repeat the final actual row.
    RepeatFinalRow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortResidency { ReadOnly, HostUpdated, Mutable }

#[derive(Clone, Debug)]
pub struct PortContract {
    pub fill: PortFill,
    pub residency: PortResidency,
    /// The last axis holds cached positions, then current positions; the
    /// current positions align to the end of the compiled axis.
    pub split_last_axis: bool,
    /// Input ordinal of the index tensor naming the rows a call writes.
    pub written_rows: Option<usize>,
    /// Attention mask: bucket padding preserves a row's result only when
    /// the row enables a position that holds a key at both extents, the
    /// current position of a split row or any position of a whole row. A
    /// call with another row runs its source body.
    pub keyed_rows: bool,
}

/// Actual port shapes of one call and the cached length its bucket names.
#[derive(Clone, Debug)]
pub struct ActualPorts {
    pub inputs: Vec<Vec<u64>>,
    pub outputs: Vec<Vec<u64>>,
    pub cached: u64,
}

/// Runtime contract of one hinted callee, shared by every bucket of its role.
#[derive(Clone, Debug)]
pub struct CallContract {
    pub role: KernelRole,
    pub word_count: usize,
    /// Bucket symbol held directly by one word: the compiled bucket admits
    /// any actual value up to its own.
    pub symbol_words: BTreeMap<&'static str, usize>,
    /// Words whose compiled value follows the bucket from other symbols.
    pub bucket_words: BTreeSet<usize>,
    /// Words that hold an address in the source call.
    pub pointer_words: BTreeSet<usize>,
    pub inputs: Vec<PortContract>,
    pub outputs: Vec<PortContract>,
    model: Arc<ModelFacts>,
}

#[derive(Debug)]
struct ModelFacts {
    config: ModelConfig,
    catalog: CheckpointCatalog,
    cache_block_size: u64,
}

impl CallContract {
    /// Actual port shapes for the bucket symbols held by `words`.
    pub fn actual_ports(&self, words: &[u64]) -> Result<ActualPorts, String> {
        let symbol = |name: &str| self.symbol_words.get(name).and_then(|&word| words.get(word))
            .copied().ok_or_else(|| format!("call requires bucket symbol {name}"));
        let mut options = KernelwiseOptions { tokenwise_sizes: vec![1], attention_sizes: vec![1],
            prefill_batch: 1, decode_batch: 1, cache_margin_blocks: 0,
            cache_block_size: self.model.cache_block_size };
        if self.role.attention() {
            let batch = symbol("B")?;
            let attention = symbol("A")?;
            if batch == 0 || attention == 0 { return Err("attention call requires positive B and A".into()); }
            options.attention_sizes = vec![attention];
            options.prefill_batch = batch;
            options.decode_batch = batch;
        } else {
            let rows = symbol("T")?;
            if rows == 0 { return Err("tokenwise call requires positive T".into()); }
            options.tokenwise_sizes = vec![rows];
        }
        let plan = KernelwisePlan::new(self.model.config.clone(), &self.model.catalog, options)?;
        let stage = plan.stages.into_iter().find(|stage| stage.role == self.role)
            .ok_or("actual plan requires the call's role")?;
        let cached = match stage.bucket {
            KernelBucket::Attention { kv_cache_size, .. } => kv_cache_size,
            KernelBucket::Tokenwise { .. } => 0,
        };
        let shapes = |ports: Vec<KernelPort>| ports.into_iter().map(|port| port.shape).collect();
        Ok(ActualPorts { inputs: shapes(stage.inputs), outputs: shapes(stage.outputs), cached })
    }
}

fn port_contract(port: &KernelPort, inputs: &[KernelPort], tokenwise: bool) -> PortContract {
    let (fill, residency) = match &port.source {
        PortSource::Parameter(_) => (PortFill::Zero, PortResidency::ReadOnly),
        PortSource::Activation(_) => (PortFill::RepeatFinalRow, PortResidency::HostUpdated),
        PortSource::Runtime { origin, .. } if origin.ends_with("block_mapping") =>
            (PortFill::Index, PortResidency::HostUpdated),
        PortSource::Runtime { .. } if port.mutable => (PortFill::Zero, PortResidency::Mutable),
        PortSource::Runtime { .. } if tokenwise && port.shape.len() == 1 =>
            (PortFill::RepeatFinalRow, PortResidency::HostUpdated),
        PortSource::Runtime { .. } => (PortFill::Zero, PortResidency::HostUpdated),
    };
    let split_last_axis = matches!(&port.source,
        PortSource::Runtime { origin, .. } if *origin == "attention_masks_mask");
    let keyed_rows = matches!(&port.source,
        PortSource::Runtime { origin, .. } if *origin == "attention_masks_mask");
    let written_rows = match &port.source {
        PortSource::Runtime { origin: "kv_caches", indices, .. } if port.mutable =>
            inputs.iter().position(|other| matches!(&other.source, PortSource::Runtime {
                origin, indices: written, .. } if origin.ends_with("write_block_mapping")
                    && written == indices)),
        _ => None,
    };
    PortContract { fill, residency, split_last_axis, written_rows, keyed_rows }
}

/// Range conditions of the I32 index inputs of one stage: token ids within
/// the embedding rows, positions within the rotary table rows, cache block
/// mappings within the cache rows or -1. A call outside them runs its
/// source body.
fn index_conditions(inputs: &[KernelPort]) -> Value {
    let named = |name: &str| inputs.iter().position(|port| port.name == name);
    let cache = inputs.iter().position(|port| port.mutable
        && matches!(&port.source, PortSource::Runtime { origin: "kv_caches", .. }));
    let conditions = inputs.iter().enumerate().filter_map(|(index, port)| {
        let PortSource::Runtime { origin, .. } = &port.source else { return None };
        let (upper, negative) = match *origin {
            "input_ids" => (named("embedding_table")?, false),
            "position_ids" => (named("rope_table")?, false),
            origin if origin.ends_with("block_mapping") => (cache?, true),
            _ => return None,
        };
        Some(json!({"indices": {"input": index, "upper": {"input_dim": [upper, 0]},
            "allow_negative_one": negative}}))
    }).collect::<Vec<_>>();
    Value::Array(conditions)
}

/// Deployment of every hinted callee of one image.
#[derive(Clone, Debug)]
pub struct HintedDeployment {
    pub model_directory: PathBuf,
    /// Kernelwise layout handed to [`crate::descriptor::DescriptorLowering`].
    pub layout: Value,
    pub identity: ManifestIdentity,
    pub roles: Vec<HintedRole>,
    /// Runtime contract by callee record.
    pub contracts: BTreeMap<u32, CallContract>,
    /// Hinted call sites whose stores disagree with their role contract.
    pub refused: Vec<(MarkedCallsite, String)>,
    /// Hinted call sites with the number of stored words the contract matched.
    pub confirmed: Vec<(MarkedCallsite, usize)>,
}

/// Directories named by absolute paths in the image's constant data that
/// hold a `config.json`. A path may run on into the next constant, so the
/// walk descends entry by entry along the longest matching name.
pub fn model_directories(image: &RuntimeImage) -> Vec<PathBuf> {
    let data = image.data();
    let path_byte = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-+=,@~".contains(&byte);
    let mut found = Vec::<PathBuf>::new();
    let mut root = None::<Vec<String>>;
    let mut index = 0;
    while index < data.len() {
        if data[index] != b'/' { index += 1; continue; }
        let mut end = index;
        while end < data.len() && path_byte(data[end]) { end += 1; }
        let run = std::str::from_utf8(&data[index + 1..end]).unwrap_or("");
        index += 1;
        if run.len() < 3 { continue; }
        let names = root.get_or_insert_with(|| entries(Path::new("/")));
        let mut directory = PathBuf::from("/");
        let mut rest = run;
        let mut level = names.clone();
        loop {
            let Some(name) = level.iter().filter(|name| rest.starts_with(name.as_str()))
                .max_by_key(|name| name.len()).cloned() else { break };
            directory.push(&name);
            if !directory.is_dir() { break; }
            if directory.join("config.json").is_file() && !found.contains(&directory) {
                found.push(directory.clone());
            }
            rest = &rest[name.len()..];
            let Some(next) = rest.strip_prefix('/') else { break };
            rest = next;
            level = entries(&directory);
        }
    }
    found
}

fn entries(directory: &Path) -> Vec<String> {
    fs::read_dir(directory).map(|entries| entries.flatten()
        .filter_map(|entry| entry.file_name().into_string().ok()).collect()).unwrap_or_default()
}

impl HintedDeployment {
    /// Derive the deployment of `image` from its hinted call sites.
    pub fn derive(image: &RuntimeImage, source: &SourcePlan) -> Result<Self, String> {
        let mut failures = Vec::new();
        let mut selected = None;
        for directory in model_directories(image) {
            let attempt = ModelConfig::read(&directory).and_then(|config|
                CheckpointCatalog::discover(&directory).and_then(|catalog| {
                    let options = bucket_options(&config)?;
                    let plan = KernelwisePlan::new(config.clone(), &catalog, options.clone())?;
                    Ok((config, catalog, options, plan))
                }));
            match attempt {
                Ok(value) => { selected = Some((directory, value)); break; }
                Err(error) => failures.push(format!("{}: {error}", directory.display())),
            }
        }
        let (model_directory, (config, catalog, options, plan)) = selected.ok_or_else(|| format!(
            "image constants name no kernelwise model directory{}{}",
            if failures.is_empty() { "" } else { ": " }, failures.join("; ")))?;
        let mut symbols = config.symbols()?;
        symbols.insert(String::from("layers"), plan.layers as f64);
        let callees = source.hint_calls().map(|call| call.callee_record).collect::<BTreeSet<_>>();
        let mut roles = Vec::new();
        for role in KernelRole::ALL {
            let stem = role_stem(role);
            let matches = callees.iter().copied().filter_map(|record| {
                let name = identifier(image.record_name(record)?);
                (name == stem || name.strip_prefix(stem).is_some_and(|rest| rest.starts_with('_')))
                    .then(|| (record, name.to_owned()))
            }).collect::<Vec<_>>();
            let [(callee_record, callee)] = matches.as_slice() else {
                return Err(format!("kernelwise role {} binds {} hinted callees: {:?}", role.key(),
                    matches.len(), matches.iter().map(|(_, name)| name).collect::<Vec<_>>()));
            };
            let stage = plan.stages.iter().find(|stage| stage.role == role)
                .ok_or_else(|| format!("kernelwise plan omits role {}", role.key()))?;
            roles.push(HintedRole { role, callee_record: *callee_record, callee: callee.clone(),
                contract: role_contract(role, stage.inputs.len(), stage.outputs.len(), &catalog) });
        }
        let mut role_templates = serde_json::Map::new();
        for hinted in &roles {
            let stage = plan.stages.iter().find(|stage| stage.role == hinted.role)
                .ok_or_else(|| format!("kernelwise plan omits role {}", hinted.role.key()))?;
            role_templates.insert(hinted.role.key().into(), json!({
                "source_conditions": index_conditions(&stage.inputs),
                "entry": {"callee": hinted.callee},
                "arguments": hinted.contract.words.iter().map(|word| word.json(&symbols))
                    .collect::<Result<Vec<_>, _>>()?,
                "scratch_bytes": hinted.contract.scratch_bytes.json(),
                "contraction_widths": hinted.contract.contraction_widths.iter().map(Expr::json)
                    .collect::<Vec<_>>(),
            }));
        }
        let layout = json!({"kernelwise": {
            "tokenwise_sizes": options.tokenwise_sizes, "attention_sizes": options.attention_sizes,
            "prefill_batch": options.prefill_batch, "decode_batch": options.decode_batch,
            "cache_margin_blocks": options.cache_margin_blocks,
            "cache_block_size": options.cache_block_size, "clusters_per_chip": 1,
            "roles": role_templates}});
        let mut refused = Vec::new();
        let mut confirmed = Vec::new();
        for call in source.hint_calls() {
            let Some(hinted) = roles.iter().find(|hinted| hinted.callee_record == call.callee_record)
                else { continue };
            match confirm(image, call, &hinted.contract, &symbols) {
                Ok(words) => confirmed.push((*call, words)),
                Err(reason) => refused.push((*call, reason)),
            }
        }
        let model = Arc::new(ModelFacts { config, catalog, cache_block_size: options.cache_block_size });
        let contracts = roles.iter().map(|hinted| {
            let stage = plan.stages.iter().find(|stage| stage.role == hinted.role).unwrap();
            let tokenwise = !hinted.role.attention();
            let mut symbol_words = BTreeMap::new();
            let mut bucket_words = BTreeSet::new();
            for (index, word) in hinted.contract.words.iter().enumerate() {
                if let Word::U64(Expr::Symbol(name)) = word {
                    if BUCKET_SYMBOLS.contains(name) { symbol_words.insert(*name, index); continue; }
                }
                if let Word::U64(value) | Word::F32(value) = word {
                    if value.uses_bucket() { bucket_words.insert(index); }
                }
            }
            (hinted.callee_record, CallContract { role: hinted.role,
                word_count: hinted.contract.words.len(), symbol_words, bucket_words,
                pointer_words: hinted.contract.words.iter().enumerate()
                    .filter(|(_, word)| word.pointer()).map(|(index, _)| index).collect(),
                inputs: stage.inputs.iter().map(|port| port_contract(port, &stage.inputs, tokenwise))
                    .collect(),
                outputs: stage.outputs.iter().map(|port| port_contract(port, &stage.inputs, tokenwise))
                    .collect(),
                model: Arc::clone(&model) })
        }).collect();
        let identity = identity(&model_directory);
        Ok(Self { model_directory, layout, identity, roles, contracts, refused, confirmed })
    }
}

/// True when some direct call of the image carries an NPU placement hint.
pub fn carries_npu_hint(polyasm_bytes: &[u8]) -> Result<bool, String> {
    use polyasm_format::ir::Architecture;
    let image = crate::decode_image(polyasm_bytes)?;
    let program = image.program();
    for record in program.records() {
        let Some(function) = program.function_by_record(record) else { continue };
        for index in 0..function.count {
            let Some(step) = function.first.checked_add(index).and_then(|at| program.at(at)) else { continue };
            if step.requested.architecture() == Some(Architecture::Npu)
                && matches!(step.opcode, Opcode::Call | Opcode::Call1 | Opcode::Call2
                    | Opcode::Call3 | Opcode::Call4) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Bucket sets of the kernelwise scheduler within the model's context.
fn bucket_options(config: &ModelConfig) -> Result<KernelwiseOptions, String> {
    let context = config.positive("max_position_embeddings")?;
    let sizes = BUCKET_LADDER.iter().copied().filter(|&size| size <= context).collect::<Vec<_>>();
    if sizes.is_empty() { return Err(format!("max_position_embeddings {context} admits no bucket")); }
    Ok(KernelwiseOptions { tokenwise_sizes: sizes.clone(), attention_sizes: sizes,
        prefill_batch: 1, decode_batch: DECODE_BATCH, cache_margin_blocks: CACHE_MARGIN_BLOCKS,
        cache_block_size: 1 })
}

/// The caller's stores agree with the role contract: the array holds the
/// contract's word count, addresses are computed, and every stored constant
/// equals the contract's bucket-independent value.
fn confirm(image: &RuntimeImage, call: &MarkedCallsite, contract: &RoleContract,
    symbols: &BTreeMap<String, f64>) -> Result<usize, String>
{
    let words = call_words(image, call)?;
    if words.is_empty() { return Ok(0); }
    if words.len() != contract.words.len() {
        return Err(format!("call stores {} words; the role contract holds {}", words.len(),
            contract.words.len()));
    }
    for (index, (stored, word)) in words.iter().zip(&contract.words).enumerate() {
        let Some(stored) = stored else {
            return Err(format!("call leaves word {index} unwritten"));
        };
        match (word, stored) {
            (word, CallWord::Constant(value)) if word.pointer() =>
                return Err(format!("word {index} holds constant {value} for an address")),
            (Word::U64(expected), CallWord::Constant(value)) if !expected.uses_bucket() => {
                let expected = whole(expected.evaluate(symbols)?)?;
                if expected != *value {
                    return Err(format!("word {index} holds {value}; the model requires {expected}"));
                }
            }
            (Word::F32(expected), CallWord::Constant(value)) if !expected.uses_bucket() => {
                let expected = u64::from((expected.evaluate(symbols)? as f32).to_bits());
                if expected != *value {
                    return Err(format!("word {index} holds f32 bits {value:#x}; the model requires {expected:#x}"));
                }
            }
            _ => {}
        }
    }
    Ok(words.len())
}

/// Manifest identity of an FXB the gateway compiles for its own loader.
fn identity(model_directory: &Path) -> ManifestIdentity {
    let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos()).unwrap_or(0);
    let name = |path: &Path| path.file_name().and_then(|name| name.to_str()).unwrap_or("").to_owned();
    let model = name(model_directory);
    let owner = model_directory.parent().map(name).unwrap_or_default();
    ManifestIdentity {
        uuid: format!("{:032x}", clock ^ (u128::from(std::process::id()) << 96)),
        created_at: utc((clock / 1_000_000_000) as i64),
        engine_version: FxbVersion { version: String::from(env!("CARGO_PKG_VERSION")),
            revision: String::from("polytime-gateway") },
        compiler_revision: String::from("polytime-source"),
        hub_repo_id: if owner.is_empty() { model } else { format!("{owner}/{model}") },
        parallel_config: ParallelConfig { tensor_parallel_size: 1, pipeline_parallel_size: 1 },
        extras: BTreeMap::new(),
    }
}

/// ISO 8601 UTC spelling of a Unix second (proleptic Gregorian calendar).
fn utc(seconds: i64) -> String {
    let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", second / 3600, second / 60 % 60, second % 60)
}
