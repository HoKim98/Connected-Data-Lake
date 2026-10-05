//! Compile marked source functions using a serving deployment's tensor ABI.

use std::{collections::{BTreeMap, BTreeSet}, fs, path::{Path, PathBuf}};

use polytime_machine_host::raw::{self, Aarch64Replacement};

use polytime_machine_npu::model_binary::{
    AxisTag, CborValue, CopyFragment, CopySlice, DistributedShape, EdfBlock, EdfBytes,
    JsonValue, StackBlock, StridedAxis, StridedShape, TaggedAxis,
    TaskTensorBinding, TensorPlaceholder, TensorSignature, WeightBlock,
};
use serde_json::{Value, json};

use crate::{
    checkpoint::CheckpointCatalog,
    compile::{DeviceLowering, LoweredModel, SourceCompilation},
    device::{EdfTensorSlice, NativeDeviceTask, NativeGroupedBf16Gemv},
    edf::{ClusterTask, EdfStage, HostTransfer, InputPort, TensorPort},
    isa::RngdAssembler,
    manifest::{KernelBucket, KernelInterface, KernelPort, KernelStage, KernelwiseOptions, KernelwisePlan,
        ModelConfig, SchedulerVariant, plan_manifest},
    matrix_idiom::{find_matrix_vectors, subdivided_widths},
    native_codegen::{NativeCallable, find_argmax_functions, find_array_functions, find_binary_functions,
        find_pairwise_functions, find_reduction_functions,
        find_scalar_array_functions, find_scalar_expression_functions,
        find_scalar_comparison_functions, find_array_comparison_functions,
        find_silu_functions, find_unary_functions},
    native_argmax, native_binary, native_compare, native_matrix, native_matmul, native_pairwise, native_reduce, native_scalar, native_vector,
    native_task::{InvocationValue, NativeTaskLayout, emit_callable},
    source::EntrySelector,
    target_contract::{TargetPort, read_edf},
};

/// Lead-PE counters of profiled stages in the IPC queues 32..63, which the
/// host reads through its PE window: 1 KiB per EDF ordinal, 62 pairs each.
const PROFILE_BASE: u64 = 0x40_8000;
/// Profile pairs per EDF: the stage, up to 30 bodies and the bulk copies.
const PROFILE_STRIDE: u64 = 512;
/// Stage pairs end where the device-body phase counters begin.
const PROFILE_END: u64 = 0x40_e000;
/// Phase counters shared by every profiled stage's matrix bodies (queue 56).
const PROFILE_PHASES: u64 = 0x40_e000;

/// Model-independent deployment ABI. Marker call sites select entries and
/// argument placement enters through this description, while executable
/// semantics come from PolyASM.
pub struct DescriptorLowering {
    deployment: Value,
    directory: PathBuf,
    source_library: Option<polytime::RuntimeImage>,
    leaf_lowerings: Vec<Box<dyn LeafLowering>>,
}

/// Inputs of one leaf lowering for one native stage. Offsets address the
/// stage's linear memory (EDF weight block, X0 slot 0).
pub struct LeafContext<'a> {
    pub image: &'a polytime::RuntimeImage,
    pub polyasm_bytes: &'a [u8],
    /// Marked callee record entered by this stage.
    pub root_record: u32,
    /// Every record the marked callee reaches through direct calls.
    pub closure: &'a [u32],
    /// Expanded stage: role, bucket, ports, argument words, scratch bytes.
    pub stage: &'a Value,
    /// Descriptor word array address; word `i` sits at `invocation_offset + 8 * i`.
    pub invocation_offset: u64,
    pub scratch_offset: u64,
    /// First linear-memory byte this lowering owns, 256-byte aligned.
    pub workspace_offset: u64,
    /// Chip placement of a stage that spans several chips.
    pub placement: Option<ChipPlacement>,
    /// Profiled stages: address of [`LEAF_PHASES`] `{count, ticks}` pairs the
    /// lowering's bodies may add their phase times to.
    pub phases: Option<u64>,
}

/// Phase pairs of a profiled stage's leaf lowerings: the stage block's pairs
/// from [`LEAF_PHASE_SLOT`] on, past the body pairs.
pub const LEAF_PHASES: u64 = 13;
const LEAF_PHASE_SLOT: u64 = 16;

/// One stage spread over several chips. Every chip runs the same text;
/// each chip's linear memory carries its own placement words. Chip index `c`
/// runs on the card at ring position `c` of the polylogy lease the runtime
/// opens its sessions over, so the graph's ring order is the chip order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipPlacement {
    /// Chips the stage spans.
    pub chips: u32,
    /// Guest offset of the placement words: +0 the chip index, +8 the PE
    /// address of the shared exchange block (written at task entry), +16 the
    /// exchange sequence, +64 a 64-byte outbox.
    pub words: u64,
    /// Byte offset of this stage's exchange area in the shared block.
    pub area: u64,
    /// Nonzero tag of this stage's exchange tokens.
    pub tag: u32,
}

/// Placement-word offsets relative to [`ChipPlacement::words`].
pub const PLACEMENT_CHIP: u64 = 0;
pub const PLACEMENT_SHARED: u64 = 8;
pub const PLACEMENT_SEQUENCE: u64 = 16;
pub const PLACEMENT_OUTBOX: u64 = 64;
/// Linear-memory bytes of the placement words.
pub const PLACEMENT_BYTES: u64 = 256;

/// Device body that replaces one source record of the closure.
pub struct LeafBody {
    pub record: u32,
    pub task: NativeDeviceTask,
    /// Native stack of the body and all of its callees.
    pub native_stack_bytes: usize,
}

pub struct LeafLowered {
    pub bodies: Vec<LeafBody>,
    /// Linear-memory bytes used from `workspace_offset`.
    pub workspace_bytes: u64,
}

/// Device lowering for source records of a marked closure. Each lowering
/// selects the records it implements from the typed PolyASM bodies.
pub trait LeafLowering: Send + Sync {
    fn name(&self) -> &str;
    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String>;
    /// Stage key that enables this lowering; `None` runs it on every stage.
    fn stage_key(&self) -> Option<&str> { None }
    /// Body the stage's second cluster runs beside the first cluster's
    /// stage, with X20 the linear memory base (`record` names the lowered
    /// record the two bodies share). `None` keeps the second cluster idle.
    fn worker(&self, _context: &LeafContext<'_>) -> Result<Option<LeafBody>, String> { Ok(None) }
    /// Bytes of the shared exchange area a stage spread over `chips` chips
    /// takes for this lowering's bodies.
    fn exchange_bytes(&self, _stage: &Value, _chips: u32) -> Result<u64, String> { Ok(0) }
}

/// Integration point for device bodies supplied outside the idiom matchers.
/// Attention bodies from `device_source_attention.rs` join this list; each
/// entry runs for every native stage after the built-in leaf idioms. The
/// expert-mixture, sink-attention, GPT row and MXFP4 lowerings run on the
/// stages whose role carries their `moe`, `attention`, `rows` and `mxfp4` keys.
fn source_leaf_lowerings() -> Vec<Box<dyn LeafLowering>> {
    vec![crate::device::NativeSplitBf16OnlineAttention::source_leaf_lowering(),
        Box::new(crate::native_core::NormLeaves), Box::new(crate::native_softmax::SoftmaxLeaves),
        Box::new(crate::native_softmax::TransposeLeaves), Box::new(crate::native_rows::RowLeaves), Box::new(crate::native_core::PairRowLeaves),
        Box::new(crate::native_moe::MixtureLeaves), Box::new(crate::native_sink_attention::SinkAttentionLeaves),
        Box::new(crate::native_gpt_rows::GptRowLeaves), Box::new(crate::native_mxfp4::Mxfp4Leaves)]
}

/// Role keys a kernelwise template hands to its stages' leaf lowerings.
const LEAF_KEYS: [&str; 4] = ["moe", "attention", "rows", "mxfp4"];

/// PEs of one RNGD cluster, the fused group one stage image drives.
const CLUSTER_PES: u64 = 4;

/// A role value with every layout expression evaluated: an object with one
/// operation key is an expression, other objects and arrays map their
/// members, a string naming a symbol is its value.
fn evaluate_tree(value: &Value, symbols: &BTreeMap<String, f64>) -> Result<Value, String> {
    const OPERATIONS: [&str; 8] = ["add", "mul", "max", "min", "sub", "div", "align", "rsqrt"];
    Ok(match value {
        Value::Object(object) if object.len() == 1
            && object.keys().all(|key| OPERATIONS.contains(&key.as_str())) =>
            Value::from(whole(evaluate(value, symbols)?)?),
        Value::Object(object) => Value::Object(object.iter()
            .map(|(key, member)| Ok((key.clone(), evaluate_tree(member, symbols)?)))
            .collect::<Result<_, String>>()?),
        Value::Array(items) => Value::Array(items.iter()
            .map(|item| evaluate_tree(item, symbols)).collect::<Result<_, _>>()?),
        Value::String(name) if symbols.contains_key(name) => Value::from(whole(symbols[name])?),
        other => other.clone(),
    })
}

impl DescriptorLowering {
    /// Add one leaf lowering after [`source_leaf_lowerings`].
    pub fn with_leaf_lowering(mut self, lowering: impl LeafLowering + 'static) -> Self {
        self.leaf_lowerings.push(Box::new(lowering));
        self
    }

    /// Stage descriptions: the explicit `stages` list, or the `kernelwise`
    /// template expanded over `config.json` roles, ports and buckets.
    pub fn stages(&self, model_directory: &Path, catalog: &CheckpointCatalog)
        -> Result<Vec<Value>, String>
    {
        match self.deployment.get("kernelwise") {
            Some(template) => kernelwise_stages(template, model_directory, catalog),
            None => Ok(array(&self.deployment, "stages")?.to_vec()),
        }
    }
}

/// Evaluate one layout expression: a number, a symbol, or
/// `{"add"|"mul"|"max"|"min": [..]}`, `{"sub"|"div"|"align": [a, b]}`, `{"rsqrt": e}`.
fn evaluate(expression: &Value, symbols: &BTreeMap<String, f64>) -> Result<f64, String> {
    if let Some(number) = expression.as_f64() { return Ok(number); }
    if let Some(name) = expression.as_str() {
        return symbols.get(name).copied().ok_or_else(|| format!("layout symbol {name}"));
    }
    let object = expression.as_object().filter(|object| object.len() == 1)
        .ok_or_else(|| format!("layout expression {expression}"))?;
    let (operation, operand) = object.iter().next().unwrap();
    let operands = || -> Result<Vec<f64>, String> {
        operand.as_array().ok_or_else(|| format!("layout {operation} requires an array"))?
            .iter().map(|value| evaluate(value, symbols)).collect()
    };
    let pair = || -> Result<(f64, f64), String> {
        match operands()?.as_slice() { &[left, right] => Ok((left, right)),
            _ => Err(format!("layout {operation} requires two operands")) }
    };
    let value = match operation.as_str() {
        "add" => operands()?.into_iter().sum(),
        "mul" => operands()?.into_iter().product(),
        "max" => operands()?.into_iter().fold(f64::NEG_INFINITY, f64::max),
        "min" => operands()?.into_iter().fold(f64::INFINITY, f64::min),
        "sub" => { let (left, right) = pair()?; left - right }
        "div" => { let (left, right) = pair()?; left / right }
        "align" => { let (left, right) = pair()?; (left / right).ceil() * right }
        "rsqrt" => 1.0 / evaluate(operand, symbols)?.sqrt(),
        other => return Err(format!("layout operation {other}")),
    };
    value.is_finite().then_some(value).ok_or_else(|| format!("layout expression {expression} is not finite"))
}

fn whole(value: f64) -> Result<u64, String> {
    (value >= 0.0 && value.fract() == 0.0 && value <= u64::MAX as f64).then_some(value as u64)
        .ok_or_else(|| format!("layout value {value} requires a nonnegative integer"))
}

fn port_index(selector: &Value, ports: &[KernelPort], field: &str) -> Result<u64, String> {
    if let Some(index) = selector.as_u64() {
        return (index < ports.len() as u64).then_some(index)
            .ok_or_else(|| format!("{field} port {index} exceeds {} ports", ports.len()));
    }
    let name = selector.as_str().ok_or_else(|| format!("{field} port selector {selector}"))?;
    let mut matches = ports.iter().enumerate().filter(|(_, port)| port.name == name).map(|(index, _)| index);
    let index = matches.next().ok_or_else(|| format!("{field} port {name}"))?;
    if let Some(other) = matches.next() {
        return Err(format!("{field} port {name} names ports {index} and {other}; select it by ordinal"));
    }
    Ok(index as u64)
}

/// Resolve one argument word of a role template against a stage's ports.
fn kernelwise_argument(word: &Value, stage: &KernelStage, symbols: &BTreeMap<String, f64>)
    -> Result<Value, String>
{
    if word.is_u64() { return Ok(word.clone()); }
    let object = word.as_object().ok_or_else(|| format!("kernelwise argument {word}"))?;
    let offset = |mut value: Value| -> Result<Value, String> {
        if let Some(expression) = object.get("offset") {
            value["offset"] = Value::from(whole(evaluate(expression, symbols)?)?);
        }
        Ok(value)
    };
    if let Some(port) = object.get("input") {
        return offset(json!({"input": port_index(port, &stage.inputs, "input")?}));
    }
    if let Some(port) = object.get("output") {
        return offset(json!({"output": port_index(port, &stage.outputs, "output")?}));
    }
    if let Some(expression) = object.get("scratch") {
        return Ok(json!({"scratch": whole(evaluate(expression, symbols)?)?}));
    }
    if let Some(expression) = object.get("u64") {
        return Ok(Value::from(whole(evaluate(expression, symbols)?)?));
    }
    if let Some(expression) = object.get("f32") {
        return Ok(json!({"f32": evaluate(expression, symbols)?}));
    }
    if object.contains_key("constant_tensor") { return Ok(word.clone()); }
    if let Some(table) = object.get("constant_layers") {
        let number = |key: &str| -> Result<Option<u64>, String> {
            table.get(key).map(|expression| evaluate(expression, symbols).and_then(whole))
                .transpose()
        };
        let from = number("from")?.unwrap_or(0);
        let to = number("to")?.ok_or_else(|| format!("constant_layers requires to: {word}"))?;
        // One tensor pattern, or several whose tensors join into each row.
        let mut resolved = match (table.get("tensor").and_then(Value::as_str),
            table.get("tensors").and_then(Value::as_array)) {
            (Some(tensor), None) => json!({"tensor": tensor, "from": from, "to": to}),
            (None, Some(tensors)) if tensors.iter().all(Value::is_string) =>
                json!({"tensors": tensors, "from": from, "to": to}),
            _ => return Err(format!("constant_layers requires a tensor pattern: {word}")),
        };
        if let Some(bytes) = number("bytes")? { resolved["bytes"] = Value::from(bytes); }
        let mut resolved = json!({"constant_layers": resolved});
        // A byte offset into the table: the word names that position.
        if let Some(expression) = object.get("offset") {
            resolved["offset"] = Value::from(whole(evaluate(expression, symbols)?)?);
        }
        return Ok(resolved);
    }
    Err(format!("kernelwise argument {word}"))
}

fn bucket_value(bucket: KernelBucket) -> Value {
    match bucket {
        KernelBucket::Tokenwise { input_size } => json!({"tokenwise": {"input_size": input_size}}),
        KernelBucket::Attention { batch_size, attention_size, kv_cache_size } =>
            json!({"attention": {"batch_size": batch_size, "attention_size": attention_size,
                "kv_cache_size": kv_cache_size}}),
    }
}

/// Expand role templates over the dense kernelwise plan of `config.json`.
/// Template: `{"roles": {role: {"entry", "bucket_entries", "arguments",
/// "scratch_bytes", "inner_widths", "port_widths", "source_conditions"}}}` plus [`KernelwiseOptions`]
/// fields. Expressions see
/// every numeric config field, `head_dim`, `layers` and `T`, `B`, `Q`, `A`, `K`.
pub fn kernelwise_stages(template: &Value, model_directory: &Path, catalog: &CheckpointCatalog)
    -> Result<Vec<Value>, String>
{
    let plan = KernelwisePlan::with_interface(ModelConfig::read(model_directory)?, catalog,
        KernelwiseOptions::from_json(template)?, KernelInterface::from_json(template)?)?;
    let roles = template.get("roles").and_then(Value::as_object)
        .ok_or("kernelwise deployment requires roles")?;
    let mut config_symbols = plan.config.symbols()?;
    config_symbols.insert(String::from("layers"), plan.layers as f64);
    let clusters = template.get("clusters_per_chip").cloned().unwrap_or(Value::from(1));
    let ports = |ports: &[KernelPort]| ports.iter().map(|port| json!({"name": port.name,
        "dtype": port.dtype, "shape": port.shape, "mutable": port.mutable})).collect::<Vec<_>>();
    plan.stages.iter().map(|stage| {
        let role = roles.get(stage.role.key())
            .ok_or_else(|| format!("kernelwise role {} requires a template", stage.role.key()))?;
        let mut symbols = config_symbols.clone();
        symbols.extend(stage.bucket.symbols().map(|(name, value)| (name.to_owned(), value as f64)));
        symbols.extend(stage.extents.iter().map(|&(name, value)| (name.to_owned(), value as f64)));
        let arguments = array(role, "arguments")?.iter()
            .map(|word| kernelwise_argument(word, stage, &symbols))
            .collect::<Result<Vec<_>, _>>()?;
        let scratch_bytes = role.get("scratch_bytes")
            .map(|expression| evaluate(expression, &symbols).and_then(whole))
            .transpose()?.unwrap_or(0);
        // Inner (K) widths beyond the port shapes that the stage's matrix
        // bodies dispatch on.
        let inner_widths = role.get("inner_widths").and_then(Value::as_array)
            .map(|widths| widths.iter().map(|expression| evaluate(expression, &symbols)
                .and_then(whole)).collect::<Result<Vec<_>, _>>()).transpose()?
            .unwrap_or_default();
        // `bucket_entries`: items naming one bucket symbol and value
        // (`{"symbol", "value"}`) or several (`{"symbols": {name: value}}`);
        // the first whose symbols all hold their values gives the stage its
        // `entry` and its `dense_attention` / `tensor_scores` keys, each in
        // place of the role's.
        let bucket_item = role.get("bucket_entries").and_then(Value::as_array)
            .and_then(|items| items.iter().find(|item| {
                let named = item.get("symbol").and_then(Value::as_str)
                    .zip(item.get("value").and_then(Value::as_f64))
                    .into_iter().collect::<Vec<_>>();
                let listed = item.get("symbols").and_then(Value::as_object).map(|map| map.iter()
                    .filter_map(|(name, value)| value.as_f64().map(|value| (name.as_str(), value)))
                    .collect::<Vec<_>>()).unwrap_or_default();
                let pairs = named.into_iter().chain(listed).collect::<Vec<_>>();
                !pairs.is_empty() && pairs.iter()
                    .all(|(symbol, value)| symbols.get(*symbol).is_some_and(|bound| bound == value))
            }));
        let key = |name: &str| bucket_item.and_then(|item| item.get(name))
            .or_else(|| role.get(name));
        // `chip_split`: `[[port, axis], ..]` ports split over the chips
        // along one axis, an input by its selector and an output as
        // `{"output": selector}` (port ordinals count the inputs first);
        // every other port holds the whole tensor on each chip. A third
        // entry `align` rounds each chip's extent ⌈extent/chips⌉ up to a
        // multiple of `align`.
        let chip_split = role.get("chip_split").and_then(Value::as_array).map(|pairs| pairs.iter()
            .map(|pair| match pair.as_array().map(Vec::as_slice) {
                Some([port, axis, rest @ ..]) if rest.len() <= 1 => {
                    let ordinal = match port.get("output") {
                        Some(output) => stage.inputs.len() as u64
                            + port_index(output, &stage.outputs, "chip_split")?,
                        None => port_index(port, &stage.inputs, "chip_split")?,
                    };
                    let align = rest.first().map(|align| align.as_u64().filter(|&align| align > 0)
                        .ok_or_else(|| format!("chip_split alignment {align}"))).transpose()?.unwrap_or(1);
                    Ok(json!([ordinal, axis.as_u64().ok_or_else(|| format!("chip_split axis {axis}"))?,
                        align]))
                }
                _ => Err(format!("chip_split entry {pair} names [port, axis] or [port, axis, align]")),
            }).collect::<Result<Vec<_>, String>>()).transpose()?.unwrap_or_default();
        let mut leaf_keys = serde_json::Map::new();
        for name in LEAF_KEYS {
            if let Some(value) = key(name) {
                leaf_keys.insert(name.to_owned(), evaluate_tree(value, &symbols)?);
            }
        }
        let mut described = json!({
            "entry": key("entry").cloned()
                .ok_or_else(|| format!("kernelwise role {} requires entry", stage.role.key()))?,
            "role": stage.role.manifest_role(),
            "bucket": bucket_value(stage.bucket),
            "inputs": ports(&stage.inputs), "outputs": ports(&stage.outputs),
            "arguments": arguments, "scratch_bytes": scratch_bytes,
            "inner_widths": inner_widths,
            "port_widths": role.get("port_widths").and_then(Value::as_bool).unwrap_or(true),
            // Role key `dense_attention`: the attention leaf carries the
            // tensor-unit path (`device_separate_attention.rs`).
            "dense_attention": key("dense_attention").and_then(Value::as_bool).unwrap_or(false),
            // Role key `tensor_scores`: the attention leaf's row path takes
            // its query-key dot products from the tensor unit.
            "tensor_scores": key("tensor_scores").and_then(Value::as_bool).unwrap_or(false),
            "source_conditions": role.get("source_conditions").cloned().unwrap_or(json!([])),
            "clusters_per_chip": clusters,
        });
        if !chip_split.is_empty() { described["chip_split"] = Value::Array(chip_split); }
        described.as_object_mut().unwrap().extend(leaf_keys);
        Ok(described)
    }).collect()
}

impl DescriptorLowering {
    pub fn read(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut deployment: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let source_library = if let Some(options) = deployment.get("pe_object_link") {
            let library_path = directory.join(text(options, "source_polyasm")?);
            let bytes = fs::read(&library_path)
                .map_err(|error| format!("{}: {error}", library_path.display()))?;
            Some(crate::decode_image(&bytes)?)
        } else { None };
        if let Some(stages) = deployment.get_mut("stages").and_then(Value::as_array_mut) {
            for stage in stages {
                let Some(contract_file) = stage.get("target_contract")
                    .and_then(Value::as_str).map(str::to_owned) else { continue };
                let contract = read_edf(directory.join(contract_file))?;
                for (field, ports) in [("inputs", &contract.inputs), ("outputs", &contract.outputs)] {
                    let values = stage.get_mut(field).and_then(Value::as_array_mut)
                        .ok_or_else(|| format!("target contract stage requires {field}"))?;
                    for value in values {
                        let Some(index) = value.get("contract_port").and_then(Value::as_u64) else { continue };
                        let port = ports.get(index as usize)
                            .ok_or_else(|| format!("target contract {field} port {index}"))?;
                        let overrides = value.as_object().cloned()
                            .ok_or("target contract port requires an object")?;
                        *value = target_port_value(port);
                        let object = value.as_object_mut().unwrap();
                        object.extend(overrides);
                        object.remove("contract_port");
                        object.entry("object_port").or_insert(Value::from(index));
                    }
                }
            }
        }
        Ok(Self { deployment, directory: directory.to_path_buf(), source_library,
            leaf_lowerings: source_leaf_lowerings() })
    }
}

fn target_port_value(port: &TargetPort) -> Value {
    serde_json::json!({
        "name": port.name,
        "dtype": port.element_type,
        "shape": port.logical_shape,
    })
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value.get(key).and_then(Value::as_str)
        .ok_or_else(|| format!("deployment field {key} requires a string"))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], String> {
    value.get(key).and_then(Value::as_array).map(Vec::as_slice)
        .ok_or_else(|| format!("deployment field {key} requires an array"))
}

fn integer(value: &Value) -> Result<u64, String> {
    value.as_u64().ok_or_else(|| format!("deployment integer: {value}"))
}

pub(crate) fn json(value: &Value) -> Result<JsonValue, String> {
    Ok(match value {
        Value::Null => JsonValue::Null,
        Value::Bool(v) => JsonValue::Bool(*v),
        Value::Number(v) => if let Some(v) = v.as_u64() { JsonValue::Unsigned(v) }
            else if let Some(v) = v.as_i64() { JsonValue::Integer(v) }
            else { JsonValue::Decimal(v.as_f64().ok_or("deployment number")?) },
        Value::String(v) => JsonValue::String(v.clone()),
        Value::Array(v) => JsonValue::Array(v.iter().map(json).collect::<Result<_, _>>()?),
        Value::Object(v) => JsonValue::Object(v.iter()
            .map(|(k,v)| Ok((k.clone(), json(v)?))).collect::<Result<_, String>>()?),
    })
}

/// Arena key of a constant argument: the checkpoint name of a
/// `constant_tensor`, or the resolved `constant_layers` table.
fn constant_key(value: &Value) -> Option<String> {
    if let Some(name) = value.get("constant_tensor").and_then(Value::as_str) {
        return Some(name.to_owned());
    }
    value.get("constant_layers").map(Value::to_string)
}

/// The rows of one per-layer checkpoint tensor for layers `from..to`
/// (`{layer}` in the pattern names the layer), concatenated in layer order.
/// `tensors` lists several patterns whose tensors join into each layer's
/// row in list order. With `bytes`, each row keeps its leading `bytes`
/// bytes: a key that identifies its layer by the tensor's leading bytes,
/// distinct per layer.
fn layer_table(checkpoint: &CheckpointCatalog, table: &Value) -> Result<Vec<u8>, String> {
    let patterns = match table.get("tensors").and_then(Value::as_array) {
        Some(list) => list.iter().map(|value| value.as_str().map(str::to_owned)
            .ok_or("constant_layers tensors names a non-string"))
            .collect::<Result<Vec<_>, _>>()?,
        None => vec![text(table, "tensor")?.to_owned()],
    };
    let pattern = patterns.join("+");
    let (from, to) = (integer(&table["from"])?, integer(&table["to"])?);
    let bytes = table.get("bytes").map(integer).transpose()?;
    let mut rows: Vec<Vec<u8>> = Vec::new();
    for layer in from..to {
        let mut row = Vec::new();
        for part in &patterns {
            let name = part.replace("{layer}", &layer.to_string());
            let tensor = checkpoint.get(&name)
                .ok_or_else(|| format!("constant_layers tensor {name}"))?;
            let elements = match bytes {
                Some(bytes) => bytes.div_ceil(tensor.element_bytes()?).min(tensor.element_count()?),
                None => tensor.element_count()?,
            };
            tensor.copy_elements(0, elements, &mut row)?;
        }
        if let Some(bytes) = bytes {
            row.resize(bytes as usize, 0);
            if rows.contains(&row) {
                return Err(format!("constant_layers {pattern}: layer {layer} repeats a \
                    {bytes}-byte key; a wider key separates the layers"));
            }
        }
        rows.push(row);
    }
    Ok(rows.concat())
}

fn block(size: u64, buffer: Vec<u8>) -> EdfBlock {
    EdfBlock { size, kind: "NpuDram".into(), buffer: EdfBytes::Inline(buffer) }
}

fn shape(axes: &[TaggedAxis]) -> DistributedShape {
    let mut stride = 1;
    let mut physical = Vec::with_capacity(axes.len());
    for axis in axes.iter().rev() {
        physical.push(StridedAxis { tag: axis.tag.clone(), size: axis.size, stride });
        stride *= axis.size;
    }
    physical.reverse();
    DistributedShape {
        inter_chip_axes: vec![TaggedAxis { tag: AxisTag::Broadcast, size: 1 }],
        intra_chip_axes: StridedShape { axes: physical, offset: 0 },
    }
}

/// Host endpoint shape `{"UnlabeledShape": {"inner": {"sizes": [..]}}}`.
fn unlabeled_shape(axes: &[TaggedAxis]) -> CborValue {
    let text = |value: &str| CborValue::Text(value.into());
    CborValue::Map(vec![(text("UnlabeledShape"), CborValue::Map(vec![(text("inner"),
        CborValue::Map(vec![(text("sizes"), CborValue::Array(axes.iter()
            .map(|axis| CborValue::Unsigned(axis.size)).collect()))]))]))])
}

/// Placement of one public tensor over a stage's chips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Distribution {
    /// Every chip holds the whole tensor.
    Whole { chips: u64 },
    /// Chip `c` holds indices `c·stride ..` of `axis`; the last chips hold
    /// fewer indices or none, and every chip allocates `stride` of them.
    Split { chips: u64, axis: usize, stride: u64 },
}

fn port(value: &Value, index: u64, distribution: Distribution)
    -> Result<(TensorPort, EdfBlock), String>
{
    let element_type = text(value, "dtype")?.to_owned();
    let element_bytes = match element_type.as_str() {
        "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
        "Float32" | "RawInt32" | "RawUint32" => 4,
        "Float64" | "RawInt64" | "RawUint64" => 8,
        "Bool" | "RawInt8" | "RawUint8" => 1,
        other => return Err(format!("deployment tensor dtype {other}")),
    };
    let axes = array(value, "shape")?.iter().enumerate().map(|(i, extent)| {
        Ok(TaggedAxis { tag: AxisTag::LabelStride { label: i.to_string(), stride: 1 },
            size: integer(extent)? })
    }).collect::<Result<Vec<_>, String>>()?;
    let total = axes.iter().map(|axis| axis.size).product::<u64>() * element_bytes;
    let (layout, size, fragments_by_chip) = match distribution {
        Distribution::Whole { chips } => {
            let mut layout = shape(&axes);
            layout.inter_chip_axes = vec![TaggedAxis { tag: AxisTag::Broadcast, size: chips }];
            // The serving loader derives each public tensor's PCIe
            // projection from its host/DRAM Copy edge. CopySlice
            // coordinates describe byte ranges.
            let endpoint = CopySlice {
                axes: vec![StridedAxis { tag: AxisTag::None, size: total, stride: 1 }], base: 0,
            };
            let whole = CopyFragment { source: endpoint.clone(), destination: endpoint };
            (layout, total, vec![vec![whole]; chips as usize])
        }
        Distribution::Split { chips, axis, stride } => {
            let extent = axes.get(axis).map(|axis| axis.size)
                .ok_or_else(|| format!("chip split axis {axis} of a rank-{} tensor", axes.len()))?;
            let outer = axes[..axis].iter().map(|axis| axis.size).product::<u64>();
            let inner = axes[axis + 1..].iter().map(|axis| axis.size).product::<u64>() * element_bytes;
            let mut local = axes.clone();
            local[axis].size = stride;
            let mut layout = shape(&local);
            layout.inter_chip_axes = vec![TaggedAxis {
                tag: AxisTag::LabelStride { label: axis.to_string(), stride }, size: chips }];
            let fragments = (0..chips).map(|chip| {
                let first = chip * stride;
                let count = extent.saturating_sub(first).min(stride);
                if count == 0 { return Vec::new(); }
                let slice = |pitch: u64, base: u64| {
                    let mut slice_axes = Vec::new();
                    if outer > 1 {
                        slice_axes.push(StridedAxis { tag: AxisTag::None, size: outer, stride: pitch });
                    }
                    slice_axes.push(StridedAxis { tag: AxisTag::None, size: count * inner, stride: 1 });
                    CopySlice { axes: slice_axes, base }
                };
                vec![CopyFragment { source: slice(extent * inner, first * inner),
                    destination: slice(stride * inner, 0) }]
            }).collect();
            (layout, outer * stride * inner, fragments)
        }
    };
    let signature = TensorSignature::distributed(&layout, &axes, element_type.clone());
    let placeholder = TensorPlaceholder::dram(text(value, "name")?.into(),
        &layout, &axes, element_type.clone(), Some(&layout.inter_chip_axes[0]), None, vec![]);
    let mut host = TensorPlaceholder::host(unlabeled_shape(&axes), element_type);
    host.name = text(value, "name")?.into();
    host.buffer_type = String::from("Host");
    let host_transfer = Some(HostTransfer {
        tensor_index: index + 1,
        placeholder: host,
        fragments_by_chip,
    });
    Ok((TensorPort {
        binding: TaskTensorBinding { tensor_index: index, block_index: index / 2,
            offset: 0, size_in_bytes: size },
        signature, placeholder, host_transfer,
    }, block(size, vec![])))
}

/// The nonzero exchange tag of EDF `ordinal`: the loader identity's leading
/// hexadecimal digits mixed with the ordinal, distinct per compile.
fn exchange_tag(uuid: &str, ordinal: usize) -> u32 {
    let digits = uuid.chars().filter(char::is_ascii_hexdigit).take(8).collect::<String>();
    let prefix = u32::from_str_radix(&digits, 16).unwrap_or(0);
    (prefix ^ (ordinal as u32 + 1).rotate_left(16)).max(1)
}

impl DeviceLowering for DescriptorLowering {
    fn lower(&self, input: SourceCompilation<'_>) -> Result<LoweredModel, String> {
        let stages = self.stages(input.model_directory, input.checkpoint)?;
        let identity = input.loader_identity.ok_or("deployment requires loader identity")?;
        let variants = stages.iter().map(|stage| Ok(SchedulerVariant {
            role: text(stage, "role")?.into(),
            bucket: json(stage.get("bucket").ok_or("deployment stage bucket")?)?,
        })).collect::<Result<Vec<_>, String>>()?;
        let mut manifest = plan_manifest(input.model_directory, &variants, identity)?;
        // Each native stage enters the callee record of one marker call site.
        let entries = stages.iter().map(|stage| {
            if stage.get("pe_object").is_some() { return Ok(None); }
            let selector = EntrySelector::from_json(stage.get("entry")
                .ok_or("deployment stage requires entry")?)?;
            input.source.select_entry(input.image, &selector).map(Some)
        }).collect::<Result<Vec<_>, String>>()?;
        let callables = entries.iter().flatten().copied().collect::<BTreeSet<_>>().into_iter()
            .map(|record| Ok(NativeCallable { root_record: record,
                image: raw::aarch64_with_replacements(input.polyasm_bytes,
                    record, &[], raw::Aarch64GuestStack::Caller)
                    .map_err(|error| format!("device callable {record} emission: {error:?}"))?,
            })).collect::<Result<Vec<_>, String>>()?;
        // Matrix-vector sums keep the source's sequential FP32 order on the
        // core's vector unit; Qwen's only one is the single-row RMS dot product.
        let matrix_functions = find_matrix_vectors(input.image);
        let device_matrix = self.deployment.get("matrix_vectors").and_then(Value::as_bool)
            .unwrap_or(false);
        let core_bodies = self.deployment.get("core_elementwise").and_then(Value::as_bool)
            .unwrap_or(true);
        // SiLU, the BF16 product and the FP32 + BF16 sum over HBM arrays stream
        // through the slice vector units of the PE group.
        let stream_bodies = self.deployment.get("stream_elementwise").and_then(Value::as_bool)
            .unwrap_or(true);
        // The long-K stationary shape gives wrong logits on hardware; wider K
        // runs as split-K wide FP32 parts (bit 3). Layout `stationary_forms`
        // bit 2 selects the long shape.
        let stationary_matmul = self.deployment.get("stationary_forms").and_then(Value::as_u64)
            .unwrap_or(11) as u8;
        let stream_pes = self.deployment.get("stream_pes").and_then(Value::as_u64)
            .unwrap_or(4) as usize;
        // Layout `one_row_k_groups: false` leaves the K-group text out of
        // one-row matrix bodies (`MatmulPlan::one_row_groups`).
        let one_row_groups = self.deployment.get("one_row_k_groups").and_then(Value::as_bool)
            .unwrap_or(true);
        let matmul_functions = native_matmul::find_leaves(input.image);
        // Single-value functions stay on the core: one scalar result costs a
        // few core instructions against a device round trip of microseconds.
        let scalar_bodies = self.deployment.get("scalar_bodies").and_then(Value::as_bool)
            .unwrap_or(false);
        let unary_functions = find_unary_functions(input.image).into_iter()
            .filter(|_| scalar_bodies).collect::<Vec<_>>();
        let array_functions = find_array_functions(input.image);
        let mut reduction_functions = find_reduction_functions(input.image);
        // Ordered BF16 square sums keep one live lane per packet, so the
        // vector unit adds nothing to the core's sequential FP32 loop; those
        // reductions and their expression composites stay on the core.
        let square_sums = self.deployment.get("square_sums").and_then(Value::as_bool)
            .unwrap_or(false);
        if square_sums {
            reduction_functions.extend(crate::native_codegen::find_square_sum_functions(input.image));
        }
        let mut binary_functions = find_binary_functions(input.image);
        binary_functions.extend(find_silu_functions(input.image));
        let scalar_array_functions = find_scalar_array_functions(input.image);
        let scalar_expression_functions = find_scalar_expression_functions(input.image)
            .into_iter().filter(|function| match &function.expression.prologue {
                Some(prologue) => !prologue.square_bf16 || square_sums,
                None => scalar_bodies,
            }).collect::<Vec<_>>();
        let pairwise_functions = find_pairwise_functions(input.image);
        let argmax_functions = find_argmax_functions(input.image);
        let scalar_comparison_functions = find_scalar_comparison_functions(input.image)
            .into_iter().filter(|_| scalar_bodies).collect::<Vec<_>>();
        let array_comparison_functions = find_array_comparison_functions(input.image);
        let native_stack_bytes = self.deployment.get("native_stack_bytes")
            .and_then(Value::as_u64).unwrap_or(1024 * 1024);
        // Layout `profile`: true times the stage, its bodies, bulk copies,
        // matrix phases and memory probes; "stages" times the stage alone.
        let profile_stages = self.deployment.get("profile").and_then(Value::as_str) == Some("stages");
        let profile = self.deployment.get("profile").and_then(Value::as_bool).unwrap_or(false);
        let subdivided = self.deployment.get("subdivided_widths").and_then(Value::as_bool)
            .unwrap_or(true);
        let deployment_clusters = self.deployment.get("clusters_per_chip")
            .and_then(Value::as_u64).unwrap_or(2);
        // PEs per chip cluster; the loader's tensor-parallel size counts the
        // PEs of every chip the deployment spans.
        let cluster_pes = self.deployment.get("cluster_pes").and_then(Value::as_u64)
            .unwrap_or(CLUSTER_PES);
        let parallel_pes = u64::from(identity.parallel_config.tensor_parallel_size);
        // Exchange areas of the multi-chip stages, disjoint in the shared
        // block that every stage of a chip shares.
        let mut exchange_end = 0_u64;
        let mut result = Vec::with_capacity(stages.len());
        let mut object_bindings = Vec::new();
        let mut native_bindings = Vec::new();
        for (ordinal, (stage, variant)) in stages.iter().zip(&manifest.variants).enumerate() {
            if stage.get("pe_object").is_some() {
                let (compiled, binding) = crate::pe_object::lower_stage(&input,
                    &self.deployment, &self.directory, stage, variant, ordinal,
                    self.source_library.as_ref().ok_or("licensed stage requires an ordinary source library")?)?;
                result.push(compiled);
                object_bindings.push(binding);
                continue;
            }
            let record = entries[ordinal].ok_or("native stage entry")?;
            let stage_base = (profile || profile_stages)
                .then_some(PROFILE_BASE + PROFILE_STRIDE * ordinal as u64)
                .filter(|base| base + PROFILE_STRIDE <= PROFILE_END);
            let profile_base = profile.then_some(PROFILE_BASE + PROFILE_STRIDE * ordinal as u64)
                .filter(|base| base + PROFILE_STRIDE <= PROFILE_END);
            if let Some(base) = stage_base {
                eprintln!("{}: profile slot {:#x} stage", variant.edf_path, base - PROFILE_BASE);
            }
            let baseline = callables.iter().find(|callable| callable.root_record == record)
                .ok_or("native stage callable")?;
            let entry = input.image.record_name(record).filter(|name| !name.is_empty())
                .map(str::to_owned).unwrap_or_else(|| format!("record {record}"));
            let entry = entry.as_str();
            let clusters = stage.get("clusters_per_chip").and_then(Value::as_u64)
                .unwrap_or(deployment_clusters) as u32;
            // Chips: the tensor-parallel PEs over the PEs of one chip's
            // clusters; a group within one chip spans one chip.
            let chip_pes = u64::from(clusters) * cluster_pes;
            let chips = parallel_pes.div_ceil(chip_pes).max(1);
            if chips > 1 && parallel_pes % chip_pes != 0 {
                return Err(format!("{}: {parallel_pes} tensor-parallel PEs leave a partial chip of \
                    {clusters} clusters × {cluster_pes} PEs", variant.edf_path));
            }
            eprintln!("{}: {} {} entry {entry} (record {record}) chips {chips}", variant.edf_path,
                variant.scheduler.role, stage.get("bucket").unwrap_or(&Value::Null));
            let input_values = array(stage, "inputs")?;
            let output_values = array(stage, "outputs")?;
            let argument_values = array(stage, "arguments")?;
            let invocation_offset = baseline.image.linear_memory_bytes.next_multiple_of(256);
            let scratch_offset = (invocation_offset + argument_values.len() as u64 * 8)
                .next_multiple_of(256);
            let scratch_bytes = stage.get("scratch_bytes").and_then(Value::as_u64).unwrap_or(0);
            let matrix_offset = (scratch_offset + scratch_bytes).next_multiple_of(256);
            let mut read_only = Vec::new();
            for (word, argument) in argument_values.iter().enumerate() {
                let Some(index) = argument.get("input").and_then(Value::as_u64) else { continue };
                let value = input_values.get(index as usize).ok_or("argument input index")?;
                if value.get("mutable").and_then(Value::as_bool).unwrap_or(false)
                    || value.get("host_updated").and_then(Value::as_bool).unwrap_or(false)
                    || value.get("dtype").and_then(Value::as_str) != Some("Bfloat16") {
                    continue;
                }
                let elements = array(value, "shape")?.iter()
                    .try_fold(1_u64, |size, extent| integer(extent).map(|extent| size * extent))?;
                let offset = argument.get("offset").map(integer).transpose()?.unwrap_or(0);
                read_only.push(native_matrix::ReadOnlyInput {
                    invocation_word: invocation_offset + word as u64 * 8,
                    bytes: (elements * 2).checked_sub(offset)
                        .ok_or("argument offset exceeds its input allocation")?,
                });
            }
            // Role `port_widths: false` keeps the listed inner widths
            // alone; the port shapes' trailing extents join them otherwise.
            let port_widths = stage.get("port_widths").and_then(Value::as_bool).unwrap_or(true);
            let widths = input_values.iter().chain(output_values).filter(|_| port_widths)
                .filter_map(|value| value.get("shape").and_then(Value::as_array))
                .filter(|shape| shape.len() >= 2)
                .filter_map(|shape| shape.last().and_then(Value::as_u64))
                .chain(stage.get("inner_widths").and_then(Value::as_array).into_iter()
                    .flatten().filter_map(Value::as_u64))
                .filter(|&width| NativeGroupedBf16Gemv::new(width).is_ok())
                .collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
            let closure = input.source.roots().iter()
                .find(|root| root.root_record == baseline.root_record)
                .ok_or("source callable closure")?;
            // Layout `subdivided_widths: false` keeps the port and listed
            // inner widths without their power-of-two subdivisions.
            let widths = if subdivided { subdivided_widths(input.image, &widths,
                &closure.reachable_records) } else { widths }
                .into_iter().filter(|&width| NativeGroupedBf16Gemv::new(width).is_ok())
                .collect::<Vec<_>>();
            eprintln!("{}: inner widths {widths:?}", variant.edf_path);
            let matrix_tasks = matrix_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .filter(|_| device_matrix || core_bodies)
                .map(|function| Ok((function.record, if device_matrix {
                    native_matrix::emit_callable_output(function.arguments, &widths, matrix_offset,
                        &read_only, function.output)?
                } else {
                    crate::native_core::emit_matrix_vector(function.arguments, function.output)?
                })))
                .collect::<Result<Vec<_>, String>>()?;
            let matrix_bytes = if matrix_tasks.is_empty() || !device_matrix { 0 }
                else { native_matrix::workspace_bytes(&widths)? };
            if !matrix_tasks.is_empty() {
                eprintln!("{}: {} matrix-vector bodies", variant.edf_path, matrix_tasks.len());
            }
            let matmul_offset = (matrix_offset + matrix_bytes).next_multiple_of(256);
            let matmul_plan = native_matmul::MatmulPlan {
                phases: profile.then_some(PROFILE_PHASES),
                stationary: stationary_matmul,
                // A tokenwise stage's calls carry at most its T rows.
                max_rows: stage.get("bucket").and_then(|bucket| bucket.get("tokenwise"))
                    .and_then(|tokenwise| tokenwise.get("input_size")).and_then(Value::as_u64),
                one_row_groups,
                ..native_matmul::MatmulPlan::default()
            };
            // Leaves with one argument layout share one body: each record's
            // text sets X9 to its output element and branches to the body.
            let reachable_matmuls = matmul_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .collect::<Vec<_>>();
            let mut matmul_shared: Vec<(Vec<u32>, NativeDeviceTask)> = Vec::new();
            let mut matmul_tasks = Vec::new();
            // Every matrix leaf enters one body through its own entry text,
            // which passes its argument slots and output element in registers.
            for function in &reachable_matmuls {
                let thunk = native_matmul::shared_entry(function.arguments, function.output);
                match matmul_shared.first_mut() {
                    Some((records, _)) => records.push(function.record),
                    None => matmul_shared.push((vec![function.record],
                        native_matmul::emit_callable_shared(&widths, matmul_plan)?)),
                }
                matmul_tasks.push((function.record,
                    NativeDeviceTask { bytes: thunk, required_load_alignment: 4 }));
            }
            for (records, body) in &matmul_shared {
                eprintln!("{}: shared matrix body {} bytes for records {records:?}",
                    variant.edf_path, body.bytes.len());
            }
            let matmul_bytes = if matmul_tasks.is_empty() { 0 }
                else { native_matmul::workspace_bytes(&widths)? };
            if !matmul_tasks.is_empty() {
                eprintln!("{}: {} Tensor/DPE batched matrix bodies", variant.edf_path,
                    matmul_tasks.len());
            }
            let unary_offset = (matmul_offset + matmul_bytes).next_multiple_of(256);
            let unary_tasks = unary_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_vector::emit_callable(function.operation, function.arguments,
                        unary_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let unary_bytes = if unary_tasks.is_empty() { 0 }
                else { native_vector::WORKSPACE_BYTES };
            if !unary_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector unary bodies", variant.edf_path, unary_tasks.len());
            }
            let array_offset = (unary_offset + unary_bytes).next_multiple_of(256);
            let array_tasks = array_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_vector::emit_vector_callable(function.operation, function.arguments,
                        array_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let array_bytes = if array_tasks.is_empty() { 0 }
                else { native_vector::VECTOR_WORKSPACE_BYTES };
            if !array_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector array bodies", variant.edf_path, array_tasks.len());
            }
            let binary_offset = (array_offset + array_bytes).next_multiple_of(256);
            // Products and sums the core's vector unit rounds exactly as the
            // source does run there; the device keeps the remaining forms.
            let core_binary = |operation, format, same: bool|
                -> Option<crate::native_core::Elementwise>
            {
                use crate::native_core::Elementwise;
                use native_binary::{BinaryFormat, BinaryOperation};
                if !core_bodies { return None; }
                match (operation, format) {
                    (BinaryOperation::SigmoidMul, BinaryFormat::F32ToBf16) if same =>
                        Some(Elementwise::SiluF32ToBf16),
                    (BinaryOperation::Mul, BinaryFormat::Bf16) => Some(Elementwise::MulBf16),
                    (BinaryOperation::Mul, BinaryFormat::F32ToBf16) => Some(Elementwise::MulF32ToBf16),
                    (BinaryOperation::Add, BinaryFormat::F32Bf16ToBf16) =>
                        Some(Elementwise::AddF32Bf16ToBf16),
                    (BinaryOperation::Add, BinaryFormat::Bf16) => Some(Elementwise::AddBf16),
                    (BinaryOperation::SigmoidMul, BinaryFormat::SiluRoundedF32ToBf16) =>
                        Some(Elementwise::SiluProductRoundedF32),
                    (BinaryOperation::SigmoidMul, BinaryFormat::SiluBf16ToBf16) =>
                        Some(Elementwise::SiluProductBf16),
                    _ => None,
                }
            };
            // Streamed leaves enter one shared engine through their entry
            // text; the engine holds each stream's Main images and core body.
            let mut streams: Vec<crate::native_stream::Stream> = Vec::new();
            let mut stream_records = Vec::new();
            let binary_tasks = binary_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    match core_binary(function.operation, function.format,
                        function.arguments.lhs == function.arguments.rhs) {
                        Some(operation) if stream_bodies
                            && crate::native_stream::Stream::for_elementwise(operation).is_some() => {
                            let stream = crate::native_stream::Stream::for_elementwise(operation)
                                .ok_or("stream operation")?;
                            let index = match streams.iter().position(|&known| known == stream) {
                                Some(index) => index,
                                None => { streams.push(stream); streams.len() - 1 }
                            };
                            stream_records.push(function.record);
                            NativeDeviceTask { bytes: crate::native_stream::shared_entry(index as u32,
                                stream, crate::native_stream::StreamArguments {
                                    inputs: [Some(function.arguments.lhs), Some(function.arguments.rhs)],
                                    output: function.arguments.output,
                                    length: function.arguments.length })?,
                                required_load_alignment: 4 }
                        }
                        Some(operation) => crate::native_core::emit_elementwise(operation,
                            crate::native_core::ElementwiseArguments {
                                left: function.arguments.lhs,
                                right: (operation != crate::native_core::Elementwise::SiluF32ToBf16)
                                    .then_some(function.arguments.rhs),
                                output: function.arguments.output,
                                length: function.arguments.length, scalar: 256,
                            })?,
                        None => native_binary::emit_callable_format(function.operation,
                            function.arguments, binary_offset, function.format)?,
                    })))
                .collect::<Result<Vec<_>, String>>()?;
            let binary_bytes = if binary_tasks.is_empty() { 0 }
                else { native_binary::WORKSPACE_BYTES };
            if !binary_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector binary bodies", variant.edf_path, binary_tasks.len());
            }
            let scalar_array_offset = (binary_offset + binary_bytes).next_multiple_of(256);
            let scalar_array_tasks = scalar_array_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    if let Some(operation) = (core_bodies
                        && function.operation == native_binary::BinaryOperation::Mul)
                        .then_some(function.format).and_then(|format| match format {
                            native_binary::BinaryFormat::F32 =>
                                Some(crate::native_core::Elementwise::ScaleF32),
                            native_binary::BinaryFormat::Bf16 =>
                                Some(crate::native_core::Elementwise::ScaleBf16),
                            _ => None,
                        }) {
                        crate::native_core::emit_elementwise(operation,
                            crate::native_core::ElementwiseArguments {
                                left: function.arguments.input, right: None,
                                output: function.arguments.output,
                                length: function.arguments.length,
                                scalar: function.arguments.scalar_float,
                            })?
                    } else {
                        native_binary::emit_scalar_callable_operation(function.operation,
                            function.arguments, scalar_array_offset, function.format)?
                    })))
                .collect::<Result<Vec<_>, String>>()?;
            let scalar_array_bytes = if scalar_array_tasks.is_empty() { 0 }
                else { native_binary::WORKSPACE_BYTES };
            if !scalar_array_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector scalar-array bodies", variant.edf_path,
                    scalar_array_tasks.len());
            }
            let reduction_offset = (scalar_array_offset + scalar_array_bytes).next_multiple_of(256);
            let reduction_tasks = reduction_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    if function.square_bf16 {
                        native_reduce::emit_bf16_square_callable(function.arguments,
                            reduction_offset)?
                    } else {
                        native_reduce::emit_callable(function.operation, function.arguments,
                            reduction_offset)?
                    })))
                .collect::<Result<Vec<_>, String>>()?;
            let reduction_bytes = if reduction_tasks.is_empty() { 0 }
                else { native_reduce::WORKSPACE_BYTES };
            if !reduction_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector reduction bodies", variant.edf_path,
                    reduction_tasks.len());
            }
            let expression_offset = (reduction_offset + reduction_bytes).next_multiple_of(256);
            let expression_functions = scalar_expression_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .collect::<Vec<_>>();
            let expression_tasks = expression_functions.iter()
                .map(|function| Ok((function.record,
                    native_scalar::emit_callable(&function.expression, expression_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let expression_bytes = expression_functions.iter()
                .map(|function| native_scalar::workspace_bytes(&function.expression))
                .collect::<Result<Vec<_>, String>>()?.into_iter().max().unwrap_or(0);
            if !expression_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector scalar expressions", variant.edf_path,
                    expression_tasks.len());
            }
            let pairwise_offset = (expression_offset + expression_bytes).next_multiple_of(256);
            let pairwise_tasks = pairwise_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record, if core_bodies {
                    crate::native_core::emit_pairwise(crate::native_core::PairArguments {
                        input: function.arguments.input,
                        coefficients: function.arguments.coefficients,
                        output: function.arguments.output, pairs: function.arguments.pairs,
                        groups: function.arguments.groups,
                    })?
                } else {
                    native_pairwise::emit_callable(function.arguments, pairwise_offset)?
                })))
                .collect::<Result<Vec<_>, String>>()?;
            let pairwise_bytes = if pairwise_tasks.is_empty() { 0 }
                else { native_pairwise::WORKSPACE_BYTES };
            if !pairwise_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector pair transforms", variant.edf_path,
                    pairwise_tasks.len());
            }
            let argmax_offset = (pairwise_offset + pairwise_bytes).next_multiple_of(256);
            let argmax_tasks = argmax_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_argmax::emit_callable(function.arguments, argmax_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let argmax_bytes = if argmax_tasks.is_empty() { 0 }
                else { native_argmax::WORKSPACE_BYTES };
            if !argmax_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector argmax bodies", variant.edf_path,
                    argmax_tasks.len());
            }
            let scalar_comparison_offset = (argmax_offset + argmax_bytes).next_multiple_of(256);
            let scalar_comparison_tasks = scalar_comparison_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_compare::emit_scalar_callable(function.arguments, scalar_comparison_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let scalar_comparison_bytes = if scalar_comparison_tasks.is_empty() { 0 }
                else { native_compare::WORKSPACE_BYTES };
            if !scalar_comparison_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector scalar comparisons", variant.edf_path,
                    scalar_comparison_tasks.len());
            }
            let array_comparison_offset = (scalar_comparison_offset + scalar_comparison_bytes)
                .next_multiple_of(256);
            let array_comparison_tasks = array_comparison_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_compare::emit_array_callable(function.arguments, array_comparison_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let array_comparison_bytes = if array_comparison_tasks.is_empty() { 0 }
                else { native_compare::ARRAY_WORKSPACE_BYTES };
            if !array_comparison_tasks.is_empty() {
                eprintln!("{}: {} Tensor/vector array comparisons", variant.edf_path,
                    array_comparison_tasks.len());
            }
            let mut leaf_offset = (array_comparison_offset + array_comparison_bytes).next_multiple_of(256);
            let enabled = |lowering: &&Box<dyn LeafLowering>| lowering.stage_key()
                .is_none_or(|key| stage.get(key).is_some());
            // A stage over several chips keeps its placement words in linear
            // memory and its exchange area in the shared block.
            let placement = if chips > 1 {
                let words = leaf_offset;
                leaf_offset += PLACEMENT_BYTES;
                let mut area_bytes = 0;
                for lowering in self.leaf_lowerings.iter().filter(enabled) {
                    area_bytes += lowering.exchange_bytes(stage, chips as u32)
                        .map_err(|error| format!("{} {}: {error}", variant.edf_path, lowering.name()))?
                        .next_multiple_of(256);
                }
                let area = exchange_end;
                exchange_end += area_bytes;
                if area_bytes > 0 {
                    eprintln!("{}: exchange area {area:#x}..{exchange_end:#x}", variant.edf_path);
                }
                Some((ChipPlacement { chips: chips as u32, words, area,
                    tag: exchange_tag(&identity.uuid, ordinal) }, area_bytes))
            } else { None };
            let mut leaf_bodies = Vec::new();
            let mut worker = None;
            for lowering in self.leaf_lowerings.iter().filter(enabled) {
                let context = LeafContext {
                    image: input.image, polyasm_bytes: input.polyasm_bytes,
                    root_record: record, closure: &closure.reachable_records, stage,
                    invocation_offset, scratch_offset, workspace_offset: leaf_offset,
                    placement: placement.map(|(placement, _)| placement),
                    phases: profile_base.map(|base| base + 16 * LEAF_PHASE_SLOT),
                };
                let lowered = lowering.lower(&context)
                    .map_err(|error| format!("{} {}: {error}", variant.edf_path, lowering.name()))?;
                if clusters > 1 {
                    if let Some(body) = lowering.worker(&context)
                        .map_err(|error| format!("{} {}: {error}", variant.edf_path, lowering.name()))? {
                        if worker.is_some() {
                            return Err(format!("{}: two cluster worker bodies", variant.edf_path));
                        }
                        eprintln!("{}: cluster worker {} bytes, native stack {}", variant.edf_path,
                            body.task.bytes.len(), body.native_stack_bytes);
                        worker = Some(body);
                    }
                }
                if !lowered.bodies.is_empty() {
                    eprintln!("{}: {} {} bodies", variant.edf_path, lowered.bodies.len(), lowering.name());
                }
                leaf_offset = (leaf_offset + lowered.workspace_bytes).next_multiple_of(256);
                leaf_bodies.extend(lowered.bodies);
            }
            let mut memory_bytes = leaf_offset;
            let mut constant_offsets = BTreeMap::new();
            let mut constant_data = Vec::new();
            for value in argument_values {
                let Some(key) = constant_key(value) else { continue };
                if constant_offsets.contains_key(&key) { continue; }
                let data = match value.get("constant_layers") {
                    Some(table) => layer_table(input.checkpoint, table)?,
                    None => {
                        let tensor = input.checkpoint.get(&key)
                            .ok_or_else(|| format!("source constant tensor {key}"))?;
                        let mut data = Vec::with_capacity(usize::try_from(tensor.byte_len)
                            .map_err(|_| format!("source constant tensor {key} exceeds host width"))?);
                        tensor.copy_elements(0, tensor.element_count()?, &mut data)?;
                        data
                    }
                };
                constant_offsets.insert(key, memory_bytes);
                let offset = memory_bytes;
                memory_bytes = memory_bytes.checked_add(data.len() as u64)
                    .ok_or("source constant arena overflows")?.next_multiple_of(256);
                constant_data.push((offset, data));
            }
            let lowered;
            let callable = if matrix_tasks.is_empty() && matmul_tasks.is_empty() && unary_tasks.is_empty()
                && array_tasks.is_empty() && binary_tasks.is_empty()
                && scalar_array_tasks.is_empty() && reduction_tasks.is_empty()
                && expression_tasks.is_empty() && pairwise_tasks.is_empty()
                && argmax_tasks.is_empty() && scalar_comparison_tasks.is_empty()
                && array_comparison_tasks.is_empty() && leaf_bodies.is_empty() { baseline } else {
                let replacements = matrix_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_matrix::STACK_BYTES
                        .max(crate::native_core::STACK_BYTES)),
                }).chain(matmul_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_matmul::STACK_BYTES),
                })).chain(unary_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_vector::STACK_BYTES),
                })).chain(array_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_vector::VECTOR_STACK_BYTES),
                })).chain(binary_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_binary::STACK_BYTES
                        .max(crate::native_core::STACK_BYTES)
                        .max(crate::native_stream::STACK_BYTES)),
                })).chain(scalar_array_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_binary::STACK_BYTES
                        .max(crate::native_core::STACK_BYTES)),
                })).chain(reduction_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_reduce::STACK_BYTES),
                })).chain(expression_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_scalar::STACK_BYTES),
                })).chain(pairwise_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_pairwise::STACK_BYTES),
                })).chain(argmax_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_argmax::STACK_BYTES),
                })).chain(scalar_comparison_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_compare::STACK_BYTES),
                })).chain(array_comparison_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_compare::ARRAY_STACK_BYTES),
                })).chain(leaf_bodies.iter().map(|body| Aarch64Replacement {
                    record: body.record, text: &body.task.bytes,
                    alignment: body.task.required_load_alignment as usize,
                    native_stack_bytes: Some(body.native_stack_bytes),
                })).collect::<Vec<_>>();
                let mut replaced = replacements.iter().map(|replacement| {
                    let name = input.image.record_name(replacement.record).unwrap_or("");
                    // A mangled path ends in `<length><identifier>`.
                    let leaf = (1..name.len()).rev().find(|&length|
                        name[..name.len() - length].ends_with(&length.to_string()))
                        .map(|length| &name[name.len() - length..])
                        .filter(|leaf| leaf.len() > 2 && !leaf.starts_with('_')).unwrap_or(name);
                    format!("{leaf}#{}", replacement.record)
                }).collect::<Vec<_>>();
                eprintln!("{}: body bytes {}", variant.edf_path, replaced.iter().zip(&replacements)
                    .map(|(name, body)| format!("{name}={}", body.text.len()))
                    .collect::<Vec<_>>().join(" "));
                if let Some(base) = profile_base {
                    for (slot, name) in replaced.iter().enumerate() {
                        eprintln!("{}: profile slot {:#x} {name}", variant.edf_path,
                            base + 16 * (slot as u64 + 1) - PROFILE_BASE);
                    }
                }
                if profile_base.is_some() && replacements.len() as u64 >= LEAF_PHASE_SLOT {
                    return Err(format!("{}: profile holds {} bodies before the leaf phase pairs",
                        variant.edf_path, LEAF_PHASE_SLOT - 1));
                }
                let wrapped = profile_base.map(|base| replacements.iter().enumerate()
                    .map(|(slot, replacement)| crate::native_task::profiled_body(replacement.text,
                        replacement.alignment, base + 16 * (slot as u64 + 1)))
                    .collect::<Vec<_>>()).unwrap_or_default();
                let replacements = if profile_base.is_some() {
                    replacements.iter().zip(&wrapped).map(|(replacement, text)| Aarch64Replacement {
                        record: replacement.record, text, alignment: replacement.alignment,
                        native_stack_bytes: replacement.native_stack_bytes.map(|bytes| bytes + 32),
                    }).collect::<Vec<_>>()
                } else { replacements };
                replaced.sort();
                eprintln!("{}: device bodies {}", variant.edf_path, replaced.join(" "));
                let stream_shared = if streams.is_empty() { None } else {
                    let body = crate::native_stream::emit_shared(&streams, stream_pes)?;
                    eprintln!("{}: shared stream body {} bytes for records {stream_records:?}",
                        variant.edf_path, body.bytes.len());
                    Some((stream_records.clone(), body))
                };
                let shared_bodies = matmul_shared.iter().chain(stream_shared.iter())
                    .map(|(records, body)| raw::Aarch64SharedBody {
                    text: &body.bytes, alignment: body.required_load_alignment as usize,
                    records,
                }).collect::<Vec<_>>();
                let bulk_copy = crate::native_copy::emit()?;
                // Profiled layouts time the bulk copies in the stage's last pair.
                let bulk_copy = match profile_base {
                    Some(base) => {
                        eprintln!("{}: profile slot {:#x} bulk_copy", variant.edf_path,
                            base + PROFILE_STRIDE - 16 - PROFILE_BASE);
                        crate::native_task::profiled_service(&bulk_copy, 64,
                            base + PROFILE_STRIDE - 16)
                    }
                    None => bulk_copy,
                };
                lowered = NativeCallable { root_record: baseline.root_record,
                    image: raw::aarch64_with_services(input.polyasm_bytes,
                        baseline.root_record, &replacements, raw::Aarch64GuestStack::Caller,
                        raw::Aarch64Services { shared: &shared_bodies, bulk_copy: Some(raw::Aarch64BulkCopy {
                            text: &bulk_copy, alignment: 64,
                            threshold: crate::native_copy::THRESHOLD,
                            native_stack_bytes: crate::native_copy::STACK_BYTES + 64,
                        }) })
                        .map_err(|e| format!("Tensor/DPE callable {entry}: {e:?}"))?,
                };
                &lowered
            };
            eprintln!("{}: native stack {:?} bytes, register file {} bytes, text {} bytes",
                variant.edf_path, callable.image.native_stack_bytes,
                callable.image.register_file_bytes, callable.image.text.len());
            // X0: weight, reserved, two stack blocks, then I/O allocations.
            // A stage over several chips takes the private native stack at
            // slot 2 and the shared exchange block at slot 3, the loader's
            // NpuDram and NpuDramShared stack ordinals.
            let registers = EdfTensorSlice { table_slot: 2, offset: 0,
                block_bytes: callable.image.register_file_bytes as u64 };
            let native_stack = EdfTensorSlice { table_slot: if chips > 1 { 2 } else { 3 }, offset: 0,
                block_bytes: native_stack_bytes };
            let shared_exchange = placement.filter(|&(_, bytes)| bytes > 0).map(|(placement, bytes)|
                (placement, EdfTensorSlice { table_slot: 3, offset: 0, block_bytes: placement.area + bytes }));
            let linear_memory = EdfTensorSlice { table_slot: 0, offset: 0,
                block_bytes: memory_bytes };
            let splits = stage.get("chip_split").and_then(Value::as_array).map(|pairs| pairs.iter()
                .filter_map(|pair| Some((pair.get(0)?.as_u64()? as usize, (pair.get(1)?.as_u64()? as usize,
                    pair.get(2).and_then(Value::as_u64).unwrap_or(1)))))
                .collect::<BTreeMap<_, _>>()).unwrap_or_default();
            let mut io_blocks = Vec::new();
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            let mut slices = Vec::new();
            let mut dirty = Vec::new();
            let mut invalidate = Vec::new();
            for (i, value) in input_values.iter().chain(output_values).enumerate() {
                let is_output = i >= input_values.len();
                let distribution = match splits.get(&i).filter(|_| chips > 1) {
                    Some(&(axis, align)) => {
                        let extent = array(value, "shape")?.get(axis).map(integer).transpose()?
                            .ok_or_else(|| format!("chip split axis {axis} of port {i}"))?;
                        Distribution::Split { chips, axis,
                            stride: extent.div_ceil(chips).next_multiple_of(align) }
                    }
                    None => Distribution::Whole { chips },
                };
                let (tensor, mut allocation) = port(value, i as u64 * 2, distribution)?;
                // Outputs of a stage over several chips sit in peer-visible
                // memory, as the loader's chip-to-chip copies read them.
                if is_output && chips > 1 { allocation.kind = String::from("NpuDramShared"); }
                let slice = EdfTensorSlice { table_slot: 4 + i as u32,
                    offset: 0, block_bytes: allocation.size };
                let mutable = value.get("mutable").and_then(Value::as_bool).unwrap_or(false);
                if is_output || mutable { dirty.push(slice); }
                if value.get("host_updated").and_then(Value::as_bool).unwrap_or(false) {
                    invalidate.push(slice);
                }
                slices.push(slice);
                io_blocks.push(allocation);
                if is_output { outputs.push(tensor); }
                else { inputs.push(InputPort { tensor, mutable }); }
            }
            let arguments = argument_values.iter().enumerate().map(|(word, value)| {
                if let Some(v) = value.as_u64() { return Ok(InvocationValue::Immediate(v)); }
                if let Some(key) = constant_key(value) {
                    let offset = constant_offsets.get(&key)
                        .ok_or_else(|| format!("source constant {key}"))?;
                    // `offset` names a byte position inside the constant.
                    let within = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    return Ok(InvocationValue::Immediate(*offset + within));
                }
                if let Some(v) = value.get("input") {
                    let mut slice = slices.get(integer(v)? as usize).copied()
                        .ok_or("argument input index")?;
                    slice.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if slice.offset >= slice.block_bytes {
                        return Err(format!("{}: argument word {word} offset {:#x} exceeds its input allocation of {} bytes",
                            variant.edf_path, slice.offset, slice.block_bytes));
                    }
                    return Ok(InvocationValue::TensorAddress(slice));
                }
                if let Some(v) = value.get("output") {
                    let mut slice = slices.get(input_values.len() + integer(v)? as usize).copied()
                        .ok_or("argument output index")?;
                    slice.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if slice.offset >= slice.block_bytes {
                        return Err(format!("{}: argument word {word} offset {:#x} exceeds its output allocation of {} bytes",
                            variant.edf_path, slice.offset, slice.block_bytes));
                    }
                    return Ok(InvocationValue::TensorAddress(slice));
                }
                // A runtime value word: the task reads it from its input
                // port at entry.
                if let Some(v) = value.get("value") {
                    let mut source = slices.get(integer(v)? as usize).copied()
                        .ok_or("argument value index")?;
                    source.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if source.offset + 8 > source.block_bytes {
                        return Err("argument value exceeds its input allocation".into());
                    }
                    return Ok(InvocationValue::TensorValue { source, width: crate::isa::Width::Dword });
                }
                if let Some(v) = value.get("scratch") {
                    return Ok(InvocationValue::Immediate(scratch_offset + integer(v)?));
                }
                if let Some(v) = value.get("f32") {
                    return Ok(InvocationValue::Immediate((v.as_f64()
                        .ok_or("argument f32 value")? as f32).to_bits().into()));
                }
                Err(format!("deployment argument {value}"))
            }).collect::<Result<Vec<_>, String>>()?;
            let task = emit_callable(callable, &NativeTaskLayout {
                registers, linear_memory, native_stack, invocation_offset, arguments, dirty, invalidate,
                profile: stage_base, probes: profile_base.is_some(),
                // The device matrix-vector body finds read-only weights by
                // their invocation words in linear memory.
                linear_words: device_matrix && !matrix_tasks.is_empty(),
                port_records: stage_base.filter(|_| profile_stages).map(|base| base + 16 * 16),
                // The exchange bodies find the shared block in their
                // placement words.
                entry_addresses: shared_exchange.map(|(placement, slice)|
                    vec![(slice, placement.words + PLACEMENT_SHARED)]).unwrap_or_default(),
            })?;
            // Every chip runs the same text on cluster 0; cluster 1 runs a
            // lowering's worker body when one exists, and the other clusters
            // return at entry.
            let worker_task = worker.as_ref().map(|body| crate::native_task::emit_worker(
                &body.task, linear_memory, body.native_stack_bytes)).transpose()?;
            let mut tasks = Vec::new();
            for chip in 0..chips as u32 {
                tasks.push(ClusterTask { chip, cluster: 0, task: task.clone() });
                for cluster in 1..clusters {
                    if let (1, Some(worker)) = (cluster, &worker_task) {
                        tasks.push(ClusterTask { chip, cluster, task: worker.clone() });
                        continue;
                    }
                    let mut a = RngdAssembler::new();
                    a.exit_runtime_pointer(0)?;
                    tasks.push(ClusterTask { chip, cluster, task: NativeDeviceTask {
                        bytes: a.finish()?, required_load_alignment: 256,
                    }});
                }
            }
            let memory_chip = TaggedAxis {
                tag: AxisTag::LabelStride { label: "chip".into(), stride: 1 }, size: chips,
            };
            let memory_inner = StridedAxis {
                tag: AxisTag::LabelStride { label: "inner".into(), stride: 1 },
                size: memory_bytes, stride: 1,
            };
            let memory_shape = DistributedShape {
                inter_chip_axes: vec![memory_chip.clone()],
                intra_chip_axes: StridedShape { axes: vec![memory_inner.clone()], offset: 0 },
            };
            let memory_host_shape = StridedShape {
                axes: vec![StridedAxis { tag: memory_chip.tag, size: memory_chip.size,
                    stride: memory_bytes }, memory_inner], offset: 0,
            };
            let mut initial_memory = callable.image.data.clone();
            initial_memory.resize(usize::try_from(memory_bytes)
                .map_err(|_| "model linear-memory allocation exceeds host width")?, 0);
            for (offset, data) in constant_data {
                let start = offset as usize;
                initial_memory[start..start + data.len()].copy_from_slice(&data);
            }
            // Each chip's linear memory: the same image and constants, its
            // own chip index in the placement words.
            let weight_bytes = match placement {
                Some((placement, _)) => {
                    let mut chips_memory = Vec::with_capacity(initial_memory.len() * chips as usize);
                    for chip in 0..chips {
                        let start = chips_memory.len() + (placement.words + PLACEMENT_CHIP) as usize;
                        chips_memory.extend_from_slice(&initial_memory);
                        chips_memory[start..start + 8].copy_from_slice(&chip.to_le_bytes());
                    }
                    chips_memory
                }
                None => initial_memory,
            };
            let dram_stack_blocks = if chips > 1 {
                let shared = shared_exchange.map(|(_, slice)| slice.block_bytes).unwrap_or(0);
                vec![StackBlock { block: block(native_stack_bytes, vec![]), tensor_offsets: BTreeMap::new() },
                    StackBlock { block: EdfBlock { size: shared, kind: "NpuDramShared".into(),
                        buffer: EdfBytes::Inline(vec![]) }, tensor_offsets: BTreeMap::new() }]
            } else {
                vec![StackBlock { block: block(registers.block_bytes, vec![]), tensor_offsets: BTreeMap::new() },
                    StackBlock { block: block(native_stack_bytes, vec![]), tensor_offsets: BTreeMap::new() }]
            };
            let edf = EdfStage {
                role: variant.scheduler.role.clone(), bucket: variant.scheduler.bucket.clone(),
                edf_path: variant.edf_path.clone(), chip_count: chips as u32, clusters_per_chip: clusters,
                tasks, inputs, outputs, io_blocks,
                weight_block: WeightBlock {
                    block: block(memory_bytes * chips, weight_bytes),
                    host_shape: memory_host_shape.to_cbor(),
                    dram_shape: memory_shape.to_cbor(),
                },
                dram_stack_blocks,
                sram_stack_size: 0, io_block_map: BTreeMap::new(), tensor_aliases: BTreeMap::new(),
            };
            let cbor = input.scratch_directory.join(format!("polytime-{ordinal:05}.edf.cbor"));
            result.push(edf.write_file(cbor)?);
            let source_function = input.image.program().function_by_record(baseline.root_record)
                .ok_or("native source function")?;
            native_bindings.push(serde_json::json!({"entry": entry,
                "record": baseline.root_record, "source_parameters": source_function.params.len(),
                "source_steps": source_function.count, "source_closure": closure.reachable_records,
                "arguments": argument_values, "inputs": input_values, "outputs": output_values,
                "argmax_records": argmax_tasks.iter().map(|(record, _)| *record).collect::<Vec<_>>(),
                "edf": variant.edf_path}));
        }
        if self.deployment.get("pe_object_link").is_some() {
            manifest.manifest.extras.insert("polytime_pe_object_link".into(),
                json(&Value::Array(object_bindings))?);
        }
        if !native_bindings.is_empty() {
            manifest.manifest.extras.insert("polytime_native_lowering".into(),
                json(&Value::Array(native_bindings))?);
        }
        Ok(LoweredModel { manifest: manifest.manifest, stages: result })
    }
}
