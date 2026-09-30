//! Module-owned compilation, resident calls and portable tensor arguments.

use alloc::{borrow::Cow, boxed::Box, format, string::{String, ToString}, vec, vec::Vec};
use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::{Arc, Mutex}};
use polytime_fxb_compiler::compile::{OffloadPlacement, PreparedOffloads, PreparedStage};
use polytime_machine_npu::model_binary::JsonValue;
use serde::Deserialize;
use serde_json::Value;

use crate::object::OffloadBinding;

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Deployment {
    pub model: PathBuf,
    pub layout: PathBuf,
    pub loader_identity: PathBuf,
    #[serde(default)]
    pub calls: BTreeMap<String, CallAbi>,
    pub calls_file: Option<PathBuf>,
    pub device: Value,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct CallAbi {
    pub word_count: Option<usize>,
    #[serde(default)]
    pub dynamic_words: Vec<usize>,
    #[serde(default)]
    pub bucket_words: BTreeMap<usize, Value>,
    #[serde(default)]
    pub inputs: Vec<Vec<Value>>,
    #[serde(default)]
    pub outputs: Vec<Vec<Value>>,
    #[serde(default)]
    pub device_writable_inputs: Vec<usize>,
    #[serde(default)]
    pub mutable_indexed_rows: BTreeMap<usize, usize>,
    #[serde(default)]
    pub index_inputs: Vec<usize>,
    #[serde(default)]
    pub index_padding: i64,
    #[serde(default)]
    pub index_padding_overrides: BTreeMap<usize, i64>,
    #[serde(default)]
    pub index_base: i32,
    #[serde(default)]
    pub input_leading_rows: BTreeMap<usize, usize>,
    pub mask_input: Option<usize>,
    pub current_key_column: Option<String>,
}

impl Deployment {
    pub fn read(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut value: Self = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        for field in [&mut value.model, &mut value.layout, &mut value.loader_identity] {
            if field.is_relative() { *field = parent.join(&*field); }
        }
        if let Some(path) = &value.calls_file {
            let path = if path.is_relative() { parent.join(path) } else { path.clone() };
            let bytes = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            value.calls.extend(serde_json::from_slice::<BTreeMap<String, CallAbi>>(&bytes)
                .map_err(|error| error.to_string())?);
        }
        if let Some(path) = value.device.get_mut("module") {
            if let Some(text) = path.as_str() {
                let selected = Path::new(text);
                if selected.is_relative() { *path = Value::String(parent.join(selected).to_string_lossy().into_owned()); }
            }
        }
        Ok(value)
    }

    pub fn compile(&self, bytes: &[u8], output: &Path) -> Result<PreparedOffloads, String> {
        let lowerer = polytime_fxb_compiler::descriptor::DescriptorLowering::read(&self.layout)?;
        let identity = polytime_fxb_compiler::manifest::read_manifest_identity(&self.loader_identity)?;
        polytime_fxb_compiler::compile::prepare_offloads(bytes, &self.model, output, &identity, &lowerer)
    }
}

#[cfg(not(all(feature = "npu", target_os = "linux")))]
pub(crate) fn open(_path: &Path, _bytes: &[u8], _output: &Path) -> Result<OffloadModule, String> {
    Err("resident NPU deployment requires Linux and the npu build feature".into())
}

#[cfg(all(feature = "npu", target_os = "linux"))]
pub(crate) fn open(path: &Path, bytes: &[u8], output: &Path) -> Result<OffloadModule, String> {
    use std::os::fd::AsRawFd;
    use polytime_machine_npu::runtime::{DriverConfig, RngdSession,
        edf::FxbArchive, resident::ResidentProgram};
    let deployment = Deployment::read(path)?;
    let prepared = deployment.compile(bytes, output)?;
    if prepared.compilation.is_none() || prepared.stages.is_empty() {
        return Err(format!("NPU callable preparation: {:?}", prepared.roots));
    }
    if !Path::new("/sys/module/furiosa_rngd").exists() {
        let module = deployment.device.get("module").and_then(Value::as_str)
            .ok_or("resident deployment requires its own kernel module path")?;
        let file = std::fs::File::open(module).map_err(|error| format!("kernel module {module}: {error}"))?;
        let result = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) };
        if result != 0 { return Err(format!("kernel module load: {}", std::io::Error::last_os_error())); }
    }
    let bootstrap = polytime_machine_npu::runtime::pe_bootstrap::emit_image()?;
    let chips = deployment.device.get("chips").and_then(Value::as_array)
        .filter(|chips| !chips.is_empty()).ok_or("resident deployment requires device.chips")?;
    let mut sessions = Vec::with_capacity(chips.len());
    for chip in chips {
        let mut config = DriverConfig::default();
        let number = |name: &str, default: u64| -> Result<u64, String> {
            chip.get(name).map_or(Ok(default), |value| value.as_u64()
                .ok_or_else(|| format!("device {name} requires an unsigned integer")))
        };
        config.chip = u32::try_from(number("chip", u64::from(config.chip))?).map_err(|_| "device chip width")?;
        config.pe_mask = u8::try_from(number("pe_mask", u64::from(config.pe_mask))?).map_err(|_| "device PE mask width")?;
        config.ring_entries = u32::try_from(number("ring_entries", u64::from(config.ring_entries))?).map_err(|_| "device ring width")?;
        config.hbm_base = number("hbm_base", config.hbm_base)?;
        config.hbm_size = number("hbm_size", config.hbm_size)?;
        config.direct_scatter = chip.get("direct_scatter").and_then(Value::as_bool).unwrap_or(false);
        config.direct_pe = chip.get("direct_pe").and_then(Value::as_bool).unwrap_or(false);
        config.cache_programs = chip.get("cache_programs").and_then(Value::as_bool).unwrap_or(false);
        if let Some(path) = chip.get("devfs").and_then(Value::as_str) { config.devfs = PathBuf::from(path); }
        if let Some(idle) = chip.get("sq_thread_idle") {
            config.sq_thread_idle = if idle.is_null() { None } else {
                Some(u32::try_from(number("sq_thread_idle", 1000)?).map_err(|_| "device idle width")?)
            };
        }
        let mut session = RngdSession::open(config).map_err(|error| format!("device open: {error}"))?;
        session.configure_window().map_err(|error| format!("device window: {error}"))?;
        sessions.push(session);
    }
    if sessions.len() > 1 {
        let ids = sessions.iter().enumerate().map(|(ordinal, session)| (ordinal as u32, session.config().chip))
            .collect::<Vec<_>>();
        let ats = deployment.device.get("ats").and_then(Value::as_bool).unwrap_or(false);
        for (ordinal, session) in sessions.iter_mut().enumerate() {
            let mut peers = ids.iter().filter(|(index, _)| *index != ordinal as u32)
                .map(|&(file_id, npu_id)| polytime_machine_npu::runtime::driver::PeerDescriptor {
                    file_id, npu_id, dram_addr: 0, dram_size: 0,
                }).collect::<Vec<_>>();
            session.set_peer_group(ordinal as u32, ats, &mut peers)
                .map_err(|error| format!("device peers: {error}"))?;
        }
    }
    std::thread::scope(|scope| {
        let booting = sessions.iter_mut().map(|session| {
            let image = &bootstrap;
            scope.spawn(move || {
                session.upload_bootstrap(image).map_err(|error| format!("bootstrap upload: {error}"))?;
                session.start_pe().map_err(|error| format!("PE start: {error}"))
            })
        }).collect::<Vec<_>>();
        for boot in booting {
            boot.join().map_err(|_| String::from("PE startup thread completed with a panic"))??;
        }
        Ok::<_, String>(())
    })?;
    let archive = FxbArchive::open(output)?;
    let members = prepared.stages.iter().map(|stage| stage.edf_path.clone()).collect::<Vec<_>>();
    let resident = ResidentProgram::load(archive, &members, sessions)?;
    OffloadModule::new(prepared, deployment.calls, Box::new(resident))
}

#[cfg(all(feature = "npu", target_os = "linux"))]
impl ResidentExecution for polytime_machine_npu::runtime::resident::ResidentProgram {
    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::{InputPort, OutputPort, InputResidency as Residency};
        let inputs = inputs.iter().enumerate().map(|(ordinal, input)| InputPort {
            ordinal, identity: input.identity, bytes: input.bytes,
            zero_padded_prefix: input.zero_padded_prefix,
            residency: match input.residency { InputResidency::HostUpdated => Residency::HostUpdated,
                InputResidency::ReadOnly => Residency::ReadOnly, InputResidency::Mutable => Residency::Mutable },
        }).collect::<Vec<_>>();
        let mut outputs = outputs.iter_mut().enumerate().map(|(ordinal, output)| OutputPort {
            ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.execute_and_download(stage, &inputs, &mut outputs, targets, ranges)
    }

    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>], outputs: &mut [OutputTensor<'_>])
        -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::{InputPort, OutputPort, InputResidency as Residency};
        let inputs = inputs.iter().enumerate().map(|(ordinal, input)| InputPort {
            ordinal, identity: input.identity, bytes: input.bytes,
            zero_padded_prefix: input.zero_padded_prefix,
            residency: match input.residency { InputResidency::HostUpdated => Residency::HostUpdated,
                InputResidency::ReadOnly => Residency::ReadOnly, InputResidency::Mutable => Residency::Mutable },
        }).collect::<Vec<_>>();
        let mut outputs = outputs.iter_mut().enumerate().map(|(ordinal, output)| OutputPort {
            ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.execute(stage, &inputs, &mut outputs)
    }

    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut outputs = outputs.iter_mut().enumerate().map(|(ordinal, output)| OutputPort {
            ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.download_results(stage, &mut outputs, targets)
    }

    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], ranges: &BTreeMap<usize, Vec<(u64, u64)>>)
        -> Result<(), String>
    {
        use polytime_machine_npu::runtime::resident::OutputPort;
        let mut outputs = outputs.iter_mut().enumerate().map(|(ordinal, output)| OutputPort {
            ordinal, identity: output.identity, bytes: &mut *output.bytes,
        }).collect::<Vec<_>>();
        self.download_result_spans(stage, &mut outputs, targets, ranges)
    }
}

pub(crate) struct InputTensor<'a> {
    pub identity: u64,
    pub bytes: &'a [u8],
    pub residency: InputResidency,
    pub zero_padded_prefix: bool,
}

#[derive(Copy, Clone)]
pub(crate) enum InputResidency { HostUpdated, ReadOnly, Mutable }

pub(crate) struct OutputTensor<'a> {
    pub identity: u64,
    pub bytes: &'a mut [u8],
}

pub(crate) trait ResidentExecution: Send {
    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        self.invoke(stage, inputs, outputs)?;
        self.download_result_spans(stage, outputs, targets, ranges)
    }
    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>]) -> Result<(), String>;
    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>;
    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], _ranges: &BTreeMap<usize, Vec<(u64, u64)>>)
        -> Result<(), String>
    {
        self.download_results(stage, outputs, targets)
    }
}

struct Execution {
    prepared: PreparedOffloads,
    calls: BTreeMap<String, CallAbi>,
    resident: Mutex<Box<dyn ResidentExecution>>,
    scratch: Mutex<BTreeMap<usize, CallScratch>>,
}

#[derive(Default)]
struct CallScratch {
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
    mutables: Vec<Vec<u8>>,
}

struct CallContext {
    execution: Arc<Execution>,
    stages: Vec<usize>,
    word_count: usize,
    pointer_words: Vec<usize>,
    plans: Mutex<BTreeMap<Vec<u64>, Arc<CallPlan>>>,
}

struct CallPlan {
    ordinal: usize,
    inputs: Vec<Port>,
    outputs: Vec<Port>,
}

pub(crate) struct OffloadModule {
    contexts: Vec<Box<CallContext>>,
    bindings: Vec<OffloadBinding>,
}

impl OffloadModule {
    pub fn new(prepared: PreparedOffloads, calls: BTreeMap<String, CallAbi>,
        resident: Box<dyn ResidentExecution>) -> Result<Self, String>
    {
        let execution = Arc::new(Execution { prepared, calls, resident: Mutex::new(resident),
            scratch: Mutex::new(BTreeMap::new()) });
        let mut contexts = Vec::new();
        let mut bindings = Vec::new();
        for call in &execution.prepared.calls {
            match &call.placement {
                OffloadPlacement::Ready { stage_ordinals } => {
                    let first = stage_ordinals.first().and_then(|&ordinal|
                        execution.prepared.stages.get(ordinal)).ok_or("resident callable stages")?;
                    let arguments = array(&first.arguments)?;
                    let abi = execution.calls.get(&first.entry);
                    let word_count = abi.and_then(|abi| abi.word_count).unwrap_or(0).max(arguments.len());
                    let pointer_words = arguments.iter().enumerate().filter_map(|(index, argument)| {
                        let argument = fields(argument).ok()?;
                        if abi.is_some_and(|abi| abi.bucket_words.contains_key(&index)
                            || abi.inputs.iter().chain(&abi.outputs).flatten()
                                .chain(abi.bucket_words.values()).any(|value| uses_word(value, index))) {
                            return None;
                        }
                        ["input", "output", "scratch"].iter().any(|key| argument.contains_key(*key))
                            .then_some(index)
                    }).collect();
                    let context = Box::new(CallContext {
                        execution: execution.clone(), stages: stage_ordinals.clone(),
                        word_count, pointer_words, plans: Mutex::new(BTreeMap::new()),
                    });
                    bindings.push(OffloadBinding {
                        caller_record: call.call.caller_record,
                        call_pc: call.call.call_pc,
                        callee_record: call.call.callee_record,
                        entry: resident_call as *const () as usize as u64,
                        context: (&*context as *const CallContext) as usize as u64,
                    });
                    contexts.push(context);
                }
                OffloadPlacement::Deferred { reasons } => {
                    std::eprintln!("Polytime call {}:{} -> {} uses its source body: {reasons:?}",
                        call.call.caller_record, call.call.call_pc, call.call.callee_record);
                }
            }
        }
        if contexts.is_empty() { return Err("NPU deployment requires a compiled callable".into()); }
        Ok(Self { contexts, bindings })
    }

    pub fn bindings(&self) -> &[OffloadBinding] { &self.bindings }
    pub fn call_count(&self) -> usize { self.contexts.len() }
}

fn fields(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, String> {
    match value { JsonValue::Object(value) => Ok(value), _ => Err("tensor ABI requires an object".into()) }
}

fn array(value: &JsonValue) -> Result<&[JsonValue], String> {
    match value { JsonValue::Array(value) => Ok(value), _ => Err("tensor ABI requires an array".into()) }
}

fn integer(value: &JsonValue) -> Option<u64> {
    match value { JsonValue::Unsigned(value) => Some(*value),
        JsonValue::Integer(value) => u64::try_from(*value).ok(), _ => None }
}

fn uses_word(value: &Value, index: usize) -> bool {
    match value {
        Value::Object(values) => values.get("word").and_then(Value::as_u64) == Some(index as u64)
            || values.values().any(|value| uses_word(value, index)),
        Value::Array(values) => values.iter().any(|value| uses_word(value, index)),
        _ => false,
    }
}

fn extent(value: &Value, words: &[u64]) -> Result<usize, String> {
    if let Some(value) = value.as_u64() {
        return usize::try_from(value).map_err(|_| "tensor extent exceeds host width".into());
    }
    if let Some(index) = value.get("word").and_then(Value::as_u64) {
        return words.get(index as usize).copied().and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| format!("tensor extent requires argument {index}"));
    }
    if let Some(values) = value.get("if_greater").and_then(Value::as_array) {
        if values.len() != 4 { return Err("if_greater requires four extents".into()); }
        let selected = if extent(&values[0], words)? > extent(&values[1], words)? { 2 } else { 3 };
        return extent(&values[selected], words);
    }
    for operator in ["add", "sub", "mul", "ceil_div"] {
        if let Some(values) = value.get(operator).and_then(Value::as_array) {
            if values.len() != 2 { return Err(format!("{operator} requires two extents")); }
            let left = extent(&values[0], words)?;
            let right = extent(&values[1], words)?;
            return match operator {
                "add" => left.checked_add(right), "sub" => left.checked_sub(right),
                "mul" => left.checked_mul(right),
                _ => right.checked_sub(1).and_then(|tail| left.checked_add(tail))
                    .and_then(|value| value.checked_div(right)),
            }.ok_or_else(|| format!("tensor {operator} exceeds its range"));
        }
    }
    Err(format!("tensor extent requires a scalar expression: {value}"))
}

struct Port {
    word: usize,
    dimensions: Vec<usize>,
    actual: Vec<usize>,
    element_bytes: usize,
    residency: InputResidency,
    device_writable: bool,
    padding: i64,
    final_column: bool,
    mutable_prefix: bool,
    leading_bytes: usize,
    index_base: i32,
}

fn count(shape: &[usize]) -> Result<usize, String> {
    shape.iter().try_fold(1usize, |size, dimension| size.checked_mul(*dimension))
        .ok_or_else(|| "tensor size exceeds host width".into())
}

fn ports(stage: &PreparedStage, words: &[u64], abi: &CallAbi,
    output: bool) -> Result<Vec<Port>, String>
{
    let descriptions = array(if output { &stage.outputs } else { &stage.inputs })?;
    let arguments = array(&stage.arguments)?;
    let actual = if output { &abi.outputs } else { &abi.inputs };
    let key = if output { "output" } else { "input" };
    descriptions.iter().enumerate().map(|(index, description)| {
        let port = fields(description)?;
        let dimensions = array(port.get("shape").ok_or("tensor requires shape")?)?.iter()
            .map(|value| integer(value).and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| "tensor dimension requires a host integer".to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let actual = actual.get(index).map(|values| values.iter().map(|value| extent(value, words))
            .collect::<Result<Vec<_>, _>>()).transpose()?.unwrap_or_else(|| dimensions.clone());
        if actual.len() != dimensions.len() || actual.iter().zip(&dimensions).any(|(a,b)| a > b) {
            return Err(format!("{key} {index} exceeds compiled bucket"));
        }
        let word = arguments.iter().position(|argument| fields(argument).ok()
            .and_then(|argument| argument.get(key)).and_then(integer) == Some(index as u64))
            .ok_or_else(|| format!("{key} {index} requires a source argument"))?;
        let element_bytes = match port.get("dtype") {
            Some(JsonValue::String(dtype)) => match dtype.as_str() {
                "Bool" | "RawInt8" | "RawUint8" => 1,
                "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
                "Float32" | "Int32" | "RawInt32" | "RawUint32" => 4,
                "Float64" | "RawInt64" | "RawUint64" => 8,
                _ => return Err(format!("tensor element type {dtype} requires a byte width")),
            }, _ => return Err("tensor requires dtype".into()),
        };
        let device_writable = !output && (abi.device_writable_inputs.contains(&index)
            || matches!(port.get("mutable"), Some(JsonValue::Bool(true))));
        let residency = if matches!(port.get("host_updated"), Some(JsonValue::Bool(true))) {
            InputResidency::HostUpdated
        } else if device_writable { InputResidency::Mutable } else { InputResidency::ReadOnly };
        let padding = if !output && abi.index_inputs.contains(&index) {
            abi.index_padding_overrides.get(&index).copied().unwrap_or(abi.index_padding)
        } else { 0 };
        let final_column = !output && abi.mask_input == Some(index)
            && abi.current_key_column.as_deref() == Some("last");
        let mutable_prefix = (device_writable || actual != dimensions)
            && actual.get(1..) == dimensions.get(1..) && padding == 0 && !final_column;
        let leading_rows = if output { 0 } else {
            abi.input_leading_rows.get(&index).copied().unwrap_or(0)
        };
        if leading_rows != 0 && actual.first().and_then(|size| size.checked_add(leading_rows))
            .is_none_or(|size| dimensions.first().is_none_or(|limit| size > *limit)) {
            return Err(format!("{key} {index} requires space for leading rows"));
        }
        let leading_bytes = count(dimensions.get(1..).unwrap_or(&[]))?
            .checked_mul(leading_rows).and_then(|bytes| bytes.checked_mul(element_bytes))
            .ok_or("leading rows exceed host width")?;
        let index_base = if !output && abi.index_inputs.contains(&index) { abi.index_base } else { 0 };
        Ok(Port { word, dimensions, actual, element_bytes, residency,
            device_writable, padding, final_column, mutable_prefix, leading_bytes, index_base })
    }).collect()
}

fn scalar_compatible(stage: &PreparedStage, words: &[u64], abi: &CallAbi) -> bool {
    let Ok(arguments) = array(&stage.arguments) else { return false; };
    arguments.iter().zip(words).enumerate().all(|(index, (argument, word))| {
        if let Some(minimum) = abi.bucket_words.get(&index) {
            return integer(argument).zip(extent(minimum, words).ok())
                .is_some_and(|(compiled, minimum)| compiled >= minimum as u64);
        }
        if abi.dynamic_words.contains(&index) { return true; }
        if let Some(value) = integer(argument) { return value == *word; }
        if let Ok(fields) = fields(argument) {
            if let Some(value) = fields.get("f32") {
                let number = match value { JsonValue::Decimal(value) => Some(*value as f32),
                    _ => integer(value).map(|value| value as f32) };
                return number.is_some_and(|value| u64::from(value.to_bits()) == *word);
            }
        }
        true
    })
}

fn span(offset: u64, bytes: usize, capacity: usize) -> Result<usize, String> {
    let offset = usize::try_from(offset).map_err(|_| "guest address exceeds host width")?;
    if offset.checked_add(bytes).is_some_and(|end| end <= capacity) { Ok(offset) }
    else { Err("tensor extends beyond guest memory".into()) }
}

fn condition_extent(value: &JsonValue, stage: &PreparedStage, words: &[u64],
    inputs: &[Port], outputs: &[Port]) -> Result<f64, String>
{
    match value {
        JsonValue::Unsigned(value) => return Ok(*value as f64),
        JsonValue::Integer(value) => return Ok(*value as f64),
        JsonValue::Decimal(value) => return Ok(*value),
        _ => {},
    }
    let expression = fields(value)?;
    if let Some(word) = expression.get("word").and_then(integer) {
        let index = usize::try_from(word).map_err(|_| "source condition word width")?;
        let value = *words.get(index).ok_or("source condition word")?;
        let float = array(&stage.arguments)?.get(index).and_then(|value| fields(value).ok())
            .is_some_and(|fields| fields.contains_key("f32"));
        return Ok(if float { f64::from(f32::from_bits(value as u32)) } else { value as f64 });
    }
    for (name, ports) in [("input_dim", inputs), ("output_dim", outputs)] {
        if let Some(pair) = expression.get(name) {
            let pair = array(pair)?;
            if pair.len() != 2 { return Err(format!("source condition {name} requires port and axis")); }
            let port = pair.first().and_then(integer).ok_or("source condition port")? as usize;
            let axis = pair.get(1).and_then(integer).ok_or("source condition axis")? as usize;
            return ports.get(port).and_then(|port| port.actual.get(axis)).map(|value| *value as f64)
                .ok_or_else(|| format!("source condition {name} {port}:{axis}"));
        }
    }
    if let Some(port) = expression.get("input_elements").and_then(integer) {
        return Ok(count(&inputs.get(port as usize).ok_or("source condition input")?.actual)? as f64);
    }
    for name in ["add", "sub", "mul", "div"] {
        if let Some(pair) = expression.get(name) {
            let pair = array(pair)?;
            if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
            let lhs = condition_extent(&pair[0], stage, words, inputs, outputs)?;
            let rhs = condition_extent(&pair[1], stage, words, inputs, outputs)?;
            return Ok(match name { "add" => lhs + rhs, "sub" => lhs - rhs,
                "mul" => lhs * rhs, _ => lhs / rhs });
        }
    }
    Err("source condition requires an extent expression".into())
}

unsafe fn source_conditions(stage: &PreparedStage, words: &[u64], inputs: &[Port],
    outputs: &[Port], memory: *mut u8, capacity: usize) -> Result<(), String>
{
    let extent = |value| condition_extent(value, stage, words, inputs, outputs);
    for condition in array(&stage.source_conditions)? {
        let relation = fields(condition)?;
        let mut accepted = None;
        for name in ["positive", "nonnegative", "finite", "integer"] {
            if let Some(value) = relation.get(name) {
                let number = extent(value)?;
                accepted = Some(number.is_finite() && match name {
                    "positive" => number > 0.0, "nonnegative" => number >= 0.0,
                    "integer" => number.fract() == 0.0, _ => true,
                });
                break;
            }
        }
        for name in ["equal", "less_equal", "multiple_of"] {
            if accepted.is_some() { break; }
            if let Some(pair) = relation.get(name) {
                let pair = array(pair)?;
                if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
                let lhs = extent(&pair[0])?;
                let rhs = extent(&pair[1])?;
                accepted = Some(lhs.is_finite() && rhs.is_finite() && match name {
                    "equal" => lhs == rhs, "less_equal" => lhs <= rhs,
                    _ => rhs > 0.0 && lhs % rhs == 0.0,
                });
            }
        }
        if let Some(indices) = relation.get("indices") {
            let indices = fields(indices)?;
            let ordinal = indices.get("input").and_then(integer).ok_or("source index input")? as usize;
            let port = inputs.get(ordinal).ok_or("source index port")?;
            if port.element_bytes != 4 { return Err("source index port requires I32 elements".into()); }
            let upper = extent(indices.get("upper").ok_or("source index upper extent")?)?;
            if !upper.is_finite() || upper <= 0.0 || upper.fract() != 0.0 {
                return Err("source index upper extent requires a positive integer".into());
            }
            let count = count(&port.actual)?;
            let bytes = count.checked_mul(4).ok_or("source index byte extent")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let allow_negative_one = matches!(indices.get("allow_negative_one"), Some(JsonValue::Bool(true)));
            for index in 0..count {
                let value = unsafe { memory.add(offset + index * 4).cast::<i32>().read_unaligned() };
                if value == -1 && allow_negative_one { continue; }
                if value < 0 || f64::from(value) >= upper {
                    return Err(format!("source input {ordinal} index {index} value {value} requires [0,{upper})"));
                }
            }
            accepted = Some(true);
        }
        if accepted != Some(true) { return Err(format!("source condition: {condition:?}")); }
    }
    Ok(())
}

fn copy_tensor(source: &[u8], destination: &mut [u8], port: &Port,
    to_bucket: bool) -> Result<(), String>
{
    let size = count(&port.actual)?;
    if port.actual == port.dimensions && port.leading_bytes == 0 {
        destination.copy_from_slice(source);
        return Ok(());
    }
    let contiguous = if port.final_column { 1 } else { *port.actual.last().unwrap_or(&1) };
    if size == 0 { return Ok(()); }
    let row_bytes = contiguous * port.element_bytes;
    for linear in (0..size).step_by(contiguous) {
        let mut remainder = linear;
        let mut physical = 0usize;
        let mut stride = 1usize;
        for axis in (0..port.actual.len()).rev() {
            let mut coordinate = remainder % port.actual[axis];
            remainder /= port.actual[axis];
            if port.final_column && axis + 1 == port.actual.len() && coordinate + 1 == port.actual[axis] {
                coordinate = port.dimensions[axis] - 1;
            }
            physical += coordinate * stride;
            stride *= port.dimensions[axis];
        }
        let actual = linear * port.element_bytes;
        let compiled = physical * port.element_bytes + port.leading_bytes;
        let (from, into) = if to_bucket { (actual, compiled) } else { (compiled, actual) };
        destination[into..into + row_bytes].copy_from_slice(&source[from..from + row_bytes]);
    }
    Ok(())
}

unsafe fn execute(context: &CallContext, file: *mut u64, memory: *mut u8,
    capacity: usize) -> Result<(), String>
{
    let execution = &context.execution;
    let word_bytes = context.word_count.checked_mul(8).ok_or("argument array exceeds host width")?;
    let offset = span(unsafe { *file }, word_bytes, capacity)?;
    let words = (0..context.word_count).map(|index| unsafe {
        memory.add(offset + index * 8).cast::<u64>().read_unaligned()
    }).collect::<Vec<_>>();
    let mut key = words.clone();
    for &index in &context.pointer_words { key[index] = 0; }
    let plan = {
        let mut plans = context.plans.lock().map_err(|_| "resident call plans require an available lock")?;
        if let Some(plan) = plans.get(&key) { Arc::clone(plan) }
        else {
            let mut selected: Option<(usize, CallPlan)> = None;
            for &ordinal in &context.stages {
                let stage = &execution.prepared.stages[ordinal];
                let fallback = CallAbi::default();
                let abi = execution.calls.get(&stage.entry).unwrap_or(&fallback);
                if !scalar_compatible(stage, &words, abi) { continue; }
                let (Ok(inputs), Ok(outputs)) = (ports(stage, &words, abi, false), ports(stage, &words, abi, true))
                    else { continue; };
                let cost = inputs.iter().chain(&outputs).try_fold(0usize, |sum, port|
                    count(&port.dimensions)?.checked_mul(port.element_bytes).and_then(|bytes| sum.checked_add(bytes))
                        .ok_or_else(|| "compiled ports exceed host width".to_string()))?;
                if selected.as_ref().is_none_or(|(held, _)| cost < *held) {
                    selected = Some((cost, CallPlan { ordinal, inputs, outputs }));
                }
            }
            let (_, plan) = selected.ok_or("source arguments require a matching EDF bucket")?;
            let plan = Arc::new(plan);
            if plans.len() >= 256 { plans.pop_first(); }
            plans.insert(key, Arc::clone(&plan));
            plan
        }
    };
    let ordinal = plan.ordinal;
    let inputs = &plan.inputs;
    let outputs = &plan.outputs;
    unsafe { source_conditions(&execution.prepared.stages[ordinal], &words, &inputs,
        &outputs, memory, capacity)?; }
    let mut changed = BTreeMap::new();
    if let Some(abi) = execution.calls.get(&execution.prepared.stages[ordinal].entry) {
        for (&target, &indices) in &abi.mutable_indexed_rows {
            let port = inputs.get(target).ok_or("indexed mutable input ordinal")?;
            let index = inputs.get(indices).ok_or("mutable row index input ordinal")?;
            if !port.device_writable || !port.mutable_prefix || index.element_bytes != 4 {
                return Err("indexed mutable rows require a writable row prefix and I32 indices".into());
            }
            let rows = *port.actual.first().ok_or("indexed mutable row dimension")?;
            let stride = count(&port.actual[1..])?.checked_mul(port.element_bytes)
                .ok_or("indexed mutable row byte width")?;
            let bytes = count(&index.actual)?.checked_mul(4).ok_or("mutable row index extent")?;
            let offset = span(words[index.word], bytes, capacity)?;
            let source = unsafe { std::slice::from_raw_parts(memory.add(offset), bytes) };
            let mut ranges = Vec::new();
            for value in source.chunks_exact(4) {
                let row = i32::from_le_bytes(value.try_into().unwrap());
                if row == -1 { continue; }
                let row = usize::try_from(row).map_err(|_| "mutable row index sign")?;
                if row >= rows { return Err("mutable row index extent".into()); }
                let start = row.checked_mul(stride).and_then(|at| at.checked_add(port.leading_bytes))
                    .ok_or("mutable row byte address")?;
                ranges.push((start as u64, stride as u64));
            }
            ranges.sort_unstable();
            let mut joined: Vec<(u64, u64)> = Vec::new();
            for (start, length) in ranges {
                if let Some(last) = joined.last_mut().filter(|last| start <= last.0 + last.1) {
                    last.1 = (last.0 + last.1).max(start + length) - last.0;
                } else { joined.push((start, length)); }
            }
            changed.insert(target, joined);
        }
    }
    let mut scratch = execution.scratch.lock().map_err(|_| "resident scratch requires an available lock")?;
    let scratch = scratch.entry(ordinal).or_default();
    scratch.inputs.resize_with(inputs.len(), Vec::new);
    scratch.outputs.resize_with(outputs.len(), Vec::new);
    scratch.mutables.resize_with(inputs.len(), Vec::new);
    let mut input_storage = Vec::with_capacity(inputs.len());
    for (port, destination) in inputs.iter().zip(&mut scratch.inputs) {
        let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("input size exceeds host width")?;
        let offset = span(words[port.word], bytes, capacity)?;
        let source = unsafe { std::slice::from_raw_parts(memory.add(offset), bytes) };
        let source = if port.index_base != 0 {
            if port.element_bytes != 4 { return Err("index base requires I32 elements".into()); }
            let mut adjusted = Vec::with_capacity(bytes);
            for element in source.chunks_exact(4) {
                let value = i32::from_le_bytes(element.try_into().unwrap())
                    .checked_add(port.index_base).ok_or("index base exceeds I32 width")?;
                adjusted.extend_from_slice(&value.to_le_bytes());
            }
            Cow::Owned(adjusted)
        } else { Cow::Borrowed(source) };
        if port.mutable_prefix {
            destination.resize(port.leading_bytes + source.len(), 0);
            destination[..port.leading_bytes].fill(0);
            destination[port.leading_bytes..].copy_from_slice(&source);
            input_storage.push(Cow::Borrowed(destination.as_slice()));
            continue;
        }
        if port.actual == port.dimensions && !port.device_writable && port.leading_bytes == 0 {
            input_storage.push(source);
            continue;
        }
        destination.resize(count(&port.dimensions)?.checked_mul(port.element_bytes)
            .ok_or("input bucket exceeds host width")?, 0);
        destination.fill(0);
        if port.padding != 0 {
            let padding = port.padding.to_le_bytes();
            for item in destination.chunks_exact_mut(port.element_bytes) {
                item.copy_from_slice(&padding[..port.element_bytes]);
            }
        }
        copy_tensor(&source, destination, port, true)?;
        input_storage.push(Cow::Borrowed(destination.as_slice()));
    }
    for (port, storage) in outputs.iter().zip(&mut scratch.outputs) {
        let shape = if port.actual.get(1..) == port.dimensions.get(1..) {
            &port.actual
        } else { &port.dimensions };
        let bytes = count(shape)?.checked_mul(port.element_bytes)
            .ok_or("output bucket exceeds host width")?;
        storage.resize(bytes, 0);
    }
    let input_spans = inputs.iter().zip(&input_storage).map(|(port, bytes)| InputTensor {
        identity: (memory as usize as u64).wrapping_add(words[port.word]), bytes, residency: port.residency,
        zero_padded_prefix: port.mutable_prefix,
    }).collect::<Vec<_>>();
    let mut output_spans = outputs.iter().zip(&mut scratch.outputs).map(|(port, bytes)| OutputTensor {
        identity: (memory as usize as u64).wrapping_add(words[port.word]), bytes,
    }).collect::<Vec<_>>();
    for ((port, source), destination) in inputs.iter().zip(&input_storage).zip(&mut scratch.mutables) {
        if port.device_writable {
            destination.resize(source.len(), 0);
            destination.copy_from_slice(source);
        }
    }
    let mut mutable_spans = inputs.iter().zip(&mut scratch.mutables).enumerate()
        .filter(|(_, (port, _))| port.device_writable)
        .map(|(index, (_, source))| (index, source.as_mut_slice())).collect::<Vec<_>>();
    let mut resident = execution.resident.lock().map_err(|_| "resident executor requires an available lock")?;
    resident.invoke_and_download(ordinal, &input_spans, &mut output_spans, &mut mutable_spans, &changed)?;
    drop(input_spans);
    drop(input_storage);
    drop(mutable_spans);
    for (port, source) in inputs.iter().zip(&scratch.mutables) {
        if port.device_writable {
            let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("mutable input exceeds host width")?;
            let offset = span(words[port.word], bytes, capacity)?;
            let destination = unsafe { std::slice::from_raw_parts_mut(memory.add(offset), bytes) };
            if port.mutable_prefix { destination.copy_from_slice(&source[port.leading_bytes..]); }
            else { copy_tensor(&source, destination, port, false)?; }
        }
    }
    for (port, source) in outputs.iter().zip(&scratch.outputs) {
        let bytes = count(&port.actual)?.checked_mul(port.element_bytes).ok_or("output size exceeds host width")?;
        let offset = span(words[port.word], bytes, capacity)?;
        let destination = unsafe { std::slice::from_raw_parts_mut(memory.add(offset), bytes) };
        if source.len() == bytes { destination.copy_from_slice(&source); }
        else { copy_tensor(&source, destination, port, false)?; }
    }
    unsafe { *file = 0; }
    Ok(())
}

unsafe extern "C" fn resident_call(file: *mut u64, memory: *mut u8, context: *const CallContext) -> u64 {
    let options = crate::global::machine_options();
    let Some(capacity) = crate::global::guest_memory_bytes() else { return u64::from(options.status_trapped); };
    if file.is_null() || memory.is_null() || context.is_null() { return u64::from(options.status_trapped); }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        execute(&*context, file, memory, capacity)
    }));
    match result {
        Ok(Ok(())) => u64::from(options.status_returned),
        Ok(Err(error)) => {
            std::eprintln!("Polytime resident call: {error}");
            u64::from(options.status_trapped)
        }
        Err(_) => u64::from(options.status_trapped),
    }
}
