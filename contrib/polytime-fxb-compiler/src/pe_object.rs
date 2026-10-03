//! Link licensed PE objects to marked PolyASM entries and deployment ports.

use std::{collections::BTreeSet, fs::File, io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf}};

use polytime_machine_npu::model_binary::{CborValue, EdfArchiveSource, EdfFileSource,
    write_cbor_file};
use serde_json::Value;

use crate::{bundle::CompiledStage, compile::{LoweredModel, SourceCompilation},
    manifest::{ManifestVariant, SchedulerVariant, plan_manifest}, target_contract::{TargetContract, TargetPort, read_edf}};

/// Instruction and memory arenas remain file-backed throughout object linking.
pub struct PeObject {
    pub contract: TargetContract,
    value: CborValue,
}

impl PeObject {
    pub fn read(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let mut input = BufReader::new(File::open(path)
            .map_err(|error| format!("{}: {error}", path.display()))?);
        let mut header = [0u8; 8];
        input.read_exact(&mut header).map_err(|error| error.to_string())?;
        let end = u64::from_le_bytes(header).checked_add(8).ok_or("PE object payload length")?;
        let value = ObjectReader { input, path: path.to_path_buf(), end }.value()?;
        Ok(Self { contract: read_edf(path)?, value })
    }

    /// Source port ordinals choose public endpoints; private PE bindings retain
    /// the object's physical allocation and parameter-table layout.
    pub fn link(&self, inputs: &[Value], outputs: &[Value], path: String,
        payload_path: PathBuf) -> Result<EdfFileSource, String>
    {
        let original = field(&self.value, "Edf")?;
        let mut placeholders = field(field(original, "placeholders")?, "inner")?.clone();
        let (public_inputs, input_ordinals) = self.ports(inputs, &self.contract.inputs,
            &mut placeholders)?;
        let (public_outputs, output_ordinals) = self.ports(outputs, &self.contract.outputs,
            &mut placeholders)?;
        let mut signature = field(original, "signature")?.clone();
        if signature != CborValue::Null {
            for (name, ordinals) in [("inputs", input_ordinals), ("outputs", output_ordinals)] {
                let original = array(field(&signature, name)?)?;
                let reordered = CborValue::Array(ordinals.iter()
                    .map(|&ordinal| original[ordinal].clone()).collect());
                replace(&mut signature, name, reordered)?;
            }
        }
        let edf = map_value([("Edf", map_value([
            ("nodes", field(original, "nodes")?.clone()),
            ("inputs", public_inputs), ("outputs", public_outputs),
            ("placeholders", map_value([("inner", placeholders)])),
            ("copies", field(original, "copies")?.clone()), ("signature", signature),
        ]))]);
        write_cbor_file(&payload_path, &edf).map_err(|error| format!("PE object EDF writer: {error}"))?;
        Ok(EdfFileSource { path, cbor_payload_path: payload_path })
    }

    fn ports(&self, values: &[Value], ports: &[TargetPort], placeholders: &mut CborValue)
        -> Result<(CborValue, Vec<usize>), String>
    {
        if values.len() != ports.len() {
            return Err(format!("PE object requires {} public ports; source layout supplies {}",
                ports.len(), values.len()));
        }
        let mut used = BTreeSet::new();
        let mut selected = Vec::new();
        let mut indices = Vec::new();
        for value in values {
            let name = text(value, "name")?;
            let ordinal = value.get("object_port").and_then(Value::as_u64)
                .map(|index| index as usize)
                .or_else(|| ports.iter().position(|port| port.name == name))
                .ok_or_else(|| format!("PE object public tensor {name}"))?;
            let port = ports.get(ordinal).ok_or("PE object public port ordinal")?;
            if !used.insert(ordinal) { return Err(format!("PE object repeated public port {ordinal}")); }
            let dimensions = json_array(value, "shape")?.iter().map(|extent| extent.as_u64()
                .ok_or("source port dimension")).collect::<Result<Vec<_>, _>>()?;
            if text(value, "dtype")? != port.element_type || dimensions != port.logical_shape {
                return Err(format!("PE object tensor {name} requires {} {:?}",
                    port.element_type, port.logical_shape));
            }
            if port.mutable && value.get("mutable").and_then(Value::as_bool) != Some(true) {
                return Err(format!("PE object tensor {name} requires a mutable source port"));
            }
            if let CborValue::Map(entries) = placeholders {
                for (key, placeholder) in entries {
                    if *key == CborValue::Unsigned(port.public_tensor_index)
                        || *key == CborValue::Unsigned(port.device_tensor_index) {
                        replace(placeholder, "name", CborValue::Text(name.to_owned()))?;
                    }
                }
            }
            indices.push(CborValue::Unsigned(port.public_tensor_index));
            selected.push(ordinal);
        }
        Ok((CborValue::Array(indices), selected))
    }
}

/// The deployment declares library-object substitutions explicitly. Each stage
/// binds a reachable marked source function, its word ABI and its tensor ports.
pub fn lower(input: SourceCompilation<'_>, deployment: &Value, directory: &Path)
    -> Result<LoweredModel, String>
{
    let stages = json_array(deployment, "stages")?;
    let variants = stages.iter().map(|stage| Ok(SchedulerVariant {
        role: text(stage, "role")?.into(),
        bucket: crate::descriptor::json(stage.get("bucket").ok_or("source stage bucket")?)?,
    })).collect::<Result<Vec<_>, String>>()?;
    let identity = input.loader_identity.ok_or("PE object link requires loader identity")?;
    let options = deployment.get("pe_object_link").ok_or("PE object link options")?;
    let library_path = directory.join(text(options, "source_polyasm")?);
    let library = crate::decode_image(&std::fs::read(&library_path)
        .map_err(|error| format!("{}: {error}", library_path.display()))?)?;
    let mut plan = plan_manifest(input.model_directory, &variants, identity)?;
    let mut linked = Vec::new();
    let mut bindings = Vec::new();
    for (ordinal, (stage, variant)) in stages.iter().zip(&plan.variants).enumerate() {
        let (compiled, binding) = lower_stage(&input, deployment, directory,
            stage, variant, ordinal, &library)?;
        linked.push(compiled);
        bindings.push(binding);
    }
    plan.manifest.extras.insert("polytime_pe_object_link".into(),
        crate::descriptor::json(&Value::Array(bindings))?);
    Ok(LoweredModel { manifest: plan.manifest, stages: linked })
}

/// Bind one licensed stage into the model's shared source schedule. The caller
/// assigns its archive ordinal alongside stages emitted from ordinary source.
pub fn lower_stage(input: &SourceCompilation<'_>, deployment: &Value, directory: &Path,
    stage: &Value, variant: &ManifestVariant, ordinal: usize,
    library: &polytime::RuntimeImage)
    -> Result<(CompiledStage, Value), String>
{
    let options = deployment.get("pe_object_link").ok_or("PE object link options")?;
    let license_file = directory.join(text(options, "license_file")?);
    let license = std::fs::read_to_string(&license_file)
        .map_err(|error| format!("{}: {error}", license_file.display()))?;
    if !license.contains("Apache License") || !license.contains("Version 2.0") {
        return Err(String::from("PE object link requires the Apache 2.0 license text"));
    }
    let selector = crate::source::EntrySelector::from_json(stage.get("entry")
        .ok_or("PE object stage requires entry")?)?;
    let root = input.source.select_entry(input.image, &selector)?;
    let source = input.source.roots().iter().find(|value| value.root_record == root)
        .ok_or_else(|| format!("PE object source {selector:?} requires a marked callable"))?;
    let entry = input.image.record_name(root).filter(|name| !name.is_empty())
        .map(str::to_owned).unwrap_or_else(|| format!("record {root}"));
    let function = input.image.program().function_by_record(source.root_record)
        .ok_or("PE object source function")?;
    // The library record is the one whose whole closure binds to the source
    // closure instruction for instruction.
    let (library_record, source_contract) = library.program().records()
        .filter(|&record| library.program().function_by_record(record).is_some_and(|candidate|
            candidate.params == function.params && candidate.returns == function.returns
                && candidate.count == function.count))
        .find_map(|record| crate::source::bind_source_contract(input.image, source.root_record,
            library, record).ok().map(|contract| (record, contract)))
        .ok_or_else(|| format!("ordinary source library binds no record to {entry}"))?;
    let inputs = json_array(stage, "inputs")?;
    let outputs = json_array(stage, "outputs")?;
    let arguments = json_array(stage, "arguments")?;
    let conditions = json_array(stage, "source_conditions")?;
    if conditions.is_empty() { return Err(format!("source entry {entry} requires explicit scalar and extent conditions")); }
    for condition in conditions { source_condition(condition, arguments, inputs, outputs)?; }
    let mut used_inputs = BTreeSet::new();
    let mut used_outputs = BTreeSet::new();
    for value in arguments {
        for (key, ports, used) in [("input", inputs, &mut used_inputs),
            ("output", outputs, &mut used_outputs)] {
            if let Some(index) = value.get(key).and_then(Value::as_u64) {
                if index as usize >= ports.len() { return Err(format!("source {key} argument {index}")); }
                used.insert(index);
            }
        }
        if let Some(name) = value.get("constant_tensor").and_then(Value::as_str) {
            input.checkpoint.get(name).ok_or_else(|| format!("source checkpoint tensor {name}"))?;
        }
    }
    if used_inputs.len() != inputs.len() || used_outputs.len() != outputs.len() {
        return Err(format!("PE object entry {entry} requires each public port in its source word ABI"));
    }
    for port in inputs {
        let Some(name) = port.get("checkpoint_tensor").and_then(Value::as_str) else { continue };
        let tensor = input.checkpoint.get(name).ok_or_else(|| format!("source checkpoint tensor {name}"))?;
        let dimensions = json_array(port, "shape")?.iter().map(|extent| extent.as_u64()
            .ok_or("checkpoint port dimension")).collect::<Result<Vec<_>, _>>()?;
        if tensor.shape != dimensions { return Err(format!("source checkpoint tensor {name} shape")); }
    }
    let object_path = directory.join(text(stage, "pe_object")?);
    let object = PeObject::read(&object_path)?;
    let payload = input.scratch_directory.join(format!("polytime-{ordinal:05}.edf.cbor"));
    let edf = object.link(inputs, outputs, variant.edf_path.clone(), payload)?;
    let compiled = CompiledStage { role: variant.scheduler.role.clone(),
        bucket: variant.scheduler.bucket.clone(), edf_path: variant.edf_path.clone(),
        edf: EdfArchiveSource::File(edf) };
    let binding = serde_json::json!({"entry": entry, "record": source.root_record,
        "source_parameters": function.params.len(), "source_steps": function.count,
        "source_closure": source.reachable_records, "arguments": arguments,
        "source_contract": {"polyasm": text(options, "source_polyasm")?,
            "record": library_record, "records": source_contract.record_pairs,
            "instructions": source_contract.instruction_count},
        "source_conditions": conditions,
        "inputs": inputs, "outputs": outputs, "object": object_path,
        "license": "Apache-2.0"});
    eprintln!("{}: source {entry} record {} linked PE object {}", variant.edf_path,
        source.root_record, object_path.display());
    Ok((compiled, binding))
}

fn source_extent(value: &Value, arguments: &[Value], inputs: &[Value], outputs: &[Value])
    -> Result<f64, String>
{
    if let Some(number) = value.as_f64() { return Ok(number); }
    if let Some(word) = value.get("word").and_then(Value::as_u64) {
        let argument = arguments.get(word as usize).ok_or("source condition word")?;
        return argument.as_f64().or_else(|| argument.get("f32").and_then(Value::as_f64)
            .map(|value| f64::from(value as f32)))
            .ok_or_else(|| format!("source condition word {word} requires a scalar"));
    }
    for (name, ports) in [("input_dim", inputs), ("output_dim", outputs)] {
        if let Some(pair) = value.get(name).and_then(Value::as_array) {
            if pair.len() != 2 { return Err(format!("source condition {name} requires port and axis")); }
            let port = pair[0].as_u64().ok_or("source condition port")? as usize;
            let axis = pair[1].as_u64().ok_or("source condition axis")? as usize;
            return ports.get(port).and_then(|value| value.get("shape"))
                .and_then(Value::as_array).and_then(|shape| shape.get(axis))
                .and_then(Value::as_f64).ok_or_else(|| format!("source condition {name} {port}:{axis}"));
        }
    }
    if let Some(port) = value.get("input_elements").and_then(Value::as_u64) {
        return json_array(inputs.get(port as usize).ok_or("source condition input")?, "shape")?
            .iter().try_fold(1.0, |size, extent| extent.as_f64().map(|extent| size * extent)
                .ok_or(String::from("source condition tensor extent")));
    }
    for name in ["add", "sub", "mul", "div"] {
        if let Some(pair) = value.get(name).and_then(Value::as_array) {
            if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
            let lhs = source_extent(&pair[0], arguments, inputs, outputs)?;
            let rhs = source_extent(&pair[1], arguments, inputs, outputs)?;
            return Ok(match name { "add" => lhs + rhs, "sub" => lhs - rhs,
                "mul" => lhs * rhs, _ => lhs / rhs });
        }
    }
    Err(String::from("source condition extent expression"))
}

fn source_condition(condition: &Value, arguments: &[Value], inputs: &[Value], outputs: &[Value])
    -> Result<(), String>
{
    let extent = |value: &Value| source_extent(value, arguments, inputs, outputs);
    for name in ["positive", "nonnegative", "finite", "integer"] {
        if let Some(value) = condition.get(name) {
            let number = extent(value)?;
            let accepted = match name { "positive" => number.is_finite() && number > 0.0,
                "nonnegative" => number.is_finite() && number >= 0.0,
                "finite" => number.is_finite(), _ => number.is_finite() && number.fract() == 0.0 };
            return if accepted { Ok(()) } else { Err(format!("source condition {name}: {condition}")) };
        }
    }
    for name in ["equal", "less_equal", "multiple_of"] {
        if let Some(pair) = condition.get(name).and_then(Value::as_array) {
            if pair.len() != 2 { return Err(format!("source condition {name} requires two operands")); }
            let lhs = extent(&pair[0])?;
            let rhs = extent(&pair[1])?;
            let accepted = lhs.is_finite() && rhs.is_finite() && match name {
                "equal" => lhs == rhs, "less_equal" => lhs <= rhs,
                _ => rhs > 0.0 && lhs % rhs == 0.0,
            };
            return if accepted { Ok(()) } else { Err(format!("source condition {name}: {condition}")) };
        }
    }
    if let Some(indices) = condition.get("indices") {
        let port = indices.get("input").and_then(Value::as_u64).ok_or("source index input")? as usize;
        let input = inputs.get(port).ok_or("source index port")?;
        if !matches!(text(input, "dtype")?, "Int32" | "RawInt32") {
            return Err(format!("source index port {port} requires I32 elements"));
        }
        let upper = extent(indices.get("upper").ok_or("source index upper extent")?)?;
        indices.get("allow_negative_one").and_then(Value::as_bool)
            .ok_or("source index condition requires an explicit negative-one policy")?;
        if upper.is_finite() && upper > 0.0 && upper <= f64::from(i32::MAX) + 1.0
            && upper.fract() == 0.0 { return Ok(()); }
        return Err(format!("source index port {port} upper extent: {upper}"));
    }
    Err(format!("source condition requires a supported relation: {condition}"))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value.get(name).and_then(Value::as_str).ok_or_else(|| format!("PE object field {name}"))
}
fn json_array<'a>(value: &'a Value, name: &str) -> Result<&'a [Value], String> {
    value.get(name).and_then(Value::as_array).map(Vec::as_slice)
        .ok_or_else(|| format!("PE object array {name}"))
}
fn field<'a>(value: &'a CborValue, name: &str) -> Result<&'a CborValue, String> {
    if let CborValue::Map(entries) = value {
        return entries.iter().find_map(|(key, value)|
            (*key == CborValue::Text(name.into())).then_some(value))
            .ok_or_else(|| format!("PE object CBOR field {name}"));
    }
    Err(String::from("PE object CBOR map"))
}
fn array(value: &CborValue) -> Result<&[CborValue], String> {
    match value { CborValue::Array(values) => Ok(values), _ => Err(String::from("PE object CBOR array")) }
}
fn replace(value: &mut CborValue, name: &str, replacement: CborValue) -> Result<(), String> {
    if let CborValue::Map(entries) = value {
        let value = entries.iter_mut().find_map(|(key, value)|
            (*key == CborValue::Text(name.into())).then_some(value))
            .ok_or_else(|| format!("PE object CBOR field {name}"))?;
        *value = replacement;
        return Ok(());
    }
    Err(String::from("PE object CBOR map"))
}
fn map_value<const N: usize>(entries: [(&str, CborValue); N]) -> CborValue {
    CborValue::Map(entries.into_iter().map(|(key, value)| (CborValue::Text(key.into()), value)).collect())
}

struct ObjectReader { input: BufReader<File>, path: PathBuf, end: u64 }
impl ObjectReader {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut bytes = [0u8; N];
        self.input.read_exact(&mut bytes).map_err(|error| error.to_string())?;
        Ok(bytes)
    }
    fn argument(&mut self, value: u8) -> Result<u64, String> {
        Ok(match value {
            0..=23 => value.into(), 24 => u64::from(self.bytes::<1>()?[0]),
            25 => u64::from(u16::from_be_bytes(self.bytes()?)),
            26 => u64::from(u32::from_be_bytes(self.bytes()?)),
            27 => u64::from_be_bytes(self.bytes()?), _ => return Err(String::from("PE object definite CBOR item")),
        })
    }
    fn value(&mut self) -> Result<CborValue, String> {
        if self.input.stream_position().map_err(|error| error.to_string())? >= self.end {
            return Err(String::from("PE object CBOR payload end"));
        }
        let head = self.bytes::<1>()?[0];
        let argument = self.argument(head & 31)?;
        Ok(match head >> 5 {
            0 => CborValue::Unsigned(argument),
            1 => CborValue::Integer(i64::try_from(-1i128 - i128::from(argument))
                .map_err(|error| error.to_string())?),
            2 => {
                let offset = self.input.stream_position().map_err(|error| error.to_string())?;
                let end = offset.checked_add(argument).ok_or("PE object byte arena length")?;
                if end > self.end { return Err(String::from("PE object byte arena payload extent")); }
                self.input.seek(SeekFrom::Start(end)).map_err(|error| error.to_string())?;
                CborValue::FileBytes { path: self.path.clone(), offset, len: argument }
            }
            3 => {
                let mut bytes = vec![0u8; usize::try_from(argument).map_err(|error| error.to_string())?];
                self.input.read_exact(&mut bytes).map_err(|error| error.to_string())?;
                CborValue::Text(String::from_utf8(bytes).map_err(|error| error.to_string())?)
            }
            4 => CborValue::Array((0..argument).map(|_| self.value()).collect::<Result<_, _>>()?),
            5 => CborValue::Map((0..argument).map(|_| Ok((self.value()?, self.value()?)))
                .collect::<Result<_, String>>()?),
            6 => CborValue::Tag(argument, Box::new(self.value()?)),
            7 => match head & 31 {
                20 => CborValue::Bool(false), 21 => CborValue::Bool(true), 22 | 23 => CborValue::Null,
                26 => CborValue::Float32(f32::from_bits(argument as u32)),
                27 => CborValue::Float64(f64::from_bits(argument)),
                _ => return Err(String::from("PE object CBOR scalar")),
            },
            _ => return Err(String::from("PE object CBOR type")),
        })
    }
}
