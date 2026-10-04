//! Compiled FXB cache keyed by the sha256 of the `.poly` bytes and of the
//! derived stages.
//!
//! `<root>/<poly sha256>/<stages sha256>/` holds `model.fxb`, the stage
//! bindings `stages.json` and `record.json`, which names this executable. A
//! deployment whose record matches reuses the FXB and skips lowering; any
//! other compiles into the same directory and writes the record last.

use alloc::{borrow::ToOwned, format, string::{String, ToString}, vec::Vec};
use std::{collections::BTreeMap, path::{Path, PathBuf}, time::{Instant, UNIX_EPOCH}};

use polytime_fxb_compiler::{compile::{PreparedOffloads, PreparedStage, prepare_stage_offloads,
    restore_offloads}, manifest::ManifestIdentity};
use polytime_machine_npu::model_binary::JsonValue;
use serde_json::{Value, json};

/// `POLYTIME_FXB_CACHE`, else `$XDG_CACHE_HOME/polytime-fxb`, else
/// `$HOME/.cache/polytime-fxb`.
fn root() -> Option<PathBuf> {
    std::env::var_os("POLYTIME_FXB_CACHE").map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CACHE_HOME").map(|home| PathBuf::from(home).join("polytime-fxb")))
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache/polytime-fxb")))
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter()
        .map(|byte| format!("{byte:02x}")).collect()
}

fn file_record(path: &Path) -> Value {
    match std::fs::metadata(path) {
        Ok(metadata) => json!({"path": path.display().to_string(), "bytes": metadata.len(),
            "modified_ns": metadata.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|time| time.as_nanos().to_string())}),
        Err(error) => json!({"path": path.display().to_string(), "error": error.kind().to_string()}),
    }
}

fn to_json(value: &JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(value) => Value::Bool(*value),
        JsonValue::Integer(value) => json!({"i": value}),
        JsonValue::Unsigned(value) => json!({"u": value}),
        JsonValue::Decimal(value) => json!({"f": value.to_bits()}),
        JsonValue::String(value) => Value::String(value.clone()),
        JsonValue::Array(values) => Value::Array(values.iter().map(to_json).collect()),
        JsonValue::Object(values) => json!({"o": values.iter()
            .map(|(key, value)| (key.clone(), to_json(value))).collect::<serde_json::Map<_, _>>()}),
    }
}

fn from_json(value: &Value) -> Result<JsonValue, String> {
    Ok(match value {
        Value::Null => JsonValue::Null,
        Value::Bool(value) => JsonValue::Bool(*value),
        Value::String(value) => JsonValue::String(value.clone()),
        Value::Array(values) => JsonValue::Array(values.iter().map(from_json).collect::<Result<_, _>>()?),
        Value::Object(fields) => match fields.iter().next() {
            Some((key, value)) if fields.len() == 1 => match key.as_str() {
                "i" => JsonValue::Integer(value.as_i64().ok_or("cached integer")?),
                "u" => JsonValue::Unsigned(value.as_u64().ok_or("cached unsigned")?),
                "f" => JsonValue::Decimal(f64::from_bits(value.as_u64().ok_or("cached decimal")?)),
                "o" => JsonValue::Object(value.as_object().ok_or("cached object")?.iter()
                    .map(|(key, value)| Ok((key.clone(), from_json(value)?)))
                    .collect::<Result<BTreeMap<_, _>, String>>()?),
                _ => return Err(format!("cached value {value}")),
            },
            _ => return Err(format!("cached value {value}")),
        },
        Value::Number(_) => return Err(format!("cached value {value}")),
    })
}

fn stage_json(stage: &PreparedStage) -> Value {
    json!({"ordinal": stage.ordinal, "root_record": stage.root_record, "entry": stage.entry,
        "role": stage.role, "bucket": to_json(&stage.bucket), "edf_path": stage.edf_path,
        "arguments": to_json(&stage.arguments), "inputs": to_json(&stage.inputs),
        "outputs": to_json(&stage.outputs), "guarded_outputs": stage.guarded_outputs,
        "source_conditions": to_json(&stage.source_conditions)})
}

fn stage_from(value: &Value) -> Result<PreparedStage, String> {
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned)
        .ok_or_else(|| format!("cached stage {key}"));
    let tree = |key: &str| from_json(value.get(key).ok_or_else(|| format!("cached stage {key}"))?);
    Ok(PreparedStage {
        ordinal: value.get("ordinal").and_then(Value::as_u64).and_then(|value| usize::try_from(value).ok())
            .ok_or("cached stage ordinal")?,
        root_record: value.get("root_record").and_then(Value::as_u64).and_then(|value| u32::try_from(value).ok())
            .ok_or("cached stage record")?,
        entry: text("entry")?, role: text("role")?, bucket: tree("bucket")?, edf_path: text("edf_path")?,
        arguments: tree("arguments")?, inputs: tree("inputs")?, outputs: tree("outputs")?,
        guarded_outputs: value.get("guarded_outputs").and_then(Value::as_array)
            .ok_or("cached guarded outputs")?.iter().map(|value| value.as_bool()
                .ok_or_else(|| String::from("cached guarded output"))).collect::<Result<_, _>>()?,
        source_conditions: tree("source_conditions")?,
    })
}

/// Compile the derived stages of one `.poly`, reusing a cached FXB when the
/// record matches. `PreparedOffloads::output` names the FXB the runtime
/// loads. Without a cache directory the FXB goes to `output`.
pub(crate) fn prepare_stages(bytes: &[u8], output: &Path, stages: &[Value], identity: &ManifestIdentity)
    -> Result<PreparedOffloads, String>
{
    let Some(root) = root() else { return prepare_stage_offloads(bytes, output, stages, identity) };
    let layout = serde_json::to_vec(stages).map_err(|error| error.to_string())?;
    let directory = root.join(sha256(bytes)).join(sha256(&layout));
    if let Err(error) = std::fs::create_dir_all(&directory) {
        std::eprintln!("Polytime offload compiles into {} because the cache directory {} is unavailable: {error}",
            output.display(), directory.display());
        return prepare_stage_offloads(bytes, output, stages, identity);
    }
    let fxb = directory.join("model.fxb");
    let stages_path = directory.join("stages.json");
    let record_path = directory.join("record.json");
    let expected = json!({"executable": std::env::current_exe().map(|path| file_record(&path))
        .unwrap_or(Value::Null)});
    let held = std::fs::read(&record_path).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if held.as_ref() == Some(&expected) && fxb.is_file() {
        let started = Instant::now();
        let cached = std::fs::read(&stages_path).map_err(|error| format!("{}: {error}", stages_path.display()))
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).map_err(|error| error.to_string()))?
            .as_array().ok_or("cached stages require an array")?.iter().map(stage_from)
            .collect::<Result<Vec<_>, _>>()?;
        let restored = restore_offloads(bytes, &fxb, cached)?;
        std::eprintln!("Polytime offload reuses {}: {} stages in {:.1} s", fxb.display(),
            restored.stages.len(), started.elapsed().as_secs_f64());
        return Ok(restored);
    }
    let _ = std::fs::remove_file(&record_path);
    let prepared = prepare_stage_offloads(bytes, &fxb, stages, identity)?;
    if prepared.stages.is_empty() { return Ok(prepared); }
    let compiled = Value::Array(prepared.stages.iter().map(stage_json).collect());
    let stored = serde_json::to_vec(&compiled).map_err(|error| error.to_string())
        .and_then(|bytes| std::fs::write(&stages_path, bytes).map_err(|error| error.to_string()))
        .and_then(|()| serde_json::to_vec_pretty(&expected).map_err(|error| error.to_string()))
        .and_then(|bytes| std::fs::write(&record_path, bytes).map_err(|error| error.to_string()));
    match stored {
        Ok(()) => std::eprintln!("Polytime offload stores {}", fxb.display()),
        Err(error) => std::eprintln!("Polytime offload keeps {} for this process: {error}", fxb.display()),
    }
    Ok(prepared)
}

/// The linear program of `records`, reusing a cached one when its record
/// matches. The key is the `.poly` sha256, the records, the heap end the
/// image links against and the lowering options (incoming frames, page log).
pub(crate) fn prepare_linear(bytes: &[u8], records: &[u32], heap_end: u64)
    -> Result<polytime_fxb_compiler::linear::LinearProgram, String>
{
    use polytime_fxb_compiler::linear::{LinearProgram, compile};
    let Some(root) = root() else { return compile(bytes, records, heap_end) };
    let named = records.iter().map(u32::to_string).collect::<Vec<_>>().join("-");
    let directory = root.join(sha256(bytes)).join(format!("linear-{named}-heap{heap_end:x}-incoming-pagelog"));
    if let Err(error) = std::fs::create_dir_all(&directory) {
        std::eprintln!("Polytime linear program compiles uncached: {}: {error}", directory.display());
        return compile(bytes, records, heap_end);
    }
    let program_path = directory.join("linear.bin");
    let record_path = directory.join("record.json");
    let expected = json!({"executable": std::env::current_exe().map(|path| file_record(&path))
        .unwrap_or(Value::Null)});
    let held = std::fs::read(&record_path).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if held.as_ref() == Some(&expected) {
        if let Ok(program) = std::fs::read(&program_path).map_err(|error| error.to_string())
            .and_then(|bytes| LinearProgram::from_bytes(&bytes)) {
            std::eprintln!("Polytime linear program reuses {}", program_path.display());
            return Ok(program);
        }
    }
    let _ = std::fs::remove_file(&record_path);
    let started = Instant::now();
    let program = compile(bytes, records, heap_end)?;
    std::eprintln!("Polytime linear program compiled in {:.1} s", started.elapsed().as_secs_f64());
    let stored = std::fs::write(&program_path, program.to_bytes()).map_err(|error| error.to_string())
        .and_then(|()| serde_json::to_vec_pretty(&expected).map_err(|error| error.to_string()))
        .and_then(|bytes| std::fs::write(&record_path, bytes).map_err(|error| error.to_string()));
    match stored {
        Ok(()) => std::eprintln!("Polytime linear program stores {}", program_path.display()),
        Err(error) => std::eprintln!("Polytime linear program stays uncached: {error}"),
    }
    Ok(program)
}
