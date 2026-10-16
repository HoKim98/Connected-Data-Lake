//! Warm-up records, stage plans, compiled device stages and linear programs in
//! the wasm-direct-fs root of this process, keyed by the `.poly` object key
//! (the SHA-256 of its bytes) and by the SHA-256 of the derived stages.
//!
//! `artifacts/stages/<poly key>/` holds `profile.json`, the warm-up profile of
//! the image's candidates that ranks them at the next open, `observed.json`,
//! the plan of every bucket the warm-up traced, `outcome.json`, what the
//! latest deployment served and which executable ran it, and `phase.json`,
//! the lifecycle phases the latest deployment entered with its served-work
//! counters.
//! `artifacts/stages/<poly key>/<stages key>/` holds `plans.json`, the derived
//! stage plans a deployment compiles, then `device.json`, the device stage
//! set, the stage bindings `stages.json` and `record.json`, which names this
//! executable. A deployment whose record matches reuses the device stages
//! and skips lowering; any other compiles into the same directory and writes
//! the record last.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use std::time::Instant;
use std::{path::Path, sync::Mutex, time::UNIX_EPOCH};

use crate::compiler::{
    compile::{
        PreparedOffloads, PreparedStage, StagePlacement,
        prepare_stage_offloads, restore_offloads,
    },
    store::{FsStore, Store},
};
use crate::consts::offload::cache::AREA;
use serde_json::{Value, json};

/// The root this process attached, else the root of the user's cache
/// directory.
fn store() -> Result<Arc<dyn Store>, String> {
    FsStore::attached_or_default()
        .map(|store| -> Arc<dyn Store> { Arc::new(store) })
        .ok_or_else(|| {
            String::from("the compiled stages need a wasm-direct-fs root")
        })
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The object key of one `.poly` the process holds, computed once for its
/// bytes: the phase record of a served work stores under it on the work's
/// own thread.
fn key(bytes: &[u8]) -> String {
    static KEYS: Mutex<Vec<((usize, usize), String)>> = Mutex::new(Vec::new());
    let held = (bytes.as_ptr().addr(), bytes.len());
    if let Some(key) = KEYS.lock().ok().and_then(|keys| {
        keys.iter()
            .find(|&&(at, _)| at == held)
            .map(|(_, key)| key.clone())
    }) {
        return key;
    }
    let key = sha256(bytes);
    if let Ok(mut keys) = KEYS.lock() {
        keys.push((held, key.clone()));
    }
    key
}

fn file_record(path: &Path) -> Value {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            json!({
                "path": path.display().to_string(),
                "bytes": metadata.len(),
                "modified_ns": metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|time| time.as_nanos().to_string()),
            })
        }
        Err(error) => {
            json!({
                "path": path.display().to_string(),
                "error": error.kind().to_string(),
            })
        }
    }
}

fn stage_json(stage: &PreparedStage) -> Value {
    json!({
        "ordinal": stage.ordinal,
        "root_record": stage.root_record,
        "entry": stage.entry,
        "role": stage.role,
        "bucket": stage.bucket,
        "name": stage.name,
        "arguments": stage.arguments,
        "inputs": stage.inputs,
        "outputs": stage.outputs,
        "guarded_outputs": stage.guarded_outputs,
        "source_conditions": stage.source_conditions,
    })
}

fn stage_from(value: &Value) -> Result<PreparedStage, String> {
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("cached stage {key}"))
    };
    let tree = |key: &str| {
        value
            .get(key)
            .cloned()
            .ok_or_else(|| format!("cached stage {key}"))
    };
    Ok(PreparedStage {
        ordinal: value
            .get("ordinal")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or("cached stage ordinal")?,
        root_record: value
            .get("root_record")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or("cached stage record")?,
        entry: text("entry")?,
        role: text("role")?,
        bucket: tree("bucket")?,
        name: text("name")?,
        arguments: tree("arguments")?,
        inputs: tree("inputs")?,
        outputs: tree("outputs")?,
        guarded_outputs: value
            .get("guarded_outputs")
            .and_then(Value::as_array)
            .ok_or("cached guarded outputs")?
            .iter()
            .map(|value| {
                value
                    .as_bool()
                    .ok_or_else(|| String::from("cached guarded output"))
            })
            .collect::<Result<_, _>>()?,
        source_conditions: tree("source_conditions")?,
    })
}

/// The record that names this executable.
pub(crate) fn executable() -> Value {
    std::env::current_exe()
        .map(|path| file_record(&path))
        .unwrap_or(Value::Null)
}

/// The stored outcome of the latest deployment of one `.poly`.
pub(crate) fn read_outcome(bytes: &[u8]) -> Option<Value> {
    let store = store().ok()?;
    serde_json::from_slice(
        &store
            .read(&format!("{AREA}/{}/outcome.json", sha256(bytes)))
            .ok()?,
    )
    .ok()
}

/// Store the outcome of a deployment of one `.poly`: the executable, the
/// buckets it served and the reason it served none.
pub(crate) fn store_outcome(bytes: &[u8], outcome: &Value) {
    let name = format!("{AREA}/{}/outcome.json", sha256(bytes));
    match store().and_then(|store| write_json(&*store, &name, outcome)) {
        Ok(()) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime deployment outcome stores {name}"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime deployment outcome stays unstored: {error}"
            );
        }
    }
}

/// Store the phase record of one `.poly`: the lifecycle phases its
/// deployment entered and the served-work counters.
pub(crate) fn store_phase(bytes: &[u8], phase: &Value) {
    let name = format!("{AREA}/{}/phase.json", key(bytes));
    if let Err(error) =
        store().and_then(|store| write_json(&*store, &name, phase))
    {
        ::wasm_direct_core::tracing::warn!(
            "Polytime phase record stays unstored: {error}"
        );
    }
}

/// The stored warm-up profile of one `.poly`.
pub(crate) fn read_profile(bytes: &[u8]) -> Option<Value> {
    let store = store().ok()?;
    serde_json::from_slice(
        &store
            .read(&format!("{AREA}/{}/profile.json", sha256(bytes)))
            .ok()?,
    )
    .ok()
}

fn write_json(
    store: &dyn Store,
    name: &str,
    value: &Value,
) -> Result<(), String> {
    serde_json::to_vec_pretty(value)
        .map_err(|error| error.to_string())
        .and_then(|bytes| store.write(name, bytes))
        .map(|_| ())
}

/// Store the warm-up profile of one `.poly`.
pub(crate) fn store_profile(bytes: &[u8], profile: &Value) {
    let name = format!("{AREA}/{}/profile.json", sha256(bytes));
    match store().and_then(|store| write_json(&*store, &name, profile)) {
        Ok(()) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime warm-up profile stores {name}"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime warm-up profile stays unstored: {error}"
            );
        }
    }
}

/// Store the bucket plans the warm-up of one `.poly` traced, and its
/// profile.
pub(crate) fn store_warm_up(bytes: &[u8], observed: &Value, profile: &Value) {
    let key = sha256(bytes);
    let name = format!("{AREA}/{key}/observed.json");
    let stored = store().and_then(|store| {
        write_json(&*store, &name, observed).and_then(|()| {
            write_json(&*store, &format!("{AREA}/{key}/profile.json"), profile)
        })
    });
    match stored {
        Ok(()) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime warm-up stores {name} and its profile"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime warm-up plans stay unstored: {error}"
            );
        }
    }
}

/// Compile the derived stages of one `.poly`, reusing stored device stages
/// when the record matches. `PreparedOffloads::output` names the device stage
/// set the runtime loads.
pub(crate) fn prepare_stages(
    bytes: &[u8],
    stages: &[Value],
    placement: &StagePlacement,
) -> Result<PreparedOffloads, String> {
    let store = store()?;
    let layout =
        serde_json::to_vec(stages).map_err(|error| error.to_string())?;
    let directory = format!("{AREA}/{}/{}", sha256(bytes), sha256(&layout));
    let device = format!("{directory}/device.json");
    let stages_name = format!("{directory}/stages.json");
    let record_name = format!("{directory}/record.json");
    let expected = json!({
        "executable": std::env::current_exe()
            .map(|path| file_record(&path))
            .unwrap_or(Value::Null),
    });
    let held = store
        .read(&record_name)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if held.as_ref() == Some(&expected)
        && let Ok(path) = store
            .stat(&device)
            .and_then(|(key, _)| store.object_path(&key))
    {
        let started = Instant::now();
        let cached =
            serde_json::from_slice::<Value>(&store.read(&stages_name)?)
                .map_err(|error| error.to_string())?
                .as_array()
                .ok_or("stored stages require an array")?
                .iter()
                .map(stage_from)
                .collect::<Result<Vec<_>, _>>()?;
        let restored = restore_offloads(bytes, &path, cached)?;
        ::wasm_direct_core::tracing::info!(
            "Polytime offload reuses {device}: {} stages in {:.1} s",
            restored.stages.len(),
            started.elapsed().as_secs_f64()
        );
        return Ok(restored);
    }
    let _ = store.delete(&record_name);
    let plans_name = format!("{directory}/plans.json");
    match write_json(&*store, &plans_name, &Value::Array(stages.to_vec())) {
        Ok(()) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime offload stores the stage plans {plans_name}"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime offload keeps the stage plans for this process: \
                 {error}"
            );
        }
    }
    let prepared = prepare_stage_offloads(
        store.clone(),
        bytes,
        &directory,
        stages,
        placement,
    )?;
    if prepared.stages.is_empty() {
        return Ok(prepared);
    }
    let compiled =
        Value::Array(prepared.stages.iter().map(stage_json).collect());
    let stored = serde_json::to_vec(&compiled)
        .map_err(|error| error.to_string())
        .and_then(|bytes| store.write(&stages_name, bytes))
        .and_then(|_| {
            serde_json::to_vec_pretty(&expected)
                .map_err(|error| error.to_string())
        })
        .and_then(|bytes| store.write(&record_name, bytes));
    match stored {
        Ok(_) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime offload stores {device}"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime offload keeps {device} for this process: {error}"
            );
        }
    }
    Ok(prepared)
}

/// The linear program of `records`, reusing a stored one when its record
/// matches. The key is the `.poly` object key, the records, the heap end the
/// image links against and the lowering options (incoming frames, page log).
pub(crate) fn prepare_linear(
    bytes: &[u8],
    records: &[u32],
    heap_end: u64,
) -> Result<crate::compiler::linear::LinearProgram, String> {
    use crate::compiler::linear::{LinearProgram, compile};
    let Ok(store) = store() else {
        return compile(bytes, records, heap_end);
    };
    let named = records
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let directory = format!(
        "{AREA}/{}/linear-{named}-heap{heap_end:x}-incoming-pagelog",
        sha256(bytes)
    );
    let program_name = format!("{directory}/linear.bin");
    let record_name = format!("{directory}/record.json");
    let expected = json!({
        "executable": std::env::current_exe()
            .map(|path| file_record(&path))
            .unwrap_or(Value::Null),
    });
    let held = store
        .read(&record_name)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if held.as_ref() == Some(&expected)
        && let Ok(program) = store
            .read(&program_name)
            .and_then(|bytes| LinearProgram::from_bytes(&bytes))
    {
        ::wasm_direct_core::tracing::info!(
            "Polytime linear program reuses {program_name}"
        );
        return Ok(program);
    }
    let _ = store.delete(&record_name);
    let started = Instant::now();
    let program = compile(bytes, records, heap_end)?;
    ::wasm_direct_core::tracing::info!(
        "Polytime linear program compiled in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    let stored = store
        .write(&program_name, program.to_bytes())
        .and_then(|_| {
            serde_json::to_vec_pretty(&expected)
                .map_err(|error| error.to_string())
        })
        .and_then(|bytes| store.write(&record_name, bytes));
    match stored {
        Ok(_) => {
            ::wasm_direct_core::tracing::info!(
                "Polytime linear program stores {program_name}"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "Polytime linear program stays unstored: {error}"
            );
        }
    }
    Ok(program)
}
