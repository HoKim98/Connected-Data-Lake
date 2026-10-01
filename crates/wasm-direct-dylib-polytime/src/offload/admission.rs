//! Differential admission of hinted callees during warm-up.
//!
//! Every Ready stage of every hinted callee runs each differential case
//! through the gateway's own call path, `execute`, which selects the bucket,
//! maps the actual ports, keeps tensors resident and copies results back into
//! guest memory. The same guest memory image runs the callee's CPU body on the
//! PolyASM interpreter. Device calls are sequential; CPU bodies run case by
//! case on worker threads while the device moves on. A disagreement, a device
//! error or a CPU trap removes every binding of that callee, so its call sites
//! keep their CPU body. Inside the compiled FXB cache the verdicts are stored
//! beside `record.json`, and a start whose record matches applies them.

use alloc::{format, string::{String, ToString}, sync::Arc, vec, vec::Vec};
use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}, sync::{Condvar, Mutex, mpsc},
    time::Instant};

use polytime_fxb_compiler::{checkpoint::CheckpointCatalog,
    compile::{OffloadPlacement, OffloadReason, PreparedOffloads, PreparedStage},
    source::differential::{self, CpuReference, DIFFERENTIAL_CASES, DifferentialCase, StagePort,
        StageWord}};
use polytime_machine_npu::model_binary::JsonValue;
use serde_json::{Value, json};

use super::{CallAbi, CallContext, OffloadModule};

/// Host bytes of device results waiting for their CPU bodies.
const HELD_BYTES: u64 = 24 << 30;
const PAGE: u64 = 4096;

/// Anonymous guest memory of one callee's cases, committed on first touch.
struct GuestMemory {
    base: *mut u8,
    length: usize,
}

impl GuestMemory {
    fn new(length: usize) -> Result<Self, String> {
        let base = unsafe { libc::mmap(core::ptr::null_mut(), length, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0) };
        if base == libc::MAP_FAILED {
            return Err(format!("differential guest memory of {length} bytes: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { base: base.cast(), length })
    }

    fn bytes(&mut self, offset: u64, length: usize) -> &mut [u8] {
        assert!(offset as usize + length <= self.length);
        unsafe { core::slice::from_raw_parts_mut(self.base.add(offset as usize), length) }
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) { unsafe { libc::munmap(self.base.cast(), self.length); } }
}

/// One guest call of one stage: argument words and the guest regions they
/// address, at the actual extents the case names.
struct Layout {
    words: Vec<u64>,
    words_at: u64,
    inputs: Vec<(u64, StagePort)>,
    outputs: Vec<(u64, StagePort)>,
    constants: BTreeMap<String, u64>,
    rows: JsonValue,
    end: u64,
}

struct Stage {
    root: u32,
    ordinal: usize,
    record: u32,
    edf: String,
    context: usize,
}

struct Job {
    stage: Arc<Stage>,
    case: usize,
    layout: Layout,
    device: Vec<Vec<u8>>,
    bytes: u64,
}

#[derive(Default)]
struct Verdicts {
    failures: BTreeMap<u32, String>,
    largest: BTreeMap<u32, f64>,
    device_errors: bool,
}

fn number(value: &JsonValue) -> Option<u64> {
    match value {
        JsonValue::Unsigned(value) => Some(*value),
        JsonValue::Integer(value) => u64::try_from(*value).ok(),
        _ => None,
    }
}

/// Bucket symbols of one compiled stage: `T`, or `B` and `A`.
fn bucket_symbols(stage: &PreparedStage) -> BTreeMap<&'static str, u64> {
    let mut symbols = BTreeMap::new();
    let JsonValue::Object(bucket) = &stage.bucket else { return symbols };
    if let Some(JsonValue::Object(tokenwise)) = bucket.get("tokenwise") {
        if let Some(rows) = tokenwise.get("input_size").and_then(number) { symbols.insert("T", rows); }
    }
    if let Some(JsonValue::Object(attention)) = bucket.get("attention") {
        if let Some(batch) = attention.get("batch_size").and_then(number) { symbols.insert("B", batch); }
        if let Some(size) = attention.get("attention_size").and_then(number) { symbols.insert("A", size); }
    }
    symbols
}

/// Actual symbols of one case: the full bucket, one past the next smaller
/// bucket, and the full bucket again with a single batch row. Each selects
/// exactly this stage among the callee's buckets.
fn case_symbols(bucket: &BTreeMap<&'static str, u64>, smaller: &BTreeMap<&'static str, u64>,
    case: usize) -> BTreeMap<&'static str, u64>
{
    let mut symbols = bucket.clone();
    match case {
        0 => if let Some(batch) = symbols.get_mut("B") { *batch = (*batch).min(2); },
        1 => {
            for (name, value) in &mut symbols {
                *value = if *name == "B" { 1 } else { smaller.get(name).map_or(1, |below| below + 1).min(*value) };
            }
        }
        _ => if let Some(batch) = symbols.get_mut("B") { *batch = 1; },
    }
    symbols
}

fn layout(stage: &PreparedStage, contract: &CallAbi, symbols: &BTreeMap<&'static str, u64>,
    base: u64, constants: &BTreeMap<String, Vec<u8>>) -> Result<Layout, String>
{
    let compiled = differential::stage_words(&stage.arguments)?;
    let mut words = vec![0u64; contract.word_count.max(compiled.len())];
    for (word, value) in compiled.iter().enumerate() {
        if let StageWord::Immediate(value) = value { words[word] = *value; }
    }
    for (name, &word) in &contract.symbol_words {
        let value = symbols.get(name).ok_or_else(|| format!("case requires bucket symbol {name}"))?;
        *words.get_mut(word).ok_or("bucket symbol word")? = *value;
    }
    let actual = contract.actual_ports(&words)?;
    let ports = |value: &JsonValue, shapes: &[Vec<u64>]| -> Result<Vec<StagePort>, String> {
        let mut ports = differential::stage_ports(value)?;
        if ports.len() != shapes.len() { return Err(String::from("actual ports require one shape each")); }
        for (port, shape) in ports.iter_mut().zip(shapes) {
            port.dimensions = shape.iter().map(|&value| usize::try_from(value)
                .map_err(|_| String::from("actual dimension exceeds host width"))).collect::<Result<_, _>>()?;
        }
        Ok(ports)
    };
    let mut cursor = base;
    let mut place = |bytes: usize| { let at = cursor; cursor = (cursor + bytes.max(1) as u64).next_multiple_of(PAGE); at };
    let inputs = ports(&stage.inputs, &actual.inputs)?.into_iter()
        .map(|port| port.bytes().map(|bytes| (place(bytes), port))).collect::<Result<Vec<_>, _>>()?;
    let outputs = ports(&stage.outputs, &actual.outputs)?.into_iter()
        .map(|port| port.bytes().map(|bytes| (place(bytes), port))).collect::<Result<Vec<_>, _>>()?;
    let scratch_bytes = compiled.iter().filter_map(|word| match word {
        StageWord::Scratch(offset) => Some(*offset), _ => None }).max().unwrap_or(0) * 2 + (256 << 20);
    let scratch = place(usize::try_from(scratch_bytes).map_err(|_| "scratch exceeds host width")?);
    let mut constant_at = BTreeMap::new();
    for word in &compiled {
        let StageWord::Constant(name) = word else { continue };
        if constant_at.contains_key(name) { continue; }
        let bytes = constants.get(name).ok_or_else(|| format!("constant tensor {name}"))?;
        constant_at.insert(name.clone(), place(bytes.len()));
    }
    let words_at = place(words.len() * 8);
    for (word, value) in compiled.iter().enumerate() {
        words[word] = match value {
            StageWord::Immediate(_) => continue,
            StageWord::Input { port, offset } => inputs.get(*port).ok_or("input word port")?.0 + offset,
            StageWord::Output { port, offset } => outputs.get(*port).ok_or("output word port")?.0 + offset,
            StageWord::Scratch(offset) => scratch + offset,
            StageWord::Constant(name) => constant_at[name],
        };
    }
    let rows = JsonValue::Array(symbols.values().map(|&value| JsonValue::Unsigned(value)).collect());
    Ok(Layout { words, words_at, inputs, outputs, constants: constant_at, rows, end: cursor })
}

fn case_inputs(layout: &Layout, case: DifferentialCase) -> Result<Vec<Vec<u8>>, String> {
    let ports = layout.inputs.iter().map(|(_, port)| port.clone()).collect::<Vec<_>>();
    differential::case_inputs(&ports, &layout.rows, case)
}

/// Observable guest bytes after one call: every output, then every mutable input.
fn observed(layout: &Layout, mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, String>)
    -> Result<Vec<Vec<u8>>, String>
{
    let mut regions = Vec::new();
    for (at, port) in &layout.outputs { regions.push(read(*at, port.bytes()?)?); }
    for (at, port) in layout.inputs.iter().filter(|(_, port)| port.mutable) {
        regions.push(read(*at, port.bytes()?)?);
    }
    Ok(regions)
}

fn device_call(module: &OffloadModule, stage: &Stage, memory: &mut GuestMemory, layout: &Layout,
    inputs: &[Vec<u8>], constants: &BTreeMap<String, Vec<u8>>) -> Result<Vec<Vec<u8>>, String>
{
    for ((at, _), bytes) in layout.inputs.iter().zip(inputs) {
        memory.bytes(*at, bytes.len()).copy_from_slice(bytes);
    }
    for (at, port) in &layout.outputs { memory.bytes(*at, port.bytes()?).fill(0); }
    for (name, at) in &layout.constants {
        let bytes = &constants[name];
        memory.bytes(*at, bytes.len()).copy_from_slice(bytes);
    }
    let words = layout.words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<_>>();
    memory.bytes(layout.words_at, words.len()).copy_from_slice(&words);
    let mut file = layout.words_at;
    let context: &CallContext = &module.contexts[stage.context];
    if let super::Outcome::Declined(reason) =
        unsafe { super::execute(context, &mut file, memory.base, memory.length)? } {
        return Err(format!("the runtime declines this case: {reason}"));
    }
    // Deferred outputs reach guest memory here, as a host access would bring them.
    module.release_guest_memory(memory.base, memory.length)?;
    observed(layout, |at, bytes| Ok(memory.bytes(at, bytes).to_vec()))
}

/// Run the CPU body over one case and answer the largest relative L2 error.
fn reference(polyasm: &[u8], constants: &BTreeMap<String, Vec<u8>>, job: &Job) -> Result<f64, String> {
    let case = DIFFERENTIAL_CASES[job.case];
    let layout = &job.layout;
    let inputs = case_inputs(layout, case)?;
    let mut body = CpuReference::open(polyasm)?;
    for ((at, _), bytes) in layout.inputs.iter().zip(&inputs) { body.write(*at, bytes)?; }
    for (name, at) in &layout.constants { body.write(*at, &constants[name])?; }
    let words = layout.words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<_>>();
    body.write(layout.words_at, &words)?;
    body.call(job.stage.record, layout.words_at)?;
    let cpu = observed(layout, |at, bytes| body.read(at, bytes))?;
    let elements = layout.outputs.iter().map(|(_, port)| port.element)
        .chain(layout.inputs.iter().filter(|(_, port)| port.mutable).map(|(_, port)| port.element));
    let mut largest = 0.0f64;
    for (index, ((cpu, npu), element)) in cpu.iter().zip(&job.device).zip(elements).enumerate() {
        let agreement = differential::agreement(element, cpu, npu).map_err(|error| format!(
            "{:?} case {} (symbols {:?}) region {index}: {error}", case.style, job.case, layout.rows))?;
        largest = largest.max(agreement.relative_l2);
    }
    Ok(largest)
}

fn constants(prepared: &PreparedOffloads, stages: &[usize]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut names = BTreeSet::new();
    for &ordinal in stages {
        for word in differential::stage_words(&prepared.stages[ordinal].arguments)? {
            if let StageWord::Constant(name) = word { names.insert(name); }
        }
    }
    let mut constants = BTreeMap::new();
    if names.is_empty() { return Ok(constants); }
    let catalogs = polytime_fxb_compiler::hinted::model_directories(&prepared.image).iter()
        .filter_map(|directory| CheckpointCatalog::discover(directory).ok()).collect::<Vec<_>>();
    for name in names {
        let tensor = catalogs.iter().find_map(|catalog| catalog.get(&name))
            .ok_or_else(|| format!("constant tensor {name} is absent from the image's model directories"))?;
        let mut bytes = Vec::new();
        tensor.copy_elements(0, tensor.element_count()?, &mut bytes)?;
        constants.insert(name, bytes);
    }
    Ok(constants)
}

fn run(module: &OffloadModule, polyasm: &[u8], callees: &BTreeMap<u32, usize>) -> Result<Verdicts, String> {
    let execution = &module.contexts[0].execution;
    let prepared = &execution.prepared;
    let verdicts = Mutex::new(Verdicts::default());
    let fail = |root: u32, reason: String, device: bool| {
        if let Ok(mut verdicts) = verdicts.lock() {
            verdicts.device_errors |= device;
            verdicts.failures.entry(root).or_insert(reason);
        }
    };
    let ordinals = callees.values().flat_map(|&context| module.contexts[context].stages.iter().copied())
        .collect::<Vec<_>>();
    let constants = constants(prepared, &ordinals)?;
    let base = prepared.image.memory_bytes().next_multiple_of(1 << 20);
    let workers = std::thread::available_parallelism().map_or(4, usize::from).div_ceil(2).clamp(1, 32);
    let held = (Mutex::new(0u64), Condvar::new());
    let (sender, receiver) = mpsc::sync_channel::<Job>(workers);
    let receiver = Mutex::new(receiver);
    let mut released = Vec::new();
    std::thread::scope(|scope| -> Result<(), String> {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let Ok(job) = receiver.lock().map_err(|_| ()).and_then(|receiver| receiver.recv()
                    .map_err(|_| ())) else { break };
                let begun = Instant::now();
                let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
                    reference(polyasm, &constants, &job)))
                    .unwrap_or_else(|_| Err(String::from("CPU body reference panicked")));
                match verdict {
                    Ok(error) => {
                        std::eprintln!("Polytime differential stage {} ({}) case {}: agrees, relative L2 {error:.3e}, CPU body {:.1} s",
                            job.stage.ordinal, job.stage.edf, job.case, begun.elapsed().as_secs_f64());
                        if let Ok(mut verdicts) = verdicts.lock() {
                            let value = verdicts.largest.entry(job.stage.root).or_default();
                            *value = value.max(error);
                        }
                    }
                    Err(error) => fail(job.stage.root, format!("stage {} ({}): {error}",
                        job.stage.ordinal, job.stage.edf), false),
                }
                if let Ok(mut bytes) = held.0.lock() {
                    *bytes = bytes.saturating_sub(job.bytes);
                    held.1.notify_all();
                }
            });
        }
        // Callees run in model order: the one holding the first stage first.
        let mut order = callees.iter().map(|(&root, &context)| (module.contexts[context].stages.iter()
            .min().copied().unwrap_or(usize::MAX), root, context)).collect::<Vec<_>>();
        order.sort_unstable();
        let mut feed = || -> Result<(), String> {
            for &(_, root, context) in &order {
                let ordinals = &module.contexts[context].stages;
                let buckets = ordinals.iter().map(|&ordinal| bucket_symbols(&prepared.stages[ordinal]))
                    .collect::<Vec<_>>();
                let mut layouts = Vec::new();
                for (&ordinal, symbols) in ordinals.iter().zip(&buckets) {
                    let stage = &prepared.stages[ordinal];
                    let smaller = buckets.iter().filter(|other| other.iter().all(|(name, value)|
                        symbols.get(name).is_some_and(|own| value <= own)) && *other != symbols)
                        .max_by_key(|other| other.values().product::<u64>()).cloned().unwrap_or_default();
                    let contract = execution.calls.get(&stage.entry)
                        .ok_or_else(|| format!("stage {} requires its call contract", stage.entry))?;
                    for case in 0..DIFFERENTIAL_CASES.len() {
                        let symbols = case_symbols(symbols, &smaller, case);
                        match layout(stage, contract, &symbols, base, &constants) {
                            Ok(layout) => layouts.push((ordinal, case, layout)),
                            Err(error) => fail(root, format!("stage {ordinal} ({}) case {case} layout: {error}",
                                stage.edf_path), false),
                        }
                    }
                }
                let Some(end) = layouts.iter().map(|(_, _, layout)| layout.end).max() else { continue };
                // One guest memory per callee: later stages and cases rewrite
                // the same host pages, as a guest rewrites its tensors.
                let mut memory = GuestMemory::new(usize::try_from(end).map_err(|_| "guest memory width")?)?;
                released.push((memory.base as u64, memory.base as u64 + end));
                for (ordinal, case, layout) in layouts {
                    if verdicts.lock().map_err(|_| "differential verdict lock")?.failures.contains_key(&root) { break; }
                    let stage = Arc::new(Stage { root, ordinal, record: prepared.stages[ordinal].root_record,
                        edf: prepared.stages[ordinal].edf_path.clone(), context });
                    let inputs = match case_inputs(&layout, DIFFERENTIAL_CASES[case]) {
                        Ok(inputs) => inputs,
                        Err(error) => { fail(root, format!("stage {ordinal} case {case}: {error}"), false); break; }
                    };
                    let device = match device_call(module, &stage, &mut memory, &layout, &inputs, &constants) {
                        Ok(device) => device,
                        Err(error) => {
                            fail(root, format!("stage {ordinal} ({}) case {case} device call: {error}", stage.edf), true);
                            break;
                        }
                    };
                    drop(inputs);
                    let bytes = device.iter().map(|bytes| bytes.len() as u64).sum::<u64>();
                    {
                        let mut current = held.0.lock().map_err(|_| "differential budget lock")?;
                        while *current != 0 && *current + bytes > HELD_BYTES {
                            current = held.1.wait(current).map_err(|_| "differential budget lock")?;
                        }
                        *current += bytes;
                    }
                    sender.send(Job { stage, case, layout, device, bytes })
                        .map_err(|_| "differential workers ended")?;
                }
            }
            Ok(())
        };
        let fed = feed();
        drop(sender);
        fed
    })?;
    let mut resident = execution.resident.lock().map_err(|_| "resident executor lock")?;
    for (start, end) in released {
        resident.release(&|identity| (start..end).contains(&identity));
    }
    verdicts.into_inner().map_err(|_| String::from("differential verdict lock"))
}

fn verdicts_path(prepared: &PreparedOffloads) -> Option<PathBuf> {
    let directory = prepared.output.parent()?;
    directory.join("record.json").is_file().then(|| directory.join("admission.json"))
}

fn stored(path: &Path, callees: &BTreeMap<u32, usize>) -> Option<Verdicts> {
    let value = serde_json::from_slice::<Value>(&std::fs::read(path).ok()?).ok()?;
    if value.get("cases")? != &json!(format!("{DIFFERENTIAL_CASES:?}")) { return None; }
    let roots = value.get("roots")?.as_object()?;
    let mut verdicts = Verdicts::default();
    for root in callees.keys() {
        let entry = roots.get(&root.to_string())?;
        match entry.get("reason").and_then(Value::as_str) {
            Some(reason) => { verdicts.failures.insert(*root, reason.into()); }
            None => { verdicts.largest.insert(*root, entry.get("relative_l2")?.as_f64()?); }
        }
    }
    Some(verdicts)
}

/// Run the differential cases of every bound callee and remove the bindings
/// of each callee that disagrees.
pub(super) fn admit(module: &mut OffloadModule, polyasm: &[u8]) -> Result<(), String> {
    let started = Instant::now();
    let mut callees = BTreeMap::new();
    for (index, binding) in module.bindings.iter().enumerate() {
        callees.entry(binding.callee_record).or_insert(index);
    }
    if callees.is_empty() { return Ok(()); }
    let path = verdicts_path(&module.contexts[0].execution.prepared);
    let verdicts = match path.as_deref().and_then(|path| stored(path, &callees)) {
        Some(verdicts) => {
            std::eprintln!("Polytime differential admission reuses {}",
                path.as_deref().map(|path| path.display().to_string()).unwrap_or_default());
            verdicts
        }
        None => {
            let verdicts = run(module, polyasm, &callees)?;
            if let Some(path) = path.as_deref().filter(|_| !verdicts.device_errors) {
                let roots = callees.keys().map(|root| (root.to_string(),
                    match verdicts.failures.get(root) {
                        Some(reason) => json!({"reason": reason}),
                        None => json!({"relative_l2": verdicts.largest.get(root).copied().unwrap_or(0.0)}),
                    })).collect::<serde_json::Map<_, _>>();
                let value = json!({"cases": format!("{DIFFERENTIAL_CASES:?}"), "roots": roots});
                if let Err(error) = serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())
                    .and_then(|bytes| std::fs::write(path, bytes).map_err(|error| error.to_string())) {
                    std::eprintln!("Polytime differential verdicts stay with this process: {}: {error}",
                        path.display());
                }
            }
            verdicts
        }
    };
    let prepared = &module.contexts[0].execution.prepared;
    for root in &prepared.roots {
        if !matches!(root.placement, OffloadPlacement::Ready { .. }) { continue; }
        match verdicts.failures.get(&root.root_record) {
            Some(reason) => std::eprintln!("Polytime differential: {} keeps its CPU body: {:?}", root.entry,
                OffloadReason::Differential(reason.clone())),
            None => if let Some(error) = verdicts.largest.get(&root.root_record) {
                std::eprintln!("Polytime differential: {} admitted, largest relative L2 {error:.3e}", root.entry);
            },
        }
    }
    let kept = module.bindings.iter().map(|binding| !verdicts.failures.contains_key(&binding.callee_record))
        .collect::<Vec<_>>();
    let mut index = 0;
    module.bindings.retain(|_| { index += 1; kept[index - 1] });
    let mut index = 0;
    module.contexts.retain(|_| { index += 1; kept[index - 1] });
    std::eprintln!("Polytime differential admission: {} of {} callees admitted in {:.1} s",
        callees.len() - verdicts.failures.len(), callees.len(), started.elapsed().as_secs_f64());
    Ok(())
}
