//! Runtime value words and capacity classes of the hinted callees.
//!
//! A callee whose warm-up calls differ in exactly one value word, or whose
//! single traced call passes the value another callee varies in the call
//! traced just before it, reads that word at run time: its EDF stages take
//! the word from a runtime port, one stage per capacity class
//! ([`capacity_classes`]). Every port bound becomes a law of the word
//! ([`StagePlan::derive_classes`]), fitted on the guest's calls and on calls
//! traced from the widest captured call at other values of the word over a
//! private copy of its memory ([`Replica`]). The same copies carry the
//! reference calls of the admission: the PolyASM interpreter with the
//! contraction leaves' source arithmetic runs the call at the low and high
//! values of each class, and at the captured value, whose result must equal
//! the guest's own CPU body.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use std::{collections::{BTreeMap, BTreeSet}, time::Instant};

use polytime_fxb_compiler::hinted::{ObservedBucket, PortKind, StagePlan, TraceMode, Tracer, bucket_key,
    capacity_classes};
use serde_json::Value;

use super::{Capture, Deployed, Execution};

const PAGE: u64 = 4096;
/// Guard bytes between the regions of one replica.
const GAP: u64 = 1 << 20;
/// Interpreter steps one fitting trace set may take before it thins out.
const DENSE_STEPS: u64 = 400_000_000;
/// Interpreter steps the reference call at a class's high value may take.
const HIGH_STEPS: u64 = 400_000_000;
/// Identity base of the runtime ports: above every host address.
pub(super) const RUNTIME_PORT: u64 = 1 << 62;

/// Anonymous memory of one private call, committed on first touch.
pub(super) struct GuestMemory {
    pub base: *mut u8,
    pub length: usize,
}

// The memory belongs to one replica; threads share it read-only.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    pub fn new(length: usize) -> Result<Self, String> {
        let base = unsafe { libc::mmap(core::ptr::null_mut(), length, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1, 0) };
        if base == libc::MAP_FAILED {
            return Err(format!("private memory of {length} bytes: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { base: base.cast(), length })
    }

    pub fn bytes(&mut self, offset: u64, length: usize) -> &mut [u8] {
        assert!(offset as usize + length <= self.length);
        unsafe { core::slice::from_raw_parts_mut(self.base.add(offset as usize), length) }
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) { unsafe { libc::munmap(self.base.cast(), self.length); } }
}

/// One observed bucket as the deployment reads it.
#[derive(Clone)]
pub(super) struct Observation {
    pub key: Vec<u64>,
    pub bucket: ObservedBucket,
    /// The bucket's own plan: the ports its capture follows.
    pub plan: StagePlan,
    pub capture: Capture,
    /// Host address of the guest memory the call ran in.
    pub guest: usize,
    /// Hinted calls observed before this bucket's first call.
    pub sequence: u64,
}

/// The calls of one callee that load one set of value words and dereference
/// one set of address words: one variant.
pub(super) struct CalleeSnapshot {
    pub callee: u32,
    pub values: Option<u64>,
    pub addresses: u64,
    pub observations: Vec<Observation>,
}

pub(super) fn snapshot(execution: &Execution) -> Result<Vec<CalleeSnapshot>, String> {
    let observed = execution.observed.lock().map_err(|_| "observation lock")?;
    Ok(observed.callees.iter().flat_map(|(&callee, observed)| observed.masks.iter().map(move |&(values, addresses)|
        CalleeSnapshot { callee, values: Some(values), addresses, observations: observed.buckets.iter()
            .filter(|(key, _)| key.get(..2) == Some(&[values, addresses][..])).map(|(key, bucket)| Observation {
                key: key.clone(), bucket: bucket.bucket.clone(), plan: bucket.plan.clone(),
                capture: bucket.capture.clone(), guest: bucket.guest, sequence: bucket.sequence }).collect() }))
        .collect())
}

/// Value words of one variant whose value differs across the buckets of
/// every variant of its callee that loads the word: a word whose value
/// switches the callee's path still varies across the paths.
fn varying(callee: &CalleeSnapshot, all: &[CalleeSnapshot]) -> Vec<u32> {
    let Some(values) = callee.values else { return Vec::new() };
    (0..64u32).filter(|&word| values >> word & 1 == 1 && all.iter()
        .filter(|other| other.callee == callee.callee && other.values.is_some_and(|mask| mask >> word & 1 == 1))
        .flat_map(|other| other.observations.iter())
        .filter_map(|observation| observation.bucket.words.get(word as usize)).collect::<BTreeSet<_>>().len() > 1)
        .collect()
}

/// Candidates for the value word a variant's stages read at run time: its one
/// varying word, or, for a variant traced at one value set, the value words
/// equal to the varying word of the latest earlier traced call of another
/// callee with one varying word, in word order. The caller takes the first
/// candidate whose laws hold.
fn runtime_words(callee: &CalleeSnapshot, all: &[CalleeSnapshot]) -> Vec<u32> {
    let own = varying(callee, all);
    if own.len() == 1 { return own; }
    if !own.is_empty() { return Vec::new(); }
    let Some(values) = callee.values else { return Vec::new() };
    let Some(observation) = callee.observations.iter().min_by_key(|observation| observation.sequence)
        else { return Vec::new() };
    let word = all.iter().filter(|other| other.callee != callee.callee)
        .filter_map(|other| match varying(other, all).as_slice() { [word] => Some((other, *word)), _ => None })
        .flat_map(|(other, word)| other.observations.iter().map(move |previous| (word, previous)))
        .filter(|(_, previous)| previous.sequence < observation.sequence)
        .max_by_key(|(_, previous)| previous.sequence);
    let Some(value) = word.and_then(|(word, previous)| previous.bucket.words.get(word as usize).copied())
        else { return Vec::new() };
    (0..64u32).filter(|&index| values >> index & 1 == 1
        && observation.bucket.words.get(index as usize) == Some(&value)).collect()
}

/// A private copy of one captured call: the image data, each port at its own
/// region with the captured host bytes (file-backed bytes from the live guest
/// memory, zeros past the capture), and the argument words naming the
/// regions.
pub(super) struct Replica {
    pub memory: GuestMemory,
    pub words_at: u64,
    pub words: Vec<u64>,
    /// Region of each port, inputs then outputs.
    pub regions: Vec<u64>,
}

/// Build the replica of `observation` with `sizes` bytes per port region and
/// the runtime word, when given, at its value.
pub(super) fn replica(data_end: u64, observation: &Observation, sizes: &[u64], runtime: Option<(u32, u64)>)
    -> Result<Replica, String>
{
    let plan = &observation.plan;
    let ports = plan.inputs.iter().chain(&plan.outputs).collect::<Vec<_>>();
    if ports.len() != sizes.len() { return Err("replica sizes name another port count".into()); }
    let mut cursor = (data_end + GAP).next_multiple_of(PAGE);
    let mut regions = Vec::with_capacity(ports.len());
    for (port, &size) in ports.iter().zip(sizes) {
        regions.push(cursor);
        cursor = (cursor + size.max(port.bytes).max(1) + GAP).next_multiple_of(PAGE);
    }
    let words_at = cursor;
    cursor = (cursor + plan.word_count as u64 * 8 + GAP).next_multiple_of(PAGE);
    let mut memory = GuestMemory::new(usize::try_from(cursor).map_err(|_| "replica width")?)?;
    let guest = observation.guest as *const u8;
    let image = unsafe { core::slice::from_raw_parts(guest, data_end as usize) };
    memory.bytes(0, data_end as usize).copy_from_slice(image);
    let mut words = observation.bucket.words.clone();
    for (port, &region) in ports.iter().zip(&regions) {
        for &(word, offset) in &port.words { words[word as usize] = region + offset; }
    }
    if let Some((word, value)) = runtime { words[word as usize] = value; }
    for (index, (port, &region)) in plan.inputs.iter().zip(&regions).enumerate() {
        let bytes = usize::try_from(port.bytes).map_err(|_| "port bytes width")?;
        match (port.kind, observation.capture.before.get(index).and_then(Option::as_ref)) {
            (PortKind::Constant, _) => {
                let address = observation.bucket.words[port.words[0].0 as usize] as i64 + port.start;
                let source = unsafe { core::slice::from_raw_parts(guest.add(address as usize), bytes) };
                memory.bytes(region, bytes).copy_from_slice(source);
            }
            // Bytes past the capture repeat it, so wider calls read
            // distinct rows of real data.
            (_, Some(held)) => {
                let size = usize::try_from(sizes[index].max(port.bytes)).map_err(|_| "region width")?;
                if !held.is_empty() {
                    for chunk in memory.bytes(region, size).chunks_mut(held.len()) {
                        chunk.copy_from_slice(&held[..chunk.len()]);
                    }
                }
            }
            _ => return Err(format!("input port {index} holds no captured bytes")),
        }
    }
    let encoded = words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<_>>();
    memory.bytes(words_at, encoded.len()).copy_from_slice(&encoded);
    Ok(Replica { memory, words_at, words, regions })
}

/// The call of `observation` traced over `replica` with the runtime word at
/// `value`, as an observed bucket at the replica's addresses.
fn synthetic(tracer: &Tracer, callee: u32, observation: &Observation, replica: &Replica, word: u32, value: u64)
    -> Result<ObservedBucket, String>
{
    let mut words = replica.words.clone();
    words[word as usize] = value;
    // Leaves write their results, so branches on them follow the CPU body.
    let mode = TraceMode { lanes: Some(observation.bucket.trace.addresses()), reference: true };
    let (mut trace, _) = unsafe { tracer.run(callee, replica.words_at, &words, replica.memory.base,
        replica.memory.length as u64, mode, &[]) }?;
    // Words the captured call passes on unread stay out of the key.
    trace.inert = observation.bucket.trace.inert & trace.loaded & !trace.addresses();
    words.truncate(trace.word_count());
    let files = observation.bucket.files.iter().map(|(&word, file)| {
        let shift = words[word as usize] as i64 - observation.bucket.words[word as usize] as i64;
        let mut file = file.clone();
        file.guest = ((file.guest.0 as i64 + shift) as u64, (file.guest.1 as i64 + shift) as u64);
        (word, file)
    }).collect();
    Ok(ObservedBucket { words, trace, files })
}

fn at_bucket(bucket: &ObservedBucket, word: u32) -> u64 { bucket.words.get(word as usize).copied().unwrap_or(0) }

/// Values of the runtime word the fitting traces visit below the widest
/// captured value: every value when the set stays within
/// [`DENSE_STEPS`], else a spread that holds each real value.
fn fitting_values(base: u64, steps: u64, real: &BTreeSet<u64>) -> Vec<u64> {
    if base <= 1 { return Vec::new(); }
    if steps.saturating_mul(base) / 2 <= DENSE_STEPS { return (1..base).collect(); }
    (1..=8).chain([16, 17, 32, 33, base / 4, base / 2, base / 2 + 1, 3 * base / 4, base - 2, base - 1])
        .chain(real.iter().copied()).filter(|&value| value >= 1 && value < base)
        .collect::<BTreeSet<_>>().into_iter().collect()
}

/// One reference call of the admission: the class it checks, the value of
/// the runtime word, and the replica sizes; `real` marks the captured value
/// whose reference must equal the guest's CPU body.
#[derive(Clone)]
pub(super) struct ReferenceJob {
    pub callee: u32,
    pub word: u32,
    pub class: (u64, u64),
    pub value: u64,
    pub real: bool,
    pub observation: Observation,
    pub sizes: Vec<u64>,
}

/// A computed reference: the port extents its trace took, and the bytes of
/// each observable port over them.
pub(super) struct ReferenceCall {
    pub extents: Vec<(u64, Option<(u64, u64)>)>,
    /// (output side, port, bytes) of the observable ports.
    pub results: Vec<(bool, usize, Vec<u8>)>,
    pub steps: u64,
    pub seconds: f64,
}

/// Run one reference call over its replica.
pub(super) fn reference(execution: &Execution, job: &ReferenceJob) -> Result<ReferenceCall, String> {
    let started = Instant::now();
    let tracer = execution.tracer()?;
    let data_end = execution.image.data().len() as u64;
    let replica = replica(data_end, &job.observation, &job.sizes, Some((job.word, job.value)))?;
    let plan = &job.observation.plan;
    let observable = plan.inputs.iter().map(|port| (false, port)).chain(plan.outputs.iter().map(|port| (true, port)))
        .enumerate().filter(|(_, (_, port))| port.observable)
        .map(|(index, (output, _))| (index, output)).collect::<Vec<_>>();
    let ranges = observable.iter().map(|&(index, _)| (replica.regions[index], job.sizes[index]))
        .collect::<Vec<_>>();
    let mode = TraceMode { lanes: Some(job.observation.bucket.trace.addresses()), reference: true };
    let (mut trace, bytes) = unsafe { tracer.run(job.callee, replica.words_at, &replica.words,
        replica.memory.base, replica.memory.length as u64, mode, &ranges) }?;
    trace.inert = job.observation.bucket.trace.inert & trace.loaded & !trace.addresses();
    let steps = trace.steps;
    let mut words = replica.words.clone();
    words.truncate(trace.word_count());
    let files = job.observation.bucket.files.iter().map(|(&word, file)| {
        let shift = words[word as usize] as i64 - job.observation.bucket.words[word as usize] as i64;
        let mut file = file.clone();
        file.guest = ((file.guest.0 as i64 + shift) as u64, (file.guest.1 as i64 + shift) as u64);
        (word, file)
    }).collect();
    let bucket = ObservedBucket { words: words.clone(), trace, files };
    let traced = StagePlan::derive(job.callee, 0, core::slice::from_ref(&bucket))?
        .pop().ok_or("reference plan")?;
    let shape = |plan: &StagePlan| plan.inputs.iter().chain(&plan.outputs)
        .map(|port| (port.kind, port.words.clone(), port.start)).collect::<Vec<_>>();
    if shape(&traced) != shape(plan) {
        return Err(format!("the reference call at {} groups its buffers differently", job.value));
    }
    let extents = traced.extents(&words).ok_or("reference extents")?;
    let mut results = Vec::with_capacity(observable.len());
    for ((index, output), held) in observable.into_iter().zip(bytes) {
        let length = usize::try_from(extents[index].0).map_err(|_| "reference extent width")?;
        let ordinal = if output { index - plan.inputs.len() } else { index };
        results.push((output, ordinal, held.get(..length).ok_or("reference extent exceeds its region")?.to_vec()));
    }
    Ok(ReferenceCall { extents, results, steps, seconds: started.elapsed().as_secs_f64() })
}

/// Stages, plans and admission references of one deployment.
pub(super) struct Derived {
    pub stages: Vec<Value>,
    pub plans: Vec<Arc<StagePlan>>,
    /// (value words, address words) and word count of each variant of a
    /// callee.
    pub shapes: BTreeMap<u32, Vec<((u64, u64), usize)>>,
    /// Runtime word of each (callee, variant) whose stages read one.
    pub runtime: BTreeMap<(u32, (u64, u64)), u32>,
    pub references: Vec<ReferenceJob>,
}

/// Plans of every callee: runtime-word classes where the word and its laws
/// hold, one stage per exact bucket elsewhere.
pub(super) fn derive(execution: &Execution, snapshot: &[CalleeSnapshot]) -> Result<Derived, String> {
    let tracer = execution.tracer()?;
    let data_end = execution.image.data().len() as u64;
    let mut derived = Derived { stages: Vec::new(), plans: Vec::new(), shapes: BTreeMap::new(),
        runtime: BTreeMap::new(), references: Vec::new() };
    // Every plan with the words of the call its ports follow.
    let mut planned = Vec::<(StagePlan, Vec<u64>)>::new();
    let mut exact = Vec::new();
    for callee in snapshot {
        let (Some(values), false) = (callee.values, callee.observations.is_empty()) else { continue };
        let entry = execution.entries.get(&callee.callee).copied().unwrap_or(0);
        let mut classes = Err(String::from("no runtime word"));
        for word in runtime_words(callee, snapshot) {
            classes = classes_of(tracer, data_end, callee.callee, entry, word, &callee.observations)
                .map(|(plans, references, words)| (word, plans, references, words));
            if classes.is_ok() { break; }
        }
        match classes {
            Ok((word, plans, references, words)) => {
                std::eprintln!("Polytime callee {} reads word {word} at run time: {} classes {:?}",
                    callee.callee, plans.len(), plans.iter().filter_map(|plan| plan.runtime.as_ref()
                        .map(|runtime| (runtime.low, runtime.high))).collect::<Vec<_>>());
                derived.shapes.entry(callee.callee).or_default()
                    .push(((values, callee.addresses), plans.first().map_or(0, |plan| plan.word_count)));
                derived.runtime.insert((callee.callee, (values, callee.addresses)), word);
                planned.extend(plans.into_iter().map(|plan| (plan, words.clone())));
                derived.references.extend(references);
            }
            Err(reason) => {
                std::eprintln!("Polytime callee {} keeps exact buckets: {reason}", callee.callee);
                exact.push((callee, values, entry));
            }
        }
    }
    // Device state one callee writes in place and another reads keeps one
    // device extent across the exact buckets: the cache a prefill call writes
    // is the cache a decode call extends.
    let mut first = Vec::new();
    for &(callee, _, entry) in &exact {
        let observed = callee.observations.iter().map(|observation| observation.bucket.clone()).collect::<Vec<_>>();
        for (plan, bucket) in StagePlan::derive(callee.callee, entry, &observed)?.into_iter().zip(observed) {
            first.push((plan, bucket.words));
        }
    }
    let held = StagePlan::mutable_extents(first.iter().map(|(plan, words)| (plan, words.as_slice())));
    for (callee, values, entry) in exact {
        let observed = callee.observations.iter().map(|observation| observation.bucket.clone()).collect::<Vec<_>>();
        let plans = StagePlan::derive_held(callee.callee, entry, &observed, &held)?;
        derived.shapes.entry(callee.callee).or_default()
            .push(((values, callee.addresses), plans.first().map_or(0, |plan| plan.word_count)));
        planned.extend(plans.into_iter().zip(observed).map(|(plan, bucket)| (plan, bucket.words)));
    }
    let family = tracer.carries_mxfp4();
    for (plan, _) in planned {
        let mut stage = plan.stage.clone();
        if family { mixture_family(&mut stage, plan.runtime.as_ref().map(|runtime| runtime.high)); }
        derived.stages.push(stage);
        derived.plans.push(Arc::new(plan));
    }
    Ok(derived)
}

/// Stage keys of the expert-mixture family of device lowerings — the
/// mixture, MXFP4 projection, row and sink-attention bodies — which an
/// image holding an MXFP4 projection takes on every stage; each lowering
/// replaces only the records of a stage's closure its cases select. A class
/// stage's attention body sizes its score rows by the class's high value.
fn mixture_family(stage: &mut Value, high: Option<u64>) {
    let Some(object) = stage.as_object_mut() else { return };
    for key in ["moe", "mxfp4", "rows"] { object.insert(key.into(), serde_json::json!({})); }
    object.insert("attention".into(), match high {
        Some(high) => serde_json::json!({"max_columns": high}),
        None => serde_json::json!({}),
    });
}

/// Class plans of one callee and the reference calls that admit them.
fn classes_of(tracer: &Tracer, data_end: u64, callee: u32, entry: usize, word: u32, observations: &[Observation])
    -> Result<(Vec<StagePlan>, Vec<ReferenceJob>, Vec<u64>), String>
{
    let at = |observation: &Observation| observation.bucket.words.get(word as usize).copied().unwrap_or(0);
    let base = observations.iter().filter(|observation| observation.capture.complete)
        .max_by_key(|observation| at(observation)).ok_or("no complete capture")?;
    let widest = at(base);
    let real = observations.iter().map(at).collect::<BTreeSet<_>>();
    let values = fitting_values(widest, base.bucket.trace.steps, &real);
    let started = Instant::now();
    let sizes = base.plan.inputs.iter().chain(&base.plan.outputs).map(|port| port.bytes).collect::<Vec<_>>();
    let copy = replica(data_end, base, &sizes, None)?;
    let workers = std::thread::available_parallelism().map_or(1, |count| count.get()).clamp(1, 32);
    let next = core::sync::atomic::AtomicUsize::new(0);
    let traced = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers.min(values.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let Some(&value) = values.get(index) else { break };
                if let Ok(bucket) = synthetic(tracer, callee, base, &copy, word, value) {
                    if let Ok(mut traced) = traced.lock() { traced.push(bucket); }
                }
            });
        }
    });
    drop(copy);
    let synthetic = traced.into_inner().map_err(|_| "synthetic trace lock")?;
    let buckets = observations.iter().map(|observation| observation.bucket.clone()).collect::<Vec<_>>();
    // The variant's path holds at the values whose calls load its word set
    // with its other values; one such value leaves no law of the word.
    let mask = base.bucket.trace.values();
    let fixed = bucket_key(&base.bucket.words, mask & !(1 << word));
    let supported = buckets.iter().chain(&synthetic).filter(|bucket| bucket.trace.values() == mask
        && bucket_key(&bucket.words, mask & !(1 << word)) == fixed).map(|bucket| at_bucket(bucket, word))
        .collect::<BTreeSet<_>>();
    if supported.len() < 2 {
        return Err(format!("word {word} takes one value on this path ({supported:?})"));
    }
    let widest_class = real.iter().copied().max().unwrap_or(1);
    let classes = capacity_classes(widest_class);
    let traced_values = synthetic.iter().map(|bucket| at_bucket(bucket, word)).collect::<BTreeSet<_>>();
    let untraced = values.iter().copied().filter(|value| !traced_values.contains(value)).collect::<BTreeSet<_>>();
    let plans = StagePlan::derive_classes(callee, entry, word, &buckets, &synthetic, &untraced, &classes)?;
    std::eprintln!("Polytime callee {callee} word {word}: laws from {} calls and {} of {} traced values \
        below {widest} in {:.1} s", buckets.len(), synthetic.len(), values.len(), started.elapsed().as_secs_f64());
    if let Some(runtime) = plans.first().and_then(|plan| plan.runtime.as_ref()) {
        let first = &plans[0];
        for (port, law) in first.inputs.iter().chain(&first.outputs).zip(&runtime.laws) {
            std::eprintln!("Polytime callee {callee} port w{} {:?}: bytes {}{}", port.words[0].0, port.kind,
                law.bytes.law.describe(), law.written.as_ref().map_or_else(String::new, |(lo, hi)|
                    format!(", written [{}{}, {}{})", lo.law.describe(), if lo.data { " (data)" } else { "" },
                        hi.law.describe(), if hi.data { " (data)" } else { "" })));
        }
    }
    // The reference at the captured value checks the reference arithmetic
    // against the CPU body; each class takes its low value and, within the
    // step budget, its high value.
    let steps = |value: u64| {
        let ratio = (value as f64 / widest.max(1) as f64).max(1.0);
        base.bucket.trace.steps as f64 * ratio * ratio
    };
    let mut references = Vec::new();
    let sizes_of = |plan: &StagePlan| base.plan.inputs.iter().chain(&base.plan.outputs)
        .zip(plan.inputs.iter().chain(&plan.outputs)).map(|(own, class)| own.bytes.max(class.capacity))
        .collect::<Vec<_>>();
    if let Some(plan) = plans.iter().find(|plan| plan.runtime.as_ref().is_some_and(|runtime|
        runtime.low <= widest && widest <= runtime.high)) {
        let runtime = plan.runtime.as_ref().ok_or("runtime plan")?;
        references.push(ReferenceJob { callee, word, class: (runtime.low, runtime.high), value: widest, real: true,
            observation: base.clone(), sizes: sizes_of(plan) });
    }
    for plan in &plans {
        let Some(runtime) = &plan.runtime else { continue };
        let mut chosen = vec![runtime.low];
        if runtime.high != runtime.low && steps(runtime.high) <= HIGH_STEPS as f64 { chosen.push(runtime.high); }
        for value in chosen {
            references.push(ReferenceJob { callee, word, class: (runtime.low, runtime.high), value, real: false,
                observation: base.clone(), sizes: sizes_of(plan) });
        }
    }
    Ok((plans, references, base.bucket.words.clone()))
}

/// Table key of one plan: its value words, its address words, its bucket
/// key, and for a class plan the class's high value after the immediates.
pub(super) fn entry_key(plan: &StagePlan) -> Vec<u64> {
    let mut key = vec![plan.values, plan.addresses];
    key.extend_from_slice(&plan.key);
    if let Some(runtime) = &plan.runtime { key.push(runtime.high); }
    key
}

impl Deployed {
    /// The stage that serves one call: the first variant of its callee, in
    /// trace order, whose exact bucket or runtime-word class holds the
    /// call's values.
    pub(super) fn select(&self, callee: u32, words: &[u64]) -> Result<Option<(usize, Arc<StagePlan>)>, String> {
        let plans = self.plans.read().map_err(|_| "plan lock")?;
        for &(variant, _) in self.shapes.get(&callee).into_iter().flatten() {
            let Some(&word) = self.runtime.get(&(callee, variant)) else {
                if let Some(found) = plans.get(&(callee, super::variant_key(words, variant))) {
                    return Ok(Some(found.clone()));
                }
                continue;
            };
            let Some(&value) = words.get(word as usize) else { continue };
            let mut prefix = vec![variant.0, variant.1];
            prefix.extend(bucket_key(words, variant.0 & !(1 << word)));
            let mut start = prefix.clone();
            start.push(value);
            let found = plans.range((callee, start)..).next()
                .filter(|((owner, key), (_, plan))| *owner == callee && key.starts_with(&prefix)
                    && key.len() == prefix.len() + 1
                    && plan.runtime.as_ref().is_some_and(|runtime| runtime.low <= value && value <= runtime.high))
                .map(|(_, found)| found.clone());
            if found.is_some() { return Ok(found); }
        }
        Ok(None)
    }
}

/// Identity of a stage's runtime port in the resident runtime.
pub(super) fn runtime_identity(stage: usize) -> u64 { RUNTIME_PORT | stage as u64 }
