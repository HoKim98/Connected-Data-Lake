//! Differential admission of the observed buckets and capacity classes.
//!
//! Every captured warm-up call runs again through the serving path
//! `execute`, over a private copy of its memory ([`classes::replica`]), and
//! the device result of every observable port is held against the bytes the
//! guest's own CPU body left. A class stage also runs reference calls at the
//! low and high values of its class: the PolyASM interpreter with the
//! contraction leaves' source arithmetic computes the CPU result over the
//! same private bytes, and the device runs the call with the extents that
//! trace took. The reference at the captured value must equal the CPU body
//! before any reference counts. A disagreement, a device error or a declined
//! call removes that bucket or class, so its calls keep their CPU body.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use std::{collections::BTreeMap, time::Instant};

use polytime_fxb_compiler::{hinted::PortPlan, source::differential::{self, Element}};

use super::{CallContext, Deployed, Execution, Outcome,
    classes::{self, Observation, ReferenceCall, ReferenceJob, Replica}};

/// Whether `bytes` read as `element` hold normal floating values: at least
/// half of the nonzero elements carry an exponent field other than all
/// zeros and all ones. Integer and boolean data read as floats are
/// subnormal and take the exact rule.
fn normal(bytes: &[u8], element: Element) -> bool {
    let (width, shift) = match element {
        Element::Bfloat16 => (2usize, 7u32),
        Element::Float32 => (4usize, 23u32),
        _ => return false,
    };
    let exponent = |bits: u32| (bits >> shift) & 0xff;
    let (mut nonzero, mut normals) = (0usize, 0usize);
    for chunk in bytes.chunks_exact(width) {
        let bits = chunk.iter().rev().fold(0u32, |bits, &byte| bits << 8 | u32::from(byte));
        if bits & !(1 << (width * 8 - 1)) == 0 { continue; }
        nonzero += 1;
        let field = exponent(bits);
        if field != 0 && field != 0xff { normals += 1; }
    }
    nonzero > 0 && normals * 2 >= nonzero
}

/// Agreement of one observable port: equal bytes, or the differential rule
/// under the element type the traced writes name (2 → BF16, 4 → FP32). A
/// port the trace wrote by copies or wider words is read as BF16 or FP32
/// when the CPU bytes hold normal floats under that reading.
fn agree(port: &PortPlan, cpu: &[u8], device: &[u8]) -> Result<f64, String> {
    if cpu == device { return Ok(0.0); }
    let readings = match port.element {
        2 => vec![Element::Bfloat16],
        4 => vec![Element::Float32],
        _ => [Element::Bfloat16, Element::Float32].into_iter()
            .filter(|&element| cpu.len() % element.bytes() == 0 && normal(cpu, element)).collect(),
    };
    let mut reason = None;
    for element in readings {
        match differential::agreement(element, cpu, device) {
            Ok(agreement) => return Ok(agreement.relative_l2),
            Err(error) => reason = Some(format!("{element:?}: {error}")),
        }
    }
    Err(reason.unwrap_or_else(|| {
        let index = cpu.iter().zip(device).position(|(a, b)| a != b).unwrap_or(0);
        format!("byte {index}: CPU {} device {}", cpu[index], device[index])
    }))
}

/// Run `replica`'s call through the serving path with `given` extents, bring
/// every device byte back and answer the bytes of each `(output, port)`
/// region the comparison names.
fn device_call(execution: &Arc<Execution>, deployed: &Deployed, callee: u32, mut replica: Replica,
    given: Option<&[(u64, Option<(u64, u64)>)]>, observation: &Observation, inputs: usize,
    read: &[(bool, usize, usize)]) -> Result<Vec<Vec<u8>>, String>
{
    let context = CallContext { execution: execution.clone(), callee };
    let mut file = replica.words_at;
    let (base, length) = (replica.memory.base, replica.memory.length);
    let constants = live_constants(deployed, callee, observation)?;
    let outcome = unsafe { super::execute_with(&context, &mut file, base, length, given, Some(&constants)) };
    execution.reclose()?;
    match outcome? {
        Outcome::Executed => {}
        Outcome::Declined(reason) => return Err(format!("the runtime declines the replay: {reason}")),
    }
    {
        let mut dirty = execution.dirty.lock().map_err(|_| "resident output state lock")?;
        let mut resident = deployed.resident.lock().map_err(|_| "resident executor lock")?;
        execution.materialize(&mut dirty, &mut **resident, base as u64, length)?;
    }
    let bytes = read.iter().map(|&(output, index, length)| {
        let region = replica.regions[if output { inputs + index } else { index }];
        replica.memory.bytes(region, length).to_vec()
    }).collect();
    let (start, end) = (base as u64, base as u64 + length as u64);
    if let Ok(mut resident) = deployed.resident.lock() {
        resident.release(&|identity| (start..end).contains(&identity));
    }
    Ok(bytes)
}

/// The runtime identity of each file-backed constant input of the served
/// stage for `observation`'s call: the host address of the live bytes the
/// replica copies, so a replay keeps the device copy serving uses.
fn live_constants(deployed: &Deployed, callee: u32, observation: &Observation) -> Result<Vec<Option<u64>>, String> {
    let (_, plan) = deployed.select(callee, &observation.bucket.words)?
        .ok_or("no served stage holds the captured call")?;
    Ok(plan.inputs.iter().map(|port| (port.kind == polytime_fxb_compiler::hinted::PortKind::Constant
        && port.words.iter().all(|&(word, _)| (word as usize) < observation.bucket.words.len()))
        .then(|| (observation.guest as u64).wrapping_add(super::port_address(&observation.bucket.words, port) as u64)))
        .collect())
}

/// Largest relative L2 error of one set of observable ports against the
/// expected bytes.
fn compare(plan: &polytime_fxb_compiler::hinted::StagePlan, expected: &[(bool, usize, Vec<u8>)],
    device: &[Vec<u8>]) -> Result<f64, String>
{
    let mut largest = 0.0f64;
    for ((output, index, cpu), device) in expected.iter().zip(device) {
        let port = if *output { &plan.outputs[*index] } else { &plan.inputs[*index] };
        let error = agree(port, cpu, device).map_err(|error|
            format!("{} port {index} (words {:?}): {error}", if *output { "output" } else { "input" },
                port.words.iter().map(|(word, _)| word).collect::<Vec<_>>()))?;
        largest = largest.max(error);
    }
    Ok(largest)
}

/// Replay one captured call on the device against its CPU result.
fn replay(execution: &Arc<Execution>, deployed: &Deployed, callee: u32, observation: &Observation)
    -> Result<f64, String>
{
    let (_, plan) = deployed.select(callee, &observation.bucket.words)?
        .ok_or("no served stage holds the captured call")?;
    let sizes = observation.plan.inputs.iter().chain(&observation.plan.outputs)
        .zip(plan.inputs.iter().chain(&plan.outputs)).map(|(own, served)| own.bytes.max(served.capacity))
        .collect::<Vec<_>>();
    let replica = classes::replica(execution.image.data().len() as u64, observation, &sizes, None)?;
    let read = observation.capture.after.iter().map(|(output, index, cpu)| (*output, *index, cpu.len()))
        .collect::<Vec<_>>();
    let device = device_call(execution, deployed, callee, replica, None, observation, plan.inputs.len(), &read)?;
    compare(&plan, &observation.capture.after, &device)
}

/// `MemAvailable` of this machine in bytes.
fn available_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|line| line.starts_with("MemAvailable:"))?;
    line.split_whitespace().nth(1)?.parse::<u64>().ok()?.checked_mul(1024)
}

/// Reference calls of the admission and, per callee, whether its reference
/// at the captured value equals the guest's CPU body.
pub(super) struct References {
    calls: Vec<(ReferenceJob, Result<ReferenceCall, String>)>,
    /// Per (callee, value-word set).
    trusted: BTreeMap<(u32, u64), bool>,
}

/// Agreement of the reference at the captured value with the CPU body.
fn reference_agreement(job: &ReferenceJob, call: &ReferenceCall) -> Result<f64, String> {
    let expected = &job.observation.capture.after;
    if call.results.len() != expected.len() || call.results.iter().zip(expected)
        .any(|(a, b)| (a.0, a.1, a.2.len()) != (b.0, b.1, b.2.len())) {
        return Err(String::from("the reference extents differ from the captured call"));
    }
    let device = call.results.iter().map(|(_, _, bytes)| bytes.clone()).collect::<Vec<_>>();
    compare(&job.observation.plan, expected, &device)
}

/// Compute every reference call of the admission on the CPU, the widest
/// first, over a pool of workers.
pub(super) fn references(execution: &Execution, jobs: Vec<ReferenceJob>) -> References {
    let started = Instant::now();
    // Each worker holds one replica: half the available memory bounds them.
    let widest = jobs.iter().map(|job| job.sizes.iter().sum::<u64>()).max().unwrap_or(0).max(1);
    let memory = available_memory().map_or(usize::MAX, |bytes| usize::try_from(bytes / 2 / widest).unwrap_or(usize::MAX));
    let workers = std::thread::available_parallelism().map_or(1, |count| count.get() / 2).clamp(1, 16)
        .min(memory).max(1);
    let mut jobs = jobs;
    jobs.sort_by_key(|job| core::cmp::Reverse(job.value));
    let next = core::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::Mutex::new(Vec::with_capacity(jobs.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers.min(jobs.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let Some(job) = jobs.get(index) else { break };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
                    classes::reference(execution, job)))
                    .unwrap_or_else(|_| Err(String::from("the reference call panicked")));
                if let Ok(mut done) = done.lock() { done.push((index, outcome)); }
            });
        }
    });
    let mut done = done.into_inner().unwrap_or_default();
    done.sort_by_key(|(index, _)| *index);
    std::eprintln!("Polytime reference calls: {} in {:.1} s", done.len(), started.elapsed().as_secs_f64());
    let calls = done.into_iter().map(|(index, outcome)| (jobs[index].clone(), outcome)).collect::<Vec<_>>();
    let mut trusted = BTreeMap::new();
    for (job, outcome) in calls.iter().filter(|(job, _)| job.real) {
        let agreement = outcome.as_ref().map_err(Clone::clone)
            .and_then(|call| reference_agreement(job, call).map(|error| (error, call.steps, call.seconds)));
        match &agreement {
            Ok((error, steps, seconds)) => std::eprintln!("Polytime reference of callee {} at {} equals its CPU body \
                (relative L2 {error:.3e}, {steps} steps in {seconds:.1} s)", job.callee, job.value),
            Err(reason) => std::eprintln!("Polytime reference of callee {} at {} disagrees with its CPU body: {reason}",
                job.callee, job.value),
        }
        trusted.insert((job.callee, job.observation.plan.values), agreement.is_ok());
    }
    for (job, outcome) in calls.iter().filter(|(job, _)| !job.real) {
        match outcome {
            Ok(call) => std::eprintln!("Polytime reference of callee {} class {:?} at {}: {} steps in {:.1} s",
                job.callee, job.class, job.value, call.steps, call.seconds),
            Err(reason) => std::eprintln!("Polytime reference of callee {} class {:?} at {}: {reason}",
                job.callee, job.class, job.value),
        }
    }
    References { calls, trusted }
}

/// Verdicts of one served table entry.
#[derive(Default)]
struct Verdicts { passed: usize, real: usize, failed: Vec<String> }

/// Replay every captured call and reference call, and remove each bucket or
/// class that disagrees with its CPU result or holds no passing replay.
pub(super) fn admit(execution: &Arc<Execution>, captures: Vec<(u32, Observation)>,
    references: References) -> Result<(), String>
{
    let started = Instant::now();
    let deployed = execution.deployed.get().ok_or("admission requires the deployment")?;
    let entry = |callee: u32, words: &[u64]| -> Result<Option<(u32, Vec<u64>)>, String> {
        Ok(deployed.select(callee, words)?.map(|(_, plan)| (callee, classes::entry_key(&plan))))
    };
    let mut verdicts = BTreeMap::<(u32, Vec<u64>), Verdicts>::new();
    for (callee, observation) in &captures {
        let Some(key) = entry(*callee, &observation.bucket.words)? else { continue };
        let verdict = if observation.capture.complete {
            let begun = Instant::now();
            replay(execution, deployed, *callee, observation).map(|error| (error, begun.elapsed().as_secs_f64()))
        } else { Err(String::from("warm-up left no complete capture of this bucket")) };
        let record = verdicts.entry(key).or_default();
        match verdict {
            Ok((error, seconds)) => {
                record.passed += 1;
                record.real += 1;
                std::eprintln!("Polytime differential: callee {callee} bucket {:?} agrees, relative L2 {error:.3e}, \
                    {seconds:.2} s", observation.key);
            }
            Err(reason) => {
                std::eprintln!("Polytime differential: callee {callee} bucket {:?} disagrees: {reason}", observation.key);
                record.failed.push(reason);
            }
        }
    }
    let References { calls: references, trusted } = references;
    for (job, outcome) in references.iter().filter(|(job, _)| !job.real) {
        if !trusted.get(&(job.callee, job.observation.plan.values)).copied().unwrap_or(false) { continue; }
        let mut words = job.observation.bucket.words.clone();
        words[job.word as usize] = job.value;
        let Some(key) = entry(job.callee, &words)? else { continue };
        let begun = Instant::now();
        let verdict = outcome.as_ref().map_err(Clone::clone).and_then(|call| {
            let replica = classes::replica(execution.image.data().len() as u64, &job.observation, &job.sizes,
                Some((job.word, job.value)))?;
            let read = call.results.iter().map(|(output, index, bytes)| (*output, *index, bytes.len()))
                .collect::<Vec<_>>();
            let device = device_call(execution, deployed, job.callee, replica, Some(&call.extents),
                &job.observation, job.observation.plan.inputs.len(), &read)?;
            compare(&job.observation.plan, &call.results, &device).map(|error| (error, call.steps, call.seconds))
        });
        let record = verdicts.entry(key).or_default();
        match verdict {
            Ok((error, steps, seconds)) => {
                record.passed += 1;
                std::eprintln!("Polytime differential: callee {} class {:?} at {} agrees with its reference, \
                    relative L2 {error:.3e} (reference {steps} steps in {seconds:.1} s, device {:.2} s)", job.callee,
                    job.class, job.value, begun.elapsed().as_secs_f64());
            }
            Err(reason) => {
                std::eprintln!("Polytime differential: callee {} class {:?} at {} disagrees: {reason}", job.callee,
                    job.class, job.value);
                record.failed.push(reason);
            }
        }
    }
    let mut table = deployed.plans.write().map_err(|_| "plan lock")?;
    let keys = table.keys().cloned().collect::<Vec<_>>();
    let (mut admitted, mut refused) = (0usize, 0usize);
    for key in keys {
        let record = verdicts.remove(&key).unwrap_or_default();
        let class = table.get(&key).and_then(|(_, plan)| plan.runtime.as_ref().map(|runtime| (runtime.low, runtime.high)));
        if record.failed.is_empty() && record.passed > 0 {
            admitted += 1;
            if let Some(class) = class {
                std::eprintln!("Polytime callee {} class {class:?} serves after {} replays ({} captured)",
                    key.0, record.passed, record.real);
            }
        } else {
            refused += 1;
            std::eprintln!("Polytime callee {} {} keeps its CPU body: {}", key.0,
                class.map_or_else(|| format!("bucket {:?}", key.1), |class| format!("class {class:?}")),
                record.failed.first().map_or("no replay holds it", String::as_str));
            table.remove(&key);
        }
    }
    std::eprintln!("Polytime differential admission: {admitted} stages admitted, {refused} refused in {:.1} s",
        started.elapsed().as_secs_f64());
    Ok(())
}
