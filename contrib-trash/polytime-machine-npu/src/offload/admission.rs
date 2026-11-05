//! Device admission of the observed buckets and capacity classes.
//!
//! Every captured warm-up call runs again through the serving path
//! `execute`, over a private copy of its memory ([`classes::replica`]), twice:
//! the second run meets the read-only inputs the first left resident, as
//! serving does. File-backed constants stay at their live guest bytes: the
//! replay reads them there, and the write watch observes their live ranges
//! from the first replay on, as serving reads them. A stage whose device calls
//! complete serves; a device error or a declined call removes that bucket or
//! class, so its calls keep their CPU body. The device answers alone decide:
//! the bits a stage computes are held against the official serve's, apart from
//! any CPU result. A callee's captures replay after those of every callee whose
//! calls held them, and a capture taken inside a call of a callee whose every
//! capture runs on the device stays off the card: that callee's stage answers
//! the call it lies in.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use wasm_direct_core::primitive::{
    ShortPrimitive, SignedPrimitive, U64Primitive,
};

use super::{
    Arrival, CallContext, Deployed, Execution, Outcome,
    classes::{self, Observation, Replica, Selected},
};
use crate::consts::offload::admission::{STABLE_BYTES, STOPPED_QUEUE};

/// The served stage of one call of variant `variant` with `words`.
fn select_observed(
    deployed: &Deployed,
    callee: u32,
    variant: usize,
    words: &[u64],
) -> Result<Option<Selected>, String> {
    deployed.select(callee, &mut |ordinal, _| {
        (ordinal == variant).then(|| words.to_vec())
    })
}

/// Run `replica`'s call through the serving path with `given` extents, bring
/// every device byte back and answer the bytes of each `(output, port)`
/// region the comparison names.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one part of the replayed call, and the \
              callers name every part in place"
)]
fn device_call(
    execution: &Arc<Execution>,
    deployed: &Deployed,
    callee: u32,
    mut replica: Replica,
    given: Option<&super::Extents>,
    observation: &Observation,
    inputs: usize,
    read: &[(bool, usize, usize)],
) -> Result<(Vec<Vec<u8>>, f64), String> {
    let context = CallContext {
        execution: execution.clone(),
        callee,
        ordinal: usize::MAX,
        protocol: observation.plan.protocol,
        caller: u32::MAX,
    };
    let mut file = replica.file();
    let (base, length) = (replica.memory.base, replica.memory.length);
    let constants = live_constants(deployed, callee, observation)?;
    let arrival = Arrival {
        file: file.as_mut_ptr(),
        stack: replica.stack,
    };
    // Fresh ports take the replica's own region, in allocation order.
    let mut fresh = Vec::new();
    let called = Instant::now();
    let outcome = unsafe {
        super::execute_with(
            &context,
            arrival,
            base,
            length,
            given,
            Some(&constants),
            Some(&mut |bytes, align| {
                replica.fresh(bytes, align).inspect(|&at| fresh.push(at))
            }),
        )
    };
    let seconds = called.elapsed().as_secs_f64();
    execution.reclose()?;
    match outcome? {
        Outcome::Executed => {}
        Outcome::Declined(reason) | Outcome::Answered(reason) => {
            return Err(format!("the runtime declines the replay: {reason}"));
        }
    }
    {
        let mut dirty = execution
            .dirty
            .lock()
            .map_err(|_| "resident output state lock")?;
        let mut resident = deployed
            .resident
            .lock()
            .map_err(|_| "resident executor lock")?;
        execution.materialize(
            &mut dirty,
            &mut **resident,
            base.addr().to_u64(),
            length,
        )?;
    }
    let outputs = replica.regions.len() - inputs;
    // The replica's port regions with the guest addresses the captured call
    // gave the same ports: an output word that addresses a port region
    // names that port at the captured address, as a served call does.
    let ports = observation
        .plan
        .inputs
        .iter()
        .chain(&observation.plan.outputs)
        .zip(&replica.regions)
        .filter(|(port, _)| {
            !port.words.is_empty()
                && port.words.iter().all(|&(word, _)| {
                    word.to_usize() < observation.bucket.words.len()
                })
        })
        .map(|(port, &region)| {
            (
                region,
                port.bytes,
                super::port_address(&observation.bucket.words, port)
                    .to_unsigned(),
            )
        })
        .collect::<Vec<_>>();
    let bytes = read
        .iter()
        .map(|&(output, index, length)| {
            let region = match (output, index.checked_sub(outputs)) {
                (true, Some(ordinal)) => *fresh
                    .get(ordinal)
                    .ok_or("a fresh port of the replay holds no allocation")?,
                (true, None) => replica.regions[inputs + index],
                (false, _) => replica.regions[index],
            };
            let mut bytes = replica.memory.bytes(region, length).to_vec();
            if output && index < outputs && region % 8 == 0 {
                for word in bytes.as_chunks_mut::<8>().0.iter_mut() {
                    let value = u64::from_le_bytes(*word);
                    if let Some(&(start, _, captured)) =
                        ports.iter().find(|&&(start, extent, _)| {
                            value >= start && value < start + extent.max(1)
                        })
                    {
                        word.copy_from_slice(
                            &(captured + (value - start)).to_le_bytes(),
                        );
                    }
                }
            }
            Ok(bytes)
        })
        .collect::<Result<Vec<_>, String>>()?;
    ::wasm_direct_core::tracing::debug!(
        "Polytime replay of callee {callee}: port regions {:x?}, fresh \
         allocations {fresh:x?}",
        ports
            .iter()
            .map(|&(start, extent, captured)| (start, extent, captured))
            .collect::<Vec<_>>()
    );
    let start = base.addr().to_u64();
    let end = start + length.to_u64();
    if let Ok(mut resident) = deployed.resident.lock() {
        resident.release(&|identity| (start..end).contains(&identity));
    }
    // The replica's pages open before its memory unmaps; live calls
    // establish their own memory.
    execution.leave_guest_memory();
    Ok((bytes, seconds))
}

/// The runtime identity of each file-backed constant input of the served
/// stage for `observation`'s call: the host address of the live bytes the
/// replica copies, so a replay keeps the device copy serving uses.
fn live_constants(
    deployed: &Deployed,
    callee: u32,
    observation: &Observation,
) -> Result<Vec<Option<u64>>, String> {
    use crate::compiler::trace::PortKind;
    let Selected { plan, .. } = select_observed(
        deployed,
        callee,
        observation.variant,
        &observation.bucket.words,
    )?
    .ok_or("no served stage holds the captured call")?;
    Ok(plan
        .inputs
        .iter()
        .enumerate()
        .map(|(index, port)| {
            if !port.words.iter().all(|&(word, _)| {
                word.to_usize() < observation.bucket.words.len()
            }) {
                return None;
            }
            let live = observation.guest.to_u64().wrapping_add(
                super::port_address(&observation.bucket.words, port)
                    .to_unsigned(),
            );
            match port.kind {
                PortKind::Constant => Some(live),
                // An input of at least STABLE_BYTES whose live guest bytes
                // still equal the captured ones: serving reads
                // it from its device copy while the guest
                // leaves it unwritten, as the replay then does.
                PortKind::Input => observation
                    .capture
                    .before
                    .get(index)
                    .and_then(Option::as_ref)
                    .filter(|before| {
                        before.len().to_u64() >= STABLE_BYTES
                            && unsafe {
                                core::slice::from_raw_parts(
                                    core::ptr::with_exposed_provenance::<u8>(
                                        live.to_usize(),
                                    ),
                                    before.len(),
                                )
                            } == before.as_slice()
                    })
                    .map(|_| live),
                _ => None,
            }
        })
        .collect())
}

/// Replay one captured call on the device; the seconds of its device call.
fn replay(
    execution: &Arc<Execution>,
    deployed: &Deployed,
    callee: u32,
    observation: &Observation,
) -> Result<f64, String> {
    let Selected { plan, .. } = select_observed(
        deployed,
        callee,
        observation.variant,
        &observation.bucket.words,
    )?
    .ok_or("no served stage holds the captured call")?;
    let sizes = observation
        .plan
        .inputs
        .iter()
        .chain(&observation.plan.outputs)
        .zip(plan.inputs.iter().chain(&plan.outputs))
        .map(|(own, served)| own.bytes.max(served.capacity))
        .collect::<Vec<_>>();
    let fresh_bytes = plan
        .fresh
        .iter()
        .map(|fresh| fresh.capacity.next_multiple_of(fresh.align.max(16)))
        .sum();
    let replica = classes::replica(
        execution.image.data().len().to_u64(),
        observation,
        &sizes,
        None,
        fresh_bytes,
        true,
    )?;
    device_call(
        execution,
        deployed,
        callee,
        replica,
        None,
        observation,
        plan.inputs.len(),
        &[],
    )
    .map(|(_, seconds)| seconds)
}

/// Open the deployment's cards again after a replay stopped their PE queue:
/// the held sessions end first, so the claim of each card passes to the new
/// opening, and the cards come back through the claim's reset with every
/// device stage loaded. The replica's memory and its held outputs end with
/// the stopped call.
fn reopen(execution: &Execution, deployed: &Deployed) -> Result<(), String> {
    let begun = Instant::now();
    let constants = execution
        .observed
        .lock()
        .map(|observed| observed.constants.clone())
        .unwrap_or_default();
    execution.leave_guest_memory();
    execution
        .dirty
        .lock()
        .map_err(|_| "resident output state lock")?
        .clear();
    let mut resident = deployed
        .resident
        .lock()
        .map_err(|_| "resident executor lock")?;
    *resident = Box::new(super::Withdrawn);
    *resident = super::deploy::deploy(&deployed.prepared, &constants)?;
    ::wasm_direct_core::tracing::warn!(
        "Polytime admission: the cards open again after a stopped PE queue \
         in {:.1} s",
        begun.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Verdicts of one served table entry.
#[derive(Default)]
struct Verdicts {
    passed: usize,
    real: usize,
    failed: Vec<String>,
    /// The covering callee whose served calls hold this bucket's captures.
    covered: Option<u32>,
    /// The fastest device call of a passing replay.
    device: Option<f64>,
}

/// Replay every captured call on the device, and remove each bucket or
/// class whose device call errs or declines.
pub(super) fn admit(
    execution: &Arc<Execution>,
    captures: Vec<(u32, Observation)>,
) -> Result<(), String> {
    let started = Instant::now();
    let deployed = execution
        .deployed
        .get()
        .ok_or("admission requires the deployment")?;
    let entry = |callee: u32,
                 variant: usize,
                 words: &[u64]|
     -> Result<Option<(u32, Vec<u64>)>, String> {
        Ok(select_observed(deployed, callee, variant, words)?
            .map(|selected| (callee, selected.key)))
    };
    let mut verdicts = BTreeMap::<(u32, Vec<u64>), Verdicts>::new();
    // A callee's captures replay after the captures of every callee whose
    // calls held them, and a capture taken inside a call of a callee whose
    // every capture runs on the device stays off the card: that callee's
    // stage answers the call it lies in.
    let mut pending = captures
        .iter()
        .map(|&(callee, _)| callee)
        .collect::<BTreeSet<_>>();
    let mut order = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let ready = pending
            .iter()
            .copied()
            .filter(|&callee| {
                captures
                    .iter()
                    .filter(|&&(owner, _)| owner == callee)
                    .flat_map(|(_, observation)| &observation.within)
                    .all(|outer| *outer == callee || !pending.contains(outer))
            })
            .collect::<Vec<_>>();
        let ready = if ready.is_empty() {
            pending.iter().copied().collect()
        } else {
            ready
        };
        for callee in ready {
            pending.remove(&callee);
            order.push(callee);
        }
    }
    let mut whole = BTreeSet::new();
    for current in order {
        let (mut served, mut ran) = (true, 0usize);
        for (callee, observation) in
            captures.iter().filter(|&&(owner, _)| owner == current)
        {
            let Some(key) =
                entry(*callee, observation.variant, &observation.bucket.words)?
            else {
                continue;
            };
            if let Some(outer) = observation
                .within
                .iter()
                .find(|outer| whole.contains(*outer))
            {
                let reason = format!(
                    "it runs inside callee {outer}, whose captured calls all \
                     run on the device"
                );
                ::wasm_direct_core::tracing::info!(
                    "Polytime admission: callee {callee} bucket {:?} stays \
                     off the card: {reason}",
                    observation.key
                );
                verdicts.entry(key).or_default().covered = Some(*outer);
                served = false;
                continue;
            }
            let verdict = if observation.capture.complete {
                let begun = Instant::now();
                replay(execution, deployed, *callee, observation)
                    .and_then(|device| {
                        replay(execution, deployed, *callee, observation)
                            .map(|resident| device.min(resident))
                    })
                    .map(|device| (device, begun.elapsed().as_secs_f64()))
            } else {
                Err(String::from(
                    "warm-up left no complete capture of this bucket",
                ))
            };
            let record = verdicts.entry(key).or_default();
            match verdict {
                Ok((device, seconds)) => {
                    record.passed += 1;
                    record.real += 1;
                    ran += 1;
                    record.device = Some(
                        record.device.map_or(device, |held| held.min(device)),
                    );
                    ::wasm_direct_core::tracing::info!(
                        "Polytime admission: callee {callee} bucket {:?} runs \
                         on the device, device call {device:.4} s, {seconds:.2} \
                         s",
                        observation.key
                    );
                }
                Err(reason) => {
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime admission: callee {callee} bucket {:?} \
                         leaves the device: {reason}",
                        observation.key
                    );
                    // A stopped PE queue holds the card for every later
                    // replay: the cards open again, and the next captured
                    // call meets a running card.
                    if reason.contains(STOPPED_QUEUE)
                        && let Err(error) = reopen(execution, deployed)
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "Polytime admission: the cards stay stopped: \
                             {error}"
                        );
                    }
                    record.failed.push(reason);
                    served = false;
                }
            }
        }
        if served && ran > 0 {
            whole.insert(current);
        }
    }
    let mut table = deployed.plans.write().map_err(|_| "plan lock")?;
    let keys = table.keys().cloned().collect::<Vec<_>>();
    let (mut admitted, mut kept) = (0usize, 0usize);
    let mut standby = BTreeMap::<u32, BTreeSet<u32>>::new();
    let mut waiting = BTreeSet::new();
    for key in keys {
        let record = verdicts.remove(&key).unwrap_or_default();
        // A bucket its covering callee's served calls hold waits out of
        // `served` with its plan.
        if let Some(outer) = record.covered
            && record.failed.is_empty()
            && record.real == 0
        {
            standby.entry(outer).or_default().insert(key.0);
            waiting.insert(key.clone());
            continue;
        }
        let class = table.get(&key).and_then(|(_, plan)| {
            plan.runtime
                .as_ref()
                .map(|runtime| (runtime.low, runtime.high))
        });
        // A stage whose device calls complete serves; its call time goes to
        // the log.
        if let Some(device) = record.device {
            ::wasm_direct_core::tracing::debug!(
                "Polytime callee {} device call {device:.6} s",
                key.0
            );
        }
        if record.failed.is_empty() && record.real > 0 {
            admitted += 1;
            if let Some(class) = class {
                ::wasm_direct_core::tracing::info!(
                    "Polytime callee {} class {class:?} serves after {} \
                     replays ({} captured)",
                    key.0,
                    record.passed,
                    record.real
                );
            }
        } else {
            kept += 1;
            ::wasm_direct_core::tracing::warn!(
                "Polytime callee {} {} keeps its CPU body: {}",
                key.0,
                class.map_or_else(
                    || format!("bucket {:?}", key.1),
                    |class| format!("class {class:?}")
                ),
                record
                    .failed
                    .first()
                    .map_or("no replay holds it", String::as_str)
            );
            table.remove(&key);
        }
    }
    if let Ok(mut served) = deployed.served.write() {
        *served = table
            .keys()
            .filter(|key| !waiting.contains(*key))
            .map(|(callee, _)| *callee)
            .collect();
        execution.hold(&served);
    }
    if let Ok(mut held) = deployed.standby.write() {
        *held = standby;
    }
    ::wasm_direct_core::tracing::warn!(
        "Polytime admission: {admitted} stages admitted, {kept} keep their CPU \
         bodies, in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
