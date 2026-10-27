//! Runtime value words and capacity classes of the candidate callees.
//!
//! A callee whose warm-up calls differ in exactly one value word, or in one
//! word within a family of calls equal in every other value word (the calls
//! of another shape, such as a prefill beside its decode steps, keep exact
//! buckets beside the classes), or whose single traced call passes the value
//! another callee varies in the call traced just before it, reads that word
//! at run time: its device stages take the word from a runtime port, one
//! stage per capacity class ([`capacity_classes`]). Every port bound becomes
//! a law of the word ([`StagePlan::derive_classes`]), fitted on the guest's
//! calls and on calls traced from the widest captured call at other values
//! of the word over a private copy of its memory ([`Replica`]): each of those
//! traces takes the extents of its stood-in nests from the lifted index
//! maps. The admission replays captured calls over the same copies on the
//! device. A copy holds the call's argument words along its paths: argument
//! registers with a private stack, or an argument array, and every structure
//! the call reads fields of.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use wasm_direct_core::primitive::{
    Primitive, ShortPrimitive, SignedPrimitive, U64Primitive, UnsignedPrimitive,
};

use crate::compiler::trace::{
    Entry, ObservedBucket, Path as WordPath, PortKind, Protocol, StagePlan,
    TraceMode, Tracer, bucket_key, capacity_classes, same_path,
};
use polytime_core::json::Value;

use super::{Capture, Deployed, Execution, Variant};
pub(super) use crate::consts::offload::classes::RUNTIME_PORT;
use crate::consts::offload::classes::{
    DENSE_STEPS, EXACT_BUCKETS, GAP, PAGE, STACK_BYTES,
};

/// Anonymous memory of one private call, committed on first touch.
pub(super) struct GuestMemory {
    pub(crate) base: *mut u8,
    pub(crate) length: usize,
}

// The memory belongs to one replica; threads share it read-only.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    pub(crate) fn new(length: usize) -> Result<Self, String> {
        let base = unsafe {
            polytime_core::linux_abi::mmap(
                core::ptr::null_mut(),
                length,
                polytime_core::linux_abi::PROT_READ | polytime_core::linux_abi::PROT_WRITE,
                polytime_core::linux_abi::MAP_PRIVATE | polytime_core::linux_abi::MAP_ANONYMOUS | polytime_core::linux_abi::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == polytime_core::linux_abi::MAP_FAILED {
            return Err(format!(
                "private memory of {length} bytes: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            base: base.cast(),
            length,
        })
    }

    pub(crate) fn bytes(&mut self, offset: u64, length: usize) -> &mut [u8] {
        let offset = offset.to_usize_or_max();
        assert!(offset.saturating_add(length) <= self.length);
        unsafe {
            core::slice::from_raw_parts_mut(self.base.add(offset), length)
        }
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            polytime_core::linux_abi::munmap(self.base.cast(), self.length);
        }
    }
}

/// One observed bucket as the deployment reads it.
#[derive(Clone)]
pub(super) struct Observation {
    pub(crate) key: Vec<u64>,
    /// Ordinal of the bucket's variant among its callee's variants.
    pub(crate) variant: usize,
    pub(crate) bucket: ObservedBucket,
    /// The bucket's own plan: the ports its capture follows.
    pub(crate) plan: StagePlan,
    pub(crate) capture: Capture,
    /// Host address of the guest memory the call ran in.
    pub(crate) guest: usize,
    /// Candidate calls observed before this bucket's first call.
    pub(crate) sequence: u64,
    /// The callees of the candidate calls open around this bucket's first
    /// call.
    pub(crate) within: BTreeSet<u32>,
}

/// The calls of one callee that load one set of value words and dereference
/// one set of address words along one set of paths: one variant.
pub(super) struct CalleeSnapshot {
    pub(crate) callee: u32,
    pub(crate) variant: usize,
    pub(crate) shape: Variant,
    pub(crate) observations: Vec<Observation>,
}

pub(super) fn snapshot(
    execution: &Execution,
) -> Result<Vec<CalleeSnapshot>, String> {
    let observed = execution.observed.lock().map_err(|_| "observation lock")?;
    Ok(observed
        .callees
        .iter()
        .flat_map(|(&callee, observed)| {
            observed
                .variants
                .iter()
                .enumerate()
                .map(move |(variant, shape)| CalleeSnapshot {
                    callee,
                    variant,
                    shape: shape.clone(),
                    observations: observed
                        .buckets
                        .iter()
                        .filter(|(key, _)| {
                            key.first() == Some(&variant.to_u64())
                        })
                        .map(|(key, bucket)| Observation {
                            key: key.clone(),
                            variant,
                            bucket: bucket.bucket.clone(),
                            plan: bucket.plan.clone(),
                            capture: bucket.capture.clone(),
                            guest: bucket.guest,
                            sequence: bucket.sequence,
                            within: bucket.within.clone(),
                        })
                        .collect(),
                })
        })
        .collect())
}

/// Whether word `word` of `other` names the same place as word `word` of
/// `variant` and `other` loads it as a value.
fn shares(variant: &CalleeSnapshot, other: &CalleeSnapshot, word: u32) -> bool {
    other.callee == variant.callee
        && other.shape.values.contains(word)
        && other.shape.paths.get(word.to_usize())
            == variant.shape.paths.get(word.to_usize())
}

/// Value words of one variant whose value differs across the buckets of
/// every variant of its callee that loads the word at the same place: a word
/// whose value switches the callee's path still varies across the paths.
fn varying(callee: &CalleeSnapshot, all: &[CalleeSnapshot]) -> Vec<u32> {
    callee
        .shape
        .values
        .iter()
        .filter(|&word| !callee.shape.address_values.contains(word))
        .filter(|&word| {
            all.iter()
                .filter(|other| shares(callee, other, word))
                .flat_map(|other| other.observations.iter())
                .filter_map(|observation| {
                    observation.bucket.words.get(word.to_usize())
                })
                .collect::<BTreeSet<_>>()
                .len()
                > 1
        })
        .collect()
}

/// Candidates for the value word a variant's stages read at run time: its one
/// varying word; else the one word its own calls vary, where the words that
/// switch paths vary across its callee's variants as well; else each word
/// that varies within a family of its calls equal in every other varying
/// word, the widest family first; or, for a variant traced at one value set,
/// the value words equal to the varying word of the latest earlier traced
/// call of another callee with one varying word, in word order. The caller
/// takes the first candidate whose laws hold.
fn runtime_words(callee: &CalleeSnapshot, all: &[CalleeSnapshot]) -> Vec<u32> {
    let own = varying(callee, all);
    if own.len() == 1 {
        return own;
    }
    if !own.is_empty() {
        let inner = own
            .into_iter()
            .filter(|&word| {
                callee
                    .observations
                    .iter()
                    .filter_map(|observation| {
                        observation.bucket.words.get(word.to_usize())
                    })
                    .collect::<BTreeSet<_>>()
                    .len()
                    > 1
            })
            .collect::<Vec<_>>();
        if inner.len() <= 1 {
            return inner;
        }
        // Several words vary, such as a prefill's row count beside the
        // decode positions: a word that varies within a family of calls
        // equal in every other varying word, the widest family first; the
        // calls of another shape keep exact buckets beside its classes.
        let mut families = inner
            .iter()
            .filter_map(|&word| {
                let mut family = BTreeMap::<Vec<u64>, BTreeSet<u64>>::new();
                for observation in &callee.observations {
                    let words = &observation.bucket.words;
                    let others = inner
                        .iter()
                        .filter(|&&other| other != word)
                        .map(|&other| {
                            words.get(other.to_usize()).copied().unwrap_or(0)
                        })
                        .collect::<Vec<_>>();
                    family.entry(others).or_default().insert(
                        words.get(word.to_usize()).copied().unwrap_or(0),
                    );
                }
                family
                    .values()
                    .map(BTreeSet::len)
                    .max()
                    .filter(|&widest| widest > 1)
                    .map(|widest| (widest, word))
            })
            .collect::<Vec<_>>();
        families
            .sort_by_key(|&(widest, word)| (core::cmp::Reverse(widest), word));
        return families.into_iter().map(|(_, word)| word).collect();
    }
    let Some(observation) = callee
        .observations
        .iter()
        .min_by_key(|observation| observation.sequence)
    else {
        return Vec::new();
    };
    let word = all
        .iter()
        .filter(|other| other.callee != callee.callee)
        .filter_map(|other| match varying(other, all).as_slice() {
            [word] => Some((other, *word)),
            _ => None,
        })
        .flat_map(|(other, word)| {
            other
                .observations
                .iter()
                .map(move |previous| (word, previous))
        })
        .filter(|(_, previous)| previous.sequence < observation.sequence)
        .max_by_key(|(_, previous)| previous.sequence);
    let Some(value) = word.and_then(|(word, previous)| {
        previous.bucket.words.get(word.to_usize()).copied()
    }) else {
        return Vec::new();
    };
    callee
        .shape
        .values
        .iter()
        .filter(|&index| !callee.shape.address_values.contains(index))
        .filter(|&index| {
            observation.bucket.words.get(index.to_usize()) == Some(&value)
        })
        .collect()
}

/// A private copy of one captured call: the image data, each port at its own
/// region with the captured host bytes (file-backed bytes from the live guest
/// memory, zeros past the capture), every structure the call reads fields of
/// at its own region, and the argument words naming the regions: an argument
/// array, or a private stack under the argument registers. A replica for a
/// device replay leaves the regions of file-backed ports untouched: the
/// replay reads those bytes at their live guest addresses.
pub(super) struct Replica {
    pub(crate) memory: GuestMemory,
    pub(crate) protocol: Protocol,
    /// Words protocol: the guest address of the argument array.
    pub(crate) words_at: u64,
    /// Register protocol: the guest stack pointer the call enters with.
    pub(crate) stack: u64,
    /// Every argument word along the plan's paths at the replica's
    /// addresses.
    pub(crate) words: Vec<u64>,
    pub(crate) paths: Vec<WordPath>,
    /// Region of each port, inputs then outputs.
    pub(crate) regions: Vec<u64>,
    /// The region fresh ports take their allocations from: next and end.
    pub(crate) fresh_next: u64,
    pub(crate) fresh_end: u64,
}

impl Replica {
    /// One allocation of a fresh port in the replica's own region.
    pub(crate) fn fresh(
        &mut self,
        bytes: u64,
        align: u64,
    ) -> Result<u64, String> {
        let at = self.fresh_next.next_multiple_of(align.max(16));
        let end = at
            .checked_add(bytes)
            .filter(|&end| end <= self.fresh_end)
            .ok_or("the replica's fresh region holds no more bytes")?;
        self.fresh_next = end;
        Ok(at)
    }

    /// The words the call enters with: the argument registers, or the array
    /// words.
    pub(crate) fn roots(&self) -> Vec<u64> {
        self.paths
            .iter()
            .zip(&self.words)
            .take_while(|(path, _)| !matches!(path, WordPath::Field { .. }))
            .map(|(_, &word)| word)
            .collect()
    }

    /// The host file a call site fills for this call.
    pub(crate) fn file(&self) -> Vec<u64> {
        let mut file = vec![0u64; super::FILE_WORDS];
        match self.protocol {
            Protocol::Words => file[0] = self.words_at,
            Protocol::Registers => {
                for (slot, word) in file.iter_mut().zip(self.roots()) {
                    *slot = word;
                }
            }
        }
        file
    }

    /// The tracer's entry over `roots`.
    pub(crate) fn entry<'a>(&self, roots: &'a [u64]) -> Entry<'a> {
        Entry {
            protocol: self.protocol,
            file: roots,
            words_at: self.words_at,
            stack: self.stack,
        }
    }

    /// The roots and the preset bytes of a call whose word `word` holds
    /// `value`: a register root changes the roots, an array word or a field
    /// its bytes in the copy.
    pub(crate) fn at_value(
        &self,
        word: u32,
        value: u64,
    ) -> (Vec<u64>, Vec<(u64, Vec<u8>)>) {
        let mut roots = self.roots();
        let mut preset = Vec::new();
        if let Some(&path) = self.paths.get(word.to_usize()) {
            let located = crate::compiler::trace::locations(
                core::slice::from_ref(&path),
                &self.words,
                self.words_at,
            );
            match (path, located.first().copied().flatten()) {
                (WordPath::Register(_), _) => {
                    if let Some(root) = roots.get_mut(word.to_usize()) {
                        *root = value
                    }
                }
                (WordPath::Slot(_), Some((at, bytes))) => {
                    if let Some(root) = roots.get_mut(word.to_usize()) {
                        *root = value;
                    }
                    preset.push((
                        at,
                        value.to_le_bytes()[..usize::from(bytes)].to_vec(),
                    ));
                }
                (_, Some((at, bytes))) => preset.push((
                    at,
                    value.to_le_bytes()[..usize::from(bytes)].to_vec(),
                )),
                (_, None) => {}
            }
        }
        (roots, preset)
    }
}

/// Build the replica of `observation` with `sizes` bytes per port region and
/// the runtime word, when given, at its value; `live` leaves the regions of
/// file-backed ports to the live guest bytes.
pub(super) fn replica(
    data_end: u64,
    observation: &Observation,
    sizes: &[u64],
    runtime: Option<(u32, u64)>,
    fresh_bytes: u64,
    live: bool,
) -> Result<Replica, String> {
    let plan = &observation.plan;
    let original = &observation.bucket.words;
    let ports = plan.inputs.iter().chain(&plan.outputs).collect::<Vec<_>>();
    if ports.len() != sizes.len() {
        return Err("replica sizes name another port count".into());
    }
    let mut cursor = (data_end + GAP).next_multiple_of(PAGE);
    let mut regions = Vec::with_capacity(ports.len());
    // Original guest span of each port and the region that holds it.
    let mut spans = Vec::with_capacity(ports.len());
    for (port, &size) in ports.iter().zip(sizes) {
        regions.push(cursor);
        let start = super::port_address(original, port);
        spans.push((start, start + size.max(port.bytes).to_signed(), cursor));
        cursor =
            (cursor + size.max(port.bytes).max(1) + GAP).next_multiple_of(PAGE);
    }
    let mut words = original.clone();
    for (port, &region) in ports.iter().zip(&regions) {
        for &(word, offset) in &port.words {
            words[word.to_usize()] = region + offset;
        }
    }
    // Every structure the call reads fields of: inside a port it moves with
    // the port, in the image data it stays, elsewhere (a caller's frame, the
    // heap) it takes a region of its own.
    let mut extents = BTreeMap::<u32, (i64, i64)>::new();
    for path in &plan.paths {
        if let WordPath::Field {
            parent,
            offset,
            bytes,
        } = *path
        {
            let held = extents
                .entry(parent)
                .or_insert((offset, offset + i64::from(bytes)));
            *held = (held.0.min(offset), held.1.max(offset + i64::from(bytes)));
        }
    }
    let mut moved = BTreeMap::<u64, u64>::new();
    for (&parent, &(low, high)) in &extents {
        let value = original[parent.to_usize()];
        if ports
            .iter()
            .any(|port| port.words.iter().any(|&(word, _)| word == parent))
        {
            continue;
        }
        if let Some(&(start, _, region)) = spans
            .iter()
            .find(|&&(start, end, _)| (start..end).contains(&value.to_signed()))
        {
            words[parent.to_usize()] = (region.to_signed()
                + (value.to_signed() - start))
                .to_unsigned();
            continue;
        }
        if value.saturating_add(high.max(0).to_unsigned()) <= data_end {
            continue;
        }
        let base = *moved.entry(value).or_insert_with(|| {
            let region = cursor;
            cursor = (cursor + (high - low.min(0)).max(1).to_unsigned() + GAP)
                .next_multiple_of(PAGE);
            (region.to_signed() - low.min(0)).to_unsigned()
        });
        words[parent.to_usize()] = base;
    }
    if let Some((word, value)) = runtime {
        words[word.to_usize()] = value;
    }
    let roots = plan
        .paths
        .iter()
        .take_while(|path| !matches!(path, WordPath::Field { .. }))
        .count();
    let (words_at, stack) = match plan.protocol {
        Protocol::Words => {
            let at = cursor;
            cursor = (cursor + roots.to_u64() * 8 + GAP).next_multiple_of(PAGE);
            (at, 0)
        }
        Protocol::Registers => {
            cursor += STACK_BYTES;
            let top = cursor;
            cursor = (cursor + GAP).next_multiple_of(PAGE);
            (0, top)
        }
    };
    // Fresh ports allocate from a region of their own.
    let fresh_next = cursor;
    cursor = (cursor + fresh_bytes + GAP).next_multiple_of(PAGE);
    let fresh_end = cursor - GAP;
    let mut memory = GuestMemory::new(
        usize::try_from(cursor).map_err(|_| "replica width")?,
    )?;
    let guest = core::ptr::with_exposed_provenance::<u8>(observation.guest);
    let data = usize::try_from(data_end).map_err(|_| "image data width")?;
    let image = unsafe { core::slice::from_raw_parts(guest, data) };
    memory.bytes(0, data).copy_from_slice(image);
    for (index, (port, &region)) in plan.inputs.iter().zip(&regions).enumerate()
    {
        let bytes =
            usize::try_from(port.bytes).map_err(|_| "port bytes width")?;
        match (
            port.kind,
            observation
                .capture
                .before
                .get(index)
                .and_then(Option::as_ref),
        ) {
            (PortKind::Constant, _) if live => {}
            (PortKind::Constant, _) => {
                let address =
                    usize::try_from(super::port_address(original, port))
                        .map_err(|_| "constant port address")?;
                let source = unsafe {
                    core::slice::from_raw_parts(guest.add(address), bytes)
                };
                memory.bytes(region, bytes).copy_from_slice(source);
            }
            // Bytes past the capture repeat it, so wider calls read
            // distinct rows of real data.
            (_, Some(held)) => {
                let size = usize::try_from(sizes[index].max(port.bytes))
                    .map_err(|_| "region width")?;
                if !held.is_empty() {
                    for chunk in
                        memory.bytes(region, size).chunks_mut(held.len())
                    {
                        chunk.copy_from_slice(&held[..chunk.len()]);
                    }
                }
            }
            _ => {
                return Err(format!(
                    "input port {index} holds no captured bytes"
                ));
            }
        }
    }
    // Field words in their structures, at the replica's addresses.
    let located =
        crate::compiler::trace::locations(&plan.paths, &words, words_at);
    for ((path, &word), place) in plan.paths.iter().zip(&words).zip(&located) {
        let (WordPath::Field { .. }, Some((at, bytes))) = (path, *place) else {
            continue;
        };
        if at.saturating_add(u64::from(bytes)) > cursor {
            return Err(format!("field at {at:#x} leaves the replica"));
        }
        memory
            .bytes(at, usize::from(bytes))
            .copy_from_slice(&word.to_le_bytes()[..usize::from(bytes)]);
    }
    if plan.protocol == Protocol::Words {
        let encoded = words[..roots]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>();
        memory
            .bytes(words_at, encoded.len())
            .copy_from_slice(&encoded);
    }
    Ok(Replica {
        memory,
        protocol: plan.protocol,
        words_at,
        stack,
        words,
        paths: plan.paths.clone(),
        regions,
        fresh_next,
        fresh_end,
    })
}

/// The call of `observation` traced over `replica` with the runtime word at
/// `value`, as an observed bucket at the replica's addresses.
fn synthetic(
    tracer: &Tracer,
    callee: u32,
    observation: &Observation,
    replica: &Replica,
    word: u32,
    value: u64,
) -> Result<ObservedBucket, String> {
    let mut words = replica.words.clone();
    words[word.to_usize()] = value;
    let (roots, preset) = replica.at_value(word, value);
    // Leaves write their results, so branches on them follow the CPU body.
    let (trace, _) = unsafe {
        tracer.run(
            callee,
            &replica.entry(&roots),
            replica.memory.base,
            replica.memory.length.to_u64(),
            TraceMode { reference: true },
            &[],
            &preset,
        )
    }?;
    if trace.paths != observation.bucket.trace.paths {
        return Err(format!(
            "the call at word {word} = {value} reads other argument words"
        ));
    }
    words.truncate(trace.word_count());
    let files = observation
        .bucket
        .files
        .iter()
        .map(|(&word, file)| {
            let shift = words[word.to_usize()].to_signed()
                - observation.bucket.words[word.to_usize()].to_signed();
            let mut file = file.clone();
            file.guest = (
                (file.guest.0.to_signed() + shift).to_unsigned(),
                (file.guest.1.to_signed() + shift).to_unsigned(),
            );
            (word, file)
        })
        .collect();
    Ok(ObservedBucket {
        words,
        trace,
        files,
    })
}

fn at_bucket(bucket: &ObservedBucket, word: u32) -> u64 {
    bucket.words.get(word.to_usize()).copied().unwrap_or(0)
}

/// Values of the runtime word the fitting traces visit below the widest
/// captured value: every value when the set stays within
/// [`DENSE_STEPS`], else a spread that holds each real value.
fn fitting_values(base: u64, steps: u64, real: &BTreeSet<u64>) -> Vec<u64> {
    if base <= 1 {
        return Vec::new();
    }
    if steps.saturating_mul(base) / 2 <= DENSE_STEPS {
        return (1..base).collect();
    }
    (1..=8)
        .chain([
            16,
            17,
            32,
            33,
            base / 4,
            base / 2,
            base / 2 + 1,
            3 * base / 4,
            base - 2,
            base - 1,
        ])
        .chain(real.iter().copied())
        .filter(|&value| value >= 1 && value < base)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Stages and plans of one deployment.
pub(super) struct Derived {
    pub(crate) stages: Vec<Value>,
    /// Each plan with the ordinal of its variant among its callee's.
    pub(crate) plans: Vec<(usize, Arc<StagePlan>)>,
    /// The variants of each callee by variant ordinal.
    pub(crate) shapes: BTreeMap<u32, Vec<(usize, Variant)>>,
    /// Runtime word of each (callee, variant ordinal) whose stages read one.
    pub(crate) runtime: BTreeMap<(u32, usize), u32>,
}

/// Plans of every callee: runtime-word classes where the word and its laws
/// hold, one stage per exact bucket elsewhere; each callee of `held` keeps
/// its traced calls as exact buckets.
pub(super) fn derive(
    execution: &Execution,
    snapshot: &[CalleeSnapshot],
    held: &BTreeSet<u32>,
) -> Result<Derived, String> {
    let tracer = execution.tracer()?;
    let data_end = execution.image.data().len().to_u64();
    let mut derived = Derived {
        stages: Vec::new(),
        plans: Vec::new(),
        shapes: BTreeMap::new(),
        runtime: BTreeMap::new(),
    };
    // Every plan with its variant and the words of the call its ports follow.
    let mut planned = Vec::<(usize, StagePlan, Vec<u64>)>::new();
    let mut exact = Vec::new();
    // Captured calls of another shape beside a callee's classes: each keeps
    // an exact bucket of its own in the same variant.
    let mut reshaped = Vec::new();
    for callee in snapshot {
        if callee.observations.is_empty() {
            continue;
        }
        let mut classes = Err(String::from("no runtime word"));
        if held.contains(&callee.callee) {
            classes = Err(String::from(
                "its class stages hold rows outside the unit programs",
            ));
        }
        for word in runtime_words(callee, snapshot)
            .into_iter()
            .filter(|_| !held.contains(&callee.callee))
        {
            classes = classes_of(
                tracer,
                data_end,
                callee.callee,
                word,
                &callee.observations,
            )
            .map(|fitted| (word, fitted));
            if classes.is_ok() {
                break;
            }
        }
        match classes {
            Ok((
                word,
                Fitted {
                    plans,
                    words,
                    apart,
                },
            )) => {
                if !apart.is_empty() {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime callee {} keeps {} exact buckets of another \
                         shape beside its classes at values {:?} of word \
                         {word}",
                        callee.callee,
                        apart.len(),
                        apart
                            .iter()
                            .map(|&index| at_bucket(
                                &callee.observations[index].bucket,
                                word
                            ))
                            .collect::<Vec<_>>()
                    );
                    reshaped.push(CalleeSnapshot {
                        callee: callee.callee,
                        variant: callee.variant,
                        shape: callee.shape.clone(),
                        observations: apart
                            .iter()
                            .map(|&index| callee.observations[index].clone())
                            .collect(),
                    });
                }
                ::wasm_direct_core::tracing::info!(
                    "Polytime callee {} reads word {word} at run time: {} \
                     classes {:?}",
                    callee.callee,
                    plans.len(),
                    plans
                        .iter()
                        .filter_map(|plan| plan
                            .runtime
                            .as_ref()
                            .map(|runtime| (runtime.low, runtime.high)))
                        .collect::<Vec<_>>()
                );
                derived
                    .shapes
                    .entry(callee.callee)
                    .or_default()
                    .push((callee.variant, callee.shape.clone()));
                derived
                    .runtime
                    .insert((callee.callee, callee.variant), word);
                planned.extend(
                    plans
                        .into_iter()
                        .map(|plan| (callee.variant, plan, words.clone())),
                );
            }
            Err(reason) if callee.observations.len() > EXACT_BUCKETS => {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime callee {} keeps its CPU body: {} exact buckets \
                     ({reason})",
                    callee.callee,
                    callee.observations.len()
                );
            }
            Err(reason) => {
                ::wasm_direct_core::tracing::info!(
                    "Polytime callee {} keeps exact buckets: {reason}",
                    callee.callee
                );
                exact.push(callee);
            }
        }
    }
    // Device state one callee writes in place and another reads keeps one
    // device extent across the exact buckets: the cache a prefill call writes
    // is the cache a decode call extends.
    let mut first = Vec::new();
    for callee in exact.iter().copied().chain(&reshaped) {
        let observed = callee
            .observations
            .iter()
            .map(|observation| observation.bucket.clone())
            .collect::<Vec<_>>();
        for (plan, bucket) in StagePlan::derive(callee.callee, &observed)?
            .into_iter()
            .zip(observed)
        {
            first.push((plan, bucket.words));
        }
    }
    let held = StagePlan::mutable_extents(
        first.iter().map(|(plan, words)| (plan, words.as_slice())),
    );
    for (callee, listed) in exact
        .into_iter()
        .map(|callee| (callee, false))
        .chain(reshaped.iter().map(|callee| (callee, true)))
    {
        let observed = callee
            .observations
            .iter()
            .map(|observation| observation.bucket.clone())
            .collect::<Vec<_>>();
        let plans = StagePlan::derive_held(callee.callee, &observed, &held)?;
        if !listed {
            derived
                .shapes
                .entry(callee.callee)
                .or_default()
                .push((callee.variant, callee.shape.clone()));
        }
        planned.extend(
            plans
                .into_iter()
                .zip(observed)
                .map(|(plan, bucket)| (callee.variant, plan, bucket.words)),
        );
    }
    for (variant, plan, _) in planned {
        derived.stages.push(plan.stage.clone());
        derived.plans.push((variant, Arc::new(plan)));
    }
    Ok(derived)
}

/// Captured calls whose buffers span other extents than the call traced
/// from the widest capture at their own value of `word`: another shape of
/// the callee at that value, such as a prefill beside its decode steps, and
/// the captured calls that leave the widest capture's path: their other
/// value words differ from its own, such as a prefill's row count.
fn reshaped(
    base: &ObservedBucket,
    real: &[ObservedBucket],
    synthetic: &[ObservedBucket],
    word: u32,
) -> BTreeSet<usize> {
    let extents = |bucket: &ObservedBucket| {
        bucket
            .trace
            .buffers
            .iter()
            .map(|(&address, buffer)| (address, buffer.hi - buffer.lo))
            .collect::<Vec<_>>()
    };
    real.iter()
        .enumerate()
        .filter(|(_, bucket)| {
            let value = at_bucket(bucket, word);
            !same_path(base, bucket, word)
                || synthetic
                    .iter()
                    .filter(|traced| at_bucket(traced, word) == value)
                    .any(|traced| extents(traced) != extents(bucket))
        })
        .map(|(index, _)| index)
        .collect()
}

/// The classes of one callee.
struct Fitted {
    plans: Vec<StagePlan>,
    /// The words of the widest captured call.
    words: Vec<u64>,
    /// The observations of another shape that keep exact buckets beside the
    /// classes ([`reshaped`]).
    apart: Vec<usize>,
}

/// The classes of one callee over runtime word `word`.
fn classes_of(
    tracer: &Tracer,
    data_end: u64,
    callee: u32,
    word: u32,
    observations: &[Observation],
) -> Result<Fitted, String> {
    let at = |observation: &Observation| {
        observation
            .bucket
            .words
            .get(word.to_usize())
            .copied()
            .unwrap_or(0)
    };
    let base = observations
        .iter()
        .filter(|observation| observation.capture.complete)
        .max_by_key(|observation| at(observation))
        .ok_or("no complete capture")?;
    let widest = at(base);
    let real = observations.iter().map(at).collect::<BTreeSet<_>>();
    let values = fitting_values(widest, base.bucket.trace.steps, &real);
    let started = Instant::now();
    let sizes = base
        .plan
        .inputs
        .iter()
        .chain(&base.plan.outputs)
        .map(|port| port.bytes)
        .collect::<Vec<_>>();
    let copy = replica(data_end, base, &sizes, None, 0, false)?;
    let workers = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .clamp(1, 32);
    let next = core::sync::atomic::AtomicUsize::new(0);
    let traced = std::sync::Mutex::new(Vec::new());
    let failed = std::sync::Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..workers.min(values.len()) {
            scope.spawn(|| {
                loop {
                    let index = next
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    let Some(&value) = values.get(index) else {
                        break;
                    };
                    match synthetic(tracer, callee, base, &copy, word, value) {
                        Ok(bucket) => {
                            if let Ok(mut traced) = traced.lock() {
                                traced.push(bucket);
                            }
                        }
                        Err(reason) => {
                            if let Ok(mut failed) = failed.lock() {
                                failed.insert(value, reason);
                            }
                        }
                    }
                }
            });
        }
    });
    drop(copy);
    let synthetic = traced.into_inner().map_err(|_| "synthetic trace lock")?;
    let failed = failed.into_inner().map_err(|_| "synthetic trace lock")?;
    let buckets = observations
        .iter()
        .map(|observation| observation.bucket.clone())
        .collect::<Vec<_>>();
    // The variant's path holds at the values whose calls load its word set
    // with its other values; one such value leaves no law of the word.
    let mask = base.bucket.trace.values();
    let others = mask.without(word);
    let fixed = bucket_key(&base.bucket.words, &others);
    let supported = buckets
        .iter()
        .chain(&synthetic)
        .filter(|bucket| same_path(&base.bucket, bucket, word))
        .map(|bucket| at_bucket(bucket, word))
        .collect::<BTreeSet<_>>();
    if supported.len() < 2 {
        let other = synthetic
            .iter()
            .filter(|bucket| !same_path(&base.bucket, bucket, word))
            .map(|bucket| at_bucket(bucket, word))
            .collect::<BTreeSet<_>>();
        let first = failed
            .iter()
            .next()
            .map_or_else(String::new, |(value, reason)| {
                format!(" (at {value}: {reason})")
            });
        let path = synthetic
            .iter()
            .find(|bucket| !same_path(&base.bucket, bucket, word))
            .map_or_else(String::new, |bucket| {
                format!(
                    " (at {}: value words {:?} keyed {:?} against {:?} keyed \
             {:?})",
                    at_bucket(bucket, word),
                    bucket.trace.values().iter().collect::<Vec<_>>(),
                    bucket_key(&bucket.words, &others),
                    mask.iter().collect::<Vec<_>>(),
                    fixed
                )
            });
        return Err(format!(
            "word {word} takes one value on this path ({supported:?}); of {} \
             traced values, {} fail{first} and {} take another path \
             {other:?}{path}",
            values.len(),
            failed.len(),
            other.len()
        ));
    }
    let widest_class = real.iter().copied().max().unwrap_or(1);
    let classes = capacity_classes(widest_class);
    let traced_values = synthetic
        .iter()
        .map(|bucket| at_bucket(bucket, word))
        .collect::<BTreeSet<_>>();
    let untraced = values
        .iter()
        .copied()
        .filter(|value| !traced_values.contains(value))
        .collect::<BTreeSet<_>>();
    let (plans, apart) = match StagePlan::derive_classes(
        callee, word, &buckets, &synthetic, &untraced, &classes,
    ) {
        Ok(plans) => (plans, Vec::new()),
        Err(reason) => {
            let apart = reshaped(&base.bucket, &buckets, &synthetic, word);
            let kept = buckets
                .iter()
                .enumerate()
                .filter(|(index, _)| !apart.contains(index))
                .map(|(_, bucket)| bucket.clone())
                .collect::<Vec<_>>();
            if apart.is_empty() || kept.is_empty() {
                return Err(format!(
                    "{reason} ({} of {} values traced{})",
                    synthetic.len(),
                    values.len(),
                    failed
                        .iter()
                        .next()
                        .map_or_else(String::new, |(value, failure)| format!(
                            ", at {value}: {failure}"
                        ))
                ));
            }
            let plans = StagePlan::derive_classes(
                callee, word, &kept, &synthetic, &untraced, &classes,
            )
            .map_err(|beside| {
                format!(
                    "{reason}; beside {} calls of another shape: {beside}",
                    apart.len()
                )
            })?;
            (plans, apart.into_iter().collect())
        }
    };
    ::wasm_direct_core::tracing::info!(
        "Polytime callee {callee} word {word}: laws from {} calls and {} of {} \
         traced values below {widest} in {:.1} s",
        buckets.len(),
        synthetic.len(),
        values.len(),
        started.elapsed().as_secs_f64()
    );
    if let Some(runtime) = plans.first().and_then(|plan| plan.runtime.as_ref())
    {
        let first = &plans[0];
        for (port, law) in
            first.inputs.iter().chain(&first.outputs).zip(&runtime.laws)
        {
            ::wasm_direct_core::tracing::info!(
                "Polytime callee {callee} port w{} {:?}: bytes {}{}",
                port.words[0].0,
                port.kind,
                law.bytes.law.describe(),
                law.written.as_ref().map_or_else(
                    String::new,
                    |(lo, hi)| format!(
                        ", written [{}{}, {}{})",
                        lo.law.describe(),
                        if lo.data { " (data)" } else { "" },
                        hi.law.describe(),
                        if hi.data { " (data)" } else { "" }
                    )
                )
            );
        }
    }
    Ok(Fitted {
        plans,
        words: base.bucket.words.clone(),
        apart,
    })
}

/// Table key of one plan of variant `variant`: the variant, its bucket key,
/// and for a class plan the class's high value after the immediates.
pub(super) fn entry_key(variant: usize, plan: &StagePlan) -> Vec<u64> {
    let mut key = vec![variant.to_u64()];
    key.extend_from_slice(&plan.key);
    if let Some(runtime) = &plan.runtime {
        key.push(runtime.high);
    }
    key
}

/// The stage that serves one call, the words of the call along its
/// variant's paths, and the stage's table key.
pub(super) struct Selected {
    pub(crate) stage: usize,
    pub(crate) plan: Arc<StagePlan>,
    pub(crate) words: Vec<u64>,
    pub(crate) key: Vec<u64>,
}

impl Deployed {
    /// The stage that serves one call: the first variant of its callee, in
    /// trace order, whose exact bucket or runtime-word class holds the
    /// call's values. `words_of` answers the call's words along a variant's
    /// paths, or `None` where the call has none there.
    pub(super) fn select(
        &self,
        callee: u32,
        words_of: &mut dyn FnMut(usize, &Variant) -> Option<Vec<u64>>,
    ) -> Result<Option<Selected>, String> {
        let plans = self.plans.read().map_err(|_| "plan lock")?;
        for (variant, shape) in self.shapes.get(&callee).into_iter().flatten() {
            let Some(words) = words_of(*variant, shape) else {
                continue;
            };
            let Some(&word) = self.runtime.get(&(callee, *variant)) else {
                let entry = (callee, shape.key(*variant, &words));
                if let Some((stage, plan)) = plans.get(&entry) {
                    return Ok(Some(Selected {
                        stage: *stage,
                        plan: plan.clone(),
                        words,
                        key: entry.1,
                    }));
                }
                continue;
            };
            let Some(&value) = words.get(word.to_usize()) else {
                continue;
            };
            // A call of another shape beside the classes keeps its exact
            // bucket.
            let entry = (callee, shape.key(*variant, &words));
            if let Some((stage, plan)) =
                plans.get(&entry).filter(|(_, plan)| plan.runtime.is_none())
            {
                return Ok(Some(Selected {
                    stage: *stage,
                    plan: plan.clone(),
                    words,
                    key: entry.1,
                }));
            }
            let prefix = super::variant_key(
                *variant,
                &words,
                &shape.values.without(word),
            );
            let mut start = prefix.clone();
            start.push(value);
            let found = plans
                .range((callee, start)..)
                .take_while(|((owner, key), _)| {
                    *owner == callee && key.starts_with(&prefix)
                })
                .find(|((_, key), (_, plan))| {
                    key.len() == prefix.len() + 1
                        && plan.runtime.as_ref().is_some_and(|runtime| {
                            runtime.low <= value && value <= runtime.high
                        })
                })
                .map(|((_, key), (stage, plan))| {
                    (key.clone(), *stage, plan.clone())
                });
            if let Some((key, stage, plan)) = found {
                return Ok(Some(Selected {
                    stage,
                    plan,
                    words,
                    key,
                }));
            }
        }
        Ok(None)
    }
}

/// Identity of a stage's runtime port in the resident runtime.
pub(super) fn runtime_identity(stage: usize) -> u64 {
    RUNTIME_PORT | stage.to_u64()
}
