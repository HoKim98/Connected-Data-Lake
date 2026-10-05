//! Deployment of the NPU-hinted callees of one PolyASM image, derived from
//! the callee code and from what the guest does during warm-up.
//!
//! - [`Tracer::trace`] steps one warm-up call of a hinted callee on the
//!   PolyASM interpreter over the live guest memory. Every argument word whose
//!   value names guest memory enters the step as an address on a lane of its
//!   own (`(word + 1) << 40` plus the original value), so each access the
//!   callee makes names the word it is based on. A word the callee addresses
//!   through is an address base; every other word it loads is a value word
//!   (an extent or a scalar), compiled into the EDF of its bucket. Writes land
//!   in a private overlay, so the guest's own CPU body then runs on unchanged
//!   memory. Contractions the compiler lowers to the tensor unit stand in for
//!   their loops by the ranges their arguments name. An attention leaf
//!   entered with cache prefix 0, or with one batch row whose current rows
//!   follow its cache prefix, marks its stage `dense_attention`: the
//!   attention body there carries its tensor-unit path.
//! - [`FileRegion`] maps guest bytes the guest read from a file through a host
//!   call to that file. A safetensors header in the file names the tensor and
//!   element type each address word reaches.
//! - [`StagePlan::derive`] turns the traced calls of one callee into one EDF
//!   stage per bucket: one port per buffer, sized by the callee's widest
//!   bucket, the value words as compiled immediates, and the contraction
//!   widths the calls pass to tensor-unit leaves.

use std::{collections::{BTreeMap, BTreeSet}, path::PathBuf};

use polyasm_format::executable::Opcode;
use polytime::RuntimeImage;
use polytime_backend_interpret::{Calling, Capabilities, Environment, Guard, Prepared, Ranged,
    Reach, VectorFile, Vectors};
use polytime_machine_npu::model_binary::JsonValue;
use serde_json::{Value, json};
use wasm_direct_core::error::{Error, ErrorKind};

use crate::{matrix_idiom::MatrixVectorMatch, native_codegen::MatmulCallable,
    native_matrix::MatrixOutput, source::{MarkedCallsite, SourcePlan}};

/// Address lane width: word `i` of a traced call addresses `(i + 1) << 40`.
const LANE_SHIFT: u32 = 40;
const LANE: u64 = 1 << LANE_SHIFT;
/// Private stack window of a traced call, below the first lane.
const STACK_TOP: u64 = 1 << 39;
const STACK_BYTES: u64 = 64 << 20;
/// Argument words a trace serves from its private copy of the array.
pub const MAX_WORDS: usize = 48;
const PAGE: u64 = 4096;
const TRACE_STEPS: u64 = 4_000_000_000;
/// Values one MXFP4 block carries, and the FP32 table of 256 exponents × 16
/// codes a projection leaf reads.
const MXFP4_BLOCK: u64 = 32;
const MXFP4_TABLE_BYTES: u64 = 256 * 16 * 4;

/// True when some direct call of the image carries an NPU placement hint.
pub fn carries_npu_hint(polyasm_bytes: &[u8]) -> Result<bool, String> {
    Ok(carries_hint(&crate::decode_image(polyasm_bytes)?, polyasm_format::ir::Architecture::Npu))
}

/// True when some direct call of the image carries a placement hint naming
/// `architecture`.
pub fn carries_hint(image: &RuntimeImage, architecture: polyasm_format::ir::Architecture) -> bool {
    let program = image.program();
    for record in program.records() {
        let Some(function) = program.function_by_record(record) else { continue };
        for index in 0..function.count {
            let Some(step) = function.first.checked_add(index).and_then(|at| program.at(at)) else { continue };
            if step.requested.architecture() == Some(architecture)
                && matches!(step.opcode, Opcode::Call | Opcode::Call1 | Opcode::Call2
                    | Opcode::Call3 | Opcode::Call4) {
                return true;
            }
        }
    }
    false
}

/// How a hinted callee reaches the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalleeClass {
    /// The closure passes the static portability scan: one EDF stage per
    /// traced bucket, one port per address word.
    Port,
    /// The closure runs over the whole guest linear block at the CPU's
    /// addresses ([`SourcePlan::linear_admission`], `crate::linear`).
    Linear,
}

/// One hinted callee whose closure passes the static portability scan or
/// the linear class.
#[derive(Clone, Debug)]
pub struct HintedCallee {
    pub record: u32,
    pub entry: String,
    pub sites: Vec<MarkedCallsite>,
    pub class: CalleeClass,
}

/// Hinted callees of an image whose closures pass [`SourcePlan::admissions`]
/// (port class) or [`SourcePlan::linear_admission`] (linear class), and the
/// refusal of every other hinted callee.
pub fn hinted_callees(image: &RuntimeImage, source: &SourcePlan)
    -> Result<(Vec<HintedCallee>, Vec<(u32, String)>), String>
{
    let mut admitted = Vec::new();
    let mut refused = Vec::new();
    for admission in source.admissions(image)? {
        let record = admission.root_record;
        // The port class reads a callee's argument words through its one
        // parameter; a callee with its arguments in registers runs over the
        // guest block the CPU sees.
        let words_parameter = image.program().function_by_record(record)
            .is_some_and(|function| function.params.len() == 1);
        let class = match admission.issues.first() {
            None if words_parameter => CalleeClass::Port,
            None => match SourcePlan::linear_admission(image, &admission) {
                Ok(()) => CalleeClass::Linear,
                Err(linear) => {
                    refused.push((record, format!("register arguments; linear class: {linear}")));
                    continue;
                }
            },
            Some(issue) => match SourcePlan::linear_admission(image, &admission) {
                Ok(()) => CalleeClass::Linear,
                Err(linear) => {
                    refused.push((record, format!("{} at {}:{} ({:?}); linear class: {linear}", issue.reason,
                        issue.record, issue.pc, issue.opcode)));
                    continue;
                }
            },
        };
        admitted.push(HintedCallee { record,
            entry: image.record_name(record).unwrap_or("").to_owned(),
            sites: source.hint_calls().filter(|call| call.callee_record == record).copied().collect(),
            class });
    }
    Ok((admitted, refused))
}

/// What one traced call did to the bytes one address word names. Offsets
/// are bytes relative to the word's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTrace {
    pub lo: i64,
    pub hi: i64,
    /// Bytes the call read before writing them: host contents it needs.
    pub host: Option<(i64, i64)>,
    pub written: Option<(i64, i64)>,
    /// Every byte of `written` was written.
    pub dense: bool,
    /// The call read bytes it had written earlier in the same call.
    pub reread: bool,
    /// Bytes written through this word by accesses of 1, 2, 4 and 8 bytes;
    /// runs count as single bytes.
    pub writes: [u64; 4],
}

impl BufferTrace {
    fn new() -> Self {
        Self { lo: i64::MAX, hi: i64::MIN, host: None, written: None, dense: false, reread: false,
            writes: [0; 4] }
    }
}

/// One traced call of a hinted callee.
#[derive(Clone, Debug)]
pub struct CallTrace {
    /// Argument words the callee loads.
    pub loaded: u64,
    /// Address words: every word whose lane the call accessed.
    pub buffers: BTreeMap<u32, BufferTrace>,
    /// Contraction widths the call passes to tensor-unit leaves.
    pub widths: BTreeSet<u64>,
    pub steps: u64,
    /// Loaded words holding a guest address the call never dereferences,
    /// whose value leaves the call's steps and written bytes unchanged
    /// ([`Tracer::inert_words`]): the call passes them on unread.
    pub inert: u64,
    /// The call enters an attention leaf with cache prefix 0, which the
    /// attention body runs on the tensor unit (stage key `dense_attention`).
    pub dense_attention: bool,
}

impl CallTrace {
    pub fn word_count(&self) -> usize { 64 - self.loaded.leading_zeros() as usize }

    /// Bits of the address words.
    pub fn addresses(&self) -> u64 {
        self.buffers.keys().fold(0, |bits, &word| bits | 1 << word)
    }

    /// Loaded words the callee uses as values: the bucket key.
    pub fn values(&self) -> u64 { self.loaded & !self.addresses() & !self.inert }
}

/// Values of the bucket-key words of one call, in word order.
pub fn bucket_key(words: &[u64], values: u64) -> Vec<u64> {
    words.iter().enumerate().filter(|(index, _)| values >> index & 1 == 1)
        .map(|(_, &word)| word).collect()
}

struct Budget;

impl Guard for Budget {
    fn name(&self) -> polyasm_format::plugin::Role { polyasm_format::plugin::Role::Fuel }
    fn admits_steps(&self, taken: u64) -> bool { taken < TRACE_STEPS }
}

/// The PolyASM interpreter over one image, with the image's tensor-unit
/// contraction leaves and MXFP4 projection leaves.
pub struct Tracer {
    prepared: Prepared,
    leaves: BTreeMap<u32, MatmulCallable>,
    vectors: BTreeMap<u32, MatrixVectorMatch>,
    /// Attention leaves of the image, selected by structure.
    attention: BTreeSet<u32>,
    /// MXFP4 projection records (`y[r] = Σ_c table[e]·x[c]` over packed
    /// codes), selected by [`crate::native_mxfp4::find_projects`].
    projects: BTreeSet<u32>,
    data_end: u64,
}

// The prepared bodies are immutable after construction.
unsafe impl Send for Tracer {}
unsafe impl Sync for Tracer {}

impl Tracer {
    /// The tracer of `image`, whose encoded bytes `polyasm` select its
    /// leaves by their cases.
    pub fn new(image: &RuntimeImage, polyasm: &[u8]) -> Result<Self, String> {
        let prepared = polytime_backend_interpret::InterpretBackend::default()
            .prepare(image.program()).map_err(|error| format!("PolyASM interpreter: {error:?}"))?;
        let leaves = crate::native_matmul::find_leaves(image).into_iter()
            .map(|leaf| (leaf.record, leaf)).collect();
        let vectors = crate::matrix_idiom::find_matrix_vectors(image).into_iter()
            .map(|leaf| (leaf.record, leaf)).collect();
        let attention = image.program().records().filter(|&record|
            crate::native_codegen::composite(image, record) == Some(crate::native_codegen::Composite::Attention))
            .collect();
        let records = image.program().records().collect::<Vec<_>>();
        let projects: BTreeSet<u32> = crate::native_mxfp4::find_projects(image, polyasm, &records).into_iter().collect();
        let mut leaves: BTreeMap<u32, MatmulCallable> = leaves;
        // The expert-mixture family's BF16-output contraction (the
        // vocabulary projection) stands in for its loops beside the
        // dataflow-selected leaves.
        if !projects.is_empty() {
            for record in crate::native_gpt_rows::find_matmul_bf16(image, polyasm) {
                leaves.entry(record).or_insert(MatmulCallable { record, output: MatrixOutput::Bf16,
                    arguments: crate::native_matmul::MatmulArguments { input: 0, weights: 1, output: 2, rows: 3,
                        outputs: 4, columns: 5, input_stride: None, weight_stride: None } });
            }
        }
        Ok(Self { prepared, leaves, vectors, attention, projects, data_end: image.data().len() as u64 })
    }

    /// Whether the image holds an MXFP4 projection record: its stages take
    /// the expert-mixture family of device lowerings.
    pub fn carries_mxfp4(&self) -> bool { !self.projects.is_empty() }

    /// Step `record` over the guest memory `[guest, guest + guest_bytes)` with
    /// the argument array at guest address `words_at` holding `words`.
    ///
    /// # Safety
    /// The guest memory stays mapped and unwritten for the duration.
    pub unsafe fn trace(&self, record: u32, words_at: u64, words: &[u64], guest: *const u8,
        guest_bytes: u64) -> Result<CallTrace, String>
    {
        unsafe { self.run(record, words_at, words, guest, guest_bytes, TraceMode::default(), &[]) }
            .map(|(trace, _)| trace)
    }

    /// Step one call as [`Self::trace`] does under `mode`, and answer the
    /// bytes of each guest range `(offset, length)` of `results` as the call
    /// left them.
    ///
    /// # Safety
    /// As [`Self::trace`].
    pub unsafe fn run(&self, record: u32, words_at: u64, words: &[u64], guest: *const u8,
        guest_bytes: u64, mode: TraceMode, results: &[(u64, u64)]) -> Result<(CallTrace, Vec<Vec<u8>>), String>
    {
        let count = words.len().min(MAX_WORDS);
        let lanes = words[..count].iter().enumerate().map(|(index, &value)|
            (value >= self.data_end && value < guest_bytes
                && mode.lanes.is_none_or(|mask| mask >> index & 1 == 1)).then_some(value)).collect::<Vec<_>>();
        let served = words[..count].iter().zip(&lanes).enumerate().flat_map(|(index, (&value, lane))|
            match lane { Some(_) => ((index as u64 + 1) << LANE_SHIFT).wrapping_add(value),
                None => value }.to_le_bytes()).collect::<Vec<_>>();
        let mut capabilities = Capabilities::NATIVE;
        capabilities.windows.linear_bytes = u64::MAX >> 1;
        capabilities.windows.stack_base = STACK_TOP - STACK_BYTES;
        capabilities.windows.stack_bytes = STACK_BYTES;
        capabilities.windows.read_only_bytes = 0;
        let mut memory = TraceMemory {
            guest, guest_bytes, data_end: self.data_end, words_at, served, lanes,
            stack: vec![0; STACK_BYTES as usize], pages: BTreeMap::new(), pending: None,
            scratch: Vec::new(), registers: [0; 64], floats: [0; 64], vectors: vec![0; 16 * 64],
            capabilities, buffers: BTreeMap::new(), loaded: 0, leaves: &self.leaves, matrix_vectors: &self.vectors,
            attention: &self.attention, projects: &self.projects, dense_attention: false,
            widths: BTreeSet::new(), failure: None, reference: mode.reference,
        };
        memory.registers[0] = words_at;
        let ran = self.prepared.perform_under(Reach::Entered(record), &mut memory, &Budget);
        memory.commit();
        if let Some(failure) = memory.failure.take() { return Err(failure); }
        let ran = ran.map_err(|error| format!("traced call of record {record}: {error:?}"))?;
        let dense = memory.buffers.iter().filter_map(|(&word, buffer)| {
            let (lo, hi) = buffer.written?;
            let base = memory.lanes[word as usize].unwrap_or(0) as i64;
            Some((word, memory.written_bytes(base + lo, base + hi) == (hi - lo) as u64))
        }).collect::<Vec<_>>();
        for (word, dense) in dense {
            if let Some(buffer) = memory.buffers.get_mut(&word) { buffer.dense = dense; }
        }
        let mut left = Vec::with_capacity(results.len());
        for &(offset, length) in results {
            let length = usize::try_from(length).map_err(|_| "result range exceeds host width")?;
            if offset.checked_add(length as u64).is_none_or(|end| end > guest_bytes) {
                return Err(format!("result range {offset:#x}+{length} leaves guest memory"));
            }
            left.push(memory.heap(offset, length).to_vec());
        }
        Ok((CallTrace { loaded: memory.loaded, buffers: memory.buffers, widths: memory.widths,
            steps: ran.steps, inert: 0, dense_attention: memory.dense_attention }, left))
    }

    /// Loaded words of `trace` whose value names guest memory, whose lane
    /// the call never dereferenced, and whose value moved by 64 bytes leaves
    /// the call's loaded words, address words, steps and every written byte
    /// unchanged under the reference arithmetic. A float or integer that
    /// happens to fall in guest memory changes the written bytes and stays a
    /// value word.
    ///
    /// # Safety
    /// As [`Self::trace`].
    pub unsafe fn inert_words(&self, record: u32, words_at: u64, words: &[u64], guest: *const u8,
        guest_bytes: u64, trace: &CallTrace) -> Result<u64, String>
    {
        let count = words.len().min(MAX_WORDS);
        let candidates = (0..count).filter(|&index| trace.loaded >> index & 1 == 1
            && trace.addresses() >> index & 1 == 0
            && words[index] >= self.data_end && words[index].saturating_add(64) < guest_bytes)
            .fold(0u64, |bits, index| bits | 1 << index);
        if candidates == 0 { return Ok(0); }
        let ranges = trace.buffers.iter().filter_map(|(&word, buffer)| {
            let (lo, hi) = buffer.written?;
            let start = (words[word as usize] as i64).checked_add(lo)?;
            (start >= 0 && hi > lo).then_some((start as u64, (hi - lo) as u64))
        }).collect::<Vec<_>>();
        let mode = TraceMode { lanes: None, reference: true };
        let (held, bytes) = unsafe { self.run(record, words_at, words, guest, guest_bytes, mode, &ranges) }?;
        let mut inert = 0u64;
        for index in (0..count).filter(|&index| candidates >> index & 1 == 1) {
            let mut moved = words.to_vec();
            moved[index] += 64;
            let Ok((other, other_bytes)) = (unsafe { self.run(record, words_at, &moved, guest, guest_bytes,
                mode, &ranges) }) else { continue };
            if other.loaded == held.loaded && other.addresses() == held.addresses() && other.steps == held.steps
                && other_bytes == bytes {
                inert |= 1 << index;
            }
        }
        Ok(inert)
    }
}

/// How [`Tracer::run`] steps one call.
#[derive(Clone, Copy, Debug, Default)]
pub struct TraceMode {
    /// Argument words served on address lanes; `None` serves every word whose
    /// value names guest memory above the image data.
    pub lanes: Option<u64>,
    /// Contraction leaves write their results, `Y = X·Wᵀ` and `y = W·x + b`
    /// with BF16 operands and the source's sequential FP32 sums, so the call
    /// leaves the bytes its CPU body leaves.
    pub reference: bool,
}

struct ShadowPage {
    bytes: Box<[u8; PAGE as usize]>,
    written: Box<[u64; (PAGE / 64) as usize]>,
}

struct TraceMemory<'a> {
    guest: *const u8,
    guest_bytes: u64,
    data_end: u64,
    words_at: u64,
    served: Vec<u8>,
    lanes: Vec<Option<u64>>,
    stack: Vec<u8>,
    pages: BTreeMap<u64, ShadowPage>,
    /// A write the interpreter fills in after `write_at` answers: guest
    /// address, length; committed at the next entry into this memory.
    pending: Option<(u64, usize)>,
    scratch: Vec<u8>,
    registers: [u64; 64],
    floats: [u64; 64],
    vectors: Vec<u8>,
    capabilities: Capabilities,
    buffers: BTreeMap<u32, BufferTrace>,
    loaded: u64,
    leaves: &'a BTreeMap<u32, MatmulCallable>,
    matrix_vectors: &'a BTreeMap<u32, MatrixVectorMatch>,
    attention: &'a BTreeSet<u32>,
    projects: &'a BTreeSet<u32>,
    /// An attention leaf entered without a cache prefix.
    dense_attention: bool,
    widths: BTreeSet<u64>,
    failure: Option<String>,
    /// Contraction leaves write their results ([`TraceMode::reference`]).
    reference: bool,
}

enum Place { Lane(u32, u64), Stack(usize), Words(usize), Data(u64) }

impl TraceMemory<'_> {
    fn fail(&mut self, reason: String) {
        if self.failure.is_none() { self.failure = Some(reason); }
    }

    fn place(&mut self, at: u64, len: usize) -> Option<Place> {
        let end = at.checked_add(len as u64)?;
        if at >= LANE {
            let word = (at >> LANE_SHIFT) - 1;
            let real = at & (LANE - 1);
            if (end - 1) >> LANE_SHIFT != at >> LANE_SHIFT || real + len as u64 > self.guest_bytes {
                self.fail(format!("access {at:#x}+{len} leaves the lane of word {word}"));
                return None;
            }
            match self.lanes.get(word as usize).copied().flatten() {
                Some(_) => return Some(Place::Lane(word as u32, real)),
                None => { self.fail(format!("access {at:#x} names no address word")); return None; }
            }
        }
        if at >= STACK_TOP - STACK_BYTES && end <= STACK_TOP {
            return Some(Place::Stack((at - (STACK_TOP - STACK_BYTES)) as usize));
        }
        let words_end = self.words_at + self.served.len() as u64;
        if at >= self.words_at && end <= words_end {
            return Some(Place::Words((at - self.words_at) as usize));
        }
        if end <= self.data_end { return Some(Place::Data(at)); }
        self.fail(format!("access {at:#x}+{len} is based on no argument word"));
        None
    }

    fn commit(&mut self) {
        let Some((real, len)) = self.pending.take() else { return };
        let mut done = 0usize;
        while done < len {
            let at = real + done as u64;
            let page = at / PAGE;
            let offset = (at % PAGE) as usize;
            let amount = (PAGE as usize - offset).min(len - done);
            let source = core::mem::take(&mut self.scratch);
            let shadow = self.page(page);
            shadow.bytes[offset..offset + amount].copy_from_slice(&source[done..done + amount]);
            set_bits(&mut shadow.written[..], offset, amount);
            self.scratch = source;
            done += amount;
        }
    }

    fn page(&mut self, page: u64) -> &mut ShadowPage {
        let guest = self.guest;
        self.pages.entry(page).or_insert_with(|| {
            let mut bytes = Box::new([0u8; PAGE as usize]);
            // SAFETY: the page lies inside the live guest memory.
            unsafe { core::ptr::copy_nonoverlapping(guest.add((page * PAGE) as usize),
                bytes.as_mut_ptr(), PAGE as usize); }
            ShadowPage { bytes, written: Box::new([0; (PAGE / 64) as usize]) }
        })
    }

    /// Pages of `[real, real + len)` with the in-page offset and length of
    /// each piece.
    fn pieces(real: u64, len: usize) -> impl Iterator<Item = (u64, usize, usize)> {
        let end = real + len as u64;
        let mut at = real;
        core::iter::from_fn(move || {
            if at >= end { return None; }
            let offset = (at % PAGE) as usize;
            let amount = ((PAGE - at % PAGE).min(end - at)) as usize;
            let piece = (at / PAGE, offset, amount);
            at += amount as u64;
            Some(piece)
        })
    }

    fn written_bytes(&self, lo: i64, hi: i64) -> u64 {
        let (lo, hi) = (lo.max(0) as u64, hi.max(0) as u64);
        if hi <= lo { return 0; }
        Self::pieces(lo, (hi - lo) as usize).map(|(page, offset, amount)| self.pages.get(&page)
            .map_or(0, |page| count_bits(&page.written[..], offset, amount))).sum()
    }

    /// Whether every byte of `[real, real + len)` was written in this call.
    fn all_written(&self, real: u64, len: usize) -> bool {
        Self::pieces(real, len).all(|(page, offset, amount)| self.pages.get(&page)
            .is_some_and(|page| count_bits(&page.written[..], offset, amount) == amount as u64))
    }

    fn any_written(&self, real: u64, len: usize) -> bool {
        Self::pieces(real, len).any(|(page, offset, amount)| self.pages.get(&page)
            .is_some_and(|page| count_bits(&page.written[..], offset, amount) > 0))
    }

    /// Mark `[real, real + len)` written in this call.
    fn mark(&mut self, real: u64, len: usize) {
        for (page, offset, amount) in Self::pieces(real, len) {
            set_bits(&mut self.page(page).written[..], offset, amount);
        }
    }

    fn touch(&mut self, word: u32, real: u64, len: usize, write: bool) {
        let base = self.lanes[word as usize].unwrap_or(0) as i64;
        let lo = real as i64 - base;
        let hi = lo + len as i64;
        let host = !write && !self.all_written(real, len);
        let reread = !write && self.any_written(real, len);
        let buffer = self.buffers.entry(word).or_insert_with(BufferTrace::new);
        buffer.lo = buffer.lo.min(lo);
        buffer.hi = buffer.hi.max(hi);
        let widen = |range: Option<(i64, i64)>| Some(range.map_or((lo, hi), |(a, b)| (a.min(lo), b.max(hi))));
        if host { buffer.host = widen(buffer.host); }
        if reread { buffer.reread = true; }
        if write {
            buffer.written = widen(buffer.written);
            buffer.writes[width_slot(len as u64)] += len as u64;
        }
    }

    /// The bytes of `[real, real + len)` as the call sees them.
    fn heap(&mut self, real: u64, len: usize) -> &[u8] {
        let first = real / PAGE;
        let last = (real + len.max(1) as u64 - 1) / PAGE;
        if first == last {
            if let Some(page) = self.pages.get(&first) {
                let offset = (real % PAGE) as usize;
                return &page.bytes[offset..offset + len];
            }
        }
        if !(first..=last).any(|page| self.pages.contains_key(&page)) {
            // SAFETY: `place` bounded the range inside the live guest memory.
            return unsafe { core::slice::from_raw_parts(self.guest.add(real as usize), len) };
        }
        self.scratch.clear();
        let mut done = 0usize;
        while done < len {
            let at = real + done as u64;
            let offset = (at % PAGE) as usize;
            let amount = (PAGE as usize - offset).min(len - done);
            match self.pages.get(&(at / PAGE)) {
                Some(page) => self.scratch.extend_from_slice(&page.bytes[offset..offset + amount]),
                // SAFETY: as above.
                None => self.scratch.extend_from_slice(unsafe {
                    core::slice::from_raw_parts(self.guest.add(at as usize), amount) }),
            }
            done += amount;
        }
        &self.scratch
    }

    /// Ranges a tensor-unit contraction leaf reads and writes, in place of
    /// its loops: `Y[M,N] = X[M,K]·W[N,K]ᵀ` over the argument registers.
    fn contraction(&mut self, leaf: &MatmulCallable) {
        let argument = |memory: &Self, slot: u32| memory.registers[slot as usize];
        let arguments = leaf.arguments;
        let (rows, outputs, columns) = (argument(self, arguments.rows), argument(self, arguments.outputs),
            argument(self, arguments.columns));
        let input_stride = arguments.input_stride.map_or(columns, |slot| argument(self, slot));
        let weight_stride = arguments.weight_stride.map_or(columns, |slot| argument(self, slot));
        let element = match leaf.output { MatrixOutput::F32 => 4, MatrixOutput::Bf16 => 2 };
        self.widths.insert(columns);
        let mut ranges = Vec::new();
        if rows > 0 && outputs > 0 && columns > 0 {
            ranges.push((argument(self, arguments.input), ((rows - 1) * input_stride + columns) * 2, false));
            ranges.push((argument(self, arguments.weights), ((outputs - 1) * weight_stride + columns) * 2, false));
        }
        if rows > 0 && outputs > 0 {
            ranges.push((argument(self, arguments.output), rows * outputs * element, true));
        }
        self.leaf_ranges(&ranges, element);
    }

    /// Ranges a matrix-vector leaf reads and writes, in place of its loops:
    /// `y[R] = W[R,C]·x[C] + b[R]` over the argument registers.
    fn matrix_vector(&mut self, leaf: &MatrixVectorMatch) {
        let argument = |memory: &Self, slot: u32| memory.registers[slot as usize];
        let arguments = leaf.arguments;
        let (rows, columns) = (argument(self, arguments.rows), argument(self, arguments.columns));
        let element = match leaf.output { MatrixOutput::F32 => 4, MatrixOutput::Bf16 => 2 };
        self.widths.insert(columns);
        let mut ranges = Vec::new();
        if rows > 0 && columns > 0 {
            ranges.push((argument(self, arguments.input), columns * 2, false));
            ranges.push((argument(self, arguments.weights), rows * columns * 2, false));
        }
        if rows > 0 {
            let bias = argument(self, arguments.bias);
            if bias != 0 { ranges.push((bias, rows * 2, false)); }
            ranges.push((argument(self, arguments.output), rows * element, true));
        }
        self.leaf_ranges(&ranges, element);
    }

    /// Ranges an MXFP4 projection leaf reads and writes, in place of its
    /// loops: `project(x, codes, exponents, table, y, outputs, columns,
    /// pitch)` reads row `r·pitch` of both planes for each of its `outputs`
    /// FP32 results.
    fn project(&mut self) {
        let [input, blocks, scales, table, output, outputs, columns, pitch] =
            core::array::from_fn::<u64, 8, _>(|slot| self.registers[slot]);
        let mut ranges = Vec::new();
        if outputs > 0 && columns > 0 {
            let span = (outputs - 1).saturating_mul(pitch).saturating_add(1);
            ranges.push((input, columns * 2, false));
            ranges.push((blocks, span.saturating_mul(columns / 2), false));
            ranges.push((scales, span.saturating_mul(columns / MXFP4_BLOCK), false));
            ranges.push((table, MXFP4_TABLE_BYTES, false));
        }
        if outputs > 0 { ranges.push((output, outputs * 4, true)); }
        self.leaf_ranges(&ranges, 4);
    }

    fn leaf_ranges(&mut self, ranges: &[(u64, u64, bool)], element: u64) {
        for &(at, bytes, write) in ranges {
            let Ok(len) = usize::try_from(bytes) else { self.fail("contraction extent".into()); return };
            match self.place(at, len) {
                Some(Place::Lane(word, real)) => {
                    self.touch(word, real, len, write);
                    if write {
                        self.mark(real, len);
                        if let Some(buffer) = self.buffers.get_mut(&word) {
                            buffer.writes[width_slot(element)] += len as u64;
                            buffer.writes[0] = buffer.writes[0].saturating_sub(len as u64);
                        }
                    }
                }
                Some(Place::Stack(_)) => {}
                Some(Place::Words(_) | Place::Data(_)) => if write {
                    self.fail(format!("contraction writes {at:#x} outside its argument words"));
                },
                None => {}
            }
        }
    }
}

impl TraceMemory<'_> {
    /// Bytes `[at, at + len)` as the call sees them, wherever they lie.
    fn load(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 { return Ok(Vec::new()); }
        match self.place(at, len) {
            Some(Place::Lane(_, real)) => Ok(self.heap(real, len).to_vec()),
            Some(Place::Stack(offset)) => Ok(self.stack[offset..offset + len].to_vec()),
            Some(Place::Words(offset)) => Ok(self.served[offset..offset + len].to_vec()),
            Some(Place::Data(at)) => Ok(self.heap(at, len).to_vec()),
            None => Err(format!("leaf operand {at:#x}+{len} lies outside the call's memory")),
        }
    }

    fn halves(&mut self, at: u64, count: u64) -> Result<Vec<u16>, String> {
        let bytes = count.checked_mul(2).and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or("leaf operand extent")?;
        Ok(self.load(at, bytes)?.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
    }

    /// Bytes `[at, at + len)` as the call sees them, borrowed in place where
    /// the call left them unwritten.
    fn view(&mut self, at: u64, len: usize) -> Result<&[u8], String> {
        match self.place(at, len) {
            Some(Place::Lane(_, real)) => Ok(self.heap(real, len)),
            Some(Place::Stack(offset)) => Ok(&self.stack[offset..offset + len]),
            Some(Place::Words(offset)) => Ok(&self.served[offset..offset + len]),
            Some(Place::Data(at)) => Ok(self.heap(at, len)),
            None => Err(format!("leaf operand {at:#x}+{len} lies outside the call's memory")),
        }
    }

    /// `Y = X·Wᵀ` with the weights read in place.
    #[allow(clippy::too_many_arguments)]
    fn contract(&mut self, input: u64, weights: u64, rows: u64, outputs: u64, columns: u64, xs: u64, ws: u64)
        -> Result<Vec<f32>, String>
    {
        let x = self.halves(input, (rows - 1) * xs + columns)?;
        let count = (outputs - 1) * ws + columns;
        let bytes = count.checked_mul(2).and_then(|bytes| usize::try_from(bytes).ok()).ok_or("leaf operand extent")?;
        let (rows, outputs, columns, xs, ws) = (rows as usize, outputs as usize, columns as usize, xs as usize,
            ws as usize);
        let w = self.view(weights, bytes)?;
        // SAFETY: every bit pattern is a u16; `align_to` answers the aligned middle.
        let (head, middle, tail) = unsafe { w.align_to::<u16>() };
        if head.is_empty() && tail.is_empty() && cfg!(target_endian = "little") {
            return Ok(products(&x, middle, rows, outputs, columns, xs, ws));
        }
        let w = w.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect::<Vec<_>>();
        Ok(products(&x, &w, rows, outputs, columns, xs, ws))
    }

    /// Write leaf results into the call's private view.
    fn put(&mut self, at: u64, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() { return Ok(()); }
        match self.place(at, bytes.len()) {
            Some(Place::Lane(_, real)) => {
                let mut done = 0;
                for (page, offset, amount) in Self::pieces(real, bytes.len()) {
                    let shadow = self.page(page);
                    shadow.bytes[offset..offset + amount].copy_from_slice(&bytes[done..done + amount]);
                    set_bits(&mut shadow.written[..], offset, amount);
                    done += amount;
                }
                Ok(())
            }
            Some(Place::Stack(offset)) => {
                self.stack[offset..offset + bytes.len()].copy_from_slice(bytes);
                Ok(())
            }
            _ => Err(format!("leaf result {at:#x} lies outside the call's writable memory")),
        }
    }

    /// `Y[M,N] = X[M,K]·W[N,K]ᵀ` over the leaf's argument registers.
    fn contraction_values(&mut self, leaf: &MatmulCallable) -> Result<Option<(u64, Vec<u8>)>, String> {
        let argument = |slot: u32| self.registers[slot as usize];
        let arguments = leaf.arguments;
        let (rows, outputs, columns) = (argument(arguments.rows), argument(arguments.outputs),
            argument(arguments.columns));
        let input_stride = arguments.input_stride.map_or(columns, argument);
        let weight_stride = arguments.weight_stride.map_or(columns, argument);
        let (input, weights, output) = (argument(arguments.input), argument(arguments.weights),
            argument(arguments.output));
        if rows == 0 || outputs == 0 { return Ok(None); }
        let sums = if columns == 0 {
            vec![0.0f32; usize::try_from(rows * outputs).map_err(|_| "leaf extent")?]
        } else {
            self.contract(input, weights, rows, outputs, columns, input_stride, weight_stride)?
        };
        Ok(Some((output, encode(&sums, leaf.output))))
    }

    /// The source's MXFP4 projection: per output row one sequential FP32 sum
    /// over the columns in ascending order of `table[exponent·16 + code]·x`,
    /// the low nibble of each code byte first.
    fn project_values(&mut self) -> Result<Option<(u64, Vec<u8>)>, String> {
        let [input, blocks, scales, table, output, outputs, columns, pitch] =
            core::array::from_fn::<u64, 8, _>(|slot| self.registers[slot]);
        if outputs == 0 { return Ok(None); }
        if columns % MXFP4_BLOCK != 0 { return Err(format!("MXFP4 projection over {columns} columns")); }
        let x = self.halves(input, columns)?.into_iter().map(bf16).collect::<Vec<_>>();
        let table = self.load(table, MXFP4_TABLE_BYTES as usize)?.chunks_exact(4)
            .map(|word| f32::from_le_bytes([word[0], word[1], word[2], word[3]])).collect::<Vec<_>>();
        let span = (outputs - 1).checked_mul(pitch).and_then(|rows| rows.checked_add(1))
            .ok_or("MXFP4 projection extent")?;
        let (row_bytes, row_blocks) = (columns / 2, columns / MXFP4_BLOCK);
        let length = |bytes: u64| span.checked_mul(bytes).and_then(|bytes| usize::try_from(bytes).ok())
            .ok_or_else(|| String::from("MXFP4 projection extent"));
        let codes = self.load(blocks, length(row_bytes)?)?;
        let exponents = self.load(scales, length(row_blocks)?)?;
        let (outputs, pitch, row_bytes, row_blocks) = (outputs as usize, pitch as usize, row_bytes as usize,
            row_blocks as usize);
        let row = |r: usize| {
            let (codes, exponents) = (&codes[r * pitch * row_bytes..], &exponents[r * pitch * row_blocks..]);
            let mut sum = 0.0f32;
            for block in 0..row_blocks {
                let values = &table[usize::from(exponents[block]) * 16..][..16];
                let first = block * MXFP4_BLOCK as usize;
                for pair in 0..MXFP4_BLOCK as usize / 2 {
                    let byte = codes[block * 16 + pair];
                    sum += values[usize::from(byte & 15)] * x[first + 2 * pair];
                    sum += values[usize::from(byte >> 4)] * x[first + 2 * pair + 1];
                }
            }
            sum
        };
        let threads = if outputs * columns as usize >= 1 << 22 {
            std::thread::available_parallelism().map_or(1, |count| count.get()).min(outputs.div_ceil(64)).max(1)
        } else { 1 };
        let chunk = outputs.div_ceil(threads);
        let sums = std::thread::scope(|scope| {
            let workers = (0..threads).map(|index| (index * chunk, ((index + 1) * chunk).min(outputs)))
                .map(|(from, to)| { let row = &row; scope.spawn(move || (from..to).map(row).collect::<Vec<_>>()) })
                .collect::<Vec<_>>();
            workers.into_iter().flat_map(|worker| worker.join().unwrap_or_default()).collect::<Vec<_>>()
        });
        if sums.len() != outputs { return Err(String::from("MXFP4 projection worker")); }
        Ok(Some((output, sums.iter().flat_map(|sum| sum.to_le_bytes()).collect())))
    }

    /// `y[R] = W[R,C]·x[C] + b[R]` over the leaf's argument registers.
    fn matrix_vector_values(&mut self, leaf: &MatrixVectorMatch) -> Result<Option<(u64, Vec<u8>)>, String> {
        let argument = |slot: u32| self.registers[slot as usize];
        let arguments = leaf.arguments;
        let (rows, columns) = (argument(arguments.rows), argument(arguments.columns));
        let (input, weights, bias, output) = (argument(arguments.input), argument(arguments.weights),
            argument(arguments.bias), argument(arguments.output));
        if rows == 0 { return Ok(None); }
        let mut sums = if columns == 0 {
            vec![0.0f32; usize::try_from(rows).map_err(|_| "leaf extent")?]
        } else {
            self.contract(input, weights, 1, rows, columns, columns, columns)?
        };
        if bias != 0 {
            for (sum, offset) in sums.iter_mut().zip(self.halves(bias, rows)?) { *sum += bf16(offset); }
        } else {
            for sum in &mut sums { *sum += 0.0; }
        }
        Ok(Some((output, encode(&sums, leaf.output))))
    }

    fn settle(&mut self, values: Result<Option<(u64, Vec<u8>)>, String>) {
        match values.and_then(|values| match values {
            Some((output, bytes)) => self.put(output, &bytes),
            None => Ok(()),
        }) {
            Ok(()) => {}
            Err(reason) => self.fail(reason),
        }
    }
}

fn bf16(bits: u16) -> f32 { f32::from_bits(u32::from(bits) << 16) }

/// The source's BF16 rounding of an FP32 value.
fn bf16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    (bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16) as u16
}

fn encode(sums: &[f32], output: MatrixOutput) -> Vec<u8> {
    match output {
        MatrixOutput::F32 => sums.iter().flat_map(|sum| sum.to_le_bytes()).collect(),
        MatrixOutput::Bf16 => sums.iter().flat_map(|&sum| bf16_bits(sum).to_le_bytes()).collect(),
    }
}

/// `out[r·N + n] = Σ_k X[r·xs + k]·W[n·ws + k]` with BF16 operands and one
/// sequential FP32 sum per element, in `k` order. Output channels split
/// across threads; each thread keeps four sums in flight.
fn products(x: &[u16], w: &[u16], rows: usize, outputs: usize, columns: usize, xs: usize, ws: usize)
    -> Vec<f32>
{
    fn channels(x: &[u16], w: &[u16], columns: usize, ws: usize, from: usize, to: usize, out: &mut [f32]) {
        let row = |n: usize| &w[n * ws..n * ws + columns];
        let x = &x[..columns];
        let mut n = from;
        while n + 4 <= to {
            let (w0, w1, w2, w3) = (row(n), row(n + 1), row(n + 2), row(n + 3));
            let (mut s0, mut s1, mut s2, mut s3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for k in 0..columns {
                let value = bf16(x[k]);
                s0 += value * bf16(w0[k]);
                s1 += value * bf16(w1[k]);
                s2 += value * bf16(w2[k]);
                s3 += value * bf16(w3[k]);
            }
            out[n - from..n - from + 4].copy_from_slice(&[s0, s1, s2, s3]);
            n += 4;
        }
        while n < to {
            let mut sum = 0.0f32;
            for (&a, &b) in x.iter().zip(row(n)) { sum += bf16(a) * bf16(b); }
            out[n - from] = sum;
            n += 1;
        }
    }
    let mut result = vec![0.0f32; rows * outputs];
    let work = rows.saturating_mul(outputs).saturating_mul(columns);
    let threads = if work < 1 << 22 { 1 } else {
        std::thread::available_parallelism().map_or(1, |count| count.get()).min(outputs.div_ceil(16)).max(1)
    };
    if threads == 1 {
        for r in 0..rows {
            channels(&x[r * xs..], w, columns, ws, 0, outputs, &mut result[r * outputs..(r + 1) * outputs]);
        }
        return result;
    }
    let chunk = outputs.div_ceil(threads);
    let parts = std::thread::scope(|scope| {
        let workers = (0..threads).map(|index| (index * chunk, ((index + 1) * chunk).min(outputs)))
            .filter(|(from, to)| from < to).map(|(from, to)| (from, to, scope.spawn(move || {
                let mut part = vec![0.0f32; rows * (to - from)];
                for r in 0..rows {
                    channels(&x[r * xs..], w, columns, ws, from, to, &mut part[r * (to - from)..(r + 1) * (to - from)]);
                }
                part
            }))).collect::<Vec<_>>();
        workers.into_iter().map(|(from, to, worker)| (from, to, worker.join().unwrap_or_default()))
            .collect::<Vec<_>>()
    });
    for (from, to, part) in parts {
        if part.len() != rows * (to - from) { continue; }
        for r in 0..rows {
            result[r * outputs + from..r * outputs + to].copy_from_slice(&part[r * (to - from)..(r + 1) * (to - from)]);
        }
    }
    result
}

/// Set bits `[start, start + count)` of a bitmap.
fn set_bits(words: &mut [u64], start: usize, count: usize) {
    let end = start + count;
    let mut bit = start;
    while bit < end {
        let (word, low) = (bit / 64, bit % 64);
        let high = (end - word * 64).min(64);
        words[word] |= if high - low == 64 { u64::MAX } else { ((1u64 << (high - low)) - 1) << low };
        bit = word * 64 + high;
    }
}

/// Count set bits `[start, start + count)` of a bitmap.
fn count_bits(words: &[u64], start: usize, count: usize) -> u64 {
    let end = start + count;
    let mut bit = start;
    let mut total = 0;
    while bit < end {
        let (word, low) = (bit / 64, bit % 64);
        let high = (end - word * 64).min(64);
        let mask = if high - low == 64 { u64::MAX } else { ((1u64 << (high - low)) - 1) << low };
        total += u64::from((words[word] & mask).count_ones());
        bit = word * 64 + high;
    }
    total
}

impl Environment for TraceMemory<'_> {
    fn capabilities(&self) -> Capabilities { self.capabilities }

    fn linear(&mut self) -> &mut [u8] { &mut [] }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        self.commit();
        let Ranged { at, len } = ranged;
        match self.place(at, len)? {
            Place::Lane(word, real) => {
                self.touch(word, real, len, false);
                Some(self.heap(real, len))
            }
            Place::Stack(offset) => self.stack.get(offset..offset + len),
            Place::Words(offset) => {
                let first = offset / 8;
                let last = (offset + len.max(1) - 1) / 8;
                for word in first..=last.min(63) { self.loaded |= 1 << word; }
                self.served.get(offset..offset + len)
            }
            Place::Data(at) => Some(self.heap(at, len)),
        }
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        self.commit();
        let Ranged { at, len } = ranged;
        match self.place(at, len)? {
            Place::Lane(word, real) => {
                self.touch(word, real, len, true);
                self.scratch.clear();
                let current = self.heap(real, len).to_vec();
                self.scratch = current;
                self.pending = Some((real, len));
                Some(&mut self.scratch[..])
            }
            Place::Stack(offset) => self.stack.get_mut(offset..offset + len),
            Place::Words(_) => { self.fail("the callee writes its argument array".into()); None }
            Place::Data(at) => { self.fail(format!("the callee writes image data {at:#x}")); None }
        }
    }

    fn registers(&mut self) -> &mut [u64] {
        self.commit();
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        self.commit();
        Some(&mut self.floats)
    }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        self.commit();
        Vectors::try_whole_registers(VectorFile { file: &mut self.vectors,
            width: core::num::NonZeroUsize::new(16)? })
    }

    fn enter(&mut self, record: u32) -> polytime_backend_interpret::Result<u32> {
        self.fail(format!("the traced call enters record {record} outside its walk"));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    fn offload(&mut self, record: u32, _source_pc: u32) -> polytime_backend_interpret::Result<bool> {
        self.commit();
        // An attention leaf steps as its source does; argument 13, the cache
        // prefix, at zero, or one batch row whose prefix ends where its
        // current rows start (a decode step), marks the tensor-unit path of
        // its body.
        if self.attention.contains(&record) {
            let [batch, rows, positions, prefix] = [10, 11, 12, 13].map(|index| self.registers[index]);
            if prefix == 0 || (batch == 1 && prefix.checked_add(rows) == Some(positions)) {
                self.dense_attention = true;
            }
            return Ok(false);
        }
        if let Some(leaf) = self.leaves.get(&record).copied() {
            let values = if self.reference { self.contraction_values(&leaf) } else { Ok(None) };
            self.contraction(&leaf);
            self.settle(values);
        } else if let Some(leaf) = self.matrix_vectors.get(&record).copied() {
            let values = if self.reference { self.matrix_vector_values(&leaf) } else { Ok(None) };
            self.matrix_vector(&leaf);
            self.settle(values);
        } else if self.projects.contains(&record) {
            let values = if self.reference { self.project_values() } else { Ok(None) };
            self.project();
            self.settle(values);
        } else { return Ok(false); }
        if self.failure.is_some() { return Err(Error::from_kind(ErrorKind::InvalidData)); }
        Ok(true)
    }

    fn call(&mut self, calling: Calling<'_>) -> polytime_backend_interpret::Result<usize> {
        self.fail(format!("the traced call reaches host operation {}", calling.ordinal));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }
}

/// Guest bytes the guest read from one file through a host call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRegion {
    pub guest: u64,
    pub bytes: u64,
    pub path: PathBuf,
    pub offset: u64,
}

/// One tensor a safetensors header names: data byte range in the file and
/// element type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTensor {
    pub start: u64,
    pub end: u64,
    pub dtype: String,
}

/// Tensors of a safetensors file, by data start.
pub fn file_tensors(path: &std::path::Path) -> Option<Vec<FileTensor>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut length = [0u8; 8];
    file.read_exact(&mut length).ok()?;
    let length = u64::from_le_bytes(length);
    if length > 1 << 30 { return None; }
    let mut header = vec![0u8; length as usize];
    file.read_exact(&mut header).ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    let base = 8 + length;
    let mut tensors = header.as_object()?.iter().filter(|(name, _)| *name != "__metadata__")
        .filter_map(|(_, tensor)| {
            let offsets = tensor.get("data_offsets")?.as_array()?;
            Some(FileTensor { start: base + offsets.first()?.as_u64()?, end: base + offsets.get(1)?.as_u64()?,
                dtype: tensor.get("dtype")?.as_str()?.to_owned() })
        }).collect::<Vec<_>>();
    tensors.sort_by_key(|tensor| tensor.start);
    Some(tensors)
}

/// EDF element type of a safetensors dtype.
fn port_dtype(dtype: &str) -> &'static str {
    match dtype {
        "BF16" => "Bfloat16", "F16" => "Float16", "F32" => "Float32", "F64" => "Float64",
        "I32" => "RawInt32", "U32" => "RawUint32", "I16" => "RawInt16", "U16" => "RawUint16",
        "I64" => "RawInt64", "U64" => "RawUint64", "BOOL" => "Bool", "I8" => "RawInt8",
        _ => "RawUint8",
    }
}

fn element_bytes(dtype: &str) -> u64 {
    match dtype {
        "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
        "Float32" | "RawInt32" | "RawUint32" => 4,
        "Float64" | "RawInt64" | "RawUint64" => 8,
        _ => 1,
    }
}

/// Where the bytes of one address word live: file-backed (the file tensor
/// the word's range lies in) or guest heap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileBacking {
    /// Guest address range of the file tensor, or of the file region.
    pub guest: (u64, u64),
    pub dtype: Option<String>,
}

/// The file tensor or region holding `[address + lo, address + hi)`. A
/// range over back-to-back reads, each one whole file tensor of one element
/// type (a matrix the guest assembles from several checkpoint tensors), is
/// file-backed over those reads.
pub fn file_backing(regions: &[FileRegion], tensors: &BTreeMap<PathBuf, Option<Vec<FileTensor>>>,
    address: u64, lo: i64, hi: i64) -> Option<FileBacking>
{
    let start = (address as i64 + lo) as u64;
    let end = (address as i64 + hi) as u64;
    let Some(region) = regions.iter().find(|region| region.guest <= start && end <= region.guest + region.bytes)
    else { return joined_backing(regions, tensors, start, end) };
    let file_start = region.offset + (start - region.guest);
    let file_end = region.offset + (end - region.guest);
    let tensor = tensors.get(&region.path).and_then(Option::as_ref).and_then(|tensors|
        tensors.iter().find(|tensor| tensor.start <= file_start && file_end <= tensor.end));
    match tensor {
        Some(tensor) if tensor.start >= region.offset && tensor.end <= region.offset + region.bytes => {
            let guest = region.guest + (tensor.start - region.offset);
            Some(FileBacking { guest: (guest, guest + (tensor.end - tensor.start)),
                dtype: Some(port_dtype(&tensor.dtype).to_owned()) })
        }
        _ => Some(FileBacking { guest: (region.guest, region.guest + region.bytes), dtype: None }),
    }
}

/// `[start, end)` over consecutive reads that each hold one whole file
/// tensor, all of one element type: the reads' joined guest range.
fn joined_backing(regions: &[FileRegion], tensors: &BTreeMap<PathBuf, Option<Vec<FileTensor>>>,
    start: u64, end: u64) -> Option<FileBacking>
{
    let mut cursor = start;
    let mut first = None;
    let mut dtype: Option<&str> = None;
    while cursor < end {
        let region = regions.iter().find(|region| region.guest <= cursor && cursor < region.guest + region.bytes)?;
        if first.is_some() && region.guest != cursor { return None; }
        let tensor = tensors.get(&region.path).and_then(Option::as_ref)?.iter()
            .find(|tensor| tensor.start == region.offset && tensor.end == region.offset + region.bytes)?;
        let kind = port_dtype(&tensor.dtype);
        if dtype.is_some_and(|held| held != kind) { return None; }
        dtype = Some(kind);
        first.get_or_insert(region.guest);
        cursor = region.guest + region.bytes;
    }
    Some(FileBacking { guest: (first?, cursor), dtype: dtype.map(str::to_owned) })
}

/// One observed bucket of a hinted callee: the words of a traced call and
/// the file backing of its address words.
#[derive(Clone, Debug)]
pub struct ObservedBucket {
    pub words: Vec<u64>,
    pub trace: CallTrace,
    pub files: BTreeMap<u32, FileBacking>,
}

/// How a call moves one port's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortKind {
    /// Read only; host-written between calls.
    Input,
    /// Read only; file-backed bytes that stay resident on the device.
    Constant,
    /// Written, with no host byte read: the device result reaches the guest
    /// on access.
    Output,
    /// Read and written: the device holds the guest bytes and its writes.
    Mutable,
}

/// One port of a stage: the address words it serves and its byte extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortPlan {
    pub kind: PortKind,
    /// Address words based on this port, with the byte offset of each word
    /// in the port.
    pub words: Vec<(u32, u64)>,
    /// Byte offset of the port start relative to the first word's value.
    pub start: i64,
    /// Bytes this bucket's calls move.
    pub bytes: u64,
    /// Bytes the port holds on the device: the callee's widest bucket.
    pub capacity: u64,
    pub dtype: String,
    /// Compared by the differential run of the bucket.
    pub observable: bool,
    /// Bytes the call writes, relative to the port start.
    pub written: Option<(u64, u64)>,
    /// Element width the call writes this port at: the width of 2, 4 or 8
    /// bytes holding the most written bytes, else 1.
    pub element: u32,
}

/// One EDF stage of one hinted callee: the bucket key, the ports and the
/// layout stage the descriptor lowering compiles.
#[derive(Clone, Debug)]
pub struct StagePlan {
    pub callee: u32,
    /// Values of the value words the stage compiles as immediates.
    pub key: Vec<u64>,
    /// Value words of the callee: the immediates and the runtime word.
    pub values: u64,
    /// Address words of the traced calls the stage follows.
    pub addresses: u64,
    pub word_count: usize,
    pub inputs: Vec<PortPlan>,
    pub outputs: Vec<PortPlan>,
    pub stage: Value,
    /// The value word the stage reads at run time, its served values and the
    /// laws of its ports; `None` for the stage of one exact bucket.
    pub runtime: Option<RuntimeWord>,
}

/// The value word one stage reads from its runtime port.
#[derive(Clone, Debug)]
pub struct RuntimeWord {
    pub word: u32,
    /// Values the stage serves: `low..=high`.
    pub low: u64,
    pub high: u64,
    /// Laws of the input ports, then of the output ports, in plan order.
    pub laws: Vec<PortLaw>,
    /// Input ordinal of the runtime port, after the guest ports.
    pub port: usize,
}

/// Bytes one call moves through a port and the range it writes, as laws of
/// the runtime word.
#[derive(Clone, Debug)]
pub struct PortLaw {
    pub bytes: Bound,
    pub written: Option<(Bound, Bound)>,
}

/// One port bound as a law of the runtime word.
#[derive(Clone, Debug)]
pub struct Bound {
    pub law: ExtentLaw,
    /// The bound follows the data the call reads, such as an index array: its
    /// law comes from the guest's own calls alone.
    pub data: bool,
}

/// An integer function of one value word `v`:
/// `(table[v mod period] + linear·v + square·v²) / denominator`, answered
/// where that quotient is exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentLaw {
    pub period: u64,
    pub table: Vec<i128>,
    pub linear: i128,
    pub square: i128,
    pub denominator: i128,
}

/// Exact rational of the law fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ratio { n: i128, d: i128 }

impl Ratio {
    const ZERO: Self = Self { n: 0, d: 1 };
    fn new(n: i128, d: i128) -> Option<Self> {
        if d == 0 { return None; }
        let g = gcd(n.unsigned_abs(), d.unsigned_abs()).max(1) as i128;
        let sign = if d < 0 { -1 } else { 1 };
        Some(Self { n: sign * n / g, d: sign * d / g })
    }
    fn integer(n: i128) -> Self { Self { n, d: 1 } }
    fn add(self, other: Self) -> Option<Self> {
        Self::new(self.n.checked_mul(other.d)?.checked_add(other.n.checked_mul(self.d)?)?, self.d.checked_mul(other.d)?)
    }
    fn sub(self, other: Self) -> Option<Self> { self.add(Self { n: -other.n, d: other.d }) }
    fn scale(self, factor: i128) -> Option<Self> { Self::new(self.n.checked_mul(factor)?, self.d) }
    fn divide(self, divisor: i128) -> Option<Self> { Self::new(self.n, self.d.checked_mul(divisor)?) }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 { (a, b) = (b, a % b); }
    a
}

impl ExtentLaw {
    /// The law's value at `value`, where it is an integer.
    pub fn at(&self, value: u64) -> Option<i64> {
        let v = i128::from(value);
        let residue = usize::try_from(value % self.period).ok()?;
        let total = self.table.get(residue)?.checked_add(self.linear.checked_mul(v)?)?
            .checked_add(self.square.checked_mul(v.checked_mul(v)?)?)?;
        if total % self.denominator != 0 { return None; }
        i64::try_from(total / self.denominator).ok()
    }

    /// `a·v² + b·v + t[v mod p]` over the denominator, for logs.
    pub fn describe(&self) -> String {
        let mut text = String::new();
        if self.square != 0 { text.push_str(&format!("{}v²+", self.square)); }
        if self.linear != 0 { text.push_str(&format!("{}v+", self.linear)); }
        if self.period == 1 { text.push_str(&self.table[0].to_string()); }
        else { text.push_str(&format!("t[v mod {}]", self.period)); }
        if self.denominator != 1 { text = format!("({text})/{}", self.denominator); }
        text
    }

    /// The simplest law through every point with at least one point beyond
    /// its unknowns: periods 1, 2, 4 … 64, then degrees 0, 1 and 2. Each
    /// residue of the period holds a point; the polynomial coefficients come
    /// from the residue class with the most points and every point checks
    /// them.
    pub fn fit(points: &[(u64, i64)]) -> Option<Self> {
        let mut points = points.to_vec();
        points.sort_unstable();
        points.dedup();
        if points.windows(2).any(|pair| pair[0].0 == pair[1].0) { return None; }
        for period in [1u64, 2, 4, 8, 16, 32, 64] {
            let mut groups = BTreeMap::<u64, Vec<(i128, i128)>>::new();
            for &(v, y) in &points { groups.entry(v % period).or_default().push((i128::from(v), i128::from(y))); }
            if groups.len() as u64 != period { break; }
            for degree in 0..=2usize {
                if points.len() < period as usize + degree + 1 { continue; }
                let Some(widest) = groups.values().max_by_key(|group| group.len()) else { continue };
                if widest.len() < degree + 1 { continue; }
                let Some((linear, square)) = coefficients(&widest[..degree + 1]) else { continue };
                let polynomial = |v: i128| -> Option<Ratio> {
                    linear.scale(v)?.add(square.scale(v.checked_mul(v)?)?)
                };
                let Some(table) = groups.values().map(|group| {
                    let (v, y) = group[0];
                    Ratio::integer(y).sub(polynomial(v)?)
                }).collect::<Option<Vec<_>>>() else { continue };
                let fits = groups.iter().all(|(&residue, group)| group.iter().all(|&(v, y)|
                    polynomial(v).and_then(|value| value.add(table[residue as usize]))
                        == Some(Ratio::integer(y))));
                if !fits { continue; }
                let denominator = table.iter().chain([&linear, &square]).try_fold(1i128, |lcm, ratio| {
                    let g = gcd(lcm.unsigned_abs(), ratio.d.unsigned_abs()) as i128;
                    lcm.checked_mul(ratio.d / g)
                })?;
                let lift = |ratio: &Ratio| ratio.n.checked_mul(denominator / ratio.d);
                return Some(Self { period, table: table.iter().map(lift).collect::<Option<Vec<_>>>()?,
                    linear: lift(&linear)?, square: lift(&square)?, denominator });
            }
        }
        None
    }
}

/// Linear and square coefficients of the polynomial of degree
/// `points.len() - 1` through `points` (divided differences).
fn coefficients(points: &[(i128, i128)]) -> Option<(Ratio, Ratio)> {
    match points {
        [_] => Some((Ratio::ZERO, Ratio::ZERO)),
        [(v0, y0), (v1, y1)] => Some((Ratio::new(y1 - y0, v1 - v0)?, Ratio::ZERO)),
        [(v0, y0), (v1, y1), (v2, y2)] => {
            let first = Ratio::new(y1 - y0, v1 - v0)?;
            let second = Ratio::new(y2 - y1, v2 - v1)?;
            let square = second.sub(first)?.divide(v2 - v0)?;
            Some((first.sub(square.scale(v0 + v1)?)?, square))
        }
        _ => None,
    }
}

/// Capacity classes of a runtime word on a ratio-4 ladder: `[1, 1]`,
/// `[2, 4]`, `[5, 16]` … up to the first rung at or above 64 times the
/// widest value the guest passed.
pub fn capacity_classes(widest: u64) -> Vec<(u64, u64)> {
    let top = widest.max(1).saturating_mul(64);
    let mut classes = vec![(1, 1)];
    let mut rung = 1u64;
    while rung < top {
        let next = rung.saturating_mul(4);
        classes.push((rung + 1, next));
        rung = next;
    }
    classes
}

impl StagePlan {
    /// Stages of every observed bucket of one callee. `entry` is the ordinal
    /// of one of the callee's hinted calls among the image's hinted calls.
    pub fn derive(callee: u32, entry: usize, buckets: &[ObservedBucket]) -> Result<Vec<Self>, String> {
        Self::derive_held(callee, entry, buckets, &BTreeMap::new())
    }

    /// Stages as [`Self::derive`], with each port whose guest start appears
    /// in `held` holding at least that many bytes: device state that several
    /// callees read and write keeps one layout across them.
    pub fn derive_held(callee: u32, entry: usize, buckets: &[ObservedBucket], held: &BTreeMap<i64, u64>)
        -> Result<Vec<Self>, String>
    {
        let first = buckets.first().ok_or("a callee stage requires an observed bucket")?;
        let values = first.trace.values();
        // Capacity of each address word: the widest bucket.
        let mut capacity = BTreeMap::<u32, (i64, i64)>::new();
        for bucket in buckets {
            for (&word, buffer) in &bucket.trace.buffers {
                let (lo, hi) = extent(bucket, word, buffer);
                let held = capacity.entry(word).or_insert((lo, hi));
                *held = (held.0.min(lo), held.1.max(hi));
            }
        }
        buckets.iter().map(|bucket| {
            if bucket.trace.values() != values {
                return Err(String::from("buckets of one callee load different argument words"));
            }
            let (inputs, outputs) = Self::layout(bucket, &capacity, held)?;
            let stage = stage_json(callee, entry, values, bucket, &inputs, &outputs,
                &bucket.trace.widths, None, json!({"words": value_words(&bucket.words, values)}));
            Ok(Self { callee, key: bucket_key(&bucket.words, values), values,
                addresses: bucket.trace.addresses(), word_count: bucket.trace.word_count(), inputs, outputs,
                stage, runtime: None })
        }).collect()
    }

    /// Stages of one callee whose value word `word` the device reads at run
    /// time, one per class `[low, high]` of `classes`. `real` holds the
    /// guest's traced calls; `synthetic` holds calls traced from the widest
    /// real call at other values of `word`. Each port bound becomes an
    /// [`ExtentLaw`] of the word. A bound whose synthetic value differs from
    /// the real one at a shared value follows the call's data and takes its
    /// law from the real calls alone. A class whose laws leave a value
    /// without an exact extent, or whose every value is in `untraced` or
    /// groups its buffers another way, answers no stage.
    pub fn derive_classes(callee: u32, entry: usize, word: u32, real: &[ObservedBucket],
        synthetic: &[ObservedBucket], untraced: &BTreeSet<u64>, classes: &[(u64, u64)]) -> Result<Vec<Self>, String>
    {
        let at = |bucket: &ObservedBucket| bucket.words.get(word as usize).copied().unwrap_or(0);
        let base = real.iter().max_by_key(|bucket| at(bucket))
            .ok_or("a runtime stage requires an observed bucket")?;
        let values = base.trace.values();
        if values >> word & 1 == 0 { return Err(format!("word {word} is no value word")); }
        let fixed = values & !(1 << word);
        let key = bucket_key(&base.words, fixed);
        let (none, unshared) = (BTreeMap::new(), BTreeMap::new());
        let (inputs, outputs) = Self::layout(base, &none, &unshared)?;
        let shape = |ports: &[PortPlan]| ports.iter().map(|port| (port.kind, port.words.clone(), port.start,
            port.dtype.clone(), port.written.is_some())).collect::<Vec<_>>();
        let signature = (shape(&inputs), shape(&outputs));
        let count = inputs.len() + outputs.len();
        // Points per port: bytes, written start, written end; real then synthetic.
        let mut points = vec![[[Vec::new(), Vec::new(), Vec::new()], [Vec::new(), Vec::new(), Vec::new()]]; count];
        let mut widths: Option<BTreeSet<u64>> = None;
        let mut class_widths = BTreeMap::<u64, BTreeSet<u64>>::new();
        // Values whose call groups its buffers another way or traces to no
        // call.
        let mut regrouped = untraced.clone();
        for (bucket, synthetic) in real.iter().map(|bucket| (bucket, 0usize))
            .chain(synthetic.iter().map(|bucket| (bucket, 1usize))) {
            let refuse = |reason: String| if synthetic == 1 { Ok(()) } else { Err(reason) };
            if bucket.trace.values() != values || bucket_key(&bucket.words, fixed) != key {
                refuse(format!("the call at {} loads other value words", at(bucket)))?;
                regrouped.insert(at(bucket));
                continue;
            }
            let layout = Self::layout(bucket, &none, &unshared)
                .and_then(|(i, o)| if (shape(&i), shape(&o)) == signature { Ok((i, o)) } else {
                    Err(format!("the calls at {} and {} group their buffers differently", at(bucket), at(base)))
                });
            let (i, o) = match layout {
                Ok(layout) => layout,
                Err(reason) => { refuse(reason)?; regrouped.insert(at(bucket)); continue }
            };
            let v = at(bucket);
            for (index, port) in i.iter().chain(&o).enumerate() {
                let target = &mut points[index][synthetic];
                target[0].push((v, port.bytes as i64));
                if let Some((lo, hi)) = port.written {
                    target[1].push((v, lo as i64));
                    target[2].push((v, hi as i64));
                }
            }
            widths = Some(match widths {
                None => bucket.trace.widths.clone(),
                Some(held) => held.intersection(&bucket.trace.widths).copied().collect(),
            });
            if synthetic == 0 { class_widths.entry(v).or_default().extend(bucket.trace.widths.iter().copied()); }
        }
        let fit = |real: &[(u64, i64)], synthetic: &[(u64, i64)], what: &str| -> Result<Bound, String> {
            let data = synthetic.iter().any(|&(v, y)| real.iter().any(|&(rv, ry)| rv == v && ry != y));
            let mut chosen = real.to_vec();
            if !data {
                chosen.extend(synthetic.iter().filter(|(v, _)| !real.iter().any(|(rv, _)| rv == v)));
            }
            ExtentLaw::fit(&chosen).map(|law| Bound { law, data })
                .ok_or_else(|| format!("{what} of the calls at {:?} follows no law of word {word}",
                    chosen.iter().copied().collect::<BTreeMap<_, _>>()))
        };
        let mut laws = Vec::with_capacity(count);
        for (index, port) in inputs.iter().chain(&outputs).enumerate() {
            let [real, synthetic] = &points[index];
            let what = |part: &str| format!("{part} of port w{}", port.words[0].0);
            let bytes = fit(&real[0], &synthetic[0], &what("bytes"))?;
            let written = if port.written.is_some() {
                Some((fit(&real[1], &synthetic[1], &what("written start"))?,
                    fit(&real[2], &synthetic[2], &what("written end"))?))
            } else { None };
            laws.push(PortLaw { bytes, written });
        }
        let constant = widths.unwrap_or_default();
        let mut plans = Vec::new();
        for &(low, high) in classes {
            // A class whose every value groups its buffers another way
            // answers no stage.
            if (low..=high).all(|value| regrouped.contains(&value)) { continue; }
            let mut capacities = Vec::with_capacity(count);
            let mut usable = true;
            for (index, (port, law)) in inputs.iter().chain(&outputs).zip(&laws).enumerate() {
                let unit = element_bytes(&port.dtype);
                // The capacity also holds every traced call of the class, so
                // a call whose data reaches past the law (an index from the
                // widest capture) fits the class's admission replay.
                let mut widest = points[index][1][0].iter().filter(|(v, _)| (low..=high).contains(v))
                    .map(|&(_, bytes)| (bytes.max(0) as u64).next_multiple_of(unit)).max().unwrap_or(0);
                for v in low..=high {
                    let Some(bytes) = law.bytes.law.at(v).and_then(|bytes| u64::try_from(bytes).ok()) else {
                        usable = false; break };
                    let bytes = bytes.next_multiple_of(unit);
                    if let Some((lo, hi)) = &law.written {
                        match (lo.law.at(v), hi.law.at(v)) {
                            (Some(lo), Some(hi)) if 0 <= lo && lo <= hi && hi as u64 <= bytes => {}
                            _ => { usable = false; break }
                        }
                    }
                    widest = widest.max(bytes);
                }
                if !usable { break; }
                capacities.push(widest.max(unit));
            }
            if !usable { continue; }
            let mut class_inputs = inputs.clone();
            let mut class_outputs = outputs.clone();
            for (port, capacity) in class_inputs.iter_mut().chain(class_outputs.iter_mut()).zip(&capacities) {
                port.capacity = *capacity;
            }
            let mut stage_widths = constant.clone();
            for (_, observed) in class_widths.range(low..=high) { stage_widths.extend(observed.iter().copied()); }
            let bucket = json!({"words": value_words(&base.words, fixed), "runtime": {"word": word,
                "low": low, "high": high}});
            let stage = stage_json(callee, entry, values, base, &class_inputs, &class_outputs, &stage_widths,
                Some(word), bucket);
            plans.push(Self { callee, key: key.clone(), values, addresses: base.trace.addresses(),
                word_count: base.trace.word_count(),
                runtime: Some(RuntimeWord { word, low, high, laws: laws.clone(), port: class_inputs.len() }),
                inputs: class_inputs, outputs: class_outputs, stage });
        }
        if plans.is_empty() { return Err(format!("no class of word {word} holds exact extents")); }
        Ok(plans)
    }

    /// Guest start and device bytes of every mutable port of these plans:
    /// the device state calls read and write in place.
    pub fn mutable_extents<'a>(plans: impl IntoIterator<Item = (&'a Self, &'a [u64])>) -> BTreeMap<i64, u64> {
        let mut extents = BTreeMap::new();
        for (plan, words) in plans {
            for port in plan.inputs.iter().filter(|port| port.kind == PortKind::Mutable) {
                let start = words[port.words[0].0 as usize] as i64 + port.start;
                let bytes = extents.entry(start).or_insert(0);
                *bytes = port.capacity.max(*bytes);
            }
        }
        extents
    }

    /// Bytes each port of one call moves and the range it writes, inputs then
    /// outputs; `None` when the call lies outside the stage.
    pub fn extents(&self, words: &[u64]) -> Option<Vec<(u64, Option<(u64, u64)>)>> {
        let ports = self.inputs.iter().chain(&self.outputs);
        let Some(runtime) = &self.runtime else {
            return Some(ports.map(|port| (port.bytes, port.written)).collect());
        };
        let value = *words.get(runtime.word as usize)?;
        if value < runtime.low || value > runtime.high { return None; }
        ports.zip(&runtime.laws).map(|(port, law)| {
            let bytes = u64::try_from(law.bytes.law.at(value)?).ok()?.next_multiple_of(element_bytes(&port.dtype));
            if bytes > port.capacity { return None; }
            let written = match &law.written {
                None => None,
                Some((lo, hi)) => {
                    let (lo, hi) = (u64::try_from(lo.law.at(value)?).ok()?, u64::try_from(hi.law.at(value)?).ok()?);
                    if lo > hi || hi > bytes { return None; }
                    Some((lo, hi))
                }
            };
            Some((bytes, written))
        }).collect()
    }

    /// Group the address words of one traced call into ports.
    fn layout(bucket: &ObservedBucket, capacity: &BTreeMap<u32, (i64, i64)>, shared: &BTreeMap<i64, u64>)
        -> Result<(Vec<PortPlan>, Vec<PortPlan>), String>
    {
        let trace = &bucket.trace;
        // Address words whose guest ranges overlap share one port.
        let mut spans = trace.buffers.iter().map(|(&word, buffer)| {
            let (lo, hi) = extent(bucket, word, buffer);
            let address = bucket.words[word as usize] as i64;
            (address + lo, address + hi, word)
        }).collect::<Vec<_>>();
        spans.sort();
        let mut groups: Vec<(i64, i64, Vec<u32>)> = Vec::new();
        for (start, end, word) in spans {
            match groups.last_mut() {
                Some(group) if start < group.1 => { group.1 = group.1.max(end); group.2.push(word); }
                _ => groups.push((start, end, vec![word])),
            }
        }
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for (start, end, mut words) in groups {
            words.sort_unstable();
            let lead = words[0];
            let lead_address = bucket.words[lead as usize] as i64;
            let traced = words.iter().map(|word| &trace.buffers[word]).collect::<Vec<_>>();
            let written = traced.iter().any(|buffer| buffer.written.is_some());
            let host = traced.iter().any(|buffer| buffer.host.is_some());
            // One file tensor under every word of the group (an interleaved
            // tensor read through two words) makes the group that tensor.
            let backings = words.iter().map(|word| bucket.files.get(word)).collect::<Option<Vec<_>>>();
            let file = backings.filter(|backings| backings.windows(2).all(|pair| pair[0] == pair[1]))
                .and_then(|backings| backings.first().copied());
            let kind = match (written, host) {
                (false, _) if file.is_some() => PortKind::Constant,
                (false, _) => PortKind::Input,
                (true, false) => PortKind::Output,
                (true, true) => PortKind::Mutable,
            };
            let dtype = file.and_then(|file| file.dtype.clone()).filter(|_| kind == PortKind::Constant)
                .unwrap_or_else(|| String::from("RawUint8"));
            let unit = element_bytes(&dtype);
            let bytes = ((end - start) as u64).next_multiple_of(unit);
            let held = (words.iter().filter_map(|word| capacity.get(word).map(|&(lo, hi)|
                hi - lo)).max().unwrap_or(end - start).max(end - start) as u64)
                .max(shared.get(&start).copied().unwrap_or(0));
            let written_range = traced.iter().filter_map(|buffer| buffer.written).zip(&words)
                .map(|((lo, hi), &word)| {
                    let shift = bucket.words[word as usize] as i64 - start;
                    ((lo + shift) as u64, (hi + shift) as u64)
                }).reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)));
            let port = PortPlan {
                kind, start: start - lead_address, bytes, capacity: held.next_multiple_of(unit),
                words: words.iter().map(|&word| (word, (bucket.words[word as usize] as i64 - start) as u64)).collect(),
                dtype, observable: kind == PortKind::Mutable
                    || (kind == PortKind::Output && !traced.iter().any(|buffer| buffer.reread)),
                written: written_range,
                element: element_width(traced.iter().fold([0u64; 4], |sum, buffer|
                    core::array::from_fn(|slot| sum[slot] + buffer.writes[slot]))),
            };
            if kind == PortKind::Output { outputs.push(port) } else { inputs.push(port) }
        }
        Ok((inputs, outputs))
    }

    /// Ports of one direction, for the runtime and the differential run.
    pub fn ports(&self, output: bool) -> &[PortPlan] {
        if output { &self.outputs } else { &self.inputs }
    }
}

/// Value words of one call by index, for a stage's bucket record.
fn value_words(words: &[u64], values: u64) -> serde_json::Map<String, Value> {
    words.iter().enumerate().filter(|(index, _)| values >> index & 1 == 1)
        .map(|(index, word)| (index.to_string(), json!(word))).collect()
}

/// The layout stage of one callee: ports, argument words and widths. With
/// `runtime`, that value word reads the runtime port, an input after the
/// guest ports.
#[allow(clippy::too_many_arguments)]
fn stage_json(callee: u32, entry: usize, values: u64, bucket: &ObservedBucket, inputs: &[PortPlan],
    outputs: &[PortPlan], widths: &BTreeSet<u64>, runtime: Option<u32>, record: Value) -> Value
{
    let trace = &bucket.trace;
    let word_count = trace.word_count();
    let mut arguments = (0..word_count).map(|index| json!(bucket.words[index])).collect::<Vec<_>>();
    for (ordinal, port) in inputs.iter().enumerate() {
        for &(word, offset) in &port.words {
            arguments[word as usize] = json!({"input": ordinal, "offset": offset});
        }
    }
    for (ordinal, port) in outputs.iter().enumerate() {
        for &(word, offset) in &port.words {
            arguments[word as usize] = json!({"output": ordinal, "offset": offset});
        }
    }
    // Loaded words beyond the address and value words never reach the
    // device body; they stay zero.
    for (index, argument) in arguments.iter_mut().enumerate() {
        if trace.loaded >> index & 1 == 0 { *argument = json!(0); }
    }
    let ports = |ports: &[PortPlan], prefix: &str| ports.iter().enumerate().map(|(ordinal, port)| json!({
        "name": format!("{prefix}{ordinal}w{}", port.words[0].0),
        "dtype": port.dtype,
        "shape": [port.capacity / element_bytes(&port.dtype)],
        "mutable": port.kind == PortKind::Mutable,
        "host_updated": matches!(port.kind, PortKind::Input | PortKind::Mutable),
    })).collect::<Vec<_>>();
    let mut input_ports = ports(inputs, "in");
    if let Some(word) = runtime.filter(|&word| (word as usize) < word_count && values >> word & 1 == 1) {
        arguments[word as usize] = json!({"value": inputs.len(), "offset": 0});
        input_ports.push(json!({"name": format!("in{}v{word}", inputs.len()), "dtype": "RawUint64",
            "shape": [1], "mutable": false, "host_updated": true}));
    }
    json!({
        "entry": {"call": entry},
        "role": format!("callee{callee}"),
        "bucket": record,
        "inputs": input_ports,
        "outputs": ports(outputs, "out"),
        "arguments": arguments,
        "scratch_bytes": 0,
        "inner_widths": widths.iter().copied().collect::<Vec<_>>(),
        "dense_attention": trace.dense_attention,
        "source_conditions": [],
        "clusters_per_chip": 1,
    })
}

/// Slot of one access width in [`BufferTrace::writes`].
fn width_slot(len: u64) -> usize {
    match len { 2 => 1, 4 => 2, 8 => 3, _ => 0 }
}

/// Element width of a port from the bytes written per access width.
fn element_width(writes: [u64; 4]) -> u32 {
    [(1usize, 2u32), (2, 4), (3, 8)].into_iter().filter(|&(slot, _)| writes[slot] > 0)
        .max_by_key(|&(slot, _)| writes[slot]).map_or(1, |(_, width)| width)
}

/// Byte extent of one address word in one bucket: the traced range, widened
/// to the file tensor a file-backed read-only word lies in.
fn extent(bucket: &ObservedBucket, word: u32, buffer: &BufferTrace) -> (i64, i64) {
    let address = bucket.words[word as usize] as i64;
    match bucket.files.get(&word) {
        Some(file) if buffer.written.is_none() => {
            let (start, end) = (file.guest.0 as i64 - address, file.guest.1 as i64 - address);
            (start.min(buffer.lo), end.max(buffer.hi))
        }
        _ => (buffer.lo, buffer.hi),
    }
}

/// Convert a serde JSON value into the FXB JSON value of a prepared stage.
pub fn json_value(value: &Value) -> Result<JsonValue, String> {
    crate::descriptor::json(value)
}

/// Manifest identity of an FXB the gateway compiles for its own loader.
pub fn gateway_identity(name: &str) -> crate::manifest::ManifestIdentity {
    use polytime_machine_npu::model_binary::{FxbVersion, ParallelConfig};
    let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos()).unwrap_or(0);
    crate::manifest::ManifestIdentity {
        uuid: format!("{:032x}", clock ^ (u128::from(std::process::id()) << 96)),
        created_at: utc((clock / 1_000_000_000) as i64),
        engine_version: FxbVersion { version: String::from(env!("CARGO_PKG_VERSION")),
            revision: String::from("polytime-gateway") },
        compiler_revision: String::from("polytime-source"),
        hub_repo_id: name.to_owned(),
        parallel_config: ParallelConfig { tensor_parallel_size: 1, pipeline_parallel_size: 1 },
        extras: BTreeMap::new(),
    }
}

/// ISO 8601 UTC spelling of a Unix second (proleptic Gregorian calendar).
fn utc(seconds: i64) -> String {
    let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", second / 3600, second / 60 % 60, second % 60)
}
