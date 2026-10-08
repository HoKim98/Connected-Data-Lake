//! Candidate callees of one PolyASM image and the trace of their warm-up
//! calls over the lifted records.
//!
//! - [`candidates`] reads which callees of a [`SourcePlan`] reach the device: a
//!   closure that passes the static portability scan takes the port class under
//!   its argument protocol ([`Protocol`]); one that holds the linear admission
//!   takes the linear class. A placement hint marks a candidate and orders it
//!   first; it selects nothing.
//! - [`Tracer::trace`] runs one warm-up call of a candidate over its lifted
//!   records ([`crate::lift`]) with the machine's own meaning of every row
//!   (`crate::lift::eval`), over a private overlay of the live guest memory.
//!   Every value carries the argument word it addresses through: the argument
//!   registers or array words the call enters with (every one whose value names
//!   guest memory, a result pointer its callees keep for it included), and
//!   every pointer the call loads through one of them at a fixed place
//!   ([`Path::Field`]). Memory keeps that word per pointer-wide cell: a store
//!   leaves each cell of its value tagged with its lane (a vector carrying two
//!   structure words tags two cells), and a bulk copy leaves each cell it moves
//!   from an argument word that word's field, so a structure copied field by
//!   field, by vectors or in bulk, through spills and nested calls, still names
//!   its argument word. A loop nest whose trip counts and addresses are affine
//!   in its counters and in values known as it starts (a map or a reduction of
//!   the raised IR) stands in for its iterations by the ranges its index maps
//!   reach; the values it writes stay unknown, and a call whose control or
//!   addresses read an unknown value runs again with every nest evaluated.
//!   Allocations through the language allocator ABI are fresh buffers of the
//!   call. The replay of a call holds its operator rows, the stores of its own
//!   code and its allocations; a copy that moves host bytes or bytes a row
//!   wrote replays as one `Convert` row of bytes.
//! - [`FileRegion`] maps guest bytes the guest read through a host call to
//!   their [`Origin`]; a read-only buffer whose bytes equal an object span the
//!   warm-up read is that object's span ([`identity_backing`]).
//! - [`StagePlan::derive`] turns the traced calls of one callee into one stage
//!   per bucket: one port per buffer, sized by the callee's widest bucket, the
//!   value words as compiled immediates.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::{
    access::{Affine, Evolution, Term},
    calls::{self, Allocator, Effect},
    eval,
    ir::{self, Bin, Callee, Kind, Loop, Node, Region, Stmt, Un, V},
    raise::{self, Class, Combiner},
    ssa,
};
use polyasm_format::{
    executable::Opcode, ir::Architecture, syscall::PointerWidth,
};
use polytime::RuntimeImage;
use serde_json::{Value, json};

use crate::compiler::native_matmul::{MatmulArguments, MatrixOutput};
use crate::compiler::source::{MarkedCallsite, SourcePlan};

// ---------------------------------------------------------------------------
// Hints and candidates

/// True when some direct call of the image carries a placement hint naming
/// `architecture`.
pub fn carries_hint(image: &RuntimeImage, architecture: Architecture) -> bool {
    let program = image.program();
    for record in program.records() {
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        for index in 0..function.count {
            let Some(step) = function
                .first
                .checked_add(index)
                .and_then(|at| program.at(at))
            else {
                continue;
            };
            if step.requested.architecture() == Some(architecture)
                && matches!(
                    step.opcode,
                    Opcode::Call
                        | Opcode::Call1
                        | Opcode::Call2
                        | Opcode::Call3
                        | Opcode::Call4
                        | polyasm_format::operator_rows!()
                )
            {
                return true;
            }
        }
    }
    false
}

/// How a candidate callee reaches the device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CalleeClass {
    /// The closure passes the static portability scan: one stage per traced
    /// bucket, one port per buffer.
    Port,
    /// The closure runs over the whole guest linear block at the CPU's
    /// addresses ([`SourcePlan::linear_admission`], `crate::compiler::linear`).
    Linear,
}

/// How a call site hands its arguments to a bound entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    /// The callee's one parameter names an array of argument words.
    Words,
    /// The integer argument registers the callee declares, with the guest
    /// stack pointer.
    Registers,
}

impl Protocol {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Words => "words",
            Self::Registers => "registers",
        }
    }
}

/// One candidate callee whose closure passes the static portability scan or
/// the linear class.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub record: u32,
    /// The record's name, for reports.
    pub entry: String,
    pub sites: Vec<MarkedCallsite>,
    pub class: CalleeClass,
    pub protocol: Protocol,
    /// A call site of the candidate carries a placement hint.
    pub hinted: bool,
}

/// The argument protocol of `record`: the words array where it declares one
/// parameter, else its integer argument registers; `None` where it takes an
/// argument in a float register or in more integer registers than a call
/// site's host file holds, which the register protocol leaves out.
pub fn protocol(image: &RuntimeImage, record: u32) -> Option<Protocol> {
    use polyasm_format::executable::{INTEGER_ARGUMENT_REGISTERS, ScalarType};
    let function = image.program().function_by_record(record)?;
    let float = |ty: ScalarType| {
        matches!(
            ty,
            ScalarType::F16
                | ScalarType::F32
                | ScalarType::F64
                | ScalarType::F128
        )
    };
    if function.params.len() == 1 && !float(function.params[0].ty) {
        return Some(Protocol::Words);
    }
    if function.params.iter().any(|param| float(param.ty)) {
        return None;
    }
    let integers = function
        .params
        .iter()
        .map(|param| if param.ty == ScalarType::I128 { 2 } else { 1 })
        .sum::<usize>()
        .min(INTEGER_ARGUMENT_REGISTERS);
    (integers <= polytime_machine_host::consts::HOST_CALL_WIDTH)
        .then_some(Protocol::Registers)
}

/// Candidate callees of the roots of `source` whose closures pass
/// [`SourcePlan::admissions`] (port class) or [`SourcePlan::linear_admission`]
/// (linear class), and the reason each other root keeps its CPU body.
pub fn candidates(
    image: &RuntimeImage,
    source: &SourcePlan,
) -> Result<(Vec<Candidate>, Vec<(u32, String)>), String> {
    let mut admitted = Vec::new();
    let mut kept = Vec::new();
    for admission in source.admissions(image)? {
        let record = admission.root_record;
        let class = match admission.issues.first() {
            None => CalleeClass::Port,
            Some(issue) => {
                match SourcePlan::linear_admission(image, &admission) {
                    Ok(()) => CalleeClass::Linear,
                    Err(linear) => {
                        kept.push((
                            record,
                            format!(
                                "{} at {}:{} ({:?}); linear class: {linear}",
                                issue.reason,
                                issue.record,
                                issue.pc,
                                issue.opcode
                            ),
                        ));
                        continue;
                    }
                }
            }
        };
        let protocol = match (class, protocol(image, record)) {
            (CalleeClass::Linear, _) => Protocol::Registers,
            (CalleeClass::Port, Some(protocol)) => protocol,
            (CalleeClass::Port, None) => {
                kept.push((record, String::from(
                    "a float argument or an integer argument past the host file stays outside the call protocol")));
                continue;
            }
        };
        let sites = source.calls_into(record).copied().collect::<Vec<_>>();
        let hinted = sites.iter().any(|site| site.carries_hint);
        admitted.push(Candidate {
            record,
            entry: image.record_name(record).unwrap_or("").to_owned(),
            sites,
            class,
            protocol,
            hinted,
        });
    }
    for (record, reason) in &kept {
        ::wasm_direct_core::tracing::debug!(
            "Polytime keeps root {record} ({}) on the CPU: {reason}",
            image.record_name(*record).unwrap_or("")
        );
    }
    Ok((admitted, kept))
}

// ---------------------------------------------------------------------------
// Argument words

/// Where one argument word of a call lives.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Path {
    /// Integer argument register `n` as the call enters (register protocol).
    Register(u8),
    /// Word `n` of the argument array register 0 names (words protocol).
    Slot(u32),
    /// `bytes` little-endian bytes at `offset` past the address the argument
    /// word `parent` holds.
    Field { parent: u32, offset: i64, bytes: u8 },
}

impl Path {
    pub fn json(&self) -> Value {
        match *self {
            Self::Register(register) => json!({"register": register}),
            Self::Slot(slot) => json!({"slot": slot}),
            Self::Field {
                parent,
                offset,
                bytes,
            } => json!({"parent": parent, "offset": offset, "bytes": bytes}),
        }
    }
}

/// The words of one call along `paths`: argument registers or array words
/// from `file` (`file[0]` names the array of a words-protocol call), fields
/// read from guest memory `[memory, memory + capacity)`. `None` where a field
/// lies outside guest memory.
///
/// # Safety
/// `memory` names `capacity` readable bytes.
pub unsafe fn resolve(
    paths: &[Path],
    protocol: Protocol,
    file: &[u64],
    memory: *const u8,
    capacity: u64,
) -> Option<Vec<u64>> {
    let read = |at: u64, bytes: u8| -> Option<u64> {
        let end = at.checked_add(u64::from(bytes))?;
        if end > capacity || bytes > 8 {
            return None;
        }
        let mut held = [0u8; 8];
        // SAFETY: the range lies inside guest memory.
        unsafe {
            core::ptr::copy_nonoverlapping(
                memory.add(at as usize),
                held.as_mut_ptr(),
                usize::from(bytes),
            )
        };
        Some(u64::from_le_bytes(held))
    };
    let mut words = Vec::with_capacity(paths.len());
    for path in paths {
        words.push(match *path {
            Path::Register(register) => *file.get(usize::from(register))?,
            Path::Slot(slot) => match protocol {
                Protocol::Words => {
                    read(file.first()?.checked_add(u64::from(slot) * 8)?, 8)?
                }
                Protocol::Registers => return None,
            },
            Path::Field {
                parent,
                offset,
                bytes,
            } => {
                let base = *words.get(parent as usize)?;
                read((base as i64).checked_add(offset)? as u64, bytes)?
            }
        });
    }
    Some(words)
}

/// Where each word along `paths` lives in guest memory: the address and
/// byte width of an array word or a field, `None` for an argument register.
/// `words` holds the words of one call along the same paths; `words_at` the
/// array address of a words-protocol call.
pub fn locations(
    paths: &[Path],
    words: &[u64],
    words_at: u64,
) -> Vec<Option<(u64, u8)>> {
    paths
        .iter()
        .map(|path| match *path {
            Path::Register(_) => None,
            Path::Slot(slot) => {
                Some((words_at.wrapping_add(u64::from(slot) * 8), 8))
            }
            Path::Field {
                parent,
                offset,
                bytes,
            } => words.get(parent as usize).map(|&base| {
                ((base as i64).wrapping_add(offset) as u64, bytes)
            }),
        })
        .collect()
}

/// A set of argument word indices.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mask(Vec<u64>);

impl Mask {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn of(indices: impl IntoIterator<Item = u32>) -> Self {
        let mut mask = Self::new();
        for index in indices {
            mask.insert(index);
        }
        mask
    }

    pub fn contains(&self, index: u32) -> bool {
        self.0
            .get((index / 64) as usize)
            .is_some_and(|word| word >> (index % 64) & 1 == 1)
    }

    pub fn insert(&mut self, index: u32) {
        let at = (index / 64) as usize;
        if self.0.len() <= at {
            self.0.resize(at + 1, 0);
        }
        self.0[at] |= 1 << (index % 64);
    }

    pub fn remove(&mut self, index: u32) {
        if let Some(word) = self.0.get_mut((index / 64) as usize) {
            *word &= !(1 << (index % 64));
        }
        self.trim();
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// The set without `index`.
    pub fn without(&self, index: u32) -> Self {
        let mut mask = self.clone();
        mask.remove(index);
        mask
    }

    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().enumerate().flat_map(|(at, &word)| {
            (0..64u32)
                .filter(move |bit| word >> bit & 1 == 1)
                .map(move |bit| at as u32 * 64 + bit)
        })
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|&word| word == 0)
    }

    /// The bit words, lowest first: the set's spelling in a bucket key.
    pub fn words(&self) -> &[u64] {
        &self.0
    }

    pub(crate) fn from_words(words: &[u64]) -> Self {
        let mut mask = Self(words.to_vec());
        mask.trim();
        mask
    }
}

/// Values of the bucket-key words of one call, in word order.
pub fn bucket_key(words: &[u64], values: &Mask) -> Vec<u64> {
    values
        .iter()
        .filter_map(|index| words.get(index as usize).copied())
        .collect()
}

/// Whether `other` takes the path of `base` at another value of `word`: the
/// same argument words, and every value word either trace reads, `word`
/// aside, at the same value. A word one trace reads as a value and the other
/// leaves as an address its memory extent names holds one value in both.
pub fn same_path(
    base: &ObservedBucket,
    other: &ObservedBucket,
    word: u32,
) -> bool {
    other.trace.paths == base.trace.paths
        && base
            .trace
            .values
            .iter()
            .chain(other.trace.values.iter())
            .filter(|&index| index != word)
            .all(|index| {
                base.words.get(index as usize)
                    == other.words.get(index as usize)
            })
}

// ---------------------------------------------------------------------------
// The trace

/// What one traced call did to the bytes one argument word names. Offsets are
/// bytes relative to the word's value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct BufferTrace {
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
        Self {
            lo: i64::MAX,
            hi: i64::MIN,
            host: None,
            written: None,
            dense: false,
            reread: false,
            writes: [0; 4],
        }
    }
}

/// One buffer the call allocated through the language allocator ABI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FreshTrace {
    pub bytes: u64,
    pub align: u64,
    /// Bytes the call wrote, from the buffer start.
    pub written: Option<(u64, u64)>,
    /// The call returned the buffer to the allocator.
    pub freed: bool,
    /// The argument word and offset whose bytes hold the buffer's address as
    /// the call returns: a buffer the caller receives.
    pub held: Option<(u32, i64)>,
    /// The allocation and offset whose bytes hold the buffer's address as the
    /// call returns: a buffer the caller receives through a buffer it
    /// receives.
    pub inside: Option<(u32, i64)>,
}

/// One allocation of a stage's call whose address the caller receives: the
/// device writes it into an output port after the guest's, which the runtime
/// places in a guest allocation, and the runtime writes the guest address
/// where the call left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FreshPort {
    /// Ordinal of the allocation among the call's allocations.
    pub allocation: usize,
    pub capacity: u64,
    pub align: u64,
    /// The argument word and offset that hold the buffer's address as the
    /// call returns.
    pub word: u32,
    pub offset: i64,
}

/// The allocations of one traced call as a stage takes them: the fresh
/// ports, the allocation table the device allocator follows in allocation
/// order (the argument word of a port, or arena bytes) and the arena bytes,
/// every size times `scale` for the class values past the traced call.
fn fresh_layout(
    trace: &CallTrace,
    scale: u64,
) -> (Vec<FreshPort>, Vec<Value>, u64) {
    // A buffer the caller receives: its address under an argument word, or
    // inside a buffer the caller receives.
    let count = trace.fresh.len();
    let mut received = vec![None::<bool>; count];
    fn receives(
        fresh: &[FreshTrace],
        at: usize,
        received: &mut [Option<bool>],
        depth: usize,
    ) -> bool {
        if let Some(known) = received[at] {
            return known;
        }
        let held = &fresh[at];
        let answer = !held.freed
            && (held.held.is_some()
                || (depth < fresh.len()
                    && held.inside.is_some_and(|(container, _)| {
                        (container as usize) < fresh.len()
                            && receives(
                                fresh,
                                container as usize,
                                received,
                                depth + 1,
                            )
                    })));
        received[at] = Some(answer);
        answer
    }
    let mut port_of = vec![None::<usize>; count];
    let mut next = 0;
    for at in 0..count {
        if receives(&trace.fresh, at, &mut received, 0) {
            port_of[at] = Some(next);
            next += 1;
        }
    }
    let mut ports = Vec::new();
    let mut table = Vec::new();
    let mut arena = 0u64;
    for (allocation, fresh) in trace.fresh.iter().enumerate() {
        let align = fresh.align.max(1);
        let capacity = fresh
            .bytes
            .max(1)
            .saturating_mul(scale.max(1))
            .next_multiple_of(align.max(8));
        // A buffer inside another names that buffer's port word.
        let place = match (port_of[allocation], fresh.held, fresh.inside) {
            (Some(_), Some(held), _) => Some(held),
            (Some(_), None, Some((container, offset))) => port_of
                [container as usize]
                .map(|port| ((trace.word_count() + port) as u32, offset)),
            _ => None,
        };
        match place {
            Some((word, offset)) => {
                table.push(json!({"port": trace.word_count() + ports.len()}));
                ports.push(FreshPort {
                    allocation,
                    capacity,
                    align,
                    word,
                    offset,
                });
            }
            None => {
                table.push(json!({"arena": capacity}));
                arena = arena
                    .next_multiple_of(align.max(16))
                    .saturating_add(capacity);
            }
        }
    }
    (ports, table, arena)
}

/// The guest memory an allocation runs over: live guest bytes.
struct LiveMemory {
    base: *mut u8,
    bytes: u64,
}

impl eval::Memory for LiveMemory {
    fn read(&mut self, at: u64, into: &mut [u8]) -> Result<(), eval::Fault> {
        if at
            .checked_add(into.len() as u64)
            .is_none_or(|end| end > self.bytes)
        {
            return Err(eval::Fault::Unknown { address: at });
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base.add(at as usize),
                into.as_mut_ptr(),
                into.len(),
            )
        };
        Ok(())
    }

    fn write(&mut self, at: u64, bytes: &[u8]) {
        if at
            .checked_add(bytes.len() as u64)
            .is_some_and(|end| end <= self.bytes)
        {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.base.add(at as usize),
                    bytes.len(),
                )
            };
        }
    }
}

/// The base a replayed address counts from: an argument word of the call
/// or one of its allocations, by ordinal.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReplayBase {
    Word(u32),
    Fresh(u32),
    /// Bytes the call reads from its own frame, the same on every call of
    /// the bucket: [`CallTrace::replay_constants`] by ordinal.
    Constant(u32),
}

/// One address a replayed event names: its base and the byte offset past it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayAddress {
    pub base: ReplayBase,
    pub offset: i64,
}

impl ReplayAddress {
    fn json(&self) -> Value {
        match self.base {
            ReplayBase::Word(word) => json!(["w", word, self.offset]),
            ReplayBase::Fresh(fresh) => json!(["f", fresh, self.offset]),
            ReplayBase::Constant(constant) => {
                json!(["c", constant, self.offset])
            }
        }
    }
}

/// One effect of a stepped call on memory that outlives its frames, in call
/// order. A call whose control and addresses read no value its operator rows
/// write is these events alone: its rows over their descriptors, the
/// stores of its own code past its frames, and its allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayEvent {
    /// One operator row: its descriptor words, and each word whose value
    /// is an address with that address.
    Row {
        row: Opcode,
        words: Vec<u64>,
        relocations: Vec<(u32, ReplayAddress)>,
    },
    /// Bytes the call's own code stores at `at`; `pointer` names the
    /// address an 8-byte or pointer-wide store writes as its value.
    Store {
        at: ReplayAddress,
        bytes: Vec<u8>,
        pointer: Option<ReplayAddress>,
    },
    /// One allocation of the call; `zeroed` where its bytes start at zero
    /// before a row or a store reads them.
    Allocate { fresh: u32, zeroed: bool },
}

impl ReplayEvent {
    fn json(&self) -> Value {
        match self {
            ReplayEvent::Row {
                row,
                words,
                relocations,
            } => json!({"row": row.tag(), "words": words,
                "relocations": relocations.iter().map(|(word, address)| {
                    let mut held = vec![json!(word)];
                    if let Value::Array(parts) = address.json() { held.extend(parts); }
                    Value::Array(held)
                }).collect::<Vec<_>>()}),
            ReplayEvent::Store { at, bytes, pointer } => {
                json!({"store": at.json(), "bytes": bytes,
                "pointer": pointer.map(|pointer| pointer.json())})
            }
            ReplayEvent::Allocate { fresh, zeroed } => {
                json!({"allocate": fresh, "zeroed": zeroed})
            }
        }
    }
}

/// One traced call of a candidate callee.
#[derive(Clone, Debug)]
pub struct CallTrace {
    pub protocol: Protocol,
    /// Where each argument word lives: roots first, then fields in canonical
    /// order.
    pub paths: Vec<Path>,
    /// Argument words the call reads.
    pub loaded: Mask,
    /// Words the call uses as values: the bucket key.
    pub values: Mask,
    /// Words the call addresses argument structures through: their fields
    /// are words of their own.
    pub structs: Mask,
    /// Address words: every word whose buffer the call accessed.
    pub buffers: BTreeMap<u32, BufferTrace>,
    pub fresh: Vec<FreshTrace>,
    /// Trip counts of the reductions of products the call stood in for: the
    /// contraction widths a lowering meets.
    pub widths: BTreeSet<u64>,
    /// The device programs the call's operator rows take
    /// (`lower::rngd::rows::Program` names).
    pub programs: BTreeSet<String>,
    /// Device staging bytes the call's operator rows take at most
    /// (`lower::rngd::rows::Forms::staging_bytes`).
    pub staging: u64,
    /// The distinct descriptor forms of the call's operator rows
    /// (`lower::rngd::rows::form_label`).
    pub forms: BTreeSet<String>,
    /// Statements of the call, stood-in nests counted by their iterations.
    pub steps: u64,
    /// Statements the trace evaluated.
    pub evaluated: u64,
    /// Nests the trace stood in for by their index maps.
    pub skipped: u64,
    /// The call as its replay events, or why its effects leave them.
    pub replay: Result<Vec<ReplayEvent>, String>,
    /// The frame bytes replayed rows read, by [`ReplayBase::Constant`]
    /// ordinal.
    pub replay_constants: Vec<Vec<u8>>,
}

impl CallTrace {
    pub fn word_count(&self) -> usize {
        self.paths.len()
    }

    /// The address words.
    pub fn addresses(&self) -> Mask {
        Mask::of(self.buffers.keys().copied())
    }

    /// The value words: the bucket key.
    pub fn values(&self) -> Mask {
        self.values.clone()
    }
}

/// How [`Tracer::run`] steps one call.
#[derive(Copy, Clone, Debug, Default)]
pub struct TraceMode {
    /// Every nest runs its iterations, so the call leaves the bytes its CPU
    /// body leaves.
    pub reference: bool,
}

/// What one call enters with.
#[derive(Copy, Clone, Debug)]
pub struct Entry<'a> {
    pub protocol: Protocol,
    /// Words protocol: the array's words; register protocol: the integer
    /// registers as the call enters.
    pub file: &'a [u64],
    /// Words protocol: the guest address of the array.
    pub words_at: u64,
    /// Register protocol: the guest stack pointer.
    pub stack: u64,
}

/// One loop of a stood-in nest: its trip as `first + step·i compare bound`
/// (or `bound compare first + step·i`), checked after each iteration.
#[derive(Clone, Debug)]
struct Trip {
    id: u32,
    /// Position of the enclosing loop in the nest.
    parent: Option<usize>,
    first: Affine,
    step: i64,
    compare: Bin,
    bound: Affine,
    counter_left: bool,
    /// Statements of this loop's own body.
    own: u64,
    /// The loop folds a product by addition: a contraction.
    contraction: bool,
}

/// A loop nest the trace stands in for by its index maps.
#[derive(Clone, Debug)]
struct Skip {
    loops: Vec<Trip>,
    /// (write, bytes, address form) of every access of the nest.
    accesses: Vec<(bool, u8, Affine)>,
    /// The exit the nest leaves through.
    normal: usize,
    /// Each carried slot's leaving value over the root counter and values
    /// known at entry; `None` for a value of the iterations.
    leaves: Vec<Option<Affine>>,
    /// The nest moves the bytes it loads to where it stores them, one load
    /// and one store of one width over loops whose trips read no counter of
    /// another: (the load's access, the store's access) in `accesses`.
    copy: Option<(usize, usize)>,
}

/// One call of a contraction leaf: Y[rows, outputs] of X[rows, input stride]
/// and W[outputs, weight stride] over `columns`, at its guest addresses.
struct LeafCall {
    rows: u64,
    outputs: u64,
    columns: u64,
    input_stride: u64,
    weight_stride: u64,
    input: u64,
    weights: u64,
    written: u64,
    element: u64,
    input_bytes: u64,
    weight_bytes: u64,
    output_bytes: u64,
}

impl LeafCall {
    /// The call its argument values name; `None` where one is unknown, an
    /// extent is empty or a byte count leaves 64 bits.
    fn of(
        leaf: MatmulArguments,
        output: MatrixOutput,
        known: &dyn Fn(u32) -> Option<u64>,
    ) -> Option<Self> {
        let (rows, outputs, columns) = (
            known(leaf.rows)?,
            known(leaf.outputs)?,
            known(leaf.columns)?,
        );
        if rows == 0 || outputs == 0 || columns == 0 {
            return None;
        }
        let input_stride = match leaf.input_stride {
            Some(slot) => known(slot)?,
            None => columns,
        };
        let weight_stride = match leaf.weight_stride {
            Some(slot) => known(slot)?,
            None => columns,
        };
        let element = match output {
            MatrixOutput::F32 => 4,
            MatrixOutput::Bf16 => 2,
        };
        let span = |count: u64, stride: u64| {
            (count - 1)
                .checked_mul(stride)?
                .checked_add(columns)?
                .checked_mul(2)
        };
        Some(Self {
            rows,
            outputs,
            columns,
            input_stride,
            weight_stride,
            input: known(leaf.input)?,
            weights: known(leaf.weights)?,
            written: known(leaf.output)?,
            element,
            input_bytes: span(rows, input_stride)?,
            weight_bytes: span(outputs, weight_stride)?,
            output_bytes: rows.checked_mul(outputs)?.checked_mul(element)?,
        })
    }
}

/// The lifted records of one image and what the trace stands in for.
pub struct Tracer {
    regions: BTreeMap<u32, Region>,
    entries: BTreeMap<u32, u32>,
    allocators: BTreeMap<u32, Allocator>,
    effects: BTreeMap<u32, Effect>,
    /// Integer argument registers each record reads as it enters.
    reads: BTreeMap<u32, Vec<bool>>,
    /// Program indices of the loads at a fixed place past their base.
    fields: BTreeMap<u32, BTreeSet<u32>>,
    skips: BTreeMap<(u32, u32), Skip>,
    /// Statements inside each record's own stood-in nests.
    work: BTreeMap<u32, u64>,
    /// Statements inside each record's own loops.
    looped: BTreeMap<u32, u64>,
    callees: BTreeMap<u32, BTreeSet<u32>>,
    /// The BF16 contraction leaves (`native_matmul::find_leaves`): their
    /// argument slots and output element.
    contractions: BTreeMap<u32, (MatmulArguments, MatrixOutput)>,
    /// The operator entries (`math::kernel`): each call is one operator
    /// row over the descriptor its first argument names.
    operators: BTreeMap<u32, Opcode>,
    data_end: u64,
    pointer: u8,
}

/// Why a walk stops.
enum Stop {
    /// Control or an address reads a value of a stood-in nest.
    Opaque,
    Fail(String),
}

impl From<String> for Stop {
    fn from(reason: String) -> Self {
        Self::Fail(reason)
    }
}

impl Tracer {
    /// The tracer of `image`: every record lifted, every nest its raised form
    /// lets the trace stand in for.
    pub fn new(image: &RuntimeImage) -> Result<Self, String> {
        let program = image.program();
        let (regions, _) = ssa::lift_all(program);
        let names = |record: u32| image.record_name(record).map(str::to_owned);
        let effects = calls::effects(&regions, &names);
        let parameters = raise::parameters(program, &regions);
        let allocators = regions
            .keys()
            .filter_map(|&record| {
                image
                    .record_name(record)
                    .and_then(calls::allocator)
                    .map(|kind| (record, kind))
            })
            .collect();
        let mut fields = BTreeMap::new();
        let mut skips = BTreeMap::new();
        let mut work = BTreeMap::new();
        let mut looped = BTreeMap::new();
        let mut callees = BTreeMap::new();
        for (&record, region) in &regions {
            let mut evolution = Evolution::new(region);
            let mut fixed = BTreeSet::new();
            let mut called = BTreeSet::new();
            region.walk(|statement, _| match &statement.kind {
                Kind::Load { address, .. } => {
                    let form = evolution.evolve(*address);
                    let bases = form
                        .terms
                        .iter()
                        .filter(|(term, _)| matches!(term, Term::Value(_)))
                        .count();
                    if form
                        .terms
                        .keys()
                        .all(|term| matches!(term, Term::Value(_)))
                        && bases <= 1
                    {
                        fixed.insert(statement.at);
                    }
                }
                Kind::Call {
                    callee: Callee::Record(callee),
                    ..
                } => {
                    called.insert(*callee);
                }
                _ => {}
            });
            fields.insert(record, fixed);
            callees.insert(record, called);
            let answered = raise::answers(program, record);
            let raised = raise::raise(region, &effects, &parameters, &answered);
            let mut own_work = 0;
            for nest in &raised.nests {
                if let Some(skip) =
                    stand_in(region, &mut evolution, &raised, nest.id, &effects)
                {
                    if nest.parent.is_none_or(|parent| {
                        !skips.contains_key(&(record, parent))
                    }) {
                        own_work +=
                            skip.loops.iter().map(|trip| trip.own).sum::<u64>();
                    }
                    skips.insert((record, nest.id), skip);
                }
            }
            work.insert(record, own_work);
            let mut inside = 0;
            region.walk(|_, depth| {
                if depth > 0 {
                    inside += 1
                }
            });
            looped.insert(record, inside);
        }
        let reads = parameters
            .into_iter()
            .map(|(record, read)| {
                (record, read.into_iter().take(ir::REGISTERS).collect())
            })
            .collect();
        let contractions = crate::compiler::native_matmul::find_leaves(image)
            .into_iter()
            .map(|leaf| (leaf.record, (leaf.arguments, leaf.output)))
            .collect();
        let operators = crate::compiler::lower::rngd::rows::entries(
            image,
            program.records(),
        )
        .into_iter()
        .map(|entry| (entry.record, entry.row))
        .collect();
        Ok(Self {
            entries: eval::entries(program),
            regions,
            allocators,
            effects,
            reads,
            fields,
            skips,
            work,
            looped,
            callees,
            contractions,
            operators,
            data_end: image.data().len() as u64,
            pointer: if image.pointer_width() == PointerWidth::Bits32 {
                4
            } else {
                8
            },
        })
    }

    /// Whether `record` holds a lifted form.
    pub fn lifted(&self, record: u32) -> bool {
        self.regions.contains_key(&record)
    }

    /// Allocate `bytes` at `align` in live guest memory through the image's
    /// own allocator entry point, its frames below `stack`. Answers the guest
    /// address; an allocator that asks the host (a heap that grows) answers
    /// the fault.
    ///
    /// # Safety
    ///
    /// `memory` holds `capacity` guest bytes no other thread changes during
    /// the call.
    pub unsafe fn allocate(
        &self,
        bytes: u64,
        align: u64,
        stack: u64,
        memory: *mut u8,
        capacity: u64,
    ) -> Result<u64, String> {
        let record = self
            .allocators
            .iter()
            .find(|(_, kind)| **kind == Allocator::Alloc)
            .map(|(&record, _)| record)
            .ok_or("the image holds no allocator entry point")?;
        let mut live = LiveMemory {
            base: memory,
            bytes: capacity,
        };
        let mut arguments = vec![0u128; ir::FILE];
        arguments[0] = u128::from(bytes);
        arguments[1] = u128::from(align);
        arguments[usize::from(ir::STACK)] = u128::from(stack);
        let mut evaluator = eval::Evaluator {
            regions: &self.regions,
            entries: &self.entries,
            memory: &mut live,
            budget: ALLOCATION_STATEMENTS,
            depth: 0,
            counted: None,
        };
        let answered = evaluator
            .call(record, &arguments)
            .map_err(|fault| format!("guest allocation: {fault:?}"))?;
        let address = answered.first().copied().unwrap_or(0) as u64;
        if address == 0 {
            return Err("the guest allocator answers no buffer".into());
        }
        Ok(address)
    }

    /// What `record` does beyond computing its answer.
    pub fn effect(&self, record: u32) -> Option<Effect> {
        self.effects.get(&record).copied()
    }

    /// Whether `record` is a language allocator entry point.
    pub fn allocates(&self, record: u32) -> bool {
        self.allocators.contains_key(&record)
    }

    /// Statements inside the nests of `record` the trace stands in for: the
    /// work its own loops do over affine index maps.
    pub fn work(&self, record: u32) -> u64 {
        self.work.get(&record).copied().unwrap_or(0)
    }

    /// Statements inside the loops of `record`: the work its own loop nests
    /// repeat.
    pub fn looped(&self, record: u32) -> u64 {
        self.looped.get(&record).copied().unwrap_or(0)
    }

    /// Records `record` calls directly.
    pub fn callees(&self, record: u32) -> impl Iterator<Item = u32> + '_ {
        self.callees.get(&record).into_iter().flatten().copied()
    }

    /// Step `record` over the guest memory `[guest, guest + guest_bytes)`.
    ///
    /// # Safety
    /// The guest memory stays mapped and unwritten for the duration.
    pub unsafe fn trace(
        &self,
        record: u32,
        entry: &Entry<'_>,
        guest: *const u8,
        guest_bytes: u64,
    ) -> Result<CallTrace, String> {
        unsafe {
            self.run(
                record,
                entry,
                guest,
                guest_bytes,
                TraceMode::default(),
                &[],
                &[],
            )
        }
        .map(|(trace, _)| trace)
    }

    /// Step one call as [`Self::trace`] does under `mode`, and answer the
    /// bytes of each guest range `(offset, length)` of `results` as the call
    /// left them. Each `(offset, bytes)` of `preset` stands in the call's
    /// view of guest memory before it enters, as host bytes of the call: a
    /// private copy shared across calls takes another argument word this way.
    ///
    /// # Safety
    /// As [`Self::trace`].
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one independent input of this step, and a \
                  bundle of them would only rename them"
    )]
    pub unsafe fn run(
        &self,
        record: u32,
        entry: &Entry<'_>,
        guest: *const u8,
        guest_bytes: u64,
        mode: TraceMode,
        results: &[(u64, u64)],
        preset: &[(u64, Vec<u8>)],
    ) -> Result<(CallTrace, Vec<Vec<u8>>), String> {
        let mut skip = !mode.reference;
        loop {
            let mut walker =
                Walker::new(self, entry, guest, guest_bytes, skip)?;
            for (at, bytes) in preset {
                walker.shadow.preset(*at, bytes);
            }
            match walker.enter(record, entry) {
                Ok(()) => {
                    let mut left = Vec::with_capacity(results.len());
                    for &(offset, length) in results {
                        let length = usize::try_from(length)
                            .map_err(|_| "result range exceeds host width")?;
                        let mut bytes = vec![0u8; length];
                        walker.shadow.read(offset, &mut bytes);
                        left.push(bytes);
                    }
                    return Ok((walker.finish(record), left));
                }
                Err(Stop::Opaque) if skip => skip = false,
                Err(Stop::Opaque) => {
                    return Err(String::from(
                        "control reads a value no evaluation computed",
                    ));
                }
                Err(Stop::Fail(reason)) => return Err(reason),
            }
        }
    }
}

/// The conjuncts of a predicate.
fn conjuncts(region: &Region, value: V, into: &mut Vec<V>) {
    match region.node(value) {
        Node::Bin(Bin::And64 | Bin::And32, left, right) => {
            conjuncts(region, left, into);
            conjuncts(region, right, into);
        }
        _ => into.push(value),
    }
}

/// The statement list holding loop `id`, with the loop's position in it.
fn holder(statements: &[Stmt], id: u32) -> Option<(&[Stmt], &Loop)> {
    for statement in statements {
        if let Kind::Loop(looped) = &statement.kind {
            if looped.id == id {
                return Some((statements, looped));
            }
            if let Some(found) = holder(&looped.body, id) {
                return Some(found);
            }
        }
    }
    None
}

/// Whether `form` reads only counters and values standing outside scope
/// `scope`: values the nest's start knows.
fn known_at_entry(region: &Region, form: &Affine, scope: u32) -> bool {
    form.terms.keys().all(|term| match term {
        Term::Counter(_) => true,
        Term::Value(value) => {
            !region.within(region.scopes[*value as usize], scope)
        }
    })
}

/// The trip of one loop as an affine comparison of its counter.
fn trip_of(
    region: &Region,
    evolution: &mut Evolution<'_>,
    looped: &Loop,
    scope: u32,
) -> Option<(Affine, i64, Bin, Affine, bool)> {
    let mut conditions = Vec::new();
    conjuncts(region, looped.continues, &mut conditions);
    let [condition] = conditions.as_slice() else {
        return None;
    };
    let Node::Bin(compare, left, right) = region.node(*condition) else {
        return None;
    };
    if !matches!(
        compare,
        Bin::Ult32
            | Bin::Ult64
            | Bin::Ule32
            | Bin::Ule64
            | Bin::Slt32
            | Bin::Slt64
            | Bin::Sle32
            | Bin::Sle64
            | Bin::Ne32
            | Bin::Ne64
            | Bin::Ugt32
            | Bin::Ugt64
            | Bin::Sgt32
            | Bin::Sgt64
            | Bin::Uge32
            | Bin::Uge64
            | Bin::Sge32
            | Bin::Sge64
    ) {
        return None;
    }
    let (a, b) = (evolution.evolve(left), evolution.evolve(right));
    let (counted, other, counter_left) =
        match (a.stride(looped.id), b.stride(looped.id)) {
            (0, 0) => return None,
            (_, 0) => (a, b, true),
            (0, _) => (b, a, false),
            _ => return None,
        };
    let step = counted.stride(looped.id);
    let mut first = counted;
    first.terms.remove(&Term::Counter(looped.id));
    if !known_at_entry(region, &first, scope)
        || !known_at_entry(region, &other, scope)
    {
        return None;
    }
    Some((first, step, compare, other, counter_left))
}

/// Statements of one loop's own body, nested loop bodies left out.
fn own_statements(body: &[Stmt]) -> u64 {
    body.len() as u64
}

/// Whether loop `id` folds a product by addition.
fn contraction(region: &Region, raised: &raise::Raised, id: u32) -> bool {
    raised
        .nests
        .iter()
        .find(|nest| nest.id == id)
        .is_some_and(|nest| {
            nest.reductions.iter().any(|reduction| {
                matches!(
                    reduction.combiner,
                    Combiner::Op(
                        Bin::FAdd32 | Bin::FAdd64 | Bin::Add32 | Bin::Add64
                    )
                ) && matches!(
                    region.node(reduction.value),
                    Node::Bin(
                        Bin::FMul32 | Bin::FMul64 | Bin::Mul32 | Bin::Mul64,
                        ..
                    ) | Node::Madd { .. }
                )
            })
        })
}

/// The stand-in of loop `id` of `region`: a map or reduction nest whose
/// loops count affine trips, whose accesses are affine in counters and in
/// values known at its start, which calls only elemental records and leaves
/// through one exit.
fn stand_in(
    region: &Region,
    evolution: &mut Evolution<'_>,
    raised: &raise::Raised,
    id: u32,
    effects: &BTreeMap<u32, Effect>,
) -> Option<Skip> {
    let nest = raised.nests.iter().find(|nest| nest.id == id)?;
    if !matches!(nest.class, Class::Map | Class::Reduce) {
        return None;
    }
    if nest.accesses.iter().any(|access| access.indirect) {
        return None;
    }
    let (siblings, looped) = holder(&region.body, id)?;
    let scope = id + 1;
    // The nest's loops, outer first.
    let mut order = vec![(looped, None::<usize>)];
    let mut at = 0;
    while at < order.len() {
        let (current, _) = order[at];
        for statement in &current.body {
            if let Kind::Loop(inner) = &statement.kind {
                order.push((inner, Some(at)));
            }
        }
        at += 1;
    }
    let inside = order
        .iter()
        .map(|(looped, _)| looped.id)
        .collect::<BTreeSet<_>>();
    let mut loops = Vec::new();
    for &(current, parent) in &order {
        let child = raised.nests.iter().find(|nest| nest.id == current.id)?;
        if !matches!(child.class, Class::Map | Class::Reduce) {
            return None;
        }
        let (first, step, compare, bound, counter_left) =
            trip_of(region, evolution, current, scope)?;
        loops.push(Trip {
            id: current.id,
            parent,
            first,
            step,
            compare,
            bound,
            counter_left,
            own: own_statements(&current.body),
            contraction: contraction(region, raised, current.id),
        });
    }
    // Every statement of the nest: affine accesses, elemental calls.
    let mut accesses = Vec::new();
    let mut fine = true;
    let mut moved = Vec::new();
    looped_statements(&looped.body, &mut |statement| match &statement.kind {
        Kind::Load { mem, address, .. } | Kind::Store { mem, address, .. } => {
            let form = evolution.evolve(*address);
            if !known_at_entry(region, &form, scope) {
                fine = false;
            }
            moved.push((
                accesses.len(),
                statement.when,
                statement.kind.clone(),
            ));
            accesses.push((
                matches!(statement.kind, Kind::Store { .. }),
                mem.bytes,
                form,
            ));
        }
        Kind::Call {
            callee: Callee::Record(callee),
            ..
        } => {
            if effects.get(callee) != Some(&Effect::Elemental) {
                fine = false;
            }
        }
        Kind::Def(_) | Kind::Trap | Kind::Loop(_) => {}
        _ => fine = false,
    });
    if !fine {
        return None;
    }
    // The exit the nest leaves through: the one no trap after it selects.
    let traps = siblings
        .iter()
        .filter(|statement| matches!(statement.kind, Kind::Trap))
        .map(|statement| statement.when)
        .collect::<Vec<_>>();
    let normal = (0..looped.exits.len())
        .filter(|&ordinal| {
            !traps.iter().any(|&when| {
                raise::selects(region, when, looped.which, ordinal, 4)
            })
        })
        .collect::<Vec<_>>();
    let [normal] = normal.as_slice() else {
        return None;
    };
    let leaves = looped.exits[*normal]
        .values
        .iter()
        .map(|&value| {
            let form = evolution.evolve(value);
            form.terms
                .keys()
                .all(|term| match term {
                    Term::Counter(counter) => {
                        *counter == id || !inside.contains(counter)
                    }
                    Term::Value(value) => {
                        !region.within(region.scopes[*value as usize], scope)
                    }
                })
                .then_some(form)
        })
        .collect();
    // A copy: one load and one store of one width, the store's value the
    // loaded value, the store on every iteration, a rectangular nest.
    let rectangular = loops.iter().all(|trip| {
        trip.first
            .terms
            .keys()
            .chain(trip.bound.terms.keys())
            .all(|term| !matches!(term, Term::Counter(_)))
    });
    let copy = match moved.as_slice() {
        [
            (
                load,
                _,
                Kind::Load {
                    mem: read, result, ..
                },
            ),
            (
                store,
                when,
                Kind::Store {
                    mem: written,
                    value,
                    ..
                },
            ),
        ] if result == value
            && read.bytes == written.bytes
            && *when == region.one
            && rectangular
            && loops.len() < polyasm_format::operator::RANK =>
        {
            Some((*load, *store))
        }
        _ => None,
    };
    Some(Skip {
        loops,
        accesses,
        normal: *normal,
        leaves,
        copy,
    })
}

/// Every statement of a loop body and the loops inside it.
fn looped_statements(statements: &[Stmt], visit: &mut dyn FnMut(&Stmt)) {
    for statement in statements {
        visit(statement);
        if let Kind::Loop(inner) = &statement.kind {
            looped_statements(&inner.body, visit);
        }
    }
}

/// Iterations of a loop whose body runs once and repeats while
/// `first + step·i compare bound` holds after iteration `i` (operands
/// swapped where the counter stands right).
fn iterations(
    first: i128,
    step: i128,
    compare: Bin,
    bound: i128,
    counter_left: bool,
) -> Option<u64> {
    let narrow = matches!(
        compare,
        Bin::Ult32
            | Bin::Ule32
            | Bin::Slt32
            | Bin::Sle32
            | Bin::Ne32
            | Bin::Ugt32
            | Bin::Sgt32
            | Bin::Uge32
            | Bin::Sge32
    );
    let signed = matches!(
        compare,
        Bin::Slt32
            | Bin::Slt64
            | Bin::Sle32
            | Bin::Sle64
            | Bin::Sgt32
            | Bin::Sgt64
            | Bin::Sge32
            | Bin::Sge64
    );
    let domain = |value: i128| -> i128 {
        match (narrow, signed) {
            (true, true) => i128::from(value as i32),
            (true, false) => i128::from(value as u32),
            (false, true) => i128::from(value as i64),
            (false, false) => i128::from(value as u64),
        }
    };
    let (first, bound) = (domain(first), domain(bound));
    let holds = |i: i128| -> bool {
        let x = first + step * i;
        let (left, right) = if counter_left { (x, bound) } else { (bound, x) };
        match compare {
            Bin::Ult32 | Bin::Ult64 | Bin::Slt32 | Bin::Slt64 => left < right,
            Bin::Ule32 | Bin::Ule64 | Bin::Sle32 | Bin::Sle64 => left <= right,
            Bin::Ugt32 | Bin::Ugt64 | Bin::Sgt32 | Bin::Sgt64 => left > right,
            Bin::Uge32 | Bin::Uge64 | Bin::Sge32 | Bin::Sge64 => left >= right,
            Bin::Ne32 | Bin::Ne64 => left != right,
            _ => false,
        }
    };
    if !holds(0) {
        return Some(1);
    }
    if matches!(compare, Bin::Ne32 | Bin::Ne64) {
        if step == 0 || (bound - first) % step != 0 {
            return None;
        }
        let stop = (bound - first) / step;
        return (stop > 0 && stop < TRIP_LIMIT).then(|| stop as u64 + 1);
    }
    if holds(TRIP_LIMIT) {
        return None;
    }
    // The first iteration after which the condition fails.
    let (mut low, mut high) = (0i128, TRIP_LIMIT);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if holds(middle) {
            low = middle
        } else {
            high = middle
        }
    }
    Some(high as u64 + 1)
}

// ---------------------------------------------------------------------------
// The private overlay of guest memory

struct ShadowPage {
    bytes: Option<Box<[u8; PAGE as usize]>>,
    written: [u64; (PAGE / 64) as usize],
    opaque: [u64; (PAGE / 64) as usize],
}

/// Guest memory as one call sees it: a private overlay of the live guest
/// bytes, with the bytes the call wrote, the bytes of stood-in nests it
/// leaves unknown, and the argument word each stored pointer addresses
/// through.
struct Shadow {
    guest: *const u8,
    guest_bytes: u64,
    pages: BTreeMap<u64, ShadowPage>,
    /// Pointer bytes of the image: a tag stands for the pointer in the
    /// first this many bytes at its address.
    pointer: u64,
    tags: BTreeMap<u64, u32>,
    /// Pointer-wide cells a bulk copy filled with bytes the call read
    /// through an argument word: cell address → (that word's lane, the
    /// address the bytes came from). A pointer loaded there is that word's
    /// field.
    origins: BTreeMap<u64, (u32, u64)>,
}

fn set_bits(words: &mut [u64], start: usize, count: usize, on: bool) {
    let end = start + count;
    let mut bit = start;
    while bit < end {
        let (word, low) = (bit / 64, bit % 64);
        let high = (end - word * 64).min(64);
        let mask = if high - low == 64 {
            u64::MAX
        } else {
            ((1u64 << (high - low)) - 1) << low
        };
        if on {
            words[word] |= mask
        } else {
            words[word] &= !mask
        }
        bit = word * 64 + high;
    }
}

fn count_bits(words: &[u64], start: usize, count: usize) -> u64 {
    let end = start + count;
    let mut bit = start;
    let mut total = 0;
    while bit < end {
        let (word, low) = (bit / 64, bit % 64);
        let high = (end - word * 64).min(64);
        let mask = if high - low == 64 {
            u64::MAX
        } else {
            ((1u64 << (high - low)) - 1) << low
        };
        total += u64::from((words[word] & mask).count_ones());
        bit = word * 64 + high;
    }
    total
}

/// Pages of `[at, at + len)` with the in-page offset and length of each piece.
fn pieces(at: u64, len: u64) -> impl Iterator<Item = (u64, usize, usize)> {
    let end = at.saturating_add(len);
    let mut cursor = at;
    core::iter::from_fn(move || {
        if cursor >= end {
            return None;
        }
        let offset = (cursor % PAGE) as usize;
        let amount = (PAGE - cursor % PAGE).min(end - cursor) as usize;
        let piece = (cursor / PAGE, offset, amount);
        cursor += amount as u64;
        Some(piece)
    })
}

impl Shadow {
    fn guest_byte(&self, at: u64) -> u8 {
        // SAFETY: inside the live guest memory.
        if at < self.guest_bytes {
            unsafe { *self.guest.add(at as usize) }
        } else {
            0
        }
    }

    fn page(&mut self, page: u64) -> &mut ShadowPage {
        self.pages.entry(page).or_insert_with(|| ShadowPage {
            bytes: None,
            written: [0; (PAGE / 64) as usize],
            opaque: [0; (PAGE / 64) as usize],
        })
    }

    fn bytes(&mut self, page: u64) -> &mut [u8; PAGE as usize] {
        let start = page * PAGE;
        let (guest, guest_bytes) = (self.guest, self.guest_bytes);
        let held = self.page(page);
        held.bytes.get_or_insert_with(|| {
            let mut bytes = Box::new([0u8; PAGE as usize]);
            if start < guest_bytes {
                let amount = (guest_bytes - start).min(PAGE) as usize;
                // SAFETY: inside the live guest memory.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        guest.add(start as usize),
                        bytes.as_mut_ptr(),
                        amount,
                    )
                };
            }
            bytes
        })
    }

    /// Bytes `[at, at + into.len())` as the call sees them; whether any is
    /// unknown.
    fn read(&mut self, at: u64, into: &mut [u8]) -> bool {
        let mut opaque = false;
        let mut done = 0;
        for (page, offset, amount) in pieces(at, into.len() as u64) {
            match self.pages.get(&page) {
                Some(held) => {
                    opaque |= count_bits(&held.opaque, offset, amount) > 0;
                    match &held.bytes {
                        Some(bytes) => into[done..done + amount]
                            .copy_from_slice(&bytes[offset..offset + amount]),
                        None => {
                            for index in 0..amount {
                                into[done + index] = self.guest_byte(
                                    page * PAGE + (offset + index) as u64,
                                );
                            }
                        }
                    }
                }
                None if page * PAGE + (offset + amount) as u64
                    <= self.guest_bytes =>
                {
                    // SAFETY: inside the live guest memory.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            self.guest.add((page * PAGE) as usize + offset),
                            into[done..].as_mut_ptr(),
                            amount,
                        )
                    };
                }
                None => {
                    for index in 0..amount {
                        into[done + index] = self
                            .guest_byte(page * PAGE + (offset + index) as u64);
                    }
                }
            }
            done += amount;
        }
        opaque
    }

    fn write(&mut self, at: u64, bytes: &[u8], opaque: bool) {
        let mut done = 0;
        for (page, offset, amount) in pieces(at, bytes.len() as u64) {
            self.bytes(page)[offset..offset + amount]
                .copy_from_slice(&bytes[done..done + amount]);
            let held = self.page(page);
            set_bits(&mut held.written, offset, amount, true);
            set_bits(&mut held.opaque, offset, amount, opaque);
            done += amount;
        }
    }

    /// Bytes `[at, at + bytes.len())` as the call finds them on entry: its
    /// view of the guest memory, unwritten by the call.
    fn preset(&mut self, at: u64, bytes: &[u8]) {
        let mut done = 0;
        for (page, offset, amount) in pieces(at, bytes.len() as u64) {
            self.bytes(page)[offset..offset + amount]
                .copy_from_slice(&bytes[done..done + amount]);
            done += amount;
        }
    }

    /// `[at, at + len)` as a fresh buffer finds it: zero bytes the call
    /// has neither written nor left unknown, and no pointer tags.
    fn forget(&mut self, at: u64, len: u64) {
        for (page, offset, amount) in pieces(at, len) {
            if let Some(bytes) = self
                .pages
                .get_mut(&page)
                .and_then(|held| held.bytes.as_mut())
            {
                bytes[offset..offset + amount].fill(0);
            }
            if let Some(held) = self.pages.get_mut(&page) {
                set_bits(&mut held.written, offset, amount, false);
                set_bits(&mut held.opaque, offset, amount, false);
            }
        }
        self.untag(at, len);
    }

    /// `[at, at + len)` written with bytes the call leaves unknown.
    fn mark(&mut self, at: u64, len: u64) {
        for (page, offset, amount) in pieces(at, len) {
            let held = self.page(page);
            set_bits(&mut held.written, offset, amount, true);
            set_bits(&mut held.opaque, offset, amount, true);
        }
        self.untag(at, len);
    }

    fn written(&self, at: u64, len: u64) -> u64 {
        pieces(at, len)
            .map(|(page, offset, amount)| {
                self.pages
                    .get(&page)
                    .map_or(0, |held| count_bits(&held.written, offset, amount))
            })
            .sum()
    }

    /// Drop the tags whose pointer bytes `[at, at + len)` overwrites; a tag
    /// a pointer width or more below `at` keeps its pointer.
    fn untag(&mut self, at: u64, len: u64) {
        let stale = self
            .tags
            .range(at.saturating_sub(self.pointer - 1)..at.saturating_add(len))
            .map(|(&address, _)| address)
            .collect::<Vec<_>>();
        for address in stale {
            self.tags.remove(&address);
        }
        let stale = self
            .origins
            .range(at.saturating_sub(self.pointer - 1)..at.saturating_add(len))
            .map(|(&address, _)| address)
            .collect::<Vec<_>>();
        for address in stale {
            self.origins.remove(&address);
        }
    }
}

// ---------------------------------------------------------------------------
// The walk

/// One record's values as a call evaluates it.
struct Frame {
    values: Vec<u128>,
    lanes: Vec<u32>,
    opaque: Vec<bool>,
    /// Completed iterations of each loop's current run.
    counters: Vec<u64>,
    /// Lanes of the pointer-wide cells past the first of a value wider than
    /// a pointer (a vector that carries two structure words), by value and
    /// cell; `lanes` holds the first cell's.
    cells: BTreeMap<(V, u8), u32>,
}

impl Frame {
    /// The lane of cell `cell` of `value`.
    fn cell(&self, value: V, cell: u8) -> u32 {
        if cell == 0 {
            self.lanes[value as usize]
        } else {
            self.cells.get(&(value, cell)).copied().unwrap_or(NONE)
        }
    }

    /// Every cell lane of `value` past the first, in cell order.
    fn wide(&self, value: V) -> Vec<(u8, u32)> {
        if self.cells.is_empty() {
            return Vec::new();
        }
        self.cells
            .range((value, 1)..=(value, u8::MAX))
            .map(|(&(_, cell), &lane)| (cell, lane))
            .collect()
    }

    /// `value` holds `cells` past its first cell, and no other.
    fn set_wide(&mut self, value: V, cells: &[(u8, u32)]) {
        if !self.cells.is_empty() {
            let stale = self
                .cells
                .range((value, 1)..=(value, u8::MAX))
                .map(|(&key, _)| key)
                .collect::<Vec<_>>();
            for key in stale {
                self.cells.remove(&key);
            }
        }
        for &(cell, lane) in cells {
            if lane != NONE {
                self.cells.insert((value, cell), lane);
            }
        }
    }

    /// `to` takes every lane of `from`.
    fn take_lanes(&mut self, to: V, from: V) {
        self.lanes[to as usize] = self.lanes[from as usize];
        let wide = self.wide(from);
        if !wide.is_empty() || !self.cells.is_empty() {
            self.set_wide(to, &wide);
        }
    }
}

/// Accesses of one argument word.
#[derive(Default)]
struct Usage {
    buffer: Option<BufferTrace>,
    /// Loads at a fixed place: (offset, bytes) → value.
    fields: BTreeMap<(i64, u8), u64>,
    /// Accessed otherwise than by fixed loads: a buffer.
    plain: bool,
}

struct Walker<'t> {
    tracer: &'t Tracer,
    shadow: Shadow,
    budget: u64,
    skip: bool,
    depth: u32,
    evaluated: u64,
    steps: u64,
    skipped: u64,
    protocol: Protocol,
    words_at: u64,
    roots: u32,
    paths: Vec<Path>,
    values: Vec<u64>,
    by_path: BTreeMap<Path, u32>,
    usage: Vec<Usage>,
    loaded: Mask,
    fresh: Vec<FreshTrace>,
    fresh_bases: Vec<u64>,
    /// Live fresh buffers by base address.
    fresh_live: BTreeMap<u64, u32>,
    /// Freed ranges of the fresh window, `[start, end)`, which later
    /// allocations take first.
    fresh_free: Vec<(u64, u64)>,
    fresh_next: u64,
    fresh_end: u64,
    /// The fresh window lies inside guest memory: each allocation finds its
    /// bytes untouched.
    fresh_inside: bool,
    /// Record and program counter of the statement the walk runs.
    site: (u32, u32),
    widths: BTreeSet<u64>,
    programs: BTreeSet<String>,
    staging: u64,
    forms: BTreeSet<String>,
    /// The call's replay events so far, and why they stop where they stop.
    replay: Vec<ReplayEvent>,
    broken: Option<String>,
    /// Zeroed allocations no row or store has reached yet: the allocation
    /// and its event.
    unreached: BTreeMap<u32, usize>,
    /// The last dense byte copy row: its event, source, destination and
    /// bytes, which a copy that continues it widens.
    last_copy: Option<(usize, ReplayAddress, ReplayAddress, u64)>,
    /// Frame bytes replayed rows read.
    replay_constants: Vec<Vec<u8>>,
}

impl<'t> Walker<'t> {
    fn new(
        tracer: &'t Tracer,
        entry: &Entry<'_>,
        guest: *const u8,
        guest_bytes: u64,
        skip: bool,
    ) -> Result<Self, String> {
        // Fresh buffers stand past guest memory, within the pointer width. A
        // 32-bit image whose memory spans its whole address space takes the
        // top of its heap, below the private stack, which only a heap grown
        // that far names.
        let (fresh_next, fresh_end) = if tracer.pointer == 4 {
            let start = guest_bytes.next_multiple_of(1 << 20);
            if start < 1 << 32 {
                (start, 1 << 32)
            } else {
                let base = polytime_core::geometry::stack_base_for(
                    PointerWidth::Bits32,
                )
                .unwrap_or(0);
                (base.saturating_sub(FRESH_BELOW_STACK), base)
            }
        } else {
            let start = guest_bytes.max(1 << 50).next_multiple_of(1 << 20);
            (start, start.saturating_add(1 << 46))
        };
        let (paths, values, roots) = match entry.protocol {
            Protocol::Words => {
                let count = entry.file.len().min(MAX_WORDS);
                (
                    (0..count as u32).map(Path::Slot).collect::<Vec<_>>(),
                    entry.file[..count].to_vec(),
                    count as u32,
                )
            }
            Protocol::Registers => {
                let count = entry.file.len().min(ir::REGISTERS);
                (
                    (0..count as u8).map(Path::Register).collect::<Vec<_>>(),
                    entry.file[..count].to_vec(),
                    count as u32,
                )
            }
        };
        let by_path = paths
            .iter()
            .enumerate()
            .map(|(index, &path)| (path, index as u32))
            .collect();
        let usage = (0..paths.len()).map(|_| Usage::default()).collect();
        Ok(Self {
            tracer,
            shadow: Shadow {
                guest,
                guest_bytes,
                pages: BTreeMap::new(),
                pointer: u64::from(tracer.pointer.max(1)),
                tags: BTreeMap::new(),
                origins: BTreeMap::new(),
            },
            budget: TRACE_STATEMENTS,
            skip,
            depth: 0,
            evaluated: 0,
            steps: 0,
            skipped: 0,
            protocol: entry.protocol,
            words_at: entry.words_at,
            roots,
            paths,
            values,
            by_path,
            usage,
            loaded: Mask::new(),
            fresh: Vec::new(),
            fresh_bases: Vec::new(),
            fresh_live: BTreeMap::new(),
            fresh_free: Vec::new(),
            fresh_next,
            fresh_end,
            fresh_inside: fresh_end <= guest_bytes,
            site: (0, 0),
            widths: BTreeSet::new(),
            programs: BTreeSet::new(),
            staging: 0,
            forms: BTreeSet::new(),
            replay: Vec::new(),
            replay_constants: Vec::new(),
            broken: None,
            unreached: BTreeMap::new(),
            last_copy: None,
        })
    }

    /// The replay events stop at their first effect they leave out.
    fn unreplayable(&mut self, reason: impl FnOnce() -> String) {
        if self.broken.is_none() {
            self.broken = Some(reason());
        }
    }

    /// The replay address of guest address `at` reached through `lane`: an
    /// argument word or an allocation; nothing for the frame, the argument
    /// array and image data.
    fn replay_address(&self, lane: u32, at: u64) -> Option<ReplayAddress> {
        let lane = if lane == NONE {
            self.fresh_lane(at).unwrap_or(NONE)
        } else {
            lane
        };
        match lane {
            word if word < FRESH => Some(ReplayAddress {
                base: ReplayBase::Word(word),
                offset: at as i64 - self.values[word as usize] as i64,
            }),
            fresh if (FRESH..STACK).contains(&fresh) => {
                let index = fresh - FRESH;
                Some(ReplayAddress {
                    base: ReplayBase::Fresh(index),
                    offset: at as i64 - self.fresh_bases[index as usize] as i64,
                })
            }
            _ => None,
        }
    }

    /// One store of the call's own code: its bytes at `at`, and the address
    /// a pointer-wide stored value names through `held`.
    fn replay_store(
        &mut self,
        lane: u32,
        at: u64,
        bytes: &[u8],
        opaque: bool,
        held: Option<(u32, u64)>,
    ) {
        if self.broken.is_some() || bytes.is_empty() {
            return;
        }
        let lane = if lane == NONE {
            self.fresh_lane(at).unwrap_or(NONE)
        } else {
            lane
        };
        if lane == STACK {
            return;
        }
        let Some(address) = self.replay_address(lane, at) else {
            return self.unreplayable(|| {
                format!(
                    "a store at {at:#x} names no argument word or allocation"
                )
            });
        };
        if opaque {
            return self.unreplayable(|| format!("a store at {at:#x} moves bytes a row or a stood-in nest wrote"));
        }
        let pointer = match held {
            Some((STACK, _)) => {
                return self.unreplayable(|| {
                    format!("a store at {at:#x} writes a frame address")
                });
            }
            Some((lane, value)) => self.replay_address(lane, value),
            None => None,
        };
        if let ReplayBase::Fresh(index) = address.base {
            self.unreached.remove(&index);
        }
        self.replay.push(ReplayEvent::Store {
            at: address,
            bytes: bytes.to_vec(),
            pointer,
        });
    }

    /// A copy of `count` bytes from `from` (read through `from_lane`) to
    /// `to` as one `Convert` row of bytes between their replay addresses;
    /// `false` where either names no argument word or allocation.
    fn replay_moved(
        &mut self,
        to_lane: u32,
        to: u64,
        from_lane: u32,
        from: u64,
        count: u64,
    ) -> bool {
        self.replay_strided(to_lane, to, from_lane, from, &[(count, 1, 1)], 1)
    }

    /// A copy over `dims` (outer first: count, source byte stride,
    /// destination byte stride) of elements of `element` bytes as one
    /// `Convert` row of bytes: axes of one element leave, axes that walk
    /// contiguously join, and a dense copy that continues the dense copy just
    /// before it (a vector loop's body, then its scalar remainder) widens
    /// that row. `false` where either base names no argument word or
    /// allocation, or the copy takes more axes than an operand holds.
    fn replay_strided(
        &mut self,
        to_lane: u32,
        to: u64,
        from_lane: u32,
        from: u64,
        dims: &[(u64, i64, i64)],
        element: u8,
    ) -> bool {
        use polyasm_format::operator::{
            Encoding, Head, OPERAND_WORDS, RANK, Role, field,
        };
        if self.broken.is_some() {
            return true;
        }
        let to_lane = if to_lane == NONE {
            self.fresh_lane(to).unwrap_or(NONE)
        } else {
            to_lane
        };
        let from_lane = if from_lane == NONE {
            self.fresh_lane(from).unwrap_or(NONE)
        } else {
            from_lane
        };
        let (Some(target), Some(source)) = (
            self.replay_address(to_lane, to),
            self.replay_address(from_lane, from),
        ) else {
            return false;
        };
        // Axes outer first, the element innermost; joined where contiguous.
        let mut axes: Vec<(u64, i64, i64)> = dims
            .iter()
            .copied()
            .filter(|&(count, _, _)| count != 1)
            .collect();
        axes.push((u64::from(element), 1, 1));
        let mut joined: Vec<(u64, i64, i64)> = Vec::new();
        for axis in axes.into_iter().rev() {
            match joined.last_mut() {
                Some(inner)
                    if axis.1 == inner.0 as i64 * inner.1
                        && axis.2 == inner.0 as i64 * inner.2 =>
                {
                    inner.0 = inner.0.saturating_mul(axis.0)
                }
                _ => joined.push(axis),
            }
        }
        joined.reverse();
        if joined.iter().any(|&(count, _, _)| count == 0) {
            return true;
        }
        if joined.len() > RANK {
            return false;
        }
        let bytes = joined.iter().map(|&(count, _, _)| count).product::<u64>();
        // A dense copy continuing the dense copy just before it widens it.
        if let [(count, 1, 1)] = joined.as_slice()
            && let Some((event, held_source, held_target, held)) =
                self.last_copy
            && event + 1 == self.replay.len()
            && held_source.base == source.base
            && held_target.base == target.base
            && held_source.offset + held as i64 == source.offset
            && held_target.offset + held as i64 == target.offset
            && let Some(ReplayEvent::Row { words, .. }) =
                self.replay.get_mut(event)
        {
            let total = held + count;
            words[1 + field::EXTENTS] = total;
            words[1 + OPERAND_WORDS + field::EXTENTS] = total;
            self.last_copy = Some((event, held_source, held_target, total));
            return true;
        }
        let operand = |address: u64, role: Role, source: bool| {
            let mut words = [0u64; OPERAND_WORDS];
            words[field::ADDRESS] = address;
            words[field::ENCODING] = Encoding::U8.code();
            words[field::RANK] = joined.len() as u64;
            for axis in 0..RANK {
                words[field::EXTENTS + axis] = 1;
            }
            for (axis, &(count, from, to)) in joined.iter().enumerate() {
                words[field::EXTENTS + axis] = count;
                words[field::STRIDES + axis] =
                    (if source { from } else { to }) as u64;
            }
            words[field::ROLE] = role as u64;
            words
        };
        let absent = {
            let mut words = [0u64; OPERAND_WORDS];
            for axis in 0..RANK {
                words[field::EXTENTS + axis] = 1;
            }
            words
        };
        let mut words = vec![
            Head {
                tag: Opcode::Convert.tag(),
                operands: 4,
                attributes: 1,
            }
            .word(),
        ];
        words.extend(operand(from, Role::Read, true));
        words.extend(operand(to, Role::Write, false));
        words.extend(absent);
        words.extend(absent);
        words.push(0);
        let relocations = vec![
            (1 + field::ADDRESS as u32, source),
            (1 + (OPERAND_WORDS + field::ADDRESS) as u32, target),
        ];
        // A zeroed allocation a copy writes whole first keeps no zeroing.
        if let ReplayBase::Fresh(index) = target.base
            && let Some(event) = self.unreached.remove(&index)
            && to == self.fresh_bases[index as usize]
            && bytes >= self.fresh[index as usize].bytes
            && let Some(ReplayEvent::Allocate { zeroed, .. }) =
                self.replay.get_mut(event)
        {
            *zeroed = false;
        }
        self.last_copy = (joined.len() == 1).then_some((
            self.replay.len(),
            source,
            target,
            bytes,
        ));
        self.replay.push(ReplayEvent::Row {
            row: Opcode::Convert,
            words,
            relocations,
        });
        true
    }

    /// One store of every pointer a copy left at `[to, to + count)`.
    fn replay_pointers(&mut self, lane: u32, to: u64, count: u64) {
        if self.broken.is_some() || count == 0 {
            return;
        }
        let lane = if lane == NONE {
            self.fresh_lane(to).unwrap_or(NONE)
        } else {
            lane
        };
        if lane == STACK {
            return;
        }
        let pointer = u64::from(self.tracer.pointer);
        let tagged = self
            .shadow
            .tags
            .range(to..to + count)
            .map(|(&at, &held)| (at, held))
            .collect::<Vec<_>>();
        for (at, held) in tagged {
            let mut word = [0u8; 8];
            let width = pointer.min(8) as usize;
            self.shadow.read(at, &mut word[..width]);
            self.replay_store(
                lane,
                at,
                &word[..width],
                false,
                Some((held, u64::from_le_bytes(word))),
            );
        }
    }

    /// The bytes a copy of the call's own code left at `[to, to + count)`:
    /// one store of them, and one store of every pointer among them.
    fn replay_copied(&mut self, lane: u32, to: u64, count: u64) {
        if self.broken.is_some() || count == 0 {
            return;
        }
        let lane = if lane == NONE {
            self.fresh_lane(to).unwrap_or(NONE)
        } else {
            lane
        };
        if lane == STACK {
            return;
        }
        let Ok(length) = usize::try_from(count) else {
            return self
                .unreplayable(|| String::from("a copy wider than the host"));
        };
        let mut bytes = vec![0u8; length];
        let opaque = self.shadow.read(to, &mut bytes);
        self.replay_store(lane, to, &bytes, opaque, None);
        let pointer = u64::from(self.tracer.pointer);
        let tagged = self
            .shadow
            .tags
            .range(to..to + count)
            .map(|(&at, &held)| (at, held))
            .collect::<Vec<_>>();
        for (at, held) in tagged {
            let mut word = [0u8; 8];
            let width = pointer.min(8) as usize;
            self.shadow.read(at, &mut word[..width]);
            self.replay_store(
                lane,
                at,
                &word[..width],
                false,
                Some((held, u64::from_le_bytes(word))),
            );
        }
    }

    /// Whether `value` names guest memory past the image data.
    fn names_memory(&self, value: u64) -> bool {
        value >= self.tracer.data_end && value < self.shadow.guest_bytes
    }

    fn enter(&mut self, record: u32, entry: &Entry<'_>) -> Result<(), Stop> {
        let mut arguments = vec![0u128; ir::FILE];
        let mut lanes = vec![NONE; ir::FILE];
        let opaque = vec![false; ir::FILE];
        let stack = usize::from(ir::STACK);
        match entry.protocol {
            Protocol::Words => {
                arguments[0] = u128::from(entry.words_at);
                lanes[0] = ARRAY;
                arguments[stack] = u128::from(STACK_TOP);
            }
            Protocol::Registers => {
                let reads =
                    self.tracer.reads.get(&record).cloned().unwrap_or_default();
                // Every register whose value names guest memory addresses
                // through its own word: a register the call reaches only
                // through its callees' answers (a result pointer a callee
                // keeps for it) is as much the call's as one it reads itself.
                for (register, &value) in
                    entry.file.iter().enumerate().take(ir::REGISTERS)
                {
                    if register == stack {
                        continue;
                    }
                    arguments[register] = u128::from(value);
                    if reads.get(register).copied().unwrap_or(false) {
                        self.loaded.insert(register as u32);
                    }
                    if self.names_memory(value) {
                        lanes[register] = register as u32;
                    }
                }
                arguments[stack] = u128::from(entry.stack);
            }
        }
        lanes[stack] = STACK;
        self.call(record, &arguments, &lanes, &opaque).map(|_| ())
    }

    fn tick(&mut self) -> Result<(), Stop> {
        if self.budget == 0 {
            return Err(Stop::Fail(String::from(
                "the traced call exceeds its statement budget",
            )));
        }
        self.budget -= 1;
        self.evaluated += 1;
        self.steps += 1;
        Ok(())
    }

    fn call(
        &mut self,
        record: u32,
        arguments: &[u128],
        lanes: &[u32],
        opaque: &[bool],
    ) -> Result<(Vec<u128>, Vec<u32>, Vec<bool>), Stop> {
        let tracer = self.tracer;
        // An operator row stands in by the runs its descriptor names; a
        // reference walk computes it with the row's own body.
        if let Some(&row) = tracer.operators.get(&record)
            && !opaque.first().copied().unwrap_or(true)
            && self.operator(
                row,
                arguments[0] as u64,
                lanes.first().copied().unwrap_or(NONE),
            )?
        {
            let mut values = arguments.to_vec();
            let mut held = lanes.to_vec();
            let mut hidden = opaque.to_vec();
            values[0] = 0;
            held[0] = NONE;
            hidden[0] = false;
            return Ok((values, held, hidden));
        }
        if tracer.operators.contains_key(&record) {
            let site = self.site.0;
            self.unreplayable(|| {
                format!(
                    "an operator row at record {site} runs its record {record}"
                )
            });
        }
        let region = tracer.regions.get(&record).ok_or_else(|| {
            Stop::Fail(format!("record {record} holds no lifted form"))
        })?;
        if self.depth >= DEPTH {
            return Err(Stop::Fail(String::from(
                "calls nest past the trace depth",
            )));
        }
        // A contraction leaf meets the width its inner-width argument
        // carries. A stepping walk stands in for its whole call by the ranges
        // its arguments name; a reference walk computes its result.
        if let Some(&(leaf, output)) = tracer.contractions.get(&record) {
            let known = |slot: u32| {
                (!opaque.get(slot as usize).copied().unwrap_or(true))
                    .then(|| {
                        arguments.get(slot as usize).map(|&value| value as u64)
                    })
                    .flatten()
            };
            if let Some(width) = known(leaf.columns)
                .filter(|&width| width > 1 && width <= u64::from(u32::MAX))
            {
                self.widths.insert(width);
            }
            let done = match LeafCall::of(leaf, output, &known) {
                Some(call) if self.skip => {
                    self.contraction(&call, leaf, lanes)?
                }
                Some(call) => self.contraction_values(&call, leaf, lanes)?,
                None => false,
            };
            if done {
                return Ok((
                    arguments.to_vec(),
                    lanes.to_vec(),
                    opaque.to_vec(),
                ));
            }
        }
        self.depth += 1;
        let count = region.nodes.len();
        let mut frame = Frame {
            values: vec![0; count],
            lanes: vec![NONE; count],
            opaque: vec![false; count],
            counters: vec![0; region.loops as usize],
            cells: BTreeMap::new(),
        };
        for (index, node) in region.nodes.iter().enumerate() {
            match *node {
                Node::Const(value) => frame.values[index] = value,
                Node::Entry(bank, register) => {
                    let slot = ir::slot(bank, register);
                    frame.values[index] = arguments[slot];
                    frame.lanes[index] = lanes[slot];
                    frame.opaque[index] = opaque[slot];
                }
                _ => {}
            }
        }
        let ran = self.run(region, &region.body, &mut frame);
        self.depth -= 1;
        ran?;
        Ok((
            region
                .returns
                .iter()
                .map(|&value| frame.values[value as usize])
                .collect(),
            region
                .returns
                .iter()
                .map(|&value| frame.lanes[value as usize])
                .collect(),
            region
                .returns
                .iter()
                .map(|&value| frame.opaque[value as usize])
                .collect(),
        ))
    }

    /// Stand in for one operator row over the descriptor at `at`: every
    /// operand run attributed through the lane its address word carries, the
    /// written runs unknown on a stepping walk and computed by the row's
    /// body on a reference walk. `false` where the descriptor or an operand
    /// byte is unknown.
    fn operator(
        &mut self,
        row: Opcode,
        at: u64,
        lane: u32,
    ) -> Result<bool, Stop> {
        use polyasm_format::operator;
        let Some((count, attributes)) = operator::layout(row) else {
            return Ok(false);
        };
        let words = 1
            + usize::from(count) * operator::OPERAND_WORDS
            + usize::from(attributes);
        let mut bytes = vec![0u8; words * 8];
        if self.shadow.read(at, &mut bytes) {
            return Ok(false);
        }
        let words = bytes
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().unwrap_or_default()))
            .collect::<Vec<_>>();
        let Some(descriptor) = operator::Descriptor::read(&words) else {
            return Err(Stop::Fail(format!(
                "operator row {row:?} at {at:#x} reads no descriptor"
            )));
        };
        self.attribute(lane, at, words.len() as u64 * 8, false, None)?;
        let mut runs = Vec::new();
        for slot in 0..usize::from(count) {
            let Some(operand) = descriptor.operand(slot) else {
                continue;
            };
            let Some((start, length)) = operand.run() else {
                continue;
            };
            let word = at + 8 * (1 + slot * operator::OPERAND_WORDS) as u64;
            let held = self.pointer_lane(
                lane,
                word,
                self.tracer.pointer,
                operand.address,
            );
            if held == NONE
                && ::wasm_direct_core::tracing::enabled!(
                    ::wasm_direct_core::tracing::Level::DEBUG
                )
            {
                let near = self
                    .shadow
                    .tags
                    .range(word.saturating_sub(64)..word + 64)
                    .map(|(&at, &lane)| {
                        format!("{:+}:{lane}", at as i64 - word as i64)
                    })
                    .collect::<Vec<_>>();
                let source = self.shadow.origins.get(&word).copied();
                ::wasm_direct_core::tracing::debug!(
                    "Polytime lanes: operator row {row:?} at {at:#x} operand {slot} names {:#x} from word {word:#x} \
                    with no tag; tags near {near:?}; copied from {source:?}",
                    operand.address
                );
            }
            let (reads, writes) = match operand.role {
                operator::Role::Read => (true, false),
                operator::Role::Write => (false, true),
                operator::Role::ReadWrite => (true, true),
                operator::Role::Absent => (false, false),
            };
            if reads {
                self.attribute(held, start, length, false, None)?;
            }
            if writes {
                self.attribute(held, start, length, true, None)?;
            }
            runs.push((slot, operand.address, start, length, writes));
        }
        if self.broken.is_none() {
            let mut relocations = Vec::new();
            for slot in 0..usize::from(count) {
                let Some(operand) = descriptor.operand(slot) else {
                    continue;
                };
                let word = 1 + slot * operator::OPERAND_WORDS;
                let held = self.pointer_lane(
                    lane,
                    at + 8 * word as u64,
                    self.tracer.pointer,
                    operand.address,
                );
                let Some((start, length)) = operand.run() else {
                    continue;
                };
                if held == STACK {
                    // A frame operand the row reads alone, of bytes the walk
                    // knows, replays as a constant of those bytes.
                    let mut bytes = vec![0u8; length as usize];
                    let read_only =
                        matches!(operand.role, operator::Role::Read);
                    if !read_only
                        || length > FRAME_CONSTANT_BYTES
                        || self.shadow.read(start, &mut bytes)
                    {
                        self.unreplayable(|| format!("operator row {row:?} names an operand in the call's frame"));
                        break;
                    }
                    let index = match self
                        .replay_constants
                        .iter()
                        .position(|held| *held == bytes)
                    {
                        Some(index) => index,
                        None => {
                            self.replay_constants.push(bytes);
                            self.replay_constants.len() - 1
                        }
                    };
                    relocations.push((
                        word as u32,
                        ReplayAddress {
                            base: ReplayBase::Constant(index as u32),
                            offset: operand.address as i64 - start as i64,
                        },
                    ));
                    continue;
                }
                match self.replay_address(held, operand.address) {
                    Some(address) => {
                        relocations.push((word as u32, address));
                        // A zeroed allocation a row writes whole first keeps
                        // no zeroing.
                        if let ReplayBase::Fresh(index) = address.base
                            && let Some(event) = self.unreached.remove(&index)
                        {
                            let whole = operand.role == operator::Role::Write
                                && start == self.fresh_bases[index as usize]
                                && operand
                                    .encoding
                                    .bytes(0, operand.elements())
                                    .1
                                    == length
                                && length >= self.fresh[index as usize].bytes;
                            if whole
                                && let Some(ReplayEvent::Allocate {
                                    zeroed,
                                    ..
                                }) = self.replay.get_mut(event)
                            {
                                *zeroed = false;
                            }
                        }
                    }
                    None if start.saturating_add(length)
                        <= self.tracer.data_end => {}
                    None => {
                        self.unreplayable(|| format!("operator row {row:?} names {:#x}, based on no argument word",
                            operand.address));
                        break;
                    }
                }
            }
            if self.broken.is_none() {
                self.replay.push(ReplayEvent::Row {
                    row,
                    words: words.clone(),
                    relocations,
                });
            }
        }
        let mut forms = crate::compiler::lower::rngd::rows::Forms::of(
            &[],
            1,
            self.tracer.pointer,
            0,
        );
        forms.observe(&words);
        self.widths.extend(forms.gemm_widths.iter().copied());
        self.programs
            .extend(forms.programs.iter().map(|program| program.name()));
        self.staging = self.staging.max(forms.staging_bytes);
        self.forms
            .extend(crate::compiler::lower::rngd::rows::form_label(&words));
        let work = runs.iter().map(|run| run.3).sum::<u64>();
        self.steps = self.steps.saturating_add(work);
        self.skipped += 1;
        if self.skip {
            for &(_, _, start, length, writes) in &runs {
                if writes {
                    self.shadow.mark(start, length);
                }
            }
            return Ok(true);
        }
        // The row's body over copies of its runs.
        let mut held = Vec::with_capacity(runs.len());
        for &(_, _, start, length, _) in &runs {
            let mut copy = vec![
                0u8;
                usize::try_from(length).map_err(|_| {
                    String::from("operand run width")
                })?
            ];
            if self.shadow.read(start, &mut copy) {
                return Ok(false);
            }
            held.push(copy);
        }
        let mut bases = [core::ptr::null_mut::<u8>(); operator::OPERANDS];
        for (run, copy) in runs.iter().zip(held.iter_mut()) {
            // SAFETY: the operand's element (0, .., 0) lies inside its run.
            bases[run.0] = unsafe {
                copy.as_mut_ptr()
                    .offset((run.1 as i64 - run.2 as i64) as isize)
            };
        }
        // SAFETY: each base addresses a copy of every byte its operand names.
        let status =
            unsafe { wasm_direct_core::math::kernel::execute(&words, &bases) };
        if status != 0 {
            return Err(Stop::Fail(format!(
                "operator row {row:?} at {at:#x} answers status {status}"
            )));
        }
        for (run, copy) in runs.iter().zip(&held) {
            if !run.4 {
                continue;
            }
            self.shadow.untag(run.2, run.3);
            self.shadow.write(run.2, copy, false);
        }
        Ok(true)
    }

    /// Stand in for one call of a contraction leaf: its reads and its writes
    /// attributed, Y left unknown.
    fn contraction(
        &mut self,
        call: &LeafCall,
        leaf: MatmulArguments,
        lanes: &[u32],
    ) -> Result<bool, Stop> {
        self.leaf_accesses(call, leaf, lanes)?;
        self.shadow.mark(call.written, call.output_bytes);
        self.skipped += 1;
        Ok(true)
    }

    /// Compute one call of a contraction leaf from the bytes the call sees:
    /// each element of Y sums its BF16 products in column order in FP32, as
    /// the leaf's source does, and lands as FP32 or as BF16 rounded to the
    /// nearest even. `false` where an operand byte is unknown.
    fn contraction_values(
        &mut self,
        call: &LeafCall,
        leaf: MatmulArguments,
        lanes: &[u32],
    ) -> Result<bool, Stop> {
        let (Ok(rows), Ok(outputs), Ok(columns)) = (
            usize::try_from(call.rows),
            usize::try_from(call.outputs),
            usize::try_from(call.columns),
        ) else {
            return Ok(false);
        };
        let widen = |bytes: &[u8]| {
            bytes
                .chunks_exact(2)
                .map(|pair| {
                    f32::from_bits(
                        u32::from(u16::from_le_bytes([pair[0], pair[1]])) << 16,
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut row = vec![0u8; 2 * columns];
        let mut inputs = Vec::with_capacity(rows);
        for index in 0..call.rows {
            if self
                .shadow
                .read(call.input + 2 * index * call.input_stride, &mut row)
            {
                return Ok(false);
            }
            inputs.push(widen(&row));
        }
        let element = call.element as usize;
        let mut written = vec![0u8; rows * outputs * element];
        for channel in 0..outputs {
            if self.shadow.read(
                call.weights + 2 * channel as u64 * call.weight_stride,
                &mut row,
            ) {
                return Ok(false);
            }
            let weights = widen(&row);
            for (index, input) in inputs.iter().enumerate() {
                let mut sum = 0.0_f32;
                for (weight, value) in weights.iter().zip(input) {
                    sum += weight * value;
                }
                let at = (index * outputs + channel) * element;
                if element == 4 {
                    written[at..at + 4].copy_from_slice(&sum.to_le_bytes());
                } else {
                    let bits = sum.to_bits();
                    let rounded = (bits
                        .wrapping_add(0x7fff + ((bits >> 16) & 1))
                        >> 16) as u16;
                    written[at..at + 2].copy_from_slice(&rounded.to_le_bytes());
                }
            }
        }
        self.leaf_accesses(call, leaf, lanes)?;
        self.shadow.untag(call.written, call.output_bytes);
        self.shadow.write(call.written, &written, false);
        Ok(true)
    }

    /// The reads and writes of one contraction leaf call, writes at the
    /// element width.
    fn leaf_accesses(
        &mut self,
        call: &LeafCall,
        leaf: MatmulArguments,
        lanes: &[u32],
    ) -> Result<(), Stop> {
        let lane =
            |slot: u32| lanes.get(slot as usize).copied().unwrap_or(NONE);
        self.attribute(
            lane(leaf.input),
            call.input,
            call.input_bytes,
            false,
            None,
        )?;
        self.attribute(
            lane(leaf.weights),
            call.weights,
            call.weight_bytes,
            false,
            None,
        )?;
        self.attribute(
            lane(leaf.output),
            call.written,
            call.output_bytes,
            true,
            None,
        )?;
        if let Some(word) = Self::word_of(lane(leaf.output))
            && let Some(buffer) = self.usage[word as usize].buffer.as_mut()
        {
            // Element writes count at their own width.
            let slot = width_slot(call.output_bytes);
            buffer.writes[slot] =
                buffer.writes[slot].saturating_sub(call.output_bytes);
            buffer.writes[width_slot(call.element)] += call.output_bytes;
        }
        self.steps = self.steps.saturating_add(
            call.rows
                .saturating_mul(call.outputs)
                .saturating_mul(call.columns),
        );
        Ok(())
    }

    fn define(region: &Region, value: V, frame: &mut Frame, pointer: u8) {
        let at = value as usize;
        let node = region.nodes[at];
        frame.values[at] = eval::computed(node, &frame.values);
        // A pointer-wide lane of a vector: the lane of that cell.
        let mut wide = Vec::new();
        let cell_lane = match node {
            Node::Un(
                Un::VExtract {
                    bytes, lane: cell, ..
                },
                vector,
            ) if bytes == pointer => Some(frame.cell(vector, cell)),
            Node::Bin(Bin::VInsert { bytes, lane: cell }, vector, scalar)
                if bytes == pointer =>
            {
                let mut cells = frame.wide(vector);
                cells.retain(|&(held, _)| held != cell);
                if cell > 0 {
                    cells.push((cell, frame.lanes[scalar as usize]));
                }
                wide = cells;
                Some(if cell == 0 {
                    frame.lanes[scalar as usize]
                } else {
                    frame.lanes[vector as usize]
                })
            }
            _ => None,
        };
        if let Some(held) = cell_lane {
            let hidden = match node {
                Node::Un(_, vector) => frame.opaque[vector as usize],
                Node::Bin(_, vector, scalar) => {
                    frame.opaque[vector as usize]
                        || frame.opaque[scalar as usize]
                }
                _ => false,
            };
            frame.lanes[at] = held;
            frame.opaque[at] = hidden;
            frame.set_wide(value, &wide);
            return;
        }
        let lane = |value: V| frame.lanes[value as usize];
        let hidden = |value: V| frame.opaque[value as usize];
        let one = |a: u32, b: u32| {
            if b == NONE {
                a
            } else if a == NONE {
                b
            } else {
                a
            }
        };
        let (held, unknown) = match node {
            Node::Un(op, a) => (
                if matches!(op, Un::Zext32 | Un::Sext32) {
                    lane(a)
                } else {
                    NONE
                },
                hidden(a),
            ),
            Node::Bin(op, a, b) => (
                match op {
                    Bin::Add32
                    | Bin::Add64
                    | Bin::And32
                    | Bin::And64
                    | Bin::Or32
                    | Bin::Or64 => one(lane(a), lane(b)),
                    Bin::Sub32 | Bin::Sub64 if lane(b) == NONE => lane(a),
                    _ => NONE,
                },
                hidden(a) || hidden(b),
            ),
            Node::Select {
                condition,
                condition_bits,
                taken,
                other,
                ..
            } => {
                let mask = if condition_bits >= 128 {
                    u128::MAX
                } else {
                    (1u128 << condition_bits) - 1
                };
                let chosen = if frame.values[condition as usize] & mask != 0 {
                    taken
                } else {
                    other
                };
                wide = frame.wide(chosen);
                (lane(chosen), hidden(condition) || hidden(chosen))
            }
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => (
                if lane(left) == NONE && lane(right) == NONE {
                    lane(addend)
                } else {
                    NONE
                },
                hidden(left) || hidden(right) || hidden(addend),
            ),
            Node::Wide(_, operands) => {
                (NONE, operands.iter().any(|&operand| hidden(operand)))
            }
            _ => (NONE, false),
        };
        frame.lanes[at] = held;
        frame.opaque[at] = unknown;
        if !wide.is_empty() || !frame.cells.is_empty() {
            frame.set_wide(value, &wide);
        }
    }

    /// One value's defining nodes to `depth` levels, each with its value
    /// and lane, for the lane debug events.
    fn describe(
        region: &Region,
        frame: &Frame,
        value: V,
        depth: u32,
    ) -> String {
        let node = region.nodes.get(value as usize).copied();
        let mut here = format!(
            "v{value}={:#x}/lane {} {:?}",
            frame.values[value as usize] as u64,
            frame.lanes[value as usize],
            node
        );
        if let Some(Node::Result(..)) = node {
            region.walk(|statement, _| {
                if let Kind::Call {
                    callee,
                    results,
                    arguments,
                } = &statement.kind
                    && let Some(position) =
                        results.iter().position(|&held| held == value)
                {
                    here.push_str(&format!(
                        " (call at {} into {callee:?}, argument v{} lane {})",
                        statement.at,
                        arguments[position],
                        frame.lanes[arguments[position] as usize]
                    ));
                }
            });
        }
        if depth == 0 {
            return here;
        }
        let operands: Vec<V> = match node {
            Some(Node::Un(_, a)) => vec![a],
            Some(Node::Bin(_, a, b)) => vec![a, b],
            Some(Node::Select { taken, other, .. }) => vec![taken, other],
            Some(Node::Madd {
                left,
                right,
                addend,
                ..
            }) => vec![left, right, addend],
            _ => Vec::new(),
        };
        let inner = operands
            .iter()
            .map(|&operand| Self::describe(region, frame, operand, depth - 1))
            .collect::<Vec<_>>()
            .join(", ");
        if inner.is_empty() {
            here
        } else {
            format!("{here} <- [{inner}]")
        }
    }

    /// The address one statement names: known, with its lane.
    fn address(frame: &Frame, value: V) -> Result<(u64, u32), Stop> {
        if frame.opaque[value as usize] {
            return Err(Stop::Opaque);
        }
        Ok((
            frame.values[value as usize] as u64,
            frame.lanes[value as usize],
        ))
    }

    fn word_of(lane: u32) -> Option<u32> {
        (lane < FRESH).then_some(lane)
    }

    /// Record one access of `len` bytes at `at` through `lane`; `field` marks
    /// a load at a fixed place past its base.
    fn attribute(
        &mut self,
        lane: u32,
        at: u64,
        len: u64,
        write: bool,
        field: Option<u128>,
    ) -> Result<(), Stop> {
        if len == 0 {
            return Ok(());
        }
        match lane {
            STACK => Ok(()),
            ARRAY => {
                if write {
                    return Err(Stop::Fail(String::from(
                        "the callee writes its argument array",
                    )));
                }
                let start = at.wrapping_sub(self.words_at);
                for slot in start / 8..=(start + len - 1) / 8 {
                    if slot < u64::from(self.roots) {
                        self.loaded.insert(slot as u32);
                    }
                }
                Ok(())
            }
            NONE => {
                if at.saturating_add(len) <= self.tracer.data_end {
                    if write {
                        return Err(Stop::Fail(format!(
                            "the callee writes image data {at:#x}"
                        )));
                    }
                    return Ok(());
                }
                // An address inside a buffer the call allocated is that
                // buffer's, whatever path carried it.
                if let Some(fresh) = self.fresh_lane(at) {
                    return self.attribute(fresh, at, len, write, field);
                }
                Err(Stop::Fail(format!(
                    "access {at:#x}+{len} at record {} pc {} is based on no argument word",
                    self.site.0, self.site.1
                )))
            }
            fresh if fresh >= FRESH => {
                let index = (fresh - FRESH) as usize;
                let offset = at.wrapping_sub(self.fresh_bases[index]);
                if write {
                    let held = &mut self.fresh[index];
                    held.written = Some(
                        held.written
                            .map_or((offset, offset + len), |(lo, hi)| {
                                (lo.min(offset), hi.max(offset + len))
                            }),
                    );
                }
                Ok(())
            }
            word => {
                let base = self.values[word as usize] as i64;
                let lo = at as i64 - base;
                let hi = lo + len as i64;
                let host = !write && self.shadow.written(at, len) != len;
                let reread = !write && self.shadow.written(at, len) > 0;
                self.loaded.insert(word);
                let usage = &mut self.usage[word as usize];
                match field {
                    // A field wider than a word is one field per word.
                    Some(value) if !write && len > 8 && len % 8 == 0 => {
                        for part in 0..len / 8 {
                            usage.fields.insert(
                                (lo + 8 * part as i64, 8),
                                (value >> (64 * part)) as u64,
                            );
                        }
                    }
                    Some(value) if !write => {
                        usage.fields.insert((lo, len as u8), value as u64);
                    }
                    _ => usage.plain = true,
                }
                let buffer = usage.buffer.get_or_insert_with(BufferTrace::new);
                buffer.lo = buffer.lo.min(lo);
                buffer.hi = buffer.hi.max(hi);
                let widen = |range: Option<(i64, i64)>| {
                    Some(
                        range.map_or((lo, hi), |(a, b)| (a.min(lo), b.max(hi))),
                    )
                };
                if host {
                    buffer.host = widen(buffer.host);
                }
                if reread {
                    buffer.reread = true;
                }
                if write {
                    buffer.written = widen(buffer.written);
                    buffer.writes[width_slot(len)] += len;
                }
                Ok(())
            }
        }
    }

    /// The lane of a pointer-wide value loaded from `at` through `lane`: the
    /// lane a store left there, else the argument word the load reaches.
    /// The lane of the fresh buffer holding address `at`.
    fn fresh_lane(&self, at: u64) -> Option<u32> {
        let (&base, &index) = self.fresh_live.range(..=at).next_back()?;
        (at < base + self.fresh[index as usize].bytes.max(1))
            .then_some(FRESH + index)
    }

    fn pointer_lane(
        &mut self,
        lane: u32,
        at: u64,
        bytes: u8,
        value: u64,
    ) -> u32 {
        // A load of several pointer-wide cells (a slice's address and length,
        // a vector of two structure words) carries its first cell in its low
        // bytes; `cells` answers the others.
        let pointer = self.tracer.pointer;
        let (bytes, value) = if bytes > pointer && bytes % pointer == 0 {
            (pointer, value & cell_mask(pointer))
        } else {
            (bytes, value)
        };
        if bytes != pointer {
            return NONE;
        }
        if let Some(&tag) = self.shadow.tags.get(&at) {
            return tag;
        }
        if let Some(fresh) = self.fresh_lane(value) {
            return fresh;
        }
        // Bytes a bulk copy moved keep the argument word they were read
        // through.
        if let Some(&(source, from)) = self.shadow.origins.get(&at)
            && (source, from) != (lane, at)
        {
            return self.pointer_lane(source, from, bytes, value);
        }
        if !self.names_memory(value) {
            return NONE;
        }
        match lane {
            ARRAY => {
                let start = at.wrapping_sub(self.words_at);
                if start % 8 == 0 && start / 8 < u64::from(self.roots) {
                    (start / 8) as u32
                } else {
                    NONE
                }
            }
            word if word < FRESH => {
                let path = Path::Field {
                    parent: word,
                    offset: at as i64 - self.values[word as usize] as i64,
                    bytes,
                };
                match self.by_path.get(&path) {
                    Some(&index) => index,
                    None => {
                        let index = self.paths.len() as u32;
                        self.paths.push(path);
                        self.values.push(value);
                        self.usage.push(Usage::default());
                        self.by_path.insert(path, index);
                        index
                    }
                }
            }
            _ => NONE,
        }
    }

    /// The lanes of the pointer-wide cells past the first of a load of
    /// `bytes` at `at` through `lane`.
    fn cells(
        &mut self,
        lane: u32,
        at: u64,
        bytes: u8,
        value: u128,
    ) -> Vec<(u8, u32)> {
        let pointer = self.tracer.pointer;
        if bytes <= pointer || bytes % pointer != 0 {
            return Vec::new();
        }
        (1..bytes / pointer)
            .map(|cell| {
                let part = (value >> (8 * u32::from(pointer) * u32::from(cell)))
                    as u64
                    & cell_mask(pointer);
                (
                    cell,
                    self.pointer_lane(
                        lane,
                        at + u64::from(cell) * u64::from(pointer),
                        pointer,
                        part,
                    ),
                )
            })
            .filter(|&(_, held)| held != NONE)
            .collect()
    }

    fn fresh(&mut self, bytes: u64, align: u64) -> Result<(u64, u32), Stop> {
        let align = align.max(16).next_power_of_two();
        let size = bytes.max(1);
        // A freed range that holds the buffer serves first; its bytes start
        // over as a fresh buffer's.
        let reused = self.fresh_free.iter().enumerate().find_map(
            |(slot, &(start, end))| {
                let at = start.next_multiple_of(align);
                (at.checked_add(size)? <= end).then_some((slot, at))
            },
        );
        if let Some((slot, at)) = reused {
            let (start, end) = self.fresh_free.swap_remove(slot);
            if at > start {
                self.fresh_free.push((start, at));
            }
            if at + size < end {
                self.fresh_free.push((at + size, end));
            }
            self.shadow.forget(at, size);
            return Ok(self.fresh_at(at, bytes, align));
        }
        let at = self.fresh_next.next_multiple_of(align);
        let end = at
            .checked_add(size)
            .filter(|&end| end <= self.fresh_end)
            .ok_or_else(|| {
                Stop::Fail(String::from(
                    "fresh allocations exceed the private window",
                ))
            })?;
        if self.fresh_inside {
            let mut held = vec![0u8; (end - at).min(1 << 16) as usize];
            let mut cursor = at;
            while cursor < end {
                let amount = (end - cursor).min(held.len() as u64) as usize;
                self.shadow.read(cursor, &mut held[..amount]);
                if held[..amount].iter().any(|&byte| byte != 0) {
                    return Err(Stop::Fail(String::from(
                        "the guest heap reaches the fresh window below the stack",
                    )));
                }
                cursor += amount as u64;
            }
        }
        self.fresh_next = end;
        Ok(self.fresh_at(at, bytes, align))
    }

    fn fresh_at(&mut self, at: u64, bytes: u64, align: u64) -> (u64, u32) {
        let index = self.fresh.len() as u32;
        self.fresh.push(FreshTrace {
            bytes,
            align,
            written: None,
            freed: false,
            held: None,
            inside: None,
        });
        self.fresh_bases.push(at);
        self.fresh_live.insert(at, index);
        (at, FRESH + index)
    }

    /// The buffer of `lane` returns its range to the fresh window.
    fn release(&mut self, lane: u32) {
        if !(FRESH..STACK).contains(&lane) {
            return;
        }
        let index = (lane - FRESH) as usize;
        if self.fresh[index].freed {
            return;
        }
        self.fresh[index].freed = true;
        let base = self.fresh_bases[index];
        if self.fresh_live.get(&base) == Some(&(index as u32)) {
            self.fresh_live.remove(&base);
        }
        self.fresh_free
            .push((base, base + self.fresh[index].bytes.max(1)));
        self.fresh_free.sort_unstable();
        let mut merged: Vec<(u64, u64)> =
            Vec::with_capacity(self.fresh_free.len());
        for &(start, end) in &self.fresh_free {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        self.fresh_free = merged;
    }

    /// One allocator entry point of the language ABI.
    fn allocate(
        &mut self,
        kind: Allocator,
        arguments: &[u128],
        lanes: &[u32],
        opaque: &[bool],
    ) -> Result<(Vec<u128>, Vec<u32>, Vec<bool>), Stop> {
        if opaque.iter().take(4).any(|&hidden| hidden) {
            return Err(Stop::Opaque);
        }
        let word = |index: usize| arguments[index] as u64;
        // Registers the allocator keeps for its caller keep their lanes.
        let mut values = arguments.to_vec();
        let mut lanes_out = lanes.to_vec();
        match kind {
            Allocator::Alloc | Allocator::AllocZeroed => {
                let (at, lane) = self.fresh(word(0), word(1))?;
                values[0] = u128::from(at);
                lanes_out[0] = lane;
                if self.broken.is_none() {
                    let zeroed = kind == Allocator::AllocZeroed;
                    if zeroed {
                        self.unreached.insert(lane - FRESH, self.replay.len());
                    }
                    self.replay.push(ReplayEvent::Allocate {
                        fresh: lane - FRESH,
                        zeroed,
                    });
                }
            }
            Allocator::Realloc => {
                self.unreplayable(|| String::from("a reallocation"));
                let (old, old_bytes, align, bytes) =
                    (word(0), word(1), word(2), word(3));
                let (at, lane) = self.fresh(bytes, align)?;
                let kept = old_bytes.min(bytes);
                self.attribute(lanes[0], old, kept, false, None)?;
                self.copy(lanes[0], old, at, kept)?;
                self.release(lanes[0]);
                values[0] = u128::from(at);
                lanes_out[0] = lane;
            }
            Allocator::Dealloc => self.release(lanes[0]),
        }
        let mut hidden = opaque.to_vec();
        hidden[0] = false;
        Ok((values, lanes_out, hidden))
    }

    /// Copy the elements of `element` bytes a copy nest over `dims` (outer
    /// first: count, source and destination byte strides) moves.
    fn copy_strided(
        &mut self,
        lane: u32,
        from: u64,
        to: u64,
        dims: &[(u64, i64, i64)],
        element: u8,
    ) -> Result<(), Stop> {
        let mut index = vec![0u64; dims.len()];
        loop {
            let (mut source, mut target) = (from as i64, to as i64);
            for (&at, &(_, read, written)) in index.iter().zip(dims) {
                source += at as i64 * read;
                target += at as i64 * written;
            }
            self.copy(lane, source as u64, target as u64, u64::from(element))?;
            // The next index, innermost axis first.
            let mut axis = dims.len();
            loop {
                if axis == 0 {
                    return Ok(());
                }
                axis -= 1;
                index[axis] += 1;
                if index[axis] < dims[axis].0 {
                    break;
                }
                index[axis] = 0;
            }
        }
    }

    /// Copy `count` bytes from `from`, read through `lane`, to `to`, unknown
    /// bytes and stored pointers with them; each pointer-wide cell of the
    /// destination keeps the argument word its bytes came from.
    fn copy(
        &mut self,
        lane: u32,
        from: u64,
        to: u64,
        count: u64,
    ) -> Result<(), Stop> {
        if count == 0 {
            return Ok(());
        }
        let length = usize::try_from(count)
            .map_err(|_| Stop::Fail(String::from("copy width")))?;
        let mut bytes = vec![0u8; length];
        let mut hidden = Vec::new();
        for (page, offset, amount) in pieces(from, count) {
            let unknown = self.shadow.pages.get(&page).is_some_and(|held| {
                count_bits(&held.opaque, offset, amount) > 0
            });
            hidden.push(unknown);
        }
        self.shadow.read(from, &mut bytes);
        let tags = self
            .shadow
            .tags
            .range(from..from + count)
            .map(|(&address, &lane)| (address - from, lane))
            .collect::<Vec<_>>();
        let pointer = self.shadow.pointer;
        let mut origins = Vec::new();
        if (to.wrapping_sub(from)) % pointer == 0 && count <= ORIGIN_BYTES {
            let word = lane < FRESH || lane == ARRAY;
            let mut cell = from.next_multiple_of(pointer);
            while cell + pointer <= from + count {
                match self.shadow.origins.get(&cell) {
                    Some(&held) => origins.push((cell - from, held)),
                    None if word && !self.shadow.tags.contains_key(&cell) => {
                        origins.push((cell - from, (lane, cell)))
                    }
                    None => {}
                }
                cell += pointer;
            }
        }
        self.shadow.untag(to, count);
        self.shadow
            .write(to, &bytes, hidden.iter().any(|&unknown| unknown));
        for (offset, lane) in tags {
            self.shadow.tags.insert(to + offset, lane);
        }
        for (offset, held) in origins {
            self.shadow.origins.insert(to + offset, held);
        }
        Ok(())
    }

    fn run(
        &mut self,
        region: &Region,
        statements: &[Stmt],
        frame: &mut Frame,
    ) -> Result<(), Stop> {
        for statement in statements {
            if let Kind::Def(value) = statement.kind {
                Self::define(region, value, frame, self.tracer.pointer);
                continue;
            }
            if frame.opaque[statement.when as usize] {
                return Err(Stop::Opaque);
            }
            if frame.values[statement.when as usize] == 0 {
                continue;
            }
            self.tick()?;
            self.site = (region.record, statement.at);
            match &statement.kind {
                Kind::Def(_) => {}
                Kind::Load {
                    mem,
                    address,
                    result,
                } => {
                    let (at, lane) = Self::address(frame, *address)?;
                    let span = usize::from(mem.bytes);
                    let mut bytes = [0u8; 16];
                    let hidden = self.shadow.read(at, &mut bytes[..span]);
                    let value = eval::loaded(*mem, &bytes[..span]);
                    let fixed = self
                        .tracer
                        .fields
                        .get(&region.record)
                        .is_some_and(|fixed| fixed.contains(&statement.at));
                    // The call's own code reading host bytes of an argument
                    // buffer computes with data a replay would hold fixed.
                    if self.broken.is_none()
                        && !fixed
                        && Self::word_of(lane).is_some()
                        && self.shadow.written(at, span as u64) != span as u64
                    {
                        let site = self.site;
                        self.unreplayable(|| format!("the call's code reads host bytes at {at:#x} (record {} pc {})",
                            site.0, site.1));
                    }
                    self.attribute(
                        lane,
                        at,
                        span as u64,
                        false,
                        fixed.then_some(value),
                    )?;
                    frame.values[*result as usize] = value;
                    frame.opaque[*result as usize] = hidden;
                    frame.lanes[*result as usize] = if hidden {
                        NONE
                    } else {
                        self.pointer_lane(lane, at, mem.bytes, value as u64)
                    };
                    let cells = if hidden {
                        Vec::new()
                    } else {
                        self.cells(lane, at, mem.bytes, value)
                    };
                    if !cells.is_empty() || !frame.cells.is_empty() {
                        frame.set_wide(*result, &cells);
                    }
                }
                Kind::Store {
                    mem,
                    address,
                    value,
                }
                | Kind::Save {
                    mem,
                    address,
                    value,
                } => {
                    let (at, lane) = Self::address(frame, *address)?;
                    let span = usize::from(mem.bytes);
                    self.attribute(lane, at, span as u64, true, None)?;
                    let bytes = frame.values[*value as usize].to_le_bytes();
                    self.shadow.untag(at, span as u64);
                    self.shadow.write(
                        at,
                        &bytes[..span],
                        frame.opaque[*value as usize],
                    );
                    let held = frame.lanes[*value as usize];
                    let pointer = self.tracer.pointer;
                    let hidden = frame.opaque[*value as usize];
                    // Every pointer-wide cell of the stored bytes keeps the
                    // lane its value carries.
                    let mut cells = vec![(0u8, held)];
                    if mem.bytes > pointer && mem.bytes % pointer == 0 {
                        cells.extend(
                            (1..mem.bytes / pointer)
                                .map(|cell| (cell, frame.cell(*value, cell))),
                        );
                    }
                    let wide = cells
                        .iter()
                        .any(|&(cell, held)| cell > 0 && held != NONE);
                    if wide {
                        for &(cell, held) in &cells {
                            let from = usize::from(cell) * usize::from(pointer);
                            let part =
                                &bytes[from..from + usize::from(pointer)];
                            let named = (held != NONE).then(|| {
                                (
                                    held,
                                    part.iter().rev().fold(
                                        0u64,
                                        |word, &byte| {
                                            word << 8 | u64::from(byte)
                                        },
                                    ),
                                )
                            });
                            self.replay_store(
                                lane,
                                at + from as u64,
                                part,
                                hidden,
                                named,
                            );
                        }
                    } else {
                        let named = (held != NONE
                            && (mem.bytes == pointer || mem.bytes == 8))
                            .then_some((
                                held,
                                frame.values[*value as usize] as u64
                                    & cell_mask(pointer),
                            ));
                        self.replay_store(
                            lane,
                            at,
                            &bytes[..span],
                            hidden,
                            named,
                        );
                    }
                    if mem.bytes >= pointer && mem.bytes % pointer == 0 {
                        for (cell, held) in cells {
                            if held == NONE {
                                continue;
                            }
                            let place =
                                at + u64::from(cell) * u64::from(pointer);
                            self.shadow.tags.insert(place, held);
                            if (FRESH..STACK).contains(&held)
                                && let Some(word) = Self::word_of(lane)
                            {
                                let offset = place as i64
                                    - self.values[word as usize] as i64;
                                self.fresh[(held - FRESH) as usize].held =
                                    Some((word, offset));
                            } else if (FRESH..STACK).contains(&held)
                                && (FRESH..STACK).contains(&lane)
                            {
                                let container = lane - FRESH;
                                let offset = place as i64
                                    - self.fresh_bases[container as usize]
                                        as i64;
                                self.fresh[(held - FRESH) as usize].inside =
                                    Some((container, offset));
                            }
                        }
                    }
                }
                Kind::Copy {
                    destination,
                    source,
                    bytes,
                }
                | Kind::Move {
                    destination,
                    source,
                    bytes,
                } => {
                    let (to, to_lane) = Self::address(frame, *destination)?;
                    let (from, from_lane) = Self::address(frame, *source)?;
                    let (count, _) = Self::address(frame, *bytes)?;
                    if to_lane == NONE {
                        ::wasm_direct_core::tracing::debug!(
                            "Polytime lanes: copy at {} of record {} to {to:#x}: {}",
                            statement.at,
                            region.record,
                            Self::describe(region, frame, *destination, 4)
                        );
                    }
                    self.attribute(from_lane, from, count, false, None)?;
                    self.attribute(to_lane, to, count, true, None)?;
                    let overlapping =
                        matches!(statement.kind, Kind::Copy { .. })
                            && to > from
                            && to < from + count;
                    if overlapping {
                        let mut byte = [0u8; 1];
                        for offset in 0..count {
                            let hidden =
                                self.shadow.read(from + offset, &mut byte);
                            self.shadow.write(to + offset, &byte, hidden);
                        }
                        self.shadow.untag(to, count);
                    } else {
                        self.copy(from_lane, from, to, count)?;
                        // A fresh buffer's address the copy moves under an
                        // argument word is where the caller receives it.
                        if let Some(word) = Self::word_of(to_lane) {
                            let moved = self
                                .shadow
                                .tags
                                .range(to..to + count)
                                .filter(|&(_, &lane)| {
                                    (FRESH..STACK).contains(&lane)
                                })
                                .map(|(&address, &lane)| (address, lane))
                                .collect::<Vec<_>>();
                            for (address, lane) in moved {
                                let offset = address as i64
                                    - self.values[word as usize] as i64;
                                self.fresh[(lane - FRESH) as usize].held =
                                    Some((word, offset));
                            }
                        } else if (FRESH..STACK).contains(&to_lane) {
                            // A fresh buffer's address the copy moves into
                            // another fresh buffer travels with that buffer.
                            let container = to_lane - FRESH;
                            let moved = self
                                .shadow
                                .tags
                                .range(to..to + count)
                                .filter(|&(_, &lane)| {
                                    (FRESH..STACK).contains(&lane)
                                })
                                .map(|(&address, &lane)| (address, lane))
                                .collect::<Vec<_>>();
                            for (address, lane) in moved {
                                let offset = address as i64
                                    - self.fresh_bases[container as usize]
                                        as i64;
                                self.fresh[(lane - FRESH) as usize].inside =
                                    Some((container, offset));
                            }
                        }
                    }
                    // Bytes the call reads from the host or that a row wrote
                    // move on the device: one copy row from the source's
                    // place to the destination's.
                    let host = Self::word_of(from_lane).is_some()
                        && self.shadow.written(from, count) != count;
                    let mut held =
                        vec![0u8; usize::try_from(count).unwrap_or(0)];
                    let opaque = self.shadow.read(to, &mut held);
                    let overlapping = to < from.saturating_add(count)
                        && from < to.saturating_add(count);
                    if (host || opaque)
                        && !overlapping
                        && self
                            .replay_moved(to_lane, to, from_lane, from, count)
                    {
                        self.replay_pointers(to_lane, to, count);
                    } else {
                        self.replay_copied(to_lane, to, count);
                    }
                }
                Kind::Fill {
                    destination,
                    byte,
                    bytes,
                } => {
                    let (to, lane) = Self::address(frame, *destination)?;
                    let (count, _) = Self::address(frame, *bytes)?;
                    self.attribute(lane, to, count, true, None)?;
                    let fill = vec![
                        frame.values[*byte as usize] as u8;
                        usize::try_from(count).map_err(|_| {
                            Stop::Fail(String::from("fill width"))
                        })?
                    ];
                    self.shadow.untag(to, count);
                    self.shadow.write(to, &fill, frame.opaque[*byte as usize]);
                    self.replay_store(
                        lane,
                        to,
                        &fill,
                        frame.opaque[*byte as usize],
                        None,
                    );
                }
                Kind::Compare {
                    left,
                    right,
                    bytes,
                    result,
                } => {
                    let (first, first_lane) = Self::address(frame, *left)?;
                    let (second, second_lane) = Self::address(frame, *right)?;
                    let (count, _) = Self::address(frame, *bytes)?;
                    self.attribute(first_lane, first, count, false, None)?;
                    self.attribute(second_lane, second, count, false, None)?;
                    let length = usize::try_from(count).map_err(|_| {
                        Stop::Fail(String::from("compare width"))
                    })?;
                    let (mut one, mut other) =
                        (vec![0u8; length], vec![0u8; length]);
                    let hidden = self.shadow.read(first, &mut one)
                        | self.shadow.read(second, &mut other);
                    frame.values[*result as usize] =
                        u128::from(match one.cmp(&other) {
                            std::cmp::Ordering::Less => u64::MAX,
                            std::cmp::Ordering::Equal => 0,
                            std::cmp::Ordering::Greater => 1,
                        });
                    frame.opaque[*result as usize] = hidden;
                    frame.lanes[*result as usize] = NONE;
                }
                Kind::Atomic {
                    op,
                    mem,
                    address,
                    expected,
                    source,
                    result,
                } => {
                    let (at, lane) = Self::address(frame, *address)?;
                    let span = usize::from(mem.bytes);
                    self.attribute(lane, at, span as u64, false, None)?;
                    self.attribute(lane, at, span as u64, true, None)?;
                    if lane != STACK {
                        self.unreplayable(|| {
                            format!("an atomic access at {at:#x}")
                        });
                    }
                    let mut bytes = [0u8; 16];
                    let hidden = self.shadow.read(at, &mut bytes[..span]);
                    let observed = eval::loaded(*mem, &bytes[..span]) as u64;
                    let next = eval::folded(
                        *op,
                        mem.bytes,
                        observed,
                        frame.values[*expected as usize] as u64,
                        frame.values[*source as usize] as u64,
                    );
                    self.shadow.untag(at, span as u64);
                    self.shadow.write(
                        at,
                        &next.to_le_bytes()[..span],
                        hidden || frame.opaque[*source as usize],
                    );
                    frame.values[*result as usize] = u128::from(observed);
                    frame.opaque[*result as usize] = hidden;
                    frame.lanes[*result as usize] = NONE;
                }
                Kind::Call {
                    callee,
                    arguments,
                    results,
                } => {
                    let record = match callee {
                        Callee::Record(record) => *record,
                        Callee::Address(value) => {
                            let (address, _) = Self::address(frame, *value)?;
                            *self.tracer.entries.get(&(address as u32)).ok_or_else(||
                                Stop::Fail(format!("computed call {address:#x} names no record")))?
                        }
                    };
                    let passed = arguments
                        .iter()
                        .map(|&value| frame.values[value as usize])
                        .collect::<Vec<_>>();
                    let lanes = arguments
                        .iter()
                        .map(|&value| frame.lanes[value as usize])
                        .collect::<Vec<_>>();
                    let hidden = arguments
                        .iter()
                        .map(|&value| frame.opaque[value as usize])
                        .collect::<Vec<_>>();
                    let (answered, answered_lanes, answered_hidden) =
                        match self.tracer.allocators.get(&record) {
                            Some(&kind) => {
                                self.allocate(kind, &passed, &lanes, &hidden)?
                            }
                            None => {
                                self.call(record, &passed, &lanes, &hidden)?
                            }
                        };
                    if answered.len() != ir::FILE {
                        return Err(Stop::Fail(format!(
                            "record {record} leaves the traced call without a return"
                        )));
                    }
                    for (index, &result) in results.iter().enumerate() {
                        frame.values[result as usize] = answered[index];
                        frame.lanes[result as usize] = answered_lanes[index];
                        frame.opaque[result as usize] = answered_hidden[index];
                    }
                }
                Kind::Host { .. } | Kind::Opaque { .. } => {
                    return Err(Stop::Fail(format!(
                        "the traced call reaches a host operation at {}",
                        statement.at
                    )));
                }
                Kind::Loop(looped) => {
                    let stood = match (
                        self.skip,
                        self.tracer.skips.get(&(region.record, looped.id)),
                    ) {
                        (true, Some(plan)) => {
                            self.stand_in(looped, plan, frame)?
                        }
                        _ => false,
                    };
                    if !stood {
                        self.looped(region, looped, frame)?;
                    }
                }
                Kind::Trap => {
                    return Err(Stop::Fail(format!(
                        "the traced call traps at {}",
                        statement.at
                    )));
                }
            }
        }
        Ok(())
    }

    fn looped(
        &mut self,
        region: &Region,
        looped: &Loop,
        frame: &mut Frame,
    ) -> Result<(), Stop> {
        for (&header, &init) in looped.headers.iter().zip(&looped.inits) {
            frame.values[header as usize] = frame.values[init as usize];
            frame.take_lanes(header, init);
            frame.opaque[header as usize] = frame.opaque[init as usize];
        }
        frame.counters[looped.id as usize] = 0;
        let mut next = Vec::with_capacity(looped.nexts.len());
        loop {
            self.run(region, &looped.body, frame)?;
            if frame.opaque[looped.continues as usize] {
                return Err(Stop::Opaque);
            }
            if frame.values[looped.continues as usize] != 0 {
                next.clear();
                next.extend(looped.nexts.iter().map(|&value| {
                    (
                        frame.values[value as usize],
                        frame.lanes[value as usize],
                        frame.opaque[value as usize],
                        frame.wide(value),
                    )
                }));
                for (&header, (value, lane, hidden, wide)) in
                    looped.headers.iter().zip(&next)
                {
                    frame.values[header as usize] = *value;
                    frame.lanes[header as usize] = *lane;
                    frame.opaque[header as usize] = *hidden;
                    if !wide.is_empty() || !frame.cells.is_empty() {
                        frame.set_wide(header, wide);
                    }
                }
                frame.counters[looped.id as usize] += 1;
                self.tick()?;
                continue;
            }
            let mut taken = None;
            for (ordinal, exit) in looped.exits.iter().enumerate() {
                if frame.opaque[exit.when as usize] {
                    return Err(Stop::Opaque);
                }
                if frame.values[exit.when as usize] != 0 {
                    taken = Some(ordinal);
                    break;
                }
            }
            let taken = taken.ok_or_else(|| {
                Stop::Fail(format!("loop {} ends on no edge", looped.id))
            })?;
            for (&leave, &value) in
                looped.leaves.iter().zip(&looped.exits[taken].values)
            {
                frame.values[leave as usize] = frame.values[value as usize];
                frame.take_lanes(leave, value);
                frame.opaque[leave as usize] = frame.opaque[value as usize];
            }
            frame.values[looped.which as usize] = taken as u128;
            frame.lanes[looped.which as usize] = NONE;
            frame.opaque[looped.which as usize] = false;
            return Ok(());
        }
    }

    /// Stand in for one nest by its index maps; `false` where a value it
    /// needs is unknown or a trip has no count.
    fn stand_in(
        &mut self,
        looped: &Loop,
        plan: &Skip,
        frame: &mut Frame,
    ) -> Result<bool, Stop> {
        let inside = plan.loops.iter().map(|trip| trip.id).collect::<Vec<_>>();
        let value = |frame: &Frame, value: V| -> Option<i128> {
            (!frame.opaque[value as usize])
                .then(|| i128::from(frame.values[value as usize] as u64 as i64))
        };
        // The form at one assignment of the nest's counters.
        let evaluate = |frame: &Frame,
                        form: &Affine,
                        counters: &[i128]|
         -> Option<i128> {
            let mut total = i128::from(form.constant);
            for (term, &coefficient) in &form.terms {
                let held = match term {
                    Term::Value(atom) => value(frame, *atom)?,
                    Term::Counter(id) => match inside
                        .iter()
                        .position(|inner| inner == id)
                    {
                        Some(position) => counters[position],
                        None => i128::from(*frame.counters.get(*id as usize)?),
                    },
                };
                total = total
                    .checked_add(held.checked_mul(i128::from(coefficient))?)?;
            }
            Some(total)
        };
        // Trips: each loop's largest count over the corners of the loops
        // around it.
        let mut trips = vec![0u64; plan.loops.len()];
        for (position, trip) in plan.loops.iter().enumerate() {
            let mut chain = Vec::new();
            let mut at = trip.parent;
            while let Some(parent) = at {
                chain.push(parent);
                at = plan.loops[parent].parent;
            }
            let mut largest = 0u64;
            for corner in 0..1u64 << chain.len() {
                let mut counters = vec![0i128; plan.loops.len()];
                for (bit, &parent) in chain.iter().enumerate() {
                    if corner >> bit & 1 == 1 {
                        counters[parent] =
                            i128::from(trips[parent].saturating_sub(1));
                    }
                }
                let (Some(first), Some(bound)) = (
                    evaluate(frame, &trip.first, &counters),
                    evaluate(frame, &trip.bound, &counters),
                ) else {
                    return Ok(false);
                };
                let Some(count) = iterations(
                    first,
                    i128::from(trip.step),
                    trip.compare,
                    bound,
                    trip.counter_left,
                ) else {
                    return Ok(false);
                };
                largest = largest.max(count);
            }
            trips[position] = largest;
        }
        // Ranges of every access over the box of counters.
        let mut ranges = Vec::with_capacity(plan.accesses.len());
        for (write, bytes, form) in &plan.accesses {
            let mut lanes = form.terms.iter().filter_map(
                |(term, &coefficient)| match term {
                    Term::Value(atom)
                        if coefficient == 1
                            && frame.lanes[*atom as usize] != NONE =>
                    {
                        Some(frame.lanes[*atom as usize])
                    }
                    _ => None,
                },
            );
            let lane = lanes.next().unwrap_or(NONE);
            if lanes.next().is_some() {
                return Ok(false);
            }
            let mut low = i128::from(form.constant);
            let mut high = low;
            for (term, &coefficient) in &form.terms {
                let coefficient = i128::from(coefficient);
                match term {
                    Term::Value(atom) => {
                        let Some(held) = value(frame, *atom) else {
                            return Ok(false);
                        };
                        low += held * coefficient;
                        high += held * coefficient;
                    }
                    Term::Counter(id) => match inside
                        .iter()
                        .position(|inner| inner == id)
                    {
                        Some(position) => {
                            let span = coefficient
                                * i128::from(trips[position].saturating_sub(1));
                            low += span.min(0);
                            high += span.max(0);
                        }
                        None => {
                            let Some(&held) = frame.counters.get(*id as usize)
                            else {
                                return Ok(false);
                            };
                            low += i128::from(held) * coefficient;
                            high += i128::from(held) * coefficient;
                        }
                    },
                }
            }
            let (Ok(low), Ok(end)) =
                (u64::try_from(low), u64::try_from(high + i128::from(*bytes)))
            else {
                return Ok(false);
            };
            if lane == NONE && (*write || end > self.tracer.data_end) {
                return Ok(false);
            }
            ranges.push((*write, lane, low, end, *bytes));
        }
        for &(write, lane, low, end, _) in
            ranges.iter().filter(|range| !range.0)
        {
            self.attribute(lane, low, end - low, write, None)?;
        }
        // A copy nest moves its bytes on the device: one byte copy row over
        // the nest's loops, the copy's element as the innermost axis.
        let mut moved = None;
        let copied = match plan.copy {
            Some((load, store))
                if ranges.iter().all(|range| range.1 != STACK || !range.0) =>
            {
                let base = |form: &Affine| {
                    evaluate(frame, form, &vec![0i128; plan.loops.len()])
                };
                let (read, written) =
                    (&plan.accesses[load], &plan.accesses[store]);
                let dims = plan
                    .loops
                    .iter()
                    .zip(&trips)
                    .map(|(trip, &count)| {
                        (
                            count,
                            read.2.stride(trip.id),
                            written.2.stride(trip.id),
                        )
                    })
                    .collect::<Vec<_>>();
                match (base(&read.2), base(&written.2)) {
                    (Some(from), Some(to)) if from >= 0 && to >= 0 => {
                        moved = Some((
                            ranges[load].1,
                            from as u64,
                            to as u64,
                            dims.clone(),
                            read.1,
                        ));
                        self.replay_strided(
                            ranges[store].1,
                            to as u64,
                            ranges[load].1,
                            from as u64,
                            &dims,
                            read.1,
                        )
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        for &(write, lane, low, end, bytes) in
            ranges.iter().filter(|range| range.0)
        {
            self.attribute(lane, low, end - low, write, None)?;
            if lane != STACK && !copied {
                self.unreplayable(|| {
                    format!("a loop nest writes {low:#x}..{end:#x}")
                });
            }
            if let Some(word) = Self::word_of(lane)
                && let Some(buffer) = self.usage[word as usize].buffer.as_mut()
            {
                // Element writes count at their own width.
                let slot = width_slot(end - low);
                buffer.writes[slot] =
                    buffer.writes[slot].saturating_sub(end - low);
                buffer.writes[width_slot(u64::from(bytes))] += end - low;
            }
            // A copy leaves the bytes it moves; any other nest leaves its
            // writes unknown.
            if moved.is_none() {
                self.shadow.mark(low, end - low);
            }
        }
        if let Some((lane, from, to, dims, element)) = moved {
            self.copy_strided(lane, from, to, &dims, element)?;
        }
        // Statements the iterations run, and the contraction widths.
        let mut product = vec![1u64; plan.loops.len()];
        for (position, trip) in plan.loops.iter().enumerate() {
            let outer = trip.parent.map_or(1, |parent| product[parent]);
            product[position] = outer.saturating_mul(trips[position]);
            self.steps = self
                .steps
                .saturating_add(product[position].saturating_mul(trip.own));
            if trip.contraction && trips[position] > 1 {
                self.widths.insert(trips[position]);
            }
        }
        // What the nest leaves.
        let mut counters = vec![0i128; plan.loops.len()];
        counters[0] = i128::from(trips[0].saturating_sub(1));
        for (slot, form) in plan.leaves.iter().enumerate() {
            let leave = looped.leaves[slot] as usize;
            let computed = form.as_ref().and_then(|form| {
                evaluate(frame, form, &counters).map(|held| (held, form))
            });
            match computed {
                Some((held, form)) => {
                    frame.values[leave] = u128::from(held as u64);
                    frame.opaque[leave] = false;
                    frame.lanes[leave] = form
                        .terms
                        .iter()
                        .find_map(|(term, &coefficient)| match term {
                            Term::Value(atom)
                                if coefficient == 1
                                    && frame.lanes[*atom as usize] != NONE =>
                            {
                                Some(frame.lanes[*atom as usize])
                            }
                            _ => None,
                        })
                        .unwrap_or(NONE);
                }
                None => {
                    frame.values[leave] = 0;
                    frame.opaque[leave] = true;
                    frame.lanes[leave] = NONE;
                }
            }
        }
        frame.values[looped.which as usize] = plan.normal as u128;
        frame.opaque[looped.which as usize] = false;
        frame.lanes[looped.which as usize] = NONE;
        self.skipped += 1;
        Ok(true)
    }

    /// The trace of the finished call: argument words classified, fields of
    /// argument structures added, words in canonical order.
    fn finish(mut self, _record: u32) -> CallTrace {
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Role {
            Buffer,
            Struct,
            Value,
            Unused,
        }
        let lane = |index: usize, values: &[u64], walker: &Self| -> bool {
            index < walker.roots as usize && walker.names_memory(values[index])
        };
        let mut roles = Vec::with_capacity(self.paths.len());
        for index in 0..self.paths.len() {
            let usage = &self.usage[index];
            let role = match (&usage.buffer, usage.plain) {
                (Some(_), true) => Role::Buffer,
                (Some(_), false) => Role::Struct,
                (None, _)
                    if index < self.roots as usize
                        && self.loaded.contains(index as u32)
                        && !lane(index, &self.values, &self) =>
                {
                    Role::Value
                }
                (None, _) => Role::Unused,
            };
            roles.push(role);
        }
        // Scalar fields of argument structures are words of their own; a
        // field whose value read as an address and that no access followed
        // is one of them.
        for index in 0..roles.len() {
            if roles[index] != Role::Struct {
                continue;
            }
            let fields = self.usage[index]
                .fields
                .iter()
                .map(|(&key, &value)| (key, value))
                .collect::<Vec<_>>();
            for ((offset, bytes), value) in fields {
                let path = Path::Field {
                    parent: index as u32,
                    offset,
                    bytes,
                };
                if let Some(&held) = self.by_path.get(&path) {
                    let held = held as usize;
                    if roles.get(held) == Some(&Role::Unused) {
                        roles[held] = Role::Value;
                        self.loaded.insert(held as u32);
                    }
                    continue;
                }
                self.by_path.insert(path, self.paths.len() as u32);
                self.paths.push(path);
                self.values.push(value);
                self.usage.push(Usage::default());
                roles.push(Role::Value);
                self.loaded.insert(self.paths.len() as u32 - 1);
            }
        }
        // Fields of a buffer are data; fields of a structure are words.
        for index in 0..roles.len() {
            if let Path::Field { parent, .. } = self.paths[index]
                && roles[parent as usize] == Role::Buffer
                && roles[index] == Role::Value
            {
                roles[index] = Role::Unused;
            }
        }
        // Every word a replayed address counts from stays: the stage
        // addresses its rows and stores through it.
        let mut referenced = vec![false; roles.len()];
        let mut reference = |address: &ReplayAddress| {
            if let ReplayBase::Word(word) = address.base
                && let Some(held) = referenced.get_mut(word as usize)
            {
                *held = true;
            }
        };
        for event in &self.replay {
            match event {
                ReplayEvent::Row { relocations, .. } => relocations
                    .iter()
                    .for_each(|(_, address)| reference(address)),
                ReplayEvent::Store { at, pointer, .. } => {
                    reference(at);
                    if let Some(pointer) = pointer {
                        reference(pointer);
                    }
                }
                ReplayEvent::Allocate { .. } => {}
            }
        }
        // Keep every root, every used field and the parents of kept fields.
        let mut kept = vec![false; roles.len()];
        for index in (0..roles.len()).rev() {
            let used = roles[index] != Role::Unused
                || kept[index]
                || referenced[index];
            if index < self.roots as usize || used {
                kept[index] = true;
                if let Path::Field { parent, .. } = self.paths[index] {
                    kept[parent as usize] = true;
                }
            }
        }
        // Words protocol: slots past the last one the call reads leave the
        // list.
        let roots = match self.protocol {
            Protocol::Words => (0..self.roots).filter(|&slot| self.loaded.contains(slot)
                || roles[slot as usize] != Role::Unused || referenced[slot as usize]
                || self.paths.iter().zip(&kept).any(|(path, &held)|
                    held && matches!(path, Path::Field { parent, .. } if *parent == slot)))
                .max().map_or(0, |last| last + 1),
            Protocol::Registers => self.roots,
        };
        // Canonical order: roots, then fields breadth first by offset.
        let mut order: Vec<u32> = (0..roots).collect();
        let mut at = 0;
        while at < order.len() {
            let parent = order[at];
            let mut children = (0..self.paths.len() as u32).filter(|&index| kept[index as usize]
                && matches!(self.paths[index as usize], Path::Field { parent: held, .. } if held == parent))
                .collect::<Vec<_>>();
            children.sort_by_key(|&index| match self.paths[index as usize] {
                Path::Field { offset, bytes, .. } => (offset, bytes),
                _ => (0, 0),
            });
            order.extend(children);
            at += 1;
        }
        let mut final_index = vec![u32::MAX; self.paths.len()];
        for (position, &index) in order.iter().enumerate() {
            final_index[index as usize] = position as u32;
        }
        let paths = order
            .iter()
            .map(|&index| match self.paths[index as usize] {
                Path::Field {
                    parent,
                    offset,
                    bytes,
                } => Path::Field {
                    parent: final_index[parent as usize],
                    offset,
                    bytes,
                },
                other => other,
            })
            .collect::<Vec<_>>();
        let mut buffers = BTreeMap::new();
        let (mut values, mut structs, mut loaded) =
            (Mask::new(), Mask::new(), Mask::new());
        for (position, &index) in order.iter().enumerate() {
            let position = position as u32;
            let index = index as usize;
            if self.loaded.contains(index as u32)
                || roles[index] != Role::Unused
            {
                loaded.insert(position);
            }
            match roles[index] {
                Role::Buffer => {
                    if let Some(mut buffer) = self.usage[index].buffer {
                        if let Some((lo, hi)) = buffer.written {
                            let start = (self.values[index] as i64 + lo) as u64;
                            buffer.dense =
                                self.shadow.written(start, (hi - lo) as u64)
                                    == (hi - lo) as u64;
                        }
                        buffers.insert(position, buffer);
                    }
                }
                Role::Struct => structs.insert(position),
                Role::Value => values.insert(position),
                Role::Unused => {}
            }
        }
        let fresh = self
            .fresh
            .iter()
            .map(|held| FreshTrace {
                held: held.held.and_then(|(word, offset)| {
                    (final_index[word as usize] != u32::MAX)
                        .then(|| (final_index[word as usize], offset))
                }),
                ..*held
            })
            .collect();
        let words = order
            .iter()
            .map(|&index| self.values[index as usize])
            .collect::<Vec<_>>();
        self.values = words;
        // Replay events name argument words by their canonical index.
        let replay = match (self.skip, self.broken.take()) {
            (false, _) => Err(String::from(
                "the call's control reads values its rows write",
            )),
            (true, Some(reason)) => Err(reason),
            (true, None) => {
                let place =
                    |address: ReplayAddress| -> Result<ReplayAddress, String> {
                        match address.base {
                            ReplayBase::Word(word) => {
                                match final_index.get(word as usize).copied() {
                                    Some(index) if index != u32::MAX => {
                                        Ok(ReplayAddress {
                                            base: ReplayBase::Word(index),
                                            ..address
                                        })
                                    }
                                    _ => Err(format!(
                                        "a replayed address counts from word {word}, which the call leaves"
                                    )),
                                }
                            }
                            ReplayBase::Fresh(_) | ReplayBase::Constant(_) => {
                                Ok(address)
                            }
                        }
                    };
                std::mem::take(&mut self.replay)
                    .into_iter()
                    .map(|event| {
                        Ok(match event {
                            ReplayEvent::Row {
                                row,
                                words,
                                relocations,
                            } => ReplayEvent::Row {
                                row,
                                words,
                                relocations: relocations
                                    .into_iter()
                                    .map(|(word, address)| {
                                        Ok((word, place(address)?))
                                    })
                                    .collect::<Result<_, String>>()?,
                            },
                            ReplayEvent::Store { at, bytes, pointer } => {
                                ReplayEvent::Store {
                                    at: place(at)?,
                                    bytes,
                                    pointer: pointer.map(place).transpose()?,
                                }
                            }
                            allocate @ ReplayEvent::Allocate { .. } => allocate,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()
            }
        };
        CallTrace {
            protocol: self.protocol,
            paths,
            loaded,
            values,
            structs,
            buffers,
            fresh,
            widths: self.widths,
            programs: self.programs,
            staging: self.staging,
            forms: self.forms,
            steps: self.steps,
            evaluated: self.evaluated,
            skipped: self.skipped,
            replay,
            replay_constants: std::mem::take(&mut self.replay_constants),
        }
    }
}

/// The low `pointer` bytes of a word.
fn cell_mask(pointer: u8) -> u64 {
    if pointer >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * u32::from(pointer))) - 1
    }
}

/// Slot of one access width in [`BufferTrace::writes`].
fn width_slot(len: u64) -> usize {
    match len {
        2 => 1,
        4 => 2,
        8 => 3,
        _ => 0,
    }
}

/// Element width of a port from the bytes written per access width.
fn element_width(writes: [u64; 4]) -> u32 {
    [(1usize, 2u32), (2, 4), (3, 8)]
        .into_iter()
        .filter(|&(slot, _)| writes[slot] > 0)
        .max_by_key(|&(slot, _)| writes[slot])
        .map_or(1, |(_, width)| width)
}

// ---------------------------------------------------------------------------
// File origins

pub use crate::compiler::store::Origin;
pub use crate::consts::compiler::trace::MAX_WORDS;
use crate::consts::compiler::trace::{
    ALLOCATION_STATEMENTS, ARRAY, BACKING_CHUNK, BACKING_PROBE, DEPTH,
    FRAME_CONSTANT_BYTES, FRESH, FRESH_BELOW_STACK, NONE, ORIGIN_BYTES, PAGE,
    STACK, STACK_TOP, TRACE_STATEMENTS, TRIP_LIMIT,
};

/// Guest bytes the guest read from one file through a host call, and where
/// in that file they start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRegion {
    pub guest: u64,
    pub bytes: u64,
    pub origin: Origin,
}

/// One tensor a safetensors header names: data byte range in the file and
/// element type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTensor {
    pub start: u64,
    pub end: u64,
    pub dtype: String,
}

/// Tensors of a safetensors file, by data start; `file` names the file at
/// offset zero.
pub fn file_tensors(
    file: &Origin,
    store: &dyn crate::compiler::store::Store,
) -> Option<Vec<FileTensor>> {
    let length = store.read_origin(file, 8).ok()?;
    let length = u64::from_le_bytes(length.get(..8)?.try_into().ok()?);
    if length > 1 << 30 {
        return None;
    }
    let header = store.read_origin(&file.at(8), length).ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    let base = 8 + length;
    let mut tensors = header
        .as_object()?
        .iter()
        .filter(|(name, _)| *name != "__metadata__")
        .filter_map(|(_, tensor)| {
            let offsets = tensor.get("data_offsets")?.as_array()?;
            Some(FileTensor {
                start: base + offsets.first()?.as_u64()?,
                end: base + offsets.get(1)?.as_u64()?,
                dtype: tensor.get("dtype")?.as_str()?.to_owned(),
            })
        })
        .collect::<Vec<_>>();
    tensors.sort_by_key(|tensor| tensor.start);
    Some(tensors)
}

/// stage element type of a safetensors dtype.
fn port_dtype(dtype: &str) -> &'static str {
    match dtype {
        "BF16" => "Bfloat16",
        "F16" => "Float16",
        "F32" => "Float32",
        "F64" => "Float64",
        "I32" => "RawInt32",
        "U32" => "RawUint32",
        "I16" => "RawInt16",
        "U16" => "RawUint16",
        "I64" => "RawInt64",
        "U64" => "RawUint64",
        "BOOL" => "Bool",
        "I8" => "RawInt8",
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
/// or object span the word's range lies in) or guest heap.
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
pub fn file_backing(
    regions: &[FileRegion],
    tensors: &BTreeMap<Origin, Option<Vec<FileTensor>>>,
    address: u64,
    lo: i64,
    hi: i64,
) -> Option<FileBacking> {
    let start = (address as i64 + lo) as u64;
    let end = (address as i64 + hi) as u64;
    let Some(region) = regions.iter().find(|region| {
        region.guest <= start && end <= region.guest + region.bytes
    }) else {
        return joined_backing(regions, tensors, start, end);
    };
    let offset = region.origin.offset();
    let file_start = offset + (start - region.guest);
    let file_end = offset + (end - region.guest);
    let tensor = tensors
        .get(&region.origin.at(0))
        .and_then(Option::as_ref)
        .and_then(|tensors| {
            tensors.iter().find(|tensor| {
                tensor.start <= file_start && file_end <= tensor.end
            })
        });
    match tensor {
        Some(tensor)
            if tensor.start >= offset
                && tensor.end <= offset + region.bytes =>
        {
            let guest = region.guest + (tensor.start - offset);
            Some(FileBacking {
                guest: (guest, guest + (tensor.end - tensor.start)),
                dtype: Some(port_dtype(&tensor.dtype).to_owned()),
            })
        }
        _ => Some(FileBacking {
            guest: (region.guest, region.guest + region.bytes),
            dtype: None,
        }),
    }
}

/// `[start, end)` over consecutive reads that each hold one whole file
/// tensor, all of one element type: the reads' joined guest range.
fn joined_backing(
    regions: &[FileRegion],
    tensors: &BTreeMap<Origin, Option<Vec<FileTensor>>>,
    start: u64,
    end: u64,
) -> Option<FileBacking> {
    let mut cursor = start;
    let mut first = None;
    let mut dtype: Option<&str> = None;
    while cursor < end {
        let region = regions.iter().find(|region| {
            region.guest <= cursor && cursor < region.guest + region.bytes
        })?;
        if first.is_some() && region.guest != cursor {
            return None;
        }
        let offset = region.origin.offset();
        let tensor = tensors
            .get(&region.origin.at(0))
            .and_then(Option::as_ref)?
            .iter()
            .find(|tensor| {
                tensor.start == offset && tensor.end == offset + region.bytes
            })?;
        let kind = port_dtype(&tensor.dtype);
        if dtype.is_some_and(|held| held != kind) {
            return None;
        }
        dtype = Some(kind);
        first.get_or_insert(region.guest);
        cursor = region.guest + region.bytes;
    }
    Some(FileBacking {
        guest: (first?, cursor),
        dtype: dtype.map(str::to_owned),
    })
}

/// The read whose object span holds exactly the bytes `bytes` of guest range
/// `[address, address + bytes.len())`: a guest copy of a stored span (a
/// typed vector the guest filled from one read) is that span.
pub fn identity_backing(
    regions: &[FileRegion],
    store: &dyn crate::compiler::store::Store,
    address: u64,
    bytes: &[u8],
) -> Option<FileBacking> {
    let length = bytes.len() as u64;
    if length < PAGE {
        return None;
    }
    let mut seen = BTreeSet::new();
    for region in regions.iter().filter(|region| region.bytes == length) {
        if !seen.insert(region.origin.clone()) {
            continue;
        }
        let Ok(head) = store.read_origin(&region.origin, BACKING_PROBE) else {
            continue;
        };
        if head.as_slice() != &bytes[..BACKING_PROBE as usize] {
            continue;
        }
        let mut offset = 0u64;
        let mut equal = true;
        while offset < length && equal {
            let amount = (length - offset).min(BACKING_CHUNK);
            let held = store.read_origin(
                &region.origin.at(region.origin.offset() + offset),
                amount,
            );
            equal = held.is_ok_and(|held| {
                held.as_slice()
                    == &bytes[offset as usize..(offset + amount) as usize]
            });
            offset += amount;
        }
        if equal {
            return Some(FileBacking {
                guest: (address, address + length),
                dtype: None,
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Stage plans

/// One observed bucket of a candidate callee: the words of a traced call and
/// the file backing of its address words.
#[derive(Clone, Debug)]
pub struct ObservedBucket {
    pub words: Vec<u64>,
    pub trace: CallTrace,
    pub files: BTreeMap<u32, FileBacking>,
}

/// How a call moves one port's bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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

/// One stage of one candidate callee: the bucket key, the ports and the
/// layout stage a lowering compiles.
#[derive(Clone, Debug)]
pub struct StagePlan {
    pub callee: u32,
    pub protocol: Protocol,
    /// Where each argument word lives.
    pub paths: Vec<Path>,
    /// Values of the value words the stage compiles as immediates.
    pub key: Vec<u64>,
    /// Value words of the callee: the immediates and the runtime word.
    pub values: Mask,
    /// Address words of the traced calls the stage follows.
    pub addresses: Mask,
    pub word_count: usize,
    pub inputs: Vec<PortPlan>,
    pub outputs: Vec<PortPlan>,
    /// Allocations the caller receives, output ports after the guest's.
    pub fresh: Vec<FreshPort>,
    pub stage: Value,
    /// The value word the stage reads at run time, its served values and the
    /// laws of its ports; `None` for the stage of one exact bucket.
    pub runtime: Option<RuntimeWord>,
}

/// The value word one stage reads from its runtime port.
#[derive(Clone, Debug)]
pub(crate) struct RuntimeWord {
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
pub(crate) struct PortLaw {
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
pub(crate) struct ExtentLaw {
    pub period: u64,
    pub table: Vec<i128>,
    pub linear: i128,
    pub square: i128,
    pub denominator: i128,
}

/// Exact rational of the law fit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Ratio {
    n: i128,
    d: i128,
}

impl Ratio {
    const ZERO: Self = Self { n: 0, d: 1 };

    fn new(n: i128, d: i128) -> Option<Self> {
        if d == 0 {
            return None;
        }
        let g = gcd(n.unsigned_abs(), d.unsigned_abs()).max(1) as i128;
        let sign = if d < 0 { -1 } else { 1 };
        Some(Self {
            n: sign * n / g,
            d: sign * d / g,
        })
    }

    fn integer(n: i128) -> Self {
        Self { n, d: 1 }
    }

    fn add(self, other: Self) -> Option<Self> {
        Self::new(
            self.n
                .checked_mul(other.d)?
                .checked_add(other.n.checked_mul(self.d)?)?,
            self.d.checked_mul(other.d)?,
        )
    }

    fn sub(self, other: Self) -> Option<Self> {
        self.add(Self {
            n: -other.n,
            d: other.d,
        })
    }

    fn scale(self, factor: i128) -> Option<Self> {
        Self::new(self.n.checked_mul(factor)?, self.d)
    }

    fn divide(self, divisor: i128) -> Option<Self> {
        Self::new(self.n, self.d.checked_mul(divisor)?)
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

impl ExtentLaw {
    /// The law's value at `value`, where it is an integer.
    pub fn at(&self, value: u64) -> Option<i64> {
        let v = i128::from(value);
        let residue = usize::try_from(value % self.period).ok()?;
        let total = self
            .table
            .get(residue)?
            .checked_add(self.linear.checked_mul(v)?)?
            .checked_add(self.square.checked_mul(v.checked_mul(v)?)?)?;
        if total % self.denominator != 0 {
            return None;
        }
        i64::try_from(total / self.denominator).ok()
    }

    /// `a·v² + b·v + t[v mod p]` over the denominator, for logs.
    pub fn describe(&self) -> String {
        let mut text = String::new();
        if self.square != 0 {
            text.push_str(&format!("{}v²+", self.square));
        }
        if self.linear != 0 {
            text.push_str(&format!("{}v+", self.linear));
        }
        if self.period == 1 {
            text.push_str(&self.table[0].to_string());
        } else {
            text.push_str(&format!("t[v mod {}]", self.period));
        }
        if self.denominator != 1 {
            text = format!("({text})/{}", self.denominator);
        }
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
        if points.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        for period in [1u64, 2, 4, 8, 16, 32, 64] {
            let mut groups = BTreeMap::<u64, Vec<(i128, i128)>>::new();
            for &(v, y) in &points {
                groups
                    .entry(v % period)
                    .or_default()
                    .push((i128::from(v), i128::from(y)));
            }
            if groups.len() as u64 != period {
                break;
            }
            for degree in 0..=2usize {
                if points.len() < period as usize + degree + 1 {
                    continue;
                }
                let Some(widest) =
                    groups.values().max_by_key(|group| group.len())
                else {
                    continue;
                };
                if widest.len() < degree + 1 {
                    continue;
                }
                let Some((linear, square)) =
                    coefficients(&widest[..degree + 1])
                else {
                    continue;
                };
                let polynomial = |v: i128| -> Option<Ratio> {
                    linear.scale(v)?.add(square.scale(v.checked_mul(v)?)?)
                };
                let Some(table) = groups
                    .values()
                    .map(|group| {
                        let (v, y) = group[0];
                        Ratio::integer(y).sub(polynomial(v)?)
                    })
                    .collect::<Option<Vec<_>>>()
                else {
                    continue;
                };
                let fits = groups.iter().all(|(&residue, group)| {
                    group.iter().all(|&(v, y)| {
                        polynomial(v).and_then(|value| {
                            value.add(table[residue as usize])
                        }) == Some(Ratio::integer(y))
                    })
                });
                if !fits {
                    continue;
                }
                let denominator = table
                    .iter()
                    .chain([&linear, &square])
                    .try_fold(1i128, |lcm, ratio| {
                        let g = gcd(lcm.unsigned_abs(), ratio.d.unsigned_abs())
                            as i128;
                        lcm.checked_mul(ratio.d / g)
                    })?;
                let lift =
                    |ratio: &Ratio| ratio.n.checked_mul(denominator / ratio.d);
                return Some(Self {
                    period,
                    table: table
                        .iter()
                        .map(lift)
                        .collect::<Option<Vec<_>>>()?,
                    linear: lift(&linear)?,
                    square: lift(&square)?,
                    denominator,
                });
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
        [(v0, y0), (v1, y1)] => {
            Some((Ratio::new(y1 - y0, v1 - v0)?, Ratio::ZERO))
        }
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
    /// Stages of every observed bucket of one callee.
    pub fn derive(
        buckets: &[ObservedBucket],
        callee: u32,
    ) -> Result<Vec<Self>, String> {
        Self::derive_held(callee, buckets, &BTreeMap::new())
    }

    /// Stages as [`Self::derive`], with each port whose guest start appears
    /// in `held` holding at least that many bytes: device state that several
    /// callees read and write keeps one layout across them.
    pub fn derive_held(
        callee: u32,
        buckets: &[ObservedBucket],
        held: &BTreeMap<i64, u64>,
    ) -> Result<Vec<Self>, String> {
        let first = buckets
            .first()
            .ok_or("a callee stage requires an observed bucket")?;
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
        buckets
            .iter()
            .map(|bucket| {
                if bucket.trace.values() != values
                    || bucket.trace.paths != first.trace.paths
                {
                    return Err(String::from(
                        "buckets of one callee load different argument words",
                    ));
                }
                let (inputs, outputs) = Self::layout(bucket, &capacity, held)?;
                let fresh = fresh_layout(&bucket.trace, 1);
                let mut stage = stage_json(
                    callee,
                    &values,
                    bucket,
                    &inputs,
                    &outputs,
                    &bucket.trace.widths,
                    None,
                    json!({"words": value_words(&bucket.words, &values)}),
                    &fresh,
                );
                // The stage of one exact bucket replays the call's rows where
                // its control and addresses hold for every call
                // of the bucket.
                match &bucket.trace.replay {
                    Ok(events) => {
                        stage["replay"] = Value::Array(
                            events.iter().map(ReplayEvent::json).collect(),
                        );
                        stage["replay_constants"] = Value::Array(
                            bucket
                                .trace
                                .replay_constants
                                .iter()
                                .map(|bytes| {
                                    json!(
                                        bytes
                                            .iter()
                                            .map(|byte| format!("{byte:02x}"))
                                            .collect::<String>()
                                    )
                                })
                                .collect(),
                        );
                    }
                    Err(reason) => stage["replay_reason"] = json!(reason),
                }
                Ok(Self {
                    callee,
                    protocol: bucket.trace.protocol,
                    paths: bucket.trace.paths.clone(),
                    key: bucket_key(&bucket.words, &values),
                    values: values.clone(),
                    addresses: bucket.trace.addresses(),
                    word_count: bucket.trace.word_count(),
                    inputs,
                    outputs,
                    fresh: fresh.0,
                    stage,
                    runtime: None,
                })
            })
            .collect()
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
    pub fn derive_classes(
        callee: u32,
        word: u32,
        real: &[ObservedBucket],
        synthetic: &[ObservedBucket],
        untraced: &BTreeSet<u64>,
        classes: &[(u64, u64)],
    ) -> Result<Vec<Self>, String> {
        let at = |bucket: &ObservedBucket| {
            bucket.words.get(word as usize).copied().unwrap_or(0)
        };
        let base = real
            .iter()
            .max_by_key(|bucket| at(bucket))
            .ok_or("a runtime stage requires an observed bucket")?;
        let values = base.trace.values();
        if !values.contains(word) {
            return Err(format!("word {word} is no value word"));
        }
        let fixed = values.without(word);
        let key = bucket_key(&base.words, &fixed);
        let (none, unshared) = (BTreeMap::new(), BTreeMap::new());
        let (inputs, outputs) = Self::layout(base, &none, &unshared)?;
        let shape = |ports: &[PortPlan]| {
            ports
                .iter()
                .map(|port| {
                    (
                        port.kind,
                        port.words.clone(),
                        port.start,
                        port.dtype.clone(),
                        port.written.is_some(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let signature = (shape(&inputs), shape(&outputs));
        let count = inputs.len() + outputs.len();
        // Points per port: bytes, written start, written end; real then
        // synthetic.
        let mut points = vec![
            [
                [Vec::new(), Vec::new(), Vec::new()],
                [Vec::new(), Vec::new(), Vec::new()]
            ];
            count
        ];
        let mut widths: Option<BTreeSet<u64>> = None;
        let mut class_widths = BTreeMap::<u64, BTreeSet<u64>>::new();
        // Values whose call groups its buffers another way or traces to no
        // call.
        let mut regrouped = untraced.clone();
        for (bucket, synthetic) in real
            .iter()
            .map(|bucket| (bucket, 0usize))
            .chain(synthetic.iter().map(|bucket| (bucket, 1usize)))
        {
            let mismatch = |reason: String| {
                if synthetic == 1 { Ok(()) } else { Err(reason) }
            };
            if !same_path(base, bucket, word) {
                mismatch(format!(
                    "the call at {} loads other value words",
                    at(bucket)
                ))?;
                regrouped.insert(at(bucket));
                continue;
            }
            let layout = Self::layout(bucket, &none, &unshared)
                .and_then(|(i, o)| if (shape(&i), shape(&o)) == signature { Ok((i, o)) } else {
                    Err(format!("the calls at {} and {} group their buffers differently", at(bucket), at(base)))
                });
            let (i, o) = match layout {
                Ok(layout) => layout,
                Err(reason) => {
                    mismatch(reason)?;
                    regrouped.insert(at(bucket));
                    continue;
                }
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
                Some(held) => {
                    held.intersection(&bucket.trace.widths).copied().collect()
                }
            });
            if synthetic == 0 {
                class_widths
                    .entry(v)
                    .or_default()
                    .extend(bucket.trace.widths.iter().copied());
            }
        }
        let fit = |real: &[(u64, i64)],
                   synthetic: &[(u64, i64)],
                   what: &str|
         -> Result<Bound, String> {
            let data = synthetic
                .iter()
                .any(|&(v, y)| real.iter().any(|&(rv, ry)| rv == v && ry != y));
            let mut chosen = real.to_vec();
            if !data {
                chosen.extend(
                    synthetic
                        .iter()
                        .filter(|(v, _)| !real.iter().any(|(rv, _)| rv == v)),
                );
            }
            ExtentLaw::fit(&chosen).map(|law| Bound { law, data })
                .ok_or_else(|| format!("{what} of the calls at {:?} follows no law of word {word}",
                    chosen.iter().copied().collect::<BTreeMap<_, _>>()))
        };
        let mut laws = Vec::with_capacity(count);
        for (index, port) in inputs.iter().chain(&outputs).enumerate() {
            let [real, synthetic] = &points[index];
            let what =
                |part: &str| format!("{part} of port w{}", port.words[0].0);
            let bytes = fit(&real[0], &synthetic[0], &what("bytes"))?;
            let written = if port.written.is_some() {
                Some((
                    fit(&real[1], &synthetic[1], &what("written start"))?,
                    fit(&real[2], &synthetic[2], &what("written end"))?,
                ))
            } else {
                None
            };
            laws.push(PortLaw { bytes, written });
        }
        let constant = widths.unwrap_or_default();
        let mut plans = Vec::new();
        for &(low, high) in classes {
            // A class whose every value groups its buffers another way
            // answers no stage.
            if (low..=high).all(|value| regrouped.contains(&value)) {
                continue;
            }
            let mut capacities = Vec::with_capacity(count);
            let mut usable = true;
            for (index, (port, law)) in
                inputs.iter().chain(&outputs).zip(&laws).enumerate()
            {
                let unit = element_bytes(&port.dtype);
                // The capacity also holds every traced call of the class, so
                // a call whose data reaches past the law (an index from the
                // widest capture) fits the class's admission replay.
                let mut widest = points[index][1][0]
                    .iter()
                    .filter(|(v, _)| (low..=high).contains(v))
                    .map(|&(_, bytes)| {
                        (bytes.max(0) as u64).next_multiple_of(unit)
                    })
                    .max()
                    .unwrap_or(0);
                for v in low..=high {
                    let Some(bytes) = law
                        .bytes
                        .law
                        .at(v)
                        .and_then(|bytes| u64::try_from(bytes).ok())
                    else {
                        usable = false;
                        break;
                    };
                    let bytes = bytes.next_multiple_of(unit);
                    if let Some((lo, hi)) = &law.written {
                        match (lo.law.at(v), hi.law.at(v)) {
                            (Some(lo), Some(hi))
                                if 0 <= lo
                                    && lo <= hi
                                    && hi as u64 <= bytes => {}
                            _ => {
                                usable = false;
                                break;
                            }
                        }
                    }
                    widest = widest.max(bytes);
                }
                if !usable {
                    break;
                }
                capacities.push(widest.max(unit));
            }
            if !usable {
                continue;
            }
            let mut class_inputs = inputs.clone();
            let mut class_outputs = outputs.clone();
            for (port, capacity) in class_inputs
                .iter_mut()
                .chain(class_outputs.iter_mut())
                .zip(&capacities)
            {
                port.capacity = *capacity;
            }
            let mut stage_widths = constant.clone();
            for (_, observed) in class_widths.range(low..=high) {
                stage_widths.extend(observed.iter().copied());
            }
            let bucket = json!({"words": value_words(&base.words, &fixed), "runtime": {"word": word,
                "low": low, "high": high}});
            // Allocations of the class take its high value over the traced
            // value as the bound of their bytes.
            let fresh =
                fresh_layout(&base.trace, high.div_ceil(at(base).max(1)));
            let stage = stage_json(
                callee,
                &values,
                base,
                &class_inputs,
                &class_outputs,
                &stage_widths,
                Some(word),
                bucket,
                &fresh,
            );
            plans.push(Self {
                callee,
                protocol: base.trace.protocol,
                paths: base.trace.paths.clone(),
                key: key.clone(),
                values: values.clone(),
                addresses: base.trace.addresses(),
                word_count: base.trace.word_count(),
                runtime: Some(RuntimeWord {
                    word,
                    low,
                    high,
                    laws: laws.clone(),
                    port: class_inputs.len(),
                }),
                inputs: class_inputs,
                outputs: class_outputs,
                fresh: fresh.0,
                stage,
            });
        }
        if plans.is_empty() {
            return Err(format!("no class of word {word} holds exact extents"));
        }
        Ok(plans)
    }

    /// Guest start and device bytes of every mutable port of these plans:
    /// the device state calls read and write in place.
    pub fn mutable_extents<'a>(
        plans: impl IntoIterator<Item = (&'a Self, &'a [u64])>,
    ) -> BTreeMap<i64, u64> {
        let mut extents = BTreeMap::new();
        for (plan, words) in plans {
            for port in plan
                .inputs
                .iter()
                .filter(|port| port.kind == PortKind::Mutable)
            {
                let start = words[port.words[0].0 as usize] as i64 + port.start;
                let bytes = extents.entry(start).or_insert(0);
                *bytes = port.capacity.max(*bytes);
            }
        }
        extents
    }

    /// Bytes each port of one call moves and the range it writes, inputs then
    /// outputs; `None` when the call lies outside the stage.
    pub fn extents(
        &self,
        words: &[u64],
    ) -> Option<Vec<(u64, Option<(u64, u64)>)>> {
        let ports = self.inputs.iter().chain(&self.outputs);
        let Some(runtime) = &self.runtime else {
            return Some(
                ports.map(|port| (port.bytes, port.written)).collect(),
            );
        };
        let value = *words.get(runtime.word as usize)?;
        if value < runtime.low || value > runtime.high {
            return None;
        }
        ports
            .zip(&runtime.laws)
            .map(|(port, law)| {
                let bytes = u64::try_from(law.bytes.law.at(value)?)
                    .ok()?
                    .next_multiple_of(element_bytes(&port.dtype));
                if bytes > port.capacity {
                    return None;
                }
                let written = match &law.written {
                    None => None,
                    Some((lo, hi)) => {
                        let (lo, hi) = (
                            u64::try_from(lo.law.at(value)?).ok()?,
                            u64::try_from(hi.law.at(value)?).ok()?,
                        );
                        if lo > hi || hi > bytes {
                            return None;
                        }
                        Some((lo, hi))
                    }
                };
                Some((bytes, written))
            })
            .collect()
    }

    /// Group the address words of one traced call into ports.
    fn layout(
        bucket: &ObservedBucket,
        capacity: &BTreeMap<u32, (i64, i64)>,
        shared: &BTreeMap<i64, u64>,
    ) -> Result<(Vec<PortPlan>, Vec<PortPlan>), String> {
        let trace = &bucket.trace;
        // Address words whose guest ranges overlap share one port.
        let mut spans = trace
            .buffers
            .iter()
            .map(|(&word, buffer)| {
                let (lo, hi) = extent(bucket, word, buffer);
                let address = bucket.words[word as usize] as i64;
                (address + lo, address + hi, word)
            })
            .collect::<Vec<_>>();
        spans.sort();
        let mut groups: Vec<(i64, i64, Vec<u32>)> = Vec::new();
        for (start, end, word) in spans {
            match groups.last_mut() {
                Some(group) if start < group.1 => {
                    group.1 = group.1.max(end);
                    group.2.push(word);
                }
                _ => groups.push((start, end, vec![word])),
            }
        }
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for (start, end, mut words) in groups {
            words.sort_unstable();
            // Each port of several address words, with each word's address
            // and traced extent.
            if words.len() > 1 {
                ::wasm_direct_core::tracing::debug!(
                    "Polytime port {start:#x}..{end:#x} of words {:?}",
                    words
                        .iter()
                        .map(|&word| {
                            let (lo, hi) =
                                extent(bucket, word, &trace.buffers[&word]);
                            (word, bucket.words[word as usize], lo, hi)
                        })
                        .collect::<Vec<_>>()
                );
            }
            let lead = words[0];
            let lead_address = bucket.words[lead as usize] as i64;
            let traced = words
                .iter()
                .map(|word| &trace.buffers[word])
                .collect::<Vec<_>>();
            let written = traced.iter().any(|buffer| buffer.written.is_some());
            let host = traced.iter().any(|buffer| buffer.host.is_some());
            // One file backing under every word of the group (an interleaved
            // tensor read through two words) makes the group that tensor.
            let backings = words
                .iter()
                .map(|word| bucket.files.get(word))
                .collect::<Option<Vec<_>>>();
            let file = backings
                .filter(|backings| {
                    backings.windows(2).all(|pair| pair[0] == pair[1])
                })
                .and_then(|backings| backings.first().copied());
            let kind = match (written, host) {
                (false, _) if file.is_some() => PortKind::Constant,
                (false, _) => PortKind::Input,
                (true, false) => PortKind::Output,
                (true, true) => PortKind::Mutable,
            };
            let dtype = file
                .and_then(|file| file.dtype.clone())
                .filter(|_| kind == PortKind::Constant)
                .unwrap_or_else(|| String::from("RawUint8"));
            let unit = element_bytes(&dtype);
            let bytes = ((end - start) as u64).next_multiple_of(unit);
            let held = (words
                .iter()
                .filter_map(|word| capacity.get(word).map(|&(lo, hi)| hi - lo))
                .max()
                .unwrap_or(end - start)
                .max(end - start) as u64)
                .max(shared.get(&start).copied().unwrap_or(0));
            let written_range = traced
                .iter()
                .filter_map(|buffer| buffer.written)
                .zip(&words)
                .map(|((lo, hi), &word)| {
                    let shift = bucket.words[word as usize] as i64 - start;
                    ((lo + shift) as u64, (hi + shift) as u64)
                })
                .reduce(|a, b| (a.0.min(b.0), a.1.max(b.1)));
            let port = PortPlan {
                kind,
                start: start - lead_address,
                bytes,
                capacity: held.next_multiple_of(unit),
                words: words
                    .iter()
                    .map(|&word| {
                        (
                            word,
                            (bucket.words[word as usize] as i64 - start) as u64,
                        )
                    })
                    .collect(),
                dtype,
                observable: kind == PortKind::Mutable
                    || (kind == PortKind::Output
                        && !traced.iter().any(|buffer| buffer.reread)),
                written: written_range,
                element: element_width(traced.iter().fold(
                    [0u64; 4],
                    |sum, buffer| {
                        core::array::from_fn(|slot| {
                            sum[slot] + buffer.writes[slot]
                        })
                    },
                )),
            };
            if kind == PortKind::Output {
                outputs.push(port)
            } else {
                inputs.push(port)
            }
        }
        Ok((inputs, outputs))
    }

    /// Ports of one direction, for the runtime and the differential run.
    pub fn ports(&self, output: bool) -> &[PortPlan] {
        if output { &self.outputs } else { &self.inputs }
    }
}

/// Value words of one call by index, for a stage's bucket record.
fn value_words(words: &[u64], values: &Mask) -> serde_json::Map<String, Value> {
    values
        .iter()
        .filter_map(|index| {
            words
                .get(index as usize)
                .map(|word| (index.to_string(), json!(word)))
        })
        .collect()
}

/// The layout stage of one callee: ports, argument words and widths. With
/// `runtime`, that value word reads the runtime port, an input after the
/// guest ports.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn stage_json(
    callee: u32,
    values: &Mask,
    bucket: &ObservedBucket,
    inputs: &[PortPlan],
    outputs: &[PortPlan],
    widths: &BTreeSet<u64>,
    runtime: Option<u32>,
    record: Value,
    fresh: &(Vec<FreshPort>, Vec<Value>, u64),
) -> Value {
    let trace = &bucket.trace;
    let word_count = trace.word_count();
    let mut arguments = (0..word_count)
        .map(|index| json!(bucket.words[index]))
        .collect::<Vec<_>>();
    for (ordinal, port) in inputs.iter().enumerate() {
        for &(word, offset) in &port.words {
            arguments[word as usize] =
                json!({"input": ordinal, "offset": offset});
        }
    }
    for (ordinal, port) in outputs.iter().enumerate() {
        for &(word, offset) in &port.words {
            arguments[word as usize] =
                json!({"output": ordinal, "offset": offset});
        }
    }
    // Words the call never reads, and the addresses of argument
    // structures, never reach the device body; they stay zero.
    for (index, argument) in arguments.iter_mut().enumerate() {
        if !trace.loaded.contains(index as u32)
            || trace.structs.contains(index as u32)
        {
            *argument = json!(0);
        }
    }
    let ports = |ports: &[PortPlan], prefix: &str| {
        ports.iter().enumerate().map(|(ordinal, port)| json!({
        "name": format!("{prefix}{ordinal}w{}", port.words[0].0),
        "dtype": port.dtype,
        "shape": [port.capacity / element_bytes(&port.dtype)],
        "mutable": port.kind == PortKind::Mutable,
        "host_updated": matches!(port.kind, PortKind::Input | PortKind::Mutable),
    })).collect::<Vec<_>>()
    };
    let mut input_ports = ports(inputs, "in");
    if let Some(word) = runtime
        .filter(|&word| (word as usize) < word_count && values.contains(word))
    {
        arguments[word as usize] = json!({"value": inputs.len(), "offset": 0});
        input_ports.push(json!({"name": format!("in{}v{word}", inputs.len()), "dtype": "RawUint64",
            "shape": [1], "mutable": false, "host_updated": true}));
    }
    // Each allocation the caller receives is an output port after the
    // guest's; its device address is an argument word after the call's own.
    let (fresh_ports, allocations, arena) = fresh;
    let mut output_ports = ports(outputs, "out");
    for (ordinal, port) in fresh_ports.iter().enumerate() {
        arguments.push(json!({"output": outputs.len() + ordinal, "offset": 0}));
        output_ports.push(json!({"name": format!("fresh{ordinal}a{}", port.allocation), "dtype": "RawUint8",
            "shape": [port.capacity], "mutable": false, "host_updated": false}));
    }
    let fresh = trace.fresh.iter().map(|held| json!({"bytes": held.bytes, "align": held.align,
        "written": held.written.map(|(lo, hi)| json!([lo, hi])), "freed": held.freed,
        "held": held.held.map(|(word, offset)| json!({"word": word, "offset": offset})),
        "inside": held.inside.map(|(fresh, offset)| json!({"fresh": fresh, "offset": offset}))})).collect::<Vec<_>>();
    json!({
        "entry": {"record": callee},
        "role": format!("callee{callee}"),
        "protocol": trace.protocol.name(),
        "paths": trace.paths.iter().map(Path::json).collect::<Vec<_>>(),
        "structs": trace.structs.iter().collect::<Vec<_>>(),
        "bucket": record,
        "inputs": input_ports,
        "outputs": output_ports,
        "arguments": arguments,
        "fresh": fresh,
        "allocations": allocations,
        "arena_bytes": arena,
        "scratch_bytes": 0,
        "inner_widths": widths.iter().copied().collect::<Vec<_>>(),
        "operator_programs": trace.programs.iter().collect::<Vec<_>>(),
        "operator_staging": trace.staging,
        "operator_forms": trace.forms.iter().collect::<Vec<_>>(),
        "steps": trace.steps,
        "source_conditions": [],
        "clusters_per_chip": 1,
    })
}

/// Byte extent of one address word in one bucket: the traced range, widened
/// to the file tensor a file-backed read-only word lies in.
fn extent(
    bucket: &ObservedBucket,
    word: u32,
    buffer: &BufferTrace,
) -> (i64, i64) {
    let address = bucket.words[word as usize] as i64;
    match bucket.files.get(&word) {
        Some(file) if buffer.written.is_none() => {
            let (start, end) =
                (file.guest.0 as i64 - address, file.guest.1 as i64 - address);
            (start.min(buffer.lo), end.max(buffer.hi))
        }
        _ => (buffer.lo, buffer.hi),
    }
}

/// Where the gateway's stages run: `pes` PEs per stage (the lease's PE
/// group), and a tag unique to this compile.
pub fn gateway_placement(pes: u32) -> crate::compiler::compile::StagePlacement {
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    crate::compiler::compile::StagePlacement {
        pes,
        tag: format!("{:032x}", clock ^ (u128::from(std::process::id()) << 96)),
    }
}
