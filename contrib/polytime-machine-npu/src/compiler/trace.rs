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
#[cfg(all(feature = "linux", target_os = "linux"))]
use polyasm_format::ir::Architecture;
use polyasm_format::{executable::Opcode, syscall::PointerWidth};
use polytime_core::ir::Image;
use polytime_core::json::{Value, json};

use crate::compiler::native_matmul::{MatmulArguments, MatrixOutput};
#[cfg(all(feature = "linux", target_os = "linux"))]
use crate::compiler::source::{MarkedCallsite, SourcePlan};

// ---------------------------------------------------------------------------
// Hints and candidates

/// True when some direct call of the image carries a placement hint naming
/// `architecture`.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub fn carries_hint(image: &Image, architecture: Architecture) -> bool {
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
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) enum CalleeClass {
    /// The closure passes the static portability scan: one stage per traced
    /// bucket, one port per buffer.
    Port,
    /// The closure runs over the whole guest linear block at the CPU's
    /// addresses ([`SourcePlan::linear_admission`], `crate::compiler::linear`).
    Linear,
}

/// How a call site hands its arguments to a bound entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Protocol {
    /// The callee's one parameter names an array of argument words.
    Words,
    /// The integer argument registers the callee declares, with the guest
    /// stack pointer.
    Registers,
}

impl Protocol {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Words => "words",
            Self::Registers => "registers",
        }
    }
}

/// One candidate callee whose closure passes the static portability scan or
/// the linear class.
#[derive(Clone, Debug)]
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) struct Candidate {
    pub(crate) record: u32,
    /// The record's name, for reports.
    pub(crate) entry: String,
    pub(crate) sites: Vec<MarkedCallsite>,
    pub(crate) class: CalleeClass,
    pub(crate) protocol: Protocol,
    /// A call site of the candidate carries a placement hint.
    pub(crate) hinted: bool,
}

/// The argument protocol of `record`: the words array where it declares one
/// parameter, else its integer argument registers; `None` where it takes an
/// argument in a float register or in more integer registers than a call
/// site's host file holds, which the register protocol leaves out.
pub(crate) fn protocol(image: &Image, record: u32) -> Option<Protocol> {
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
/// The admitted candidates and each kept root with its reason.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) type Candidates = (Vec<Candidate>, Vec<(u32, String)>);

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn candidates(
    image: &Image,
    source: &SourcePlan,
) -> Result<Candidates, String> {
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
            entry: ::polyasm_format::ir::Program::record_name(image, record)
                .to_owned(),
            sites,
            class,
            protocol,
            hinted,
        });
    }
    for (record, reason) in &kept {
        ::wasm_direct_core::tracing::debug!(
            "Polytime keeps root {record} ({}) on the CPU: {reason}",
            ::polyasm_format::ir::Program::record_name(image, *record)
        );
    }
    Ok((admitted, kept))
}

// ---------------------------------------------------------------------------
// Argument words

/// Where one argument word of a call lives.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Path {
    /// Integer argument register `n` as the call enters (register protocol).
    Register(u8),
    /// Word `n` of the argument array register 0 names (words protocol).
    Slot(u32),
    /// `bytes` little-endian bytes at `offset` past the address the argument
    /// word `parent` holds.
    Field { parent: u32, offset: i64, bytes: u8 },
}

impl Path {
    pub(crate) fn json(&self) -> Value {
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
pub(crate) unsafe fn resolve(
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
        if bytes == 8 {
            // SAFETY: the eight bytes lie inside guest memory.
            return Some(u64::from_le(unsafe {
                memory.add(at as usize).cast::<u64>().read_unaligned()
            }));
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
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn locations(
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
pub(crate) struct Mask(Vec<u64>);

impl Mask {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn of(indices: impl IntoIterator<Item = u32>) -> Self {
        let mut mask = Self::new();
        for index in indices {
            mask.insert(index);
        }
        mask
    }

    pub(crate) fn contains(&self, index: u32) -> bool {
        self.0
            .get((index / 64) as usize)
            .is_some_and(|word| word >> (index % 64) & 1 == 1)
    }

    pub(crate) fn insert(&mut self, index: u32) {
        let at = (index / 64) as usize;
        if self.0.len() <= at {
            self.0.resize(at + 1, 0);
        }
        self.0[at] |= 1 << (index % 64);
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn remove(&mut self, index: u32) {
        if let Some(word) = self.0.get_mut((index / 64) as usize) {
            *word &= !(1 << (index % 64));
        }
        self.trim();
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// The set without `index`.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn without(&self, index: u32) -> Self {
        let mut mask = self.clone();
        mask.remove(index);
        mask
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().enumerate().flat_map(|(at, &word)| {
            (0..64u32)
                .filter(move |bit| word >> bit & 1 == 1)
                .map(move |bit| at as u32 * 64 + bit)
        })
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn count(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }
}

/// Values of the bucket-key words of one call, in word order.
pub(crate) fn bucket_key(words: &[u64], values: &Mask) -> Vec<u64> {
    values
        .iter()
        .filter_map(|index| words.get(index as usize).copied())
        .collect()
}

/// Whether `other` takes the path of `base` at another value of `word`: the
/// same argument words, and every value word either trace reads, `word`
/// aside, at the same value. A word one trace reads as a value and the other
/// leaves as an address its memory extent names holds one value in both.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn same_path(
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
    pub(crate) lo: i64,
    pub(crate) hi: i64,
    /// Bytes the call read before writing them: host contents it needs.
    pub(crate) host: Option<(i64, i64)>,
    pub(crate) written: Option<(i64, i64)>,
    /// Every byte of `written` was written.
    pub(crate) dense: bool,
    /// The call read bytes it had written earlier in the same call.
    pub(crate) reread: bool,
    /// Bytes written through this word by accesses of 1, 2, 4 and 8 bytes;
    /// runs count as single bytes.
    pub(crate) writes: [u64; 4],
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
    pub(crate) bytes: u64,
    pub(crate) align: u64,
    /// Bytes the call wrote, from the buffer start.
    pub(crate) written: Option<(u64, u64)>,
    /// The call returned the buffer to the allocator.
    pub(crate) freed: bool,
    /// The argument word and offset whose bytes hold the buffer's address as
    /// the call returns: a buffer the caller receives.
    pub(crate) held: Option<(u32, i64)>,
    /// The allocation and offset whose bytes hold the buffer's address as the
    /// call returns: a buffer the caller receives through a buffer it
    /// receives.
    pub(crate) inside: Option<(u32, i64)>,
}

/// One allocation of a stage's call whose address the caller receives: the
/// device writes it into an output port after the guest's, which the runtime
/// places in a guest allocation, and the runtime writes the guest address
/// where the call left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FreshPort {
    /// Ordinal of the allocation among the call's allocations.
    pub(crate) allocation: usize,
    pub(crate) capacity: u64,
    pub(crate) align: u64,
    /// The argument word and offset that hold the buffer's address as the
    /// call returns.
    pub(crate) word: u32,
    pub(crate) offset: i64,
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
    for (at, port) in port_of.iter_mut().enumerate().take(count) {
        if receives(&trace.fresh, at, &mut received, 0) {
            *port = Some(next);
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
#[cfg(all(feature = "linux", target_os = "linux"))]
struct LiveMemory {
    base: *mut u8,
    bytes: u64,
}

#[cfg(all(feature = "linux", target_os = "linux"))]
impl eval::Memory for LiveMemory {
    #[cfg(all(feature = "linux", target_os = "linux"))]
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
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ReplayBase {
    Word(u32),
    Fresh(u32),
    /// Bytes the call reads from its own frame, the same on every call of
    /// the bucket: [`CallTrace::replay_constants`] by ordinal.
    Constant(u32),
}

/// One address a replayed event names: its base and the byte offset past it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReplayAddress {
    pub(crate) base: ReplayBase,
    pub(crate) offset: i64,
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

/// One integer a row of the call writes and the call's own code reads: its
/// place, its bytes (4 or 8) and whether a 4-byte one reads signed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReplaySource {
    pub(crate) at: ReplayAddress,
    pub(crate) bytes: u8,
    pub(crate) signed: bool,
}

impl ReplaySource {
    /// The address parts, then the bytes and the signedness.
    fn json(&self) -> Value {
        let mut parts = match self.at.json() {
            Value::Array(parts) => parts,
            other => vec![other],
        };
        parts.push(json!(self.bytes));
        parts.push(json!(self.signed));
        Value::Array(parts)
    }

    /// The smallest and the largest integer the source holds.
    fn domain(&self) -> (i64, i64) {
        match (self.bytes, self.signed) {
            (4, true) => (i64::from(i32::MIN), i64::from(i32::MAX)),
            (4, false) => (0, i64::from(u32::MAX)),
            _ => (i64::MIN, i64::MAX),
        }
    }
}

/// An address word that counts `scale` times the integer of `source` past
/// its relocated address: the stage reads the integer once the row that
/// writes it has retired.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayIndex {
    pub(crate) source: ReplaySource,
    pub(crate) scale: i64,
}

/// One effect of a stepped call on memory that outlives its frames, in call
/// order. A call is these events alone: its rows over their descriptors, the
/// stores of its own code past its frames, its allocations, and the ranges
/// of the row-written integers its control and its addresses read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReplayEvent {
    /// One operator row: its descriptor words, each word whose value is an
    /// address with that address, and each such word that counts a
    /// row-written integer past it with that integer.
    Row {
        row: Opcode,
        words: Vec<u64>,
        relocations: Vec<(u32, ReplayAddress)>,
        indices: Vec<(u32, ReplayIndex)>,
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
    /// The call takes the traced path where the integer of `source` lies in
    /// `low..=high` and equals none of `except`: the stage answers the
    /// call's CPU body for every other integer.
    Guard {
        source: ReplaySource,
        low: i64,
        high: i64,
        except: Vec<i64>,
    },
    /// The events up to the `Land` of `to` run where the integer of `source`
    /// lies in `low..=high` and equals none of `except`; for every other
    /// integer the stage passes them: the iterations of a loop past the trip
    /// the call takes.
    Skip {
        source: ReplaySource,
        low: i64,
        high: i64,
        except: Vec<i64>,
        to: u32,
    },
    /// Where the `Skip` events of `id` land.
    Land { id: u32 },
    /// The `events` events after this one are one iteration of a loop at
    /// `capacity` rows of the extent the integer of `source` counts at run
    /// time: descriptor word `word` of the `offset`th of those events follows
    /// that extent, for each `(offset, word)` of `fields`.
    Live {
        source: ReplaySource,
        capacity: u64,
        events: usize,
        fields: Vec<(usize, usize)>,
    },
    /// The events up to the `Again` of `id` are one pass of a loop of at
    /// most `copies` passes; pass `k` moves each field of `slopes` by `k`
    /// times its step.
    Repeat {
        id: u32,
        copies: u64,
        slopes: Vec<PassSlope>,
    },
    /// The end of the pass of the `Repeat` of `to`: after pass `k` the loop
    /// runs pass `k + 1` where the integer of `source` less `step · k` lies
    /// in `low..=high` and equals none of `except`.
    Again {
        source: ReplaySource,
        low: i64,
        high: i64,
        except: Vec<i64>,
        step: i64,
        to: u32,
    },
}

/// One field of a loop pass that moves with the pass: the event it belongs
/// to past the `Repeat` (0 the `Live` event, then the pass's events), the
/// field, and the bytes one pass moves it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct PassSlope {
    pub(crate) offset: usize,
    pub(crate) field: PassField,
    pub(crate) step: i64,
}

/// The field of a [`PassSlope`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PassField {
    /// The offset of a row's relocated descriptor word.
    Relocation(u32),
    /// The place of the integer a row's relocated descriptor word counts.
    Index(u32),
    /// The place of a store, a guard or the `Live` event's integer.
    At,
    /// The pointer a store writes.
    Pointer,
}

impl PassSlope {
    /// `[offset, kind, word, step]`: kind 0 a relocation, 1 an index, 2 a
    /// place, 3 a pointer.
    fn json(&self) -> Value {
        let (kind, word) = match self.field {
            PassField::Relocation(word) => (0, word),
            PassField::Index(word) => (1, word),
            PassField::At => (2, 0),
            PassField::Pointer => (3, 0),
        };
        json!([self.offset, kind, word, self.step])
    }
}

impl ReplayEvent {
    fn json(&self) -> Value {
        match self {
            ReplayEvent::Row {
                row,
                words,
                relocations,
                indices,
            } => json!({"row": row.tag(), "words": words,
                "relocations": relocations.iter().map(|(word, address)| {
                    let mut held = vec![json!(word)];
                    if let Value::Array(parts) = address.json() { held.extend(parts); }
                    Value::Array(held)
                }).collect::<Vec<_>>(),
                "indices": indices.iter().map(|(word, index)| {
                    let mut held = vec![json!(word)];
                    if let Value::Array(parts) = index.source.json() { held.extend(parts); }
                    held.push(json!(index.scale));
                    Value::Array(held)
                }).collect::<Vec<_>>()}),
            ReplayEvent::Guard {
                source,
                low,
                high,
                except,
            } => json!({"guard": source.json(), "low": low, "high": high,
                "except": except}),
            ReplayEvent::Store { at, bytes, pointer } => {
                json!({"store": at.json(), "bytes": bytes,
                "pointer": pointer.map(|pointer| pointer.json())})
            }
            ReplayEvent::Allocate { fresh, zeroed } => {
                json!({"allocate": fresh, "zeroed": zeroed})
            }
            ReplayEvent::Skip {
                source,
                low,
                high,
                except,
                to,
            } => json!({"skip": source.json(), "low": low, "high": high,
                "except": except, "to": to}),
            ReplayEvent::Land { id } => json!({"land": id}),
            ReplayEvent::Live {
                source,
                capacity,
                events,
                fields,
            } => json!({"live": source.json(), "capacity": capacity,
                "events": events, "fields": fields.iter()
                    .map(|&(offset, word)| json!([offset, word]))
                    .collect::<Vec<_>>()}),
            ReplayEvent::Repeat { id, copies, slopes } => {
                json!({"repeat": id, "copies": copies, "slopes": slopes
                    .iter().map(PassSlope::json).collect::<Vec<_>>()})
            }
            ReplayEvent::Again {
                source,
                low,
                high,
                except,
                step,
                to,
            } => json!({"again": source.json(), "low": low, "high": high,
                "except": except, "step": step, "to": to}),
        }
    }
}

/// One traced call of a candidate callee.
#[derive(Clone, Debug)]
pub(crate) struct CallTrace {
    pub(crate) protocol: Protocol,
    /// Where each argument word lives: roots first, then fields in canonical
    /// order.
    pub(crate) paths: Vec<Path>,
    /// Argument words the call reads.
    pub(crate) loaded: Mask,
    /// Words the call uses as values: the bucket key.
    pub(crate) values: Mask,
    /// Value words used by operator extents, strides or rank.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) geometry: Mask,
    /// Pointer fields retained as values because the call keeps their
    /// address without accessing its buffer.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) address_values: Mask,
    /// Words the call addresses argument structures through: their fields
    /// are words of their own.
    pub(crate) structs: Mask,
    /// Address words: every word whose buffer the call accessed.
    pub(crate) buffers: BTreeMap<u32, BufferTrace>,
    /// Runs of written bytes of each buffer of `buffers` whose writes form
    /// at most [`WRITTEN_RUNS`] runs, relative to its word as `written` is.
    pub(crate) runs: BTreeMap<u32, Vec<(i64, i64)>>,
    pub(crate) fresh: Vec<FreshTrace>,
    /// Borrowed guest addresses the call leaves in argument buffers:
    /// destination word/offset and source word/offset. Device addresses in
    /// these cells become the live guest addresses when the call returns.
    pub(crate) borrowed: Vec<(u32, i64, u32, i64)>,
    /// Trip counts of the reductions of products the call stood in for: the
    /// contraction widths a lowering meets.
    pub(crate) widths: BTreeSet<u64>,
    /// The device programs the call's operator rows take
    /// (`lower::rngd::rows::Program` names).
    pub(crate) programs: BTreeSet<String>,
    /// Device staging bytes the call's operator rows take at most
    /// (`lower::rngd::rows::Forms::staging_bytes`).
    pub(crate) staging: u64,
    /// The distinct descriptor forms of the call's operator rows
    /// (`lower::rngd::rows::form_label`).
    pub(crate) forms: BTreeSet<String>,
    /// Statements of the call, stood-in nests counted by their iterations.
    pub(crate) steps: u64,
    /// Statements the trace evaluated.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) evaluated: u64,
    /// The call as its replay events, or why its effects leave them.
    pub(crate) replay: Result<Vec<ReplayEvent>, String>,
    /// The frame bytes replayed rows read, by [`ReplayBase::Constant`]
    /// ordinal.
    pub(crate) replay_constants: Vec<Vec<u8>>,
}

impl CallTrace {
    pub(crate) fn word_count(&self) -> usize {
        self.paths.len()
    }

    /// The address words.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn addresses(&self) -> Mask {
        Mask::of(self.buffers.keys().copied())
    }

    /// The value words: the bucket key.
    pub(crate) fn values(&self) -> Mask {
        self.values.clone()
    }
}

/// How [`Tracer::run`] steps one call.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct TraceMode {
    /// Every nest runs its iterations, so the call leaves the bytes its CPU
    /// body leaves.
    pub(crate) reference: bool,
}

/// What one call enters with.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Entry<'a> {
    pub(crate) protocol: Protocol,
    /// Words protocol: the array's words; register protocol: the integer
    /// registers as the call enters.
    pub(crate) file: &'a [u64],
    /// Words protocol: the guest address of the array.
    pub(crate) words_at: u64,
    /// Register protocol: the guest stack pointer.
    pub(crate) stack: u64,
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

/// A loop whose continuation reads one row-written integer at every
/// iteration: the first event and allocation of each iteration, the event
/// and allocation past the loop, and each iteration's reading of the
/// integer.
#[derive(Clone, Debug)]
struct Captured {
    source: ReplaySource,
    starts: Vec<(usize, usize)>,
    end: (usize, usize),
    /// Per iteration: the continuation holds where the integer lies in
    /// `low..=high`, or outside that range where `outside` holds.
    decisions: Vec<(i64, i64, bool)>,
}

/// What one constraint on a row-written integer comes from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Constraint {
    /// The call's control branches on the integer.
    Control,
    /// A count, a size or a stored value holds the integer's traced value.
    Pin,
    /// A captured loop's continuation reads the integer.
    Trip,
}

/// One field of a loop's iterations that differs between them: the law it
/// follows over the iteration's extent integer, or over the iteration
/// index where `extent` is false.
#[derive(Clone, Debug)]
struct IterationLaw {
    law: ExtentLaw,
    extent: bool,
}

impl IterationLaw {
    fn at(&self, extent: u64, iteration: u64) -> Option<i64> {
        self.law.at(if self.extent { extent } else { iteration })
    }
}

/// The intervals `held` keeps where `low..=high` holds, or where it fails
/// with `outside`.
fn intervals_kept(
    held: &[(i64, i64)],
    (low, high, outside): (i64, i64, bool),
) -> Vec<(i64, i64)> {
    let mut kept = Vec::new();
    for &(first, last) in held {
        if outside {
            if first < low {
                kept.push((first, last.min(low.saturating_sub(1))));
            }
            if last > high {
                kept.push((first.max(high.saturating_add(1)), last));
            }
        } else if first.max(low) <= last.min(high) {
            kept.push((first.max(low), last.min(high)));
        }
    }
    kept.retain(|&(first, last)| first <= last);
    kept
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
pub(crate) struct Tracer {
    regions: BTreeMap<u32, Region>,
    entries: BTreeMap<u32, u32>,
    allocators: BTreeMap<u32, Allocator>,
    /// Integer argument registers each record reads as it enters.
    reads: BTreeMap<u32, Vec<bool>>,
    /// Program indices of the loads at a fixed place past their base.
    fields: BTreeMap<u32, BTreeSet<u32>>,
    /// Program indices of the loads at a fixed place past one base and
    /// element steps: a field of one element of an array of structures.
    indexed: BTreeMap<u32, BTreeSet<u32>>,
    skips: BTreeMap<(u32, u32), Skip>,
    /// Statements inside each record's own loops.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    looped: BTreeMap<u32, u64>,
    /// The BF16 contraction leaves (`native_matmul::find_leaves`): their
    /// argument slots and output element.
    contractions: BTreeMap<u32, (MatmulArguments, MatrixOutput)>,
    /// The operator entries (`math::kernel`): each call is one operator
    /// row over the descriptor its first argument names.
    operators: BTreeMap<u32, Opcode>,
    /// The symbol of each named record, for the reasons a walk stops.
    names: BTreeMap<u32, String>,
    data_end: u64,
    pointer: u8,
}

/// The values a call answers, with the lane, the opacity and the form of
/// each.
type Answer = (Vec<u128>, Vec<u32>, Vec<bool>, Vec<Option<Derived>>);

/// The bytes one port moves and the range it writes.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) type PortExtent = (u64, Option<(u64, u64)>);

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
    pub(crate) fn new(image: &Image) -> Result<Self, String> {
        let program = image.program();
        let (regions, _) = ssa::lift_all(program);
        let names = |record: u32| {
            Some(::polyasm_format::ir::Program::record_name(image, record))
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        };
        let effects = calls::effects(&regions, &names);
        let parameters = raise::parameters(program, &regions);
        let allocators = regions
            .keys()
            .filter_map(|&record| {
                calls::allocator(::polyasm_format::ir::Program::record_name(
                    image, record,
                ))
                .map(|kind| (record, kind))
            })
            .collect();
        let mut fields = BTreeMap::new();
        let mut indexed = BTreeMap::new();
        let mut skips = BTreeMap::new();
        let mut work = BTreeMap::new();
        let mut looped = BTreeMap::new();
        let mut callees = BTreeMap::new();
        for (&record, region) in &regions {
            let mut evolution = Evolution::new(region);
            let mut fixed = BTreeSet::new();
            let mut counted = BTreeSet::new();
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
                    } else if form
                        .terms
                        .iter()
                        .filter(|&(term, &scale)| {
                            matches!(term, Term::Value(_)) && scale == 1
                        })
                        .count()
                        == 1
                        && form.terms.values().all(|&scale| {
                            scale == 1
                                || scale.unsigned_abs() >= STRUCTURE_STRIDE
                        })
                    {
                        counted.insert(statement.at);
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
            indexed.insert(record, counted);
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
        let record_names = regions
            .keys()
            .filter_map(|&record| names(record).map(|name| (record, name)))
            .collect();
        Ok(Self {
            entries: eval::entries(program),
            regions,
            allocators,
            reads,
            fields,
            indexed,
            skips,
            looped,
            contractions,
            operators,
            names: record_names,
            data_end: image.data().len() as u64,
            pointer: if image.pointer_width() == PointerWidth::Bits32 {
                4
            } else {
                8
            },
        })
    }

    /// Whether `record` holds a lifted form.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn lifted(&self, record: u32) -> bool {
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
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) unsafe fn allocate(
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

    /// Whether `record` is a language allocator entry point.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn allocates(&self, record: u32) -> bool {
        self.allocators.contains_key(&record)
    }

    /// Statements inside the loops of `record`: the work its own loop nests
    /// repeat.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn looped(&self, record: u32) -> u64 {
        self.looped.get(&record).copied().unwrap_or(0)
    }

    /// Step `record` over the guest memory `[guest, guest + guest_bytes)`.
    ///
    /// # Safety
    /// The guest memory stays mapped and unwritten for the duration.
    pub(crate) unsafe fn trace(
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
    pub(crate) unsafe fn run(
        &self,
        record: u32,
        entry: &Entry<'_>,
        guest: *const u8,
        guest_bytes: u64,
        mode: TraceMode,
        results: &[(u64, u64)],
        preset: &[(u64, Vec<u8>)],
    ) -> Result<(CallTrace, Vec<Vec<u8>>), String> {
        // A stepping walk first; where control reads a row's output, a
        // deriving walk whose rows compute (control on their integers
        // becomes guards, addresses counting them indexed relocations);
        // where that walk meets an unknown value too, a reference walk.
        let (mut skip, mut derive) = (!mode.reference, false);
        loop {
            let mut walker =
                Walker::new(self, entry, guest, guest_bytes, skip, derive)?;
            for (at, bytes) in preset {
                walker.shadow.preset(*at, bytes);
            }
            match walker.enter(record, entry) {
                // Integers of host bytes the call's own code reads take
                // their forms on a deriving walk.
                Ok(()) if skip && !derive && walker.host_read => derive = true,
                Ok(()) => {
                    let mut walker = if skip {
                        self.with_data_fields(
                            walker,
                            record,
                            entry,
                            (guest, guest_bytes),
                            preset,
                        )
                    } else {
                        walker
                    };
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
                Err(Stop::Opaque) if skip && !derive => derive = true,
                Err(Stop::Opaque) if skip => (skip, derive) = (false, false),
                Err(Stop::Opaque) => {
                    return Err(String::from(
                        "control reads a value no evaluation computed",
                    ));
                }
                Err(Stop::Fail(reason)) => return Err(reason),
            }
        }
    }

    /// The first statements of `sites`, each with its record's symbol.
    fn sites(&self, sites: &BTreeMap<(u32, u32), ReplaySource>) -> Vec<String> {
        sites
            .keys()
            .take(EXPLAIN_DEPTH as usize)
            .map(|&(record, pc)| {
                format!(
                    "record {record} pc {pc} {}",
                    self.names.get(&record).map_or("", String::as_str)
                )
            })
            .collect()
    }

    /// `walker`'s call with the argument words whose fields it reads as data
    /// alone (a token id, the ids of a prompt) turned into buffers the stage
    /// reads at run time: a field-deriving walk over every candidate word
    /// names them, a second one over them alone replays the call. `walker`
    /// itself where no word reads as data, or where the second walk keeps
    /// less of the replay than `walker` does.
    fn with_data_fields<'w>(
        &'w self,
        walker: Walker<'w>,
        record: u32,
        entry: &Entry<'_>,
        (guest, guest_bytes): (*const u8, u64),
        preset: &[(u64, Vec<u8>)],
    ) -> Walker<'w> {
        // A call whose replay stops keeps its CPU body whatever its key.
        let candidates = walker.field_candidates();
        let written = walker.written_fields();
        if candidates.is_empty() || walker.broken.is_some() {
            let mut walker = walker;
            walker.field_keys = written;
            return walker;
        }
        // A field-deriving walk: the integer fields of `parents` take forms,
        // the fields of `keys` read as their traced integers.
        let walk = |parents: &BTreeSet<u32>,
                    keys: &BTreeSet<(u32, i64, u8)>|
         -> Result<Walker<'w>, String> {
            let mut fields =
                Walker::new(self, entry, guest, guest_bytes, true, true)?;
            for (at, bytes) in preset {
                fields.shadow.preset(*at, bytes);
            }
            fields.field_parents = parents.clone();
            fields.field_keys = keys.clone();
            match fields.enter(record, entry) {
                Ok(()) => Ok(fields),
                Err(Stop::Opaque) => {
                    Err(String::from("control reads a stood-in nest's value"))
                }
                Err(Stop::Fail(reason)) => Err(reason),
            }
        };
        let none = BTreeSet::new();
        let mut first_held = String::new();
        let mut geometry = BTreeSet::new();
        // A structure field keeps its root and offset chain across walks;
        // the indices of intermediate pointer words belong to each walk.
        let ancestry = |paths: &[Path], mut word: u32| -> Option<Vec<Path>> {
            let mut parts = Vec::new();
            loop {
                match *paths.get(word as usize)? {
                    Path::Field {
                        parent,
                        offset,
                        bytes,
                    } => {
                        parts.push(Path::Field {
                            parent: 0,
                            offset,
                            bytes,
                        });
                        word = parent;
                    }
                    root => {
                        parts.push(root);
                        parts.reverse();
                        return Some(parts);
                    }
                }
            }
        };
        let outcome = walk(&candidates, &none).and_then(|first| {
            for source in &first.geometry_sources {
                if let ReplayBase::Word(word) = source.at.base
                    && let Some(path) = ancestry(&first.paths, word)
                {
                    geometry.insert((path, *source));
                }
            }
            let held = |set: &BTreeSet<ReplaySource>| {
                set.iter()
                    .filter_map(|source| {
                        let word = *first.field_sources.get(source)?;
                        (!walker.plain_word(word))
                            .then_some((word, source.at.offset))
                    })
                    .collect::<Vec<_>>()
            };
            first_held = format!(
                "structure fields pinned {:?} keyed {:?} rewritten {:?} at {:?}, mixed words {:?}",
                held(&first.pinned),
                held(&first.keyed),
                held(&first.stale),
                self.sites(&first.pin_sites),
                first.mixed
            );
            // Every structure starts as data: a field the first walk holds
            // beside a buffer field (a token id against the vocabulary
            // size) reads as data once that buffer field keys.
            let mut data = first.structures(&candidates);
            let buffers = candidates
                .iter()
                .copied()
                .filter(|&word| walker.plain_word(word))
                .collect::<BTreeSet<_>>();
            // A buffer's held fields and the fields it reads as no integer
            // key its buckets.
            let mut keys = first
                .held_fields()
                .into_iter()
                .chain(walker.narrow_fields.iter().copied())
                .filter(|&(word, ..)| buffers.contains(&word))
                .collect::<BTreeSet<_>>();
            if data.is_empty() && buffers.is_empty() {
                return Err(format!(
                    "every structure keeps its field words ({} pinned, {} \
                     keyed; held at {:?})",
                    first.pinned.len(),
                    first.keyed.len(),
                    self.sites(&first.pin_sites)
                ));
            }
            // A field the data walk holds keys its buffer's buckets, and a
            // structure holding one keeps its field words: the next walk
            // reads the rest as data.
            for _ in 0..DATA_ROUNDS {
                let parents = data.union(&buffers).copied().collect();
                let mut second = walk(&parents, &keys)?;
                let stops = second.broken.is_some() && walker.broken.is_none();
                let held = second.held_fields();
                if !stops && held.is_empty() {
                    second.data_parents = data;
                    second.field_keys = keys.union(&written).copied().collect();
                    return Ok(second);
                }
                let settled = (keys.len(), data.len());
                first_held += &format!(
                    "; a walk holds {:?} at {:?}",
                    held.iter()
                        .filter(|field| !buffers.contains(&field.0))
                        .collect::<Vec<_>>(),
                    self.sites(&second.pin_sites)
                );
                for field in held {
                    if buffers.contains(&field.0) {
                        keys.insert(field);
                    } else {
                        data.remove(&field.0);
                    }
                }
                if settled == (keys.len(), data.len()) {
                    return Err(match second.broken {
                        Some(reason) if stops => {
                            format!("the data walk stops: {reason}")
                        }
                        _ => format!(
                            "the data walk holds a field at {:?}",
                            self.sites(&second.pin_sites)
                        ),
                    });
                }
            }
            Err(format!(
                "the data walk keys further fields past {DATA_ROUNDS} walks"
            ))
        });
        ::wasm_direct_core::tracing::info!(
            "Polytime trace of record {record}: field words {:?} ({first_held}): {}",
            candidates,
            match &outcome {
                Ok(second) => format!(
                    "data words {:?}, buffer field words {:?}",
                    second.data_parents, second.field_keys
                ),
                Err(reason) => format!("kept ({reason})"),
            }
        );
        let mut chosen = outcome.unwrap_or_else(|_| {
            // The walk's own replay holds every buffer field at its traced
            // value: each of them keys the buckets.
            let mut walker = walker;
            walker.field_keys = walker
                .buffer_fields(&candidates)
                .union(&written)
                .copied()
                .collect();
            walker
        });
        let words = (0..chosen.paths.len() as u32)
            .filter_map(|word| {
                ancestry(&chosen.paths, word).map(|path| (path, word))
            })
            .collect::<BTreeMap<_, _>>();
        for (path, mut source) in geometry {
            if let Some(&word) = words.get(&path) {
                source.at.base = ReplayBase::Word(word);
                chosen.geometry_sources.insert(source);
            }
        }
        chosen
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
    /// Bytes an operator row wrote on a deriving walk.
    derived: [u64; (PAGE / 64) as usize],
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
    /// Values a deriving walk stored that count a row-written integer:
    /// address → (bytes, the value's form).
    forms: BTreeMap<u64, (u8, Derived)>,
    /// Entry scalars carried by stored values; used to classify geometry.
    root_sources: BTreeMap<u64, (u8, Vec<u32>)>,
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
            derived: [0; (PAGE / 64) as usize],
        })
    }

    /// `[at, at + len)` holds bytes an operator row wrote, or no longer.
    fn derive(&mut self, at: u64, len: u64, on: bool) {
        for (page, offset, amount) in pieces(at, len) {
            if !on && !self.pages.contains_key(&page) {
                continue;
            }
            set_bits(&mut self.page(page).derived, offset, amount, on);
        }
    }

    /// Bytes of `[at, at + len)` an operator row wrote.
    fn derived(&self, at: u64, len: u64) -> u64 {
        pieces(at, len)
            .map(|(page, offset, amount)| {
                self.pages
                    .get(&page)
                    .map_or(0, |held| count_bits(&held.derived, offset, amount))
            })
            .sum()
    }

    /// Each byte of `[at, at + len)`: whether an operator row wrote it.
    fn derived_bytes(&self, at: u64, len: u64) -> Vec<bool> {
        let mut bytes = Vec::with_capacity(len as usize);
        for (page, offset, amount) in pieces(at, len) {
            match self.pages.get(&page) {
                Some(held) => bytes.extend(
                    (offset..offset + amount)
                        .map(|bit| count_bits(&held.derived, bit, 1) == 1),
                ),
                None => bytes.extend(core::iter::repeat_n(false, amount)),
            }
        }
        bytes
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
            set_bits(&mut held.derived, offset, amount, false);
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
                set_bits(&mut held.derived, offset, amount, false);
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
            set_bits(&mut held.derived, offset, amount, false);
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

    /// The runs of written bytes in `[at, at + len)` as offsets from `at`,
    /// in order; `None` past `limit` runs.
    fn written_runs(
        &self,
        at: u64,
        len: u64,
        limit: usize,
    ) -> Option<Vec<(u64, u64)>> {
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut cursor = 0_u64;
        for (page, offset, amount) in pieces(at, len) {
            let bits = self.pages.get(&page).map(|held| &held.written);
            for bit in offset..offset + amount {
                if bits
                    .is_some_and(|words| words[bit / 64] >> (bit % 64) & 1 == 1)
                {
                    let extends =
                        runs.last().is_some_and(|run| run.1 == cursor);
                    if extends {
                        if let Some(run) = runs.last_mut() {
                            run.1 = cursor + 1;
                        }
                    } else if runs.len() == limit {
                        return None;
                    } else {
                        runs.push((cursor, cursor + 1));
                    }
                }
                cursor += 1;
            }
        }
        Some(runs)
    }

    /// Drop the tags whose pointer bytes `[at, at + len)` overwrites; a tag
    /// a pointer width or more below `at` keeps its pointer.
    fn untag(&mut self, at: u64, len: u64) {
        let stale = self
            .root_sources
            .range(
                at.saturating_sub(size_of::<u128>() as u64 - 1)
                    ..at.saturating_add(len),
            )
            .filter(|&(&address, (bytes, _))| address + u64::from(*bytes) > at)
            .map(|(&address, _)| address)
            .collect::<Vec<_>>();
        for address in stale {
            self.root_sources.remove(&address);
        }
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
        if !self.forms.is_empty() {
            let stale = self
                .forms
                .range(at.saturating_sub(7)..at.saturating_add(len))
                .filter(|&(&address, &(bytes, _))| {
                    address + u64::from(bytes) > at
                })
                .map(|(&address, _)| address)
                .collect::<Vec<_>>();
            for address in stale {
                self.forms.remove(&address);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Values of row-written integers

/// What a value of a deriving walk computes from one integer `x` an operator
/// row of the call wrote.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Derived {
    /// `add + scale · x`.
    Linear {
        source: ReplaySource,
        scale: i64,
        add: i64,
    },
    /// Nonzero exactly where `x` lies in `low..=high`, or outside that
    /// range where `outside` holds.
    Truth {
        source: ReplaySource,
        low: i64,
        high: i64,
        outside: bool,
    },
    /// Any other function of `x` alone: it holds its traced value where `x`
    /// holds its own.
    Bound { source: ReplaySource },
    /// Any function of several row-written integers (a product of two
    /// extents, its overflow check): it holds its traced value where each
    /// integer holds its own.
    Bounds {
        sources: [Option<ReplaySource>; RANGE_PARTS],
    },
    /// A truth value of ranges of row-written integers: any function
    /// of whether each part's `x` lies in its `low..=high` (conjunctions,
    /// disjunctions and complements of [`Derived::Truth`] values). It holds
    /// its traced value where every range holds its traced truth.
    Ranges { parts: [Option<Part>; RANGE_PARTS] },
    /// Any other function of row-written bytes.
    Other,
}

/// One range of a [`Derived::Ranges`]: the source, `low` and `high` of a
/// [`Derived::Truth`].
type Part = (ReplaySource, i64, i64);

/// The ranges `form` reads: one for a [`Derived::Truth`], every part of
/// a [`Derived::Ranges`], nothing for any other form.
fn ranges(form: Derived) -> Option<Vec<Part>> {
    match form {
        Derived::Truth {
            source, low, high, ..
        } => Some(vec![(source, low, high)]),
        Derived::Ranges { parts } => {
            Some(parts.into_iter().flatten().collect())
        }
        _ => None,
    }
}

/// The truth value `a` and `b` join bit by bit: a [`Derived::Ranges`] of
/// every range either reads, where both read ranges and the ranges fit
/// [`RANGE_PARTS`]; [`Derived::Other`] otherwise.
fn joined(a: Derived, b: Derived) -> Derived {
    let (Some(mut parts), Some(more)) = (ranges(a), ranges(b)) else {
        return Derived::Other;
    };
    for part in more {
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    if parts.len() > RANGE_PARTS {
        return Derived::Other;
    }
    let mut held = [None; RANGE_PARTS];
    for (slot, part) in held.iter_mut().zip(parts) {
        *slot = Some(part);
    }
    Derived::Ranges { parts: held }
}

/// The complement of a range truth, or of a truth value of ranges.
fn negated(form: Derived) -> Derived {
    match form {
        Derived::Truth {
            source,
            low,
            high,
            outside,
        } => Derived::Truth {
            source,
            low,
            high,
            outside: !outside,
        },
        held => held,
    }
}

/// One integer comparison, its width and signedness.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Relation {
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Equal,
    NotEqual,
}

impl Relation {
    /// The relation of `op`, its operand bits and whether it reads signed.
    fn of(op: Bin) -> Option<(Self, u32, bool)> {
        Some(match op {
            Bin::Eq32 => (Self::Equal, 32, false),
            Bin::Eq64 => (Self::Equal, 64, false),
            Bin::Ne32 => (Self::NotEqual, 32, false),
            Bin::Ne64 => (Self::NotEqual, 64, false),
            Bin::Ult32 => (Self::Less, 32, false),
            Bin::Ult64 => (Self::Less, 64, false),
            Bin::Ule32 => (Self::LessEqual, 32, false),
            Bin::Ule64 => (Self::LessEqual, 64, false),
            Bin::Ugt32 => (Self::Greater, 32, false),
            Bin::Ugt64 => (Self::Greater, 64, false),
            Bin::Uge32 => (Self::GreaterEqual, 32, false),
            Bin::Uge64 => (Self::GreaterEqual, 64, false),
            Bin::Slt32 => (Self::Less, 32, true),
            Bin::Slt64 => (Self::Less, 64, true),
            Bin::Sle32 => (Self::LessEqual, 32, true),
            Bin::Sle64 => (Self::LessEqual, 64, true),
            Bin::Sgt32 => (Self::Greater, 32, true),
            Bin::Sgt64 => (Self::Greater, 64, true),
            Bin::Sge32 => (Self::GreaterEqual, 32, true),
            Bin::Sge64 => (Self::GreaterEqual, 64, true),
            _ => return None,
        })
    }

    /// `b rel a` read as `a rel' b`.
    fn mirrored(self) -> Self {
        match self {
            Self::Less => Self::Greater,
            Self::LessEqual => Self::GreaterEqual,
            Self::Greater => Self::Less,
            Self::GreaterEqual => Self::LessEqual,
            other => other,
        }
    }
}

/// `value` read at `bits` bits, signed where `signed` holds.
fn read_at(value: u128, bits: u32, signed: bool) -> i128 {
    let raw = value as u64;
    match (bits, signed) {
        (64, true) => i128::from(raw as i64),
        (64, false) => i128::from(raw),
        (32, true) => i128::from(raw as u32 as i32),
        (32, false) => i128::from(raw as u32),
        (16, true) => i128::from(raw as u16 as i16),
        (16, false) => i128::from(raw as u16),
        (8, true) => i128::from(raw as u8 as i8),
        _ => i128::from(raw as u8),
    }
}

/// The integers `x` where `scale · x rel target`, as `(low, high,
/// outside)`; `None` where every integer or none does.
fn solved(
    scale: i128,
    relation: Relation,
    target: i128,
) -> Option<(i128, i128, bool)> {
    let (scale, target, relation) = if scale < 0 {
        (-scale, -target, relation.mirrored())
    } else {
        (scale, target, relation)
    };
    if scale == 0 {
        return None;
    }
    let (low, high) = (i128::from(i64::MIN), i128::from(i64::MAX));
    Some(match relation {
        Relation::Less => (low, (target - 1).div_euclid(scale), false),
        Relation::LessEqual => (low, target.div_euclid(scale), false),
        Relation::Greater => (target.div_euclid(scale) + 1, high, false),
        Relation::GreaterEqual => (-(-target).div_euclid(scale), high, false),
        Relation::Equal | Relation::NotEqual => {
            if target.rem_euclid(scale) != 0 {
                return None;
            }
            let point = target / scale;
            (point, point, relation == Relation::NotEqual)
        }
    })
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
    /// Values a deriving walk computes from row-written integers.
    forms: BTreeMap<V, Derived>,
    root_sources: BTreeMap<V, Vec<u32>>,
}

impl Frame {
    fn roots(&self, value: V) -> Vec<u32> {
        self.root_sources.get(&value).cloned().unwrap_or_default()
    }

    fn set_roots(&mut self, value: V, roots: Vec<u32>) {
        if roots.is_empty() {
            self.root_sources.remove(&value);
        } else {
            self.root_sources.insert(value, roots);
        }
    }

    /// The form of `value`, where a row-written integer reaches it.
    fn form(&self, value: V) -> Option<Derived> {
        if self.forms.is_empty() {
            return None;
        }
        self.forms.get(&value).copied()
    }

    /// `value` takes `form`, or none.
    fn set_form(&mut self, value: V, form: Option<Derived>) {
        match form {
            Some(form) => {
                self.forms.insert(value, form);
            }
            None => {
                if !self.forms.is_empty() {
                    self.forms.remove(&value);
                }
            }
        }
    }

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

    /// `to` takes every lane of `from`, and its form.
    fn take_lanes(&mut self, to: V, from: V) {
        self.lanes[to as usize] = self.lanes[from as usize];
        let wide = self.wide(from);
        if !wide.is_empty() || !self.cells.is_empty() {
            self.set_wide(to, &wide);
        }
        let form = self.form(from);
        self.set_form(to, form);
        self.set_roots(to, self.roots(from));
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
    /// A deriving walk: operator rows compute their outputs, and the values
    /// the call's code reads from them carry their forms ([`Derived`]).
    derive: bool,
    /// Each row-written integer the call's code read: its guest address and
    /// the value it held.
    traced: BTreeMap<ReplaySource, (u64, i64)>,
    /// The guard event of each integer whose range the walk keeps adding to.
    guards: BTreeMap<ReplaySource, usize>,
    /// Integers a later row rewrote after the call's code read them.
    stale: BTreeSet<ReplaySource>,
    /// The call's own code read an integer of an argument buffer's host
    /// bytes: a deriving walk gives it a form.
    host_read: bool,
    /// Each integer's range from the call's control alone, its domain
    /// otherwise: what a pin or a captured loop's trip leaves of its guard.
    controls: BTreeMap<ReplaySource, (i64, i64, Vec<i64>)>,
    /// Integers a count, a size or a stored value holds at their traced
    /// value.
    pinned: BTreeSet<ReplaySource>,
    /// Loops whose trip a row-written integer decides, outermost.
    trips: Vec<Captured>,
    /// Identifiers of the `Land` events so far.
    lands: u32,
    /// Argument words whose integer fields take forms on this walk, as host
    /// bytes of a buffer do: a field-deriving walk.
    field_parents: BTreeSet<u32>,
    /// Argument words a fixed load read a non-integer through: a structure
    /// of them keeps its fields as words.
    mixed: BTreeSet<u32>,
    /// Fields `(word, offset, bytes)` a fixed load read as a non-integer (a
    /// float, a byte): a buffer's are words of the bucket key.
    narrow_fields: BTreeSet<(u32, i64, u8)>,
    /// Each field integer of a field-deriving walk and its argument word.
    field_sources: BTreeMap<ReplaySource, u32>,
    /// Field integers used by operator extents, strides or rank.
    geometry_sources: BTreeSet<ReplaySource>,
    geometry_roots: BTreeSet<u32>,
    /// Field integers an address or a stored pointer reached on a
    /// field-deriving walk: they stay words.
    keyed: BTreeSet<ReplaySource>,
    /// Argument words whose fields the call reads as data alone: buffers
    /// whose bytes the stage reads at run time.
    data_parents: BTreeSet<u32>,
    /// Fields `(word, offset, bytes)` of buffers the replay holds at their
    /// traced integer: words of the bucket key, with no form on any walk.
    field_keys: BTreeSet<(u32, i64, u8)>,
    /// The statements `(record, pc)` that held a field integer at its
    /// traced value, with the first field each held.
    pin_sites: BTreeMap<(u32, u32), ReplaySource>,
    /// Integers of host bytes the call's code read: a pinned one keys the
    /// buckets.
    host_sources: BTreeSet<ReplaySource>,
}

impl<'t> Walker<'t> {
    fn new(
        tracer: &'t Tracer,
        entry: &Entry<'_>,
        guest: *const u8,
        guest_bytes: u64,
        skip: bool,
        derive: bool,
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
                forms: BTreeMap::new(),
                root_sources: BTreeMap::new(),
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
            derive,
            traced: BTreeMap::new(),
            guards: BTreeMap::new(),
            stale: BTreeSet::new(),
            host_read: false,
            controls: BTreeMap::new(),
            pinned: BTreeSet::new(),
            trips: Vec::new(),
            lands: 0,
            field_parents: BTreeSet::new(),
            mixed: BTreeSet::new(),
            narrow_fields: BTreeSet::new(),
            field_sources: BTreeMap::new(),
            geometry_sources: BTreeSet::new(),
            geometry_roots: BTreeSet::new(),
            keyed: BTreeSet::new(),
            data_parents: BTreeSet::new(),
            field_keys: BTreeSet::new(),
            pin_sites: BTreeMap::new(),
            host_sources: BTreeSet::new(),
        })
    }

    /// Argument words whose every fixed load read an integer that names no
    /// memory: the candidates of a field-deriving walk. A structure's
    /// fields are words of the bucket key, a buffer's fields its bytes.
    fn field_candidates(&self) -> BTreeSet<u32> {
        (0..self.usage.len() as u32)
            .filter(|&word| {
                let usage = &self.usage[word as usize];
                let Some(buffer) = &usage.buffer else {
                    return false;
                };
                !usage.fields.is_empty()
                    && if usage.plain {
                        buffer.written.is_none()
                    } else {
                        !self.mixed.contains(&word)
                    }
            })
            .collect()
    }

    /// Every field of a buffer the call writes as well: a row that rewrites
    /// one keys the buckets at its traced value.
    fn written_fields(&self) -> BTreeSet<(u32, i64, u8)> {
        (0..self.usage.len() as u32)
            .filter(|&word| {
                let usage = &self.usage[word as usize];
                usage.plain
                    && usage
                        .buffer
                        .as_ref()
                        .is_some_and(|buffer| buffer.written.is_some())
            })
            .flat_map(|word| {
                self.usage[word as usize]
                    .fields
                    .keys()
                    .map(move |&(offset, bytes)| (word, offset, bytes))
            })
            .collect()
    }

    /// Every field of the buffers among `candidates`: the words a walk with
    /// no field-deriving answer keys its buckets by.
    fn buffer_fields(
        &self,
        candidates: &BTreeSet<u32>,
    ) -> BTreeSet<(u32, i64, u8)> {
        candidates
            .iter()
            .filter(|&&word| self.plain_word(word))
            .flat_map(|&word| {
                self.usage[word as usize]
                    .fields
                    .keys()
                    .map(move |&(offset, bytes)| (word, offset, bytes))
            })
            .collect()
    }

    /// Whether argument word `word` is a buffer the call's code reads by
    /// more than fixed loads.
    fn plain_word(&self, word: u32) -> bool {
        self.usage
            .get(word as usize)
            .is_some_and(|usage| usage.plain)
    }

    /// The field integers this field-deriving walk held at their traced
    /// value: a pin, an address or a stored pointer reached them, or a row
    /// rewrote their bytes.
    fn held_fields(&self) -> BTreeSet<(u32, i64, u8)> {
        self.field_sources
            .iter()
            .filter(|(source, _)| {
                self.pinned.contains(source)
                    || self.keyed.contains(source)
                    || self.stale.contains(source)
            })
            .map(|(source, &word)| (word, source.at.offset, source.bytes))
            .collect()
    }

    /// Structures of `candidates` whose fields this field-deriving walk read
    /// as integers alone.
    fn structures(&self, candidates: &BTreeSet<u32>) -> BTreeSet<u32> {
        candidates
            .iter()
            .copied()
            .filter(|&word| {
                !self.plain_word(word) && !self.mixed.contains(&word)
            })
            .collect()
    }

    /// The field integers `form` reads, where it reads field integers
    /// alone.
    fn field_reads(&self, form: Derived) -> Option<Vec<ReplaySource>> {
        let sources = match form {
            Derived::Linear { source, .. }
            | Derived::Truth { source, .. }
            | Derived::Bound { source } => vec![source],
            Derived::Bounds { sources } => {
                sources.into_iter().flatten().collect()
            }
            Derived::Ranges { parts } => parts
                .into_iter()
                .flatten()
                .map(|(source, ..)| source)
                .collect(),
            Derived::Other => return None,
        };
        (!sources.is_empty()
            && sources
                .iter()
                .all(|source| self.field_sources.contains_key(source)))
        .then_some(sources)
    }

    /// The traced integer of `source`.
    fn traced_value(&self, source: &ReplaySource) -> Option<i64> {
        self.traced.get(source).map(|&(_, value)| value)
    }

    /// `form` where its value at the traced integer reads as `computed` at
    /// `bits` bits; [`Derived::Other`] where it reads otherwise.
    fn checked(&self, form: Derived, computed: u128, bits: u32) -> Derived {
        let Derived::Linear { source, scale, add } = form else {
            return form;
        };
        let Some(x) = self.traced_value(&source) else {
            return Derived::Other;
        };
        let predicted = i128::from(add) + i128::from(scale) * i128::from(x);
        let fits = match bits {
            64 => {
                predicted >= i128::from(i64::MIN)
                    && predicted <= i128::from(i64::MAX)
                    && predicted as i64 as u64 == computed as u64
            }
            _ => {
                predicted >= i128::from(i32::MIN)
                    && predicted <= i128::from(u32::MAX)
                    && predicted as u32 == computed as u32
            }
        };
        if fits { form } else { Derived::Other }
    }

    /// The form of a comparison `linear rel constant` the walk computed as
    /// `bit`, both sides read at `bits` bits.
    fn compared(
        &self,
        linear: Derived,
        relation: (Relation, u32, bool),
        constant: u128,
        bit: bool,
    ) -> Option<Derived> {
        let Derived::Linear { source, scale, add } = linear else {
            return Some(Derived::Other);
        };
        let (relation, bits, signed) = relation;
        let Some(x) = self.traced_value(&source) else {
            return Some(Derived::Other);
        };
        let predicted = i128::from(add) + i128::from(scale) * i128::from(x);
        let constant = read_at(constant, bits, signed);
        // Both sides inside the width the comparison reads, unwrapped.
        let (low, high) = match (bits, signed) {
            (64, true) => (i128::from(i64::MIN), i128::from(i64::MAX)),
            (64, false) => (0, i128::from(u64::MAX)),
            (32, true) => (i128::from(i32::MIN), i128::from(i32::MAX)),
            (32, false) => (0, i128::from(u32::MAX)),
            (_, true) => (i128::from(i16::MIN), i128::from(i16::MAX)),
            _ => (0, i128::from(u16::MAX)),
        };
        if predicted < low || predicted > high {
            return Some(Derived::Other);
        }
        // A relation every integer or none holds leaves a constant.
        let (first, last, outside) =
            solved(i128::from(scale), relation, constant - i128::from(add))?;
        let inside = i128::from(x) >= first && i128::from(x) <= last;
        if inside == outside {
            // The traced truth disagrees with the reading: wrapped sides.
            if bit {
                return Some(Derived::Other);
            }
        } else if !bit {
            return Some(Derived::Other);
        }
        let clamp = |value: i128| {
            value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        };
        Some(Derived::Truth {
            source,
            low: clamp(first),
            high: clamp(last),
            outside,
        })
    }

    /// The form of the pure node `node` the walk computed as `computed`.
    fn derive_node(
        &self,
        node: Node,
        frame: &Frame,
        computed: u128,
    ) -> Option<Derived> {
        if frame.forms.is_empty() {
            return None;
        }
        let form = |value: V| frame.form(value);
        let constant = |value: V| frame.values[value as usize];
        match node {
            Node::Un(op, a) => {
                let held = form(a)?;
                Some(match (op, held) {
                    (_, Derived::Other) => Derived::Other,
                    (
                        Un::Zext8
                        | Un::Zext16
                        | Un::Zext32
                        | Un::Sext8
                        | Un::Sext16
                        | Un::Sext32,
                        Derived::Truth { .. } | Derived::Ranges { .. },
                    ) => held,
                    (
                        Un::Zext8
                        | Un::Zext16
                        | Un::Zext32
                        | Un::Sext8
                        | Un::Sext16
                        | Un::Sext32,
                        Derived::Linear { .. },
                    ) => self.checked(held, computed, 64),
                    (
                        Un::Neg32 | Un::Neg64,
                        Derived::Linear { source, scale, add },
                    ) => match (scale.checked_neg(), add.checked_neg()) {
                        (Some(scale), Some(add)) => self.checked(
                            Derived::Linear { source, scale, add },
                            computed,
                            if op == Un::Neg64 { 64 } else { 32 },
                        ),
                        _ => Derived::Other,
                    },
                    _ => Derived::Other,
                })
            }
            Node::Bin(op, a, b) => {
                let (fa, fb) = (form(a), form(b));
                // Beside a value of an unpinned integer, a value of pinned
                // integers alone reads as its traced constant: the stage
                // serves those integers at their traced values.
                let pinned = |held: Option<Derived>| match held {
                    Some(
                        Derived::Linear { source, .. }
                        | Derived::Truth { source, .. }
                        | Derived::Bound { source },
                    ) => self.pinned.contains(&source),
                    Some(Derived::Bounds { sources }) => sources
                        .iter()
                        .flatten()
                        .all(|source| self.pinned.contains(source)),
                    Some(Derived::Ranges { parts }) => parts
                        .iter()
                        .flatten()
                        .all(|(source, ..)| self.pinned.contains(source)),
                    _ => false,
                };
                let unpinned = |held: Option<Derived>| {
                    held.is_some_and(|form| form != Derived::Other)
                        && !pinned(held)
                };
                let (fa, fb) = if unpinned(fa) && pinned(fb) {
                    (fa, None)
                } else if unpinned(fb) && pinned(fa) {
                    (None, fb)
                } else {
                    (fa, fb)
                };
                // A conjunction with a constant zero is zero on every call.
                if matches!(op, Bin::And32 | Bin::And64)
                    && ((fb.is_none() && constant(b) == 0)
                        || (fa.is_none() && constant(a) == 0))
                {
                    return None;
                }
                if fa.is_none() && fb.is_none() {
                    return None;
                }
                if fa == Some(Derived::Other) || fb == Some(Derived::Other) {
                    return Some(Derived::Other);
                }
                if let Some(relation) = Relation::of(op) {
                    let bit = computed & 1 == 1;
                    return match (fa, fb) {
                        (Some(linear @ Derived::Linear { .. }), None) => {
                            self.compared(linear, relation, constant(b), bit)
                        }
                        (None, Some(linear @ Derived::Linear { .. })) => self
                            .compared(
                                linear,
                                (relation.0.mirrored(), relation.1, relation.2),
                                constant(a),
                                bit,
                            ),
                        (
                            Some(Derived::Linear { source, scale, add }),
                            Some(Derived::Linear {
                                source: other,
                                scale: other_scale,
                                add: other_add,
                            }),
                        ) if source == other => {
                            match (
                                scale.checked_sub(other_scale),
                                add.checked_sub(other_add),
                            ) {
                                (Some(scale), Some(add)) => self.compared(
                                    Derived::Linear { source, scale, add },
                                    (relation.0, 64, true),
                                    0,
                                    bit,
                                ),
                                _ => Some(Derived::Other),
                            }
                        }
                        (
                            Some(
                                truth @ (Derived::Truth { .. }
                                | Derived::Ranges { .. }),
                            ),
                            None,
                        )
                        | (
                            None,
                            Some(
                                truth @ (Derived::Truth { .. }
                                | Derived::Ranges { .. }),
                            ),
                        ) => {
                            let held = if fa.is_some() {
                                constant(b)
                            } else {
                                constant(a)
                            };
                            match (relation.0, held as u64) {
                                (Relation::NotEqual, 0) => Some(truth),
                                (Relation::Equal, 0) => Some(negated(truth)),
                                _ => Some(Derived::Other),
                            }
                        }
                        _ => Some(Derived::Other),
                    };
                }
                // The high half of an unsigned product: the overflow check
                // of a multiplication.
                if matches!(op, Bin::MulHiU64) {
                    return match (fa, fb) {
                        (Some(linear), None) => {
                            self.overflows(linear, constant(b) as u64, computed)
                        }
                        (None, Some(linear)) => {
                            self.overflows(linear, constant(a) as u64, computed)
                        }
                        _ => Some(Derived::Other),
                    };
                }
                let bits = match op {
                    Bin::Add32
                    | Bin::Sub32
                    | Bin::Mul32
                    | Bin::Shl32
                    | Bin::ShrU32
                    | Bin::ShrS32
                    | Bin::And32
                    | Bin::Or32
                    | Bin::Xor32 => 32,
                    _ => 64,
                };
                let signed = |value: V| read_at(constant(value), bits, true);
                let linear = |source: ReplaySource,
                              scale: Option<i64>,
                              add: Option<i64>| {
                    match (scale, add) {
                        (Some(scale), Some(add)) => self.checked(
                            Derived::Linear { source, scale, add },
                            computed,
                            bits,
                        ),
                        _ => Derived::Other,
                    }
                };
                let small = |value: i128| i64::try_from(value).ok();
                Some(match (op, fa, fb) {
                    (
                        Bin::Add32 | Bin::Add64,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) => linear(
                        source,
                        Some(scale),
                        small(i128::from(add) + signed(b)),
                    ),
                    (
                        Bin::Add32 | Bin::Add64,
                        None,
                        Some(Derived::Linear { source, scale, add }),
                    ) => linear(
                        source,
                        Some(scale),
                        small(i128::from(add) + signed(a)),
                    ),
                    (
                        Bin::Add32 | Bin::Add64,
                        Some(Derived::Linear { source, scale, add }),
                        Some(Derived::Linear {
                            source: other,
                            scale: other_scale,
                            add: other_add,
                        }),
                    ) if source == other => linear(
                        source,
                        scale.checked_add(other_scale),
                        add.checked_add(other_add),
                    ),
                    (
                        Bin::Sub32 | Bin::Sub64,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) => linear(
                        source,
                        Some(scale),
                        small(i128::from(add) - signed(b)),
                    ),
                    (
                        Bin::Sub32 | Bin::Sub64,
                        None,
                        Some(Derived::Linear { source, scale, add }),
                    ) => linear(
                        source,
                        scale.checked_neg(),
                        small(signed(a) - i128::from(add)),
                    ),
                    (
                        Bin::Sub32 | Bin::Sub64,
                        Some(Derived::Linear { source, scale, add }),
                        Some(Derived::Linear {
                            source: other,
                            scale: other_scale,
                            add: other_add,
                        }),
                    ) if source == other => linear(
                        source,
                        scale.checked_sub(other_scale),
                        add.checked_sub(other_add),
                    ),
                    (
                        Bin::Mul32 | Bin::Mul64,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) => {
                        let factor = signed(b);
                        linear(
                            source,
                            small(i128::from(scale) * factor),
                            small(i128::from(add) * factor),
                        )
                    }
                    (
                        Bin::Mul32 | Bin::Mul64,
                        None,
                        Some(Derived::Linear { source, scale, add }),
                    ) => {
                        let factor = signed(a);
                        linear(
                            source,
                            small(i128::from(scale) * factor),
                            small(i128::from(add) * factor),
                        )
                    }
                    (
                        Bin::Shl32 | Bin::Shl64,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) if constant(b) < 48 => {
                        let factor = 1_i128 << constant(b);
                        linear(
                            source,
                            small(i128::from(scale) * factor),
                            small(i128::from(add) * factor),
                        )
                    }
                    (
                        Bin::ShrU32 | Bin::ShrU64 | Bin::ShrS32 | Bin::ShrS64,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) if constant(b) < 48 => {
                        let factor = 1_i64 << constant(b);
                        if scale % factor == 0 && add % factor == 0 {
                            linear(
                                source,
                                Some(scale / factor),
                                Some(add / factor),
                            )
                        } else {
                            Derived::Other
                        }
                    }
                    // A truncation to 32 bits or more keeps the value.
                    (
                        Bin::And32 | Bin::And64,
                        Some(held @ Derived::Linear { .. }),
                        None,
                    ) if constant(b) as u64 >= u64::from(u32::MAX)
                        && (constant(b) as u64).wrapping_add(1)
                            & constant(b) as u64
                            == 0 =>
                    {
                        self.checked(held, computed, bits)
                    }
                    (
                        Bin::And32 | Bin::And64,
                        None,
                        Some(held @ Derived::Linear { .. }),
                    ) if constant(a) as u64 >= u64::from(u32::MAX)
                        && (constant(a) as u64).wrapping_add(1)
                            & constant(a) as u64
                            == 0 =>
                    {
                        self.checked(held, computed, bits)
                    }
                    (
                        Bin::Or32 | Bin::Or64 | Bin::Xor32 | Bin::Xor64,
                        Some(held @ Derived::Linear { .. }),
                        None,
                    ) if constant(b) == 0 => self.checked(held, computed, bits),
                    (
                        Bin::Or32 | Bin::Or64 | Bin::Xor32 | Bin::Xor64,
                        None,
                        Some(held @ Derived::Linear { .. }),
                    ) if constant(a) == 0 => self.checked(held, computed, bits),
                    (
                        Bin::And32 | Bin::And64,
                        Some(
                            truth @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                        None,
                    ) if constant(b) & 1 == 1 => truth,
                    (
                        Bin::And32 | Bin::And64,
                        None,
                        Some(
                            truth @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                    ) if constant(a) & 1 == 1 => truth,
                    (
                        Bin::Or32 | Bin::Or64 | Bin::Xor32 | Bin::Xor64,
                        Some(
                            truth @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                        None,
                    ) if constant(b) == 0 => truth,
                    (
                        Bin::Xor32 | Bin::Xor64,
                        Some(
                            truth @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                        None,
                    ) if constant(b) == 1 => negated(truth),
                    // Two ranges joined bit by bit: a disjunction of any
                    // nonzero values, a conjunction or an exclusive
                    // disjunction of truth values (both sides read 0 or 1).
                    (
                        Bin::Or32 | Bin::Or64,
                        Some(
                            left @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                        Some(
                            right @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                    ) => joined(left, right),
                    (
                        Bin::And32 | Bin::And64 | Bin::Xor32 | Bin::Xor64,
                        Some(
                            left @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                        Some(
                            right @ (Derived::Truth { .. }
                            | Derived::Ranges { .. }),
                        ),
                    ) if constant(a) <= 1 && constant(b) <= 1 => {
                        joined(left, right)
                    }
                    _ => Derived::Other,
                })
            }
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
                form(chosen)
            }
            Node::Madd {
                bits,
                left,
                right,
                addend,
            } => {
                let (fl, fr, fa) = (form(left), form(right), form(addend));
                if fl.is_none() && fr.is_none() && fa.is_none() {
                    return None;
                }
                let bits = u32::from(bits);
                let signed = |value: V| read_at(constant(value), bits, true);
                let small = |value: i128| i64::try_from(value).ok();
                let linear =
                    |source, scale: Option<i64>, add: Option<i64>| match (
                        scale, add,
                    ) {
                        (Some(scale), Some(add)) => self.checked(
                            Derived::Linear { source, scale, add },
                            computed,
                            bits,
                        ),
                        _ => Derived::Other,
                    };
                Some(match (fl, fr, fa) {
                    (
                        Some(Derived::Linear { source, scale, add }),
                        None,
                        None,
                    )
                    | (
                        None,
                        Some(Derived::Linear { source, scale, add }),
                        None,
                    ) => {
                        let factor = if fl.is_some() {
                            signed(right)
                        } else {
                            signed(left)
                        };
                        linear(
                            source,
                            small(i128::from(scale) * factor),
                            small(i128::from(add) * factor + signed(addend)),
                        )
                    }
                    (
                        None,
                        None,
                        Some(Derived::Linear { source, scale, add }),
                    ) => linear(
                        source,
                        Some(scale),
                        small(i128::from(add) + signed(left) * signed(right)),
                    ),
                    _ => Derived::Other,
                })
            }
            Node::Wide(_, operands) => operands
                .iter()
                .any(|&operand| form(operand).is_some())
                .then_some(Derived::Other),
            _ => None,
        }
    }

    /// The form of a minimum or a maximum of a row-written integer and a
    /// value the walk knows, or of a quotient or a remainder of a row-written
    /// integer by such a value where the divisor divides its scale (and its
    /// addend, for a quotient): the traced side of the choice holds where
    /// the comparison that picks it holds, an unsigned quotient and a
    /// remainder where the dividend stays non-negative, and that condition
    /// narrows the integer. Nothing for any other node.
    fn chosen(
        &mut self,
        node: Node,
        frame: &Frame,
        computed: u128,
    ) -> Option<Option<Derived>> {
        let Node::Bin(op, a, b) = node else {
            return None;
        };
        let (fa, fb) = (frame.form(a), frame.form(b));
        if fa.is_none() && fb.is_none() {
            return None;
        }
        let picks = match op {
            Bin::MinU32 => Some((Relation::LessEqual, 32, false)),
            Bin::MinU64 => Some((Relation::LessEqual, 64, false)),
            Bin::MinS32 => Some((Relation::LessEqual, 32, true)),
            Bin::MinS64 => Some((Relation::LessEqual, 64, true)),
            Bin::MaxU32 => Some((Relation::GreaterEqual, 32, false)),
            Bin::MaxU64 => Some((Relation::GreaterEqual, 64, false)),
            Bin::MaxS32 => Some((Relation::GreaterEqual, 32, true)),
            Bin::MaxS64 => Some((Relation::GreaterEqual, 64, true)),
            _ => None,
        };
        if let Some((relation, bits, signed)) = picks {
            // The left side is picked where `a rel b` holds.
            let left = read_at(computed, bits, signed)
                == read_at(frame.values[a as usize], bits, signed);
            return Some(match (fa, fb) {
                (Some(linear @ Derived::Linear { .. }), None) => {
                    let truth = self
                        .compared(
                            linear,
                            (relation, bits, signed),
                            frame.values[b as usize],
                            left,
                        )
                        .unwrap_or(Derived::Other);
                    self.decide(truth, left);
                    left.then(|| self.checked(linear, computed, bits))
                }
                (None, Some(linear @ Derived::Linear { .. })) => {
                    let truth = self
                        .compared(
                            linear,
                            (relation.mirrored(), bits, signed),
                            frame.values[a as usize],
                            left,
                        )
                        .unwrap_or(Derived::Other);
                    self.decide(truth, left);
                    (!left).then(|| self.checked(linear, computed, bits))
                }
                _ => Some(Derived::Other),
            });
        }
        let (bits, signed, quotient) = match op {
            Bin::DivU32 => (32, false, true),
            Bin::DivU64 => (64, false, true),
            Bin::DivS32 => (32, true, true),
            Bin::DivS64 => (64, true, true),
            Bin::RemU32 => (32, false, false),
            Bin::RemU64 => (64, false, false),
            Bin::RemS32 => (32, true, false),
            Bin::RemS64 => (64, true, false),
            _ => return None,
        };
        let (Some(dividend @ Derived::Linear { source, scale, add }), None) =
            (fa, fb)
        else {
            return Some(Some(Derived::Other));
        };
        let divisor = read_at(frame.values[b as usize], bits, signed);
        if divisor == 0
            || i128::from(scale) % divisor != 0
            || (quotient && i128::from(add) % divisor != 0)
        {
            return Some(Some(Derived::Other));
        }
        // An unsigned operation reads the dividend's bits and a signed
        // remainder its sign: the dividend stays non-negative.
        if !signed || !quotient {
            let truth = self
                .compared(
                    dividend,
                    (Relation::GreaterEqual, bits, true),
                    0,
                    true,
                )
                .unwrap_or(Derived::Other);
            self.decide(truth, true);
        }
        // A multiple of the divisor past the addend leaves the addend's
        // remainder.
        if !quotient {
            return Some(None);
        }
        let (Ok(scale), Ok(add)) = (
            i64::try_from(i128::from(scale) / divisor),
            i64::try_from(i128::from(add) / divisor),
        ) else {
            return Some(Some(Derived::Other));
        };
        Some(Some(self.checked(
            Derived::Linear { source, scale, add },
            computed,
            bits,
        )))
    }

    /// The form of the high half of the unsigned product of `linear` and
    /// `factor`, the overflow check of a multiplication: zero while the
    /// product fits 64 bits, so nonzero exactly outside the integers where
    /// `0 ≤ linear ≤ ⌊(2⁶⁴ − 1) / factor⌋`. Nothing where it stays zero.
    fn overflows(
        &self,
        linear: Derived,
        factor: u64,
        computed: u128,
    ) -> Option<Derived> {
        let Derived::Linear { source, scale, add } = linear else {
            return Some(Derived::Other);
        };
        if factor <= 1 {
            return None;
        }
        if computed as u64 != 0 {
            return Some(Derived::Other);
        }
        let widest = i128::from(u64::MAX / factor);
        let ranges = [
            solved(i128::from(scale), Relation::GreaterEqual, -i128::from(add)),
            solved(
                i128::from(scale),
                Relation::LessEqual,
                widest - i128::from(add),
            ),
        ];
        let [
            Some((first, last, false)),
            Some((other_first, other_last, false)),
        ] = ranges
        else {
            return Some(Derived::Other);
        };
        let clamp = |value: i128| {
            value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        };
        Some(Derived::Truth {
            source,
            low: clamp(first.max(other_first)),
            high: clamp(last.min(other_last)),
            outside: true,
        })
    }

    /// The traced path holds where the value of `form` is nonzero exactly
    /// where `holds` says: a range of its row-written integer.
    fn decide(&mut self, form: Derived, holds: bool) {
        self.decided(form, holds, Constraint::Control);
    }

    /// [`Self::decide`], the range kept as a constraint of `kind`.
    fn decided(&mut self, form: Derived, holds: bool, kind: Constraint) {
        match form {
            Derived::Linear { source, scale, add } => {
                // Zero exactly at the one integer `add + scale · x = 0`.
                if let Some((point, _, _)) = solved(
                    i128::from(scale),
                    Relation::Equal,
                    -i128::from(add),
                ) {
                    let point = point.clamp(
                        i128::from(i64::MIN),
                        i128::from(i64::MAX),
                    ) as i64;
                    if holds {
                        self.constrain(source, None, Some(point), kind);
                    } else {
                        self.constrain(
                            source,
                            Some((point, point)),
                            None,
                            kind,
                        );
                    }
                }
            }
            Derived::Truth {
                source,
                low,
                high,
                outside,
            } => {
                let Some(x) = self.traced_value(&source) else {
                    return self.unreplayable(|| {
                        String::from(
                            "the call's control reads a row-written integer the walk holds no value of",
                        )
                    });
                };
                if holds != outside {
                    self.constrain(source, Some((low, high)), None, kind);
                } else if low == high {
                    self.constrain(source, None, Some(low), kind);
                } else if x < low {
                    self.constrain(
                        source,
                        Some((i64::MIN, low - 1)),
                        None,
                        kind,
                    );
                } else {
                    self.constrain(
                        source,
                        Some((high + 1, i64::MAX)),
                        None,
                        kind,
                    );
                }
            }
            // A choice of a function of one integer, or of several, holds
            // where each integer holds its traced value.
            Derived::Bound { .. } | Derived::Bounds { .. } => self.pin(form),
            // Every range keeps its traced truth, and with it the truth value.
            Derived::Ranges { parts } => {
                for (source, low, high) in parts.into_iter().flatten() {
                    let Some(x) = self.traced_value(&source) else {
                        return self.unreplayable(|| {
                            String::from(
                                "the call's control reads a row-written integer the walk holds no value of",
                            )
                        });
                    };
                    self.decided(
                        Derived::Truth {
                            source,
                            low,
                            high,
                            outside: false,
                        },
                        x >= low && x <= high,
                        kind,
                    );
                }
            }
            Derived::Other => self.unreplayable(|| {
                String::from(
                    "the call's control reads row-written bytes through an operation the walk holds no form of",
                )
            }),
        }
    }

    /// The traced value of `form` holds on every call the stage serves: its
    /// integer takes the traced value alone.
    fn pin(&mut self, form: Derived) {
        match form {
            Derived::Linear { source, .. } => {
                match self.traced_value(&source) {
                    Some(x) => self.constrain(
                        source,
                        Some((x, x)),
                        None,
                        Constraint::Pin,
                    ),
                    None => {
                        let (field, stale) = (
                            self.field_sources.get(&source).copied(),
                            self.stale.contains(&source),
                        );
                        self.unreplayable(|| {
                            format!(
                                "the call keeps a row-written integer the walk holds no value of: {source:?}, field word {field:?}, rewritten {stale}"
                            )
                        });
                    }
                }
            }
            Derived::Truth {
                source,
                low,
                high,
                outside,
            } => {
                let Some(x) = self.traced_value(&source) else {
                    return self.unreplayable(|| {
                        String::from(
                            "the call keeps a row-written integer the walk holds no value of",
                        )
                    });
                };
                let holds = (x >= low && x <= high) != outside;
                self.decided(form, holds, Constraint::Pin);
            }
            Derived::Bound { source } => self.pin(Derived::Linear {
                source,
                scale: 1,
                add: 0,
            }),
            Derived::Bounds { sources } => {
                for source in sources.into_iter().flatten() {
                    self.pin(Derived::Linear {
                        source,
                        scale: 1,
                        add: 0,
                    });
                }
            }
            Derived::Ranges { .. } => self.decided(form, true, Constraint::Pin),
            Derived::Other => self.unreplayable(|| {
                String::from(
                    "the call keeps row-written bytes through an operation the walk holds no form of",
                )
            }),
        }
    }

    /// The form of `node` where no form above holds its value: a function of
    /// the one integer every formed operand reads, a function of the
    /// integers they read where those fit [`RANGE_PARTS`], or any other
    /// function.
    fn bound(node: Node, frame: &Frame) -> Derived {
        let mut found = Vec::<ReplaySource>::new();
        for operand in node.operands() {
            let held = match frame.form(operand) {
                None => continue,
                Some(
                    Derived::Linear { source, .. }
                    | Derived::Truth { source, .. }
                    | Derived::Bound { source },
                ) => vec![source],
                Some(Derived::Bounds { sources }) => {
                    sources.into_iter().flatten().collect()
                }
                Some(Derived::Ranges { parts }) => parts
                    .into_iter()
                    .flatten()
                    .map(|(source, ..)| source)
                    .collect(),
                Some(Derived::Other) => return Derived::Other,
            };
            for source in held {
                if !found.contains(&source) {
                    found.push(source);
                }
            }
        }
        match found.as_slice() {
            [] => Derived::Other,
            [source] => Derived::Bound { source: *source },
            many if many.len() <= RANGE_PARTS => {
                let mut sources = [None; RANGE_PARTS];
                for (slot, source) in sources.iter_mut().zip(many) {
                    *slot = Some(*source);
                }
                Derived::Bounds { sources }
            }
            _ => Derived::Other,
        }
    }

    /// Narrow the range of `source`'s integer to `range` and away from
    /// `except`: one guard event per integer, at its first decision. A
    /// constraint of the call's control also narrows the integer's control
    /// range; a pin marks the integer pinned.
    fn constrain(
        &mut self,
        source: ReplaySource,
        range: Option<(i64, i64)>,
        except: Option<i64>,
        kind: Constraint,
    ) {
        if self.broken.is_some() {
            return;
        }
        if self.stale.contains(&source) {
            return self.unreplayable(|| {
                String::from(
                    "a row rewrites an integer the call's control read",
                )
            });
        }
        match kind {
            Constraint::Pin => {
                if self.pinned.insert(source)
                    && self.field_sources.contains_key(&source)
                {
                    self.pin_sites.entry(self.site).or_insert(source);
                }
            }
            Constraint::Control => {
                let held = self.controls.entry(source).or_insert_with(|| {
                    let (low, high) = source.domain();
                    (low, high, Vec::new())
                });
                if let Some((first, last)) = range {
                    held.0 = held.0.max(first);
                    held.1 = held.1.min(last);
                }
                if let Some(value) = except
                    && !held.2.contains(&value)
                {
                    held.2.push(value);
                }
            }
            Constraint::Trip => {}
        }
        if let Some(&event) = self.guards.get(&source)
            && let Some(ReplayEvent::Guard {
                low,
                high,
                except: held,
                ..
            }) = self.replay.get_mut(event)
        {
            if let Some((first, last)) = range {
                *low = (*low).max(first);
                *high = (*high).min(last);
            }
            if let Some(value) = except
                && !held.contains(&value)
            {
                held.push(value);
            }
            return;
        }
        let (first, last) = source.domain();
        let (low, high) = range.map_or((first, last), |(low, high)| {
            (low.max(first), high.min(last))
        });
        self.guards.insert(source, self.replay.len());
        self.replay.push(ReplayEvent::Guard {
            source,
            low,
            high,
            except: except.into_iter().collect(),
        });
    }

    /// An access address of the call's own code: a row-written integer
    /// that reaches it leaves the replay.
    fn plain(&mut self, frame: &Frame, value: V, what: &str) {
        if let Some(form) = frame.form(value) {
            // A field integer an address counts stays a word.
            if let Some(sources) = self.field_reads(form) {
                self.keyed.extend(sources);
                return;
            }
            let site = self.site;
            self.unreplayable(|| {
                format!(
                    "{what} at record {} pc {} addresses through a row-written integer",
                    site.0, site.1
                )
            });
        }
    }

    /// A count of the call's own code (bytes a copy or a fill moves): a
    /// row-written integer that reaches it holds its traced value.
    fn counted(&mut self, frame: &Frame, value: V) {
        if let Some(form) = frame.form(value) {
            self.pin(form);
        }
    }

    /// The form of `value`, loaded with `mem` from `at` through `lane` on a
    /// deriving walk: a stored form, or the integer a row wrote there.
    fn loaded_form(
        &mut self,
        lane: u32,
        at: u64,
        mem: ir::Mem,
        value: u128,
        host: bool,
    ) -> Option<Derived> {
        let span = u64::from(mem.bytes);
        if let Some(&(bytes, form)) = self.shadow.forms.get(&at) {
            return Some(if u64::from(bytes) == span {
                form
            } else {
                Derived::Other
            });
        }
        if self
            .shadow
            .forms
            .range(at.saturating_sub(7)..at + span)
            .any(|(&address, &(bytes, _))| address + u64::from(bytes) > at)
        {
            return Some(Derived::Other);
        }
        let derived = self.shadow.derived(at, span);
        let integral =
            matches!(mem.element, ir::Element::Signed | ir::Element::Unsigned)
                && matches!(mem.bytes, 1 | 2 | 4 | 8);
        if derived == 0 {
            // Host bytes of an argument buffer: the integer the host wrote
            // there for this call.
            if !(host && integral) {
                return None;
            }
        } else if derived != span || !integral {
            return Some(Derived::Other);
        }
        let Some(address) = self.replay_address(lane, at) else {
            return Some(Derived::Other);
        };
        let signed = mem.bytes == 8 || mem.element == ir::Element::Signed;
        let source = ReplaySource {
            at: address,
            bytes: mem.bytes,
            signed,
        };
        let held = if signed {
            read_at(value, u32::from(mem.bytes) * 8, true)
        } else {
            read_at(value, u32::from(mem.bytes) * 8, false)
        } as i64;
        self.traced.insert(source, (at, held));
        self.stale.remove(&source);
        if derived == 0 {
            self.host_sources.insert(source);
        }
        Some(Derived::Linear {
            source,
            scale: 1,
            add: 0,
        })
    }

    /// The lane and guest address of the integer `form` reads unchanged at
    /// `bytes` bytes, where it lies in an argument buffer or an allocation.
    fn unchanged(&self, form: Derived, bytes: u8) -> Option<(u32, u64)> {
        let Derived::Linear {
            source,
            scale: 1,
            add: 0,
        } = form
        else {
            return None;
        };
        if source.bytes != bytes {
            return None;
        }
        let (at, _) = *self.traced.get(&source)?;
        let lane = match source.at.base {
            ReplayBase::Word(word) => word,
            ReplayBase::Fresh(fresh) => FRESH + fresh,
            ReplayBase::Constant(_) => return None,
        };
        Some((lane, at))
    }

    /// A store of `form` by the call's own code to `lane`: a row-written
    /// integer that reaches a stage-visible place holds its traced value,
    /// and an address it counts leaves the replay.
    fn stored(&mut self, form: Derived, lane: u32, pointer: bool) {
        if lane == STACK {
            return;
        }
        if pointer {
            if let Some(sources) = self.field_reads(form) {
                self.keyed.extend(sources);
                return;
            }
            let site = self.site;
            return self.unreplayable(|| {
                format!(
                    "a store at record {} pc {} keeps an address a row-written integer counts",
                    site.0, site.1
                )
            });
        }
        self.pin(form);
    }

    /// The replay events stop at their first effect they leave out.
    /// Names the operation a condition `value` of the call's control comes
    /// from where the walk holds no form of it: its node and the nodes and
    /// forms of its operands.
    fn explain(&mut self, region: &Region, frame: &Frame, value: V) {
        if self.broken.is_some() || frame.form(value) != Some(Derived::Other) {
            return;
        }
        let node = region.nodes[value as usize];
        let operands = node
            .operands()
            .into_iter()
            .map(|operand| {
                Self::described(region, frame, operand, EXPLAIN_DEPTH)
            })
            .collect::<Vec<_>>();
        self.unreplayable(|| {
            format!(
                "the call's control reads row-written bytes through an operation the walk holds no form of: {node:?} over [{}]",
                operands.join(", ")
            )
        });
    }

    /// `value`'s node and form, and down to `depth` levels the operands of
    /// each node the walk holds no form of: the operation where the form
    /// leaves.
    fn described(
        region: &Region,
        frame: &Frame,
        value: V,
        depth: u32,
    ) -> String {
        let node = region.nodes[value as usize];
        let form = frame.form(value);
        if depth == 0 || form != Some(Derived::Other) {
            return format!("{node:?} {form:?}");
        }
        let operands = node
            .operands()
            .into_iter()
            .map(|operand| Self::described(region, frame, operand, depth - 1))
            .collect::<Vec<_>>();
        format!("{node:?} Other over [{}]", operands.join(", "))
    }

    fn unreplayable(&mut self, reason: impl FnOnce() -> String) {
        if self.broken.is_none() {
            let (record, at) = self.site;
            self.broken = Some(format!(
                "{} (statement record {record} pc {at} {})",
                reason(),
                self.tracer.names.get(&record).map_or("", String::as_str)
            ));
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
            indices: Vec::new(),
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
        let pointer = u64::from(self.tracer.pointer);
        let tagged = self
            .shadow
            .tags
            .range(to..to + count)
            .map(|(&at, &held)| (at, held))
            .collect::<Vec<_>>();
        // The bytes between the pointers store as they stand; each pointer
        // stores through its own address below, so a copied descriptor
        // replays the same at every address its buffers take.
        let mut from = to;
        for &(at, _) in tagged.iter().chain([&(to + count, NONE)]) {
            let at = at.clamp(from, to + count);
            if at > from {
                let start = (from - to) as usize;
                let end = (at - to) as usize;
                self.replay_store(lane, from, &bytes[start..end], opaque, None);
            }
            from = (at + pointer.min(8)).min(to + count);
        }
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
        let forms = vec![None; ir::FILE];
        let mut roots = vec![Vec::new(); ir::FILE];
        if entry.protocol == Protocol::Registers {
            for register in 0..ir::REGISTERS {
                if register != stack && lanes[register] == NONE {
                    roots[register].push(register as u32);
                }
            }
        }
        self.call(record, &arguments, &lanes, &opaque, &forms, &roots)
            .map(|_| ())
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
        forms: &[Option<Derived>],
        roots: &[Vec<u32>],
    ) -> Result<(Answer, Vec<Vec<u32>>), Stop> {
        let tracer = self.tracer;
        // An operator row stands in by the runs its descriptor names; a
        // reference walk computes it with the row's own body.
        if let Some(&row) = tracer.operators.get(&record)
            && !opaque.first().copied().unwrap_or(true)
        {
            if let Some(Some(form)) = forms.first() {
                // A descriptor at an address a row-written integer counts.
                let form = *form;
                self.pin(form);
            }
            if self.operator(
                row,
                arguments[0] as u64,
                lanes.first().copied().unwrap_or(NONE),
            )? {
                let mut values = arguments.to_vec();
                let mut held = lanes.to_vec();
                let mut hidden = opaque.to_vec();
                let mut kept = forms.to_vec();
                values[0] = 0;
                held[0] = NONE;
                hidden[0] = false;
                if let Some(first) = kept.first_mut() {
                    *first = None;
                }
                let mut carried = roots.to_vec();
                if let Some(first) = carried.first_mut() {
                    first.clear();
                }
                return Ok(((values, held, hidden, kept), carried));
            }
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
            for slot in [
                Some(leaf.rows),
                Some(leaf.outputs),
                Some(leaf.columns),
                leaf.input_stride,
                leaf.weight_stride,
            ]
            .into_iter()
            .flatten()
            {
                if let Some(roots) = roots.get(slot as usize) {
                    self.geometry_roots.extend(roots.iter().copied());
                }
                if let Some(Some(form)) = forms.get(slot as usize)
                    && let Some(sources) = self.field_reads(*form)
                {
                    self.geometry_sources.extend(sources);
                }
            }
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
                    (
                        arguments.to_vec(),
                        lanes.to_vec(),
                        opaque.to_vec(),
                        forms.to_vec(),
                    ),
                    roots.to_vec(),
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
            forms: BTreeMap::new(),
            root_sources: BTreeMap::new(),
        };
        for (index, node) in region.nodes.iter().enumerate() {
            match *node {
                Node::Const(value) => frame.values[index] = value,
                Node::Entry(bank, register) => {
                    let slot = ir::slot(bank, register);
                    frame.values[index] = arguments[slot];
                    frame.lanes[index] = lanes[slot];
                    frame.opaque[index] = opaque[slot];
                    if let Some(roots) = roots.get(slot) {
                        frame.set_roots(index as V, roots.clone());
                    }
                    if let Some(Some(form)) = forms.get(slot) {
                        frame.forms.insert(index as V, *form);
                    }
                }
                _ => {}
            }
        }
        let ran = self.run(region, &region.body, &mut frame);
        self.depth -= 1;
        ran?;
        let carried = region
            .returns
            .iter()
            .map(|&value| frame.roots(value))
            .collect();
        Ok((
            (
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
                region
                    .returns
                    .iter()
                    .map(|&value| frame.form(value))
                    .collect(),
            ),
            carried,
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
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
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
        // Descriptor words a deriving walk computed from row-written
        // integers: an operand address counts its integer at run time, any
        // other word holds its traced value.
        let mut counted = BTreeMap::<usize, Derived>::new();
        for (slot, operand) in (0..usize::from(count)).filter_map(|slot| {
            descriptor.operand(slot).map(|operand| (slot, operand))
        }) {
            for field in operator::field::RANK..operator::field::ROLE {
                if (operator::field::EXTENTS..operator::field::STRIDES)
                    .contains(&field)
                    && field - operator::field::EXTENTS >= operand.rank
                {
                    continue;
                }
                if (operator::field::STRIDES..operator::field::ROLE)
                    .contains(&field)
                    && (field - operator::field::STRIDES >= operand.rank
                        || operand.extents[field - operator::field::STRIDES]
                            <= 1)
                {
                    continue;
                }
                let address = at
                    + 8 * (1 + slot * operator::OPERAND_WORDS + field) as u64;
                for (&start, (bytes, roots)) in self.shadow.root_sources.range(
                    address.saturating_sub(size_of::<u128>() as u64 - 1)
                        ..address + 8,
                ) {
                    if start + u64::from(*bytes) > address {
                        self.geometry_roots.extend(roots.iter().copied());
                    }
                }
            }
        }
        if self.derive && self.broken.is_none() {
            let addresses = (0..usize::from(count))
                .filter(|&slot| descriptor.operand(slot).is_some())
                .map(|slot| 1 + slot * operator::OPERAND_WORDS)
                .collect::<BTreeSet<_>>();
            let held = self
                .shadow
                .forms
                .range(at..at + 8 * words.len() as u64)
                .map(|(&address, &form)| (address, form))
                .collect::<Vec<_>>();
            for (address, (bytes, form)) in held {
                let word = ((address - at) / 8) as usize;
                if word > 0
                    && word < 1 + usize::from(count) * operator::OPERAND_WORDS
                {
                    let slot = (word - 1) / operator::OPERAND_WORDS;
                    let field = (word - 1) % operator::OPERAND_WORDS;
                    if (operator::field::RANK..operator::field::ROLE)
                        .contains(&field)
                        && let Some(sources) = self.field_reads(form)
                    {
                        self.geometry_sources.extend(sources);
                    }
                    if let Some(operand) = descriptor.operand(slot) {
                        // Singleton axes address one element whatever
                        // their stride. Unused axes name no elements.
                        if (operator::field::STRIDES..operator::field::ROLE)
                            .contains(&field)
                        {
                            let axis = field - operator::field::STRIDES;
                            if axis >= operand.rank
                                || operand.extents[axis] <= 1
                            {
                                continue;
                            }
                        }
                        if (operator::field::EXTENTS..operator::field::STRIDES)
                            .contains(&field)
                            && field - operator::field::EXTENTS >= operand.rank
                        {
                            continue;
                        }
                    }
                }
                let whole = (address - at).is_multiple_of(8) && bytes == 8;
                match form {
                    Derived::Linear { .. }
                        if whole && addresses.contains(&word) =>
                    {
                        counted.insert(word, form);
                    }
                    _ => self.pin(form),
                }
            }
            if self.shadow.derived(at, 8 * words.len() as u64) > 0 {
                self.unreplayable(|| {
                    format!(
                        "operator row {row:?} at {at:#x} reads a descriptor of row-written bytes"
                    )
                });
            }
        }
        if self.broken.is_none() {
            let mut relocations = Vec::new();
            let mut indices = Vec::new();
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
                if let Some(Derived::Linear { source, scale, add }) =
                    counted.get(&word).copied()
                {
                    if self.stale.contains(&source) {
                        self.unreplayable(|| {
                            String::from(
                                "a row rewrites an integer an operand address counts",
                            )
                        });
                        break;
                    }
                    match self.replay_address(held, add as u64) {
                        Some(address) => {
                            relocations.push((word as u32, address));
                            indices.push((
                                word as u32,
                                ReplayIndex { source, scale },
                            ));
                        }
                        None => {
                            self.unreplayable(|| format!("operator row {row:?} counts a row-written integer past {add:#x}, \
                                based on no argument word"));
                            break;
                        }
                    }
                    continue;
                }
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
                    indices,
                });
            }
        }
        let mut forms = crate::compiler::lower::rngd::rows::Forms::of(&[]);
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
        if self.skip && !self.derive {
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
        let status = unsafe { parted(row, &descriptor, &words, &bases) };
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
            if self.derive {
                // The row's bytes carry their place; an integer the code
                // read there before is the earlier row's. An integer of a
                // released buffer keeps its own replay place: the buffer
                // that took its bytes over is another allocation.
                self.shadow.derive(run.2, run.3, true);
                let (start, end) = (run.2, run.2 + run.3);
                let rewritten = self
                    .traced
                    .iter()
                    .filter(|&(source, &(address, _))| {
                        address < end
                            && address >= start
                            && match source.at.base {
                                ReplayBase::Fresh(index) => {
                                    self.fresh_lane(address)
                                        == Some(FRESH + index)
                                }
                                _ => true,
                            }
                    })
                    .map(|(&source, _)| source)
                    .collect::<Vec<_>>();
                for source in rewritten {
                    self.traced.remove(&source);
                    self.guards.remove(&source);
                    self.stale.insert(source);
                }
            }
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
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    f32::from_bits(u32::from(u16::from_le_bytes(*pair)) << 16)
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
                    Some(value)
                        if !write && len > 8 && len.is_multiple_of(8) =>
                    {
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
        let (bytes, value) = if bytes > pointer && bytes.is_multiple_of(pointer)
        {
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
                if start.is_multiple_of(8) && start / 8 < u64::from(self.roots)
                {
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
        if bytes <= pointer || !bytes.is_multiple_of(pointer) {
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
        forms: &[Option<Derived>],
    ) -> Result<Answer, Stop> {
        if opaque.iter().take(4).any(|&hidden| hidden) {
            return Err(Stop::Opaque);
        }
        // A size or an alignment a row-written integer computes holds its
        // traced value: the stage's arena is static.
        if kind != Allocator::Dealloc {
            for form in forms.iter().take(4).flatten() {
                self.pin(*form);
            }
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
            // A reallocation is a fresh buffer and a copy of the bytes the
            // two buffers share, as a copy statement moves them; the old
            // buffer's fresh addresses travel with the new one.
            Allocator::Realloc => {
                let (old, old_bytes, align, bytes) =
                    (word(0), word(1), word(2), word(3));
                let (at, lane) = self.fresh(bytes, align)?;
                if self.broken.is_none() {
                    self.replay.push(ReplayEvent::Allocate {
                        fresh: lane - FRESH,
                        zeroed: false,
                    });
                }
                let kept = old_bytes.min(bytes);
                self.attribute(lanes[0], old, kept, false, None)?;
                self.attribute(lane, at, kept, true, None)?;
                self.copy(lanes[0], old, at, kept)?;
                let container = lane - FRESH;
                let moved = self
                    .shadow
                    .tags
                    .range(at..at + kept)
                    .filter(|&(_, &held)| (FRESH..STACK).contains(&held))
                    .map(|(&address, &held)| (address, held))
                    .collect::<Vec<_>>();
                for (address, held) in moved {
                    let offset = address as i64
                        - self.fresh_bases[container as usize] as i64;
                    self.fresh[(held - FRESH) as usize].inside =
                        Some((container, offset));
                }
                if self.derive {
                    let stored = self
                        .shadow
                        .forms
                        .range(at..at.saturating_add(kept))
                        .map(|(&address, &(_, form))| (address, form))
                        .collect::<Vec<_>>();
                    for (address, form) in stored {
                        let pointer = self.shadow.tags.contains_key(&address);
                        self.stored(form, lane, pointer);
                    }
                }
                let host = Self::word_of(lanes[0]).is_some()
                    && self.shadow.written(old, kept) != kept;
                let mut held = vec![0u8; usize::try_from(kept).unwrap_or(0)];
                let opaque = self.shadow.read(at, &mut held)
                    || (self.derive && self.shadow.derived(at, kept) > 0);
                if (host || opaque)
                    && self.replay_moved(lane, at, lanes[0], old, kept)
                {
                    self.replay_pointers(lane, at, kept);
                } else {
                    self.replay_copied(lane, at, kept);
                }
                self.release(lanes[0]);
                values[0] = u128::from(at);
                lanes_out[0] = lane;
            }
            Allocator::Dealloc => self.release(lanes[0]),
        }
        let mut hidden = opaque.to_vec();
        hidden[0] = false;
        let mut kept = forms.to_vec();
        if let Some(first) = kept.first_mut() {
            *first = None;
        }
        Ok((values, lanes_out, hidden, kept))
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
        // Row-written bytes and the forms of stored values move with them.
        let derived = (self.derive && self.shadow.derived(from, count) > 0)
            .then(|| self.shadow.derived_bytes(from, count));
        let forms = self
            .shadow
            .forms
            .range(from..from + count)
            .filter(|&(&address, &(bytes, _))| {
                address + u64::from(bytes) <= from + count
            })
            .map(|(&address, &held)| (address - from, held))
            .collect::<Vec<_>>();
        let roots = self
            .shadow
            .root_sources
            .range(
                from.saturating_sub(size_of::<u128>() as u64 - 1)..from + count,
            )
            .filter_map(|(&address, (bytes, roots))| {
                let start = address.max(from);
                let end = (address + u64::from(*bytes)).min(from + count);
                (start < end).then(|| {
                    (start - from, ((end - start) as u8, roots.clone()))
                })
            })
            .collect::<Vec<_>>();
        let pointer = self.shadow.pointer;
        let mut origins = Vec::new();
        if (to.wrapping_sub(from)).is_multiple_of(pointer)
            && count <= ORIGIN_BYTES
        {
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
        for (offset, held) in forms {
            self.shadow.forms.insert(to + offset, held);
        }
        for (offset, held) in roots {
            self.shadow.root_sources.insert(to + offset, held);
        }
        if let Some(derived) = derived {
            for (offset, &on) in derived.iter().enumerate() {
                if on {
                    self.shadow.derive(to + offset as u64, 1, true);
                }
            }
            // Whole integers of row-written bytes keep their place: a load
            // of the copy reads the integer the row wrote.
            let width = if count.is_multiple_of(8) { 8 } else { 4 };
            if count.is_multiple_of(width) {
                for cell in (0..count).step_by(width as usize) {
                    let whole = derived[cell as usize..(cell + width) as usize]
                        .iter()
                        .all(|&on| on);
                    let Some(address) = whole
                        .then(|| self.replay_address(lane, from + cell))
                        .flatten()
                    else {
                        continue;
                    };
                    let source = ReplaySource {
                        at: address,
                        bytes: width as u8,
                        signed: true,
                    };
                    let mut held = [0u8; 8];
                    held[..width as usize].copy_from_slice(
                        &bytes[cell as usize..(cell + width) as usize],
                    );
                    let value = if width == 8 {
                        i64::from_le_bytes(held)
                    } else {
                        i64::from(i32::from_le_bytes([
                            held[0], held[1], held[2], held[3],
                        ]))
                    };
                    self.traced.insert(source, (from + cell, value));
                    self.stale.remove(&source);
                    self.shadow.forms.insert(
                        to + cell,
                        (
                            width as u8,
                            Derived::Linear {
                                source,
                                scale: 1,
                                add: 0,
                            },
                        ),
                    );
                }
            }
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
                let node = region.nodes[value as usize];
                if !matches!(node, Node::Entry(..)) {
                    let mut roots = node
                        .operands()
                        .into_iter()
                        .flat_map(|value| frame.roots(value))
                        .collect::<Vec<_>>();
                    roots.sort_unstable();
                    roots.dedup();
                    frame.set_roots(value, roots);
                }
                if !frame.forms.is_empty() {
                    let node = region.nodes[value as usize];
                    // A choice a row-written integer makes holds its traced
                    // side.
                    if let Node::Select {
                        condition,
                        condition_bits,
                        ..
                    } = node
                        && let Some(form) = frame.form(condition)
                    {
                        let mask = if condition_bits >= 128 {
                            u128::MAX
                        } else {
                            (1u128 << condition_bits) - 1
                        };
                        let holds =
                            frame.values[condition as usize] & mask != 0;
                        self.explain(region, frame, condition);
                        self.decide(form, holds);
                    }
                    let computed = frame.values[value as usize];
                    // An integer of host bytes beside a row-written integer
                    // holds its traced value: its pin lets the row-written
                    // one keep a linear form through the node or a range
                    // through the comparison.
                    if let Node::Bin(op, a, b) = node
                        && (matches!(
                            op,
                            Bin::Add32
                                | Bin::Add64
                                | Bin::Sub32
                                | Bin::Sub64
                                | Bin::Mul32
                                | Bin::Mul64
                        ) || Relation::of(op).is_some())
                        && let (
                            Some(Derived::Linear { source, .. }),
                            Some(Derived::Linear { source: other, .. }),
                        ) = (frame.form(a), frame.form(b))
                        && source != other
                    {
                        let host = |source: ReplaySource| {
                            matches!(source.at.base, ReplayBase::Word(_))
                        };
                        for (held, beside) in [(source, other), (other, source)]
                        {
                            if host(held) && !host(beside) {
                                self.pin(Derived::Linear {
                                    source: held,
                                    scale: 1,
                                    add: 0,
                                });
                            }
                        }
                    }
                    let form = match self.chosen(node, frame, computed) {
                        Some(chosen) => chosen,
                        None => self.derive_node(node, frame, computed),
                    };
                    let form = match form {
                        Some(Derived::Other) => Some(Self::bound(node, frame)),
                        held => held,
                    };
                    frame.set_form(value, form);
                }
                continue;
            }
            if frame.opaque[statement.when as usize] {
                return Err(Stop::Opaque);
            }
            if let Some(form) = frame.form(statement.when) {
                let holds = frame.values[statement.when as usize] != 0;
                self.site = (region.record, statement.at);
                self.explain(region, frame, statement.when);
                self.decide(form, holds);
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
                    self.plain(frame, *address, "a load");
                    let span = usize::from(mem.bytes);
                    let mut bytes = [0u8; 16];
                    let hidden = self.shadow.read(at, &mut bytes[..span]);
                    let value = eval::loaded(*mem, &bytes[..span]);
                    let mut roots = self
                        .shadow
                        .root_sources
                        .range(
                            at.saturating_sub(size_of::<u128>() as u64 - 1)
                                ..at + span as u64,
                        )
                        .filter(|&(&address, (bytes, _))| {
                            address + u64::from(*bytes) > at
                        })
                        .flat_map(|(_, (_, roots))| roots.iter().copied())
                        .collect::<Vec<_>>();
                    roots.sort_unstable();
                    roots.dedup();
                    frame.set_roots(*result, roots);
                    let direct = self
                        .tracer
                        .fields
                        .get(&region.record)
                        .is_some_and(|fixed| fixed.contains(&statement.at));
                    // A floating load of one element of an array of
                    // structures, in bytes the call reads alone, reads as
                    // that element's field.
                    let direct = direct
                        || !matches!(
                            mem.element,
                            ir::Element::Signed | ir::Element::Unsigned
                        ) && Self::word_of(lane).is_some()
                            && self.shadow.written(at, span as u64) == 0
                            && self
                                .tracer
                                .indexed
                                .get(&region.record)
                                .is_some_and(|counted| {
                                    counted.contains(&statement.at)
                                });
                    // A scalar load from copied structure bytes reads the
                    // original field, even when the copy passed through a
                    // fresh vector. Its shape controls the same bucket key
                    // as a load made directly through the argument.
                    let origin = matches!(
                        mem.element,
                        ir::Element::Signed | ir::Element::Unsigned
                    )
                    .then(|| self.shadow.origins.get(&at).copied())
                    .flatten()
                    .filter(|&(parent, source_at)| {
                        matches!(mem.bytes, 4 | 8)
                            && u64::from(mem.bytes) <= self.shadow.pointer
                            && Self::word_of(parent).is_some()
                            && self.shadow.written(source_at, span as u64) == 0
                    });
                    let fixed = direct || origin.is_some();
                    let (field_lane, field_at) = origin.unwrap_or((lane, at));
                    // Host bytes of an argument buffer the call's own code
                    // reads, outside the argument structures' fields.
                    let host = !fixed
                        && Self::word_of(lane).is_some()
                        && self.shadow.written(at, span as u64) != span as u64;
                    // An integer of them takes a form on a deriving walk:
                    // control on it holds a guard, an unchanged copy of it
                    // replays as a row. Every other read computes with data
                    // a replay would hold fixed.
                    let integral = matches!(
                        mem.element,
                        ir::Element::Signed | ir::Element::Unsigned
                    ) && matches!(mem.bytes, 1 | 2 | 4 | 8);
                    // A field of a word whose fields read integers alone;
                    // on a field-deriving walk the integer takes a form as
                    // host bytes do.
                    let pointer = !hidden && self.names_memory(value as u64);
                    let field = if fixed {
                        Self::word_of(field_lane)
                    } else {
                        None
                    };
                    if let Some(word) = field
                        && !integral
                        && !pointer
                    {
                        self.mixed.insert(word);
                        self.narrow_fields.insert((
                            word,
                            field_at as i64 - self.values[word as usize] as i64,
                            mem.bytes,
                        ));
                    }
                    let formed = field.filter(|&word| {
                        let offset =
                            field_at as i64 - self.values[word as usize] as i64;
                        integral
                            && !pointer
                            && !hidden
                            && self.shadow.written(field_at, span as u64) == 0
                            && self.field_parents.contains(&word)
                            && !self
                                .field_keys
                                .contains(&(word, offset, mem.bytes))
                    });
                    let form = if self.derive && !hidden {
                        self.loaded_form(
                            field_lane,
                            field_at,
                            *mem,
                            value,
                            host || formed.is_some(),
                        )
                    } else {
                        None
                    };
                    if let (Some(word), Some(Derived::Linear { source, .. })) =
                        (formed, form)
                    {
                        self.field_sources.insert(source, word);
                    }
                    frame.set_form(*result, form);
                    if host && integral && !self.derive {
                        self.host_read = true;
                    }
                    if self.broken.is_none()
                        && host
                        && !matches!(form, Some(Derived::Linear { .. }))
                    {
                        let site = self.site;
                        self.unreplayable(|| format!("the call's code reads host bytes at {at:#x} (record {} pc {})",
                            site.0, site.1));
                    }
                    if origin.is_some() {
                        self.attribute(
                            field_lane,
                            field_at,
                            span as u64,
                            false,
                            Some(value),
                        )?;
                    }
                    self.attribute(
                        lane,
                        at,
                        span as u64,
                        false,
                        direct.then_some(value),
                    )?;
                    // Fixed scalar fields retain their source word even
                    // when the deriving walk holds their value constant.
                    // Descriptor extents reached through copies or scalar
                    // arithmetic classify that same word as geometry.
                    if integral
                        && !pointer
                        && !hidden
                        && let Some(parent) = field
                        && let Some(&word) = self.by_path.get(&Path::Field {
                            parent,
                            offset: field_at as i64
                                - self.values[parent as usize] as i64,
                            bytes: mem.bytes,
                        })
                    {
                        let mut roots = frame.roots(*result);
                        roots.push(word);
                        roots.sort_unstable();
                        roots.dedup();
                        frame.set_roots(*result, roots);
                    }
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
                    self.plain(frame, *address, "a store");
                    let span = usize::from(mem.bytes);
                    self.attribute(lane, at, span as u64, true, None)?;
                    let bytes = frame.values[*value as usize].to_le_bytes();
                    self.shadow.untag(at, span as u64);
                    self.shadow.write(
                        at,
                        &bytes[..span],
                        frame.opaque[*value as usize],
                    );
                    let roots = frame.roots(*value);
                    if !roots.is_empty() {
                        self.shadow.root_sources.insert(at, (mem.bytes, roots));
                    }
                    // An integer stored as it was read replays as a copy row
                    // from where it was read.
                    let mut moved = false;
                    if let Some(form) = frame.form(*value) {
                        let lane = if lane == NONE {
                            self.fresh_lane(at).unwrap_or(NONE)
                        } else {
                            lane
                        };
                        let pointer = frame.lanes[*value as usize] != NONE;
                        if !pointer
                            && lane != STACK
                            && let Some((from_lane, from)) =
                                self.unchanged(form, mem.bytes)
                            && self.replay_moved(
                                lane,
                                at,
                                from_lane,
                                from,
                                span as u64,
                            )
                        {
                            self.shadow.derive(at, span as u64, true);
                            moved = true;
                        } else {
                            self.stored(form, lane, pointer);
                        }
                        self.shadow.forms.insert(at, (mem.bytes, form));
                    }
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
                    if moved {
                        // The copy row carries the bytes.
                    } else if wide {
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
                    self.plain(frame, *destination, "a copy");
                    self.plain(frame, *source, "a copy");
                    self.counted(frame, *bytes);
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
                    let opaque = self.shadow.read(to, &mut held)
                        || (self.derive && self.shadow.derived(to, count) > 0);
                    if self.derive {
                        // Stored forms the copy moves into a place the stage
                        // keeps hold their traced values.
                        let moved = self
                            .shadow
                            .forms
                            .range(to..to.saturating_add(count))
                            .map(|(&address, &(width, form))| {
                                (address, width, form)
                            })
                            .collect::<Vec<_>>();
                        let target = if to_lane == NONE {
                            self.fresh_lane(to).unwrap_or(NONE)
                        } else {
                            to_lane
                        };
                        for (address, width, form) in moved {
                            // Row-written bytes move as rows: the copy row
                            // carries them.
                            let span = u64::from(width);
                            if self.shadow.derived(address, span) == span {
                                continue;
                            }
                            let pointer =
                                self.shadow.tags.contains_key(&address);
                            self.stored(form, target, pointer);
                        }
                    }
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
                    self.plain(frame, *destination, "a fill");
                    self.counted(frame, *bytes);
                    self.counted(frame, *byte);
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
                    self.plain(frame, *left, "a comparison");
                    self.plain(frame, *right, "a comparison");
                    self.counted(frame, *bytes);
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
                    let derived = self.derive
                        && (self.shadow.derived(first, count) > 0
                            || self.shadow.derived(second, count) > 0);
                    frame.set_form(*result, derived.then_some(Derived::Other));
                    frame.set_roots(*result, Vec::new());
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
                    self.plain(frame, *address, "an atomic access");
                    let span = usize::from(mem.bytes);
                    self.attribute(lane, at, span as u64, false, None)?;
                    self.attribute(lane, at, span as u64, true, None)?;
                    if lane != STACK {
                        self.unreplayable(|| {
                            format!("an atomic access at {at:#x}")
                        });
                    }
                    let derived = self.derive
                        && (self.shadow.derived(at, span as u64) > 0
                            || frame.form(*source).is_some()
                            || frame.form(*expected).is_some());
                    frame.set_form(*result, derived.then_some(Derived::Other));
                    frame.set_roots(*result, Vec::new());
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
                            self.plain(frame, *value, "a computed call");
                            *self.tracer.entries.get(&(address as u32)).ok_or_else(||
                                Stop::Fail(format!("computed call {address:#x} names no record")))?
                        }
                    };
                    let forms = arguments
                        .iter()
                        .map(|&value| frame.form(value))
                        .collect::<Vec<_>>();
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
                    let roots = arguments
                        .iter()
                        .map(|&value| frame.roots(value))
                        .collect::<Vec<_>>();
                    let (answer, answered_roots) =
                        match self.tracer.allocators.get(&record) {
                            Some(&kind) => {
                                let answer = self.allocate(
                                    kind, &passed, &lanes, &hidden, &forms,
                                )?;
                                let mut carried = roots.clone();
                                if let Some(first) = carried.first_mut() {
                                    first.clear();
                                }
                                (answer, carried)
                            }
                            None => self.call(
                                record, &passed, &lanes, &hidden, &forms,
                                &roots,
                            )?,
                        };
                    let (
                        answered,
                        answered_lanes,
                        answered_hidden,
                        answered_forms,
                    ) = answer;
                    if answered.len() != ir::FILE {
                        return Err(Stop::Fail(format!(
                            "record {record} leaves the traced call without a return"
                        )));
                    }
                    for (index, &result) in results.iter().enumerate() {
                        frame.values[result as usize] = answered[index];
                        frame.lanes[result as usize] = answered_lanes[index];
                        frame.opaque[result as usize] = answered_hidden[index];
                        frame.set_form(
                            result,
                            answered_forms.get(index).copied().flatten(),
                        );
                        frame.set_roots(
                            result,
                            answered_roots
                                .get(index)
                                .cloned()
                                .unwrap_or_default(),
                        );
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
        // A loop whose continuation reads one row-written integer at every
        // iteration keeps its iterations for the stage's capacity copies;
        // loops captured inside it run as traced.
        let mark = self.trips.len();
        let mut capture = (self.derive && self.broken.is_none())
            .then(|| (None::<ReplaySource>, Vec::new(), Vec::new()));
        loop {
            if let Some((_, starts, _)) = &mut capture {
                starts.push((self.replay.len(), self.fresh.len()));
            }
            self.run(region, &looped.body, frame)?;
            if frame.opaque[looped.continues as usize] {
                return Err(Stop::Opaque);
            }
            let holds = frame.values[looped.continues as usize] != 0;
            let form = frame.form(looped.continues);
            let read = form.and_then(Self::reading);
            let keeps = match (&capture, read) {
                (Some((held, _, _)), Some((source, ..))) => {
                    held.is_none_or(|held| held == source)
                }
                _ => false,
            };
            match form {
                Some(form) if keeps => {
                    if let (
                        Some((held, _, decisions)),
                        Some((source, low, high, outside)),
                    ) = (&mut capture, read)
                    {
                        *held = Some(source);
                        decisions.push((low, high, outside));
                    }
                    self.decided(form, holds, Constraint::Trip);
                }
                Some(form) => {
                    self.abandon(&mut capture);
                    self.explain(region, frame, looped.continues);
                    self.decide(form, holds);
                }
                None => self.abandon(&mut capture),
            }
            if frame.values[looped.continues as usize] != 0 {
                next.clear();
                next.extend(looped.nexts.iter().map(|&value| {
                    (
                        frame.values[value as usize],
                        frame.lanes[value as usize],
                        frame.opaque[value as usize],
                        frame.wide(value),
                        frame.form(value),
                        frame.roots(value),
                    )
                }));
                for (&header, (value, lane, hidden, wide, form, roots)) in
                    looped.headers.iter().zip(&next)
                {
                    frame.values[header as usize] = *value;
                    frame.lanes[header as usize] = *lane;
                    frame.opaque[header as usize] = *hidden;
                    if !wide.is_empty() || !frame.cells.is_empty() {
                        frame.set_wide(header, wide);
                    }
                    frame.set_form(header, *form);
                    frame.set_roots(header, roots.clone());
                }
                frame.counters[looped.id as usize] += 1;
                self.tick()?;
                continue;
            }
            let mut taken = None;
            let trip = capture.as_ref().and_then(|(held, _, _)| *held);
            for (ordinal, exit) in looped.exits.iter().enumerate() {
                if frame.opaque[exit.when as usize] {
                    return Err(Stop::Opaque);
                }
                if let Some(form) = frame.form(exit.when) {
                    let holds = frame.values[exit.when as usize] != 0;
                    match Self::reading(form) {
                        Some((source, ..)) if Some(source) == trip => {
                            self.decided(form, holds, Constraint::Trip);
                        }
                        _ => {
                            self.explain(region, frame, exit.when);
                            self.decide(form, holds);
                        }
                    }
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
            frame.set_form(looped.which, None);
            if let Some((Some(source), starts, decisions)) = capture
                && self.broken.is_none()
            {
                self.trips.truncate(mark);
                self.trips.push(Captured {
                    source,
                    starts,
                    end: (self.replay.len(), self.fresh.len()),
                    decisions,
                });
            }
            return Ok(());
        }
    }

    /// The integer and range a continuation's form reads: nonzero where the
    /// integer lies in `low..=high`, or outside that range where `outside`
    /// holds.
    fn reading(form: Derived) -> Option<(ReplaySource, i64, i64, bool)> {
        match form {
            Derived::Truth {
                source,
                low,
                high,
                outside,
            } => Some((source, low, high, outside)),
            Derived::Linear { source, scale, add } => {
                let (point, _, _) = solved(
                    i128::from(scale),
                    Relation::Equal,
                    -i128::from(add),
                )?;
                let point = i64::try_from(point).ok()?;
                Some((source, point, point, true))
            }
            Derived::Bound { .. }
            | Derived::Bounds { .. }
            | Derived::Ranges { .. }
            | Derived::Other => None,
        }
    }

    /// A loop that leaves the capture: each continuation it read so far held,
    /// a constraint of the call's control.
    #[allow(
        clippy::type_complexity,
        reason = "the tuple is the capture state of one loop walk"
    )]
    fn abandon(
        &mut self,
        capture: &mut Option<(
            Option<ReplaySource>,
            Vec<(usize, usize)>,
            Vec<(i64, i64, bool)>,
        )>,
    ) {
        if let Some((Some(source), _, decisions)) = capture.take() {
            for (low, high, outside) in decisions {
                self.decided(
                    Derived::Truth {
                        source,
                        low,
                        high,
                        outside,
                    },
                    true,
                    Constraint::Control,
                );
            }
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
        for term in plan
            .loops
            .iter()
            .flat_map(|trip| [&trip.first, &trip.bound])
            .flat_map(|form| form.terms.keys())
        {
            if let Term::Value(atom) = term {
                self.geometry_roots.extend(frame.roots(*atom));
            }
        }
        // Row-written integers the nest's trips and index maps read hold
        // their traced values.
        if !frame.forms.is_empty() {
            // Loop trips are the geometry of a lifted operator. Their
            // original fields keep the same pins and bucket keys.
            let geometry = plan
                .loops
                .iter()
                .flat_map(|trip| [&trip.first, &trip.bound])
                .flat_map(|form| form.terms.keys())
                .filter_map(|term| match term {
                    Term::Value(atom) => frame.form(*atom),
                    Term::Counter(_) => None,
                })
                .collect::<Vec<_>>();
            for form in geometry {
                if let Some(sources) = self.field_reads(form) {
                    self.geometry_sources.extend(sources);
                }
            }
            let atoms = plan
                .loops
                .iter()
                .flat_map(|trip| [&trip.first, &trip.bound])
                .chain(plan.accesses.iter().map(|access| &access.2))
                .chain(plan.leaves.iter().flatten())
                .flat_map(|form| form.terms.keys())
                .filter_map(|term| match term {
                    Term::Value(atom) => frame.form(*atom),
                    Term::Counter(_) => None,
                })
                .collect::<Vec<_>>();
            for form in atoms {
                self.pin(form);
            }
        }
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
            frame.set_form(leave as V, None);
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

    /// Every captured loop whose iterations differ by the extent one
    /// row-written integer counts runs as capacity copies
    /// ([`Self::expanded`]), the last loop first so the earlier ones keep
    /// their events and allocations; any other loop keeps its traced
    /// iterations and its guarded trip.
    fn expand_trips(&mut self) {
        let trips = std::mem::take(&mut self.trips);
        for trip in trips.iter().rev() {
            let id = self.lands;
            match self.expanded(trip, id) {
                Ok((replay, fresh)) => {
                    self.replay = replay;
                    self.fresh = fresh;
                    self.lands += 1;
                }
                Err(reason) => ::wasm_direct_core::tracing::debug!(
                    "Polytime loop over {:?} keeps its traced trip: {reason}",
                    trip.source.at
                ),
            }
        }
    }

    /// The replay and allocations with `trip`'s loop as capacity copies of
    /// its iteration: every iteration holds the same events and allocations,
    /// and each field that differs between them follows one law of the
    /// iteration's extent integer (the one pinned guard of its own
    /// allocations whose value differs) or of the iteration index. Each copy
    /// runs at `capacity` rows of the extent, the widest the allocations of
    /// the loop and ahead of it hold, under a `Live` event naming the
    /// fields that follow it; copy `k` past the first runs where the
    /// continuation of iteration `k − 1` holds (`Skip` to the `Land` of
    /// `id` past the last copy); the copies span every trip the call's
    /// control leaves the trip integer. Where every field of the iteration
    /// index moves by one step per iteration, no descriptor word follows the
    /// index and the continuation is one range of the trip integer moving by
    /// one step, the copies are one pass between `Repeat` and `Again` of
    /// `id` that the stage runs again while the trip continues.
    #[allow(
        clippy::type_complexity,
        reason = "the answer pairs the replay with its allocations"
    )]
    fn expanded(
        &self,
        trip: &Captured,
        id: u32,
    ) -> Result<(Vec<ReplayEvent>, Vec<FreshTrace>), String> {
        use polyasm_format::operator::{
            Descriptor, OPERAND_WORDS, Operand, RANK, field,
        };

        /// A base as one iteration names it: an allocation of its own by
        /// ordinal, or a base outside the loop.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        enum Placed {
            Local(u32),
            Outer(ReplayBase),
        }

        /// The laws of one event's fields that differ between iterations.
        #[derive(Default)]
        struct Laws {
            /// (descriptor word, law)
            words: Vec<(usize, IterationLaw)>,
            /// (relocation ordinal, law of its offset)
            offsets: Vec<(usize, IterationLaw)>,
            /// (index ordinal, law of its integer's offset)
            indices: Vec<(usize, IterationLaw)>,
            /// A store's or a guard's own offset.
            at: Option<IterationLaw>,
            pointer: Option<IterationLaw>,
        }

        let n = trip.starts.len();
        if n < 2 || trip.decisions.len() != n {
            return Err(String::from("the loop ran fewer than two iterations"));
        }
        if self.pinned.contains(&trip.source) {
            return Err(String::from("a count holds the trip integer"));
        }
        let mut events = self.replay.clone();
        let (first_event, first_fresh) = trip.starts[0];
        let (end_event, end_fresh) = trip.end;
        let mut starts = trip
            .starts
            .iter()
            .map(|&(event, _)| event)
            .collect::<Vec<_>>();
        let fresh_starts = trip
            .starts
            .iter()
            .map(|&(_, fresh)| fresh)
            .collect::<Vec<_>>();
        // The trip integer's guard stands ahead of the loop.
        let guard_of = |events: &[ReplayEvent],
                        range: std::ops::Range<usize>| {
            range.into_iter().find(|&index| {
                matches!(&events[index], ReplayEvent::Guard { source, .. }
                    if *source == trip.source)
            })
        };
        let trip_guard = match guard_of(&events, 0..first_event) {
            Some(index) => index,
            None => {
                let inside = guard_of(&events, first_event..end_event)
                    .ok_or("the trip integer holds no guard")?;
                let guard = events.remove(inside);
                events.insert(first_event, guard);
                for start in &mut starts {
                    if *start >= first_event && *start <= inside {
                        *start += 1;
                    }
                }
                first_event
            }
        };
        let prefix_end = starts[0];
        let span = |k: usize| {
            starts[k]..starts.get(k + 1).copied().unwrap_or(end_event)
        };
        let owned = |k: usize| {
            fresh_starts[k]
                ..fresh_starts.get(k + 1).copied().unwrap_or(end_fresh)
        };
        let length = span(0).len();
        let width = owned(0).len();
        if (0..n).any(|k| span(k).len() != length || owned(k).len() != width) {
            return Err(String::from(
                "the iterations differ in events or allocations",
            ));
        }
        let placed = |base: ReplayBase, k: usize| -> Result<Placed, String> {
            match base {
                ReplayBase::Fresh(fresh) => {
                    let fresh = fresh as usize;
                    if fresh < first_fresh {
                        Ok(Placed::Outer(base))
                    } else if owned(k).contains(&fresh) {
                        Ok(Placed::Local((fresh - fresh_starts[k]) as u32))
                    } else {
                        Err(format!(
                            "iteration {k} names allocation {fresh} of another iteration"
                        ))
                    }
                }
                other => Ok(Placed::Outer(other)),
            }
        };
        let at = |k: usize, p: usize| &events[starts[k] + p];
        // The extent integer: the one guard of an iteration's own allocation
        // whose pinned value differs between iterations.
        let mut extent = None::<(usize, Vec<i64>)>;
        for p in 0..length {
            let ReplayEvent::Guard { source, .. } = at(0, p) else {
                continue;
            };
            if !matches!(placed(source.at.base, 0)?, Placed::Local(_)) {
                continue;
            }
            let mut values = Vec::with_capacity(n);
            for k in 0..n {
                let ReplayEvent::Guard {
                    source, low, high, ..
                } = at(k, p)
                else {
                    return Err(format!(
                        "event {p} of iteration {k} is no guard"
                    ));
                };
                if !self.pinned.contains(source) || low != high {
                    values.clear();
                    break;
                }
                values.push(*low);
            }
            if values.len() == n
                && values.windows(2).any(|pair| pair[0] != pair[1])
            {
                if extent.is_some() {
                    return Err(String::from(
                        "two extent integers differ between iterations",
                    ));
                }
                extent = Some((p, values));
            }
        }
        let (extent_guard, counts) =
            extent.ok_or("the iterations share one shape")?;
        let counts = counts
            .iter()
            .map(|&count| u64::try_from(count))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "a negative extent")?;
        // One field over the iterations: none where it holds one value, else
        // its law over the extent integer or the iteration index.
        let law = |values: &[i64],
                   index_first: bool,
                   what: &dyn Fn() -> String|
         -> Result<Option<IterationLaw>, String> {
            if values.windows(2).all(|pair| pair[0] == pair[1]) {
                return Ok(None);
            }
            let over = |extent: bool| {
                let points = values
                    .iter()
                    .enumerate()
                    .map(|(k, &value)| {
                        (if extent { counts[k] } else { k as u64 }, value)
                    })
                    .collect::<Vec<_>>();
                ExtentLaw::fit(&points).map(|law| IterationLaw { law, extent })
            };
            let found = if index_first {
                over(false).or_else(|| over(true))
            } else {
                over(true).or_else(|| over(false))
            };
            found.map(Some).ok_or_else(|| {
                format!("{} follows no law of the iterations", what())
            })
        };
        let mut laws = Vec::<Laws>::with_capacity(length);
        for p in 0..length {
            let mut held = Laws::default();
            match at(0, p) {
                ReplayEvent::Row {
                    row,
                    words,
                    relocations,
                    indices,
                } => {
                    for k in 1..n {
                        let ReplayEvent::Row {
                            row: other,
                            words: other_words,
                            relocations: other_relocations,
                            indices: other_indices,
                        } = at(k, p)
                        else {
                            return Err(format!(
                                "event {p} of iteration {k} is no row"
                            ));
                        };
                        let mut same = other == row
                            && other_words.len() == words.len()
                            && other_relocations.len() == relocations.len()
                            && other_indices.len() == indices.len();
                        for ((word, address), (held, other_address)) in
                            relocations.iter().zip(other_relocations)
                        {
                            same &= word == held
                                && placed(address.base, 0)?
                                    == placed(other_address.base, k)?;
                        }
                        for ((word, index), (held, other_index)) in
                            indices.iter().zip(other_indices)
                        {
                            same &= word == held
                                && index.scale == other_index.scale
                                && index.source.bytes
                                    == other_index.source.bytes
                                && index.source.signed
                                    == other_index.source.signed
                                && placed(index.source.at.base, 0)?
                                    == placed(other_index.source.at.base, k)?;
                        }
                        if !same {
                            return Err(format!(
                                "row {p} of iteration {k} differs in kind, operands or bases"
                            ));
                        }
                    }
                    for w in 0..words.len() {
                        // Address words take their relocations.
                        if relocations
                            .iter()
                            .any(|(held, _)| *held as usize == w)
                        {
                            continue;
                        }
                        let values = (0..n)
                            .map(|k| match at(k, p) {
                                ReplayEvent::Row { words, .. } => {
                                    words[w] as i64
                                }
                                _ => 0,
                            })
                            .collect::<Vec<_>>();
                        if let Some(found) = law(&values, false, &|| {
                            format!("word {w} of row {p}")
                        })? {
                            held.words.push((w, found));
                        }
                    }
                    for ordinal in 0..relocations.len() {
                        let values = (0..n)
                            .map(|k| match at(k, p) {
                                ReplayEvent::Row { relocations, .. } => {
                                    relocations[ordinal].1.offset
                                }
                                _ => 0,
                            })
                            .collect::<Vec<_>>();
                        if let Some(found) = law(&values, true, &|| {
                            format!("relocation {ordinal} of row {p}")
                        })? {
                            held.offsets.push((ordinal, found));
                        }
                    }
                    for ordinal in 0..indices.len() {
                        let values = (0..n)
                            .map(|k| match at(k, p) {
                                ReplayEvent::Row { indices, .. } => {
                                    indices[ordinal].1.source.at.offset
                                }
                                _ => 0,
                            })
                            .collect::<Vec<_>>();
                        if let Some(found) = law(&values, true, &|| {
                            format!("index {ordinal} of row {p}")
                        })? {
                            held.indices.push((ordinal, found));
                        }
                    }
                }
                ReplayEvent::Store {
                    at: address,
                    bytes,
                    pointer,
                } => {
                    for k in 1..n {
                        let ReplayEvent::Store {
                            at: other,
                            bytes: other_bytes,
                            pointer: other_pointer,
                        } = at(k, p)
                        else {
                            return Err(format!(
                                "event {p} of iteration {k} is no store"
                            ));
                        };
                        let pointers = match (pointer, other_pointer) {
                            (Some(one), Some(other)) => {
                                placed(one.base, 0)? == placed(other.base, k)?
                            }
                            (None, None) => true,
                            _ => false,
                        };
                        if other_bytes != bytes
                            || !pointers
                            || placed(address.base, 0)?
                                != placed(other.base, k)?
                        {
                            return Err(format!(
                                "store {p} of iteration {k} differs"
                            ));
                        }
                    }
                    let offsets = (0..n)
                        .map(|k| match at(k, p) {
                            ReplayEvent::Store { at, .. } => at.offset,
                            _ => 0,
                        })
                        .collect::<Vec<_>>();
                    held.at = law(&offsets, true, &|| format!("store {p}"))?;
                    if pointer.is_some() {
                        let offsets = (0..n)
                            .map(|k| match at(k, p) {
                                ReplayEvent::Store {
                                    pointer: Some(pointer),
                                    ..
                                } => pointer.offset,
                                _ => 0,
                            })
                            .collect::<Vec<_>>();
                        held.pointer = law(&offsets, true, &|| {
                            format!("the pointer of store {p}")
                        })?;
                    }
                }
                ReplayEvent::Allocate { fresh, zeroed } => {
                    let own = placed(ReplayBase::Fresh(*fresh), 0)?;
                    for k in 1..n {
                        let same = matches!(at(k, p),
                            ReplayEvent::Allocate { fresh: other, zeroed: other_zeroed }
                                if other_zeroed == zeroed
                                    && placed(ReplayBase::Fresh(*other), k).ok() == Some(own));
                        if !same {
                            return Err(format!(
                                "allocation event {p} of iteration {k} differs"
                            ));
                        }
                    }
                }
                ReplayEvent::Guard {
                    source,
                    low,
                    high,
                    except,
                } => {
                    for k in 1..n {
                        let ReplayEvent::Guard {
                            source: other,
                            low: other_low,
                            high: other_high,
                            except: other_except,
                        } = at(k, p)
                        else {
                            return Err(format!(
                                "event {p} of iteration {k} is no guard"
                            ));
                        };
                        let ranges = p == extent_guard
                            || (other_low == low
                                && other_high == high
                                && other_except == except);
                        if !ranges
                            || other.bytes != source.bytes
                            || other.signed != source.signed
                            || placed(other.at.base, k)?
                                != placed(source.at.base, 0)?
                        {
                            return Err(format!(
                                "guard {p} of iteration {k} differs"
                            ));
                        }
                    }
                    let offsets = (0..n)
                        .map(|k| match at(k, p) {
                            ReplayEvent::Guard { source, .. } => {
                                source.at.offset
                            }
                            _ => 0,
                        })
                        .collect::<Vec<_>>();
                    held.at = law(&offsets, true, &|| format!("guard {p}"))?;
                }
                ReplayEvent::Skip { .. }
                | ReplayEvent::Land { .. }
                | ReplayEvent::Live { .. }
                | ReplayEvent::Repeat { .. }
                | ReplayEvent::Again { .. } => {
                    return Err(String::from(
                        "an iteration holds a loop of its own copies",
                    ));
                }
            }
            laws.push(held);
        }
        // Allocation bytes: one value or a law of the extent.
        let mut bytes_laws = Vec::with_capacity(width);
        for j in 0..width {
            let template = self.fresh[fresh_starts[0] + j];
            for k in 0..n {
                let held = self.fresh[fresh_starts[k] + j];
                if held.align != template.align
                    || !held.freed
                    || held.held.is_some()
                    || held.inside.is_some()
                {
                    return Err(format!(
                        "allocation {j} of iteration {k} outlives its iteration or differs in alignment"
                    ));
                }
            }
            let values = (0..n)
                .map(|k| self.fresh[fresh_starts[k] + j].bytes as i64)
                .collect::<Vec<_>>();
            let found = law(&values, false, &|| {
                format!("the bytes of allocation {j}")
            })?;
            if found.as_ref().is_some_and(|found| !found.extent) {
                return Err(format!(
                    "the bytes of allocation {j} follow the iteration index"
                ));
            }
            bytes_laws.push(found);
        }
        let allocation = |j: usize, extent: u64| -> Option<u64> {
            match &bytes_laws[j] {
                Some(found) => {
                    found.at(extent, 0).and_then(|v| u64::try_from(v).ok())
                }
                None => Some(self.fresh[fresh_starts[0] + j].bytes),
            }
        };
        // The rows that follow the extent: elementwise rows along any one
        // axis, matrix rows along the rows of A and Y, takes along the
        // index; every row of a fixed shape stands ahead of them.
        let mut following = Vec::<(usize, usize)>::new();
        let mut started = false;
        for (p, law) in laws.iter().enumerate().take(length) {
            let ReplayEvent::Row { row, words, .. } = at(0, p) else {
                continue;
            };
            let own = law
                .words
                .iter()
                .filter(|(_, found)| found.extent)
                .map(|(w, _)| *w)
                .collect::<Vec<_>>();
            if own.is_empty() {
                if started {
                    return Err(format!(
                        "row {p} of a fixed shape follows a row of the extent"
                    ));
                }
                continue;
            }
            started = true;
            if law.offsets.iter().any(|(_, found)| found.extent)
                || law.indices.iter().any(|(_, found)| found.extent)
            {
                return Err(format!(
                    "an address of row {p} follows the extent"
                ));
            }
            let descriptor = Descriptor::read(words)
                .ok_or_else(|| format!("row {p} reads no descriptor"))?;
            let operands = usize::from(descriptor.head.operands);
            let mut axes = BTreeMap::<usize, usize>::new();
            for &w in &own {
                let inside =
                    w.checked_sub(1).ok_or("a head word follows the extent")?;
                let (slot, part) =
                    (inside / OPERAND_WORDS, inside % OPERAND_WORDS);
                if slot >= operands
                    || !(field::EXTENTS..field::EXTENTS + RANK).contains(&part)
                {
                    return Err(format!(
                        "word {w} of row {p} follows the extent outside every extent"
                    ));
                }
                if axes.insert(slot, part - field::EXTENTS).is_some() {
                    return Err(format!(
                        "an operand of row {p} follows the extent along two axes"
                    ));
                }
            }
            match row {
                Opcode::MapUnary
                | Opcode::MapBinary
                | Opcode::MapTernary
                | Opcode::Select
                | Opcode::Gated
                | Opcode::Convert
                | Opcode::Fill => {}
                Opcode::Gemm => {
                    let rank = descriptor.operand(2).map_or(0, |y| y.rank);
                    if axes.iter().any(|(&slot, &axis)| {
                        !matches!(slot, 0 | 2) || axis + 2 != rank
                    }) {
                        return Err(format!(
                            "matrix row {p} follows the extent along another axis than its rows"
                        ));
                    }
                }
                Opcode::Gather | Opcode::Scatter => {
                    let along = descriptor.attribute(0) as usize;
                    if axes.get(&0).is_some_and(|&axis| axis == along)
                        || (*row == Opcode::Scatter && axes.contains_key(&0))
                    {
                        return Err(format!(
                            "the table of row {p} follows the extent"
                        ));
                    }
                }
                other => {
                    return Err(format!("a {other:?} row follows the extent"));
                }
            }
            following.extend(own.into_iter().map(|w| (p, w)));
        }
        // The capacity: the widest extent whose copy keeps every operand
        // inside the allocation it names.
        let fits = |extent: u64| -> bool {
            for (p, laws) in laws.iter().enumerate() {
                let ReplayEvent::Row {
                    words,
                    relocations,
                    indices,
                    ..
                } = at(0, p)
                else {
                    continue;
                };
                let mut words = words.clone();
                for (w, found) in &laws.words {
                    match found.at(extent, 0) {
                        Some(value) => words[*w] = value as u64,
                        None => return false,
                    }
                }
                for (ordinal, (word, address)) in relocations.iter().enumerate()
                {
                    if indices.iter().any(|(held, _)| held == word) {
                        continue;
                    }
                    let offset = match laws
                        .offsets
                        .iter()
                        .find(|(held, _)| *held == ordinal)
                    {
                        Some((_, found)) => match found.at(extent, 0) {
                            Some(value) => value,
                            None => return false,
                        },
                        None => address.offset,
                    };
                    let limit = match placed(address.base, 0) {
                        Ok(Placed::Local(j)) => allocation(j as usize, extent),
                        Ok(Placed::Outer(ReplayBase::Fresh(fresh))) => {
                            Some(self.fresh[fresh as usize].bytes)
                        }
                        _ => continue,
                    };
                    let Some(limit) = limit else { return false };
                    let start = *word as usize;
                    let Some(operand) = words
                        .get(start..start + OPERAND_WORDS)
                        .and_then(Operand::read)
                    else {
                        continue;
                    };
                    let Some((low, high)) = operand.span() else {
                        continue;
                    };
                    let (shift, bytes) =
                        operand.encoding.bytes(low, (high - low + 1) as u64);
                    let first = offset + shift;
                    if first < 0 || first as u64 + bytes > limit {
                        return false;
                    }
                }
            }
            true
        };
        let widest = counts.iter().copied().max().unwrap_or(0);
        if !fits(widest) {
            return Err(String::from(
                "the widest traced iteration leaves its allocations",
            ));
        }
        let (mut inside, mut outside) = (widest, None);
        let mut probe = widest.max(1).saturating_mul(2);
        while probe <= LIVE_LIMIT {
            if fits(probe) {
                inside = probe;
                probe = probe.saturating_mul(2);
            } else {
                outside = Some(probe);
                break;
            }
        }
        let mut outside =
            outside.ok_or("no allocation bounds the extent integer")?;
        while outside - inside > 1 {
            let middle = inside + (outside - inside) / 2;
            if fits(middle) {
                inside = middle;
            } else {
                outside = middle;
            }
        }
        let capacity = inside;
        // The trip: every iteration the call's control leaves the integer.
        let domain = |source: &ReplaySource| {
            let (low, high) = source.domain();
            (low, high, Vec::new())
        };
        let (control_low, control_high, control_except) = self
            .controls
            .get(&trip.source)
            .cloned()
            .unwrap_or_else(|| domain(&trip.source));
        let bound = |pick: fn(&(i64, i64, bool)) -> i64,
                     what: &str|
         -> Result<Option<IterationLaw>, String> {
            let values = trip.decisions.iter().map(pick).collect::<Vec<_>>();
            let found = law(&values, true, &|| format!("the trip's {what}"))?;
            if found.as_ref().is_some_and(|found| found.extent) {
                return Err(format!("the trip's {what} follows the extent"));
            }
            Ok(found)
        };
        let low_law = bound(|decision| decision.0, "low bound")?;
        let high_law = bound(|decision| decision.1, "high bound")?;
        let outside_trip = trip.decisions[0].2;
        if trip
            .decisions
            .iter()
            .any(|decision| decision.2 != outside_trip)
        {
            return Err(String::from(
                "the trip's continuations differ in form",
            ));
        }
        let decision = |k: usize| -> Option<(i64, i64, bool)> {
            if k < n {
                return Some(trip.decisions[k]);
            }
            let value = |found: &Option<IterationLaw>, fixed: i64| match found {
                Some(found) => found.at(0, k as u64),
                None => Some(fixed),
            };
            Some((
                value(&low_law, trip.decisions[0].0)?,
                value(&high_law, trip.decisions[0].1)?,
                outside_trip,
            ))
        };
        let mut kept = vec![(control_low, control_high)];
        for &value in &control_except {
            kept = intervals_kept(&kept, (value, value, true));
        }
        let mut copies = 0_usize;
        while !kept.is_empty() {
            copies += 1;
            if copies > TRIP_COPIES {
                return Err(String::from(
                    "the call's control leaves the trip unbounded",
                ));
            }
            let held = decision(copies - 1)
                .ok_or("a trip bound holds no integer past the traced trip")?;
            kept = intervals_kept(&kept, held);
        }
        if copies < n {
            return Err(String::from(
                "the trip's bounds hold fewer iterations than the call ran",
            ));
        }
        // Integers the copies count past an allocation ahead of the loop stay
        // inside it at every iteration.
        for (p, held) in laws.iter().enumerate() {
            let sources = match at(0, p) {
                ReplayEvent::Row { indices, .. } => held
                    .indices
                    .iter()
                    .map(|(ordinal, found)| (indices[*ordinal].1.source, found))
                    .collect::<Vec<_>>(),
                ReplayEvent::Guard { source, .. } => {
                    held.at.iter().map(|found| (*source, found)).collect()
                }
                _ => Vec::new(),
            };
            for (source, found) in sources {
                let ReplayBase::Fresh(fresh) = source.at.base else {
                    continue;
                };
                if !matches!(placed(source.at.base, 0)?, Placed::Outer(_)) {
                    continue;
                }
                let limit = self.fresh[fresh as usize].bytes;
                for k in 0..copies {
                    let offset = found
                        .at(capacity, k as u64)
                        .ok_or("an integer's place holds no integer offset")?;
                    if offset < 0
                        || offset as u64 + u64::from(source.bytes) > limit
                    {
                        return Err(format!(
                            "copy {k} counts an integer past allocation {fresh}"
                        ));
                    }
                }
            }
        }
        let skip = |k: usize| -> Result<(i64, i64, Vec<i64>), String> {
            let (low, high, outside) =
                decision(k - 1).ok_or("a trip bound holds no integer")?;
            match (outside, low == high) {
                (false, _) => Ok((low, high, Vec::new())),
                (true, true) => Ok((i64::MIN, i64::MAX, vec![low])),
                (true, false) => Err(String::from(
                    "a continuation holds outside a range of several integers",
                )),
            }
        };
        let ReplayEvent::Guard {
            source: extent_source,
            ..
        } = at(0, extent_guard)
        else {
            return Err(String::from("the extent integer holds no guard"));
        };
        let extent_source = *extent_source;
        let (extent_low, extent_high, extent_except) = self
            .controls
            .get(&extent_source)
            .cloned()
            .unwrap_or_else(|| domain(&extent_source));
        let extent_high = extent_high.min(capacity as i64);
        let local =
            |k: usize, j: u32| (first_fresh + k * width + j as usize) as u32;
        let mapped = |base: ReplayBase, k: usize| match placed(base, 0) {
            Ok(Placed::Local(j)) => ReplayBase::Fresh(local(k, j)),
            _ => base,
        };
        let value = |found: Option<&IterationLaw>,
                     fixed: i64,
                     k: usize|
         -> Result<i64, String> {
            match found {
                Some(found) => found.at(capacity, k as u64).ok_or_else(|| {
                    format!("a field of copy {k} holds no integer")
                }),
                None => Ok(fixed),
            }
        };
        // One pass for every copy where each field of the iteration index
        // moves by one step per iteration and no descriptor word follows the
        // index: the stage runs the pass again while the trip continues
        // (`Repeat`, `Again`), and the copies leave.
        let step_of = |found: &IterationLaw| -> Option<i64> {
            found.law.affine().map(|(_, step)| step)
        };
        let pass_slopes = || -> Option<Vec<PassSlope>> {
            let mut slopes = Vec::new();
            let mut push = |offset: usize,
                            field: PassField,
                            found: Option<&IterationLaw>|
             -> Option<()> {
                if let Some(found) = found.filter(|found| !found.extent) {
                    slopes.push(PassSlope {
                        offset,
                        field,
                        step: step_of(found)?,
                    });
                }
                Some(())
            };
            push(0, PassField::At, laws[extent_guard].at.as_ref())?;
            for (p, held) in laws.iter().enumerate() {
                if held.words.iter().any(|(_, found)| !found.extent) {
                    return None;
                }
                if let ReplayEvent::Row {
                    relocations,
                    indices,
                    ..
                } = at(0, p)
                {
                    for (ordinal, found) in &held.offsets {
                        let word = relocations.get(*ordinal)?.0;
                        push(p + 1, PassField::Relocation(word), Some(found))?;
                    }
                    for (ordinal, found) in &held.indices {
                        let word = indices.get(*ordinal)?.0;
                        push(p + 1, PassField::Index(word), Some(found))?;
                    }
                }
                push(p + 1, PassField::At, held.at.as_ref())?;
                push(p + 1, PassField::Pointer, held.pointer.as_ref())?;
            }
            Some(slopes)
        };
        // The continuation after pass `k` as a range of the trip integer less
        // `step · k`.
        let again = || -> Option<(i64, i64, Vec<i64>, i64)> {
            let (low, high, outside) = trip.decisions[0];
            let slope = |found: &Option<IterationLaw>| -> Option<Option<i64>> {
                match found {
                    None => Some(None),
                    Some(found) => step_of(found).map(Some),
                }
            };
            let step = match (slope(&low_law)?, slope(&high_law)?) {
                (Some(one), Some(other)) if one == other => one,
                (Some(step), None) if !outside && high == i64::MAX => step,
                (None, Some(step)) if !outside && low == i64::MIN => step,
                _ => return None,
            };
            match (outside, low == high) {
                (false, _) => Some((low, high, Vec::new(), step)),
                (true, true) => Some((i64::MIN, i64::MAX, vec![low], step)),
                (true, false) => None,
            }
        };
        let looped = pass_slopes().zip(again());
        let passes = if looped.is_some() { 1 } else { copies };
        let mut built = Vec::with_capacity(
            prefix_end + copies * (length + 2) + events.len() - end_event + 1,
        );
        built.extend_from_slice(&events[..prefix_end]);
        if let Some(ReplayEvent::Guard {
            low, high, except, ..
        }) = built.get_mut(trip_guard)
        {
            *low = control_low;
            *high = control_high;
            *except = control_except.clone();
        }
        if let Some((slopes, _)) = &looped {
            built.push(ReplayEvent::Repeat {
                id,
                copies: copies as u64,
                slopes: slopes.clone(),
            });
        }
        for k in 0..passes {
            if k > 0 {
                let (low, high, except) = skip(k)?;
                built.push(ReplayEvent::Skip {
                    source: trip.source,
                    low,
                    high,
                    except,
                    to: id,
                });
            }
            let extent_offset = value(
                laws[extent_guard].at.as_ref(),
                extent_source.at.offset,
                k,
            )?;
            built.push(ReplayEvent::Live {
                source: ReplaySource {
                    at: ReplayAddress {
                        base: mapped(extent_source.at.base, k),
                        offset: extent_offset,
                    },
                    ..extent_source
                },
                capacity,
                events: length,
                fields: following.clone(),
            });
            for (p, held) in laws.iter().enumerate() {
                built.push(match at(0, p) {
                    ReplayEvent::Row {
                        row,
                        words,
                        relocations,
                        indices,
                    } => {
                        let mut words = words.clone();
                        for (w, found) in &held.words {
                            words[*w] = value(Some(found), 0, k)? as u64;
                        }
                        let mut moved = Vec::with_capacity(relocations.len());
                        for (ordinal, (word, address)) in
                            relocations.iter().enumerate()
                        {
                            let found = held
                                .offsets
                                .iter()
                                .find(|(held, _)| *held == ordinal)
                                .map(|(_, found)| found);
                            moved.push((
                                *word,
                                ReplayAddress {
                                    base: mapped(address.base, k),
                                    offset: value(found, address.offset, k)?,
                                },
                            ));
                        }
                        let mut counted = Vec::with_capacity(indices.len());
                        for (ordinal, (word, index)) in
                            indices.iter().enumerate()
                        {
                            let found = held
                                .indices
                                .iter()
                                .find(|(held, _)| *held == ordinal)
                                .map(|(_, found)| found);
                            counted.push((
                                *word,
                                ReplayIndex {
                                    source: ReplaySource {
                                        at: ReplayAddress {
                                            base: mapped(
                                                index.source.at.base,
                                                k,
                                            ),
                                            offset: value(
                                                found,
                                                index.source.at.offset,
                                                k,
                                            )?,
                                        },
                                        ..index.source
                                    },
                                    scale: index.scale,
                                },
                            ));
                        }
                        ReplayEvent::Row {
                            row: *row,
                            words,
                            relocations: moved,
                            indices: counted,
                        }
                    }
                    ReplayEvent::Store {
                        at: address,
                        bytes,
                        pointer,
                    } => ReplayEvent::Store {
                        at: ReplayAddress {
                            base: mapped(address.base, k),
                            offset: value(held.at.as_ref(), address.offset, k)?,
                        },
                        bytes: bytes.clone(),
                        pointer: match pointer {
                            Some(pointer) => Some(ReplayAddress {
                                base: mapped(pointer.base, k),
                                offset: value(
                                    held.pointer.as_ref(),
                                    pointer.offset,
                                    k,
                                )?,
                            }),
                            None => None,
                        },
                    },
                    ReplayEvent::Allocate { fresh, zeroed } => {
                        ReplayEvent::Allocate {
                            fresh: match mapped(ReplayBase::Fresh(*fresh), k) {
                                ReplayBase::Fresh(fresh) => fresh,
                                _ => *fresh,
                            },
                            zeroed: *zeroed,
                        }
                    }
                    ReplayEvent::Guard {
                        source,
                        low,
                        high,
                        except,
                    } => {
                        let source = ReplaySource {
                            at: ReplayAddress {
                                base: mapped(source.at.base, k),
                                offset: value(
                                    held.at.as_ref(),
                                    source.at.offset,
                                    k,
                                )?,
                            },
                            ..*source
                        };
                        if p == extent_guard {
                            ReplayEvent::Guard {
                                source,
                                low: extent_low,
                                high: extent_high,
                                except: extent_except
                                    .iter()
                                    .copied()
                                    .filter(|value| {
                                        (extent_low..=extent_high)
                                            .contains(value)
                                    })
                                    .collect(),
                            }
                        } else {
                            ReplayEvent::Guard {
                                source,
                                low: *low,
                                high: *high,
                                except: except.clone(),
                            }
                        }
                    }
                    other => other.clone(),
                });
            }
        }
        match looped {
            Some((_, (low, high, except, step))) => {
                built.push(ReplayEvent::Again {
                    source: trip.source,
                    low,
                    high,
                    except,
                    step,
                    to: id,
                });
            }
            None => built.push(ReplayEvent::Land { id }),
        }
        // Allocations past the loop take their places after the copies'.
        let shift = (passes * width) as i64 - (end_fresh - first_fresh) as i64;
        let renumbered = |fresh: u32| -> Result<u32, String> {
            let held = fresh as usize;
            if held >= end_fresh {
                Ok((held as i64 + shift) as u32)
            } else if held >= first_fresh {
                Err(format!("allocation {held} of the loop outlives the loop"))
            } else {
                Ok(fresh)
            }
        };
        let rebase = |base: ReplayBase| -> Result<ReplayBase, String> {
            Ok(match base {
                ReplayBase::Fresh(fresh) => {
                    ReplayBase::Fresh(renumbered(fresh)?)
                }
                other => other,
            })
        };
        for event in &events[end_event..] {
            built.push(Self::rebased(event, &rebase)?);
        }
        let mut fresh = self.fresh[..first_fresh].to_vec();
        for _ in 0..passes {
            for j in 0..width {
                let template = self.fresh[fresh_starts[0] + j];
                let bytes = allocation(j, capacity).ok_or_else(|| {
                    format!("allocation {j} holds no bytes at the capacity")
                })?;
                fresh.push(FreshTrace {
                    bytes,
                    written: template.written.map(|_| (0, bytes)),
                    ..template
                });
            }
        }
        for held in &self.fresh[end_fresh..] {
            let mut held = *held;
            if let Some((container, offset)) = held.inside {
                held.inside = Some((renumbered(container)?, offset));
            }
            fresh.push(held);
        }
        Ok((built, fresh))
    }

    /// `event` with every base it names through `rebase`.
    fn rebased(
        event: &ReplayEvent,
        rebase: &dyn Fn(ReplayBase) -> Result<ReplayBase, String>,
    ) -> Result<ReplayEvent, String> {
        let address = |at: &ReplayAddress| -> Result<ReplayAddress, String> {
            Ok(ReplayAddress {
                base: rebase(at.base)?,
                offset: at.offset,
            })
        };
        let source = |held: &ReplaySource| -> Result<ReplaySource, String> {
            Ok(ReplaySource {
                at: address(&held.at)?,
                ..*held
            })
        };
        Ok(match event {
            ReplayEvent::Row {
                row,
                words,
                relocations,
                indices,
            } => ReplayEvent::Row {
                row: *row,
                words: words.clone(),
                relocations: relocations
                    .iter()
                    .map(|(word, at)| Ok((*word, address(at)?)))
                    .collect::<Result<_, String>>()?,
                indices: indices
                    .iter()
                    .map(|(word, index)| {
                        Ok((
                            *word,
                            ReplayIndex {
                                source: source(&index.source)?,
                                scale: index.scale,
                            },
                        ))
                    })
                    .collect::<Result<_, String>>()?,
            },
            ReplayEvent::Store { at, bytes, pointer } => ReplayEvent::Store {
                at: address(at)?,
                bytes: bytes.clone(),
                pointer: pointer.as_ref().map(address).transpose()?,
            },
            ReplayEvent::Allocate { fresh, zeroed } => ReplayEvent::Allocate {
                fresh: match rebase(ReplayBase::Fresh(*fresh))? {
                    ReplayBase::Fresh(fresh) => fresh,
                    _ => *fresh,
                },
                zeroed: *zeroed,
            },
            ReplayEvent::Guard {
                source: held,
                low,
                high,
                except,
            } => ReplayEvent::Guard {
                source: source(held)?,
                low: *low,
                high: *high,
                except: except.clone(),
            },
            ReplayEvent::Skip {
                source: held,
                low,
                high,
                except,
                to,
            } => ReplayEvent::Skip {
                source: source(held)?,
                low: *low,
                high: *high,
                except: except.clone(),
                to: *to,
            },
            ReplayEvent::Land { id } => ReplayEvent::Land { id: *id },
            ReplayEvent::Live {
                source: held,
                capacity,
                events,
                fields,
            } => ReplayEvent::Live {
                source: source(held)?,
                capacity: *capacity,
                events: *events,
                fields: fields.clone(),
            },
            ReplayEvent::Repeat { .. } => event.clone(),
            ReplayEvent::Again {
                source: held,
                low,
                high,
                except,
                step,
                to,
            } => ReplayEvent::Again {
                source: source(held)?,
                low: *low,
                high: *high,
                except: except.clone(),
                step: *step,
                to: *to,
            },
        })
    }

    /// The trace of the finished call: argument words classified, fields of
    /// argument structures added, words in canonical order.
    fn finish(mut self, _record: u32) -> CallTrace {
        if self.skip && self.broken.is_none() {
            self.expand_trips();
        }
        // A word whose fields the call reads as data alone is a buffer: the
        // stage reads its bytes, and its fields leave the bucket key.
        for &word in &self.data_parents {
            if let Some(usage) = self.usage.get_mut(word as usize) {
                usage.plain = true;
            }
        }
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Role {
            Buffer,
            Struct,
            Value,
            Unused,
        }
        // Before scalar fields are added below, every field path comes
        // from pointer_lane: the load already named an address.
        let pointer_fields = self
            .paths
            .iter()
            .enumerate()
            .filter_map(|(index, path)| {
                matches!(path, Path::Field { .. }).then_some(index)
            })
            .collect::<Vec<_>>();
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
        // Fields of a buffer are data; fields of a structure are words. A
        // buffer field the replay holds at its traced integer is a word as
        // well: the bucket key carries it.
        // A host integer of a buffer the replay holds at its traced value
        // keys the buckets as such a field does.
        let mut keyed = self
            .field_keys
            .iter()
            .filter_map(|&(parent, offset, bytes)| {
                let value = *self
                    .usage
                    .get(parent as usize)?
                    .fields
                    .get(&(offset, bytes))?;
                Some((parent, offset, bytes, value))
            })
            .collect::<Vec<_>>();
        for source in self.pinned.intersection(&self.host_sources) {
            if let ReplayBase::Word(parent) = source.at.base
                && let Some(&(_, held)) = self.traced.get(source)
            {
                let mask = if source.bytes >= 8 {
                    u64::MAX
                } else {
                    (1_u64 << (8 * u32::from(source.bytes))) - 1
                };
                keyed.push((
                    parent,
                    source.at.offset,
                    source.bytes,
                    held as u64 & mask,
                ));
            }
        }
        let mut held_fields = BTreeSet::new();
        for (parent, offset, bytes, value) in keyed {
            let parent_index = parent as usize;
            if roles.get(parent_index) != Some(&Role::Buffer) {
                continue;
            }
            let path = Path::Field {
                parent,
                offset,
                bytes,
            };
            let index = match self.by_path.get(&path) {
                Some(&held) => held as usize,
                None => {
                    self.by_path.insert(path, self.paths.len() as u32);
                    self.paths.push(path);
                    self.values.push(value);
                    self.usage.push(Usage::default());
                    roles.push(Role::Unused);
                    self.paths.len() - 1
                }
            };
            if roles[index] == Role::Unused {
                roles[index] = Role::Value;
            }
            self.loaded.insert(index as u32);
            held_fields.insert(index);
        }
        for index in 0..roles.len() {
            if let Path::Field { parent, .. } = self.paths[index]
                && roles[parent as usize] == Role::Buffer
                && roles[index] == Role::Value
                && !held_fields.contains(&index)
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
                ReplayEvent::Row {
                    relocations,
                    indices,
                    ..
                } => {
                    relocations
                        .iter()
                        .for_each(|(_, address)| reference(address));
                    indices
                        .iter()
                        .for_each(|(_, index)| reference(&index.source.at));
                }
                ReplayEvent::Store { at, pointer, .. } => {
                    reference(at);
                    if let Some(pointer) = pointer {
                        reference(pointer);
                    }
                }
                ReplayEvent::Allocate { .. }
                | ReplayEvent::Land { .. }
                | ReplayEvent::Repeat { .. } => {}
                ReplayEvent::Guard { source, .. }
                | ReplayEvent::Skip { source, .. }
                | ReplayEvent::Live { source, .. }
                | ReplayEvent::Again { source, .. } => reference(&source.at),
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
        let mut geometry = Mask::new();
        let mut address_values = Mask::new();
        for &word in &self.geometry_roots {
            if let Some(&word) = final_index.get(word as usize)
                && word != u32::MAX
            {
                geometry.insert(word);
            }
        }
        for index in pointer_fields {
            if roles[index] == Role::Value && final_index[index] != u32::MAX {
                address_values.insert(final_index[index]);
            }
        }
        for source in &self.geometry_sources {
            let ReplayBase::Word(source_parent) = source.at.base else {
                continue;
            };
            let source_end = source.at.offset + i64::from(source.bytes);
            // One integer load carries one or several adjacent fields. Keep
            // every final value field wholly contained in its geometry source.
            for (index, path) in self.paths.iter().enumerate() {
                if let Path::Field {
                    parent,
                    offset,
                    bytes,
                } = *path
                    && parent == source_parent
                    && offset >= source.at.offset
                    && offset + i64::from(bytes) <= source_end
                    && final_index[index] != u32::MAX
                {
                    geometry.insert(final_index[index]);
                }
            }
        }
        let mut buffers = BTreeMap::new();
        let mut runs = BTreeMap::new();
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
                            if let Some(held) = self.shadow.written_runs(
                                start,
                                (hi - lo) as u64,
                                WRITTEN_RUNS,
                            ) {
                                runs.insert(
                                    position,
                                    held.into_iter()
                                        .map(|(first, end)| {
                                            (lo + first as i64, lo + end as i64)
                                        })
                                        .collect::<Vec<_>>(),
                                );
                            }
                        }
                        buffers.insert(position, buffer);
                    }
                }
                Role::Struct => structs.insert(position),
                Role::Value => values.insert(position),
                Role::Unused => {}
            }
        }
        // Only final pointer cells in written argument memory survive the
        // call. Shadow tags follow copies and clear on overlapping writes,
        // so an earlier pointer overwritten by a value stays a value.
        let mut borrowed = Vec::new();
        let pointer = u64::from(self.tracer.pointer);
        for &index in &order {
            let Some((lo, hi)) = self.usage[index as usize]
                .buffer
                .and_then(|buffer| buffer.written)
            else {
                continue;
            };
            let base = self.values[index as usize];
            let start = base.wrapping_add_signed(lo);
            let end = base.wrapping_add_signed(hi);
            let tagged = self
                .shadow
                .tags
                .range(start..end)
                .map(|(&at, &lane)| (at, lane))
                .collect::<Vec<_>>();
            for (at, lane) in tagged {
                let Some(source) = Self::word_of(lane) else {
                    continue;
                };
                if at.saturating_add(pointer) > end
                    || final_index[source as usize] == u32::MAX
                {
                    continue;
                }
                let mut bytes = [0u8; 8];
                self.shadow.read(at, &mut bytes[..pointer as usize]);
                let address = u64::from_le_bytes(bytes);
                borrowed.push((
                    final_index[index as usize],
                    at.wrapping_sub(base) as i64,
                    final_index[source as usize],
                    address.wrapping_sub(self.values[source as usize]) as i64,
                ));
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
                let source =
                    |source: ReplaySource| -> Result<ReplaySource, String> {
                        Ok(ReplaySource {
                            at: place(source.at)?,
                            ..source
                        })
                    };
                std::mem::take(&mut self.replay)
                    .into_iter()
                    .map(|event| {
                        Ok(match event {
                            ReplayEvent::Row {
                                row,
                                words,
                                relocations,
                                indices,
                            } => ReplayEvent::Row {
                                row,
                                words,
                                relocations: relocations
                                    .into_iter()
                                    .map(|(word, address)| {
                                        Ok((word, place(address)?))
                                    })
                                    .collect::<Result<_, String>>()?,
                                indices: indices
                                    .into_iter()
                                    .map(|(word, index)| {
                                        Ok((
                                            word,
                                            ReplayIndex {
                                                source: source(index.source)?,
                                                ..index
                                            },
                                        ))
                                    })
                                    .collect::<Result<_, String>>()?,
                            },
                            ReplayEvent::Guard {
                                source: held,
                                low,
                                high,
                                ..
                            } if low > high => {
                                return Err(format!(
                                    "the traced path holds for no integer of {:?}",
                                    held.at
                                ));
                            }
                            ReplayEvent::Guard {
                                source: held,
                                low,
                                high,
                                except,
                            } => ReplayEvent::Guard {
                                source: source(held)?,
                                low,
                                high,
                                except: except
                                    .into_iter()
                                    .filter(|value| {
                                        *value >= low && *value <= high
                                    })
                                    .collect(),
                            },
                            ReplayEvent::Store { at, bytes, pointer } => {
                                ReplayEvent::Store {
                                    at: place(at)?,
                                    bytes,
                                    pointer: pointer.map(place).transpose()?,
                                }
                            }
                            ReplayEvent::Skip {
                                source: held,
                                low,
                                high,
                                except,
                                to,
                            } => ReplayEvent::Skip {
                                source: source(held)?,
                                low,
                                high,
                                except,
                                to,
                            },
                            ReplayEvent::Live {
                                source: held,
                                capacity,
                                events,
                                fields,
                            } => ReplayEvent::Live {
                                source: source(held)?,
                                capacity,
                                events,
                                fields,
                            },
                            ReplayEvent::Again {
                                source: held,
                                low,
                                high,
                                except,
                                step,
                                to,
                            } => ReplayEvent::Again {
                                source: source(held)?,
                                low,
                                high,
                                except,
                                step,
                                to,
                            },
                            kept @ (ReplayEvent::Allocate { .. }
                            | ReplayEvent::Land { .. }
                            | ReplayEvent::Repeat { .. }) => kept,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()
            }
        };
        ::wasm_direct_core::tracing::info!(
            "Polytime trace value words: {:?}",
            (0..paths.len() as u32)
                .filter(|&index| values.contains(index))
                .take(LOGGED_VALUE_WORDS)
                .map(|index| {
                    (
                        index,
                        paths[index as usize],
                        self.values.get(index as usize).copied(),
                    )
                })
                .collect::<Vec<_>>()
        );
        CallTrace {
            protocol: self.protocol,
            paths,
            loaded,
            values,
            geometry,
            address_values,
            structs,
            buffers,
            runs,
            fresh,
            borrowed,
            widths: self.widths,
            programs: self.programs,
            staging: self.staging,
            forms: self.forms,
            steps: self.steps,
            evaluated: self.evaluated,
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

#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) use crate::compiler::store::Origin;
pub(crate) use crate::consts::compiler::trace::MAX_WORDS;
#[cfg(all(feature = "linux", target_os = "linux"))]
use crate::consts::compiler::trace::{
    ALLOCATION_STATEMENTS, CLASS_REPLAY_FLOAT_LIMIT, CLASS_REPLAY_POINTS,
};
use crate::consts::compiler::trace::{
    ARRAY, DATA_ROUNDS, DEPTH, EXPLAIN_DEPTH, FRAME_CONSTANT_BYTES, FRESH,
    FRESH_BELOW_STACK, LIVE_LIMIT, LOGGED_VALUE_WORDS, NONE, ORIGIN_BYTES,
    PAGE, PARTED_MACS, RANGE_PARTS, STACK, STACK_TOP, STRUCTURE_STRIDE,
    TRACE_STATEMENTS, TRIP_COPIES, TRIP_LIMIT, WRITTEN_RUNS,
};

/// Operand bases one part of a parted row hands its thread.
struct PartBases([*mut u8; polyasm_format::operator::OPERANDS]);

// SAFETY: every part reads the bytes its row reads and writes only its own
// output rows; the parts end before the bases' copies leave.
unsafe impl Send for PartBases {}

/// [`wasm_direct_core::math::kernel::execute`] of the row `row`: a `Gemm` of
/// [`PARTED_MACS`] multiply-adds or more whose A and Y share their row axis
/// alone parts that axis over the host's threads, each part the row over its
/// own rows of A and Y.
///
/// # Safety
///
/// As [`wasm_direct_core::math::kernel::execute`].
unsafe fn parted(
    row: Opcode,
    descriptor: &polyasm_format::operator::Descriptor,
    words: &[u64],
    bases: &[*mut u8; polyasm_format::operator::OPERANDS],
) -> u64 {
    use polyasm_format::operator::{self, field};
    // SAFETY: forwarded from the caller.
    let whole =
        || unsafe { wasm_direct_core::math::kernel::execute(words, bases) };
    let (Some(a), Some(b), Some(y)) = (
        descriptor.operand(0),
        descriptor.operand(1),
        descriptor.operand(2),
    ) else {
        return whole();
    };
    let rank = y.rank;
    if row != Opcode::Gemm
        || rank < 2
        || a.rank != rank
        || a.scale.is_some()
        || a.zero.is_some()
        || a.extents[rank - 2] != y.extents[rank - 2]
        || (3..operator::OPERANDS).any(|slot| {
            descriptor.operand(slot).is_some_and(|held| {
                Some(slot as u8) != b.scale
                    && Some(slot as u8) != b.zero
                    && held.rank == rank
                    && held.extents[rank - 2] != 1
                    && held.strides[rank - 2] != 0
            })
        })
    {
        return whole();
    }
    let rows = y.extents[rank - 2];
    let macs = y.elements().saturating_mul(a.extents[rank - 1]);
    let threads = std::thread::available_parallelism()
        .map_or(1, |count| count.get() as u64)
        .min(rows);
    if macs < PARTED_MACS || threads < 2 {
        return whole();
    }
    let per = rows.div_ceil(threads);
    let parts = (0..rows)
        .step_by(per as usize)
        .map(|first| {
            let count = per.min(rows - first);
            let mut part = words.to_vec();
            let mut held = *bases;
            for (slot, view) in [(0usize, a), (2, y)] {
                part[1
                    + slot * operator::OPERAND_WORDS
                    + field::EXTENTS
                    + rank
                    - 2] = count;
                let (offset, _) = view
                    .encoding
                    .bytes(first as i64 * view.strides[rank - 2], 1);
                // SAFETY: the part's first row lies inside the operand.
                held[slot] = unsafe { held[slot].offset(offset as isize) };
            }
            (part, PartBases(held))
        })
        .collect::<Vec<_>>();
    std::thread::scope(|scope| {
        let running = parts
            .into_iter()
            .map(|(part, held)| {
                scope.spawn(move || {
                    let held = held;
                    // SAFETY: the part names rows of the caller's operands.
                    unsafe {
                        wasm_direct_core::math::kernel::execute(&part, &held.0)
                    }
                })
            })
            .collect::<Vec<_>>();
        running
            .into_iter()
            .map(|part| part.join().unwrap_or(u64::MAX))
            .find(|&status| status != 0)
            .unwrap_or(0)
    })
}

/// Guest bytes the guest read from one file through a host call, and where
/// in that file they start.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) struct FileRegion {
    pub(crate) guest: u64,
    pub(crate) bytes: u64,
    pub(crate) origin: Origin,
}

/// One tensor a safetensors header names: data byte range in the file and
/// element type.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) struct FileTensor {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) dtype: String,
}

/// Tensors of a safetensors file, by data start; `file` names the file at
/// offset zero.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn file_tensors(
    file: &Origin,
    store: &dyn crate::compiler::store::Store,
) -> Option<Vec<FileTensor>> {
    let length = store.read_origin(file, 8).ok()?;
    let length = u64::from_le_bytes(length.get(..8)?.try_into().ok()?);
    if length > 1 << 30 {
        return None;
    }
    let header = store.read_origin(&file.at(8), length).ok()?;
    let header: Value = polytime_core::json::parse(&header).ok()?;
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
#[cfg(all(feature = "linux", target_os = "linux"))]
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
pub(crate) struct FileBacking {
    /// Guest address range of the file tensor, or of the file region.
    pub(crate) guest: (u64, u64),
    pub(crate) dtype: Option<String>,
}

/// The file tensor or region holding `[address + lo, address + hi)`. A
/// range over back-to-back reads, each one whole file tensor of one element
/// type (a matrix the guest assembles from several checkpoint tensors), is
/// file-backed over those reads.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn file_backing(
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
#[cfg(all(feature = "linux", target_os = "linux"))]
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

// ---------------------------------------------------------------------------
// Stage plans

/// One observed bucket of a candidate callee: the words of a traced call and
/// the file backing of its address words.
#[derive(Clone, Debug)]
pub(crate) struct ObservedBucket {
    pub(crate) words: Vec<u64>,
    pub(crate) trace: CallTrace,
    pub(crate) files: BTreeMap<u32, FileBacking>,
}

/// How a call moves one port's bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PortKind {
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
pub(crate) struct PortPlan {
    pub(crate) kind: PortKind,
    /// Address words based on this port, with the byte offset of each word
    /// in the port.
    pub(crate) words: Vec<(u32, u64)>,
    /// Byte offset of the port start relative to the first word's value.
    pub(crate) start: i64,
    /// Bytes this bucket's calls move.
    pub(crate) bytes: u64,
    /// Bytes the port holds on the device: the callee's widest bucket.
    pub(crate) capacity: u64,
    pub(crate) dtype: String,
    /// Compared by the differential run of the bucket.
    pub(crate) observable: bool,
    /// Bytes the call writes, relative to the port start.
    pub(crate) written: Option<(u64, u64)>,
    /// Runs of bytes the call writes, relative to the port start, in order;
    /// empty when a word of the port holds more runs than a trace keeps.
    pub(crate) runs: Vec<(u64, u64)>,
    /// Element width the call writes this port at: the width of 2, 4 or 8
    /// bytes holding the most written bytes, else 1.
    pub(crate) element: u32,
}

/// One stage of one candidate callee: the bucket key, the ports and the
/// layout stage a lowering compiles.
#[derive(Clone, Debug)]
pub(crate) struct StagePlan {
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) callee: u32,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) protocol: Protocol,
    /// Where each argument word lives.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) paths: Vec<Path>,
    /// Values of the value words the stage compiles as immediates.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) key: Vec<u64>,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) word_count: usize,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) inputs: Vec<PortPlan>,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) outputs: Vec<PortPlan>,
    /// Allocations the caller receives, output ports after the guest's.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) fresh: Vec<FreshPort>,
    pub(crate) stage: Value,
    /// The value word the stage reads at run time, its served values and the
    /// laws of its ports; `None` for the stage of one exact bucket.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) runtime: Option<RuntimeWord>,
}

/// The value word one stage reads from its runtime port.
#[derive(Clone, Debug)]
pub(crate) struct RuntimeWord {
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) word: u32,
    /// Values the stage serves: `low..=high`.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) low: u64,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) high: u64,
    /// Laws of the input ports, then of the output ports, in plan order.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) laws: Vec<PortLaw>,
}

/// Bytes one call moves through a port and the range it writes, as laws of
/// the runtime word.
#[derive(Clone, Debug)]
pub(crate) struct PortLaw {
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) bytes: Bound,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) written: Option<(Bound, Bound)>,
}

/// One port bound as a law of the runtime word.
#[derive(Clone, Debug)]
pub(crate) struct Bound {
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) law: ExtentLaw,
    /// The bound follows the data the call reads, such as an index array: its
    /// law comes from the guest's own calls alone.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) data: bool,
}

/// An integer function of one value word `v`:
/// `(table[v mod period] + linear·v + square·v²) / denominator`, answered
/// where that quotient is exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExtentLaw {
    pub(crate) period: u64,
    pub(crate) table: Vec<i128>,
    pub(crate) linear: i128,
    pub(crate) square: i128,
    pub(crate) denominator: i128,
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
    pub(crate) fn at(&self, value: u64) -> Option<i64> {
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

    /// `(c, s)` where the law is `c + s·v` with integers `c` and `s`.
    pub(crate) fn affine(&self) -> Option<(i64, i64)> {
        let constant = *self.table.first()?;
        (self.period == 1
            && self.square == 0
            && constant % self.denominator == 0
            && self.linear % self.denominator == 0)
            .then_some(())?;
        Some((
            i64::try_from(constant / self.denominator).ok()?,
            i64::try_from(self.linear / self.denominator).ok()?,
        ))
    }

    /// `a·v² + b·v + t[v mod p]` over the denominator, for logs.
    pub(crate) fn describe(&self) -> String {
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
    pub(crate) fn fit(points: &[(u64, i64)]) -> Option<Self> {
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

impl ExtentLaw {
    /// The law as `{"p": period, "t": table, "a": linear, "s": square,
    /// "d": denominator}`.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn json(&self) -> Value {
        json!({"p": self.period, "t": self.table.iter().map(|value| value.to_string()).collect::<Vec<_>>(),
            "a": self.linear.to_string(), "s": self.square.to_string(), "d": self.denominator.to_string()})
    }

    /// The law [`Self::json`] wrote.
    pub(crate) fn read(value: &Value) -> Option<Self> {
        let wide = |name: &str| value.get(name)?.as_str()?.parse::<i128>().ok();
        let law = Self {
            period: value.get("p")?.as_u64()?,
            table: value
                .get("t")?
                .as_array()?
                .iter()
                .map(|entry| entry.as_str()?.parse::<i128>().ok())
                .collect::<Option<Vec<_>>>()?,
            linear: wide("a")?,
            square: wide("s")?,
            denominator: wide("d")?,
        };
        (law.period >= 1
            && law.table.len() as u64 == law.period
            && law.denominator != 0)
            .then_some(law)
    }
}

// ---------------------------------------------------------------------------
// Class replays

/// The fields of one class's replay that follow its runtime word, each a law
/// of the word fitted over the replays of the traced calls: descriptor
/// words, descriptor words holding a binary64 integer (a `Fill` row's
/// start), the offsets of relocated descriptor words, and allocation bytes.
/// Every other field of the replay holds one value over the class.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReplayLaws {
    /// (event, descriptor word, law).
    pub(crate) words: Vec<(usize, usize, ExtentLaw)>,
    /// (event, descriptor word, law of the binary64 integer it holds).
    pub(crate) floats: Vec<(usize, usize, ExtentLaw)>,
    /// (event, relocated descriptor word, law of its offset).
    pub(crate) offsets: Vec<(usize, u32, ExtentLaw)>,
    /// (allocation, law of its bytes).
    pub(crate) fresh: Vec<(usize, ExtentLaw)>,
    /// (event, bound: 0 a guard's low, 1 its high, law).
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) bounds: Vec<(usize, usize, ExtentLaw)>,
    /// (event, law of a `Live` event's capacity).
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) capacities: Vec<(usize, ExtentLaw)>,
    /// (event, bytes of the stored integer, law of a `Store` event's
    /// little-endian integer).
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) stores: Vec<(usize, usize, ExtentLaw)>,
}

impl ReplayLaws {
    /// The laws as `{"words": [[event, word, law]], "floats": .., "offsets":
    /// .., "fresh": [[allocation, law]]}`.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn json(&self) -> Value {
        let triples = |held: &[(usize, usize, ExtentLaw)]| {
            held.iter()
                .map(|(event, word, law)| json!([event, word, law.json()]))
                .collect::<Vec<_>>()
        };
        json!({
            "words": triples(&self.words),
            "floats": triples(&self.floats),
            "offsets": self.offsets.iter()
                .map(|(event, word, law)| json!([event, word, law.json()]))
                .collect::<Vec<_>>(),
            "fresh": self.fresh.iter()
                .map(|(allocation, law)| json!([allocation, law.json()]))
                .collect::<Vec<_>>(),
            "bounds": triples(&self.bounds),
            "capacities": self.capacities.iter()
                .map(|(event, law)| json!([event, law.json()]))
                .collect::<Vec<_>>(),
            "stores": triples(&self.stores),
        })
    }

    /// The laws [`Self::json`] wrote.
    pub(crate) fn read(value: &Value) -> Result<Self, String> {
        let entries = |name: &str| -> Result<Vec<Vec<Value>>, String> {
            value
                .get(name)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("replay laws {name}"))?
                .iter()
                .map(|entry| {
                    entry
                        .as_array()
                        .cloned()
                        .ok_or_else(|| format!("replay law of {name}"))
                })
                .collect()
        };
        let index = |entry: &[Value], at: usize| -> Result<usize, String> {
            entry
                .get(at)
                .and_then(Value::as_u64)
                .map(|value| value as usize)
                .ok_or_else(|| String::from("replay law place"))
        };
        let law = |entry: &[Value], at: usize| -> Result<ExtentLaw, String> {
            entry
                .get(at)
                .and_then(ExtentLaw::read)
                .ok_or_else(|| String::from("replay law"))
        };
        let triples =
            |name: &str| -> Result<Vec<(usize, usize, ExtentLaw)>, String> {
                entries(name)?
                    .iter()
                    .map(|entry| {
                        Ok((index(entry, 0)?, index(entry, 1)?, law(entry, 2)?))
                    })
                    .collect()
            };
        Ok(Self {
            words: triples("words")?,
            floats: triples("floats")?,
            offsets: triples("offsets")?
                .into_iter()
                .map(|(event, word, law)| (event, word as u32, law))
                .collect(),
            fresh: entries("fresh")?
                .iter()
                .map(|entry| Ok((index(entry, 0)?, law(entry, 1)?)))
                .collect::<Result<_, String>>()?,
            bounds: if value.get("bounds").is_some() {
                triples("bounds")?
            } else {
                Vec::new()
            },
            capacities: if value.get("capacities").is_some() {
                entries("capacities")?
                    .iter()
                    .map(|entry| Ok((index(entry, 0)?, law(entry, 1)?)))
                    .collect::<Result<_, String>>()?
            } else {
                Vec::new()
            },
            stores: if value.get("stores").is_some() {
                triples("stores")?
            } else {
                Vec::new()
            },
        })
    }
}

/// One field of the aligned replays: the value of every traced call, or the
/// law the values follow.
#[cfg(all(feature = "linux", target_os = "linux"))]
fn field_law(
    points: &[(u64, i64)],
    what: impl Fn() -> String,
) -> Result<Option<ExtentLaw>, String> {
    if points.windows(2).all(|pair| pair[0].1 == pair[1].1) {
        return Ok(None);
    }
    ExtentLaw::fit(points)
        .map(Some)
        .ok_or_else(|| format!("{} follows no law of the runtime word", what()))
}

/// The laws the replays of `buckets` follow over their values of `word`:
/// every bucket's replay holds the same events, the same constants and the
/// same allocations, and each field whose value differs between them
/// follows one law of the word. Answers the bucket at the widest value of
/// the word, whose replay is the template the laws apply to.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn replay_laws(
    word: u32,
    buckets: &[&ObservedBucket],
) -> Result<(usize, ReplayLaws), String> {
    let at = |bucket: &ObservedBucket| {
        bucket.words.get(word as usize).copied().unwrap_or(0)
    };
    let mut values =
        buckets.iter().map(|bucket| at(bucket)).collect::<Vec<_>>();
    values.sort_unstable();
    values.dedup();
    if values.len() < CLASS_REPLAY_POINTS {
        return Err(format!(
            "the replays of word {word} reach {} values, a law takes {CLASS_REPLAY_POINTS}",
            values.len()
        ));
    }
    // One replay per value of the word.
    let mut chosen = BTreeMap::<u64, usize>::new();
    for (index, bucket) in buckets.iter().enumerate() {
        if bucket.trace.replay.is_ok() {
            chosen.entry(at(bucket)).or_insert(index);
        }
    }
    let (_, &template) =
        chosen.iter().next_back().ok_or("no traced call replays")?;
    let base = buckets[template];
    let base_events = base.trace.replay.as_ref().map_err(Clone::clone)?;
    let replays = chosen
        .iter()
        .map(|(&value, &index)| {
            let bucket = buckets[index];
            bucket
                .trace
                .replay
                .as_ref()
                .map(|events| (value, bucket, events))
                .map_err(Clone::clone)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if replays.len() < CLASS_REPLAY_POINTS {
        return Err(format!(
            "{} values of word {word} replay, a law takes {CLASS_REPLAY_POINTS}",
            replays.len()
        ));
    }
    let mut laws = ReplayLaws::default();
    for (value, bucket, events) in &replays {
        if events.len() != base_events.len() {
            return Err(format!(
                "the call at {value} replays {} events, the call at {} {}",
                events.len(),
                at(base),
                base_events.len()
            ));
        }
        if bucket.trace.replay_constants != base.trace.replay_constants {
            return Err(format!("the call at {value} reads other frame bytes"));
        }
        if bucket.trace.borrowed != base.trace.borrowed {
            return Err(format!(
                "the call at {value} returns a different borrowed address layout"
            ));
        }
        if bucket.trace.fresh.len() != base.trace.fresh.len() {
            return Err(format!(
                "the call at {value} makes {} allocations, the call at {} {}",
                bucket.trace.fresh.len(),
                at(base),
                base.trace.fresh.len()
            ));
        }
    }
    for (event, held) in base_events.iter().enumerate() {
        match held {
            ReplayEvent::Row {
                row,
                words,
                relocations,
                indices,
            } => {
                for (value, _, events) in &replays {
                    let ReplayEvent::Row {
                        row: other,
                        words: other_words,
                        relocations: other_relocations,
                        indices: other_indices,
                    } = &events[event]
                    else {
                        return Err(format!(
                            "event {event} of the call at {value} is no row"
                        ));
                    };
                    if other != row
                        || other_words.len() != words.len()
                        || other_indices != indices
                        || other_relocations.len() != relocations.len()
                        || other_relocations.iter().zip(relocations).any(
                            |((word, address), (held, base))| {
                                word != held || address.base != base.base
                            },
                        )
                    {
                        return Err(format!(
                            "row {event} of the call at {value} differs in \
                             kind, operands or bases"
                        ));
                    }
                }
                // An address word takes its place and offset from its
                // relocation, whose offset follows a law of its own below:
                // its raw value is the address of the traced call alone.
                for index in (0..words.len()).filter(|&index| {
                    relocations.iter().all(|&(held, _)| held as usize != index)
                }) {
                    let points = replays
                        .iter()
                        .map(|(value, _, events)| match &events[event] {
                            ReplayEvent::Row { words, .. } => {
                                (*value, words[index])
                            }
                            _ => (*value, 0),
                        })
                        .collect::<Vec<_>>();
                    if points.windows(2).all(|pair| pair[0].1 == pair[1].1) {
                        continue;
                    }
                    let what =
                        || format!("word {index} of row {event} ({row:?})");
                    // A binary64 integer value (a `Fill` start) follows the
                    // word as its integer; every other word as its bits.
                    let integers = points
                        .iter()
                        .map(|&(value, word)| {
                            let float = f64::from_bits(word);
                            (float.is_normal()
                                && float.fract() == 0.0
                                && float.abs() < CLASS_REPLAY_FLOAT_LIMIT)
                                .then_some((value, float as i64))
                        })
                        .collect::<Option<Vec<_>>>();
                    if let Some(integers) = integers {
                        let law =
                            field_law(&integers, what)?.ok_or_else(|| {
                                format!(
                                    "{} holds one value in other bits",
                                    what()
                                )
                            })?;
                        laws.floats.push((event, index, law));
                        continue;
                    }
                    let signed = points
                        .iter()
                        .map(|&(value, word)| (value, word as i64))
                        .collect::<Vec<_>>();
                    if let Some(law) = field_law(&signed, what)? {
                        laws.words.push((event, index, law));
                    }
                }
                for (ordinal, (held, _)) in relocations.iter().enumerate() {
                    let points = replays
                        .iter()
                        .map(|(value, _, events)| match &events[event] {
                            ReplayEvent::Row { relocations, .. } => {
                                (*value, relocations[ordinal].1.offset)
                            }
                            _ => (*value, 0),
                        })
                        .collect::<Vec<_>>();
                    if let Some(law) = field_law(&points, || {
                        format!("the offset of word {held} of row {event}")
                    })? {
                        laws.offsets.push((event, *held, law));
                    }
                }
            }
            // A guard's bounds and a live iteration's capacity follow the
            // word through laws of their own.
            ReplayEvent::Guard { source, except, .. } => {
                for (value, _, events) in &replays {
                    if !matches!(&events[event], ReplayEvent::Guard {
                            source: other, except: other_except, .. }
                        if other == source && other_except == except)
                    {
                        return Err(format!(
                            "guard {event} of the call at {value} differs from \
                             the call at {}",
                            at(base)
                        ));
                    }
                }
                for which in 0..2_usize {
                    let points = replays
                        .iter()
                        .map(|(value, _, events)| match &events[event] {
                            ReplayEvent::Guard { low, high, .. } => {
                                (*value, if which == 0 { *low } else { *high })
                            }
                            _ => (*value, 0),
                        })
                        .collect::<Vec<_>>();
                    if let Some(law) = field_law(&points, || {
                        format!("bound {which} of guard {event}")
                    })? {
                        laws.bounds.push((event, which, law));
                    }
                }
            }
            ReplayEvent::Live {
                source,
                events: length,
                fields,
                ..
            } => {
                for (value, _, events) in &replays {
                    if !matches!(&events[event], ReplayEvent::Live {
                            source: other, events: other_length,
                            fields: other_fields, .. }
                        if other == source && other_length == length
                            && other_fields == fields)
                    {
                        return Err(format!(
                            "live iteration {event} of the call at {value} \
                             differs from the call at {}",
                            at(base)
                        ));
                    }
                }
                let points = replays
                    .iter()
                    .map(|(value, _, events)| match &events[event] {
                        ReplayEvent::Live { capacity, .. } => {
                            (*value, *capacity as i64)
                        }
                        _ => (*value, 0),
                    })
                    .collect::<Vec<_>>();
                if let Some(law) = field_law(&points, || {
                    format!("the capacity of live iteration {event}")
                })? {
                    laws.capacities.push((event, law));
                }
            }
            // A store of one integer the call's code computes from the word,
            // such as a shape field of a descriptor it builds, follows the
            // word through a law of its own.
            ReplayEvent::Store {
                at: place,
                bytes,
                pointer,
            } if matches!(bytes.len(), 4 | 8) => {
                let width = bytes.len();
                let integer = |stored: &[u8]| match stored.try_into() {
                    Ok(four) => i64::from(i32::from_le_bytes(four)),
                    Err(_) => {
                        let mut held = [0_u8; 8];
                        held.copy_from_slice(stored);
                        i64::from_le_bytes(held)
                    }
                };
                let mut points = Vec::with_capacity(replays.len());
                for (value, _, events) in &replays {
                    let ReplayEvent::Store {
                        at: other,
                        bytes: other_bytes,
                        pointer: other_pointer,
                    } = &events[event]
                    else {
                        return Err(format!(
                            "event {event} of the call at {value} is no store"
                        ));
                    };
                    if other != place
                        || other_pointer != pointer
                        || other_bytes.len() != width
                    {
                        return Err(format!(
                            "store {event} of the call at {value} differs in \
                             place or width from the call at {}",
                            at(base)
                        ));
                    }
                    points.push((*value, integer(other_bytes)));
                }
                // A pointer store writes its relocated address at run time,
                // whatever integer the traced call stored there.
                if pointer.is_none()
                    && let Some(law) = field_law(&points, || {
                        format!(
                            "the integer of store {event} at {place:?} (calls \
                             at {:?})",
                            points.iter().take(4).collect::<Vec<_>>()
                        )
                    })?
                {
                    laws.stores.push((event, width, law));
                }
            }
            other => {
                if let Some((value, _, events)) = replays
                    .iter()
                    .find(|(_, _, events)| &events[event] != other)
                {
                    let shown = |event: &ReplayEvent| {
                        format!("{event:?}")
                            .chars()
                            .take(240)
                            .collect::<String>()
                    };
                    return Err(format!(
                        "event {event} of the call at {value} differs from the \
                         call at {}: {} against {}",
                        at(base),
                        shown(&events[event]),
                        shown(other)
                    ));
                }
            }
        }
    }
    for allocation in 0..base.trace.fresh.len() {
        let points = replays
            .iter()
            .map(|(value, bucket, _)| {
                (*value, bucket.trace.fresh[allocation].bytes as i64)
            })
            .collect::<Vec<_>>();
        if let Some(law) = field_law(&points, || {
            format!("the bytes of allocation {allocation}")
        })? {
            laws.fresh.push((allocation, law));
        }
    }
    Ok((template, laws))
}

/// The events of a class's template replay with every field `laws` names
/// at `value` of the runtime word.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn replay_at(
    events: &[ReplayEvent],
    laws: &ReplayLaws,
    value: u64,
) -> Result<Vec<ReplayEvent>, String> {
    let mut events = events.to_vec();
    let at = |law: &ExtentLaw, what: &str| {
        law.at(value).ok_or_else(|| {
            format!("{what} holds no integer at {value}: {}", law.describe())
        })
    };
    for (event, index, law) in &laws.words {
        if let Some(ReplayEvent::Row { words, .. }) = events.get_mut(*event)
            && let Some(word) = words.get_mut(*index)
        {
            *word = at(law, "a descriptor word")? as u64;
        }
    }
    for (event, index, law) in &laws.floats {
        if let Some(ReplayEvent::Row { words, .. }) = events.get_mut(*event)
            && let Some(word) = words.get_mut(*index)
        {
            *word = (at(law, "a descriptor value")? as f64).to_bits();
        }
    }
    for (event, held, law) in &laws.offsets {
        if let Some(ReplayEvent::Row { relocations, .. }) =
            events.get_mut(*event)
            && let Some((_, address)) =
                relocations.iter_mut().find(|(word, _)| word == held)
        {
            address.offset = at(law, "an operand offset")?;
        }
    }
    for (event, which, law) in &laws.bounds {
        if let Some(ReplayEvent::Guard {
            low, high, except, ..
        }) = events.get_mut(*event)
        {
            let bound = at(law, "a guard bound")?;
            if *which == 0 {
                *low = bound;
            } else {
                *high = bound;
            }
            let (first, last) = (*low, *high);
            except.retain(|value| (first..=last).contains(value));
        }
    }
    for (event, law) in &laws.capacities {
        if let Some(ReplayEvent::Live { capacity, .. }) = events.get_mut(*event)
        {
            *capacity = u64::try_from(at(law, "a live capacity")?)
                .map_err(|_| String::from("a negative live capacity"))?;
        }
    }
    for (event, width, law) in &laws.stores {
        if let Some(ReplayEvent::Store { bytes, .. }) = events.get_mut(*event)
            && bytes.len() == *width
        {
            let stored = at(law, "a stored integer")?.to_le_bytes();
            bytes.copy_from_slice(&stored[..*width]);
        }
    }
    Ok(events)
}

/// Capacity classes of a runtime word on a ratio-4 ladder: `[1, 1]`,
/// `[2, 4]`, `[5, 16]` … up to the first rung at or above 64 times the
/// widest value the guest passed.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn capacity_classes(widest: u64) -> Vec<(u64, u64)> {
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
    pub(crate) fn derive(
        callee: u32,
        buckets: &[ObservedBucket],
    ) -> Result<Vec<Self>, String> {
        Self::derive_held(callee, buckets, &BTreeMap::new())
    }

    /// Stages as [`Self::derive`], with each port whose guest start appears
    /// in `held` holding at least that many bytes: device state that several
    /// callees read and write keeps one layout across them.
    pub(crate) fn derive_held(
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
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn derive_classes(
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
        // The class replay: the laws the traced replays follow over the
        // word, applied to the template replay at each class's capacity.
        let replayed = real
            .iter()
            .chain(synthetic)
            .filter(|bucket| {
                bucket.trace.replay.is_ok() && same_path(base, bucket, word)
            })
            .collect::<Vec<_>>();
        let followed = replay_laws(word, &replayed)
            .map(|(template, laws)| (replayed[template], laws));
        // A varying tensor dimension changes which file tensor a call reads;
        // the file-backed bytes stay within the largest observed backing. The
        // replay bound below narrows a capacity class against these real
        // spans before allocating its replica.
        let file_capacities = inputs
            .iter()
            .chain(&outputs)
            .map(|port| {
                if port.kind != PortKind::Constant {
                    return None;
                }
                let lead = port.words.first()?.0;
                real.iter()
                    .filter_map(|bucket| {
                        let file = bucket.files.get(&lead)?;
                        let start = bucket
                            .words
                            .get(lead as usize)?
                            .checked_add_signed(port.start)?;
                        if start < file.guest.0 {
                            return None;
                        }
                        file.guest.1.checked_sub(start)
                    })
                    .max()
            })
            .collect::<Vec<_>>();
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
                if let Some(bytes) = file_capacities[index] {
                    widest = widest.min(bytes / unit * unit);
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
            // A class replay serves the values whose capacity call keeps
            // every operand inside its port: the memory bound of the word.
            let bound = match &followed {
                Ok((template, laws)) => {
                    let ports = class_inputs
                        .iter()
                        .chain(&class_outputs)
                        .collect::<Vec<_>>();
                    class_bound(template, laws, (low, high), &ports)
                }
                Err(_) => Some(high),
            };
            // A class whose call at `low` already reaches past a port of the
            // capture stays off the deployment: its calls run the CPU body,
            // and the classes the capture holds serve.
            let Some(high) = bound else {
                continue;
            };
            let mut stage_widths = constant.clone();
            for (_, observed) in class_widths.range(low..=high) {
                stage_widths.extend(observed.iter().copied());
            }
            let bucket = json!({"words": value_words(&base.words, &fixed), "runtime": {"word": word,
                "low": low, "high": high}});
            // Allocations of the class take their laws at its high value, or
            // its high value over the traced value as the bound of their
            // bytes where no law holds.
            let capacity = match &followed {
                Ok((template, laws)) => {
                    let mut trace = template.trace.clone();
                    for (allocation, law) in &laws.fresh {
                        if let Some(held) = trace.fresh.get_mut(*allocation) {
                            held.bytes = law
                                .at(high)
                                .and_then(|bytes| u64::try_from(bytes).ok())
                                .unwrap_or(held.bytes);
                        }
                    }
                    Some(fresh_layout(&trace, 1))
                }
                Err(_) => None,
            };
            let fresh = capacity.unwrap_or_else(|| {
                fresh_layout(&base.trace, high.div_ceil(at(base).max(1)))
            });
            let mut stage = stage_json(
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
            class_replay(
                &mut stage,
                &followed,
                word,
                (low, high),
                class_inputs.len(),
            );
            plans.push(Self {
                callee,
                protocol: base.trace.protocol,
                paths: base.trace.paths.clone(),
                key: key.clone(),
                word_count: base.trace.word_count(),
                runtime: Some(RuntimeWord {
                    word,
                    low,
                    high,
                    laws: laws.clone(),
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
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn mutable_extents<'a>(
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
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn extents(&self, words: &[u64]) -> Option<Vec<PortExtent>> {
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
            // The runs of every written word, merged in port order.
            let mut runs = Vec::new();
            for (buffer, &word) in traced.iter().zip(&words) {
                if buffer.written.is_none() {
                    continue;
                }
                let shift = bucket.words[word as usize] as i64 - start;
                match trace.runs.get(&word) {
                    Some(held) => runs.extend(held.iter().map(|&(lo, hi)| {
                        ((lo + shift) as u64, (hi + shift) as u64)
                    })),
                    None => {
                        runs.clear();
                        break;
                    }
                }
            }
            runs.sort_unstable();
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
            for (lo, hi) in runs {
                match merged.last_mut() {
                    Some(run) if lo <= run.1 => run.1 = run.1.max(hi),
                    _ => merged.push((lo, hi)),
                }
            }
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
                runs: if written_range.is_some() {
                    merged
                } else {
                    Vec::new()
                },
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
}

/// Attaches the class replay to the stage of class `(low, high)` of `word`:
/// the template replay at the class's capacity as the stage's replay, the
/// laws with the class bounds, and an argument word after the call's own
/// holding the address of the runtime port (input `port`), through which the
/// stage reads the word. Where no law holds, the stage carries the reason.
#[cfg(all(feature = "linux", target_os = "linux"))]
fn class_replay(
    stage: &mut Value,
    laws: &Result<(&ObservedBucket, ReplayLaws), String>,
    word: u32,
    (low, high): (u64, u64),
    port: usize,
) {
    let (template, laws) = match laws {
        Ok(held) => held,
        Err(reason) => {
            stage["replay_reason"] = json!(format!("class replay: {reason}"));
            return;
        }
    };
    let events = match template
        .trace
        .replay
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|events| replay_at(events, laws, high))
    {
        Ok(events) => events,
        Err(reason) => {
            stage["replay_reason"] = json!(format!("class replay: {reason}"));
            return;
        }
    };
    stage["replay"] =
        Value::Array(events.iter().map(ReplayEvent::json).collect());
    stage["replay_constants"] = Value::Array(
        template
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
    if let Some(fresh) = stage.get_mut("fresh").and_then(Value::as_array_mut) {
        for (allocation, law) in &laws.fresh {
            if let (Some(held), Some(bytes)) =
                (fresh.get_mut(*allocation), law.at(high))
            {
                held["bytes"] = json!(bytes);
            }
        }
    }
    let Some(arguments) =
        stage.get_mut("arguments").and_then(Value::as_array_mut)
    else {
        return;
    };
    arguments.push(json!({"input": port, "offset": 0}));
    let reader = arguments.len() - 1;
    stage["replay_class"] = json!({"word": word, "reader": reader,
        "low": low, "high": high, "laws": laws.json()});
}

/// Whether every operand of `events` an argument word addresses lies
/// inside the port that word belongs to.
#[cfg(all(feature = "linux", target_os = "linux"))]
fn within_ports(events: &[ReplayEvent], ports: &[&PortPlan]) -> bool {
    use polyasm_format::operator::{OPERAND_WORDS, Operand};
    for event in events {
        let ReplayEvent::Row {
            words, relocations, ..
        } = event
        else {
            continue;
        };
        for (index, address) in relocations {
            let ReplayBase::Word(word) = address.base else {
                continue;
            };
            let Some((port, at)) = ports.iter().find_map(|port| {
                port.words
                    .iter()
                    .find(|(held, _)| *held == word)
                    .map(|(_, offset)| (port, *offset))
            }) else {
                continue;
            };
            let start = *index as usize;
            let Some(operand) = words
                .get(start..start + OPERAND_WORDS)
                .and_then(Operand::read)
            else {
                continue;
            };
            let Some((low, high)) = operand.span() else {
                continue;
            };
            let (offset, bytes) =
                operand.encoding.bytes(low, (high - low + 1) as u64);
            let first = at as i64 + address.offset + offset;
            if first < 0 || first + bytes as i64 > port.capacity as i64 {
                return false;
            }
        }
    }
    true
}

/// The widest value of `low..=high` whose capacity call keeps every
/// operand inside its port, where the laws grow with the word; `None` where
/// the call at `low` reaches past a port.
#[cfg(all(feature = "linux", target_os = "linux"))]
fn class_bound(
    template: &ObservedBucket,
    laws: &ReplayLaws,
    (low, high): (u64, u64),
    ports: &[&PortPlan],
) -> Option<u64> {
    let events = template.trace.replay.as_ref().ok()?;
    let fits = |value: u64| {
        replay_at(events, laws, value)
            .is_ok_and(|events| within_ports(&events, ports))
    };
    if fits(high) {
        return Some(high);
    }
    if !fits(low) {
        return None;
    }
    let (mut inside, mut outside) = (low, high);
    while outside - inside > 1 {
        let middle = inside + (outside - inside) / 2;
        if fits(middle) {
            inside = middle;
        } else {
            outside = middle;
        }
    }
    Some(inside)
}

/// Value words of one call by index, for a stage's bucket record.
fn value_words(words: &[u64], values: &Mask) -> polytime_core::json::Map<String, Value> {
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
    // Words the call leaves unread, and the addresses of argument
    // structures, stay zero: the device body reads its own copies.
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
        "borrowed": trace.borrowed,
        "allocations": allocations,
        "arena_bytes": arena,
        "scratch_bytes": 0,
        "inner_widths": widths.iter().copied().collect::<Vec<_>>(),
        "operator_programs": trace.programs.iter().collect::<Vec<_>>(),
        "operator_staging": trace.staging,
        "operator_forms": trace.forms.iter().collect::<Vec<_>>(),
        "steps": trace.steps,
        "source_conditions": [],
    })
}

/// Bytes a call reads or writes relative to its address word. Keep a
/// file-backed subview at that address: widening it to its containing
/// tensor pins the observed subview offset, so another expert shifts a
/// full tensor-sized port and consumes a new resident allocation. A word
/// whose bytes a replayed row reaches through a run-time index keeps its
/// value on every call and the index moves the access: its port spans the
/// whole file tensor under the traced bytes.
fn extent(
    bucket: &ObservedBucket,
    word: u32,
    buffer: &BufferTrace,
) -> (i64, i64) {
    let indexed = bucket.trace.replay.as_ref().is_ok_and(|events| {
        events.iter().any(|event| match event {
            ReplayEvent::Row {
                relocations,
                indices,
                ..
            } => indices.iter().any(|(slot, _)| {
                relocations.iter().any(|(held, address)| {
                    held == slot && address.base == ReplayBase::Word(word)
                })
            }),
            _ => false,
        })
    });
    match bucket.files.get(&word).filter(|_| indexed) {
        Some(file) => {
            let address = bucket.words[word as usize] as i64;
            (
                buffer.lo.min(file.guest.0 as i64 - address),
                buffer.hi.max(file.guest.1 as i64 - address),
            )
        }
        None => (buffer.lo, buffer.hi),
    }
}

/// Where the gateway's stages run: `pes` PEs per stage (the lease's PE
/// group), and a tag unique to this compile.
pub(crate) fn gateway_placement(
    pes: u32,
) -> crate::compiler::compile::StagePlacement {
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    crate::compiler::compile::StagePlacement {
        pes,
        tag: format!("{:032x}", clock ^ (u128::from(std::process::id()) << 96)),
    }
}
