//! Source call graph of the device candidates of one PolyASM image: the call
//! sites into each candidate root and the closure each root reaches.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::{
    executable::Opcode,
    ir::{Architecture, Program as _, Site},
};
use polytime::RuntimeImage;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarkedCallsite {
    pub caller_record: u32,
    pub call_pc: u32,
    pub callee_record: u32,
    /// The marked callable is reached through this exact direct call.
    pub carries_hint: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarkedRoot {
    pub root_record: u32,
    /// Every statically reached function belongs to one whole marked call.
    pub reachable_records: Vec<u32>,
}

/// A source instruction requiring an execution service outside this device
/// closure. Its exact record and PC accompany the runtime's deferred result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureIssue {
    pub record: u32,
    pub pc: u32,
    pub opcode: Opcode,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootAdmission {
    pub root_record: u32,
    pub issues: Vec<ClosureIssue>,
    /// Source failure exits retained alongside lowerer shape/argument
    /// bindings.
    pub guarded_exits: Vec<ClosureIssue>,
}

/// A trusted deployment library supplies the ordinary callable that one
/// licensed object implements. Record pairs preserve direct-call identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceContract {
    pub record_pairs: Vec<(u32, u32)>,
    pub instruction_count: u64,
}

/// Compare executable closure structure with an explicit ordinary library.
/// Requests select entry points; typed bodies decide binding.
/// The complete constant arena is retained as a conservative data condition.
pub(crate) fn bind_source_contract(
    image: &RuntimeImage,
    root: u32,
    library: &RuntimeImage,
    library_root: u32,
) -> Result<SourceContract, String> {
    if image.data() != library.data()
        || image.read_only() != library.read_only()
    {
        return Err(String::from(
            "source library requires matching constant arena and access ranges",
        ));
    }
    let current = image.program();
    let reference = library.program();
    let mut forward = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    let mut pending = vec![(root, library_root)];
    let mut instruction_count = 0_u64;
    while let Some((record, library_record)) = pending.pop() {
        if let Some(&paired) = forward.get(&record) {
            if paired != library_record {
                return Err(format!(
                    "source record {record} requires one library callee identity"
                ));
            }
            continue;
        }
        if reverse.insert(library_record, record).is_some() {
            return Err(format!(
                "source library record {library_record} requires one source callee identity"
            ));
        }
        forward.insert(record, library_record);
        let function = current
            .function_by_record(record)
            .ok_or_else(|| format!("source contract record {record}"))?;
        let expected = reference
            .function_by_record(library_record)
            .ok_or_else(|| format!("source library record {library_record}"))?;
        if function.params != expected.params
            || function.returns != expected.returns
            || function.count != expected.count
        {
            return Err(format!(
                "source record {record} requires library ABI and instruction extent from {library_record}"
            ));
        }
        instruction_count += u64::from(function.count);
        for index in 0..function.count {
            let step = current
                .at(function.first + index)
                .ok_or("source contract instruction")?;
            let other = reference
                .at(expected.first + index)
                .ok_or("source library instruction")?;
            let mut matches = step.opcode == other.opcode
                && step.regs == other.regs
                && step.aux == other.aux
                && step.step == other.step
                && step.mask == other.mask
                && step.address == other.address
                && step.address_target_index == other.address_target_index
                && step.address_target_offset == other.address_target_offset
                && step.arms == other.arms;
            if direct_call(step.opcode) && direct_call(other.opcode) {
                let callee = current
                    .callee(Site { record, index })
                    .ok_or("source contract callee")?;
                let library_callee = reference
                    .callee(Site {
                        record: library_record,
                        index,
                    })
                    .ok_or("source library callee")?;
                pending.push((callee, library_callee));
            } else if let (Some(target), Some(other_target)) =
                (step.target_index, other.target_index)
            {
                matches &= target.checked_sub(function.first)
                    == other_target.checked_sub(expected.first);
            } else {
                matches &= step.target_index.is_none()
                    && other.target_index.is_none()
                    && step.immediate == other.immediate;
            }
            if !matches {
                return Err(format!(
                    "source contract differs at record {record} PC {} / library {library_record} instruction {index}",
                    step.pc
                ));
            }
        }
    }
    Ok(SourceContract {
        record_pairs: forward.into_iter().collect(),
        instruction_count,
    })
}

#[derive(Clone, Debug)]
pub struct SourcePlan {
    marked_calls: Vec<MarkedCallsite>,
    roots: Vec<MarkedRoot>,
}

fn direct_call(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | polyasm_format::operator_rows!()
    )
}

fn direct_edges(
    image: &RuntimeImage,
    record: u32,
    architecture: Architecture,
) -> Result<Vec<MarkedCallsite>, String> {
    let program = image.program();
    let function = program
        .function_by_record(record)
        .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
    let mut edges = Vec::new();
    for index in 0..function.count {
        let step = function
            .first
            .checked_add(index)
            .and_then(|at| program.at(at))
            .ok_or_else(|| {
                format!("PolyASM record {record} instruction {index} is absent")
            })?;
        let hinted = step.requested.architecture() == Some(architecture);
        if !direct_call(step.opcode) {
            continue;
        }
        let callee_record =
            program.callee(Site { record, index }).ok_or_else(|| {
                format!("PolyASM call {record}:{} has no callee", step.pc)
            })?;
        edges.push(MarkedCallsite {
            caller_record: record,
            call_pc: step.pc,
            callee_record,
            carries_hint: hinted,
        });
    }
    Ok(edges)
}

/// The records an indirect call can enter: every record whose entry a
/// relocation resolved into code or data ([`RuntimeImage::addressed`]).
pub fn addressed_records(
    image: &RuntimeImage,
) -> Result<BTreeSet<u32>, String> {
    let program = image.program();
    let addressed = image.addressed().iter().copied().collect::<BTreeSet<_>>();
    let mut found = BTreeSet::new();
    for record in program.records() {
        let function = program
            .function_by_record(record)
            .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
        if function.count == 0 {
            continue;
        }
        let entry = program.at(function.first).ok_or_else(|| {
            format!("PolyASM record {record} entry is absent")
        })?;
        if addressed.contains(&entry.pc) {
            found.insert(record);
        }
    }
    Ok(found)
}

/// Whether one of `records` carries an operator row.
pub fn computes_rows(image: &RuntimeImage, records: &[u32]) -> bool {
    let program = image.program();
    records.iter().any(|&record| {
        (0..polyasm_format::ir::Program::length(program, record)).any(|index| {
            polyasm_format::ir::Program::at(program, Site { record, index })
                .is_some_and(|opcode| {
                    polyasm_format::operator::call(&opcode).is_some()
                })
        })
    })
}

/// Every indirect call site of the image: (caller record, call PC).
fn indirect_sites(image: &RuntimeImage) -> Result<Vec<(u32, u32)>, String> {
    let program = image.program();
    let mut sites = Vec::new();
    for record in program.records() {
        let function = program
            .function_by_record(record)
            .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
        for index in 0..function.count {
            let step = function
                .first
                .checked_add(index)
                .and_then(|at| program.at(at))
                .ok_or_else(|| {
                    format!(
                        "PolyASM record {record} instruction {index} is absent"
                    )
                })?;
            if step.opcode == Opcode::CallIndirect {
                sites.push((record, step.pc));
            }
        }
    }
    Ok(sites)
}

/// Whether `record` is an allocator entry point of the language ABI: a
/// closure walk stops there, since a fresh buffer of the call is an origin of
/// its own.
fn allocator(image: &RuntimeImage, record: u32) -> bool {
    image
        .record_name(record)
        .and_then(crate::lift::calls::allocator)
        .is_some()
}

/// The allocator entry points the records of a closure call directly: the
/// closure walk stops at them, and a device stage replaces each.
pub fn allocator_callees(
    image: &RuntimeImage,
    records: &[u32],
) -> Result<BTreeSet<u32>, String> {
    let mut found = BTreeSet::new();
    for &record in records {
        for edge in direct_edges(image, record, Architecture::Npu)? {
            if allocator(image, edge.callee_record) {
                found.insert(edge.callee_record);
            }
        }
    }
    Ok(found)
}

fn visit_closure(
    image: &RuntimeImage,
    record: u32,
    architecture: Architecture,
    visited: &mut BTreeSet<u32>,
    calls: &mut BTreeMap<(u32, u32, u32), MarkedCallsite>,
) -> Result<(), String> {
    if !visited.insert(record) {
        return Ok(());
    }
    for call in direct_edges(image, record, architecture)? {
        if allocator(image, call.callee_record) {
            continue;
        }
        calls.insert(
            (call.caller_record, call.call_pc, call.callee_record),
            call,
        );
        visit_closure(image, call.callee_record, architecture, visited, calls)?;
    }
    Ok(())
}

impl SourcePlan {
    pub fn marked_calls(&self) -> &[MarkedCallsite] {
        &self.marked_calls
    }

    pub fn roots(&self) -> &[MarkedRoot] {
        &self.roots
    }

    /// Discover NPU-marked functions and exact direct-call closures from
    /// request bits and executable call edges.
    pub fn discover(image: &RuntimeImage) -> Result<Self, String> {
        Self::discover_for(image, Architecture::Npu)
    }

    /// Discover the call sites whose hint names `architecture`. The hint is
    /// the only input that selects a target; `arch::Gpu` selects GPU roots.
    pub fn discover_for(
        image: &RuntimeImage,
        architecture: Architecture,
    ) -> Result<Self, String> {
        let program = image.program();
        let mut roots = BTreeSet::new();
        let mut hints = BTreeMap::<(u32, u32, u32), MarkedCallsite>::new();
        for record in program.records() {
            program
                .function_by_record(record)
                .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
            for edge in direct_edges(image, record, architecture)? {
                if edge.carries_hint {
                    roots.insert(edge.callee_record);
                    hints.insert(
                        (edge.caller_record, edge.call_pc, edge.callee_record),
                        edge,
                    );
                }
            }
        }
        if roots.is_empty() {
            return Err(format!(
                "PolyASM contains no {architecture:?}-marked call"
            ));
        }
        let mut all_calls = hints;
        let mut marked_roots = Vec::new();
        for root_record in roots {
            let mut visited = BTreeSet::new();
            visit_closure(
                image,
                root_record,
                architecture,
                &mut visited,
                &mut all_calls,
            )?;
            marked_roots.push(MarkedRoot {
                root_record,
                reachable_records: visited.into_iter().collect(),
            });
        }
        Ok(Self {
            marked_calls: all_calls.into_values().collect(),
            roots: marked_roots,
        })
    }

    /// The plan of `roots`: every direct call site into one of them, its NPU
    /// hint read as a mark, and the closure each root reaches. The direct
    /// edges of every record are read once; each closure walks them.
    pub fn of_roots(
        image: &RuntimeImage,
        roots: &BTreeSet<u32>,
    ) -> Result<Self, String> {
        Self::of_entered_roots(image, roots, &BTreeSet::new())
    }

    /// [`Self::of_roots`], where each root of `entered` (a record an
    /// indirect call enters) takes every indirect call site of the image:
    /// the bound site enters it where the call names its entry.
    pub fn of_entered_roots(
        image: &RuntimeImage,
        roots: &BTreeSet<u32>,
        entered: &BTreeSet<u32>,
    ) -> Result<Self, String> {
        let program = image.program();
        let mut calls = BTreeMap::<(u32, u32, u32), MarkedCallsite>::new();
        let indirect = if entered.is_empty() {
            Vec::new()
        } else {
            indirect_sites(image)?
        };
        for &root in roots.iter().filter(|root| entered.contains(root)) {
            for &(caller_record, call_pc) in &indirect {
                calls.insert(
                    (caller_record, call_pc, root),
                    MarkedCallsite {
                        caller_record,
                        call_pc,
                        callee_record: root,
                        carries_hint: false,
                    },
                );
            }
        }
        let mut edges = BTreeMap::<u32, Vec<u32>>::new();
        for record in program.records() {
            let mut callees = Vec::new();
            for edge in direct_edges(image, record, Architecture::Npu)? {
                if roots.contains(&edge.callee_record) {
                    calls.insert(
                        (edge.caller_record, edge.call_pc, edge.callee_record),
                        edge,
                    );
                }
                if !allocator(image, edge.callee_record) {
                    callees.push(edge.callee_record);
                }
            }
            edges.insert(record, callees);
        }
        let mut marked_roots = Vec::with_capacity(roots.len());
        for &root_record in roots {
            program.function_by_record(root_record).ok_or_else(|| {
                format!("PolyASM record {root_record} is absent")
            })?;
            let mut visited = BTreeSet::from([root_record]);
            let mut pending = vec![root_record];
            while let Some(record) = pending.pop() {
                for &callee in edges.get(&record).into_iter().flatten() {
                    if visited.insert(callee) {
                        pending.push(callee);
                    }
                }
            }
            marked_roots.push(MarkedRoot {
                root_record,
                reachable_records: visited.into_iter().collect(),
            });
        }
        Ok(Self {
            marked_calls: calls.into_values().collect(),
            roots: marked_roots,
        })
    }

    /// Every record a direct call of the image enters, and whether some call
    /// into it carries a placement hint naming `architecture`: the roots any
    /// discovery starts from.
    pub fn called_records(
        image: &RuntimeImage,
        architecture: Architecture,
    ) -> Result<BTreeMap<u32, bool>, String> {
        let mut called = BTreeMap::<u32, bool>::new();
        for record in image.program().records() {
            for edge in direct_edges(image, record, architecture)? {
                *called.entry(edge.callee_record).or_default() |=
                    edge.carries_hint;
            }
        }
        Ok(called)
    }

    /// Exact source locations where the bytecode requests this NPU target.
    pub fn hint_calls(&self) -> impl Iterator<Item = &MarkedCallsite> {
        self.marked_calls.iter().filter(|call| call.carries_hint)
    }

    /// The call sites into `record`.
    pub fn calls_into(
        &self,
        record: u32,
    ) -> impl Iterator<Item = &MarkedCallsite> {
        self.marked_calls
            .iter()
            .filter(move |call| call.callee_record == record)
    }

    /// The root a stage's `entry` (`{"record": n}`) names.
    pub fn entry(&self, entry: &serde_json::Value) -> Result<u32, String> {
        let record = entry
            .get("record")
            .and_then(serde_json::Value::as_u64)
            .and_then(|record| u32::try_from(record).ok())
            .ok_or_else(|| format!("stage entry {entry} requires a record"))?;
        if !self.roots.iter().any(|root| root.root_record == record) {
            return Err(format!(
                "stage record {record} is outside the admitted roots"
            ));
        }
        Ok(record)
    }

    /// Read every instruction reached by each marked root. The request only
    /// selects this walk; the code and the lowerer's products decide placement.
    /// The portability scan names every opcode, host call and closure edge
    /// that a device copy of the closure leaves to the CPU: indirect and host
    /// calls, runtime and packet services, atomics, function addresses,
    /// writable static data and nested accelerator requests.
    pub fn admissions(
        &self,
        image: &RuntimeImage,
    ) -> Result<Vec<RootAdmission>, String> {
        let program = image.program();
        let read_only = image.read_only();
        self.roots.iter().map(|root| {
            let mut issues = Vec::new();
            let mut guarded_exits = Vec::new();
            for &record in &root.reachable_records {
                let function = program.function_by_record(record)
                    .ok_or_else(|| format!("PolyASM closure record {record} is absent"))?;
                if record != root.root_record && function.architecture.is_some() {
                    issues.push(ClosureIssue { record, pc: function.start, opcode: Opcode::Call,
                        reason: format!("nested {:?} request requires a host scheduler",
                            function.architecture) });
                }
                for index in 0..function.count {
                    let step = function.first.checked_add(index)
                        .and_then(|at| program.at(at))
                        .ok_or_else(|| format!("PolyASM closure instruction {record}:{index} is absent"))?;
                    if let Some(architecture) = step.requested.architecture() {
                        issues.push(ClosureIssue { record, pc: step.pc, opcode: step.opcode,
                            reason: format!("nested {architecture:?} call request requires a host scheduler") });
                    }
                    let name = format!("{:?}", step.opcode);
                    let reason = match step.opcode {
                        // A linked DataAddress operand carries the placed
                        // address in its first relocation word.
                        Opcode::DataAddress if !read_only.iter().any(|range|
                            range.contains(&(step.address_target_index as usize))) => Some(format!(
                            "static data {:#x} is writable; the device holds a compile-time copy",
                            step.address_target_index)),
                        Opcode::FunctionAddress => Some(String::from(
                            "function address requires the host code space")),
                        _ if name.starts_with("Atomic") => Some(String::from(
                            "atomic access requires coherence with host threads")),
                        _ if name.starts_with("Packet") => Some(String::from(
                            "packet context requires a host service")),
                        _ => None,
                    };
                    if let Some(reason) = reason {
                        issues.push(ClosureIssue { record, pc: step.pc,
                            opcode: step.opcode, reason });
                    }
                    let reason = match step.opcode {
                        // A call into a body that only traps is a failure
                        // exit of its caller, as a trap in place is.
                        Opcode::Trap => {
                            guarded_exits.push(ClosureIssue { record, pc: step.pc,
                                opcode: step.opcode, reason: String::from(
                                    "source failure exit requires lowerer shape and argument bindings") });
                            None
                        }
                        Opcode::CallIndirect => Some(String::from(
                            "indirect call requires a closed device target set")),
                        Opcode::CallIndirectHost => Some(format!(
                            "system call {} requires a host service", step.aux)),
                        Opcode::EpipeRunHost | Opcode::RuntimeWorkRead
                        | Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake
                        | Opcode::RuntimeWorkWakeCurrent => Some(String::from(
                            "runtime operation requires a host service")),
                        _ => None,
                    };
                    if let Some(reason) = reason {
                        issues.push(ClosureIssue { record, pc: step.pc,
                            opcode: step.opcode, reason });
                    }
                }
            }
            Ok(RootAdmission { root_record: root.root_record, issues, guarded_exits })
        }).collect()
    }

    /// The linear class of one root whose portability scan names issues: the
    /// device runs the closure over the whole 32-bit guest linear block at
    /// the addresses the CPU uses, so identity-mapped memory carries
    /// writable statics, function addresses (the linked PCs agree), indirect
    /// calls (the lowering's address-taken superset), atomics (the guest
    /// thread waits in the call) and nested requests (plain device calls).
    /// Host and runtime services lower to trap stubs whose call the runtime
    /// undoes and hands to the CPU body. Packet contexts need a host packet
    /// and images with 64-bit addresses exceed the device block: both stay
    /// with the port class. `Ok` admits the root.
    pub fn linear_admission(
        image: &RuntimeImage,
        admission: &RootAdmission,
    ) -> Result<(), String> {
        if image.pointer_width()
            != polyasm_format::syscall::PointerWidth::Bits32
        {
            return Err(String::from(
                "64-bit guest addresses exceed the 4 GiB device linear block",
            ));
        }
        match admission
            .issues
            .iter()
            .find(|issue| format!("{:?}", issue.opcode).starts_with("Packet"))
        {
            Some(issue) => Err(format!(
                "{} at {}:{} ({:?})",
                issue.reason, issue.record, issue.pc, issue.opcode
            )),
            None => Ok(()),
        }
    }

    /// The plan of the roots in `admitted` alone.
    pub fn retaining_roots(&self, admitted: &BTreeSet<u32>) -> Self {
        Self {
            marked_calls: self.marked_calls.clone(),
            roots: self
                .roots
                .iter()
                .filter(|root| admitted.contains(&root.root_record))
                .cloned()
                .collect(),
        }
    }
}

/// Differential run of one marked callee. The runtime executes generated
/// cases through the compiled stage; this module supplies the cases, the CPU
/// body of the same callee on the PolyASM interpreter, and the agreement rule.
/// One disagreement keeps every call site of that callee on its CPU body.
pub mod differential {
    use crate::consts::compiler::source::differential::EDGE_VALUES;
    pub use crate::consts::compiler::source::differential::{
        DEPTH_ROWS, DIFFERENTIAL_CASES,
    };
    use serde_json::{Map, Value as JsonValue};

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Element {
        Bfloat16,
        Float16,
        Float32,
        Float64,
        Integer { bytes: usize, signed: bool },
        Bool,
    }

    impl Element {
        pub fn read(name: &str) -> Result<Self, String> {
            Ok(match name {
                "Bfloat16" | "BFloat16" | "bf16" => Self::Bfloat16,
                "Float16" | "f16" => Self::Float16,
                "Float32" | "f32" => Self::Float32,
                "Float64" | "f64" => Self::Float64,
                "Bool" | "bool" => Self::Bool,
                "Int8" | "RawInt8" | "i8" => Self::Integer {
                    bytes: 1,
                    signed: true,
                },
                "Uint8" | "RawUint8" | "u8" => Self::Integer {
                    bytes: 1,
                    signed: false,
                },
                "Int16" | "RawInt16" | "i16" => Self::Integer {
                    bytes: 2,
                    signed: true,
                },
                "Uint16" | "RawUint16" | "u16" => Self::Integer {
                    bytes: 2,
                    signed: false,
                },
                "Int32" | "RawInt32" | "i32" => Self::Integer {
                    bytes: 4,
                    signed: true,
                },
                "Uint32" | "RawUint32" | "u32" => Self::Integer {
                    bytes: 4,
                    signed: false,
                },
                "Int64" | "RawInt64" | "i64" => Self::Integer {
                    bytes: 8,
                    signed: true,
                },
                "Uint64" | "RawUint64" | "u64" => Self::Integer {
                    bytes: 8,
                    signed: false,
                },
                other => {
                    return Err(format!(
                        "port element {other} requires a byte encoding"
                    ));
                }
            })
        }

        pub const fn bytes(self) -> usize {
            match self {
                Self::Bfloat16 | Self::Float16 => 2,
                Self::Float32 => 4,
                Self::Float64 => 8,
                Self::Integer { bytes, .. } => bytes,
                Self::Bool => 1,
            }
        }

        pub const fn floating(self) -> bool {
            matches!(
                self,
                Self::Bfloat16 | Self::Float16 | Self::Float32 | Self::Float64
            )
        }

        fn decode(self, bytes: &[u8]) -> f64 {
            match self {
                Self::Bfloat16 => f64::from(f32::from_bits(
                    u32::from(u16::from_le_bytes([bytes[0], bytes[1]])) << 16,
                )),
                Self::Float16 => {
                    half_value(u16::from_le_bytes([bytes[0], bytes[1]]))
                }
                Self::Float32 => f64::from(f32::from_le_bytes(
                    bytes[..4].try_into().unwrap(),
                )),
                Self::Float64 => {
                    f64::from_le_bytes(bytes[..8].try_into().unwrap())
                }
                Self::Integer { .. } | Self::Bool => 0.0,
            }
        }

        fn encode(self, value: f64, output: &mut [u8]) {
            match self {
                Self::Bfloat16 => output
                    .copy_from_slice(&bfloat16(value as f32).to_le_bytes()),
                Self::Float16 => output
                    .copy_from_slice(&half_bits(value as f32).to_le_bytes()),
                Self::Float32 => {
                    output.copy_from_slice(&(value as f32).to_le_bytes())
                }
                Self::Float64 => output.copy_from_slice(&value.to_le_bytes()),
                Self::Integer { bytes, .. } => output
                    .copy_from_slice(&(value as i64).to_le_bytes()[..bytes]),
                Self::Bool => output[0] = u8::from(value != 0.0),
            }
        }
    }

    fn bfloat16(value: f32) -> u16 {
        let bits = value.to_bits();
        if value.is_nan() {
            return ((bits >> 16) as u16) | 0x40;
        }
        let rounding = 0x7fff + ((bits >> 16) & 1);
        (bits.wrapping_add(rounding) >> 16) as u16
    }

    fn half_value(bits: u16) -> f64 {
        let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
        let exponent = i32::from((bits >> 10) & 0x1f);
        let fraction = f64::from(bits & 0x3ff);
        sign * match exponent {
            0 => fraction * 2f64.powi(-24),
            31 => {
                if fraction == 0.0 {
                    f64::INFINITY
                } else {
                    f64::NAN
                }
            }
            _ => (1.0 + fraction / 1024.0) * 2f64.powi(exponent - 15),
        }
    }

    fn half_bits(value: f32) -> u16 {
        let sign = if value.is_sign_negative() { 0x8000 } else { 0 };
        let magnitude = f64::from(value.abs());
        if value.is_nan() {
            return 0x7e00;
        }
        if magnitude >= 65520.0 {
            return sign | 0x7c00;
        }
        if magnitude < 2f64.powi(-14) {
            return sign
                | (magnitude / 2f64.powi(-24)).round_ties_even() as u16;
        }
        let exponent = magnitude.log2().floor() as i32;
        let fraction = ((magnitude / 2f64.powi(exponent) - 1.0) * 1024.0)
            .round_ties_even() as u16;
        if fraction == 1024 {
            return sign | (((exponent + 16) as u16) << 10);
        }
        sign | (((exponent + 15) as u16) << 10) | fraction
    }

    /// One public port of a lowered stage.
    #[derive(Clone, Debug)]
    pub(crate) struct StagePort {
        pub element: Element,
        pub dimensions: Vec<usize>,
        pub mutable: bool,
        pub host_updated: bool,
    }

    fn unsigned(value: &JsonValue) -> Option<u64> {
        value.as_u64()
    }

    fn fields(value: &JsonValue) -> Option<&Map<String, JsonValue>> {
        value.as_object()
    }

    fn items(value: &JsonValue) -> Result<&[JsonValue], String> {
        match value {
            JsonValue::Array(items) => Ok(items),
            _ => Err(String::from("stage binding requires an array")),
        }
    }

    impl StagePort {
        pub fn read(value: &JsonValue) -> Result<Self, String> {
            let port = fields(value).ok_or("stage port requires an object")?;
            let element = match port.get("dtype") {
                Some(JsonValue::String(name)) => Element::read(name)?,
                _ => return Err(String::from("stage port requires dtype")),
            };
            let dimensions =
                items(port.get("shape").ok_or("stage port requires shape")?)?
                    .iter()
                    .map(|value| {
                        unsigned(value)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| {
                        String::from(
                            "stage port dimension requires a host integer",
                        )
                    })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            let flag = |key: &str| {
                matches!(port.get(key), Some(JsonValue::Bool(true)))
            };
            Ok(Self {
                element,
                dimensions,
                mutable: flag("mutable"),
                host_updated: flag("host_updated"),
            })
        }

        pub fn elements(&self) -> Result<usize, String> {
            self.dimensions
                .iter()
                .try_fold(1usize, |count, &dimension| {
                    count.checked_mul(dimension)
                })
                .ok_or_else(|| String::from("stage port exceeds host width"))
        }

        pub fn bytes(&self) -> Result<usize, String> {
            self.elements()?
                .checked_mul(self.element.bytes())
                .ok_or_else(|| String::from("stage port exceeds host width"))
        }
    }

    pub(crate) fn stage_ports(
        value: &JsonValue,
    ) -> Result<Vec<StagePort>, String> {
        items(value)?.iter().map(StagePort::read).collect()
    }

    /// One argument word of a lowered stage, as the source callee reads it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum StageWord {
        Immediate(u64),
        Input { port: usize, offset: u64 },
        Output { port: usize, offset: u64 },
        Scratch(u64),
        Constant(String),
    }

    pub(crate) fn stage_words(
        arguments: &JsonValue,
    ) -> Result<Vec<StageWord>, String> {
        items(arguments)?
            .iter()
            .map(|word| {
                if let Some(value) = unsigned(word) {
                    return Ok(StageWord::Immediate(value));
                }
                let word = fields(word)
                    .ok_or("stage word requires an integer or an object")?;
                let offset = word.get("offset").and_then(unsigned).unwrap_or(0);
                let port = |key: &str| {
                    word.get(key)
                        .and_then(unsigned)
                        .and_then(|value| usize::try_from(value).ok())
                };
                if let Some(port) = port("input") {
                    return Ok(StageWord::Input { port, offset });
                }
                if let Some(port) = port("output") {
                    return Ok(StageWord::Output { port, offset });
                }
                if let Some(value) = word.get("scratch").and_then(unsigned) {
                    return Ok(StageWord::Scratch(value));
                }
                if let Some(value) = word.get("f32") {
                    let number = value
                        .as_f64()
                        .ok_or("stage f32 word requires a number")?;
                    return Ok(StageWord::Immediate(u64::from(
                        (number as f32).to_bits(),
                    )));
                }
                if let Some(JsonValue::String(name)) =
                    word.get("constant_tensor")
                {
                    return Ok(StageWord::Constant(name.clone()));
                }
                Err(format!("stage word {word:?} names no source value"))
            })
            .collect()
    }

    /// Every extent above one that a lowered bucket names.
    pub(crate) fn bucket_extents(bucket: &JsonValue) -> Vec<usize> {
        let mut extents = Vec::new();
        let mut pending = vec![bucket];
        while let Some(value) = pending.pop() {
            match value {
                JsonValue::Object(fields) => pending.extend(fields.values()),
                JsonValue::Array(values) => pending.extend(values),
                value => {
                    if let Some(extent) = unsigned(value)
                        .and_then(|value| usize::try_from(value).ok())
                        .filter(|&value| value > 1)
                    {
                        extents.push(extent);
                    }
                }
            }
        }
        extents
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum CaseStyle {
        Random,
        Edge,
    }

    /// Bucket-row ports carry `distinct_rows` independent leading rows and
    /// repeat the last of them, so every bucket of a stage runs at full stage
    /// extent while repeated rows exercise the callee's row reuse.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct DifferentialCase {
        pub seed: u64,
        pub style: CaseStyle,
        pub distinct_rows: usize,
    }

    struct Stream(u64);

    impl Stream {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = self.0;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ (value >> 31)
        }

        fn unit(&mut self) -> f64 {
            (self.next() >> 11) as f64 / (1u64 << 52) as f64 - 1.0
        }
    }

    /// Input bytes of one case for every input port of one stage. Integer
    /// ports hold row indices below the smallest leading extent of the
    /// floating and boolean inputs, each row a distinct permutation prefix,
    /// so every gather and scatter stays inside the tensors it addresses.
    pub(crate) fn case_inputs(
        ports: &[StagePort],
        bucket: &JsonValue,
        case: DifferentialCase,
    ) -> Result<Vec<Vec<u8>>, String> {
        let extents = bucket_extents(bucket);
        // Rows run along the first axis wider than one.
        let row_axis = |port: &StagePort| {
            port.dimensions.iter().position(|&extent| extent != 1)
        };
        let limit = ports
            .iter()
            .filter(|port| !matches!(port.element, Element::Integer { .. }))
            .filter_map(|port| row_axis(port).map(|axis| port.dimensions[axis]))
            .min()
            .unwrap_or(1);
        ports
            .iter()
            .enumerate()
            .map(|(ordinal, port)| {
                let mut stream = Stream(
                    case.seed
                        ^ (ordinal as u64 + 1)
                            .wrapping_mul(0xa076_1d64_78bd_642f),
                );
                let elements = port.elements()?;
                let width = port.element.bytes();
                let axis = row_axis(port);
                let rows = axis.map_or(1, |axis| port.dimensions[axis]).max(1);
                let row_elements = elements / rows;
                let row_indexed = axis.is_some_and(|axis| {
                    extents.contains(&port.dimensions[axis])
                });
                let distinct = if row_indexed {
                    case.distinct_rows.clamp(1, rows)
                } else {
                    rows
                };
                let mut bytes = vec![
                    0u8;
                    elements.checked_mul(width).ok_or(
                        "case bytes exceed host width"
                    )?
                ];
                let generated = distinct
                    .checked_mul(row_elements)
                    .ok_or("case rows exceed host width")?;
                let mut order = (0..limit).collect::<Vec<_>>();
                for element in 0..generated {
                    let row = element / row_elements.max(1);
                    let column = element % row_elements.max(1);
                    let value = match (port.element, case.style) {
                        (Element::Integer { .. }, CaseStyle::Random) => {
                            let at = column % limit;
                            if at == 0 {
                                for index in (1..limit).rev() {
                                    order.swap(
                                        index,
                                        (stream.next() % (index as u64 + 1))
                                            as usize,
                                    );
                                }
                            }
                            order[at] as f64
                        }
                        (Element::Integer { .. }, CaseStyle::Edge) => {
                            if (row + column) % 2 == 0 {
                                0.0
                            } else {
                                (limit - 1) as f64
                            }
                        }
                        // A boolean row enables its final position: the
                        // attention-mask domain the call convention admits.
                        (Element::Bool, _)
                            if column + 1 == row_elements.max(1) =>
                        {
                            1.0
                        }
                        (Element::Bool, CaseStyle::Random) => {
                            f64::from(u8::from(stream.next() % 4 != 0))
                        }
                        (Element::Bool, CaseStyle::Edge) => {
                            f64::from(u8::from(row % 2 == 1))
                        }
                        (_, CaseStyle::Random) => stream.unit(),
                        (_, CaseStyle::Edge) => {
                            EDGE_VALUES[(element + ordinal) % EDGE_VALUES.len()]
                        }
                    };
                    port.element.encode(
                        value,
                        &mut bytes[element * width..(element + 1) * width],
                    );
                }
                let row_bytes = row_elements * width;
                if distinct < rows && distinct > 0 {
                    let (head, tail) = bytes.split_at_mut(distinct * row_bytes);
                    let last = &head[(distinct - 1) * row_bytes..];
                    for row in tail.chunks_exact_mut(row_bytes.max(1)) {
                        row.copy_from_slice(last);
                    }
                }
                Ok(bytes)
            })
            .collect()
    }

    /// The CPU body of one callee on the PolyASM interpreter over a guest
    /// memory the caller lays out. Guest addresses equal the offsets the
    /// runtime's call words carry, so one layout serves both executions.
    pub struct CpuReference {
        capture: polytime::RuntimeRecordCapture<
            polytime_machine_host::UnsupportedPortableHost,
        >,
    }

    impl CpuReference {
        pub fn open(polyasm: &[u8]) -> Result<Self, String> {
            let capture =
                polytime::RuntimeWorkModule::decode_for_wide_record_capture(
                    polyasm,
                )
                .map_err(|error| {
                    format!("PolyASM reference interpreter: {error:?}")
                })?;
            Ok(Self { capture })
        }

        pub fn write(
            &mut self,
            address: u64,
            bytes: &[u8],
        ) -> Result<(), String> {
            for (index, chunk) in bytes.chunks(1 << 26).enumerate() {
                self.capture
                    .write_guest_wide(address + (index << 26) as u64, chunk)
                    .map_err(|error| {
                        format!(
                            "PolyASM reference write at {address:#x}: {error:?}"
                        )
                    })?;
            }
            Ok(())
        }

        pub fn read(
            &mut self,
            address: u64,
            bytes: usize,
        ) -> Result<Vec<u8>, String> {
            let mut result = Vec::with_capacity(bytes);
            while result.len() < bytes {
                let amount = (bytes - result.len()).min(1 << 26);
                result.extend(self.capture.read_guest_wide(address + result.len() as u64, amount)
                    .map_err(|error| format!("PolyASM reference read at {address:#x}: {error:?}"))?);
            }
            Ok(result)
        }

        /// Enter `record` with the guest address of its argument words.
        pub fn call(&mut self, record: u32, words: u64) -> Result<(), String> {
            self.call_with(record, &[words]).map(|_| ())
        }

        /// Enter `record` with `arguments` in its argument registers and
        /// answer its result register.
        pub fn call_with(
            &mut self,
            record: u32,
            arguments: &[u64],
        ) -> Result<u64, String> {
            self.capture.invoke(record, arguments).map_err(|error| {
                format!("CPU body of record {record}: {error:?}")
            })
        }

        /// Reserve `bytes` guest bytes at `alignment` and answer their address.
        pub fn allocate(
            &mut self,
            bytes: usize,
            alignment: usize,
        ) -> Result<u64, String> {
            self.capture.allocate_wide(bytes, alignment)
                .map_err(|error| format!("PolyASM reference allocation of {bytes} bytes: {error:?}"))
        }
    }

    /// Agreement of one compiled-stage port with the CPU body. Integer and
    /// boolean ports agree byte for byte. Floating ports agree in value class
    /// and, for finite references, within 2^-4 of the element magnitude plus
    /// 2^-5 of the port's RMS, with relative L2 error at most 2^-6: rounding
    /// order and fused products stay inside it, while a wrong row, stale
    /// residency or a misplaced tensor leaves it. A port carrying state deep
    /// models accumulate (the KV rows of a late layer) holds at most one in
    /// 1024 finite elements past that bound, each within 2^-1 of its magnitude
    /// plus 2^-2 of the RMS. A stage of `rows` rows past [`DEPTH_ROWS`]
    /// widens the first bound and the relative L2 bound by
    /// `sqrt(rows / DEPTH_ROWS)`: rounding-order differences of chained rows
    /// grow as a random walk over the chain, while a wrong row leaves an
    /// error of the port's own scale.
    #[derive(Copy, Clone, Debug, Default)]
    pub(crate) struct Agreement {
        pub elements: usize,
        pub largest_error: f64,
        pub relative_l2: f64,
    }

    pub fn agreement(
        element: Element,
        reference: &[u8],
        device: &[u8],
        rows: usize,
    ) -> Result<Agreement, String> {
        let spread = (rows.max(DEPTH_ROWS) as f64 / DEPTH_ROWS as f64).sqrt();
        if reference.len() != device.len() {
            return Err(format!(
                "{} reference bytes against {} device bytes",
                reference.len(),
                device.len()
            ));
        }
        let width = element.bytes();
        let elements = reference.len() / width;
        if !element.floating() {
            if let Some(index) = (0..elements).find(|&index| {
                reference[index * width..(index + 1) * width]
                    != device[index * width..(index + 1) * width]
            }) {
                return Err(format!(
                    "element {index}: CPU {:?} device {:?}",
                    &reference[index * width..(index + 1) * width],
                    &device[index * width..(index + 1) * width]
                ));
            }
            return Ok(Agreement {
                elements,
                ..Agreement::default()
            });
        }
        let value = |bytes: &[u8], index: usize| {
            element.decode(&bytes[index * width..(index + 1) * width])
        };
        let mut square = 0.0;
        let mut finite = 0usize;
        for index in 0..elements {
            let expected = value(reference, index);
            if expected.is_finite() {
                square += expected * expected;
                finite += 1;
            }
        }
        let rms = (square / finite.max(1) as f64).sqrt();
        let mut error_square = 0.0;
        let mut largest = 0.0f64;
        let mut outside = 0usize;
        let mut first_outside = None;
        for index in 0..elements {
            let expected = value(reference, index);
            let actual = value(device, index);
            let same_class = if expected.is_nan() {
                actual.is_nan()
            } else if expected.is_infinite() {
                actual == expected
            } else {
                actual.is_finite()
            };
            if !same_class {
                return Err(format!(
                    "element {index}: CPU {expected} device {actual}"
                ));
            }
            if !expected.is_finite() {
                continue;
            }
            let error = (actual - expected).abs();
            if error
                > spread * (expected.abs() / 16.0 + rms / 32.0)
                    + f64::from(f32::MIN_POSITIVE)
            {
                if error
                    > expected.abs() / 2.0
                        + rms / 4.0
                        + f64::from(f32::MIN_POSITIVE)
                {
                    return Err(format!(
                        "element {index}: CPU {expected} device {actual} (port RMS {rms})"
                    ));
                }
                outside += 1;
                first_outside.get_or_insert((index, expected, actual));
            }
            largest = largest.max(error);
            error_square += error * error;
        }
        let relative_l2 = if square > 0.0 {
            (error_square / square).sqrt()
        } else {
            error_square.sqrt()
        };
        if outside > finite / 1024 {
            let (index, expected, actual) =
                first_outside.unwrap_or((0, 0.0, 0.0));
            return Err(format!(
                "{outside} of {finite} elements past {spread} times 2^-4 of their magnitude plus 2^-5 \
                of the port RMS {rms}, element {index}: CPU {expected} device {actual}, relative L2 error {relative_l2}"
            ));
        }
        if relative_l2 > spread / 64.0 {
            return Err(format!(
                "relative L2 error {relative_l2} over {elements} elements past {spread} times 2^-6"
            ));
        }
        Ok(Agreement {
            elements,
            largest_error: largest,
            relative_l2,
        })
    }
}
