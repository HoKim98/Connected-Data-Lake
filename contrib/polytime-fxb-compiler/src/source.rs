//! Model-neutral source call graph selected by exact PolyASM NPU requests.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::{
    executable::Opcode,
    ir::{Architecture, Program as _, Site},
};
use polytime::RuntimeImage;


#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarkedCallsite {
    pub caller_record: u32,
    pub call_pc: u32,
    pub callee_record: u32,
    /// The marked callable is reached through this exact direct call.
    pub carries_hint: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkedRoot {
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
    /// Source failure exits retained alongside lowerer shape/argument bindings.
    pub guarded_exits: Vec<ClosureIssue>,
}

/// A trusted deployment library supplies the ordinary callable that one
/// licensed object implements. Record pairs preserve direct-call identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceContract {
    pub record_pairs: Vec<(u32, u32)>,
    pub instruction_count: u64,
}

/// Compare executable closure structure with an explicit ordinary library.
/// Requests and symbol names select entry points; typed bodies decide binding.
/// The complete constant arena is retained as a conservative data condition.
pub fn bind_source_contract(image: &RuntimeImage, root: u32,
    library: &RuntimeImage, library_root: u32) -> Result<SourceContract, String>
{
    if image.data() != library.data() || image.read_only() != library.read_only() {
        return Err(String::from("source library requires matching constant arena and access ranges"));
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
                return Err(format!("source record {record} requires one library callee identity"));
            }
            continue;
        }
        if reverse.insert(library_record, record).is_some() {
            return Err(format!("source library record {library_record} requires one source callee identity"));
        }
        forward.insert(record, library_record);
        let function = current.function_by_record(record)
            .ok_or_else(|| format!("source contract record {record}"))?;
        let expected = reference.function_by_record(library_record)
            .ok_or_else(|| format!("source library record {library_record}"))?;
        if function.params != expected.params || function.returns != expected.returns
            || function.count != expected.count {
            return Err(format!("source record {record} requires library ABI and instruction extent from {library_record}"));
        }
        instruction_count += u64::from(function.count);
        for index in 0..function.count {
            let step = current.at(function.first + index).ok_or("source contract instruction")?;
            let other = reference.at(expected.first + index).ok_or("source library instruction")?;
            let mut matches = step.opcode == other.opcode && step.regs == other.regs
                && step.aux == other.aux && step.step == other.step && step.mask == other.mask
                && step.address == other.address
                && step.address_target_index == other.address_target_index
                && step.address_target_offset == other.address_target_offset
                && step.arms == other.arms;
            if direct_call(step.opcode) && direct_call(other.opcode) {
                let callee = current.callee(Site { record, index }).ok_or("source contract callee")?;
                let library_callee = reference.callee(Site { record: library_record, index })
                    .ok_or("source library callee")?;
                pending.push((callee, library_callee));
            } else if let (Some(target), Some(other_target)) = (step.target_index, other.target_index) {
                matches &= target.checked_sub(function.first) == other_target.checked_sub(expected.first);
            } else {
                matches &= step.target_index.is_none() && other.target_index.is_none()
                    && step.immediate == other.immediate;
            }
            if !matches {
                return Err(format!("source contract differs at record {record} PC {} / library {library_record} instruction {index}", step.pc));
            }
        }
    }
    Ok(SourceContract { record_pairs: forward.into_iter().collect(), instruction_count })
}

#[derive(Clone, Debug)]
pub struct SourcePlan {
    marked_calls: Vec<MarkedCallsite>,
    roots: Vec<MarkedRoot>,
}

fn direct_call(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Call | Opcode::Call1 | Opcode::Call2
        | Opcode::Call3 | Opcode::Call4)
}

fn direct_edges(image: &RuntimeImage, record: u32)
    -> Result<Vec<MarkedCallsite>, String>
{
    let program = image.program();
    let function = program.function_by_record(record)
        .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
    let mut edges = Vec::new();
    for index in 0..function.count {
        let step = function.first.checked_add(index)
            .and_then(|at| program.at(at))
            .ok_or_else(|| format!("PolyASM record {record} instruction {index} is absent"))?;
        let hinted = step.requested.architecture() == Some(Architecture::Npu);
        if !direct_call(step.opcode) { continue; }
        let callee_record = program.callee(Site { record, index })
            .ok_or_else(|| format!("PolyASM call {record}:{} has no callee", step.pc))?;
        edges.push(MarkedCallsite { caller_record: record, call_pc: step.pc,
            callee_record, carries_hint: hinted });
    }
    Ok(edges)
}

fn visit_closure(image: &RuntimeImage, record: u32,
    visited: &mut BTreeSet<u32>, calls: &mut BTreeMap<(u32,u32,u32), MarkedCallsite>)
    -> Result<(), String> {
    if !visited.insert(record) { return Ok(()); }
    for call in direct_edges(image, record)? {
        calls.insert((call.caller_record,call.call_pc,call.callee_record),call);
        visit_closure(image,call.callee_record,visited,calls)?;
    }
    Ok(())
}

impl SourcePlan {
    pub fn marked_calls(&self) -> &[MarkedCallsite] { &self.marked_calls }
    pub fn roots(&self) -> &[MarkedRoot] { &self.roots }

    /// Discover marked functions and exact direct-call closures from request
    /// bits and executable call edges.
    pub fn discover(image: &RuntimeImage) -> Result<Self, String> {
        let program = image.program();
        let mut roots = BTreeSet::new();
        let mut hints = BTreeMap::<(u32, u32, u32), MarkedCallsite>::new();
        for record in program.records() {
            program.function_by_record(record)
                .ok_or_else(|| format!("PolyASM record {record} is absent"))?;
            for edge in direct_edges(image, record)? {
                if edge.carries_hint {
                    roots.insert(edge.callee_record);
                    hints.insert((edge.caller_record, edge.call_pc, edge.callee_record), edge);
                }
            }
        }
        if roots.is_empty() { return Err(String::from("PolyASM contains no NPU-marked call")); }
        let mut all_calls = hints;
        let mut marked_roots = Vec::new();
        for root_record in roots {
            let mut visited = BTreeSet::new();
            visit_closure(image, root_record, &mut visited, &mut all_calls)?;
            marked_roots.push(MarkedRoot { root_record,
                reachable_records: visited.into_iter().collect() });
        }
        Ok(Self { marked_calls: all_calls.into_values().collect(),
            roots: marked_roots })
    }

    /// Exact source locations where the bytecode requests this NPU target.
    pub fn hint_calls(&self) -> impl Iterator<Item = &MarkedCallsite> {
        self.marked_calls.iter().filter(|call| call.carries_hint)
    }

    /// Read every instruction reached by each marked root. The request only
    /// selects this walk; the code and the lowerer's products decide placement.
    pub fn admissions(&self, image: &RuntimeImage)
        -> Result<Vec<RootAdmission>, String>
    {
        let program = image.program();
        self.roots.iter().map(|root| {
            let mut issues = Vec::new();
            let mut guarded_exits = Vec::new();
            for &record in &root.reachable_records {
                let function = program.function_by_record(record)
                    .ok_or_else(|| format!("PolyASM closure record {record} is absent"))?;
                for index in 0..function.count {
                    let step = function.first.checked_add(index)
                        .and_then(|at| program.at(at))
                        .ok_or_else(|| format!("PolyASM closure instruction {record}:{index} is absent"))?;
                    let reason = match step.opcode {
                        Opcode::Trap if function.count == 1 => Some(String::from(
                            "source closure reaches an opaque trapping body")),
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

    pub(crate) fn retaining_roots(&self, admitted: &BTreeSet<u32>) -> Self {
        Self { marked_calls: self.marked_calls.clone(),
            roots: self.roots.iter().filter(|root|
                admitted.contains(&root.root_record)).cloned().collect() }
    }
}
