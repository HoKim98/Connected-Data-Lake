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
}
