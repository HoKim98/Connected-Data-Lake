//! Turning the plan into values.
//!
//! Two walks. The first asks whether every load of a promoted cell has an
//! answer and whether every edge can carry what the block on its far side
//! wants; it touches nothing. Only when that walk agrees does the second one
//! append the block parameters, replace each load with the value that reaches
//! it, drop each store, and hand every branch the values its target now takes.
//!
//! The order matters more than it looks. A pass that removed the stores and
//! then discovered a load it could not answer would have written a function
//! that reads memory nobody fills, and the verifier would not catch it because
//! the result is well formed and wrong. Asking first makes that outcome a
//! no-op instead.

use cranelift_codegen::{
    cursor::{Cursor, FuncCursor},
    entity::{EntityRef, SecondaryMap},
    ir::{
        Block, Function, Inst, InstBuilder, Opcode, StackSlot, Type, Value,
        ValueDef,
        immediates::{Ieee32, Ieee64},
        types,
    },
};

use crate::{
    Report,
    grid::Grid,
    plan::{Plan, Touch, store_operands},
};

/// The value a load answers when no store on any path reached its cell.
///
/// Such a load reads a slot the function never wrote at that offset, so every
/// answer is equally faithful; `cranelift-frontend`'s own SSA construction
/// answers the same reads with a zero of the type. Naming it once here keeps
/// the choice out of the walk.
fn unwritten(cursor: &mut FuncCursor<'_>, ty: Type) -> Option<Value> {
    if ty.is_int() && ty.bits() <= u64::BITS {
        return Some(cursor.ins().iconst(ty, i64::default()));
    }
    if ty == types::F32 {
        return Some(cursor.ins().f32const(Ieee32::with_bits(u32::default())));
    }
    if ty == types::F64 {
        return Some(cursor.ins().f64const(Ieee64::with_bits(u64::default())));
    }
    None
}

/// Whether [`unwritten`] has an answer for this type.
///
/// Asked before anything is edited, so a type with no answer costs a no-op
/// in place of a block whose parameters no branch fills.
fn buildable(ty: Type) -> bool {
    (ty.is_int() && ty.bits() <= u64::BITS)
        || ty == types::F32
        || ty == types::F64
}

/// The value a store writes, when the instruction is one the plan named.
fn stored_value(func: &Function, inst: Inst) -> Option<Value> {
    if func.dfg.insts[inst].opcode() != Opcode::Store {
        return None;
    }
    let (stored, _) = store_operands(func, inst)?;
    Some(func.dfg.resolve_aliases(stored))
}

/// The blocks each branch of one block reaches, in the order the block calls
/// appear.
fn targets(func: &Function, inst: Inst) -> Vec<Block> {
    func.dfg.insts[inst]
        .branch_destination(&func.dfg.jump_tables, &func.dfg.exception_tables)
        .iter()
        .map(|call| call.block(&func.dfg.value_lists))
        .collect()
}

/// Whether the plan can be carried out without leaving a load unanswered.
///
/// Walks every block with definedness in place of values: a cell is defined on
/// entry when it is live in there or when the block is the entry block, and a
/// store defines it from that point on. The walk refuses if a load finds its
/// cell undefined, or if an edge leaves a block whose successor wants a cell
/// the block cannot hand over.
fn answerable(func: &Function, plan: &Plan, live_in: &Grid) -> bool {
    let Some(entry) = func.layout.entry_block() else {
        return false;
    };
    let columns = plan.cells.len();
    for (column, cell) in plan.cells.iter().enumerate() {
        if live_in.get(entry.index(), column) && !buildable(cell.ty) {
            return false;
        }
    }
    for block in func.layout.blocks() {
        let row = block.index();
        let mut defined: Vec<bool> = (0..columns)
            .map(|column| block == entry || live_in.get(row, column))
            .collect();
        for inst in func.layout.block_insts(block) {
            match plan.touches[inst] {
                Touch::Load(column) => {
                    if !defined.get(column).copied().unwrap_or_default() {
                        return false;
                    }
                }
                Touch::Store(column) => {
                    if stored_value(func, inst).is_none() {
                        return false;
                    }
                    if let Some(bit) = defined.get_mut(column) {
                        *bit = true;
                    }
                }
                Touch::Nothing => {}
            }
        }
        let Some(last) = func.layout.last_inst(block) else {
            continue;
        };
        for target in targets(func, last) {
            for column in 0..columns {
                if live_in.get(target.index(), column)
                    && !defined.get(column).copied().unwrap_or_default()
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Appends one block parameter per cell live into each block but the entry, and
/// answers which columns each block now takes, in parameter order.
fn declare(
    func: &mut Function,
    plan: &Plan,
    live_in: &Grid,
    report: &mut Report,
) -> SecondaryMap<Block, Vec<(usize, Value)>> {
    let mut taken: SecondaryMap<Block, Vec<(usize, Value)>> =
        SecondaryMap::new();
    let entry = func.layout.entry_block();
    let blocks: Vec<Block> = func.layout.blocks().collect();
    for block in blocks {
        if Some(block) == entry {
            continue;
        }
        let row = block.index();
        for column in 0..plan.cells.len() {
            if !live_in.get(row, column) {
                continue;
            }
            let Some(cell) = plan.cells.get(column) else {
                continue;
            };
            let value = func.dfg.append_block_param(block, cell.ty);
            taken[block].push((column, value));
            report.added_block_params =
                report.added_block_params.saturating_add(1);
        }
    }
    taken
}

/// Builds one value per cell the entry block is entered holding, which is one
/// per cell some path reads before any path writes it.
fn seed(
    func: &mut Function,
    plan: &Plan,
    live_in: &Grid,
) -> Vec<Option<Value>> {
    let mut seeds: Vec<Option<Value>> = vec![None; plan.cells.len()];
    let Some(entry) = func.layout.entry_block() else {
        return seeds;
    };
    let row = entry.index();
    let wanted: Vec<(usize, Type)> = plan
        .cells
        .iter()
        .enumerate()
        .filter(|(column, _)| live_in.get(row, *column))
        .map(|(column, cell)| (column, cell.ty))
        .collect();
    if wanted.is_empty() {
        return seeds;
    }
    let mut cursor = FuncCursor::new(func).at_first_insertion_point(entry);
    for (column, ty) in wanted {
        if let Some(value) = unwritten(&mut cursor, ty) {
            if let Some(place) = seeds.get_mut(column) {
                *place = Some(value);
            }
        }
    }
    seeds
}

/// Hands every branch of one block the values its targets now take.
fn hand_over(
    func: &mut Function,
    taken: &SecondaryMap<Block, Vec<(usize, Value)>>,
    held: &[Option<Value>],
    inst: Inst,
) {
    let dfg = &mut func.stencil.dfg;
    let mut data = dfg.insts[inst];
    let calls = data.branch_destination_mut(
        &mut dfg.jump_tables,
        &mut dfg.exception_tables,
    );
    for call in calls {
        let target = call.block(&dfg.value_lists);
        for (column, _) in &taken[target] {
            let Some(Some(value)) = held.get(*column) else {
                continue;
            };
            call.append_argument(*value, &mut dfg.value_lists);
        }
    }
    dfg.insts[inst] = data;
}

/// Removes the instructions the walk replaced, and everything their removal
/// left with no reader.
fn sweep(func: &mut Function, retired: &[Inst], orphaned: &mut Vec<Value>) {
    for inst in retired {
        for value in func.dfg.inst_values(*inst) {
            orphaned.push(value);
        }
        func.layout.remove_inst(*inst);
    }

    let mut uses: SecondaryMap<Value, u32> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            for value in func.dfg.inst_values(inst) {
                uses[func.dfg.resolve_aliases(value)] =
                    uses[func.dfg.resolve_aliases(value)].saturating_add(1);
            }
        }
    }
    while let Some(value) = orphaned.pop() {
        let value = func.dfg.resolve_aliases(value);
        if uses[value] != u32::default() {
            continue;
        }
        let ValueDef::Result(inst, _) = func.dfg.value_def(value) else {
            continue;
        };
        if func.layout.inst_block(inst).is_none() {
            continue;
        }
        let opcode = func.dfg.insts[inst].opcode();
        if opcode != Opcode::StackAddr {
            continue;
        }
        if func
            .dfg
            .inst_results(inst)
            .iter()
            .any(|result| uses[*result] != u32::default())
        {
            continue;
        }
        for operand in func.dfg.inst_values(inst) {
            let operand = func.dfg.resolve_aliases(operand);
            uses[operand] = uses[operand].saturating_sub(1);
            orphaned.push(operand);
        }
        func.layout.remove_inst(inst);
    }
}

/// Carries out the plan, or answers an untouched function when it cannot.
pub(crate) fn run(
    func: &mut Function,
    plan: &Plan,
    live_in: &Grid,
    report: &mut Report,
) {
    if !answerable(func, plan, live_in) {
        return;
    }
    let taken = declare(func, plan, live_in, report);
    let seeds = seed(func, plan, live_in);
    let entry = func.layout.entry_block();
    let blocks: Vec<Block> = func.layout.blocks().collect();
    let mut retired: Vec<Inst> = Vec::new();
    let mut orphaned: Vec<Value> = Vec::new();

    for block in blocks {
        let mut held: Vec<Option<Value>> = if Some(block) == entry {
            seeds.clone()
        } else {
            vec![None; plan.cells.len()]
        };
        for (column, value) in &taken[block] {
            if let Some(place) = held.get_mut(*column) {
                *place = Some(*value);
            }
        }

        let insts: Vec<Inst> = func.layout.block_insts(block).collect();
        for inst in insts {
            match plan.touches[inst] {
                Touch::Load(column) => {
                    let Some(Some(value)) = held.get(column).copied() else {
                        continue;
                    };
                    let result = func.dfg.first_result(inst);
                    func.dfg.clear_results(inst);
                    func.dfg.change_to_alias(result, value);
                    retired.push(inst);
                    report.removed_loads =
                        report.removed_loads.saturating_add(1);
                }
                Touch::Store(column) => {
                    let Some(value) = stored_value(func, inst) else {
                        continue;
                    };
                    if let Some(place) = held.get_mut(column) {
                        *place = Some(value);
                    }
                    retired.push(inst);
                    report.removed_stores =
                        report.removed_stores.saturating_add(1);
                }
                Touch::Nothing => {}
            }
        }

        if let Some(last) = func.layout.last_inst(block) {
            hand_over(func, &taken, &held, last);
        }
    }

    report.promoted_cells = plan.cells.len();
    sweep(func, &retired, &mut orphaned);
    empty(func, report);
}

/// Gives back the space of every sized slot no instruction names.
///
/// A slot the pass emptied still costs the frame its bytes, and a frame whose
/// every slot is empty costs the prologue and the epilogue that save and
/// restore it. Nothing can read a slot no instruction addresses, so its size is
/// space the function hands back. Slots keep their identity and their number;
/// the size is what falls to zero.
fn empty(func: &mut Function, report: &mut Report) {
    let mut named: SecondaryMap<StackSlot, bool> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            if let Some(slot) = func.dfg.insts[inst].stack_slot() {
                named[slot] = true;
            }
        }
    }
    let slots: Vec<StackSlot> = func.sized_stack_slots.keys().collect();
    for slot in slots {
        if named[slot] {
            continue;
        }
        let data = &mut func.sized_stack_slots[slot];
        if data.size != u32::default() {
            data.size = u32::default();
            report.emptied_slots = report.emptied_slots.saturating_add(1);
        }
    }
}
