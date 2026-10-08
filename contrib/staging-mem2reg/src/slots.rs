//! Promotion of whole stack slots out of memory, the second promotion of the
//! pass.
//!
//! A front end keeps a scalar local in a variable and gives every local of a
//! memory layout (a tuple, an `Option`, a tagged enum) a stack slot. After
//! inlining those are the values a loop carries: the `Option<T>` an inlined
//! `Iterator::next` builds and destructures at once travels through the frame
//! on every turn. This promotion takes that round trip out.
//!
//! It asks one question per slot: does the slot's address stay inside the
//! function. A slot whose every `stack_addr` feeds only the address operand of
//! a plain `load` or `store` stays invisible to every call, every store
//! through another pointer and every unwind path, so its cells are ordinary
//! values and the memory traffic naming them is redundant. A slot that leaks
//! its address once keeps all of its memory; the decision is per slot.
//!
//! What the promotion does with an eligible slot stays small:
//!
//! - it forwards a load from a cell to the value the dominating store put
//!   there, within a block and down chains of single-predecessor blocks, where
//!   the stored value dominates the load with zero SSA construction;
//! - it drops a store whose cell every surviving load leaves unread, which
//!   holds because the slot stays inside the function;
//! - it deletes what those removals orphaned, following the operands of every
//!   instruction it removed.
//!
//! Cells match on exact offset and exact type. A partial overlap ends the
//! cell, so a slot accessed at mixed widths keeps the accesses this promotion
//! leaves to memory.

use cranelift_codegen::entity::SecondaryMap;
use cranelift_codegen::flowgraph::ControlFlowGraph;
use cranelift_codegen::ir::{
    Block, Function, Inst, InstructionData, Opcode, StackSlot, Type, Value,
    ValueDef,
};

/// The tuning choices of one slot promotion.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotOptions {
    /// The most cells one function holds forwarded values for at once.
    ///
    /// Forwarding trades a frame slot for a value that stays in a register
    /// from the store to the last load reading it, and what exhausts a
    /// register allocator is how many values want a register at one point.
    /// A function past the bound keeps every load it had; its dead stores
    /// still go, since removing a write that stays unread lengthens nothing.
    ///
    /// Absent means every forward stands.
    pub live_limit: Option<usize>,
}

/// What one slot promotion did.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotReport {
    /// How many loads gave way to the value a dominating store wrote.
    pub forwarded_loads: usize,
    /// How many stores went because every load leaves their cell unread.
    pub removed_stores: usize,
    /// The most cells holding a forwarded value at once.
    pub peak_cells: usize,
}

/// Where a value points, as far as this promotion tells.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum AddrOf {
    /// A value from outside every `stack_addr`, naming no slot.
    #[default]
    Nothing,
    /// The result of `stack_addr slot+offset`.
    Slot(StackSlot, i64),
}

/// A cell of a slot that holds a known value at one point.
#[derive(Copy, Clone, Debug)]
struct Cell {
    offset: i64,
    slot: StackSlot,
    ty: Type,
    value: Value,
}

impl Cell {
    /// Whether the cell meets the byte range `[offset, offset + size)` of
    /// `slot`.
    fn overlaps(&self, slot: StackSlot, offset: i64, size: i64) -> bool {
        self.slot == slot
            && offset < self.offset + i64::from(self.ty.bytes())
            && self.offset < offset + size
    }
}

/// The cells whose contents are known at one point of the program.
///
/// A vector, because it stays small everywhere it is read, a linear scan
/// beats hashing there, and its order keeps the promotion deterministic.
type Known = Vec<Cell>;

/// One plain access a promotion reads: the access's address and offset.
#[derive(Copy, Clone, Debug)]
struct Access {
    address: Value,
    offset: i64,
}

/// Every address this promotion reads, and every slot that escapes.
struct Slots {
    addr_of: SecondaryMap<Value, AddrOf>,
    escaped: SecondaryMap<StackSlot, bool>,
}

impl Slots {
    /// The slot and offset one plain access addresses, where that slot stays
    /// promotable.
    fn access(
        &self,
        func: &Function,
        access: Access,
    ) -> Option<(StackSlot, i64)> {
        match self.addr_of[func.dfg.resolve_aliases(access.address)] {
            AddrOf::Slot(slot, base) if !self.escaped[slot] => {
                Some((slot, base + access.offset))
            }
            AddrOf::Nothing | AddrOf::Slot(..) => None,
        }
    }
}

/// Drops every known cell the byte range `[offset, offset + size)` of `slot`
/// meets.
fn kill(known: &mut Known, slot: StackSlot, offset: i64, size: i64) {
    known.retain(|cell| !cell.overlaps(slot, offset, size));
}

/// Whether an instruction goes once its results stay unread.
///
/// Loads stay: this promotion removes what its own removals orphaned, and a
/// load it left alone stays the caller's.
fn is_pure(func: &Function, inst: Inst) -> bool {
    let opcode = func.dfg.insts[inst].opcode();
    !(opcode.can_load()
        || opcode.can_store()
        || opcode.can_trap()
        || opcode.other_side_effects()
        || opcode.is_terminator()
        || opcode.is_branch()
        || opcode.is_call()
        || opcode.is_return())
        && func.dfg.has_results(inst)
}

/// Reads every `stack_addr` result and marks every slot whose address
/// reaches an operand other than a plain access's address.
///
/// Extending loads and stores, atomics and every other memory opcode land in
/// the catch-all on purpose: this promotion reasons about whole cells of one
/// exact width, and an access of another size keeps its slot in memory.
fn slots(func: &Function) -> Slots {
    let mut addr_of: SecondaryMap<Value, AddrOf> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            if let InstructionData::StackAddr {
                stack_slot, offset, ..
            } = func.dfg.insts[inst]
            {
                let result = func.dfg.first_result(inst);
                addr_of[result] = AddrOf::Slot(stack_slot, i64::from(offset));
            }
        }
    }
    let mut escaped: SecondaryMap<StackSlot, bool> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            match func.dfg.insts[inst] {
                InstructionData::Load {
                    opcode: Opcode::Load,
                    ..
                }
                | InstructionData::StackAddr { .. } => {}
                InstructionData::Store {
                    opcode: Opcode::Store,
                    args: [stored, _],
                    ..
                } => {
                    if let AddrOf::Slot(slot, _) =
                        addr_of[func.dfg.resolve_aliases(stored)]
                    {
                        escaped[slot] = true;
                    }
                }
                _ => {
                    for value in func.dfg.inst_values(inst) {
                        if let AddrOf::Slot(slot, _) =
                            addr_of[func.dfg.resolve_aliases(value)]
                        {
                            escaped[slot] = true;
                        }
                    }
                }
            }
        }
    }
    Slots { addr_of, escaped }
}

/// Forwards loads to the stores that dominate them, and answers each
/// forwarded load beside the value it reads, with the most cells known at
/// once.
///
/// A block inherits what its predecessor knew when it has exactly one
/// predecessor, which makes the inherited definitions dominate the uses with
/// zero dominator trees; every other block starts from an empty set.
fn forward(func: &Function, slots: &Slots) -> (Vec<(Inst, Value)>, usize) {
    let cfg = ControlFlowGraph::with_function(func);
    let mut leaving: SecondaryMap<Block, Known> = SecondaryMap::new();
    let mut forwarded = Vec::new();
    let mut peak = 0_usize;
    for block in func.layout.blocks() {
        let mut sole = None;
        let mut count = 0_usize;
        for pred in cfg.pred_iter(block) {
            if sole != Some(pred.block) {
                sole = Some(pred.block);
                count += 1;
            }
        }
        let mut known = match sole {
            Some(pred) if count == 1 => leaving[pred].clone(),
            _ => Known::new(),
        };
        for inst in func.layout.block_insts(block) {
            match func.dfg.insts[inst] {
                InstructionData::Store {
                    opcode: Opcode::Store,
                    args: [stored, address],
                    offset,
                    ..
                } => {
                    let Some((slot, offset)) = slots.access(
                        func,
                        Access {
                            address,
                            offset: i64::from(offset),
                        },
                    ) else {
                        continue;
                    };
                    let ty =
                        func.dfg.value_type(func.dfg.resolve_aliases(stored));
                    kill(&mut known, slot, offset, i64::from(ty.bytes()));
                    known.push(Cell {
                        offset,
                        slot,
                        ty,
                        value: stored,
                    });
                    peak = peak.max(known.len());
                }
                InstructionData::Load {
                    opcode: Opcode::Load,
                    arg,
                    offset,
                    ..
                } => {
                    let Some((slot, offset)) = slots.access(
                        func,
                        Access {
                            address: arg,
                            offset: i64::from(offset),
                        },
                    ) else {
                        continue;
                    };
                    let result = func.dfg.first_result(inst);
                    let ty = func.dfg.value_type(result);
                    match known.iter().find(|cell| {
                        cell.slot == slot
                            && cell.offset == offset
                            && cell.ty == ty
                    }) {
                        Some(cell) => forwarded.push((inst, cell.value)),
                        // An overlapping cell matches the load here, so
                        // recording the loaded value makes a second read of
                        // the same cell redundant too.
                        None => {
                            known.push(Cell {
                                offset,
                                slot,
                                ty,
                                value: result,
                            });
                            peak = peak.max(known.len());
                        }
                    }
                }
                _ => {}
            }
        }
        leaving[block] = known;
    }
    (forwarded, peak)
}

/// Answers every store to a promotable slot whose cell every surviving load
/// leaves unread: the slot dies with the frame and its address stays inside.
fn dead_stores(func: &Function, slots: &Slots) -> Vec<Inst> {
    let mut read: SecondaryMap<StackSlot, Vec<(i64, i64)>> =
        SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            let InstructionData::Load {
                opcode: Opcode::Load,
                arg,
                offset,
                ..
            } = func.dfg.insts[inst]
            else {
                continue;
            };
            let Some((slot, offset)) = slots.access(
                func,
                Access {
                    address: arg,
                    offset: i64::from(offset),
                },
            ) else {
                continue;
            };
            let size = i64::from(
                func.dfg.value_type(func.dfg.first_result(inst)).bytes(),
            );
            read[slot].push((offset, offset + size));
        }
    }
    let mut dead = Vec::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            let InstructionData::Store {
                opcode: Opcode::Store,
                args: [stored, address],
                offset,
                ..
            } = func.dfg.insts[inst]
            else {
                continue;
            };
            let Some((slot, offset)) = slots.access(
                func,
                Access {
                    address,
                    offset: i64::from(offset),
                },
            ) else {
                continue;
            };
            let size = i64::from(
                func.dfg
                    .value_type(func.dfg.resolve_aliases(stored))
                    .bytes(),
            );
            let observed = read[slot]
                .iter()
                .any(|&(start, end)| offset < end && start < offset + size);
            if !observed {
                dead.push(inst);
            }
        }
    }
    dead
}

/// Removes what the forwarding and the dead stores orphaned, following
/// operands as they fall.
fn sweep(func: &mut Function, mut orphaned: Vec<Value>) {
    let mut uses: SecondaryMap<Value, u32> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            for value in func.dfg.inst_values(inst) {
                uses[func.dfg.resolve_aliases(value)] += 1;
            }
        }
    }
    while let Some(value) = orphaned.pop() {
        let value = func.dfg.resolve_aliases(value);
        if uses[value] != 0 {
            continue;
        }
        let ValueDef::Result(inst, _) = func.dfg.value_def(value) else {
            continue;
        };
        if func.layout.inst_block(inst).is_none() || !is_pure(func, inst) {
            continue;
        }
        if func
            .dfg
            .inst_results(inst)
            .iter()
            .any(|&result| uses[result] != 0)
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

/// Promotes every whole stack slot of `func` whose address stays inside the
/// function: forwards its loads, drops its unread stores and sweeps what
/// those removals orphaned.
///
/// The function stays as it came when it has zero sized stack slots or every
/// slot escapes.
pub fn promote_slots(func: &mut Function, options: &SlotOptions) -> SlotReport {
    let mut report = SlotReport::default();
    if func.sized_stack_slots.is_empty() {
        return report;
    }
    let slots = slots(func);
    if func
        .sized_stack_slots
        .keys()
        .all(|slot| slots.escaped[slot])
    {
        return report;
    }
    let (mut forwarded, peak) = forward(func, &slots);
    report.peak_cells = peak;
    if options.live_limit.is_some_and(|limit| peak > limit) {
        forwarded.clear();
    }
    let mut orphaned = Vec::new();
    for &(inst, value) in &forwarded {
        orphaned.extend(func.dfg.inst_values(inst));
        let result = func.dfg.first_result(inst);
        func.dfg.clear_results(inst);
        func.dfg.change_to_alias(result, value);
        func.layout.remove_inst(inst);
    }
    let dead = dead_stores(func, &slots);
    for &inst in &dead {
        orphaned.extend(func.dfg.inst_values(inst));
        func.layout.remove_inst(inst);
    }
    report.forwarded_loads = forwarded.len();
    report.removed_stores = dead.len();
    if forwarded.is_empty() && dead.is_empty() {
        return report;
    }
    sweep(func, orphaned);
    report
}
