//! Which cells of which stack slots this pass is allowed to hold in values.
//!
//! The plan answers one question per slot and one per cell of a surviving slot.
//! For the slot: does its address stay inside the address operand of plain
//! loads and stores. For the cell: is its byte range disjoint from every other
//! access to the same slot, and is its type one a value can hold.
//!
//! A slot whose address reaches anything else keeps all of its memory: a
//! call, a store of the pointer itself, an atomic, an extending load, an
//! opcode this pass does not model. The decision is per slot, never per
//! function, and a slot it declines costs the surviving slots nothing.
//!
//! Every instruction is read through [`Opcode`] and the accessors
//! `cranelift-codegen` offers on any instruction, never by naming a variant of
//! `InstructionData`. Those variants are renamed between releases; the
//! accessors are not, so this is what lets one source serve more than one
//! Cranelift.

use std::collections::{HashMap, HashSet};

use cranelift_codegen::{
    entity::SecondaryMap,
    ir::{Function, Inst, Opcode, StackSlot, Type, Value, types},
};

/// Where a value points, as far as this pass can tell.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Address {
    /// Not the result of a `stack_addr`, so it names no slot this pass owns.
    #[default]
    Elsewhere,
    /// The result of `stack_addr slot+offset`.
    Slot(StackSlot, i64),
}

/// One fixed-width location inside one stack slot.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Cell {
    pub(crate) slot: StackSlot,
    pub(crate) offset: i64,
    pub(crate) ty: Type,
}

impl Cell {
    /// How many bytes of the slot this cell covers.
    fn bytes(&self) -> i64 {
        i64::from(self.ty.bytes())
    }

    /// Whether two cells name any byte in common.
    fn overlaps(&self, other: &Self) -> bool {
        self.slot == other.slot
            && self.offset < other.offset.saturating_add(other.bytes())
            && other.offset < self.offset.saturating_add(self.bytes())
    }

    /// Whether one value can hold this cell.
    ///
    /// A vector, an integer wider than a word and every reference type are
    /// declined rather than reasoned about: the pass has to be able to answer a
    /// read no store reached, and those are the types whose answer takes more
    /// than one instruction to build.
    fn holdable(&self) -> bool {
        if self.ty.lane_type() != self.ty {
            return false;
        }
        if self.ty.is_int() {
            return self.ty.bits() <= u64::BITS;
        }
        self.ty == types::F32 || self.ty == types::F64
    }
}

/// What one instruction does to one promotable cell.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Touch {
    /// Nothing this pass rewrites.
    #[default]
    Nothing,
    /// A plain load of the cell in this column of the plan.
    Load(usize),
    /// A plain store to the cell in this column of the plan.
    Store(usize),
}

/// The cells this pass will hold in values, and where each one is touched.
pub(crate) struct Plan {
    /// One entry per promotable cell, in the order the columns are numbered.
    pub(crate) cells: Vec<Cell>,
    /// What each instruction of the function does to the plan.
    pub(crate) touches: SecondaryMap<Inst, Touch>,
}

/// The address a plain load reads through.
pub(crate) fn load_address(func: &Function, inst: Inst) -> Option<Value> {
    func.dfg.inst_args(inst).first().copied()
}

/// The value a plain store writes and the address it writes through.
pub(crate) fn store_operands(
    func: &Function,
    inst: Inst,
) -> Option<(Value, Value)> {
    let args = func.dfg.inst_args(inst);
    Some((*args.first()?, *args.get(1)?))
}

/// The byte displacement a load, a store or a `stack_addr` carries.
fn displacement(func: &Function, inst: Inst) -> Option<i64> {
    func.dfg.insts[inst].load_store_offset().map(i64::from)
}

/// Every value a `stack_addr` produced, and the cell of the slot it names.
fn addresses(func: &Function) -> SecondaryMap<Value, Address> {
    let mut map: SecondaryMap<Value, Address> = SecondaryMap::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            if func.dfg.insts[inst].opcode() != Opcode::StackAddr {
                continue;
            }
            let Some(slot) = func.dfg.insts[inst].stack_slot() else {
                continue;
            };
            let Some(offset) = displacement(func, inst) else {
                continue;
            };
            map[func.dfg.first_result(inst)] = Address::Slot(slot, offset);
        }
    }
    map
}

/// The slots whose address reaches something other than the address operand of
/// a plain load or store.
///
/// A function carrying an exception edge escapes every slot: the arguments of
/// an exceptional block call are the callee's returns and payloads, and this
/// pass has nothing to say about those, so it declines the whole function
/// in place of appending an ordinary value to one.
fn escapes(
    func: &Function,
    addresses: &SecondaryMap<Value, Address>,
) -> SecondaryMap<StackSlot, bool> {
    let mut escaped: SecondaryMap<StackSlot, bool> = SecondaryMap::new();
    let mut every = false;
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            let opcode = func.dfg.insts[inst].opcode();
            if opcode == Opcode::TryCall || opcode == Opcode::TryCallIndirect {
                every = true;
            }
            if let Some(slot) = func.dfg.insts[inst].stack_slot() {
                if opcode != Opcode::StackAddr {
                    escaped[slot] = true;
                }
            }
            match opcode {
                Opcode::StackAddr => {}
                Opcode::Load => {}
                Opcode::Store => {
                    if let Some((stored, _)) = store_operands(func, inst) {
                        if let Address::Slot(slot, _) =
                            addresses[func.dfg.resolve_aliases(stored)]
                        {
                            escaped[slot] = true;
                        }
                    }
                }
                _ => {
                    for value in func.dfg.inst_values(inst) {
                        if let Address::Slot(slot, _) =
                            addresses[func.dfg.resolve_aliases(value)]
                        {
                            escaped[slot] = true;
                        }
                    }
                }
            }
        }
    }
    if every {
        for slot in func.sized_stack_slots.keys() {
            escaped[slot] = true;
        }
    }
    escaped
}

/// The cell a plain load or store names, when its slot survived the escape
/// analysis.
fn named(
    func: &Function,
    addresses: &SecondaryMap<Value, Address>,
    escaped: &SecondaryMap<StackSlot, bool>,
    addr: Value,
    offset: i64,
    ty: Type,
) -> Option<Cell> {
    match addresses[func.dfg.resolve_aliases(addr)] {
        Address::Slot(slot, base) if !escaped[slot] => Some(Cell {
            slot,
            offset: base.checked_add(offset)?,
            ty,
        }),
        _ => None,
    }
}

/// Every cell any plain load or store of a surviving slot names, paired with
/// the instruction that named it and whether that instruction writes.
fn accesses(
    func: &Function,
    addresses: &SecondaryMap<Value, Address>,
    escaped: &SecondaryMap<StackSlot, bool>,
) -> Vec<(Inst, Cell, bool)> {
    let mut found = Vec::new();
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            let Some(offset) = displacement(func, inst) else {
                continue;
            };
            match func.dfg.insts[inst].opcode() {
                Opcode::Load => {
                    let Some(addr) = load_address(func, inst) else {
                        continue;
                    };
                    let ty = func.dfg.value_type(func.dfg.first_result(inst));
                    if let Some(cell) =
                        named(func, addresses, escaped, addr, offset, ty)
                    {
                        found.push((inst, cell, false));
                    }
                }
                Opcode::Store => {
                    let Some((stored, addr)) = store_operands(func, inst)
                    else {
                        continue;
                    };
                    let ty =
                        func.dfg.value_type(func.dfg.resolve_aliases(stored));
                    if let Some(cell) =
                        named(func, addresses, escaped, addr, offset, ty)
                    {
                        found.push((inst, cell, true));
                    }
                }
                _ => {}
            }
        }
    }
    found
}

impl Plan {
    /// Reads the function and answers which cells it may hold in values.
    ///
    /// An empty plan is the answer for a function with no sized slots, for one
    /// whose slots all escape, and for one whose every cell is declined; the
    /// caller treats all three the same way.
    pub(crate) fn build(func: &Function) -> Self {
        let empty = Self {
            cells: Vec::new(),
            touches: SecondaryMap::new(),
        };
        if func.sized_stack_slots.is_empty() {
            return empty;
        }
        let addresses = addresses(func);
        let escaped = escapes(func, &addresses);
        let accesses = accesses(func, &addresses, &escaped);

        let mut distinct: Vec<Cell> = Vec::new();
        let mut seen: HashSet<Cell> = HashSet::new();
        for (_, cell, _) in &accesses {
            if seen.insert(*cell) {
                distinct.push(*cell);
            }
        }

        let mut order: HashMap<Cell, usize> = HashMap::new();
        let mut cells: Vec<Cell> = Vec::new();
        for cell in &distinct {
            if !cell.holdable() {
                continue;
            }
            if distinct
                .iter()
                .any(|other| other != cell && other.overlaps(cell))
            {
                continue;
            }
            order.insert(*cell, cells.len());
            cells.push(*cell);
        }
        if cells.is_empty() {
            return empty;
        }

        let mut touches: SecondaryMap<Inst, Touch> = SecondaryMap::new();
        for (inst, cell, is_store) in &accesses {
            let Some(column) = order.get(cell).copied() else {
                continue;
            };
            touches[*inst] = if *is_store {
                Touch::Store(column)
            } else {
                Touch::Load(column)
            };
        }
        Self { cells, touches }
    }

    /// The same plan with only the columns `kept` names, renumbered from the
    /// left.
    ///
    /// The cells that stay keep their relative order, and every touch of a
    /// dropped cell becomes [`Touch::Nothing`], which is what leaves that
    /// cell's loads and stores where the front end put them. A column outside
    /// `kept` is dropped, so a short mask narrows to a prefix rather than
    /// reading past its end.
    pub(crate) fn restrict(&self, kept: &[bool]) -> Self {
        let mut cells: Vec<Cell> = Vec::new();
        let mut moved: Vec<Option<usize>> = Vec::new();
        for (column, cell) in self.cells.iter().enumerate() {
            if kept.get(column).copied().unwrap_or_default() {
                moved.push(Some(cells.len()));
                cells.push(*cell);
            } else {
                moved.push(None);
            }
        }
        let mut touches: SecondaryMap<Inst, Touch> = SecondaryMap::new();
        for (inst, touch) in self.touches.iter() {
            let column = match touch {
                Touch::Load(column) | Touch::Store(column) => *column,
                Touch::Nothing => continue,
            };
            let Some(Some(column)) = moved.get(column).copied() else {
                continue;
            };
            touches[inst] = match touch {
                Touch::Load(_) => Touch::Load(column),
                Touch::Store(_) => Touch::Store(column),
                Touch::Nothing => Touch::Nothing,
            };
        }
        Self { cells, touches }
    }
}
