//! The source direction: one LLVM module read into PolyASM IR.

use ::alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use ::core::{iter::successors, mem::take, slice};
use ::llvm_sys::{
    LLVMAtomicOrdering::{self, LLVMAtomicOrderingNotAtomic},
    LLVMAtomicRMWBinOp::{self, *},
    LLVMIntPredicate::{self, *},
    LLVMOpcode::{self, *},
    LLVMRealPredicate::{self, *},
    LLVMTypeKind::{self, *},
    LLVMValueKind::{self, *},
    core::*,
    prelude::{
        LLVMBasicBlockRef as Block, LLVMContextRef, LLVMModuleRef,
        LLVMTypeRef as Ty, LLVMValueRef as Node,
    },
    target::*,
};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Data, Gemm, Import,
        Instruction, Label, Matrix, Program, Record, Register, Type, Unary,
        Value,
    },
};
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{BASE, ENTRY, GLOBALS, NOWHERE, STACK, TYPES},
    width,
};

/// One scalar part of a value: its register type, its bits and the byte it
/// starts at.
type Leaf = (Type, u32, u64);

/// Reads `module` into PolyASM IR on top of `program`, whose imports, globals,
/// data and pages stand ahead of the ones the module adds.
pub(crate) fn read(module: LLVMModuleRef, program: Program) -> Result<Program> {
    // SAFETY: the module holds its layout and its lists as long as it lives.
    let layout = unsafe { LLVMGetModuleDataLayout(module) };
    let address = match pointer_size(layout) {
        4 => Type::I32,
        8 => Type::I64,
        bytes => outside!("a pointer of {bytes} bytes"),
    };
    let base = program.pages.saturating_mul(PAGE).max(BASE);
    let mut reader = Reader {
        layout,
        address,
        program,
        places: BTreeMap::new(),
        globals: BTreeMap::new(),
        end: base,
        stack: None,
        values: BTreeMap::new(),
        labels: BTreeMap::new(),
        count: 0,
        body: Vec::new(),
        frame: None,
    };
    // SAFETY: as above.
    let first = unsafe { LLVMGetFirstFunction(module) };
    let functions = walk(first, LLVMGetNextFunction);
    let functions: Vec<_> = functions.filter(|&f| defined(f) != 0).collect();
    // SAFETY: as above.
    let globals: Vec<_> =
        walk(unsafe { LLVMGetFirstGlobal(module) }, LLVMGetNextGlobal)
            .collect();
    for (place, &function) in (1..).zip(&functions) {
        reader.places.insert(function.addr(), place);
    }
    globals.iter().for_each(|&global| reader.place(global));
    globals.iter().try_for_each(|&global| reader.fill(global))?;
    functions
        .iter()
        .try_for_each(|&function| reader.record(function))?;
    if let Some(stack) = reader.stack {
        reader.end = reader.end.next_multiple_of(16) + STACK;
        let top = self::value(address, reader.end);
        reader.program.globals[self::index(stack.into())] = top;
    }
    if reader.end > base {
        let pages = reader.end.div_ceil(PAGE);
        reader.program.pages = reader.program.pages.max(pages);
    }
    Ok(reader.program)
}

/// The reader of one module.
struct Reader {
    /// The data layout of the module.
    layout: LLVMTargetDataRef,
    /// The type of every address.
    address: Type,
    /// The program the module extends.
    program: Program,
    /// The address of each datum, and of each record its ordinal plus one.
    places: BTreeMap<usize, u64>,
    /// The global of PolyASM IR of each global of `GLOBALS`.
    globals: BTreeMap<usize, u32>,
    /// The end of the data and of the stack.
    end: u64,
    /// The global holding the top of the stack, once a frame takes it.
    stack: Option<u32>,
    /// The registers of each value of the open record.
    values: BTreeMap<usize, Vec<Register>>,
    /// The label of each block of the open record.
    labels: BTreeMap<usize, Label>,
    /// The count of the registers and labels of the open record.
    count: u32,
    /// The body of the open record.
    body: Vec<Instruction>,
    /// The stack pointer, the bytes and the global of the open frame.
    frame: Option<(Register, u64, u32)>,
}

impl Reader {
    /// Places one global: a global of `GLOBALS` takes the next global of
    /// PolyASM IR, and every other global the next bytes of linear memory.
    fn place(&mut self, global: Node) {
        if space(type_of(global)) == GLOBALS {
            let index = u32::try_from(self.globals.len());
            self.globals
                .insert(global.addr(), index.unwrap_or(u32::MAX));
            return;
        }
        let ty = value_type(global);
        let align = alignment(global).max(align_of(self.layout, ty));
        let at = self.end.next_multiple_of(align.into());
        self.end = at + size_of(self.layout, ty);
        self.places.insert(global.addr(), at);
    }

    /// Writes the value one global holds on entry: a new global of PolyASM IR
    /// takes its value, and a datum other than zero its bytes.
    fn fill(&mut self, global: Node) -> Result<()> {
        let (ty, start) = (value_type(global), initializer(global));
        let zero = start.is_null()
            || matches!(
                kind(start),
                LLVMConstantAggregateZeroValueKind
                    | LLVMConstantPointerNullValueKind
                    | LLVMPoisonValueKind
                    | LLVMUndefValueValueKind
            );
        let mut numbers = Vec::new();
        if !zero {
            self.scalars(start, &mut numbers)?;
        }
        if let Some(&index) = self.globals.get(&global.addr()) {
            let [(ty, ..)] = self.leaves(ty)?[..] else {
                outside!("a global of several values")
            };
            let value = self::value(ty, numbers.first().copied().unwrap_or(0));
            if self::index(index.into()) >= self.program.globals.len() {
                self.program.globals.push(value);
            }
            return Ok(());
        }
        let Some(&at) = self.places.get(&global.addr()).filter(|_| !zero)
        else {
            return Ok(());
        };
        let mut bytes = vec![0; self::index(size_of(self.layout, ty))];
        let leaves = self.leaves(ty)?;
        for ((_, bits, offset), number) in leaves.into_iter().zip(numbers) {
            let start = self::index(offset);
            let count = self::index(bits.div_ceil(8).into());
            let number = &number.to_le_bytes()[..count];
            bytes[start..start + count].copy_from_slice(number);
        }
        self.program.data.push(Data { at, bytes });
        Ok(())
    }

    /// Reads one function into the next record.
    fn record(&mut self, function: Node) -> Result<()> {
        (self.values, self.labels) = (BTreeMap::new(), BTreeMap::new());
        (self.count, self.frame) = (0, None);
        let mut parameters = Vec::new();
        for k in 0..params(function) {
            let parameter = param(function, k);
            let registers = self.registers(type_of(parameter))?;
            parameters.extend_from_slice(&registers);
            self.values.insert(parameter.addr(), registers);
        }
        let results = self.leaves(returns(value_type(function)))?;
        let results = results.iter().map(|&(ty, ..)| ty).collect();
        // SAFETY: the function lists its blocks as long as the module lives.
        let blocks = unsafe { LLVMGetFirstBasicBlock(function) };
        let blocks: Vec<_> = walk(blocks, LLVMGetNextBasicBlock).collect();
        let (mut frame, mut slots) = (0_u64, Vec::new());
        for &block in &blocks {
            for node in self::instructions(block) {
                let registers = self.registers(type_of(node))?;
                self.values.insert(node.addr(), registers);
                if opcode(node) != LLVMAlloca {
                    continue;
                }
                let count = operand(node, 0);
                if kind(count) != LLVMConstantIntValueKind {
                    outside!("a frame sized at run time")
                }
                let at = frame.next_multiple_of(alignment(node).into());
                frame =
                    at + size_of(self.layout, allocated(node)) * zext(count);
                slots.push((node, at));
            }
        }
        if frame > 0 {
            self.open(frame.next_multiple_of(16), slots);
        }
        for block in blocks {
            let label = self.label(block);
            self.push(Instruction::Label(label));
            for node in self::instructions(block) {
                if opcode(node) != LLVMPHI {
                    self.instruction(node)?;
                }
            }
        }
        let (name, body) = (self::name(function), take(&mut self.body));
        if name == ENTRY {
            let ordinal = u32::try_from(self.program.records.len());
            self.program.entry = ordinal.ok();
        }
        let record = Record {
            name,
            parameters,
            results,
            body,
        };
        self.program.records.push(record);
        Ok(())
    }

    /// Opens a frame of `size` bytes below the stack pointer, each slot of
    /// the frame at its offset.
    fn open(&mut self, size: u64, slots: Vec<(Node, u64)>) {
        let ty = self.address;
        let global = *self.stack.get_or_insert_with(|| {
            self.program.globals.push(self::value(ty, 0));
            let index = u32::try_from(self.program.globals.len() - 1);
            index.unwrap_or(u32::MAX)
        });
        let sp = self.fresh(ty);
        self.push(Instruction::GlobalGet { to: sp, global });
        let bytes = self.constant(ty, size);
        self.op(Binary::Sub, sp, sp, bytes);
        self.push(Instruction::GlobalSet { global, from: sp });
        for (node, at) in slots {
            let at = self.constant(ty, at);
            self.op(Binary::Add, self.values[&node.addr()][0], sp, at);
        }
        self.frame = Some((sp, size, global));
    }

    /// Reads one instruction other than a phi.
    fn instruction(&mut self, node: Node) -> Result<()> {
        let results = self.values.get(&node.addr()).cloned();
        let results = results.unwrap_or_default();
        let to = results.first().copied().unwrap_or(NOWHERE);
        let (code, nth) = (opcode(node), |k| operand(node, k));
        let bits = self.bits(type_of(node));
        let wide = |reader: &Self| reader.bits(type_of(nth(0)));
        match code {
            LLVMRet => {
                let mut values = Vec::new();
                if operands(node) > 0 {
                    values = self.get(nth(0))?;
                }
                if let Some((sp, size, global)) = self.frame {
                    let size = self.constant(self.address, size);
                    let from = self.binary(Binary::Add, sp, size);
                    self.push(Instruction::GlobalSet { global, from });
                }
                self.push(Instruction::Return(values));
            }
            LLVMCondBr | LLVMSwitch | LLVMUncondBr => self.transfer(node)?,
            LLVMUnreachable if self.body.last() == Some(&Instruction::Trap) => {
            }
            LLVMUnreachable => self.push(Instruction::Trap),
            LLVMICmp => {
                let (op, signed) = self::predicate(icmp(node));
                let a = self.one(nth(0))?;
                let b = self.one(nth(1))?;
                let (a, b) = self.signs(a, b, wide(self), signed);
                self.push(Instruction::Compare { op, to, a, b });
            }
            LLVMFCmp => self.fcmp(node, to)?,
            LLVMFNeg => {
                let from = self.one(nth(0))?;
                self.unary(Unary::Neg, to, from);
            }
            LLVMSelect => {
                let condition = self.one(nth(0))?;
                let then = self.get(nth(1))?;
                let otherwise = self.get(nth(2))?;
                for (k, &to) in results.iter().enumerate() {
                    self.select(Some(to), condition, then[k], otherwise[k]);
                }
            }
            LLVMIntToPtr | LLVMPtrToAddr | LLVMPtrToInt | LLVMSExt
            | LLVMTrunc | LLVMZExt => {
                let from = self.one(nth(0))?;
                self.resize(to, from, wide(self), code == LLVMSExt);
                self.mask(to, bits);
            }
            LLVMFPExt | LLVMFPToSI | LLVMFPToUI | LLVMFPTrunc | LLVMSIToFP
            | LLVMUIToFP => {
                let mut from = self.one(nth(0))?;
                let op = match code {
                    LLVMFPExt => Convert::Promote,
                    LLVMFPToSI => Convert::TruncS,
                    LLVMFPToUI => Convert::TruncU,
                    LLVMFPTrunc => Convert::Demote,
                    LLVMSIToFP => Convert::FloatS,
                    _ => Convert::FloatU,
                };
                if op == Convert::FloatS {
                    from = self.sign(from, wide(self));
                }
                self.convert(op, to, from);
                self.mask(to, bits);
            }
            LLVMAddrSpaceCast | LLVMBitCast | LLVMFreeze => {
                for (&to, from) in results.iter().zip(self.get(nth(0))?) {
                    if to.ty == from.ty {
                        self.copy(to, from);
                    } else {
                        self.convert(Convert::Reinterpret, to, from);
                    }
                }
            }
            LLVMAlloca => {}
            LLVMLoad | LLVMStore => self.access(node, results)?,
            LLVMGetElementPtr => {
                let indices = (1..operands(node)).map(nth);
                let (offset, steps) = self.steps(source(node), indices);
                let mut at = self.one(nth(0))?;
                for (index, size) in steps {
                    let width = self.bits(type_of(index));
                    let from = self.one(index)?;
                    let mut step = self.widen(from, width, true, self.address);
                    if size != 1 {
                        let size = self.constant(self.address, size);
                        step = self.binary(Binary::Mul, step, size);
                    }
                    at = self.binary(Binary::Add, at, step);
                }
                if offset == 0 {
                    self.copy(to, at);
                } else {
                    let offset = self.constant(self.address, offset);
                    self.op(Binary::Add, to, at, offset);
                }
            }
            LLVMExtractValue | LLVMInsertValue => {
                let mut from = self.get(nth(0))?;
                let start =
                    self.start(type_of(nth(0)), &self::indices(node))?;
                let mut skip = start;
                if code == LLVMInsertValue {
                    let value = self.get(nth(1))?;
                    from.splice(start..start + value.len(), value);
                    skip = 0;
                }
                for (&to, &from) in results.iter().zip(&from[skip..]) {
                    self.copy(to, from);
                }
            }
            LLVMAtomicCmpXchg | LLVMAtomicRMW => {
                let address = self.one(nth(0))?;
                let value = self.one(nth(1))?;
                let width = self.bits(type_of(nth(1)));
                let access = self::access(address, 0, width, true)?;
                if code == LLVMAtomicCmpXchg {
                    let replacement = self.one(nth(2))?;
                    let flag = results[1];
                    self.push(Instruction::Exchange {
                        to,
                        access,
                        expected: value,
                        replacement,
                    });
                    let op = Compare::Eq;
                    self.push(Instruction::Compare {
                        op,
                        to: flag,
                        a: to,
                        b: value,
                    });
                    return Ok(());
                }
                let op = match rmw(node) {
                    LLVMAtomicRMWBinOpAdd => Atomic::Add,
                    LLVMAtomicRMWBinOpAnd => Atomic::And,
                    LLVMAtomicRMWBinOpOr => Atomic::Or,
                    LLVMAtomicRMWBinOpSub => Atomic::Sub,
                    LLVMAtomicRMWBinOpXchg => Atomic::Swap,
                    LLVMAtomicRMWBinOpXor => Atomic::Xor,
                    other => outside!("the atomic {other:?}"),
                };
                self.push(Instruction::Atomic {
                    op,
                    to,
                    access,
                    value,
                });
            }
            LLVMFence => self.push(Instruction::Fence),
            LLVMCall => self.call(node, &results)?,
            code => {
                let (op, signed, wraps) = match code {
                    LLVMAdd | LLVMFAdd => (Binary::Add, false, true),
                    LLVMAnd => (Binary::And, false, false),
                    LLVMAShr => (Binary::ShrS, true, true),
                    LLVMFDiv => (Binary::Div, false, false),
                    LLVMFMul | LLVMMul => (Binary::Mul, false, true),
                    LLVMFSub | LLVMSub => (Binary::Sub, false, true),
                    LLVMLShr => (Binary::ShrU, false, false),
                    LLVMOr => (Binary::Or, false, false),
                    LLVMSDiv => (Binary::DivS, true, true),
                    LLVMShl => (Binary::Shl, false, true),
                    LLVMSRem => (Binary::RemS, true, true),
                    LLVMUDiv => (Binary::DivU, false, false),
                    LLVMURem => (Binary::RemU, false, false),
                    LLVMXor => (Binary::Xor, false, false),
                    other => outside!("the instruction {other:?}"),
                };
                let a = self.one(nth(0))?;
                let b = self.one(nth(1))?;
                let (a, b) = self.signs(a, b, bits, signed);
                self.op(op, to, a, b);
                if wraps {
                    self.mask(to, bits);
                }
            }
        }
        Ok(())
    }

    /// Reads one load or store: of a global of PolyASM IR, or of linear
    /// memory, each scalar part at its offset.
    fn access(&mut self, node: Node, to: Vec<Register>) -> Result<()> {
        let load = opcode(node) == LLVMLoad;
        let (pointer, value) = match load {
            true => (operand(node, 0), node),
            false => (operand(node, 1), operand(node, 0)),
        };
        let registers = if load { to } else { self.get(value)? };
        if let Some(&global) = self.globals.get(&pointer.addr()) {
            let (to, from) = (registers[0], registers[0]);
            self.push(match load {
                true => Instruction::GlobalGet { to, global },
                false => Instruction::GlobalSet { global, from },
            });
            return Ok(());
        }
        let address = self.one(pointer)?;
        let atomic = ordering(node) != LLVMAtomicOrderingNotAtomic;
        let leaves = self.leaves(type_of(value))?;
        for (register, (_, bits, offset)) in registers.into_iter().zip(leaves) {
            let access = self::access(address, offset, bits, atomic)?;
            let (to, from, signed) = (register, register, false);
            self.push(match load {
                true => Instruction::Load { to, access, signed },
                false => Instruction::Store { from, access },
            });
        }
        Ok(())
    }

    /// Reads one float comparison into `to`: the comparison it names, or
    /// with the unordered pairs, negated where it names the complement.
    fn fcmp(&mut self, node: Node, to: Register) -> Result<()> {
        let (base, unordered, negate) = match fcmp(node) {
            LLVMRealOEQ => (Some(Compare::Eq), false, false),
            LLVMRealOGE => (Some(Compare::Ge), false, false),
            LLVMRealOGT => (Some(Compare::Gt), false, false),
            LLVMRealOLE => (Some(Compare::Le), false, false),
            LLVMRealOLT => (Some(Compare::Lt), false, false),
            LLVMRealONE => (Some(Compare::Eq), true, true),
            LLVMRealORD => (None, true, true),
            LLVMRealPredicateFalse => (None, false, false),
            LLVMRealPredicateTrue => (None, false, true),
            LLVMRealUEQ => (Some(Compare::Eq), true, false),
            LLVMRealUGE => (Some(Compare::Lt), false, true),
            LLVMRealUGT => (Some(Compare::Le), false, true),
            LLVMRealULE => (Some(Compare::Gt), false, true),
            LLVMRealULT => (Some(Compare::Ge), false, true),
            LLVMRealUNE => (Some(Compare::Ne), false, false),
            LLVMRealUNO => (None, true, false),
        };
        let a = self.one(operand(node, 0))?;
        let b = self.one(operand(node, 1))?;
        let mut flag = match base {
            Some(op) => self.compare(op, a, b),
            None => self.constant(Type::I32, 0),
        };
        if unordered {
            let x = self.compare(Compare::Ne, a, a);
            let y = self.compare(Compare::Ne, b, b);
            let either = self.binary(Binary::Or, x, y);
            flag = self.binary(Binary::Or, flag, either);
        }
        if negate {
            let one = self.constant(Type::I32, 1);
            flag = self.binary(Binary::Xor, flag, one);
        }
        self.copy(to, flag);
        Ok(())
    }

    /// Reads one branch or switch, and the moves of every phi it reaches.
    fn transfer(&mut self, node: Node) -> Result<()> {
        let mut stubs = Vec::new();
        let mut edge =
            |reader: &mut Self, k| reader.edge(successor(node, k), &mut stubs);
        match opcode(node) {
            LLVMUncondBr => {
                let to = edge(self, 0);
                self.push(Instruction::Jump(to));
            }
            LLVMCondBr => {
                let condition = self.one(condition(node))?;
                let to = edge(self, 0);
                let otherwise = edge(self, 1);
                self.push(Instruction::Branch { condition, to });
                self.push(Instruction::Jump(otherwise));
            }
            _ => {
                let index = self.one(operand(node, 0))?;
                let default = edge(self, 0);
                let mut cases = Vec::new();
                for k in 1..successors_count(node) {
                    cases.push((zext(case(node, k)), edge(self, k)));
                }
                self.switch(index, &cases, default);
            }
        }
        // SAFETY: every instruction stands inside its block.
        let from = unsafe { LLVMGetInstructionParent(node) };
        for (stub, block) in stubs {
            self.push(Instruction::Label(stub));
            let mut moves = Vec::new();
            for phi in self::instructions(block) {
                if opcode(phi) != LLVMPHI {
                    break;
                }
                let mut ks = 0..incomings(phi);
                let Some(k) = ks.find(|&k| incoming_block(phi, k) == from)
                else {
                    bail!(InvalidData, "a phi lacks its incoming value")
                };
                let targets = self.values[&phi.addr()].clone();
                for (to, from) in
                    targets.into_iter().zip(self.get(incoming(phi, k))?)
                {
                    let temporary = self.fresh(from.ty);
                    self.copy(temporary, from);
                    moves.push((to, temporary));
                }
            }
            for (to, from) in moves {
                self.copy(to, from);
            }
            let label = self.label(block);
            self.push(Instruction::Jump(label));
        }
        Ok(())
    }

    /// Transfers to the landing of `index` among `cases`, or to `default`:
    /// through one table where the cases stand dense, and through one
    /// comparison each elsewhere.
    fn switch(
        &mut self,
        index: Register,
        cases: &[(u64, Label)],
        default: Label,
    ) {
        let low = cases.iter().map(|&(value, _)| value).min().unwrap_or(0);
        let span = cases.iter().map(|&(value, _)| value - low).max();
        let count = u64::try_from(cases.len()).unwrap_or(0);
        if let Some(span) = span.filter(|&span| span < 2 * count) {
            let mut targets = vec![default; self::index(span + 1)];
            for &(value, to) in cases {
                targets[self::index(value - low)] = to;
            }
            let low = self.constant(index.ty, low);
            let index = self.binary(Binary::Sub, index, low);
            self.push(Instruction::Switch {
                index,
                targets,
                default,
            });
            return;
        }
        for &(value, to) in cases {
            let value = self.constant(index.ty, value);
            let condition = self.compare(Compare::Eq, index, value);
            self.push(Instruction::Branch { condition, to });
        }
        self.push(Instruction::Jump(default));
    }

    /// Answers the landing of a transfer to `block`: the label of the block,
    /// or a stub that moves the values of its phis first.
    fn edge(&mut self, block: Block, stubs: &mut Vec<(Label, Block)>) -> Label {
        let first = self::instructions(block).next();
        if first.is_none_or(|first| opcode(first) != LLVMPHI) {
            return self.label(block);
        }
        stubs.push((Label(self.number()), block));
        stubs[stubs.len() - 1].0
    }

    /// Reads one call: of an intrinsic, of a row, of a record, of an import,
    /// or through a register.
    fn call(&mut self, node: Node, to: &[Register]) -> Result<()> {
        let callee = called(node);
        let count = arguments(node);
        let nodes: Vec<_> = (0..count).map(|k| operand(node, k)).collect();
        let function = kind(callee) == LLVMFunctionValueKind;
        let name = self::name(callee);
        if function && intrinsic(callee) != 0 {
            return self.intrinsic(node, &name, &nodes, to);
        }
        if let (true, Some(row)) = (function, name.strip_prefix("polyasm.")) {
            let row = row.split('.').next().unwrap_or_default();
            return self.row(row, &nodes, to);
        }
        let mut arguments = Vec::new();
        for &node in &nodes {
            arguments.extend(self.get(node)?);
        }
        let results = to.to_vec();
        let place = self.places.get(&callee.addr()).copied();
        let call = match (function, place) {
            (true, Some(place)) => {
                let record = u32::try_from(place - 1).unwrap_or(u32::MAX);
                Instruction::Call {
                    record,
                    arguments,
                    results,
                }
            }
            (true, None) => {
                let import = self.import(callee)?;
                Instruction::Host {
                    import,
                    arguments,
                    results,
                }
            }
            (false, _) => {
                let place = self.one(callee)?;
                let one = self.constant(place.ty, 1);
                let callee = self.binary(Binary::Sub, place, one);
                Instruction::CallIndirect {
                    callee,
                    arguments,
                    results,
                }
            }
        };
        self.push(call);
        Ok(())
    }

    /// Answers the import of one declaration, adding it on its first call.
    fn import(&mut self, function: Node) -> Result<u32> {
        let name = self::name(function);
        let imports = &self.program.imports;
        let found = imports.iter().position(|each| each.name == name);
        if let Some(index) = found {
            return Ok(u32::try_from(index).unwrap_or(u32::MAX));
        }
        let mut parameters = Vec::new();
        for k in 0..params(function) {
            let leaves = self.leaves(type_of(param(function, k)))?;
            parameters.extend(leaves.iter().map(|&(ty, ..)| ty));
        }
        let results = self.leaves(returns(value_type(function)))?;
        let results = results.iter().map(|&(ty, ..)| ty).collect();
        let import = Import {
            name,
            parameters,
            results,
        };
        self.program.imports.push(import);
        self.import(function)
    }

    /// Reads one call of a declaration named `polyasm.<row>`, its leading
    /// operands the ordinals of the row and the others its registers.
    fn row(
        &mut self,
        name: &str,
        nodes: &[Node],
        to: &[Register],
    ) -> Result<()> {
        let fixed = if name == "gemm" {
            1
        } else {
            crate::ordinals(name)
        };
        let (ordinals, operands) = nodes.split_at(fixed.min(nodes.len()));
        let ordinals: Vec<_> =
            ordinals.iter().map(|&n| self::count(n)).collect();
        let mut registers = Vec::new();
        for &operand in operands {
            registers.push(self.one(operand)?);
        }
        let rows = (name, &ordinals[..], &registers[..]);
        if let ("gemm", &[element], &[rows, columns, depth, ref matrices @ ..]) =
            rows
            && let &[a, sa, b, sb, c, sc] = matrices
        {
            let element = crate::pick(&TYPES, element)?;
            let matrix = |(address, stride)| Matrix { address, stride };
            let [a, b, c] = [(a, sa), (b, sb), (c, sc)].map(matrix);
            let gemm = Gemm {
                element,
                rows,
                columns,
                depth,
                a,
                b,
                c,
            };
            self.push(Instruction::Gemm(gemm));
            return Ok(());
        }
        let answer = to.first().copied();
        for row in crate::decode(name, &ordinals, &registers, answer)? {
            self.push(row);
        }
        Ok(())
    }

    /// Reads one call of an LLVM intrinsic over its operands other than its
    /// constant flags.
    fn intrinsic(
        &mut self,
        node: Node,
        name: &str,
        nodes: &[Node],
        results: &[Register],
    ) -> Result<()> {
        let mut parts = name.split('.').skip(1);
        let head = parts.next().unwrap_or_default();
        let tail = parts.next().unwrap_or_default();
        if matches!(
            (head, tail),
            ("assume" | "dbg" | "donothing" | "invariant", _)
                | ("lifetime" | "sideeffect" | "var", _)
                | ("experimental", "noalias")
        ) {
            return Ok(());
        }
        let mut operands = Vec::new();
        for &each in nodes {
            let flag = kind(each) == LLVMConstantIntValueKind;
            if !flag || self.bits(type_of(each)) > 1 {
                operands.push(self.one(each)?);
            }
        }
        let bits = nodes.first().map_or(0, |&n| self.bits(type_of(n)));
        let result = self.bits(type_of(node));
        let signed = head.starts_with('s');
        let to = results.first().copied().unwrap_or(NOWHERE);
        match (head, tail, &operands[..]) {
            ("debugtrap" | "trap" | "ubsantrap", ..) => {
                self.push(Instruction::Trap);
            }
            (
                "expect" | "launder" | "strip" | "threadlocal",
                _,
                &[from, ..],
            )
            | ("ptr", "annotation", &[from, ..]) => self.copy(to, from),
            ("memcpy" | "memmove" | "memset", _, &[at, from, count]) => {
                let width = self.bits(type_of(nodes[2]));
                let length = self.widen(count, width, false, self.address);
                self.push(match head {
                    "memset" => Instruction::MemoryFill {
                        to: at,
                        value: from,
                        length,
                    },
                    _ => Instruction::MemoryCopy {
                        to: at,
                        from,
                        length,
                    },
                });
            }
            ("exp", _, &[from]) => self.push(Instruction::Exp { to, from }),
            ("ceil" | "fabs" | "floor" | "nearbyint", _, &[from])
            | ("rint" | "roundeven" | "sqrt" | "trunc", _, &[from]) => {
                let op = match head {
                    "ceil" => Unary::Ceil,
                    "fabs" => Unary::Abs,
                    "floor" => Unary::Floor,
                    "sqrt" => Unary::Sqrt,
                    "trunc" => Unary::Trunc,
                    _ => Unary::Nearest,
                };
                self.unary(op, to, from);
            }
            ("copysign" | "maximum" | "maximumnum" | "maxnum", _, &[a, b])
            | ("minimum" | "minimumnum" | "minnum", _, &[a, b]) => {
                let op = match head {
                    "copysign" => Binary::Copysign,
                    _ if head.starts_with("max") => Binary::Max,
                    _ => Binary::Min,
                };
                if !head.ends_with("num") {
                    self.op(op, to, a, b);
                    return Ok(());
                }
                let both = self.binary(op, a, b);
                let condition = self.compare(Compare::Ne, a, a);
                let otherwise = self.select(None, condition, b, both);
                let condition = self.compare(Compare::Ne, b, b);
                self.select(Some(to), condition, a, otherwise);
            }
            ("fmuladd", _, &[a, b, c]) => {
                let product = self.binary(Binary::Mul, a, b);
                self.op(Binary::Add, to, product, c);
            }
            ("fptosi" | "fptoui", "sat", &[from]) => {
                let signed = head == "fptosi";
                let op = match signed {
                    true => Convert::TruncSatS,
                    false => Convert::TruncSatU,
                };
                if result == width(to.ty) {
                    self.convert(op, to, from);
                    return Ok(());
                }
                let wide = self.fresh(Type::I64);
                self.convert(op, wide, from);
                let half = 1_u64 << (result - 1);
                let low = if signed { half.wrapping_neg() } else { 0 };
                let high = if signed { half - 1 } else { self::ones(result) };
                let (above, below) = self::orders(signed);
                let high = self.constant(Type::I64, high);
                let condition = self.compare(above, wide, high);
                let clamped = self.select(None, condition, high, wide);
                let low = self.constant(Type::I64, low);
                let condition = self.compare(below, clamped, low);
                let clamped = self.select(None, condition, low, clamped);
                self.resize(to, clamped, 64, false);
                self.mask(to, result);
            }
            ("ctlz" | "ctpop" | "cttz", _, &[a]) => {
                let extra = width(a.ty) - bits;
                let mut from = a;
                if head == "cttz" && extra > 0 {
                    let stop = self.constant(a.ty, 1 << bits);
                    from = self.binary(Binary::Or, a, stop);
                }
                let op = match head {
                    "ctlz" => Unary::Clz,
                    "ctpop" => Unary::Popcnt,
                    _ => Unary::Ctz,
                };
                self.unary(op, to, from);
                if head == "ctlz" && extra > 0 {
                    let extra = self.constant(a.ty, extra.into());
                    self.op(Binary::Sub, to, to, extra);
                }
            }
            ("bswap", _, &[a]) => {
                let mut sum = self.constant(a.ty, 0);
                let byte = self.constant(a.ty, 0xff);
                for k in (0..bits).step_by(8) {
                    let down = self.constant(a.ty, k.into());
                    let up = self.constant(a.ty, (bits - 8 - k).into());
                    let part = self.binary(Binary::ShrU, a, down);
                    let part = self.binary(Binary::And, part, byte);
                    let part = self.binary(Binary::Shl, part, up);
                    sum = self.binary(Binary::Or, sum, part);
                }
                self.copy(to, sum);
            }
            ("fshl" | "fshr", _, &[a, b, c]) => {
                let left = head == "fshl";
                if nodes[0] == nodes[1] && bits == width(a.ty) {
                    let op = if left { Binary::Rotl } else { Binary::Rotr };
                    self.op(op, to, a, c);
                    return Ok(());
                }
                let size = self.constant(a.ty, bits.into());
                let one = self.constant(a.ty, 1);
                let last = self.constant(a.ty, (bits - 1).into());
                let shift = self.binary(Binary::RemU, c, size);
                let rest = self.binary(Binary::Sub, last, shift);
                let (high, low) = if left {
                    let low = self.binary(Binary::ShrU, b, one);
                    let low = self.binary(Binary::ShrU, low, rest);
                    (self.binary(Binary::Shl, a, shift), low)
                } else {
                    let high = self.binary(Binary::Shl, a, one);
                    let high = self.binary(Binary::Shl, high, rest);
                    (high, self.binary(Binary::ShrU, b, shift))
                };
                self.op(Binary::Or, to, high, low);
                self.mask(to, bits);
            }
            ("abs", _, &[a]) => {
                let x = self.sign(a, bits);
                let zero = self.constant(x.ty, 0);
                let negative = self.binary(Binary::Sub, zero, x);
                let condition = self.compare(Compare::LtS, x, zero);
                self.select(Some(to), condition, negative, x);
                self.mask(to, bits);
            }
            (
                "scmp" | "smax" | "smin" | "ucmp" | "umax" | "umin",
                _,
                &[a, b],
            ) => {
                let (x, y) = self.signs(a, b, bits, signed);
                let (above, below) = self::orders(signed);
                if head.ends_with("cmp") {
                    let high = self.compare(above, x, y);
                    let low = self.compare(below, x, y);
                    let order = self.binary(Binary::Sub, high, low);
                    self.resize(to, order, 32, true);
                    self.mask(to, result);
                } else {
                    let op = if head.ends_with("max") { above } else { below };
                    let condition = self.compare(op, x, y);
                    self.select(Some(to), condition, a, b);
                }
            }
            ("sadd" | "ssub" | "uadd" | "usub", "sat", &[a, b])
            | ("sadd" | "ssub" | "uadd" | "usub", "with", &[a, b])
            | ("smul" | "umul", "with", &[a, b]) => {
                let op = match &head[1..] {
                    "add" => Binary::Add,
                    "sub" => Binary::Sub,
                    _ => Binary::Mul,
                };
                if tail == "with" {
                    let flag = self.overflow(op, signed, a, b, bits, to)?;
                    self.copy(results[1], flag);
                    return Ok(());
                }
                let value = self.fresh(a.ty);
                let flag = self.overflow(op, signed, a, b, bits, value)?;
                let limit = if signed {
                    let x = self.sign(a, bits);
                    let zero = self.constant(a.ty, 0);
                    let negative = self.compare(Compare::LtS, x, zero);
                    let low = self.constant(a.ty, 1 << (bits - 1));
                    let high = self.constant(a.ty, (1 << (bits - 1)) - 1);
                    self.select(None, negative, low, high)
                } else {
                    let all = u64::from(op == Binary::Add) * self::ones(bits);
                    self.constant(a.ty, all)
                };
                self.select(Some(to), flag, limit, value);
            }
            _ => outside!("the intrinsic {name}"),
        }
        Ok(())
    }

    /// Writes `op` of `a` and `b`, integers of `bits` bits, into `to`, and
    /// answers the register that holds `1` where the operation overflows.
    fn overflow(
        &mut self,
        op: Binary,
        signed: bool,
        a: Register,
        b: Register,
        bits: u32,
        to: Register,
    ) -> Result<Register> {
        if bits < 64 && (op != Binary::Mul || bits <= 32) {
            let x = self.widen(a, bits, signed, Type::I64);
            let y = self.widen(b, bits, signed, Type::I64);
            let full = self.binary(op, x, y);
            self.resize(to, full, 64, false);
            self.mask(to, bits);
            let back = self.widen(to, bits, signed, Type::I64);
            return Ok(self.compare(Compare::Ne, full, back));
        }
        self.op(op, to, a, b);
        self.mask(to, bits);
        let zero = self.constant(a.ty, 0);
        Ok(match (op, signed) {
            (Binary::Add, false) => self.compare(Compare::LtU, to, a),
            (Binary::Sub, false) => self.compare(Compare::LtU, a, b),
            (Binary::Mul, false) => {
                let empty = self.compare(Compare::Eq, a, zero);
                let one = self.constant(a.ty, 1);
                let divisor = self.select(None, empty, one, a);
                let quotient = self.binary(Binary::DivU, to, divisor);
                let wrong = self.compare(Compare::Ne, quotient, b);
                let filled = self.compare(Compare::Ne, a, zero);
                self.binary(Binary::And, wrong, filled)
            }
            (Binary::Mul, true) => outside!("a signed product of {bits} bits"),
            _ => {
                let x = self.binary(Binary::Xor, a, to);
                let y = match op {
                    Binary::Add => self.binary(Binary::Xor, b, to),
                    _ => self.binary(Binary::Xor, a, b),
                };
                let both = self.binary(Binary::And, x, y);
                self.compare(Compare::LtS, both, zero)
            }
        })
    }

    /// Answers the leaf the indices of an aggregate of `ty` start at.
    fn start(&self, mut ty: Ty, indices: &[u32]) -> Result<usize> {
        let mut start = 0;
        for &index in indices {
            if type_kind(ty) == LLVMStructTypeKind {
                for k in 0..index {
                    start += self.leaves(field(ty, k))?.len();
                }
                ty = field(ty, index);
            } else {
                ty = element(ty);
                start += self.leaves(ty)?.len() * self::index(index.into());
            }
        }
        Ok(start)
    }

    /// Walks the indices of an address over `ty`: answers the bytes the
    /// constant indices add, and each other index with the bytes of one step.
    fn steps(
        &self,
        mut ty: Ty,
        indices: impl Iterator<Item = Node>,
    ) -> (u64, Vec<(Node, u64)>) {
        let (mut offset, mut steps) = (0_u64, Vec::new());
        for (k, index) in indices.enumerate() {
            if k > 0 && type_kind(ty) == LLVMStructTypeKind {
                let at = u32::try_from(zext(index)).unwrap_or(u32::MAX);
                offset = offset.wrapping_add(offset_of(self.layout, ty, at));
                ty = field(ty, at);
                continue;
            }
            if k > 0 {
                ty = element(ty);
            }
            let size = size_of(self.layout, ty);
            if kind(index) != LLVMConstantIntValueKind {
                steps.push((index, size));
                continue;
            }
            let step = sext(index).cast_unsigned().wrapping_mul(size);
            offset = offset.wrapping_add(step);
        }
        (offset, steps)
    }

    /// Answers the scalar parts of `ty` from its first byte on.
    fn leaves(&self, ty: Ty) -> Result<Vec<Leaf>> {
        let mut leaves = Vec::new();
        self.leaf(ty, 0, &mut leaves)?;
        Ok(leaves)
    }

    /// Adds the scalar parts of `ty` from the byte `offset` on to `leaves`.
    fn leaf(&self, ty: Ty, offset: u64, leaves: &mut Vec<Leaf>) -> Result<()> {
        let bits = self.bits(ty);
        let scalar = match type_kind(ty) {
            LLVMVoidTypeKind => return Ok(()),
            LLVMIntegerTypeKind if bits <= 32 => Type::I32,
            LLVMIntegerTypeKind if bits <= 64 => Type::I64,
            LLVMFloatTypeKind => Type::F32,
            LLVMDoubleTypeKind => Type::F64,
            LLVMPointerTypeKind => self.address,
            LLVMStructTypeKind => {
                for k in 0..fields(ty) {
                    let at = offset + offset_of(self.layout, ty, k);
                    self.leaf(field(ty, k), at, leaves)?;
                }
                return Ok(());
            }
            LLVMArrayTypeKind => {
                let size = size_of(self.layout, element(ty));
                for k in 0..length(ty) {
                    self.leaf(element(ty), offset + k * size, leaves)?;
                }
                return Ok(());
            }
            other => outside!("a value of {other:?}"),
        };
        leaves.push((scalar, bits, offset));
        Ok(())
    }

    /// Answers the bits one scalar of `ty` spans.
    fn bits(&self, ty: Ty) -> u32 {
        match type_kind(ty) {
            LLVMIntegerTypeKind => int_width(ty),
            LLVMFloatTypeKind => 32,
            LLVMPointerTypeKind => width(self.address),
            _ => 64,
        }
    }

    /// Adds the bits of each scalar part of constant `node` to `numbers`.
    fn scalars(&self, node: Node, numbers: &mut Vec<u64>) -> Result<()> {
        let ty = type_of(node);
        let count = match type_kind(ty) {
            LLVMStructTypeKind => fields(ty),
            LLVMArrayTypeKind => u32::try_from(length(ty)).unwrap_or(u32::MAX),
            _ => {
                numbers.push(self.scalar(node)?);
                return Ok(());
            }
        };
        let mut each = |k| self.scalars(aggregate(node, k), numbers);
        (0..count).try_for_each(&mut each)
    }

    /// Answers the bits of scalar constant `node`.
    fn scalar(&self, node: Node) -> Result<u64> {
        let (ty, nth) = (type_of(node), |k| operand(node, k));
        let bits = self.bits(ty);
        let number = match kind(node) {
            LLVMConstantIntValueKind => zext(node),
            LLVMConstantFPValueKind => {
                let ty = int_type(type_context(ty), bits);
                zext(bitcast(node, ty))
            }
            LLVMConstantPointerNullValueKind
            | LLVMPoisonValueKind
            | LLVMUndefValueValueKind => 0,
            LLVMFunctionValueKind | LLVMGlobalVariableValueKind => {
                let Some(&place) = self.places.get(&node.addr()) else {
                    outside!("the address of {}", self::name(node))
                };
                place
            }
            LLVMGlobalAliasValueKind => self.scalar(aliasee(node))?,
            LLVMConstantExprValueKind => match const_opcode(node) {
                LLVMGetElementPtr => {
                    let indices = (1..operands(node)).map(nth);
                    let (offset, steps) = self.steps(source(node), indices);
                    if !steps.is_empty() {
                        outside!("a constant address of a computed index")
                    }
                    self.scalar(nth(0))?.wrapping_add(offset)
                }
                code @ (LLVMAdd | LLVMMul | LLVMSub | LLVMXor) => {
                    let a = self.scalar(nth(0))?;
                    let b = self.scalar(nth(1))?;
                    match code {
                        LLVMAdd => a.wrapping_add(b),
                        LLVMMul => a.wrapping_mul(b),
                        LLVMSub => a.wrapping_sub(b),
                        _ => a ^ b,
                    }
                }
                LLVMAddrSpaceCast | LLVMBitCast | LLVMIntToPtr
                | LLVMPtrToAddr | LLVMPtrToInt | LLVMTrunc | LLVMZExt => {
                    self.scalar(nth(0))?
                }
                other => outside!("the constant {other:?}"),
            },
            other => outside!("the constant {other:?}"),
        };
        Ok(number & self::ones(bits))
    }

    /// Answers the registers of `node`, writing a constant into fresh ones.
    fn get(&mut self, node: Node) -> Result<Vec<Register>> {
        if let Some(registers) = self.values.get(&node.addr()) {
            return Ok(registers.clone());
        }
        let leaves = self.leaves(type_of(node))?;
        let mut numbers = Vec::new();
        self.scalars(node, &mut numbers)?;
        let leaves = leaves.into_iter().zip(numbers);
        Ok(leaves.map(|((ty, ..), n)| self.constant(ty, n)).collect())
    }

    /// Answers the register of the scalar `node`.
    fn one(&mut self, node: Node) -> Result<Register> {
        match self.get(node)?.first() {
            Some(&register) => Ok(register),
            None => bail!(InvalidData, "an operand holds zero values"),
        }
    }

    /// Answers fresh registers for the scalar parts of `ty`.
    fn registers(&mut self, ty: Ty) -> Result<Vec<Register>> {
        let leaves = self.leaves(ty)?;
        Ok(leaves.into_iter().map(|(ty, ..)| self.fresh(ty)).collect())
    }

    /// Answers the label of `block`.
    fn label(&mut self, block: Block) -> Label {
        let label = Label(self.count);
        let label = *self.labels.entry(block.addr()).or_insert(label);
        self.count = self.count.max(label.0 + 1);
        label
    }

    /// Answers the next fresh number of the open record.
    fn number(&mut self) -> u32 {
        self.count += 1;
        self.count - 1
    }

    /// Answers a fresh register of `ty`.
    fn fresh(&mut self, ty: Type) -> Register {
        let index = self.number();
        Register { index, ty }
    }

    /// Adds one instruction to the open record.
    fn push(&mut self, instruction: Instruction) {
        self.body.push(instruction);
    }

    /// Answers a fresh register holding `number` at `ty`.
    fn constant(&mut self, ty: Type, number: u64) -> Register {
        let (to, value) = (self.fresh(ty), self::value(ty, number));
        self.push(Instruction::Const { to, value });
        to
    }

    /// Writes `from` into `to`.
    fn copy(&mut self, to: Register, from: Register) {
        self.push(Instruction::Move { to, from });
    }

    /// Writes `op` of `from` into `to`.
    fn unary(&mut self, op: Unary, to: Register, from: Register) {
        self.push(Instruction::Unary { op, to, from });
    }

    /// Writes the conversion `op` of `from` into `to`.
    fn convert(&mut self, op: Convert, to: Register, from: Register) {
        self.push(Instruction::Convert { op, to, from });
    }

    /// Writes `op` of `a` and `b` into `to`, and answers `to`.
    fn op(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Register {
        self.push(Instruction::Binary { op, to, a, b });
        to
    }

    /// Answers a fresh register holding `op` of `a` and `b`.
    fn binary(&mut self, op: Binary, a: Register, b: Register) -> Register {
        let to = self.fresh(a.ty);
        self.op(op, to, a, b)
    }

    /// Answers a fresh register holding the comparison `op` of `a` and `b`.
    fn compare(&mut self, op: Compare, a: Register, b: Register) -> Register {
        let to = self.fresh(Type::I32);
        self.push(Instruction::Compare { op, to, a, b });
        to
    }

    /// Writes into `to`, or into a fresh register, `then` where `condition`
    /// holds a value other than zero and `otherwise` elsewhere, and answers
    /// the register.
    fn select(
        &mut self,
        to: Option<Register>,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Register {
        let to = to.unwrap_or_else(|| self.fresh(then.ty));
        self.push(Instruction::Select {
            to,
            condition,
            then,
            otherwise,
        });
        to
    }

    /// Clears the bits of `register` above its low `bits`.
    fn mask(&mut self, register: Register, bits: u32) {
        if bits < width(register.ty) {
            let mask = self.constant(register.ty, self::ones(bits));
            self.op(Binary::And, register, register, mask);
        }
    }

    /// Answers `a` and `b`, integers of `bits` bits, extended with their sign
    /// to the whole register where `signed` holds.
    fn signs(
        &mut self,
        a: Register,
        b: Register,
        bits: u32,
        signed: bool,
    ) -> (Register, Register) {
        if !signed {
            return (a, b);
        }
        (self.sign(a, bits), self.sign(b, bits))
    }

    /// Answers the integer of `bits` bits in `register` extended with its
    /// sign to the whole register.
    fn sign(&mut self, register: Register, bits: u32) -> Register {
        let shift = width(register.ty) - bits;
        if shift == 0 {
            return register;
        }
        let shift = self.constant(register.ty, shift.into());
        let high = self.binary(Binary::Shl, register, shift);
        self.binary(Binary::ShrS, high, shift)
    }

    /// Answers the integer of `bits` bits in `register` at `ty`, extended
    /// with its sign where `signed` holds.
    fn widen(
        &mut self,
        register: Register,
        bits: u32,
        signed: bool,
        ty: Type,
    ) -> Register {
        if register.ty == ty && signed {
            return self.sign(register, bits);
        }
        if register.ty == ty {
            return register;
        }
        let to = self.fresh(ty);
        self.resize(to, register, bits, signed);
        to
    }

    /// Writes the integer of `bits` bits in `from` into `to`, extended with
    /// its sign where `signed` holds, or wrapped to the type of `to`.
    fn resize(
        &mut self,
        to: Register,
        from: Register,
        bits: u32,
        signed: bool,
    ) {
        let from = if signed { self.sign(from, bits) } else { from };
        let op = match (from.ty, to.ty) {
            (Type::I32, Type::I64) if signed => Convert::ExtendS,
            (Type::I32, Type::I64) => Convert::ExtendU,
            (Type::I64, Type::I32) => Convert::Wrap,
            _ => return self.copy(to, from),
        };
        self.convert(op, to, from);
    }
}

/// Answers the comparison of an integer predicate and whether it compares
/// signed integers.
const fn predicate(predicate: LLVMIntPredicate) -> (Compare, bool) {
    match predicate {
        LLVMIntEQ => (Compare::Eq, false),
        LLVMIntNE => (Compare::Ne, false),
        LLVMIntSGE => (Compare::GeS, true),
        LLVMIntSGT => (Compare::GtS, true),
        LLVMIntSLE => (Compare::LeS, true),
        LLVMIntSLT => (Compare::LtS, true),
        LLVMIntUGE => (Compare::GeU, false),
        LLVMIntUGT => (Compare::GtU, false),
        LLVMIntULE => (Compare::LeU, false),
        LLVMIntULT => (Compare::LtU, false),
    }
}

/// Answers the comparisons above and below of integers, signed where
/// `signed` holds.
const fn orders(signed: bool) -> (Compare, Compare) {
    match signed {
        true => (Compare::GtS, Compare::LtS),
        false => (Compare::GtU, Compare::LtU),
    }
}

/// Answers the access of `bits` bits at `address` plus `offset`.
fn access(
    address: Register,
    offset: u64,
    bits: u32,
    atomic: bool,
) -> Result<Access> {
    let bytes = match bits.div_ceil(8) {
        1 => Bytes::One,
        2 => Bytes::Two,
        4 => Bytes::Four,
        8 => Bytes::Eight,
        bytes => outside!("an access of {bytes} bytes"),
    };
    Ok(Access {
        address,
        offset,
        bytes,
        atomic,
    })
}

/// Answers the value of `ty` holding `number`, each float as its bits.
fn value(ty: Type, number: u64) -> Value {
    let low = u32::try_from(number & u64::from(u32::MAX)).unwrap_or(0);
    match ty {
        Type::I32 => Value::I32(low),
        Type::I64 => Value::I64(number),
        Type::F32 => Value::F32(low),
        Type::F64 => Value::F64(number),
    }
}

/// Answers the ordinal the constant `node` holds.
fn count(node: Node) -> usize {
    match kind(node) {
        LLVMConstantIntValueKind => self::index(zext(node)),
        _ => usize::MAX,
    }
}

/// Answers the low `bits` bits all set.
const fn ones(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

/// Answers `number` as an index.
fn index(number: u64) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Answers the name of `node`.
fn name(node: Node) -> String {
    let mut length = 0;
    // SAFETY: LLVM answers the bytes of the name and their count.
    let bytes = unsafe {
        let name = LLVMGetValueName2(node, &raw mut length);
        slice::from_raw_parts(name.cast::<u8>(), length)
    };
    String::from_utf8_lossy(bytes).into_owned()
}

/// Answers the indices an aggregate instruction names.
fn indices(node: Node) -> Vec<u32> {
    // SAFETY: LLVM answers the indices of the instruction and their count.
    unsafe {
        let count = self::index(LLVMGetNumIndices(node).into());
        slice::from_raw_parts(LLVMGetIndices(node), count).to_vec()
    }
}

/// Answers the count of the operands of `node`.
fn operands(node: Node) -> u32 {
    // SAFETY: every node of the module answers its operands.
    u32::try_from(unsafe { LLVMGetNumOperands(node) }).unwrap_or(0)
}

/// Answers the instructions of `block` in order.
fn instructions(block: Block) -> impl Iterator<Item = Node> {
    // SAFETY: the block lists its instructions as long as the module lives.
    walk(
        unsafe { LLVMGetFirstInstruction(block) },
        LLVMGetNextInstruction,
    )
}

/// Answers every item of an LLVM list from `first`, each next one through
/// `next`.
fn walk<T>(
    first: *mut T,
    next: unsafe extern "C" fn(*mut T) -> *mut T,
) -> impl Iterator<Item = *mut T> {
    let present = |item: *mut T| (!item.is_null()).then_some(item);
    // SAFETY: each item reaches here from its list, which answers the next.
    successors(present(first), move |&item| present(unsafe { next(item) }))
}

/// Stops with `Unsupported` for a construct outside PolyASM IR.
macro outside($($what:tt)*) {
    bail!(Unsupported, "{} lies outside PolyASM IR", format_args!($($what)*))
}

llvm! {
    aggregate(node: Node, index: u32) -> Node = LLVMGetAggregateElement;
    aliasee(node: Node) -> Node = LLVMAliasGetAliasee;
    align_of(layout: LLVMTargetDataRef, ty: Ty) -> u32 = LLVMABIAlignmentOfType;
    alignment(node: Node) -> u32 = LLVMGetAlignment;
    allocated(node: Node) -> Ty = LLVMGetAllocatedType;
    arguments(node: Node) -> u32 = LLVMGetNumArgOperands;
    bitcast(node: Node, ty: Ty) -> Node = LLVMConstBitCast;
    called(node: Node) -> Node = LLVMGetCalledValue;
    case(node: Node, index: u32) -> Node = LLVMGetSwitchCaseValue;
    condition(node: Node) -> Node = LLVMGetCondition;
    const_opcode(node: Node) -> LLVMOpcode = LLVMGetConstOpcode;
    defined(node: Node) -> u32 = LLVMCountBasicBlocks;
    element(ty: Ty) -> Ty = LLVMGetElementType;
    fcmp(node: Node) -> LLVMRealPredicate = LLVMGetFCmpPredicate;
    field(ty: Ty, index: u32) -> Ty = LLVMStructGetTypeAtIndex;
    fields(ty: Ty) -> u32 = LLVMCountStructElementTypes;
    icmp(node: Node) -> LLVMIntPredicate = LLVMGetICmpPredicate;
    incoming(node: Node, index: u32) -> Node = LLVMGetIncomingValue;
    incoming_block(node: Node, index: u32) -> Block = LLVMGetIncomingBlock;
    incomings(node: Node) -> u32 = LLVMCountIncoming;
    initializer(node: Node) -> Node = LLVMGetInitializer;
    int_type(context: LLVMContextRef, bits: u32) -> Ty = LLVMIntTypeInContext;
    int_width(ty: Ty) -> u32 = LLVMGetIntTypeWidth;
    intrinsic(node: Node) -> u32 = LLVMGetIntrinsicID;
    kind(node: Node) -> LLVMValueKind = LLVMGetValueKind;
    length(ty: Ty) -> u64 = LLVMGetArrayLength2;
    offset_of(layout: LLVMTargetDataRef, ty: Ty, index: u32) -> u64 = LLVMOffsetOfElement;
    opcode(node: Node) -> LLVMOpcode = LLVMGetInstructionOpcode;
    operand(node: Node, index: u32) -> Node = LLVMGetOperand;
    ordering(node: Node) -> LLVMAtomicOrdering = LLVMGetOrdering;
    param(node: Node, index: u32) -> Node = LLVMGetParam;
    params(node: Node) -> u32 = LLVMCountParams;
    pointer_size(layout: LLVMTargetDataRef) -> u32 = LLVMPointerSize;
    returns(ty: Ty) -> Ty = LLVMGetReturnType;
    rmw(node: Node) -> LLVMAtomicRMWBinOp = LLVMGetAtomicRMWBinOp;
    sext(node: Node) -> i64 = LLVMConstIntGetSExtValue;
    size_of(layout: LLVMTargetDataRef, ty: Ty) -> u64 = LLVMABISizeOfType;
    source(node: Node) -> Ty = LLVMGetGEPSourceElementType;
    space(ty: Ty) -> u32 = LLVMGetPointerAddressSpace;
    successor(node: Node, index: u32) -> Block = LLVMGetSuccessor;
    successors_count(node: Node) -> u32 = LLVMGetNumSuccessors;
    type_context(ty: Ty) -> LLVMContextRef = LLVMGetTypeContext;
    type_kind(ty: Ty) -> LLVMTypeKind = LLVMGetTypeKind;
    type_of(node: Node) -> Ty = LLVMTypeOf;
    value_type(node: Node) -> Ty = LLVMGlobalGetValueType;
    zext(node: Node) -> u64 = LLVMConstIntGetZExtValue;
}

/// Writes one function per LLVM C function the reader calls, from its name,
/// its parameters, its answer and the C function.
macro llvm($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty = $c:ident;)*) {
    $(
        fn $name($($arg: $ty),*) -> $out {
            // SAFETY: every node, type and layout reaches here from the
            // module the reader holds, of the kind the C function reads.
            unsafe { $c($($arg),*) }
        }
    )*
}
