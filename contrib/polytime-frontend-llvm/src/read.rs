//! The source direction: one LLVM module read into PolyASM IR.

use ::alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use ::core::{ffi::CStr, iter::successors, mem::take, slice};
use ::llvm_sys::{
    LLVMAtomicOrdering::{self, LLVMAtomicOrderingNotAtomic},
    LLVMAtomicRMWBinOp::{self, *},
    LLVMAttributeFunctionIndex, LLVMGEPFlagInBounds, LLVMGEPFlagNUW,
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
use ::polyasm_plugin_vector as vector;
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Attributes, Binary, Bytes, Compare, Convert, Data,
        Extension, Hint, Import, Instruction, Label, Program, Record, Register,
        Type, Unary, Value,
    },
};
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{
        ARCHITECTURES, BASE, ENTRY, EXP, GLOBALS, HINT, IMPORT_NAME, NAME,
        NAMESPACE, NOWHERE, STACK,
    },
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
        bases: BTreeMap::new(),
        labels: BTreeMap::new(),
        count: 0,
        body: Vec::new(),
        frame: None,
        lane: 0,
        hint: None,
        functions: 0,
        vectors: Vec::new(),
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
    reader.functions = functions.len();
    functions
        .iter()
        .try_for_each(|&function| reader.record(function))?;
    reader.program.records.append(&mut reader.vectors);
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
    /// The register and the bytes past it of each address of the open record
    /// a frame slot or an `inbounds` or `nuw` step of constant bytes takes,
    /// which each access through the address reads as its base and its offset.
    bases: BTreeMap<usize, (Register, u64)>,
    /// The label of each block of the open record.
    labels: BTreeMap<usize, Label>,
    /// The count of the registers and labels of the open record.
    count: u32,
    /// The body of the open record.
    body: Vec<Instruction>,
    /// The stack pointer, the bytes and the global of the open frame.
    frame: Option<(Register, u64, u32)>,
    /// The element of the vector the open instruction writes.
    lane: usize,
    /// The offload hint of the next call of a record.
    hint: Option<Hint>,
    /// The count of the functions the module defines.
    functions: usize,
    /// The record of each function of the vector set the module calls, which
    /// follow the records of the functions.
    vectors: Vec<Record>,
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
        (self.bases, self.count, self.frame) = (BTreeMap::new(), 0, None);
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
                if let Some((name, operands)) = self.lanewise(node) {
                    self.vector(name, node, &operands)?;
                    continue;
                }
                for lane in 0..self::lanes(node) {
                    self.lane = self::index(lane.into());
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
            extension: self::extension(function),
            parameters,
            results,
            body,
        };
        self.program.records.push(record);
        Ok(())
    }

    /// Answers the name of the function of the vector set that `node`
    /// applies to each 128 bits of its lanes, and the distinct operands it
    /// applies it to, where its lanes span whole vectors of 128 bits.
    fn lanewise(&self, node: Node) -> Option<(String, Vec<Node>)> {
        let (ty, code) = (type_of(node), opcode(node));
        let bits = self.bits(ty);
        if type_kind(ty) != LLVMVectorTypeKind
            || bits < 8
            || (bits * elements(ty)) % 128 != 0
        {
            return None;
        }
        let call = code == LLVMCall && intrinsic(called(node)) != 0;
        let callee = call.then(|| self::name(called(node)));
        let op = match (code, callee.as_deref().map(|it| it.split('.'))) {
            (LLVMAdd | LLVMFAdd, _) => "add",
            (LLVMSub | LLVMFSub, _) => "sub",
            (LLVMMul | LLVMFMul, _) => "mul",
            (LLVMFDiv, _) => "div",
            (LLVMFNeg, _) => "neg",
            (LLVMCall, Some(mut parts)) => match parts.nth(1)? {
                "abs" | "fabs" => "abs",
                "nearbyint" | "rint" | "roundeven" => "nearest",
                "maximum" => "max",
                "minimum" => "min",
                "smax" => "max_s",
                "smin" => "min_s",
                "umax" => "max_u",
                "umin" => "min_u",
                op @ ("ceil" | "floor" | "sqrt" | "trunc") => op,
                _ => return None,
            },
            _ => return None,
        };
        let float = type_kind(element(ty)) != LLVMIntegerTypeKind;
        let lanes = 128 / bits;
        let name =
            format!("{}{bits}x{lanes}_{op}", ["i", "f"][usize::from(float)]);
        name.parse::<vector::Name>().ok()?;
        let count = if call {
            arguments(node)
        } else {
            operands(node)
        };
        let operands: Vec<_> = (0..count).map(|k| operand(node, k)).collect();
        let operands: Vec<_> = operands
            .into_iter()
            .filter(|&each| type_kind(type_of(each)) == LLVMVectorTypeKind)
            .collect();
        let distinct =
            (1..operands.len()).all(|k| !operands[..k].contains(&operands[k]));
        distinct.then_some((name, operands))
    }

    /// Reads `node` as one call of the record of the function `name` of the
    /// vector set over each 128 bits of the lanes of `operands`, adding the
    /// record on its first call.
    fn vector(
        &mut self,
        name: String,
        node: Node,
        operands: &[Node],
    ) -> Result<()> {
        let lanes = self::index((128 / self.bits(type_of(node))).into());
        let found = self.vectors.iter().position(|each| {
            each.extension.as_ref().is_some_and(|it| it.name == name)
        });
        let index = match found {
            Some(index) => index,
            None => {
                let record = self.fallback(name, node, operands, lanes)?;
                self.vectors.push(record);
                self.vectors.len() - 1
            }
        };
        let record = u32::try_from(self.functions + index);
        let record = record.unwrap_or(u32::MAX);
        let mut sources = Vec::new();
        for &operand in operands {
            sources.push(self.get(operand)?);
        }
        let results = self.values[&node.addr()].clone();
        for (k, results) in results.chunks(lanes).enumerate() {
            let part = k * lanes..(k + 1) * lanes;
            let arguments = sources.iter().flat_map(|each| &each[part.clone()]);
            self.push(Instruction::Call {
                record,
                arguments: arguments.copied().collect(),
                results: results.to_vec(),
            });
        }
        Ok(())
    }

    /// Answers the record of the function `name` of the vector set, whose
    /// body, its fallback, reads the first `lanes` lanes of `node` over
    /// the lanes of its parameters in place of `operands`.
    fn fallback(
        &mut self,
        name: String,
        node: Node,
        operands: &[Node],
        lanes: usize,
    ) -> Result<Record> {
        let open = (take(&mut self.values), take(&mut self.body), self.count);
        self.count = 0;
        let [(ty, ..)] = self.leaves(element(type_of(node)))?[..] else {
            bail!(InvalidData, "a lane spans several values")
        };
        let mut parameters = Vec::new();
        for &operand in operands {
            let registers: Vec<_> =
                (0..lanes).map(|_| self.fresh(ty)).collect();
            parameters.extend_from_slice(&registers);
            self.values.insert(operand.addr(), registers);
        }
        let results: Vec<_> = (0..lanes).map(|_| self.fresh(ty)).collect();
        self.values.insert(node.addr(), results.clone());
        for lane in 0..lanes {
            self.lane = lane;
            self.instruction(node)?;
        }
        self.push(Instruction::Return(results));
        let body = take(&mut self.body);
        (self.values, self.body, self.count) = open;
        Ok(Record {
            name: format!("__{name}"),
            extension: Some(Extension {
                namespace: vector::consts::NAMESPACE.into(),
                name,
            }),
            parameters,
            results: vec![ty; lanes],
            body,
        })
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
            if at > 0 {
                self.bases.insert(node.addr(), (sp, at));
            }
            let at = self.constant(ty, at);
            self.op(Binary::Add, self.values[&node.addr()][0], sp, at);
        }
        self.frame = Some((sp, size, global));
    }

    /// Reads one instruction other than a phi, at the open lane.
    fn instruction(&mut self, node: Node) -> Result<()> {
        let results = self.values.get(&node.addr()).cloned();
        let mut results = results.unwrap_or_default();
        let to = results.get(self.lane).copied().unwrap_or(NOWHERE);
        let (code, nth) = (opcode(node), |k| operand(node, k));
        let bits = self.bits(type_of(node));
        let wide = |reader: &Self| reader.bits(type_of(nth(0)));
        if self::lanes(node) > 1 && bits.max(wide(self)) > 64 {
            results = self.part(type_of(node), &results);
        }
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
            LLVMICmp if wide(self) > 64 => {
                let (op, signed) = self::predicate(icmp(node));
                let ty = type_of(nth(0));
                let count = self.leaves(ty)?.len() / self::lanes_of(ty);
                let a = self.words(nth(0), count, signed)?;
                let b = self.words(nth(1), count, signed)?;
                let flag = self.order(op, &a, &b);
                self.copy(to, flag);
            }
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
                let condition = self.get(nth(0))?;
                let then = self.get(nth(1))?;
                let otherwise = self.get(nth(2))?;
                for (k, &to) in results.iter().enumerate() {
                    let flag = *condition.get(k).unwrap_or(&condition[0]);
                    self.select(Some(to), flag, then[k], otherwise[k]);
                }
            }
            LLVMIntToPtr | LLVMPtrToAddr | LLVMPtrToInt | LLVMSExt
            | LLVMTrunc | LLVMZExt
                if bits.max(wide(self)) > 64 =>
            {
                let count = results.len();
                let words = self.words(nth(0), count, code == LLVMSExt)?;
                self.settle(&results, &words, bits);
            }
            LLVMIntToPtr | LLVMPtrToAddr | LLVMPtrToInt | LLVMSExt
            | LLVMTrunc | LLVMZExt => {
                let from = self.one(nth(0))?;
                self.resize(to, from, wide(self), code == LLVMSExt);
                self.mask(to, bits);
            }
            LLVMSIToFP | LLVMUIToFP if wide(self) > 64 => {
                self.float(to, nth(0), code == LLVMSIToFP)?;
            }
            LLVMFPToSI | LLVMFPToUI if bits > 64 => {
                outside!("a float converted to {bits} bits")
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
                let from = self.get(nth(0))?;
                if from.len() != results.len() {
                    let (source, target) = (type_of(nth(0)), type_of(node));
                    return self.repack(&from, source, &results, target);
                }
                for (&to, from) in results.iter().zip(from) {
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
                    let kept = LLVMGEPFlagInBounds | LLVMGEPFlagNUW;
                    if flags(node) & kept != 0 && u32::try_from(offset).is_ok()
                    {
                        self.bases.insert(node.addr(), (at, offset));
                    }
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
            LLVMExtractElement | LLVMInsertElement => {
                let from = self.get(nth(0))?;
                let insert = code == LLVMInsertElement;
                let index = self.one(nth(1 + u32::from(insert)))?;
                let value = self.get(nth(1))?;
                let size = from.len() / self::lanes_of(type_of(nth(0)));
                if !insert {
                    let first = results.iter().zip(&from);
                    first.for_each(|(&to, &each)| self.copy(to, each));
                }
                for (k, (lane, at)) in from.chunks(size).zip(0..).enumerate() {
                    let at = self.constant(index.ty, at);
                    let hit = self.compare(Compare::Eq, index, at);
                    for (w, &each) in lane.iter().enumerate() {
                        if insert {
                            let to = Some(results[k * size + w]);
                            self.select(to, hit, value[w], each);
                        } else {
                            self.select(
                                Some(results[w]),
                                hit,
                                each,
                                results[w],
                            );
                        }
                    }
                }
            }
            LLVMShuffleVector => {
                let mut from = self.get(nth(0))?;
                let size = from.len() / self::lanes_of(type_of(nth(0)));
                from.extend(self.get(nth(1))?);
                for (k, to) in (0..).zip(results.chunks(size)) {
                    let at = usize::try_from(shuffle(node, k)).ok();
                    let span = at.map(|at| at * size..(at + 1) * size);
                    if let Some(source) = span.and_then(|it| from.get(it)) {
                        let pairs = to.iter().zip(source);
                        pairs.for_each(|(&to, &from)| self.copy(to, from));
                    }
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
                    op @ (LLVMAtomicRMWBinOpMax
                    | LLVMAtomicRMWBinOpMin
                    | LLVMAtomicRMWBinOpUMax
                    | LLVMAtomicRMWBinOpUMin) => {
                        self.extreme(op, to, access, value, width);
                        return Ok(());
                    }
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
            LLVMFRem => {
                let x = self.one(nth(0))?;
                let y = self.one(nth(1))?;
                self.remainder(to, x, y);
            }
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
                if bits > 64 {
                    return self.wide(op, signed, node, &results);
                }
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
    /// memory, each scalar part at its offset, and a part of 3, 5, 6 or 7
    /// bytes in pieces of 4, 2 and 1 bytes from its low byte on.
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
        let (address, base) = match self.bases.get(&pointer.addr()) {
            Some(&(at, offset)) => (at, offset),
            None => (self.one(pointer)?, 0),
        };
        let atomic = ordering(node) != LLVMAtomicOrderingNotAtomic;
        let leaves = self.leaves(type_of(value))?;
        for (register, (_, bits, offset)) in registers.into_iter().zip(leaves) {
            let (count, mut at) = (bits.div_ceil(8), 0);
            while at < count {
                let size = 1 << (count - at).ilog2();
                let start = base + offset + u64::from(at);
                let access = self::access(address, start, 8 * size, atomic)?;
                let (to, from, signed) = (register, register, false);
                if at == 0 {
                    self.push(match load {
                        true => Instruction::Load { to, access, signed },
                        false => Instruction::Store { from, access },
                    });
                } else if load {
                    let to = self.fresh(register.ty);
                    self.push(Instruction::Load { to, access, signed });
                    let shift = self.constant(to.ty, (8 * at).into());
                    let part = self.binary(Binary::Shl, to, shift);
                    self.op(Binary::Or, register, register, part);
                } else {
                    let shift = self.constant(from.ty, (8 * at).into());
                    let from = self.binary(Binary::ShrU, from, shift);
                    self.push(Instruction::Store { from, access });
                }
                at += size;
            }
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
    /// or through a register. An empty inline assembly body, the barrier of
    /// `black_box` and the value barrier of C, reads as the moves of its
    /// operands into its results, as in WebAssembly.
    fn call(&mut self, node: Node, to: &[Register]) -> Result<()> {
        let callee = called(node);
        let count = arguments(node);
        let nodes: Vec<_> = (0..count).map(|k| operand(node, k)).collect();
        let function = kind(callee) == LLVMFunctionValueKind;
        let name = self::name(callee);
        let mut length = 1;
        if kind(callee) == LLVMInlineAsmValueKind {
            asm(callee, &raw mut length);
        }
        if length == 0 {
            for (&to, &node) in to.iter().zip(&nodes) {
                let from = self.one(node)?;
                self.copy(to, from);
            }
            return Ok(());
        }
        if function && intrinsic(callee) != 0 {
            return self.intrinsic(node, &name, &nodes, to);
        }
        if let (true, HINT, &[attributes, architecture]) =
            (function, name.as_str(), &nodes[..])
        {
            let bits = u8::try_from(self::count(attributes)).unwrap_or(0);
            self.hint = Some(Hint {
                record: u32::try_from(self.program.records.len())
                    .unwrap_or(u32::MAX),
                call: 0,
                attributes: Attributes::from_bits_retain(bits),
                architecture: crate::pick(
                    &ARCHITECTURES,
                    self::count(architecture),
                )?,
            });
            return Ok(());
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
                if let Some(mut hint) = self.hint.take() {
                    let call =
                        |each: &&_| matches!(each, Instruction::Call { .. });
                    let calls = self.body.iter().filter(call);
                    hint.call =
                        u32::try_from(calls.count()).unwrap_or(u32::MAX);
                    self.program.hints.push(hint);
                }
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
        let name = self::imported(function);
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

    /// Reads one call of a declaration named `polyasm.<row>` over its
    /// registers.
    fn row(
        &mut self,
        name: &str,
        nodes: &[Node],
        to: &[Register],
    ) -> Result<()> {
        let mut registers = Vec::new();
        for &operand in nodes {
            registers.push(self.one(operand)?);
        }
        let row = crate::decode(name, &registers, to.first().copied())?;
        self.push(row);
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
        let bits = nodes.first().map_or(0, |&n| self.bits(type_of(n)));
        let result = self.bits(type_of(node));
        if bits.max(result) > 64 || (bits == 64 && head == "smul") {
            return self.wide_intrinsic(head, tail, nodes, results, result);
        }
        if (head, tail) == ("vector", "reduce") {
            let op = parts.next().unwrap_or_default();
            return self.reduce(op, nodes, result, results[0]);
        }
        if (head, tail) == ("experimental", "cttz") {
            return self.first(nodes[0], results[0]);
        }
        let vector =
            |&each: &Node| type_kind(type_of(each)) == LLVMVectorTypeKind;
        if self::lanes(node) == 1 && nodes.iter().any(vector) {
            outside!("the intrinsic {name} over a vector")
        }
        let mut operands = Vec::new();
        for &each in nodes {
            let flag = kind(each) == LLVMConstantIntValueKind;
            if !flag || self.bits(type_of(each)) > 1 {
                operands.push(self.one(each)?);
            }
        }
        let signed = head.starts_with('s');
        let to = results.get(self.lane).copied().unwrap_or(NOWHERE);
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
            ("wasm", "memory", &[_]) if name.contains(".size") => {
                self.push(Instruction::MemorySize { to });
            }
            ("wasm", "memory", &[_, pages]) if name.contains(".grow") => {
                self.push(Instruction::MemoryGrow { to, pages });
            }
            ("wasm", "trunc", &[from]) => {
                let op = match name.contains(".signed") {
                    true => Convert::TruncS,
                    false => Convert::TruncU,
                };
                self.convert(op, to, from);
            }
            ("is", "constant", _) => {
                let value = Value::I32(u32::from(fixed(nodes[0]) != 0));
                self.push(Instruction::Const { to, value });
            }
            ("is", "fpclass", &[x, _]) => self.class(to, x, zext(nodes[1])),
            ("round", _, &[from]) => {
                let below = match from.ty {
                    Type::F32 => 0x3eff_ffff,
                    _ => 0x3fdf_ffff_ffff_ffff,
                };
                let below = self.constant(from.ty, below);
                let below = self.binary(Binary::Copysign, below, from);
                let sum = self.binary(Binary::Add, from, below);
                self.unary(Unary::Trunc, to, sum);
            }
            ("exp", _, &[from]) => {
                self::library(node, EXP[usize::from(from.ty == Type::F64)]);
                return self.call(node, results);
            }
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
            ("bitreverse" | "bswap", _, &[a]) => {
                let step = if head == "bswap" { 8 } else { 1 };
                let sum = self.reverse(a, bits, step);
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

    /// Reads the reduction `op` of the lanes of the last of `nodes` into
    /// `to`, folding them in lane order from the start value of the first of
    /// `nodes` where it holds one, each lane an integer of `bits` bits or a
    /// float.
    fn reduce(
        &mut self,
        op: &str,
        nodes: &[Node],
        bits: u32,
        to: Register,
    ) -> Result<()> {
        let Some((&vector, start)) = nodes.split_last() else {
            bail!(InvalidData, "a reduction holds zero operands")
        };
        let mut lanes = self.get(vector)?;
        if let Some(&start) = start.first() {
            lanes.insert(0, self.one(start)?);
        }
        let mut sum = lanes[0];
        for &lane in &lanes[1..] {
            let order = match op {
                "smax" => Compare::GtS,
                "smin" => Compare::LtS,
                "umax" => Compare::GtU,
                "umin" => Compare::LtU,
                _ => {
                    let both = match op {
                        "add" | "fadd" => Binary::Add,
                        "mul" | "fmul" => Binary::Mul,
                        "and" => Binary::And,
                        "or" => Binary::Or,
                        "xor" => Binary::Xor,
                        "fmax" | "fmaximum" => Binary::Max,
                        "fmin" | "fminimum" => Binary::Min,
                        other => outside!("the reduction {other}"),
                    };
                    let both = self.binary(both, sum, lane);
                    if !matches!(op, "fmax" | "fmin") {
                        sum = both;
                        continue;
                    }
                    let condition = self.compare(Compare::Ne, sum, sum);
                    let both = self.select(None, condition, lane, both);
                    let condition = self.compare(Compare::Ne, lane, lane);
                    sum = self.select(None, condition, sum, both);
                    continue;
                }
            };
            let signed = op.starts_with('s');
            let (x, y) = self.signs(sum, lane, bits, signed);
            let keep = self.compare(order, x, y);
            sum = self.select(None, keep, sum, lane);
        }
        self.copy(to, sum);
        self.mask(to, bits);
        Ok(())
    }

    /// Reads the count of the lanes of the mask `node` ahead of its first
    /// lane that holds one, or the count of its lanes where every lane holds
    /// zero, into `to`.
    fn first(&mut self, node: Node, to: Register) -> Result<()> {
        let lanes = self.get(node)?;
        let mut first = self.constant(to.ty, self::amount(lanes.len()));
        for (k, &lane) in lanes.iter().enumerate().rev() {
            let at = self.constant(to.ty, self::amount(k));
            first = self.select(None, lane, at, first);
        }
        self.copy(to, first);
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

    /// Writes into `to` the value `access` reads while it writes there the
    /// larger or the smaller of that value and `value`, integers of `bits`
    /// bits, as `op` names: a loop of exchanges, as WebAssembly spells it.
    fn extreme(
        &mut self,
        op: LLVMAtomicRMWBinOp,
        to: Register,
        access: Access,
        value: Register,
        bits: u32,
    ) {
        let (order, signed) = match op {
            LLVMAtomicRMWBinOpMax => (Compare::GtS, true),
            LLVMAtomicRMWBinOpMin => (Compare::LtS, true),
            LLVMAtomicRMWBinOpUMax => (Compare::GtU, false),
            _ => (Compare::LtU, false),
        };
        let head = Label(self.number());
        self.push(Instruction::Label(head));
        let expected = self.fresh(to.ty);
        self.push(Instruction::Load {
            to: expected,
            access,
            signed: false,
        });
        let (x, y) = self.signs(expected, value, bits, signed);
        let keep = self.compare(order, x, y);
        let replacement = self.select(None, keep, expected, value);
        self.push(Instruction::Exchange {
            to,
            access,
            expected,
            replacement,
        });
        let condition = self.compare(Compare::Ne, to, expected);
        self.push(Instruction::Branch {
            condition,
            to: head,
        });
    }

    /// Reads `op`, signed where `signed` holds, over integers of more than 64
    /// bits through their 64-bit words.
    fn wide(
        &mut self,
        op: Binary,
        signed: bool,
        node: Node,
        to: &[Register],
    ) -> Result<()> {
        let (bits, count) = (self.bits(type_of(node)), to.len());
        let a = self.words(operand(node, 0), count, signed)?;
        let b = self.words(operand(node, 1), count, signed)?;
        let words = match op {
            Binary::Add | Binary::Sub => {
                self.carry(op == Binary::Sub, &a, &b).0
            }
            Binary::Mul => self.product(&a, &b),
            Binary::Shl | Binary::ShrS | Binary::ShrU => {
                self.shift(op, &a, b[0])
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                let remainder = matches!(op, Binary::RemS | Binary::RemU);
                self.divide(&a, &b, signed, remainder)
            }
            _ => {
                let pairs = a.iter().zip(&b);
                pairs.map(|(&x, &y)| self.binary(op, x, y)).collect()
            }
        };
        self.settle(to, &words, bits);
        Ok(())
    }

    /// Reads one call of an LLVM intrinsic over integers of more than 64
    /// bits, or one signed product of 64 bits, through their 64-bit words.
    fn wide_intrinsic(
        &mut self,
        head: &str,
        tail: &str,
        nodes: &[Node],
        results: &[Register],
        result: u32,
    ) -> Result<()> {
        let bits = self.bits(type_of(nodes[0]));
        let count = self.leaves(type_of(nodes[0]))?.len();
        let signed = head.starts_with('s') || head == "abs";
        let a = self.words(nodes[0], count, signed)?;
        let zero = self.constant(Type::I64, 0);
        let negative = self.compare(Compare::LtS, a[count - 1], zero);
        if head == "abs" {
            let words = self.flip(&a, negative);
            self.settle(results, &words, bits);
            return Ok(());
        }
        if head == "bswap" && bits % 64 == 0 {
            let mut words = Vec::new();
            for &word in a.iter().rev() {
                words.push(self.reverse(word, 64, 8));
            }
            self.settle(results, &words, bits);
            return Ok(());
        }
        if head == "cttz" {
            let mut sum = self.fresh(Type::I64);
            self.unary(Unary::Ctz, sum, a[count - 1]);
            let width = self.constant(Type::I64, 64);
            for &word in a[..count - 1].iter().rev() {
                let low = self.fresh(Type::I64);
                self.unary(Unary::Ctz, low, word);
                let up = self.binary(Binary::Add, sum, width);
                let empty = self.compare(Compare::Eq, word, zero);
                sum = self.select(None, empty, up, low);
            }
            let limit = self.constant(Type::I64, bits.into());
            let above = self.compare(Compare::GtU, sum, limit);
            let mut words = vec![self.select(None, above, limit, sum)];
            words.resize(count, zero);
            self.settle(results, &words, bits);
            return Ok(());
        }
        let b = self.words(nodes[1], count, signed)?;
        let (above, below) = self::orders(signed);
        match (head, tail) {
            ("scmp" | "ucmp", _) => {
                let high = self.order(above, &a, &b);
                let low = self.order(below, &a, &b);
                let order = self.binary(Binary::Sub, high, low);
                self.resize(results[0], order, 32, true);
                self.mask(results[0], result);
            }
            ("smax" | "smin" | "umax" | "umin", _) => {
                let op = if head.ends_with("max") { above } else { below };
                let condition = self.order(op, &a, &b);
                let pairs = a.iter().zip(&b);
                let words: Vec<_> = pairs
                    .map(|(&x, &y)| self.select(None, condition, x, y))
                    .collect();
                self.settle(results, &words, bits);
            }
            (_, "sat" | "with") => {
                let op = match &head[1..] {
                    "add" => Binary::Add,
                    "sub" => Binary::Sub,
                    _ => Binary::Mul,
                };
                let (value, flag) = self.exact(op, signed, &a, &b, bits);
                if tail == "with" {
                    self.settle(&results[..count], &value, bits);
                    self.copy(results[count], flag);
                    return Ok(());
                }
                let (top, mut words) = (self::share(bits, count), Vec::new());
                for (k, &each) in value.iter().enumerate() {
                    let all = u64::from(op == Binary::Add) * u64::MAX;
                    let (low, high) = match (signed, k + 1 == count) {
                        (true, true) => (1 << (top - 1), self::ones(top) >> 1),
                        (true, false) => (0, u64::MAX),
                        (false, _) => (all, all),
                    };
                    let [low, high] =
                        [low, high].map(|n| self.constant(Type::I64, n));
                    let limit = self.select(None, negative, low, high);
                    words.push(self.select(None, flag, limit, each));
                }
                self.settle(results, &words, bits);
            }
            ("fshl" | "fshr", _) if bits.is_power_of_two() => {
                let amount = self.get(nodes[2])?[0];
                let last = self.constant(Type::I64, (bits - 1).into());
                let by = self.binary(Binary::And, amount, last);
                let left = head == "fshl";
                let op = if left { Binary::Shl } else { Binary::ShrU };
                let words = self.shift(op, &[b, a].concat(), by);
                let start = count * usize::from(left);
                self.settle(results, &words[start..start + count], bits);
            }
            _ => outside!("the intrinsic {head}.{tail} over {bits} bits"),
        }
        Ok(())
    }

    /// Answers `op` of the words `a` and `b`, integers of `bits` bits, and the
    /// register holding `1` where it departs from the exact answer over twice
    /// the words.
    fn exact(
        &mut self,
        op: Binary,
        signed: bool,
        a: &[Register],
        b: &[Register],
        bits: u32,
    ) -> (Vec<Register>, Register) {
        let count = 2 * a.len();
        let a = self.extend(a.to_vec(), bits, count, signed);
        let b = self.extend(b.to_vec(), bits, count, signed);
        let exact = match op {
            Binary::Mul => self.product(&a, &b),
            _ => self.carry(op == Binary::Sub, &a, &b).0,
        };
        let value: Vec<_> =
            (0..count / 2).map(|_| self.fresh(Type::I64)).collect();
        self.settle(&value, &exact, bits);
        let back = self.extend(value.clone(), bits, count, signed);
        let mut flag = self.constant(Type::I32, 0);
        for (&x, &y) in back.iter().zip(&exact) {
            let other = self.compare(Compare::Ne, x, y);
            flag = self.binary(Binary::Or, flag, other);
        }
        (value, flag)
    }

    /// Answers the 64-bit words of the integer `node`, `count` of them from
    /// the low one on, its sign filling the bits above it where `signed`
    /// holds and zero elsewhere.
    fn words(
        &mut self,
        node: Node,
        count: usize,
        signed: bool,
    ) -> Result<Vec<Register>> {
        let (registers, bits) = (self.get(node)?, self.bits(type_of(node)));
        let registers = self.part(type_of(node), &registers);
        Ok(self.extend(registers, bits, count, signed))
    }

    /// Answers the registers of the open lane among `registers`, the
    /// registers of every lane of a value of `ty`.
    fn part(&self, ty: Ty, registers: &[Register]) -> Vec<Register> {
        let size = registers.len() / self::lanes_of(ty);
        let start = self.lane * size * usize::from(size < registers.len());
        registers[start..][..size].to_vec()
    }

    /// Answers `words`, the registers of an integer of `bits` bits, as
    /// `count` words of 64 bits, its sign filling the bits above it where
    /// `signed` holds and zero elsewhere.
    fn extend(
        &mut self,
        mut words: Vec<Register>,
        bits: u32,
        count: usize,
        signed: bool,
    ) -> Vec<Register> {
        let (last, top) = (words.len() - 1, self::share(bits, words.len()));
        words[last] = self.widen(words[last], top, signed, Type::I64);
        let fill = match signed {
            true => {
                let shift = self.constant(Type::I64, 63);
                self.binary(Binary::ShrS, words[last], shift)
            }
            false => self.constant(Type::I64, 0),
        };
        words.resize(count, fill);
        words
    }

    /// Writes the words `from` into `to`, the registers of an integer of
    /// `bits` bits, the last one cleared above its share of the bits.
    fn settle(&mut self, to: &[Register], from: &[Register], bits: u32) {
        for (&to, &from) in to.iter().zip(from) {
            self.resize(to, from, 64, false);
        }
        self.mask(to[to.len() - 1], self::share(bits, to.len()));
    }

    /// Answers the sum of the words `a` and `b`, or their difference where
    /// `sub` holds, each word carrying into the next, with the carry out of
    /// the last.
    fn carry(
        &mut self,
        sub: bool,
        a: &[Register],
        b: &[Register],
    ) -> (Vec<Register>, Register) {
        let op = if sub { Binary::Sub } else { Binary::Add };
        let mut carry = self.constant(Type::I64, 0);
        let mut words = Vec::new();
        for (&x, &y) in a.iter().zip(b) {
            let part = self.binary(op, x, y);
            let word = self.binary(op, part, carry);
            let pairs = match sub {
                true => [(x, part), (part, word)],
                false => [(part, x), (word, part)],
            };
            let [first, second] =
                pairs.map(|(p, q)| self.compare(Compare::LtU, p, q));
            let out = self.binary(Binary::Or, first, second);
            carry = self.widen(out, 1, false, Type::I64);
            words.push(word);
        }
        (words, carry)
    }

    /// Answers the product of the words `a` and `b`, wrapped to their count:
    /// the product of each two words adds its two halves at their place.
    fn product(&mut self, a: &[Register], b: &[Register]) -> Vec<Register> {
        let zero = self.constant(Type::I64, 0);
        let mut sum = vec![zero; a.len()];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate().take(a.len() - i) {
                let mut term = vec![zero; a.len()];
                term[i + j] = self.binary(Binary::Mul, x, y);
                if i + j + 1 < a.len() {
                    term[i + j + 1] = self.high(x, y);
                }
                sum = self.carry(false, &sum, &term).0;
            }
        }
        sum
    }

    /// Answers the high word of the 128-bit product of the words `a` and
    /// `b`, from the products of their 32-bit halves.
    fn high(&mut self, a: Register, b: Register) -> Register {
        let ty = Type::I64;
        let [half, low] = [32, self::ones(32)].map(|n| self.constant(ty, n));
        let [a1, b1] = [a, b].map(|x| self.binary(Binary::ShrU, x, half));
        let [a0, b0] = [a, b].map(|x| self.binary(Binary::And, x, low));
        let pairs = [(a0, b0), (a0, b1), (a1, b0), (a1, b1)];
        let [p00, p01, p10, p11] =
            pairs.map(|(x, y)| self.binary(Binary::Mul, x, y));
        let [m01, m10] = [p01, p10].map(|x| self.binary(Binary::And, x, low));
        let middle = self.binary(Binary::ShrU, p00, half);
        let middle = self.binary(Binary::Add, middle, m01);
        let middle = self.binary(Binary::Add, middle, m10);
        let [h01, h10, hm] =
            [p01, p10, middle].map(|x| self.binary(Binary::ShrU, x, half));
        let sum = self.binary(Binary::Add, p11, h01);
        let sum = self.binary(Binary::Add, sum, h10);
        self.binary(Binary::Add, sum, hm)
    }

    /// Answers the words `a` shifted by `op` over the amount `by`: whole
    /// words first, then the bits left, the words past the end holding the
    /// sign for `ShrS` and zero elsewhere.
    fn shift(
        &mut self,
        op: Binary,
        a: &[Register],
        by: Register,
    ) -> Vec<Register> {
        let ty = Type::I64;
        let fill = match op {
            Binary::ShrS => {
                let shift = self.constant(ty, 63);
                self.binary(Binary::ShrS, a[a.len() - 1], shift)
            }
            _ => self.constant(ty, 0),
        };
        let (near, back) = match op {
            Binary::Shl => (Binary::Shl, Binary::ShrU),
            _ => (Binary::ShrU, Binary::Shl),
        };
        let mut words = a.to_vec();
        if op == Binary::Shl {
            words.reverse();
        }
        let [six, last, one] = [6, 63, 1].map(|n| self.constant(ty, n));
        let whole = self.binary(Binary::ShrU, by, six);
        let part = self.binary(Binary::And, by, last);
        let rest = self.binary(Binary::Sub, last, part);
        let mut moved = Vec::new();
        for k in 0..words.len() {
            let mut word = fill;
            for (j, &each) in words.iter().enumerate().skip(k) {
                let at = self.constant(ty, self::amount(j - k));
                let hit = self.compare(Compare::Eq, whole, at);
                word = self.select(None, hit, each, word);
            }
            moved.push(word);
        }
        let mut words = Vec::new();
        for (k, &word) in moved.iter().enumerate() {
            let next = moved.get(k + 1).copied().unwrap_or(fill);
            let high = self.binary(near, word, part);
            let low = self.binary(back, next, one);
            let low = self.binary(back, low, rest);
            words.push(self.binary(Binary::Or, high, low));
        }
        if op == Binary::Shl {
            words.reverse();
        }
        words
    }

    /// Answers the comparison `op` of the words `a` and `b`: the last pair
    /// compares as `op` names, and each lower pair unsigned where every pair
    /// above it holds equal words.
    fn order(
        &mut self,
        op: Compare,
        a: &[Register],
        b: &[Register],
    ) -> Register {
        let last = a.len() - 1;
        let low = if last == 0 { op } else { self::unsigned(op) };
        let mut flag = self.compare(low, a[0], b[0]);
        for k in 1..=last {
            let op = if k == last { op } else { self::unsigned(op) };
            let high = self.compare(op, a[k], b[k]);
            let same = self.compare(Compare::Eq, a[k], b[k]);
            flag = self.select(None, same, flag, high);
        }
        flag
    }

    /// Answers the words `a` negated where `negative` holds.
    fn flip(&mut self, a: &[Register], negative: Register) -> Vec<Register> {
        let zero = self.constant(Type::I64, 0);
        let (negated, _) = self.carry(true, &vec![zero; a.len()], a);
        let pairs = a.iter().zip(negated);
        pairs
            .map(|(&x, y)| self.select(None, negative, y, x))
            .collect()
    }

    /// Answers `a`, an integer of `bits` bits, with its parts of `step` bits
    /// in reverse order.
    fn reverse(&mut self, a: Register, bits: u32, step: u32) -> Register {
        let mut sum = self.constant(a.ty, 0);
        let low = self.constant(a.ty, self::ones(step));
        for k in (0..bits).step_by(self::index(step.into())) {
            let down = self.constant(a.ty, k.into());
            let up = self.constant(a.ty, (bits - step - k).into());
            let part = self.binary(Binary::ShrU, a, down);
            let part = self.binary(Binary::And, part, low);
            let part = self.binary(Binary::Shl, part, up);
            sum = self.binary(Binary::Or, sum, part);
        }
        sum
    }

    /// Answers the quotient of the words `a` and `b`, or the remainder where
    /// `remainder` holds, signed where `signed` holds: one loop moves the
    /// bits of the magnitude of `a` from the top into the remainder, which
    /// gives up the magnitude of `b` wherever it holds it.
    fn divide(
        &mut self,
        a: &[Register],
        b: &[Register],
        signed: bool,
        remainder: bool,
    ) -> Vec<Register> {
        let (ty, count) = (Type::I64, a.len());
        let zero = self.constant(ty, 0);
        let [x, y] = [a, b].map(|words| match signed {
            true => self.compare(Compare::LtS, words[count - 1], zero),
            false => self.constant(Type::I32, 0),
        });
        let (left, right) = (self.flip(a, x), self.flip(b, y));
        let mut held = |from: Register| {
            let to = self.fresh(ty);
            self.copy(to, from);
            to
        };
        let quotient: Vec<_> = left.into_iter().map(&mut held).collect();
        let rest: Vec<_> = (0..count).map(|_| held(zero)).collect();
        let steps = self.constant(ty, 64 * self::amount(count));
        let [counter, one] = [steps, self.constant(ty, 1)];
        let head = Label(self.number());
        self.push(Instruction::Label(head));
        let both = [&quotient[..], &rest[..]].concat();
        let both = self.shift(Binary::Shl, &both, one);
        let (low, high) = both.split_at(count);
        let (less, borrow) = self.carry(true, high, &right);
        let fits = self.compare(Compare::Eq, borrow, zero);
        for k in 0..count {
            self.select(Some(rest[k]), fits, less[k], high[k]);
            self.copy(quotient[k], low[k]);
        }
        let bit = self.widen(fits, 1, false, ty);
        self.op(Binary::Or, quotient[0], quotient[0], bit);
        self.op(Binary::Sub, counter, counter, one);
        let more = self.compare(Compare::Ne, counter, zero);
        self.push(Instruction::Branch {
            condition: more,
            to: head,
        });
        if remainder {
            return self.flip(&rest, x);
        }
        let sign = self.binary(Binary::Xor, x, y);
        self.flip(&quotient, sign)
    }

    /// Writes the integer `node` of more than 64 bits into the float `to`,
    /// signed where `signed` holds: the 64 bits from the leading one of its
    /// magnitude, each bit below them gathered into the last of them, round
    /// once, and a power of two scales the answer.
    fn float(&mut self, to: Register, node: Node, signed: bool) -> Result<()> {
        let count = self.leaves(type_of(node))?.len();
        let words = self.words(node, count, signed)?;
        let (ty, last) = (Type::I64, count - 1);
        let zero = self.constant(ty, 0);
        let negative = match signed {
            true => self.compare(Compare::LtS, words[last], zero),
            false => self.constant(Type::I32, 0),
        };
        let words = self.flip(&words, negative);
        let mut lead = self.fresh(ty);
        self.unary(Unary::Clz, lead, words[last]);
        for k in (0..last).rev() {
            let above = self.constant(ty, 64 * self::amount(last - k));
            let empty = self.compare(Compare::Eq, lead, above);
            let more = self.fresh(ty);
            self.unary(Unary::Clz, more, words[k]);
            let sum = self.binary(Binary::Add, lead, more);
            lead = self.select(None, empty, sum, lead);
        }
        let words = self.shift(Binary::Shl, &words, lead);
        let mut top = words[last];
        for &word in &words[..last] {
            let filled = self.compare(Compare::Ne, word, zero);
            let filled = self.widen(filled, 1, false, ty);
            top = self.binary(Binary::Or, top, filled);
        }
        let value = self.fresh(to.ty);
        self.convert(Convert::FloatU, value, top);
        let (digits, bias) = if to.ty == Type::F32 {
            (23, 127)
        } else {
            (52, 1023)
        };
        let exponent = self.constant(ty, bias + 64 * self::amount(last));
        let exponent = self.binary(Binary::Sub, exponent, lead);
        let digits = self.constant(ty, digits);
        let exponent = self.binary(Binary::Shl, exponent, digits);
        let scale = self.fresh(self::integer(to.ty));
        self.resize(scale, exponent, 64, false);
        let power = self.fresh(to.ty);
        self.convert(Convert::Reinterpret, power, scale);
        let product = self.binary(Binary::Mul, value, power);
        let negated = self.fresh(to.ty);
        self.unary(Unary::Neg, negated, product);
        self.select(Some(to), negative, negated, product);
        Ok(())
    }

    /// Writes into `to` whether the float `x` falls in a class of `mask`,
    /// whose ten bits name in the order of LLVM the signaling and the quiet
    /// NaN, the negative infinity, normal, subnormal and zero, and the
    /// positive zero, subnormal, normal and infinity.
    fn class(&mut self, to: Register, x: Register, mask: u64) {
        let value = self.bits_of(x);
        let (ty, size) = (value.ty, width(value.ty));
        let digits = if size == 32 { 23 } else { 52 };
        let infinity = self::ones(size - 1 - digits) << digits;
        let quiet = infinity + (1 << (digits - 1));
        let bounds = [
            0,
            1,
            1 << digits,
            infinity,
            infinity + 1,
            quiet,
            1 << (size - 1),
        ];
        let zero = self.constant(ty, 0);
        let signs = [Compare::LtS, Compare::GeS]
            .map(|op| self.compare(op, value, zero));
        let all = self.constant(ty, self::ones(size - 1));
        let magnitude = self.binary(Binary::And, value, all);
        let mut flag = self.constant(Type::I32, 0);
        let spans = [(4, 5), (5, 6), (3, 4), (2, 3), (1, 2), (0, 1)];
        let spans = spans.into_iter().chain([(0, 1), (1, 2), (2, 3), (3, 4)]);
        for (k, (low, high)) in (0..).zip(spans) {
            if mask >> k & 1 == 0 {
                continue;
            }
            let [low, high] =
                [low, high].map(|at| self.constant(ty, bounds[at]));
            let above = self.compare(Compare::GeU, magnitude, low);
            let below = self.compare(Compare::LtU, magnitude, high);
            let mut hit = self.binary(Binary::And, above, below);
            if k >= 2 {
                hit = self.binary(Binary::And, hit, signs[usize::from(k >= 6)]);
            }
            flag = self.binary(Binary::Or, flag, hit);
        }
        self.copy(to, flag);
    }

    /// Writes the remainder of the floats `x` over `y` into `to`, exact: the
    /// multiples of `|y|` by powers of two, from the largest one up to `|x|`
    /// down to `|y|`, each leave `|x|` wherever they fit, and every
    /// subtraction holds its answer exactly.
    fn remainder(&mut self, to: Register, x: Register, y: Register) {
        let ty = x.ty;
        let [rest, step, unit] = [x, y, y].map(|from| {
            let to = self.fresh(ty);
            self.unary(Unary::Abs, to, from);
            to
        });
        let [zero, half, infinity] =
            [0.0, 0.5, f64::INFINITY].map(|n| self.real(ty, n));
        let positive = self.compare(Compare::Gt, unit, zero);
        let finite = self.compare(Compare::Lt, unit, infinity);
        let bounded = self.compare(Compare::Lt, rest, infinity);
        let usual = self.binary(Binary::And, positive, finite);
        let usual = self.binary(Binary::And, usual, bounded);
        let [grow, shrink, done] = [(); 3].map(|()| Label(self.number()));
        let rare = self.fresh(Type::I32);
        self.unary(Unary::Eqz, rare, usual);
        self.push(Instruction::Branch {
            condition: rare,
            to: done,
        });
        self.push(Instruction::Label(grow));
        let double = self.binary(Binary::Add, step, step);
        let fits = self.compare(Compare::Le, double, rest);
        self.select(Some(step), fits, double, step);
        self.push(Instruction::Branch {
            condition: fits,
            to: grow,
        });
        self.push(Instruction::Label(shrink));
        let less = self.binary(Binary::Sub, rest, step);
        let fits = self.compare(Compare::Ge, rest, step);
        self.select(Some(rest), fits, less, rest);
        self.op(Binary::Mul, step, step, half);
        let more = self.compare(Compare::Ge, step, unit);
        self.push(Instruction::Branch {
            condition: more,
            to: shrink,
        });
        self.push(Instruction::Label(done));
        let answer = self.binary(Binary::Copysign, rest, x);
        let nan = self.binary(Binary::Sub, infinity, infinity);
        let whole = self.compare(Compare::Eq, unit, infinity);
        let keep = self.binary(Binary::And, whole, bounded);
        let other = self.select(None, keep, x, nan);
        self.select(Some(to), usual, answer, other);
    }

    /// Writes the bits of `from`, the parts of a value of `source`, into
    /// `to`, the parts of `target`: each part of `to` gathers through a
    /// 64-bit integer every part of `from` its bytes cover.
    fn repack(
        &mut self,
        from: &[Register],
        source: Ty,
        to: &[Register],
        target: Ty,
    ) -> Result<()> {
        let parts = self.leaves(source)?;
        for (&to, (_, bits, at)) in to.iter().zip(self.leaves(target)?) {
            let mut sum = self.constant(Type::I64, 0);
            for (&from, &(_, size, start)) in from.iter().zip(&parts) {
                let end = start + u64::from(size.div_ceil(8));
                if end <= at || start >= at + u64::from(bits.div_ceil(8)) {
                    continue;
                }
                let part = self.bits_of(from);
                let part = self.widen(part, width(part.ty), false, Type::I64);
                let shift = self.constant(Type::I64, start.abs_diff(at) * 8);
                let op = if start >= at {
                    Binary::Shl
                } else {
                    Binary::ShrU
                };
                let part = self.binary(op, part, shift);
                sum = self.binary(Binary::Or, sum, part);
            }
            let value = self.fresh(self::integer(to.ty));
            self.resize(value, sum, 64, false);
            self.mask(value, bits);
            if to.ty.float() {
                self.convert(Convert::Reinterpret, to, value);
            } else {
                self.copy(to, value);
            }
        }
        Ok(())
    }

    /// Answers a fresh register holding `number` at the float type `ty`.
    fn real(&mut self, ty: Type, number: f64) -> Register {
        let double = self.constant(Type::F64, number.to_bits());
        if ty == Type::F64 {
            return double;
        }
        let to = self.fresh(ty);
        self.convert(Convert::Demote, to, double);
        to
    }

    /// Answers the bits of `from` in an integer register.
    fn bits_of(&mut self, from: Register) -> Register {
        if !from.ty.float() {
            return from;
        }
        let to = self.fresh(self::integer(from.ty));
        self.convert(Convert::Reinterpret, to, from);
        to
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
            LLVMIntegerTypeKind => {
                for k in 0..bits.div_ceil(64) {
                    let at = offset + 8 * u64::from(k);
                    leaves.push((Type::I64, (bits - 64 * k).min(64), at));
                }
                return Ok(());
            }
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
            LLVMArrayTypeKind | LLVMVectorTypeKind => {
                let size = size_of(self.layout, element(ty));
                for k in 0..self::span(ty) {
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
            LLVMVectorTypeKind => self.bits(element(ty)),
            _ => 64,
        }
    }

    /// Adds the bits of each scalar part of constant `node` to `numbers`.
    fn scalars(&self, node: Node, numbers: &mut Vec<u64>) -> Result<()> {
        let ty = type_of(node);
        let count = match type_kind(ty) {
            LLVMStructTypeKind => fields(ty),
            LLVMArrayTypeKind | LLVMVectorTypeKind => {
                u32::try_from(self::span(ty)).unwrap_or(u32::MAX)
            }
            LLVMIntegerTypeKind if self.bits(ty) > 64 => {
                let number = match kind(node) {
                    LLVMConstantIntValueKind => self::digits(node)?,
                    _ => i128::from(self.scalar(node)?),
                };
                for k in 0..self.leaves(ty)?.len() {
                    let word = (number >> (64 * k).min(127)).cast_unsigned();
                    let word = u64::try_from(word & u128::from(u64::MAX));
                    numbers.push(word.unwrap_or(0));
                }
                return Ok(());
            }
            _ => {
                numbers.push(self.scalar(node)?);
                return Ok(());
            }
        };
        let mut each = |k| match aggregate(node, k) {
            element if element.is_null() => {
                numbers.push(self.lane(node, k)?);
                Ok(())
            }
            element => self.scalars(element, numbers),
        };
        (0..count).try_for_each(&mut each)
    }

    /// Answers the lane `k` of the vector of addresses the constant step
    /// `node` takes from its base by the lanes of its indices.
    fn lane(&self, node: Node, k: u32) -> Result<u64> {
        if kind(node) != LLVMConstantExprValueKind
            || const_opcode(node) != LLVMGetElementPtr
        {
            outside!("a vector constant of {:?}", kind(node))
        }
        let at = |each: Node| match type_kind(type_of(each)) {
            LLVMVectorTypeKind => aggregate(each, k),
            _ => each,
        };
        let indices = (1..operands(node)).map(|i| at(operand(node, i)));
        let (offset, steps) = self.steps(source(node), indices);
        if !steps.is_empty() {
            outside!("a constant address of a computed index")
        }
        Ok(self.scalar(at(operand(node, 0)))?.wrapping_add(offset))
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
        Ok(number & self::ones(bits.min(64)))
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
        let each = |((ty, bits, _), n): (Leaf, u64)| (ty, n & self::ones(bits));
        Ok(leaves
            .map(each)
            .map(|(ty, n)| self.constant(ty, n))
            .collect())
    }

    /// Answers the register of the scalar `node`, or of its element at the
    /// open lane.
    fn one(&mut self, node: Node) -> Result<Register> {
        let registers = self.get(node)?;
        match registers.get(self.lane).or(registers.first()) {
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

/// Answers the unsigned form of the integer comparison `op`.
const fn unsigned(op: Compare) -> Compare {
    match op {
        Compare::GeS => Compare::GeU,
        Compare::GtS => Compare::GtU,
        Compare::LeS => Compare::LeU,
        Compare::LtS => Compare::LtU,
        other => other,
    }
}

/// Answers the integer type as wide as `ty`.
const fn integer(ty: Type) -> Type {
    match ty {
        Type::F32 => Type::I32,
        Type::F64 => Type::I64,
        other => other,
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

/// Answers `count` as a number.
fn amount(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Answers the bits the last of `count` words of an integer of `bits` bits
/// holds.
fn share(bits: u32, count: usize) -> u32 {
    bits - 64 * u32::try_from(count - 1).unwrap_or(0)
}

/// Answers the count of lanes the reader reads `node` in: one per element of
/// the vector an operation over elements writes, zero for a phi, whose moves
/// the transfers into its block write, and one elsewhere.
fn lanes(node: Node) -> u32 {
    let (code, ty) = (opcode(node), type_of(node));
    let whole = matches!(
        code,
        LLVMAddrSpaceCast
            | LLVMBitCast
            | LLVMExtractValue
            | LLVMFreeze
            | LLVMInsertElement
            | LLVMInsertValue
            | LLVMLoad
            | LLVMSelect
            | LLVMShuffleVector
    ) || (code == LLVMCall && intrinsic(called(node)) == 0);
    match (code, type_kind(ty)) {
        (LLVMPHI, _) => 0,
        (_, LLVMVectorTypeKind) if !whole => elements(ty),
        _ => 1,
    }
}

/// Answers the count of the lanes of `ty`, one for a type other than a
/// vector.
fn lanes_of(ty: Ty) -> usize {
    match type_kind(ty) {
        LLVMVectorTypeKind => self::index(elements(ty).into()),
        _ => 1,
    }
}

/// Answers the count of the elements of the array or vector `ty`.
fn span(ty: Ty) -> u64 {
    match type_kind(ty) {
        LLVMVectorTypeKind => elements(ty).into(),
        _ => length(ty),
    }
}

/// Answers the integer constant `node` from its text, which spells its value
/// in decimal after its type.
fn digits(node: Node) -> Result<i128> {
    // SAFETY: LLVM answers the text of the node as a string it owns, which
    // the call releases after the read.
    let number = unsafe {
        let text = LLVMPrintValueToString(node);
        let words = CStr::from_ptr(text).to_str().ok();
        let number =
            words.and_then(|each| each.rsplit(' ').next()?.parse().ok());
        LLVMDisposeMessage(text);
        number
    };
    match number {
        Some(number) => Ok(number),
        None => outside!("an integer constant beyond 128 bits"),
    }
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

/// Answers the name the declaration `function` imports under: the value of
/// its `IMPORT_NAME` attribute, or its own name.
fn imported(function: Node) -> String {
    self::attribute(function, IMPORT_NAME)
        .unwrap_or_else(|| self::name(function))
}

/// Answers the extension function whose fallback body `function` holds: the
/// values of its `NAMESPACE` and `NAME` attributes.
fn extension(function: Node) -> Option<Extension> {
    let namespace = self::attribute(function, NAMESPACE)?;
    let name = self::attribute(function, NAME)?;
    Some(Extension { namespace, name })
}

/// Answers the value of the attribute `key` of `function`.
fn attribute(function: Node, key: &str) -> Option<String> {
    let mut length = 0;
    let count = u32::try_from(key.len()).unwrap_or(0);
    // SAFETY: LLVM answers the attribute of the function, and the bytes of
    // its value and their count.
    let bytes = unsafe {
        let (index, key) = (LLVMAttributeFunctionIndex, key.as_ptr().cast());
        let found = LLVMGetStringAttributeAtIndex(function, index, key, count);
        if found.is_null() {
            return None;
        }
        let value = LLVMGetStringAttributeValue(found, &raw mut length);
        slice::from_raw_parts(value.cast::<u8>(), self::index(length.into()))
    };
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Turns the call `node` of an intrinsic into the call of the function `name`
/// of the C library, which the module defines or which this declares.
fn library(node: Node, name: &CStr) {
    let callee = self::called(node);
    // SAFETY: the call and its callee live in their module, and the function
    // takes the type of the intrinsic, so the call stays whole.
    unsafe {
        let module = LLVMGetGlobalParent(callee);
        let mut function = LLVMGetNamedFunction(module, name.as_ptr());
        if function.is_null() {
            let ty = LLVMGlobalGetValueType(callee);
            function = LLVMAddFunction(module, name.as_ptr(), ty);
        }
        LLVMSetOperand(node, self::operands(node) - 1, function);
    }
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
    asm(node: Node, length: *mut usize) -> *const ::core::ffi::c_char = LLVMGetInlineAsmAsmString;
    bitcast(node: Node, ty: Ty) -> Node = LLVMConstBitCast;
    called(node: Node) -> Node = LLVMGetCalledValue;
    case(node: Node, index: u32) -> Node = LLVMGetSwitchCaseValue;
    condition(node: Node) -> Node = LLVMGetCondition;
    const_opcode(node: Node) -> LLVMOpcode = LLVMGetConstOpcode;
    defined(node: Node) -> u32 = LLVMCountBasicBlocks;
    element(ty: Ty) -> Ty = LLVMGetElementType;
    elements(ty: Ty) -> u32 = LLVMGetVectorSize;
    fcmp(node: Node) -> LLVMRealPredicate = LLVMGetFCmpPredicate;
    field(ty: Ty, index: u32) -> Ty = LLVMStructGetTypeAtIndex;
    fields(ty: Ty) -> u32 = LLVMCountStructElementTypes;
    fixed(node: Node) -> i32 = LLVMIsConstant;
    icmp(node: Node) -> LLVMIntPredicate = LLVMGetICmpPredicate;
    flags(node: Node) -> ::llvm_sys::LLVMGEPNoWrapFlags = LLVMGEPGetNoWrapFlags;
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
    shuffle(node: Node, index: u32) -> i32 = LLVMGetMaskValue;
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
