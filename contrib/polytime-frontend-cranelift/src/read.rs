//! The source direction: functions of Cranelift IR read into PolyASM IR.

use ::alloc::{
    string::{String, ToString},
    vec::Vec,
};
use ::cranelift_codegen::ir::{
    self, BlockArg, BlockCall, ExternalName, FuncRef, Function, Inst,
    InstructionData, LibCall, Opcode, Signature, UserFuncName, Value as Node,
    condcodes::{CondCode, FloatCC},
    types,
};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Binary, Bytes, Compare, Convert, Gemm, Import, Instruction,
        Label, Matrix, Program, Record, Register, Type, Unary, Value,
    },
};
use ::wasm_direct_core::error::bail;

use crate::consts::{
    ATOMICS, BASE, BINARY, CONVERTS, ENTRY, FLOATS, IMPORTS, INTS, NOWHERE,
    RECORDS, ROW, STACK, TYPES, UNARY,
};

/// Reads `functions` into PolyASM IR on top of `program`, whose imports,
/// globals and pages stand ahead of the ones the functions add.
pub(crate) fn read(
    functions: &[Function],
    mut program: Program,
) -> Result<Program> {
    let names: Vec<_> = functions.iter().map(|f| self::name(&f.name)).collect();
    let mut stack = None;
    for function in functions {
        let count = function.dfg.num_values().max(function.dfg.num_blocks());
        let record = Reader {
            program: &mut program,
            names: &names,
            stack: &mut stack,
            function,
            count: self::number(count),
            body: Vec::new(),
            frame: None,
            slots: Vec::new(),
        }
        .record()?;
        if record.name == ENTRY {
            program.entry = u32::try_from(program.records.len()).ok();
        }
        program.records.push(record);
    }
    let top = BASE + STACK;
    let global = stack.and_then(|k| program.globals.get_mut(self::index(k)));
    if let Some(global) = global {
        *global = self::value(global.ty(), top);
        program.pages = program.pages.max(top.div_ceil(PAGE));
    }
    Ok(program)
}

/// The reader of one function.
struct Reader<'a> {
    /// The program the functions extend.
    program: &'a mut Program,
    /// The name of each function, by ordinal.
    names: &'a [String],
    /// The global holding the stack pointer, once a frame takes it.
    stack: &'a mut Option<u32>,
    /// The function.
    function: &'a Function,
    /// The count of the registers and labels of the record.
    count: u32,
    /// The body of the record.
    body: Vec<Instruction>,
    /// The stack pointer, the bytes and the global of the frame.
    frame: Option<(Register, u64, u32)>,
    /// The offset of each stack slot in the frame.
    slots: Vec<u64>,
}

impl Reader<'_> {
    /// Reads the function into a record: each value as the register of its
    /// number, and each block as the label of its number.
    fn record(mut self) -> Result<Record> {
        let function = self.function;
        let layout = &function.layout;
        let entry = layout.entry_block().map(|b| function.dfg.block_params(b));
        let parameters = entry.unwrap_or_default().iter();
        let parameters = parameters.map(|&value| self.register(value));
        let parameters = parameters.collect::<Result<_>>()?;
        let results = function.signature.returns.iter();
        let results = results.map(|each| self::ty(each.value_type));
        let results = results.collect::<Result<_>>()?;
        self.open()?;
        for block in layout.blocks() {
            self.push(Instruction::Label(Label(block.as_u32())));
            for inst in layout.block_insts(block) {
                self.instruction(inst)?;
            }
        }
        let name = self::name(&function.name);
        let body = self.body;
        Ok(Record {
            name,
            parameters,
            results,
            body,
        })
    }

    /// Opens the frame of the function below the stack pointer where the
    /// function takes the address of a stack slot, each slot at its offset.
    fn open(&mut self) -> Result<()> {
        let function = self.function;
        let layout = &function.layout;
        let mut insts = layout.blocks().flat_map(|b| layout.block_insts(b));
        let opcode = |inst: Inst| function.dfg.insts[inst].opcode();
        let Some(inst) = insts.find(|&inst| opcode(inst) == Opcode::StackAddr)
        else {
            return Ok(());
        };
        let ty = self.register(function.dfg.first_result(inst))?.ty;
        let mut size = 0_u64;
        for slot in function.sized_stack_slots.values() {
            let at = size.next_multiple_of(1 << slot.align_shift);
            self.slots.push(at);
            size = at + u64::from(slot.size);
        }
        let globals = &mut self.program.globals;
        let global = *self.stack.get_or_insert_with(|| {
            globals.push(self::value(ty, 0));
            self::number(globals.len() - 1)
        });
        if globals.get(self::index(global)).map(|each| each.ty()) != Some(ty) {
            outside!("frames of two address types")
        }
        let sp = self.fresh(ty);
        self.push(Instruction::GlobalGet { to: sp, global });
        let size = size.next_multiple_of(16);
        let bytes = self.constant(ty, size);
        self.op(Binary::Sub, sp, sp, bytes);
        self.push(Instruction::GlobalSet { global, from: sp });
        self.frame = Some((sp, size, global));
        Ok(())
    }

    /// Reads one instruction.
    fn instruction(&mut self, inst: Inst) -> Result<()> {
        let function = self.function;
        let dfg = &function.dfg;
        let (data, nodes) = (&dfg.insts[inst], dfg.inst_args(inst));
        let opcode = data.opcode();
        let args = nodes.iter().map(|&node| self.register(node));
        let args = args.collect::<Result<Vec<_>>>()?;
        let results = dfg.inst_results(inst).iter();
        let results = results.map(|&node| self.register(node));
        let results = results.collect::<Result<Vec<_>>>()?;
        let at = |k| args.get(k).copied().unwrap_or(NOWHERE);
        let (a, b, c) = (at(0), at(1), at(2));
        let to = results.first().copied().unwrap_or(NOWHERE);
        let bits = dfg.ctrl_typevar(inst).bits();
        let wide = nodes.first().map_or(0, |&node| dfg.value_type(node).bits());
        let offset = data.load_store_offset().unwrap_or(0);
        match (opcode, *data) {
            (Opcode::Nop | Opcode::SequencePoint, _) => {}
            (_, InstructionData::UnaryImm { imm, .. }) => {
                let number = imm.bits().cast_unsigned() & self::ones(bits);
                let value = self::value(to.ty, number);
                self.push(Instruction::Const { to, value });
            }
            (_, InstructionData::UnaryIeee32 { imm, .. }) => {
                let value = Value::F32(imm.bits());
                self.push(Instruction::Const { to, value });
            }
            (_, InstructionData::UnaryIeee64 { imm, .. }) => {
                let value = Value::F64(imm.bits());
                self.push(Instruction::Const { to, value });
            }
            (_, InstructionData::IntCompare { cond, .. }) => {
                let Some(op) = self::left(&INTS, cond) else {
                    outside!("the comparison {cond}")
                };
                let (a, b) = self.signs(a, b, bits, cond.unsigned() != cond);
                self.push(Instruction::Compare { op, to, a, b });
            }
            (_, InstructionData::FloatCompare { cond, .. }) => {
                let flag = self.fcmp(cond, a, b);
                self.copy(to, flag);
            }
            (_, InstructionData::Call { func_ref, .. }) => {
                self.call(func_ref, false, args, results)?;
            }
            (_, InstructionData::FuncAddr { func_ref, .. }) => {
                self.call(func_ref, true, args, results)?;
            }
            (_, InstructionData::StackAddr { stack_slot, .. }) => {
                let slot = self.slots.get(self::index(stack_slot.as_u32()));
                let frame = self.frame.filter(|&(sp, ..)| sp.ty == to.ty);
                let (Some((sp, ..)), Some(&at)) = (frame, slot) else {
                    outside!("a stack address of {bits} bits")
                };
                let at = at.wrapping_add_signed(offset.into());
                let at = self.constant(sp.ty, at);
                self.op(Binary::Add, to, sp, at);
            }
            (_, InstructionData::AtomicRmw { op, .. }) => {
                let Some(op) = self::left(&ATOMICS, op) else {
                    outside!("the atomic {op}")
                };
                let (access, value) = (self.access(a, 0, bits, true)?, b);
                self.push(Instruction::Atomic {
                    op,
                    to,
                    access,
                    value,
                });
            }
            (Opcode::AtomicCas, _) => {
                let access = self.access(a, 0, bits, true)?;
                self.push(Instruction::Exchange {
                    to,
                    access,
                    expected: b,
                    replacement: c,
                });
            }
            (
                Opcode::Load
                | Opcode::Uload8
                | Opcode::Sload8
                | Opcode::Uload16
                | Opcode::Sload16
                | Opcode::Uload32
                | Opcode::Sload32
                | Opcode::AtomicLoad,
                _,
            ) => {
                let atomic = opcode == Opcode::AtomicLoad;
                let access =
                    self.access(a, offset, self::moved(opcode, bits), atomic)?;
                let signed = matches!(
                    opcode,
                    Opcode::Sload8 | Opcode::Sload16 | Opcode::Sload32
                );
                self.push(Instruction::Load { to, access, signed });
                if signed {
                    self.mask(to, bits);
                }
            }
            (
                Opcode::Store
                | Opcode::Istore8
                | Opcode::Istore16
                | Opcode::Istore32
                | Opcode::AtomicStore,
                _,
            ) => {
                let atomic = opcode == Opcode::AtomicStore;
                let access =
                    self.access(b, offset, self::moved(opcode, bits), atomic)?;
                self.push(Instruction::Store { from: a, access });
            }
            (Opcode::Jump | Opcode::Brif | Opcode::BrTable, _) => {
                self.transfer(opcode, data, a)?;
            }
            (Opcode::Return, _) => {
                if let Some((sp, size, global)) = self.frame {
                    let size = self.constant(sp.ty, size);
                    let from = self.binary(Binary::Add, sp, size);
                    self.push(Instruction::GlobalSet { global, from });
                }
                self.push(Instruction::Return(args));
            }
            (Opcode::Trap | Opcode::Debugtrap, _) => {
                self.push(Instruction::Trap);
            }
            (Opcode::Trapz | Opcode::Trapnz, _) => {
                self.trap(a, opcode == Opcode::Trapz);
            }
            (Opcode::CallIndirect, _) => {
                let one = self.constant(a.ty, 1);
                let callee = self.binary(Binary::Sub, a, one);
                let arguments = args.get(1..).unwrap_or_default().to_vec();
                self.push(Instruction::CallIndirect {
                    callee,
                    arguments,
                    results,
                });
            }
            (Opcode::Select | Opcode::SelectSpectreGuard, _) => {
                self.select(Some(to), a, b, c);
            }
            (Opcode::Fence, _) => self.push(Instruction::Fence),
            (Opcode::Uextend | Opcode::Sextend | Opcode::Ireduce, _) => {
                self.resize(to, a, wide, opcode == Opcode::Sextend);
                self.mask(to, bits);
            }
            (Opcode::Bitcast, _) if to.ty == a.ty => self.copy(to, a),
            (Opcode::Bitcast, _) => {
                self.convert(Convert::Reinterpret, to, a);
            }
            (Opcode::Ineg, _) => {
                let zero = self.constant(a.ty, 0);
                self.op(Binary::Sub, to, zero, a);
                self.mask(to, bits);
            }
            (Opcode::Iabs, _) => {
                let x = self.sign(a, bits);
                let zero = self.constant(x.ty, 0);
                let negative = self.binary(Binary::Sub, zero, x);
                let condition = self.compare(Compare::LtS, x, zero);
                self.select(Some(to), condition, negative, x);
                self.mask(to, bits);
            }
            (Opcode::Bnot, _) => {
                let ones = self.constant(a.ty, u64::MAX);
                self.op(Binary::Xor, to, a, ones);
                self.mask(to, bits);
            }
            (Opcode::Smin | Opcode::Smax | Opcode::Umin | Opcode::Umax, _) => {
                let op = match opcode {
                    Opcode::Smin => Compare::LtS,
                    Opcode::Smax => Compare::GtS,
                    Opcode::Umin => Compare::LtU,
                    _ => Compare::GtU,
                };
                let signed = matches!(opcode, Opcode::Smin | Opcode::Smax);
                let (x, y) = self.signs(a, b, bits, signed);
                let condition = self.compare(op, x, y);
                self.select(Some(to), condition, a, b);
            }
            (Opcode::Umulhi | Opcode::Smulhi, _) => {
                self.high(to, a, b, bits, opcode == Opcode::Smulhi);
            }
            (Opcode::Bswap, _) => {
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
            (Opcode::Bmask, _) => {
                let zero = self.constant(a.ty, 0);
                let flag = self.compare(Compare::Ne, a, zero);
                let all = self.fresh(to.ty);
                self.resize(all, flag, 32, false);
                let zero = self.constant(to.ty, 0);
                self.op(Binary::Sub, to, zero, all);
                self.mask(to, bits);
            }
            (Opcode::Fma, _) => {
                let product = self.binary(Binary::Mul, a, b);
                self.op(Binary::Add, to, product, c);
            }
            (
                Opcode::UaddOverflow
                | Opcode::UaddOverflowTrap
                | Opcode::SaddOverflow
                | Opcode::UsubOverflow
                | Opcode::SsubOverflow
                | Opcode::UmulOverflow
                | Opcode::SmulOverflow,
                _,
            ) => {
                let (op, signed) = match opcode {
                    Opcode::UaddOverflow | Opcode::UaddOverflowTrap => {
                        (Binary::Add, false)
                    }
                    Opcode::SaddOverflow => (Binary::Add, true),
                    Opcode::UsubOverflow => (Binary::Sub, false),
                    Opcode::SsubOverflow => (Binary::Sub, true),
                    Opcode::UmulOverflow => (Binary::Mul, false),
                    _ => (Binary::Mul, true),
                };
                let flag = self.overflow(op, signed, [a, b], bits, to);
                match results.get(1) {
                    Some(&carry) => self.copy(carry, flag),
                    None => self.trap(flag, false),
                }
            }
            _ => self.operation(opcode, to, [a, b], [bits, wide])?,
        }
        Ok(())
    }

    /// Reads one operation of the tables of binary, unary and conversion
    /// operations into `to`, its integers narrower than their registers
    /// extended with their sign where the operation reads it, and cut back
    /// to their bits where the operation carries past them.
    fn operation(
        &mut self,
        opcode: Opcode,
        to: Register,
        [a, b]: [Register; 2],
        [bits, wide]: [u32; 2],
    ) -> Result<()> {
        let found = |codes: &[Opcode; 2]| codes.contains(&opcode);
        if let Some(&(op, _)) = BINARY.iter().find(|each| found(&each.1)) {
            let (signed, wraps, shift) = match op {
                Binary::DivS | Binary::RemS => (true, true, false),
                Binary::Add | Binary::Sub | Binary::Mul => (false, true, false),
                Binary::ShrS => (true, true, true),
                Binary::Shl => (false, true, true),
                Binary::Rotl | Binary::Rotr if bits < 32 => {
                    outside!("a rotation of {bits} bits")
                }
                Binary::ShrU | Binary::Rotl | Binary::Rotr => {
                    (false, false, true)
                }
                _ => (false, false, false),
            };
            let b = if shift { self.amount(b, a.ty, bits) } else { b };
            let (a, b) = self.signs(a, b, bits, signed);
            self.op(op, to, a, b);
            if wraps {
                self.mask(to, bits);
            }
        } else if let Some(&(op, _)) = UNARY.iter().find(|each| found(&each.1))
        {
            let extra = self::width(a.ty).saturating_sub(bits);
            let mut from = a;
            if opcode == Opcode::Ctz && extra > 0 {
                let stop = self.constant(a.ty, 1 << bits);
                from = self.binary(Binary::Or, a, stop);
            }
            self.push(Instruction::Unary { op, to, from });
            if opcode == Opcode::Clz && extra > 0 {
                let extra = self.constant(a.ty, extra.into());
                self.op(Binary::Sub, to, to, extra);
            }
        } else if let Some(op) = self::left(&CONVERTS, opcode) {
            if !to.ty.float() && bits < 32 {
                outside!("a conversion to {bits} bits")
            }
            let from = match opcode {
                Opcode::FcvtFromSint => self.sign(a, wide),
                _ => a,
            };
            self.convert(op, to, from);
        } else {
            outside!("the instruction {opcode}")
        }
        Ok(())
    }

    /// Reads one jump, branch or table, and the moves of the arguments each
    /// of its edges carries.
    fn transfer(
        &mut self,
        opcode: Opcode,
        data: &InstructionData,
        index: Register,
    ) -> Result<()> {
        let function = self.function;
        let dfg = &function.dfg;
        let edges =
            data.branch_destination(&dfg.jump_tables, &dfg.exception_tables);
        let mut stubs = Vec::new();
        let landings: Vec<_> = edges
            .iter()
            .map(|&edge| self.edge(edge, &mut stubs))
            .collect();
        match (opcode, &landings[..]) {
            (Opcode::Jump, &[to]) => self.push(Instruction::Jump(to)),
            (Opcode::Brif, &[to, otherwise]) => {
                let condition = index;
                self.push(Instruction::Branch { condition, to });
                self.push(Instruction::Jump(otherwise));
            }
            (Opcode::BrTable, &[default, ref targets @ ..]) => {
                let targets = targets.to_vec();
                self.push(Instruction::Switch {
                    index,
                    targets,
                    default,
                });
            }
            _ => outside!("the transfer {opcode}"),
        }
        for (stub, edge) in stubs {
            self.push(Instruction::Label(stub));
            let block = edge.block(&dfg.value_lists);
            let parameters = dfg.block_params(block);
            let mut moves = Vec::new();
            for (argument, &parameter) in
                edge.args(&dfg.value_lists).zip(parameters)
            {
                let BlockArg::Value(argument) = argument else {
                    outside!("the block argument {argument}")
                };
                let from = self.register(argument)?;
                let temporary = self.fresh(from.ty);
                self.copy(temporary, from);
                moves.push((self.register(parameter)?, temporary));
            }
            for (to, from) in moves {
                self.copy(to, from);
            }
            self.push(Instruction::Jump(Label(block.as_u32())));
        }
        Ok(())
    }

    /// Answers the landing of `edge`: the label of its block, or a stub that
    /// moves its arguments into the parameters of its block first.
    fn edge(
        &mut self,
        edge: BlockCall,
        stubs: &mut Vec<(Label, BlockCall)>,
    ) -> Label {
        let pool = &self.function.dfg.value_lists;
        if edge.len(pool) == 0 {
            return Label(edge.block(pool).as_u32());
        }
        let stub = self.label();
        stubs.push((stub, edge));
        stub
    }

    /// Reads one call of `func_ref` over `arguments` into `results`, or the
    /// address of its record where `address` holds: of a row, of a library
    /// function, of a record or of an import.
    fn call(
        &mut self,
        func_ref: FuncRef,
        address: bool,
        arguments: Vec<Register>,
        results: Vec<Register>,
    ) -> Result<()> {
        let function = self.function;
        let callee = &function.dfg.ext_funcs[func_ref];
        let (namespace, index) = match callee.name {
            ExternalName::User(name) => {
                let name = &function.params.user_named_funcs()[name];
                (name.namespace, name.index)
            }
            ExternalName::TestCase(ref name) => {
                let name = String::from_utf8_lossy(name.raw());
                if let Some(row) = name.strip_prefix(ROW).filter(|_| !address) {
                    return self.row(row, &arguments, &results);
                }
                match self.names.iter().position(|each| *each == name) {
                    Some(record) => (RECORDS, self::number(record)),
                    None => {
                        let signature =
                            &function.dfg.signatures[callee.signature];
                        (IMPORTS, self.import(&name, signature)?)
                    }
                }
            }
            ExternalName::LibCall(
                call @ (LibCall::Memcpy | LibCall::Memmove | LibCall::Memset),
            ) if !address => {
                let &[to, from, length] = &arguments[..] else {
                    outside!("{call} over {} operands", arguments.len())
                };
                self.push(match call {
                    LibCall::Memset => Instruction::MemoryFill {
                        to,
                        value: from,
                        length,
                    },
                    _ => Instruction::MemoryCopy { to, from, length },
                });
                if let Some(&answer) = results.first() {
                    self.copy(answer, to);
                }
                return Ok(());
            }
            ref other => outside!("the callee {other:?}"),
        };
        let to = results.first().copied().unwrap_or(NOWHERE);
        let records = self.names.len();
        let imports = self.program.imports.len();
        self.push(match (namespace, address) {
            (RECORDS, false) if self::index(index) < records => {
                Instruction::Call {
                    record: index,
                    arguments,
                    results,
                }
            }
            (RECORDS, true) if self::index(index) < records => {
                let value = self::value(to.ty, u64::from(index) + 1);
                Instruction::Const { to, value }
            }
            (IMPORTS, false) if self::index(index) < imports => {
                Instruction::Host {
                    import: index,
                    arguments,
                    results,
                }
            }
            _ => outside!("the callee u{namespace}:{index}"),
        });
        Ok(())
    }

    /// Answers the import of `name`, adding it with `signature` on its first
    /// call.
    fn import(&mut self, name: &str, signature: &Signature) -> Result<u32> {
        let imports = &self.program.imports;
        if let Some(k) = imports.iter().position(|each| each.name == name) {
            return Ok(self::number(k));
        }
        let types = |list: &[ir::AbiParam]| -> Result<Vec<Type>> {
            list.iter().map(|each| self::ty(each.value_type)).collect()
        };
        let import = Import {
            name: name.into(),
            parameters: types(&signature.params)?,
            results: types(&signature.returns)?,
        };
        self.program.imports.push(import);
        Ok(self::number(self.program.imports.len() - 1))
    }

    /// Reads one call of the row `name`, its ordinals closing the name.
    fn row(
        &mut self,
        name: &str,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let at = name
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(name.len());
        let (row, tail) = name.split_at(at);
        let row = row.strip_suffix('_').unwrap_or(row);
        let ordinals: Vec<usize> = tail
            .split('_')
            .filter(|each| !each.is_empty())
            .map(|each| each.parse().unwrap_or(usize::MAX))
            .collect();
        let instruction = match (row, &ordinals[..], arguments, results) {
            ("global_get", &[global], [], &[to]) => {
                let global = self::number(global);
                Instruction::GlobalGet { to, global }
            }
            ("global_set", &[global], &[from], []) => {
                let global = self::number(global);
                Instruction::GlobalSet { global, from }
            }
            (
                "gemm",
                &[element],
                &[rows, columns, depth, a, sa, b, sb, c, sc],
                [],
            ) => {
                let matrix = |(address, stride)| Matrix { address, stride };
                let [a, b, c] = [(a, sa), (b, sb), (c, sc)].map(matrix);
                let element = crate::pick(&TYPES, element)?;
                Instruction::Gemm(Gemm {
                    element,
                    rows,
                    columns,
                    depth,
                    a,
                    b,
                    c,
                })
            }
            _ => {
                let answer = results.first().copied();
                for row in crate::decode(row, &ordinals, arguments, answer)? {
                    self.push(row);
                }
                return Ok(());
            }
        };
        self.push(instruction);
        Ok(())
    }

    /// Answers a fresh register holding the float comparison `cc` of `a`
    /// and `b`: the comparison it names, the unordered pairs, or the
    /// negation of its complement.
    fn fcmp(&mut self, cc: FloatCC, a: Register, b: Register) -> Register {
        if let Some(op) = self::left(&FLOATS, cc) {
            return self.compare(op, a, b);
        }
        if !matches!(cc, FloatCC::Unordered | FloatCC::UnorderedOrEqual) {
            let flag = self.fcmp(cc.complement(), a, b);
            let one = self.constant(Type::I32, 1);
            return self.binary(Binary::Xor, flag, one);
        }
        let x = self.compare(Compare::Ne, a, a);
        let y = self.compare(Compare::Ne, b, b);
        let flag = self.binary(Binary::Or, x, y);
        if cc == FloatCC::Unordered {
            return flag;
        }
        let equal = self.compare(Compare::Eq, a, b);
        self.binary(Binary::Or, flag, equal)
    }

    /// Stops the guest where `condition` holds zero, if `zero` holds, or a
    /// value other than zero elsewhere.
    fn trap(&mut self, mut condition: Register, zero: bool) {
        let (to, from) = (self.label(), condition);
        if !zero {
            condition = self.fresh(Type::I32);
            let (op, to) = (Unary::Eqz, condition);
            self.push(Instruction::Unary { op, to, from });
        }
        self.push(Instruction::Branch { condition, to });
        self.push(Instruction::Trap);
        self.push(Instruction::Label(to));
    }

    /// Writes into `to` the high half of the product of `a` and `b`,
    /// integers of `bits` bits, signed where `signed` holds: through one
    /// product of 64 bits up to 32 bits, and through the products of their
    /// halves at 64 bits.
    fn high(
        &mut self,
        to: Register,
        a: Register,
        b: Register,
        bits: u32,
        signed: bool,
    ) {
        let shift = if signed { Binary::ShrS } else { Binary::ShrU };
        if bits <= 32 {
            let x = self.widen(a, bits, signed, Type::I64);
            let y = self.widen(b, bits, signed, Type::I64);
            let product = self.binary(Binary::Mul, x, y);
            let width = self.constant(Type::I64, bits.into());
            let high = self.binary(shift, product, width);
            self.resize(to, high, 64, false);
            return self.mask(to, bits);
        }
        let half = self.constant(Type::I64, 32);
        let low = self.constant(Type::I64, u32::MAX.into());
        let [a0, b0] = [a, b].map(|x| self.binary(Binary::And, x, low));
        let [a1, b1] = [a, b].map(|x| self.binary(shift, x, half));
        let w0 = self.binary(Binary::Mul, a0, b0);
        let carry = self.binary(Binary::ShrU, w0, half);
        let t = self.binary(Binary::Mul, a1, b0);
        let t = self.binary(Binary::Add, t, carry);
        let w1 = self.binary(Binary::And, t, low);
        let w2 = self.binary(shift, t, half);
        let cross = self.binary(Binary::Mul, a0, b1);
        let w1 = self.binary(Binary::Add, cross, w1);
        let w1 = self.binary(shift, w1, half);
        let top = self.binary(Binary::Mul, a1, b1);
        let top = self.binary(Binary::Add, top, w2);
        self.op(Binary::Add, to, top, w1);
    }

    /// Writes `op` of `a` and `b`, integers of `bits` bits, into `to`, and
    /// answers the register that holds `1` where the operation overflows.
    fn overflow(
        &mut self,
        op: Binary,
        signed: bool,
        [a, b]: [Register; 2],
        bits: u32,
        to: Register,
    ) -> Register {
        if bits < 64 {
            let x = self.widen(a, bits, signed, Type::I64);
            let y = self.widen(b, bits, signed, Type::I64);
            let full = self.binary(op, x, y);
            self.resize(to, full, 64, false);
            self.mask(to, bits);
            let back = self.widen(to, bits, signed, Type::I64);
            return self.compare(Compare::Ne, full, back);
        }
        self.op(op, to, a, b);
        let zero = self.constant(a.ty, 0);
        match (op, signed) {
            (Binary::Add, false) => self.compare(Compare::LtU, to, a),
            (Binary::Sub, false) => self.compare(Compare::LtU, a, b),
            (Binary::Mul, _) => {
                let high = self.fresh(a.ty);
                self.high(high, a, b, bits, signed);
                let mut sign = zero;
                if signed {
                    let last = self.constant(a.ty, 63);
                    sign = self.binary(Binary::ShrS, to, last);
                }
                self.compare(Compare::Ne, high, sign)
            }
            _ => {
                let x = self.binary(Binary::Xor, a, to);
                let y = match op {
                    Binary::Add => self.binary(Binary::Xor, b, to),
                    _ => self.binary(Binary::Xor, a, b),
                };
                let both = self.binary(Binary::And, x, y);
                self.compare(Compare::LtS, both, zero)
            }
        }
    }

    /// Answers the access of `bits` bits at `address` plus `offset`, a
    /// negative offset added to the address first.
    fn access(
        &mut self,
        address: Register,
        offset: i32,
        bits: u32,
        atomic: bool,
    ) -> Result<Access> {
        let (address, offset) = match u64::try_from(offset) {
            Ok(offset) => (address, offset),
            Err(_) => {
                let offset = i64::from(offset).cast_unsigned();
                let offset = self.constant(address.ty, offset);
                (self.binary(Binary::Add, address, offset), 0)
            }
        };
        let bytes = match bits {
            8 => Bytes::One,
            16 => Bytes::Two,
            32 => Bytes::Four,
            64 => Bytes::Eight,
            _ => outside!("an access of {bits} bits"),
        };
        Ok(Access {
            address,
            offset,
            bytes,
            atomic,
        })
    }

    /// Answers the shift `amount` at `ty`, kept below `bits` where `bits`
    /// stays narrower than the register.
    fn amount(&mut self, amount: Register, ty: Type, bits: u32) -> Register {
        let mut to = amount;
        if amount.ty != ty {
            to = self.fresh(ty);
            self.resize(to, amount, self::width(amount.ty), false);
        }
        if bits < self::width(ty) {
            let last = self.constant(ty, (bits - 1).into());
            to = self.binary(Binary::And, to, last);
        }
        to
    }

    /// Answers the register of `value`.
    fn register(&self, value: Node) -> Result<Register> {
        let dfg = &self.function.dfg;
        let value = dfg.resolve_aliases(value);
        let (index, ty) = (value.as_u32(), self::ty(dfg.value_type(value))?);
        Ok(Register { index, ty })
    }

    /// Answers the next fresh number of the record.
    fn number(&mut self) -> u32 {
        self.count += 1;
        self.count - 1
    }

    /// Answers a fresh label of the record.
    fn label(&mut self) -> Label {
        Label(self.number())
    }

    /// Answers a fresh register of `ty`.
    fn fresh(&mut self, ty: Type) -> Register {
        let index = self.number();
        Register { index, ty }
    }

    /// Adds one instruction to the record.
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
        if (1..self::width(register.ty)).contains(&bits) {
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

    /// Answers the integer of `bits` bits in `from` extended with its sign
    /// to the whole register.
    fn sign(&mut self, from: Register, bits: u32) -> Register {
        let op = match bits {
            8 => Unary::Extend8S,
            16 => Unary::Extend16S,
            _ => return from,
        };
        let to = self.fresh(from.ty);
        self.push(Instruction::Unary { op, to, from });
        to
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

/// Answers the register type of `ty`, each integer narrower than 32 bits
/// held in 32 bits.
fn ty(ty: ir::Type) -> Result<Type> {
    Ok(match ty {
        types::I8 | types::I16 | types::I32 => Type::I32,
        types::I64 => Type::I64,
        types::F32 => Type::F32,
        types::F64 => Type::F64,
        other => outside!("a value of {other}"),
    })
}

/// Answers the bits a load or a store of `opcode` moves, `bits` for the full
/// forms.
const fn moved(opcode: Opcode, bits: u32) -> u32 {
    match opcode {
        Opcode::Uload8 | Opcode::Sload8 | Opcode::Istore8 => 8,
        Opcode::Uload16 | Opcode::Sload16 | Opcode::Istore16 => 16,
        Opcode::Uload32 | Opcode::Sload32 | Opcode::Istore32 => 32,
        _ => bits,
    }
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

/// Answers the partner of `item` in `table`, read from the right.
fn left<A: Copy, B: PartialEq>(table: &[(A, B)], item: B) -> Option<A> {
    table.iter().find(|each| each.1 == item).map(|each| each.0)
}

/// Answers the name of a function.
fn name(name: &UserFuncName) -> String {
    match name {
        UserFuncName::Testcase(name) => {
            String::from_utf8_lossy(name.raw()).into_owned()
        }
        UserFuncName::User(name) => name.to_string(),
    }
}

/// Answers the bits one value of `ty` spans.
fn width(ty: Type) -> u32 {
    8 * u32::from(ty.bytes().count())
}

/// Answers the low `bits` bits all set.
const fn ones(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

/// Answers `number` as an ordinal of PolyASM IR.
fn number(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

/// Answers `number` as an index.
fn index(number: u32) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

/// Stops with `Unsupported` for a construct outside PolyASM IR.
macro outside($($what:tt)*) {
    bail!(Unsupported, "{} lies outside PolyASM IR", format_args!($($what)*))
}
