//! The target direction: PolyASM IR written as functions of Cranelift IR, in
//! the spelling the source direction reads.

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    format, vec,
    vec::Vec,
};
use ::core::fmt::Debug;
use ::cranelift_codegen::{
    ir::{
        self, AbiParam, Block, ExtFuncData, ExternalName, Function, Inst,
        InstBuilder, JumpTableData, MemFlagsData, Opcode, SigRef, Signature,
        UserExternalName, UserFuncName, Value as Node,
        condcodes::IntCC,
        immediates::{Ieee32, Ieee64},
        types,
    },
    isa::CallConv,
};
use ::cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use ::polytime_core::{
    Result,
    ir::{
        Access, Bytes, Gemm, Instruction, Label, Program, Record, Register,
        Type, Unary, Value,
    },
};
use ::wasm_direct_core::error::bail;

use crate::{
    Row,
    consts::{
        ATOMICS, BINARY, CONVERTS, FLOATS, IMPORTS, INTS, RECORDS, ROW, TRAP,
        TYPES, UNARY,
    },
};

/// Writes `program` as one function per record, the record of ordinal `k` as
/// the function `u0:<k>`, and each register as one variable that the SSA
/// construction of Cranelift lifts into its values.
pub(crate) fn write(program: &Program) -> Result<Vec<Function>> {
    let mut functions = Vec::new();
    for (k, record) in (0..).zip(&program.records) {
        let parameters = record.parameters.iter().map(|each| each.ty);
        let signature = self::signature(parameters, record.results.clone());
        let name = UserFuncName::user(RECORDS, k);
        let mut function = Function::with_name_signature(name, signature);
        let mut context = FunctionBuilderContext::new();
        Writer {
            program,
            builder: FunctionBuilder::new(&mut function, &mut context),
            variables: BTreeMap::new(),
            blocks: BTreeMap::new(),
            placed: BTreeSet::new(),
            open: true,
        }
        .record(record)?;
        functions.push(function);
    }
    Ok(functions)
}

/// The writer of one record.
struct Writer<'p, 'f> {
    /// The program the record belongs to.
    program: &'p Program,
    /// The builder of the function of the record.
    builder: FunctionBuilder<'f>,
    /// The variable of each register, by its number, bytes and kind.
    variables: BTreeMap<(u32, u8, bool), Variable>,
    /// The block of each label.
    blocks: BTreeMap<u32, Block>,
    /// The labels whose landings the record marks.
    placed: BTreeSet<u32>,
    /// Whether the open block takes more instructions.
    open: bool,
}

impl Writer<'_, '_> {
    /// Writes `record` into the function, from the block of its parameters
    /// on.
    fn record(mut self, record: &Record) -> Result<()> {
        let entry = self.builder.create_block();
        self.builder.append_block_params_for_function_params(entry);
        self.builder.switch_to_block(entry);
        let values = self.builder.block_params(entry).to_vec();
        for (&register, value) in record.parameters.iter().zip(values) {
            self.set(register, value)?;
        }
        for instruction in &record.body {
            self.instruction(instruction)?;
        }
        if self.open {
            self.builder.ins().trap(TRAP);
        }
        let mut labels = self.blocks.keys();
        if let Some(label) = labels.find(|each| !self.placed.contains(each)) {
            bail!(InvalidData, "the label {label} marks zero landings")
        }
        self.builder.seal_all_blocks();
        Ok(())
    }

    /// Writes one instruction, after a fresh block where the open one ends
    /// and the instruction marks zero landings.
    fn instruction(&mut self, instruction: &Instruction) -> Result<()> {
        if !self.open && !matches!(instruction, Instruction::Label(_)) {
            let block = self.builder.create_block();
            self.builder.switch_to_block(block);
            self.open = true;
        }
        match *instruction {
            Instruction::Label(label) => {
                if !self.placed.insert(label.0) {
                    bail!(InvalidData, "the label {} lands twice", label.0)
                }
                let block = self.block(label);
                if self.open {
                    self.builder.ins().jump(block, &[]);
                }
                self.builder.switch_to_block(block);
                self.open = true;
            }
            Instruction::Jump(to) => {
                let block = self.block(to);
                self.builder.ins().jump(block, &[]);
                self.open = false;
            }
            Instruction::Branch { condition, to } => {
                let condition = self.get(condition);
                let (to, next) = (self.block(to), self.builder.create_block());
                self.builder.ins().brif(condition, to, &[], next, &[]);
                self.builder.switch_to_block(next);
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => {
                let mut index = self.get(index);
                if self.builder.func.dfg.value_type(index) == types::I64 {
                    let count =
                        i64::try_from(targets.len()).unwrap_or(i64::MAX);
                    let count = self.builder.ins().iconst(types::I64, count);
                    index = self.builder.ins().umin(index, count);
                    index = self.builder.ins().ireduce(types::I32, index);
                }
                let mut calls = Vec::new();
                for &label in [default].iter().chain(targets) {
                    let block = self.block(label);
                    calls.push(self.builder.func.dfg.block_call(block, &[]));
                }
                let table = JumpTableData::new(calls[0], &calls[1..]);
                let table = self.builder.create_jump_table(table);
                self.builder.ins().br_table(index, table);
                self.open = false;
            }
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => {
                let count = self.program.records.len();
                let name = self.user(RECORDS, record, count)?;
                self.call(name, arguments, results)?;
            }
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => {
                let signature = self.signature(arguments, results);
                let place = self.get(callee);
                let place = self.builder.ins().iadd_imm_s(place, 1);
                let values = self.values(arguments);
                let ins = self.builder.ins();
                let call = ins.call_indirect(signature, place, &values);
                self.answer(call, results)?;
            }
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => {
                let count = self.program.imports.len();
                let name = self.user(IMPORTS, import, count)?;
                self.call(name, arguments, results)?;
            }
            Instruction::Return(ref values) => {
                let values = self.values(values);
                self.builder.ins().return_(&values);
                self.open = false;
            }
            Instruction::Trap => {
                self.builder.ins().trap(TRAP);
                self.open = false;
            }
            Instruction::Const { to, value } => {
                let ins = self.builder.ins();
                let value = match value {
                    Value::I32(n) => ins.iconst(types::I32, i64::from(n)),
                    Value::I64(n) => ins.iconst(types::I64, n.cast_signed()),
                    Value::F32(bits) => ins.f32const(Ieee32::with_bits(bits)),
                    Value::F64(bits) => ins.f64const(Ieee64::with_bits(bits)),
                };
                self.set(to, value)?;
            }
            Instruction::Move { to, from } => {
                let value = self.get(from);
                self.set(to, value)?;
            }
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let [c, x, y] =
                    [condition, then, otherwise].map(|each| self.get(each));
                let value = self.builder.ins().select(c, x, y);
                self.set(to, value)?;
            }
            Instruction::Unary { op, to, from } => {
                let x = self.get(from);
                let value = self.unary(op, from.ty, x)?;
                self.set(to, value)?;
            }
            Instruction::Binary { op, to, a, b } => {
                let opcode = self::opcode(&BINARY, op, a.ty)?;
                let (x, y) = (self.get(a), self.get(b));
                let ins = self.builder.ins();
                let (inst, dfg) = ins.Binary(opcode, self::clif(a.ty), x, y);
                let value = dfg.first_result(inst);
                self.set(to, value)?;
            }
            Instruction::Compare { op, to, a, b } => {
                let (x, y) = (self.get(a), self.get(b));
                let flag = if a.ty.float() {
                    let cc = self::right(&FLOATS, op)?;
                    self.builder.ins().fcmp(cc, x, y)
                } else {
                    let cc = self::right(&INTS, op)?;
                    self.builder.ins().icmp(cc, x, y)
                };
                let value = self.builder.ins().uextend(self::clif(to.ty), flag);
                self.set(to, value)?;
            }
            Instruction::Convert { op, to, from } => {
                let (x, ty) = (self.get(from), self::clif(to.ty));
                let ins = self.builder.ins();
                let value = match self::right(&CONVERTS, op)? {
                    Opcode::Bitcast => ins.bitcast(ty, MemFlagsData::new(), x),
                    opcode => {
                        let (inst, dfg) = ins.Unary(opcode, ty, x);
                        dfg.first_result(inst)
                    }
                };
                self.set(to, value)?;
            }
            Instruction::Load { to, access, signed } => {
                let (address, offset) = self.address(access);
                let (ty, flags) = (self::clif(to.ty), MemFlagsData::new());
                let ins = self.builder.ins();
                let value = match (access.bytes, signed, to.ty) {
                    _ if access.atomic => {
                        let memory = self::memory(access.bytes);
                        let value = ins.atomic_load(memory, flags, address);
                        self.extend(value, ty, signed)
                    }
                    (Bytes::One, false, _) => {
                        ins.uload8(ty, flags, address, offset)
                    }
                    (Bytes::One, true, _) => {
                        ins.sload8(ty, flags, address, offset)
                    }
                    (Bytes::Two, false, _) => {
                        ins.uload16(ty, flags, address, offset)
                    }
                    (Bytes::Two, true, _) => {
                        ins.sload16(ty, flags, address, offset)
                    }
                    (Bytes::Four, false, Type::I64) => {
                        ins.uload32(flags, address, offset)
                    }
                    (Bytes::Four, true, Type::I64) => {
                        ins.sload32(flags, address, offset)
                    }
                    _ => ins.load(ty, flags, address, offset),
                };
                self.set(to, value)?;
            }
            Instruction::Store { from, access } => {
                let (address, offset) = self.address(access);
                let (mut value, flags) = (self.get(from), MemFlagsData::new());
                if access.atomic {
                    value = self.narrow(value, access.bytes);
                }
                let ins = self.builder.ins();
                match (access.bytes, from.ty) {
                    _ if access.atomic => {
                        ins.atomic_store(flags, value, address)
                    }
                    (Bytes::One, _) => {
                        ins.istore8(flags, value, address, offset)
                    }
                    (Bytes::Two, _) => {
                        ins.istore16(flags, value, address, offset)
                    }
                    (Bytes::Four, Type::I64) => {
                        ins.istore32(flags, value, address, offset)
                    }
                    _ => ins.store(flags, value, address, offset),
                };
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => {
                let (address, _) = self.address(access);
                let value = self.get(value);
                let value = self.narrow(value, access.bytes);
                let (op, memory) =
                    (self::right(&ATOMICS, op)?, self::memory(access.bytes));
                let ins = self.builder.ins();
                let old = ins.atomic_rmw(
                    memory,
                    MemFlagsData::new(),
                    op,
                    address,
                    value,
                );
                let old = self.extend(old, self::clif(to.ty), false);
                self.set(to, old)?;
            }
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => {
                let (address, _) = self.address(access);
                let [expected, replacement] = [expected, replacement]
                    .map(|each| self.get(each))
                    .map(|each| self.narrow(each, access.bytes));
                let ins = self.builder.ins();
                let old = ins.atomic_cas(
                    MemFlagsData::new(),
                    address,
                    expected,
                    replacement,
                );
                let old = self.extend(old, self::clif(to.ty), false);
                self.set(to, old)?;
            }
            Instruction::Fence => {
                self.builder.ins().fence();
            }
            ref row => {
                let Some((row, ordinals, registers, answer)) = self::row(row)
                else {
                    bail!(Unsupported, "{row:?} lies outside Cranelift IR")
                };
                let mut name = format!("{ROW}{row}");
                ordinals.iter().for_each(|k| name += &format!("_{k}"));
                let name = ExternalName::testcase(name);
                self.call(name, &registers, answer.as_slice())?;
            }
        }
        Ok(())
    }

    /// Answers `op` of `x`, a value of `ty`.
    fn unary(&mut self, op: Unary, ty: Type, x: Node) -> Result<Node> {
        let ins = self.builder.ins();
        let narrow = match op {
            Unary::Eqz => {
                let flag = ins.icmp_imm_u(IntCC::Equal, x, 0);
                return Ok(self.builder.ins().uextend(types::I32, flag));
            }
            Unary::Extend8S => types::I8,
            Unary::Extend16S => types::I16,
            Unary::Extend32S => types::I32,
            op => {
                let opcode = self::opcode(&UNARY, op, ty)?;
                let (inst, dfg) = ins.Unary(opcode, self::clif(ty), x);
                return Ok(dfg.first_result(inst));
            }
        };
        let low = ins.ireduce(narrow, x);
        Ok(self.builder.ins().sextend(self::clif(ty), low))
    }

    /// Writes a call of `name` over `arguments` into `results`.
    fn call(
        &mut self,
        name: ExternalName,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let signature = self.signature(arguments, results);
        let function = self.builder.import_function(ExtFuncData {
            name,
            signature,
            colocated: true,
            patchable: false,
        });
        let values = self.values(arguments);
        let call = self.builder.ins().call(function, &values);
        self.answer(call, results)
    }

    /// Answers the signature of a call over `arguments` into `results`,
    /// imported into the function.
    fn signature(
        &mut self,
        arguments: &[Register],
        results: &[Register],
    ) -> SigRef {
        let ty = |each: &Register| each.ty;
        let arguments = arguments.iter().map(ty);
        let signature = self::signature(arguments, results.iter().map(ty));
        self.builder.import_signature(signature)
    }

    /// Writes the values `call` answers into `results`.
    fn answer(&mut self, call: Inst, results: &[Register]) -> Result<()> {
        let values = self.builder.inst_results(call).to_vec();
        for (&register, value) in results.iter().zip(values) {
            self.set(register, value)?;
        }
        Ok(())
    }

    /// Answers the user name `u<namespace>:<index>`, its index one of the
    /// `count` items the namespace holds.
    fn user(
        &mut self,
        namespace: u32,
        index: u32,
        count: usize,
    ) -> Result<ExternalName> {
        if usize::try_from(index).is_ok_and(|k| k < count) {
            let name = UserExternalName::new(namespace, index);
            let name = self.builder.func.declare_imported_user_function(name);
            return Ok(ExternalName::User(name));
        }
        bail!(
            InvalidInput,
            "u{namespace}:{index} lies outside the program"
        )
    }

    /// Answers the address and the offset of `access`, the offset added to
    /// the address where the access is atomic or the offset passes 31 bits.
    fn address(&mut self, access: Access) -> (Node, i32) {
        let address = self.get(access.address);
        match i32::try_from(access.offset) {
            Ok(offset) if !access.atomic => (address, offset),
            _ => {
                let offset = access.offset.cast_signed();
                (self.builder.ins().iadd_imm_s(address, offset), 0)
            }
        }
    }

    /// Answers `value` cut to the bytes of an access.
    fn narrow(&mut self, value: Node, bytes: Bytes) -> Node {
        let memory = self::memory(bytes);
        if self.builder.func.dfg.value_type(value) == memory {
            return value;
        }
        self.builder.ins().ireduce(memory, value)
    }

    /// Answers `value` extended to `ty`, with its sign where `signed` holds.
    fn extend(&mut self, value: Node, ty: ir::Type, signed: bool) -> Node {
        if self.builder.func.dfg.value_type(value) == ty {
            return value;
        }
        match signed {
            true => self.builder.ins().sextend(ty, value),
            false => self.builder.ins().uextend(ty, value),
        }
    }

    /// Answers the block of `label`.
    fn block(&mut self, label: Label) -> Block {
        let builder = &mut self.builder;
        *self
            .blocks
            .entry(label.0)
            .or_insert_with(|| builder.create_block())
    }

    /// Answers the variable of `register`, declared on its first use.
    fn variable(&mut self, register: Register) -> Variable {
        let Register { index, ty } = register;
        let key = (index, ty.bytes().count(), ty.float());
        let builder = &mut self.builder;
        *self
            .variables
            .entry(key)
            .or_insert_with(|| builder.declare_var(self::clif(ty)))
    }

    /// Answers the value `register` holds.
    fn get(&mut self, register: Register) -> Node {
        let variable = self.variable(register);
        self.builder.use_var(variable)
    }

    /// Answers the values `registers` hold.
    fn values(&mut self, registers: &[Register]) -> Vec<Node> {
        registers.iter().map(|&each| self.get(each)).collect()
    }

    /// Writes `value` into `register`.
    fn set(&mut self, register: Register, value: Node) -> Result<()> {
        let (variable, index) = (self.variable(register), register.index);
        if self.builder.try_def_var(variable, value).is_err() {
            bail!(InvalidData, "r{index} takes another type")
        }
        Ok(())
    }
}

/// Answers the call form of one row of PolyASM IR beyond Cranelift IR.
fn row(instruction: &Instruction) -> Option<Row> {
    let index = |global| usize::try_from(global).unwrap_or(usize::MAX);
    match *instruction {
        Instruction::GlobalGet { to, global } => {
            Some(("global_get", vec![index(global)], vec![], Some(to)))
        }
        Instruction::GlobalSet { global, from } => {
            Some(("global_set", vec![index(global)], vec![from], None))
        }
        Instruction::Gemm(Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        }) => {
            let mut registers = vec![rows, columns, depth];
            for matrix in [a, b, c] {
                registers.extend([matrix.address, matrix.stride]);
            }
            let ordinals = vec![crate::ordinal(&TYPES, element)];
            Some(("gemm", ordinals, registers, None))
        }
        _ => crate::encode(instruction),
    }
}

/// Answers the signature of a call over `parameters` into `results`.
fn signature(
    parameters: impl IntoIterator<Item = Type>,
    results: impl IntoIterator<Item = Type>,
) -> Signature {
    let mut signature = Signature::new(CallConv::Fast);
    let abi = |ty| AbiParam::new(self::clif(ty));
    signature.params.extend(parameters.into_iter().map(abi));
    signature.returns.extend(results.into_iter().map(abi));
    signature
}

/// Answers the opcode of `op` over a value of `ty`.
fn opcode<T: Copy + Debug + PartialEq>(
    table: &[(T, [Opcode; 2])],
    op: T,
    ty: Type,
) -> Result<Opcode> {
    let opcode = self::right(table, op)?[usize::from(ty.float())];
    if opcode == Opcode::Nop {
        bail!(InvalidInput, "{op:?} over {ty:?} lies outside Cranelift IR")
    }
    Ok(opcode)
}

/// Answers the partner of `item` in `table`.
fn right<A: Copy + Debug + PartialEq, B: Copy>(
    table: &[(A, B)],
    item: A,
) -> Result<B> {
    match table.iter().find(|each| each.0 == item) {
        Some(&(_, partner)) => Ok(partner),
        None => bail!(InvalidInput, "{item:?} lies outside Cranelift IR"),
    }
}

/// Answers the type of Cranelift IR of `ty`.
fn clif(ty: Type) -> ir::Type {
    let found = TYPES.iter().find(|each| each.0 == ty);
    found.map_or(types::INVALID, |each| each.1)
}

/// Answers the integer type of the bytes of an access.
const fn memory(bytes: Bytes) -> ir::Type {
    match bytes {
        Bytes::One => types::I8,
        Bytes::Two => types::I16,
        Bytes::Four => types::I32,
        Bytes::Eight => types::I64,
    }
}
