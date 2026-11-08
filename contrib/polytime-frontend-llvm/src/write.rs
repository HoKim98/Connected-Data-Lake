//! The target direction: PolyASM IR written as one LLVM module, in the
//! spelling the source direction reads.

use ::alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Hint, Import, Instruction,
        Label, Program, Record, Register, Type, Unary, Value,
    },
};
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{ARCHITECTURES, ATTRIBUTES, GLOBALS, HINT, TYPES},
    width,
};

/// Writes `program` as one LLVM module: the record of ordinal `k` as the
/// function `@r<k>`, each import as a declaration of its name, each global of
/// ordinal `k` as `@g<k>` of `GLOBALS`, and each register as one slot of the
/// frame that the pipeline of LLVM lifts into its values, and each hint as
/// the call of its declaration ahead of the call it names.
pub(crate) fn write(program: &Program) -> Result<String> {
    let body = program.records.iter().flat_map(|record| &record.body);
    let address = body.filter_map(self::address).next();
    let bits = width(address.unwrap_or(Type::I64));
    let layout = format!("e-p:{bits}:{bits}-i64:64-n32:64");
    let mut out = format!("target datalayout = \"{layout}\"\n");
    for (k, &value) in program.globals.iter().enumerate() {
        let (ty, value) = (self::name(value.ty()), self::constant(value));
        out += &format!("@g{k} = addrspace({GLOBALS}) global {ty} {value}\n");
    }
    for import in &program.imports {
        let parameters = import.parameters.iter().copied().map(self::name);
        let parameters = parameters.collect::<Vec<_>>().join(", ");
        let results = self::returns(import.results.iter().copied());
        let name = &import.name;
        out += &format!("declare {results} @\"{name}\"({parameters})\n");
    }
    let (imports, hints) = (&program.imports, &program.hints);
    let mut writer = Writer {
        imports,
        hints,
        ..Writer::default()
    };
    for (k, record) in program.records.iter().enumerate() {
        out += &writer.record(k, record)?;
    }
    writer.rows.iter().for_each(|row| out += row);
    Ok(out + ATTRIBUTES)
}

/// The writer of one program.
#[derive(Default)]
struct Writer<'p> {
    /// The imports of the program.
    imports: &'p [Import],
    /// The offload hints of the program.
    hints: &'p [Hint],
    /// The body of the open function.
    text: String,
    /// The registers of the open record, each one slot of its frame.
    slots: BTreeSet<u32>,
    /// The count of the values and blocks of the open function.
    count: u32,
    /// Whether the open block takes more instructions.
    open: bool,
    /// Whether the open function branches to its trap.
    trap: bool,
    /// The declaration of each row the program calls.
    rows: BTreeSet<String>,
}

impl Writer<'_> {
    /// Answers the function of the record of ordinal `k`.
    fn record(&mut self, k: usize, record: &Record) -> Result<String> {
        (self.text, self.count) = (String::new(), 0);
        (self.open, self.trap) = (true, false);
        self.slots = record.parameters.iter().map(|each| each.index).collect();
        let mut calls = 0_u32;
        for instruction in &record.body {
            if let Instruction::Call { .. } = instruction {
                let at = |each: &&Hint| {
                    usize::try_from(each.record) == Ok(k) && each.call == calls
                };
                for hint in self.hints.iter().filter(at) {
                    let ordinal =
                        crate::ordinal(&ARCHITECTURES, hint.architecture);
                    let bits = hint.attributes.bits();
                    self.line(&format!(
                        "call void @{HINT}(i8 {bits}, i8 {ordinal})"
                    ));
                    self.rows.insert(format!("declare void @{HINT}(i8, i8)\n"));
                }
                calls += 1;
            }
            self.instruction(instruction)?;
        }
        if self.open {
            self.instruction(&Instruction::Trap)?;
        }
        if self.trap {
            self.text += "trap:\n  call void @llvm.trap()\n  unreachable\n";
        }
        let mut head = String::new();
        for slot in &self.slots {
            head += &format!("  %s{slot} = alloca i64\n");
            head += &format!("  store i64 0, ptr %s{slot}\n");
        }
        let mut parameters = Vec::new();
        for (i, each) in record.parameters.iter().enumerate() {
            parameters.push(format!("{} %a{i}", self::name(each.ty)));
            head +=
                &format!("  store {}, ptr %s{}\n", parameters[i], each.index);
        }
        let parameters = parameters.join(", ");
        let results = self::returns(record.results.iter().copied());
        let define = format!("define {results} @r{k}({parameters}) #0 {{\n");
        Ok(define + &head + &self.text + "}\n")
    }

    /// Writes one instruction.
    fn instruction(&mut self, instruction: &Instruction) -> Result<()> {
        if let Some(row) = crate::encode(instruction) {
            let (name, ordinals, registers, answer) = row;
            self.row(name, answer, &ordinals, &registers);
            return Ok(());
        }
        match *instruction {
            Instruction::Label(Label(label)) => {
                if self.open {
                    self.end(&format!("br label %L{label}"));
                }
                self.text += &format!("L{label}:\n");
                self.open = true;
            }
            Instruction::Jump(to) => self.end(&format!("br label %L{}", to.0)),
            Instruction::Branch { condition, to } => {
                let condition = self.truth(condition);
                self.fork(&condition, &format!("L{}", to.0));
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => {
                let value = self.values(&[index]).join("");
                let ty = self::name(index.ty);
                let mut line =
                    format!("switch {value}, label %L{} [", default.0);
                for (k, to) in targets.iter().enumerate() {
                    line += &format!(" {ty} {k}, label %L{}", to.0);
                }
                self.end(&(line + " ]"));
            }
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => {
                self.call(&format!("@r{record}"), arguments, results);
            }
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => {
                let (ty, value) = (self::name(callee.ty), self.get(callee));
                let place = self.temp(&format!("add {ty} {value}, 1"));
                let pointer =
                    self.temp(&format!("inttoptr {ty} {place} to ptr"));
                self.call(&pointer, arguments, results);
            }
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => {
                let imports = self.imports;
                let index = usize::try_from(import).ok();
                let Some(target) = index.and_then(|k| imports.get(k)) else {
                    bail!(
                        InvalidInput,
                        "import {import} lies outside the program"
                    )
                };
                self.call(&format!("@\"{}\"", target.name), arguments, results);
            }
            Instruction::Return(ref values) => self.ret(values),
            Instruction::Trap => {
                self.line("call void @llvm.trap()");
                self.end("unreachable");
            }
            Instruction::Const { to, value } => {
                self.set(to, &self::constant(value));
            }
            Instruction::Move { to, from } => {
                let value = self.get(from);
                self.set(to, &value);
            }
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let condition = self.truth(condition);
                let values = self.values(&[then, otherwise]).join(", ");
                let value =
                    self.temp(&format!("select i1 {condition}, {values}"));
                self.set(to, &value);
            }
            Instruction::Unary { op, to, from } => {
                let value = self.unary(op, from)?;
                self.set(to, &value);
            }
            Instruction::Binary { op, to, a, b } => {
                let value = self.binary(op, a, b)?;
                self.set(to, &value);
            }
            Instruction::Compare { op, to, a, b } => {
                let flag = self.compare(op, a, b)?;
                let ty = self::name(to.ty);
                let value = self.temp(&format!("zext i1 {flag} to {ty}"));
                self.set(to, &value);
            }
            Instruction::Convert { op, to, from } => {
                let value = self.convert(op, to.ty, from);
                self.set(to, &value);
            }
            Instruction::Load { to, access, signed } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let (atomic, order, align) = self::order(access);
                let load = format!("load {atomic}{memory}, ptr {pointer}");
                let value = self.temp(&format!("{load}{order}, align {align}"));
                let value = self.widen(value, &memory, to.ty, signed);
                self.set(to, &value);
            }
            Instruction::Store { from, access } => {
                let (pointer, memory) = self.pointer(from.ty, access);
                let (atomic, order, align) = self::order(access);
                let value = self.narrow(from, &memory);
                let store = format!("store {atomic}{memory} {value}");
                self.line(&format!(
                    "{store}, ptr {pointer}{order}, align {align}"
                ));
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let value = self.narrow(value, &memory);
                let op = match op {
                    Atomic::Add => "add",
                    Atomic::Sub => "sub",
                    Atomic::And => "and",
                    Atomic::Or => "or",
                    Atomic::Xor => "xor",
                    Atomic::Swap => "xchg",
                };
                let align = access.bytes.count();
                let rmw =
                    format!("atomicrmw {op} ptr {pointer}, {memory} {value}");
                let value = self.temp(&format!("{rmw} seq_cst, align {align}"));
                let value = self.widen(value, &memory, to.ty, false);
                self.set(to, &value);
            }
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let expected = self.narrow(expected, &memory);
                let replacement = self.narrow(replacement, &memory);
                let align = access.bytes.count();
                let values =
                    format!("{memory} {expected}, {memory} {replacement}");
                let pair = format!("cmpxchg ptr {pointer}, {values} seq_cst");
                let pair = self.temp(&format!("{pair} seq_cst, align {align}"));
                let pair = format!("{{ {memory}, i1 }} {pair}, 0");
                let value = self.temp(&format!("extractvalue {pair}"));
                let value = self.widen(value, &memory, to.ty, false);
                self.set(to, &value);
            }
            Instruction::Fence => self.line("fence seq_cst"),
            Instruction::GlobalGet { to, global } => {
                let ty = self::name(to.ty);
                let global = format!("ptr addrspace({GLOBALS}) @g{global}");
                let value = self.temp(&format!("load {ty}, {global}"));
                self.set(to, &value);
            }
            Instruction::GlobalSet { global, from } => {
                let value = self.values(&[from]).join("");
                let global = format!("ptr addrspace({GLOBALS}) @g{global}");
                self.line(&format!("store {value}, {global}"));
            }
            Instruction::MemoryCopy { to, from, length } => {
                let (to, from) = (self.address(to), self.address(from));
                let (ty, length) = (self::name(length.ty), self.get(length));
                let values = format!("ptr {to}, ptr {from}, {ty} {length}");
                let callee = format!("@llvm.memmove.p0.p0.{ty}");
                self.line(&format!("call void {callee}({values}, i1 false)"));
            }
            Instruction::MemoryFill { to, value, length } => {
                let (to, value) = (self.address(to), self.narrow(value, "i8"));
                let (ty, length) = (self::name(length.ty), self.get(length));
                let values = format!("ptr {to}, i8 {value}, {ty} {length}");
                let callee = format!("@llvm.memset.p0.{ty}");
                self.line(&format!("call void {callee}({values}, i1 false)"));
            }
            Instruction::Exp { to, from } => {
                let value = self.intrinsic("exp", from.ty, &[from]);
                self.set(to, &value);
            }
            Instruction::Gemm(ref gemm) => {
                let element = crate::ordinal(&TYPES, gemm.element);
                let sizes = [gemm.rows, gemm.columns, gemm.depth];
                let matrices = [gemm.a, gemm.b, gemm.c];
                let [a, b, c] = matrices.map(|m| [m.address, m.stride]);
                let registers = [&sizes[..], &a, &b, &c].concat();
                self.row("gemm", None, &[element], &registers);
            }
            _ => {}
        }
        Ok(())
    }

    /// Writes the return of `values`, more than one in a structure.
    fn ret(&mut self, values: &[Register]) {
        let ty = self::returns(values.iter().map(|each| each.ty));
        let parts = self.values(values);
        let value = match parts[..] {
            [] => ty,
            [ref one] => one.clone(),
            _ => {
                let mut value = "poison".to_string();
                for (k, part) in parts.iter().enumerate() {
                    let insert = format!("{ty} {value}, {part}, {k}");
                    value = self.temp(&format!("insertvalue {insert}"));
                }
                format!("{ty} {value}")
            }
        };
        self.end(&format!("ret {value}"));
    }

    /// Answers the value of `op` over `from`.
    fn unary(&mut self, op: Unary, from: Register) -> Result<String> {
        let ty = self::name(from.ty);
        let name = match (op, from.ty.float()) {
            (Unary::Clz, false) => "ctlz",
            (Unary::Ctz, false) => "cttz",
            (Unary::Popcnt, false) => "ctpop",
            (Unary::Abs, true) => "fabs",
            (Unary::Ceil, true) => "ceil",
            (Unary::Floor, true) => "floor",
            (Unary::Nearest, true) => "roundeven",
            (Unary::Sqrt, true) => "sqrt",
            (Unary::Trunc, true) => "trunc",
            (Unary::Neg, true) => "fneg",
            (Unary::Eqz, false) => "icmp eq",
            (Unary::Extend8S, false) => "i8",
            (Unary::Extend16S, false) => "i16",
            (Unary::Extend32S, false) => "i32",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                from.ty
            ),
        };
        if from.ty.float() && op != Unary::Neg || op == Unary::Popcnt {
            return Ok(self.intrinsic(name, from.ty, &[from]));
        }
        let value = self.get(from);
        Ok(match op {
            Unary::Neg => self.temp(&format!("fneg {ty} {value}")),
            Unary::Eqz => {
                let flag = self.temp(&format!("icmp eq {ty} {value}, 0"));
                self.temp(&format!("zext i1 {flag} to i32"))
            }
            Unary::Clz | Unary::Ctz => {
                let values = format!("{ty} {value}, i1 false");
                self.temp(&format!("call {ty} @llvm.{name}.{ty}({values})"))
            }
            _ => {
                let low = self.temp(&format!("trunc {ty} {value} to {name}"));
                self.temp(&format!("sext {name} {low} to {ty}"))
            }
        })
    }

    /// Answers the value of `op` over `a` and `b`, a division by zero and a
    /// signed quotient past its type branching to the trap.
    fn binary(
        &mut self,
        op: Binary,
        a: Register,
        b: Register,
    ) -> Result<String> {
        let name = match (op, a.ty.float()) {
            (Binary::Add, false) => "add",
            (Binary::Sub, false) => "sub",
            (Binary::Mul, false) => "mul",
            (Binary::DivS, false) => "sdiv",
            (Binary::DivU, false) => "udiv",
            (Binary::RemS, false) => "srem",
            (Binary::RemU, false) => "urem",
            (Binary::And, false) => "and",
            (Binary::Or, false) => "or",
            (Binary::Xor, false) => "xor",
            (Binary::Shl, false) => "shl",
            (Binary::ShrS, false) => "ashr",
            (Binary::ShrU, false) => "lshr",
            (Binary::Rotl, false) => "fshl",
            (Binary::Rotr, false) => "fshr",
            (Binary::Add, true) => "fadd",
            (Binary::Sub, true) => "fsub",
            (Binary::Mul, true) => "fmul",
            (Binary::Div, true) => "fdiv",
            (Binary::Min, true) => "minimum",
            (Binary::Max, true) => "maximum",
            (Binary::Copysign, true) => "copysign",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                a.ty
            ),
        };
        if matches!(op, Binary::Rotl | Binary::Rotr) {
            return Ok(self.intrinsic(name, a.ty, &[a, a, b]));
        }
        if matches!(op, Binary::Copysign | Binary::Max | Binary::Min) {
            return Ok(self.intrinsic(name, a.ty, &[a, b]));
        }
        let (ty, bits) = (self::name(a.ty), width(a.ty));
        let (x, mut y) = (self.get(a), self.get(b));
        if matches!(op, Binary::Shl | Binary::ShrS | Binary::ShrU) {
            y = self.temp(&format!("and {ty} {y}, {}", bits - 1));
        }
        if matches!(
            op,
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU
        ) {
            let zero = self.temp(&format!("icmp eq {ty} {y}, 0"));
            self.guard(&zero);
            let minus = self.temp(&format!("icmp eq {ty} {y}, -1"));
            if op == Binary::DivS {
                let low = self::signed(1 << (bits - 1), bits);
                let least = self.temp(&format!("icmp eq {ty} {x}, {low}"));
                let past = self.temp(&format!("and i1 {least}, {minus}"));
                self.guard(&past);
            }
            if op == Binary::RemS {
                let one = format!("{ty} 1, {ty} {y}");
                y = self.temp(&format!("select i1 {minus}, {one}"));
            }
        }
        Ok(self.temp(&format!("{name} {ty} {x}, {y}")))
    }

    /// Answers the flag of the comparison `op` of `a` and `b`.
    fn compare(
        &mut self,
        op: Compare,
        a: Register,
        b: Register,
    ) -> Result<String> {
        let predicate = match (op, a.ty.float()) {
            (Compare::Eq, false) => "icmp eq",
            (Compare::Ne, false) => "icmp ne",
            (Compare::LtS, false) => "icmp slt",
            (Compare::LtU, false) => "icmp ult",
            (Compare::GtS, false) => "icmp sgt",
            (Compare::GtU, false) => "icmp ugt",
            (Compare::LeS, false) => "icmp sle",
            (Compare::LeU, false) => "icmp ule",
            (Compare::GeS, false) => "icmp sge",
            (Compare::GeU, false) => "icmp uge",
            (Compare::Eq, true) => "fcmp oeq",
            (Compare::Ne, true) => "fcmp une",
            (Compare::Lt, true) => "fcmp olt",
            (Compare::Gt, true) => "fcmp ogt",
            (Compare::Le, true) => "fcmp ole",
            (Compare::Ge, true) => "fcmp oge",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                a.ty
            ),
        };
        let (ty, x, y) = (self::name(a.ty), self.get(a), self.get(b));
        Ok(self.temp(&format!("{predicate} {ty} {x}, {y}")))
    }

    /// Answers the value of `op` over `from` at `to`, a trapping truncation
    /// branching to the trap where its value lies past `to`.
    fn convert(&mut self, op: Convert, to: Type, from: Register) -> String {
        let (target, source) = (self::name(to), self::name(from.ty));
        let name = match op {
            Convert::Wrap => "trunc",
            Convert::ExtendS => "sext",
            Convert::ExtendU => "zext",
            Convert::TruncS | Convert::TruncSatS => "fptosi",
            Convert::TruncU | Convert::TruncSatU => "fptoui",
            Convert::FloatS => "sitofp",
            Convert::FloatU => "uitofp",
            Convert::Demote => "fptrunc",
            Convert::Promote => "fpext",
            Convert::Reinterpret => "bitcast",
        };
        if matches!(op, Convert::TruncSatS | Convert::TruncSatU) {
            let value = self.get(from);
            let suffix = self::suffix(from.ty);
            let callee = format!("@llvm.{name}.sat.{target}.{suffix}");
            return self
                .temp(&format!("call {target} {callee}({source} {value})"));
        }
        if matches!(op, Convert::TruncS | Convert::TruncU) {
            let signed = op == Convert::TruncS;
            let bits = width(to) - u32::from(signed);
            let low = match signed {
                true => self::power(bits, true),
                false => "0.0".to_string(),
            };
            let whole = self.intrinsic("trunc", from.ty, &[from]);
            let below = self.temp(&format!("fcmp ult {source} {whole}, {low}"));
            let value = self.get(from);
            let high = self::power(bits, false);
            let above =
                self.temp(&format!("fcmp uge {source} {value}, {high}"));
            let past = self.temp(&format!("or i1 {below}, {above}"));
            self.guard(&past);
        }
        let value = self.get(from);
        self.temp(&format!("{name} {source} {value} to {target}"))
    }

    /// Answers the value of the LLVM intrinsic `name` over `registers`, at
    /// `ty`.
    fn intrinsic(
        &mut self,
        name: &str,
        ty: Type,
        registers: &[Register],
    ) -> String {
        let (result, suffix) = (self::name(ty), self::suffix(ty));
        let values = self.values(registers).join(", ");
        self.temp(&format!("call {result} @llvm.{name}.{suffix}({values})"))
    }

    /// Writes one call of `callee`, each result taken into its register.
    fn call(
        &mut self,
        callee: &str,
        arguments: &[Register],
        results: &[Register],
    ) {
        let values = self.values(arguments).join(", ");
        let ty = self::returns(results.iter().map(|each| each.ty));
        let call = format!("call {ty} {callee}({values})");
        if results.is_empty() {
            return self.line(&call);
        }
        let pair = self.temp(&call);
        if let &[to] = results {
            return self.set(to, &pair);
        }
        for (k, &to) in results.iter().enumerate() {
            let value = self.temp(&format!("extractvalue {ty} {pair}, {k}"));
            self.set(to, &value);
        }
    }

    /// Writes one call of the declaration of `row` over the leading
    /// `ordinals` and the `registers`, its answer taken into `answer`.
    fn row(
        &mut self,
        row: &str,
        answer: Option<Register>,
        ordinals: &[usize],
        registers: &[Register],
    ) {
        let mut types = vec!["i32"; ordinals.len()];
        types.extend(registers.iter().map(|each| self::name(each.ty)));
        let ty = answer.map_or("void", |each| self::name(each.ty));
        let callee = format!("@\"polyasm.{row}.{ty}.{}\"", types.join("."));
        let declaration =
            format!("declare {ty} {callee}({})\n", types.join(", "));
        self.rows.insert(declaration);
        let ordinals = ordinals.iter().map(|ordinal| format!("i32 {ordinal}"));
        let mut values: Vec<_> = ordinals.collect();
        values.extend(self.values(registers));
        let call = format!("call {ty} {callee}({})", values.join(", "));
        match answer {
            Some(to) => {
                let value = self.temp(&call);
                self.set(to, &value);
            }
            None => self.line(&call),
        }
    }

    /// Answers the pointer an access reaches, and the type of LLVM IR its
    /// bytes hold as `ty`.
    fn pointer(&mut self, ty: Type, access: Access) -> (String, String) {
        let bytes = access.bytes.count();
        let memory = match ty.float() {
            true => self::name(ty).to_string(),
            false => format!("i{}", 8 * bytes),
        };
        let address = access.address;
        let offset = self::signed(access.offset, width(address.ty));
        if offset == 0 {
            return (self.address(address), memory);
        }
        let (ty, value) = (self::name(address.ty), self.get(address));
        let value = self.temp(&format!("add {ty} {value}, {offset}"));
        (self.temp(&format!("inttoptr {ty} {value} to ptr")), memory)
    }

    /// Answers the pointer to the address `register` holds.
    fn address(&mut self, register: Register) -> String {
        let (ty, value) = (self::name(register.ty), self.get(register));
        self.temp(&format!("inttoptr {ty} {value} to ptr"))
    }

    /// Answers the value of `register` cut to the integer type `memory`.
    fn narrow(&mut self, register: Register, memory: &str) -> String {
        let (ty, value) = (self::name(register.ty), self.get(register));
        if ty == memory {
            return value;
        }
        self.temp(&format!("trunc {ty} {value} to {memory}"))
    }

    /// Answers `value` of the type `memory` extended to `ty`, with its sign
    /// where `signed` holds.
    fn widen(
        &mut self,
        value: String,
        memory: &str,
        ty: Type,
        signed: bool,
    ) -> String {
        let (ty, extend) =
            (self::name(ty), if signed { "sext" } else { "zext" });
        if ty == memory {
            return value;
        }
        self.temp(&format!("{extend} {memory} {value} to {ty}"))
    }

    /// Answers the flag that `register` holds a value other than zero.
    fn truth(&mut self, register: Register) -> String {
        let (ty, value) = (self::name(register.ty), self.get(register));
        self.temp(&format!("icmp ne {ty} {value}, 0"))
    }

    /// Answers each value of `registers` after its type.
    fn values(&mut self, registers: &[Register]) -> Vec<String> {
        let typed = |(ty, value)| format!("{ty} {value}");
        let names = registers.iter().map(|each| self::name(each.ty));
        let values: Vec<_> =
            registers.iter().map(|&each| self.get(each)).collect();
        names.zip(values).map(typed).collect()
    }

    /// Answers the value `register` holds.
    fn get(&mut self, register: Register) -> String {
        self.slots.insert(register.index);
        let ty = self::name(register.ty);
        self.temp(&format!("load {ty}, ptr %s{}", register.index))
    }

    /// Writes `value` into `register`.
    fn set(&mut self, register: Register, value: &str) {
        self.slots.insert(register.index);
        let ty = self::name(register.ty);
        self.line(&format!("store {ty} {value}, ptr %s{}", register.index));
    }

    /// Writes `expression` into a fresh value and answers its name.
    fn temp(&mut self, expression: &str) -> String {
        let value = format!("%t{}", self.number());
        self.line(&format!("{value} = {expression}"));
        value
    }

    /// Branches to the trap where `condition` holds.
    fn guard(&mut self, condition: &str) {
        self.trap = true;
        self.fork(condition, "trap");
    }

    /// Branches to `target` where `condition` holds, and opens the block that
    /// follows.
    fn fork(&mut self, condition: &str, target: &str) {
        let next = self.number();
        self.end(&format!(
            "br i1 {condition}, label %{target}, label %b{next}"
        ));
        self.text += &format!("b{next}:\n");
        self.open = true;
    }

    /// Writes `line` as the last line of the open block.
    fn end(&mut self, line: &str) {
        self.line(line);
        self.open = false;
    }

    /// Writes `line` into the open block, opening a fresh block first where
    /// the last block ended.
    fn line(&mut self, line: &str) {
        if !self.open {
            let next = self.number();
            self.text += &format!("b{next}:\n");
            self.open = true;
        }
        self.text += &format!("  {line}\n");
    }

    /// Answers the next fresh number of the open function.
    fn number(&mut self) -> u32 {
        self.count += 1;
        self.count - 1
    }
}

/// Answers the type of the addresses `instruction` reaches.
fn address(instruction: &Instruction) -> Option<Type> {
    match *instruction {
        Instruction::Load { access, .. }
        | Instruction::Store { access, .. }
        | Instruction::Atomic { access, .. }
        | Instruction::Exchange { access, .. } => Some(access.address.ty),
        Instruction::MemorySize { to }
        | Instruction::MemoryGrow { to, .. }
        | Instruction::MemoryCopy { to, .. }
        | Instruction::MemoryFill { to, .. } => Some(to.ty),
        _ => None,
    }
}

/// Answers the atomic word, the order and the alignment of `access`, each
/// atomic access sequentially consistent at its natural alignment.
const fn order(access: Access) -> (&'static str, &'static str, u8) {
    match access.atomic {
        true => ("atomic ", " seq_cst", access.bytes.count()),
        false => ("", "", 1),
    }
}

/// Answers the LLVM type of `results`: `void`, one type, or their structure.
fn returns(results: impl Iterator<Item = Type>) -> String {
    let names: Vec<_> = results.map(self::name).collect();
    match names[..] {
        [] => "void".to_string(),
        [one] => one.to_string(),
        _ => format!("{{ {} }}", names.join(", ")),
    }
}

/// Answers the LLVM spelling of `value`.
fn constant(value: Value) -> String {
    match value {
        Value::I32(bits) => self::signed(bits.into(), 32).to_string(),
        Value::I64(bits) => bits.cast_signed().to_string(),
        Value::F32(bits) => {
            let bits = self::signed(bits.into(), 32);
            format!("bitcast (i32 {bits} to float)")
        }
        Value::F64(bits) => {
            let bits = bits.cast_signed();
            format!("bitcast (i64 {bits} to double)")
        }
    }
}

/// Answers the float `2^k`, negated where `negative` holds, in the hexadecimal
/// spelling of LLVM.
fn power(k: u32, negative: bool) -> String {
    let bits = (u64::from(negative) << 63) | (u64::from(1023 + k) << 52);
    format!("0x{bits:016X}")
}

/// Answers the low `bits` bits of `number` extended with their sign.
const fn signed(number: u64, bits: u32) -> i64 {
    (number << (64 - bits)).cast_signed() >> (64 - bits)
}

/// Answers the LLVM type of `ty`.
const fn name(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32",
        Type::I64 => "i64",
        Type::F32 => "float",
        Type::F64 => "double",
    }
}

/// Answers the suffix the intrinsics of LLVM spell for `ty`.
const fn suffix(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32",
        Type::I64 => "i64",
        Type::F32 => "f32",
        Type::F64 => "f64",
    }
}
