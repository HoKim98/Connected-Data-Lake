//! The target direction: PolyASM IR written as one unit of C, in the spelling
//! the source direction reads.

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Instruction, Program, Record,
        Register, Type, Unary, Value,
    },
};
use ::std::collections::BTreeSet;
use ::wasm_direct_core::error::bail;

use crate::consts::{BINARY, PRELUDE, TYPES, UNARY};

/// Writes `program` as one unit of C: the prelude, the structures and rows the
/// unit names, each global, each import, the prototype of each record, and
/// each record, which stays one function.
pub(crate) fn write(program: &Program) -> Result<String> {
    let mut writer = Writer::default();
    let mut text = String::new();
    for (k, &value) in program.globals.iter().enumerate() {
        let (ty, value) = (self::name(value.ty()), self::constant(value));
        let global = format!("{ty} g{k} = {value};\n");
        text += &format!("__attribute__((address_space(1))) {global}");
    }
    for (k, import) in program.imports.iter().enumerate() {
        let (parameters, results) = (&import.parameters, &import.results);
        text += &writer.signature(&format!("h{k}"), parameters, results);
        text += ";\n";
    }
    let mut bodies = String::new();
    for (k, record) in program.records.iter().enumerate() {
        let parameters = self::types(&record.parameters);
        let signature =
            writer.signature(&format!("r{k}"), &parameters, &record.results);
        let body = writer.record(record)?;
        text += &format!("{signature};\n");
        bodies +=
            &format!("__attribute__((noinline)) {signature} {{\n{body}}}\n");
    }
    let heads = writer.heads.iter().map(|head| format!("{head}\n"));
    let heads: String = heads.collect();
    Ok(format!("{PRELUDE}{heads}{text}{bodies}"))
}

/// The writer of one unit.
#[derive(Default)]
struct Writer {
    /// The structures and rows the unit declares after its prelude.
    heads: BTreeSet<String>,
    /// The declaration of each register of the open record.
    slots: BTreeSet<String>,
}

impl Writer {
    /// Answers the body of the function of `record`: the declaration of each
    /// register, the parameters moved into their registers, the statement of
    /// each instruction, and a trap past the last.
    fn record(&mut self, record: &Record) -> Result<String> {
        self.slots.clear();
        let mut text = String::new();
        for (k, &parameter) in record.parameters.iter().enumerate() {
            text += &format!("  {} = a{k};\n", self.get(parameter));
        }
        for instruction in &record.body {
            text += &format!("  {}\n", self.statement(instruction)?);
        }
        let slots = self.slots.iter().map(|slot| format!("  {slot} = 0;\n"));
        Ok(slots.collect::<String>() + &text + "  __builtin_trap();\n")
    }

    /// Answers the statement of one instruction.
    fn statement(&mut self, instruction: &Instruction) -> Result<String> {
        Ok(match *instruction {
            Instruction::Label(label) => format!("L{}:;", label.0),
            Instruction::Jump(to) => format!("goto L{};", to.0),
            Instruction::Branch { condition, to } => {
                format!("if ({}) goto L{};", self.get(condition), to.0)
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => {
                let mut text = format!("switch ({}) {{", self.get(index));
                for (k, to) in targets.iter().enumerate() {
                    text += &format!(" case {k}: goto L{};", to.0);
                }
                text + &format!(" default: goto L{}; }}", default.0)
            }
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => self.call(&format!("r{record}"), arguments, results),
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => {
                let types = [self::types(arguments), self::types(results)];
                let pointer = self.signature("(*)", &types[0], &types[1]);
                let callee =
                    format!("(({pointer})P({} + 1))", self.get(callee));
                self.call(&callee, arguments, results)
            }
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => self.call(&format!("h{import}"), arguments, results),
            Instruction::Return(ref values) => {
                let ty = self.returns(&self::types(values));
                let list = self.list(values);
                match values.len() {
                    0 => "return;".into(),
                    1 => format!("return {list};"),
                    _ => format!("return ({ty}){{{list}}};"),
                }
            }
            Instruction::Trap => "__builtin_trap();".into(),
            Instruction::Const { to, value } => {
                format!("{} = {};", self.get(to), self::constant(value))
            }
            Instruction::Move { to, from } => {
                format!("{} = {};", self.get(to), self.get(from))
            }
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let [to, c, t, o] =
                    [to, condition, then, otherwise].map(|each| self.get(each));
                format!("{to} = {c} ? {t} : {o};")
            }
            Instruction::Unary { op, to, from } => {
                let value = self::unary(op, from.ty, &self.get(from))?;
                format!("{} = {value};", self.get(to))
            }
            Instruction::Binary { op, to, a, b } => {
                let [to, x, y] = [to, a, b].map(|each| self.get(each));
                self::binary(op, a.ty, &to, &x, &y)?
            }
            Instruction::Compare { op, to, a, b } => {
                let [to, x, y] = [to, a, b].map(|each| self.get(each));
                format!("{to} = {};", self::compare(op, a.ty, &x, &y)?)
            }
            Instruction::Convert { op, to, from } => {
                let [target, x] = [to, from].map(|each| self.get(each));
                self::convert(op, to.ty, from.ty, &target, &x)
            }
            Instruction::Load { to, access, signed } => {
                let (pointer, _) = self.access(access, access.atomic);
                let value = match access.atomic {
                    true => format!("__atomic_load_n({pointer}, SEQ)"),
                    false => format!("*{pointer}"),
                };
                let value = self::widen(to.ty, &value, signed, access);
                format!("{} = {value};", self.get(to))
            }
            Instruction::Store { from, access } => {
                let (at, memory) = self.access(access, access.atomic);
                let value = self::narrow(from.ty, &self.get(from), &memory);
                match access.atomic {
                    true => format!("__atomic_store_n({at}, {value}, SEQ);"),
                    false => format!("*{at} = {value};"),
                }
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => {
                let (pointer, memory) = self.access(access, true);
                let value = self::narrow(value.ty, &self.get(value), &memory);
                let op = match op {
                    Atomic::Add => "fetch_add",
                    Atomic::Sub => "fetch_sub",
                    Atomic::And => "fetch_and",
                    Atomic::Or => "fetch_or",
                    Atomic::Xor => "fetch_xor",
                    Atomic::Swap => "exchange_n",
                };
                let read = format!("__atomic_{op}({pointer}, {value}, SEQ)");
                let read = self::widen(to.ty, &read, false, access);
                format!("{} = {read};", self.get(to))
            }
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => {
                let (pointer, memory) = self.access(access, true);
                let [e, r] = [expected, replacement].map(|each| {
                    self::narrow(each.ty, &self.get(each), &memory)
                });
                let read =
                    format!("__sync_val_compare_and_swap({pointer}, {e}, {r})");
                let read = self::widen(to.ty, &read, false, access);
                format!("{} = {read};", self.get(to))
            }
            Instruction::Fence => "__atomic_thread_fence(SEQ);".into(),
            Instruction::GlobalGet { to, global } => {
                format!("{} = g{global};", self.get(to))
            }
            Instruction::GlobalSet { global, from } => {
                format!("g{global} = {};", self.get(from))
            }
            Instruction::MemorySize { to } => {
                self.row("memory_size", &[], &[], Some(to))
            }
            Instruction::MemoryGrow { to, pages } => {
                self.row("memory_grow", &[], &[pages], Some(to))
            }
            Instruction::MemoryCopy { to, from, length } => {
                let [to, from, length] =
                    [to, from, length].map(|each| self.get(each));
                format!("__builtin_memmove(P({to}), P({from}), {length});")
            }
            Instruction::MemoryFill { to, value, length } => {
                let [to, value, length] =
                    [to, value, length].map(|each| self.get(each));
                format!("__builtin_memset(P({to}), (int){value}, {length});")
            }
            Instruction::Exp { to, from } => {
                let [to, x] = [to, from].map(|each| self.get(each));
                format!("{to} = __builtin_exp{}({x});", self::suffix(from.ty))
            }
            Instruction::Map {
                op,
                element,
                to,
                from,
                count,
            } => {
                let op = self::ordinal(&UNARY, op);
                let ordinals = [op, self::ordinal(&TYPES, element)];
                self.row("map", &ordinals, &[to, from, count], None)
            }
            Instruction::Zip {
                op,
                element,
                to,
                a,
                b,
                count,
            } => {
                let op = self::ordinal(&BINARY, op);
                let ordinals = [op, self::ordinal(&TYPES, element)];
                self.row("zip", &ordinals, &[to, a, b, count], None)
            }
            Instruction::Reduce {
                op,
                to,
                from,
                count,
            } => {
                let ordinals = [self::ordinal(&BINARY, op)];
                self.row("reduce", &ordinals, &[to, from, count], Some(to))
            }
            Instruction::Dot { to, a, b, count } => {
                self.row("dot", &[], &[to, a, b, count], Some(to))
            }
            Instruction::Axpy { alpha, x, y, count } => {
                self.row("axpy", &[], &[alpha, x, y, count], None)
            }
            Instruction::Gemm(ref gemm) => {
                let ordinals = [self::ordinal(&TYPES, gemm.element)];
                let sizes = [gemm.rows, gemm.columns, gemm.depth];
                let [a, b, c] = [gemm.a, gemm.b, gemm.c]
                    .map(|each| [each.address, each.stride]);
                let registers = [&sizes[..], &a, &b, &c].concat();
                self.row("gemm", &ordinals, &registers, None)
            }
            Instruction::Softmax {
                element,
                to,
                from,
                count,
            } => {
                let ordinals = [self::ordinal(&TYPES, element)];
                self.row("softmax", &ordinals, &[to, from, count], None)
            }
        })
    }

    /// Answers the call of the declaration of `row` over the leading
    /// `ordinals` and the `registers`, its answer taken into `answer`.
    fn row(
        &mut self,
        row: &str,
        ordinals: &[usize],
        registers: &[Register],
        answer: Option<Register>,
    ) -> String {
        let ty = answer.map_or("void", |each| self::name(each.ty));
        let mut types = vec!["i32"; ordinals.len()];
        types.extend(registers.iter().map(|each| self::name(each.ty)));
        let name = format!("polyasm.{row}.{ty}.{}", types.join("."));
        let (callee, parameters) = (name.replace('.', "_"), types.join(", "));
        let head = format!("{ty} {callee}({parameters}) __asm__(\"{name}\");");
        self.heads.insert(head);
        let mut values: Vec<_> =
            ordinals.iter().map(usize::to_string).collect();
        values.extend(registers.iter().map(|&each| self.get(each)));
        let call = format!("{callee}({})", values.join(", "));
        match answer {
            Some(to) => format!("{} = {call};", self.get(to)),
            None => format!("{call};"),
        }
    }

    /// Answers the call of `callee` over `arguments`, each result taken into
    /// its register of `results`.
    fn call(
        &mut self,
        callee: &str,
        arguments: &[Register],
        results: &[Register],
    ) -> String {
        let call = format!("{callee}({})", self.list(arguments));
        let names: Vec<_> =
            results.iter().map(|&each| self.get(each)).collect();
        match names[..] {
            [] => format!("{call};"),
            [ref one] => format!("{one} = {call};"),
            _ => {
                let ty = self.returns(&self::types(results));
                let mut text = format!("{{ {ty} t = {call};");
                for (k, name) in names.iter().enumerate() {
                    text += &format!(" {name} = t.v{k};");
                }
                text + " }"
            }
        }
    }

    /// Answers the declarator of the function `name` over `parameters`, each
    /// named `a<k>`, answering `results`.
    fn signature(
        &mut self,
        name: &str,
        parameters: &[Type],
        results: &[Type],
    ) -> String {
        let parameters = parameters.iter().enumerate();
        let parameters: Vec<_> = parameters
            .map(|(k, &ty)| format!("{} a{k}", self::name(ty)))
            .collect();
        let ty = self.returns(results);
        format!("{ty} {name}({})", parameters.join(", "))
    }

    /// Answers the C type of `results`: `void`, the type of the one result,
    /// or the structure of every result, which the unit declares.
    fn returns(&mut self, results: &[Type]) -> String {
        let names: Vec<_> = results.iter().map(|&ty| self::name(ty)).collect();
        match names[..] {
            [] => "void".into(),
            [one] => one.into(),
            _ => {
                let ty = format!("s_{}", names.join("_"));
                let fields = names.iter().enumerate();
                let fields = fields.map(|(k, each)| format!(" {each} v{k};"));
                let fields: String = fields.collect();
                self.heads
                    .insert(format!("typedef struct {{{fields} }} {ty};"));
                ty
            }
        }
    }

    /// Answers the pointer `access` reaches and the C type of the bytes it
    /// moves: an unaligned word, or an aligned one where it moves `atomic`.
    fn access(&mut self, access: Access, atomic: bool) -> (String, String) {
        let bits = 8 * access.bytes.count();
        let memory = match atomic {
            true => format!("__UINT{bits}_TYPE__"),
            false => format!("u{bits}"),
        };
        let (address, offset) = (self.get(access.address), access.offset);
        (format!("(({memory} *)P({address} + {offset}ull))"), memory)
    }

    /// Answers the locals of `registers`, separated by commas.
    fn list(&mut self, registers: &[Register]) -> String {
        let names: Vec<_> =
            registers.iter().map(|&each| self.get(each)).collect();
        names.join(", ")
    }

    /// Answers the local of `register`, which the open record declares.
    fn get(&mut self, register: Register) -> String {
        let (ty, index) = (self::name(register.ty), register.index);
        self.slots.insert(format!("{ty} {ty}_{index}"));
        format!("{ty}_{index}")
    }
}

/// Answers the value of `op` over `x`, a local of `ty`.
fn unary(op: Unary, ty: Type, x: &str) -> Result<String> {
    let (t, n, f) = (self::name(ty), self::width(ty), self::suffix(ty));
    Ok(match (op, ty.float()) {
        (Unary::Clz, false) => format!("{x} ? __builtin_clz{f}({x}) : {n}"),
        (Unary::Ctz, false) => format!("{x} ? __builtin_ctz{f}({x}) : {n}"),
        (Unary::Popcnt, false) => format!("__builtin_popcount{f}({x})"),
        (Unary::Eqz, false) => format!("!{x}"),
        (Unary::Extend8S, false) => format!("({t})(__INT8_TYPE__){x}"),
        (Unary::Extend16S, false) => format!("({t})(__INT16_TYPE__){x}"),
        (Unary::Extend32S, false) => format!("({t})(__INT32_TYPE__){x}"),
        (Unary::Abs, true) => format!("__builtin_fabs{f}({x})"),
        (Unary::Neg, true) => format!("-{x}"),
        (Unary::Sqrt, true) => format!("__builtin_sqrt{f}({x})"),
        (Unary::Ceil, true) => format!("__builtin_ceil{f}({x})"),
        (Unary::Floor, true) => format!("__builtin_floor{f}({x})"),
        (Unary::Trunc, true) => format!("__builtin_trunc{f}({x})"),
        (Unary::Nearest, true) => format!("__builtin_roundeven{f}({x})"),
        _ => bail!(Unsupported, "{op:?} of {ty:?} lies outside PolyASM IR"),
    })
}

/// Answers the statement writing `op` of `x` and `y`, locals of `ty`, into
/// `to`, a division by zero and a signed quotient past its type stopping at a
/// trap.
fn binary(op: Binary, ty: Type, to: &str, x: &str, y: &str) -> Result<String> {
    let (t, n, f) = (self::name(ty), self::width(ty), self::suffix(ty));
    let (s, shift) =
        (format!("(__INT{n}_TYPE__)"), format!("({y} & {})", n - 1));
    let guard = match op {
        Binary::DivS => format!(
            "if (!{y} || ({x} == ({t})1 << {} && {y} == ({t})-1)) \
             __builtin_trap(); ",
            n - 1
        ),
        Binary::DivU | Binary::RemS | Binary::RemU => {
            format!("if (!{y}) __builtin_trap(); ")
        }
        _ => String::new(),
    };
    let value = match (op, ty.float()) {
        (Binary::Add, _) => format!("{x} + {y}"),
        (Binary::Sub, _) => format!("{x} - {y}"),
        (Binary::Mul, _) => format!("{x} * {y}"),
        (Binary::DivS, false) => format!("({t})({s}{x} / {s}{y})"),
        (Binary::DivU, false) | (Binary::Div, true) => format!("{x} / {y}"),
        (Binary::RemS, false) => {
            format!("{s}{y} == -1 ? 0 : ({t})({s}{x} % {s}{y})")
        }
        (Binary::RemU, false) => format!("{x} % {y}"),
        (Binary::And, false) => format!("{x} & {y}"),
        (Binary::Or, false) => format!("{x} | {y}"),
        (Binary::Xor, false) => format!("{x} ^ {y}"),
        (Binary::Shl, false) => format!("{x} << {shift}"),
        (Binary::ShrS, false) => format!("({t})({s}{x} >> {shift})"),
        (Binary::ShrU, false) => format!("{x} >> {shift}"),
        (Binary::Rotl, false) => format!("__builtin_rotateleft{n}({x}, {y})"),
        (Binary::Rotr, false) => format!("__builtin_rotateright{n}({x}, {y})"),
        (Binary::Min | Binary::Max, true) => {
            let (order, [first, second]) = match op {
                Binary::Min => ("<", [x, y]),
                _ => (">", [y, x]),
            };
            format!(
                "{x} != {x} || {y} != {y} ? {x} + {y} : {x} == {y} ? \
                 (__builtin_signbit({x}) ? {first} : {second}) : \
                 {x} {order} {y} ? {x} : {y}"
            )
        }
        (Binary::Copysign, true) => format!("__builtin_copysign{f}({x}, {y})"),
        _ => bail!(Unsupported, "{op:?} of {ty:?} lies outside PolyASM IR"),
    };
    Ok(format!("{guard}{to} = {value};"))
}

/// Answers the flag of the comparison `op` of `x` and `y`, locals of `ty`.
fn compare(op: Compare, ty: Type, x: &str, y: &str) -> Result<String> {
    let s = format!("(__INT{}_TYPE__)", self::width(ty));
    let (operator, cast) = match (op, ty.float()) {
        (Compare::Eq, _) => ("==", ""),
        (Compare::Ne, _) => ("!=", ""),
        (Compare::LtS, false) => ("<", &s[..]),
        (Compare::GtS, false) => (">", &s[..]),
        (Compare::LeS, false) => ("<=", &s[..]),
        (Compare::GeS, false) => (">=", &s[..]),
        (Compare::LtU, false) | (Compare::Lt, true) => ("<", ""),
        (Compare::GtU, false) | (Compare::Gt, true) => (">", ""),
        (Compare::LeU, false) | (Compare::Le, true) => ("<=", ""),
        (Compare::GeU, false) | (Compare::Ge, true) => (">=", ""),
        _ => bail!(Unsupported, "{op:?} of {ty:?} lies outside PolyASM IR"),
    };
    Ok(format!("{cast}{x} {operator} {cast}{y}"))
}

/// Answers the statement writing the conversion `op` of `x`, a local of
/// `from`, into `to`, a local of `ty`, a trapping truncation stopping at a
/// trap where its value lies past `ty`.
fn convert(op: Convert, ty: Type, from: Type, to: &str, x: &str) -> String {
    let signed = matches!(op, Convert::TruncS | Convert::TruncSatS);
    let (t, n, f) = (self::name(ty), self::width(ty), self::suffix(from));
    let m = n - u32::from(signed);
    let (cast, low, least) = match signed {
        true => {
            let cast = format!("(__INT{n}_TYPE__)");
            (cast, format!("-0x1p{m}"), format!("({t})1 << {m}"))
        }
        false => (String::new(), "0".into(), "0".into()),
    };
    let (high, most) = (format!("0x1p{m}"), format!("({t})-1 >> {}", n - m));
    let source = format!("(__INT{}_TYPE__)", self::width(from));
    match op {
        Convert::Wrap
        | Convert::ExtendU
        | Convert::FloatU
        | Convert::Demote
        | Convert::Promote => format!("{to} = ({t}){x};"),
        Convert::ExtendS | Convert::FloatS => {
            format!("{to} = ({t}){source}{x};")
        }
        Convert::Reinterpret => format!("{to} = __builtin_bit_cast({t}, {x});"),
        Convert::TruncS | Convert::TruncU => format!(
            "if (!(__builtin_trunc{f}({x}) >= {low} && {x} < {high})) \
             __builtin_trap(); {to} = ({t}){cast}{x};"
        ),
        Convert::TruncSatS | Convert::TruncSatU => format!(
            "{to} = {x} != {x} ? 0 : {x} <= {low} ? {least} : \
             {x} >= {high} ? {most} : ({t}){cast}{x};"
        ),
    }
}

/// Answers `value`, the bits a read of `access` answers, as a value of `ty`,
/// extended with its sign where `signed` holds.
fn widen(ty: Type, value: &str, signed: bool, access: Access) -> String {
    let (t, bits) = (self::name(ty), 8 * access.bytes.count());
    match (ty.float(), signed) {
        (true, _) => format!("__builtin_bit_cast({t}, {value})"),
        (false, true) => format!("({t})(__INT{bits}_TYPE__){value}"),
        (false, false) => format!("({t}){value}"),
    }
}

/// Answers the value of `local`, a local of `ty`, as the C type `memory`.
fn narrow(ty: Type, local: &str, memory: &str) -> String {
    match ty.float() {
        true => format!("__builtin_bit_cast({memory}, {local})"),
        false => format!("({memory}){local}"),
    }
}

/// Answers the C spelling of `value`.
fn constant(value: Value) -> String {
    match value {
        Value::I32(bits) => format!("{bits}u"),
        Value::I64(bits) => format!("{bits}ull"),
        Value::F32(bits) => format!("__builtin_bit_cast(f32, {bits}u)"),
        Value::F64(bits) => format!("__builtin_bit_cast(f64, {bits}ull)"),
    }
}

/// Answers the type of each of `registers`.
fn types(registers: &[Register]) -> Vec<Type> {
    registers.iter().map(|each| each.ty).collect()
}

/// Answers the ordinal of `item` in `table`.
fn ordinal<T: PartialEq>(table: &[T], item: T) -> usize {
    table.iter().position(|each| *each == item).unwrap_or(0)
}

/// Answers the C type of `ty`.
const fn name(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32",
        Type::I64 => "i64",
        Type::F32 => "f32",
        Type::F64 => "f64",
    }
}

/// Answers the bits one value of `ty` spans.
fn width(ty: Type) -> u32 {
    8 * u32::from(ty.bytes().count())
}

/// Answers the suffix the builtins of Clang spell for `ty`.
const fn suffix(ty: Type) -> &'static str {
    match ty {
        Type::I32 | Type::F64 => "",
        Type::I64 => "ll",
        Type::F32 => "f",
    }
}
