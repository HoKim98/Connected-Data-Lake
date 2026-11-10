//! The WGSL spelling of every PolyASM instruction: each instruction writes
//! its statements into the open case of the function of its record, and each
//! bulk move of linear memory writes the instructions of its default body.

use ::alloc::{format, string::String, vec::Vec};
use ::core::fmt::Display;

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Label, Register, Type,
        Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive},
};

use crate::{ShaderMachine, consts::BOUNDS_F32};

/// Writes every instruction as WGSL statements, imports aside, and each bulk
/// move of linear memory through its default body.
impl Emitter for ShaderMachine {
    fn register(&mut self, ty: Type) -> Register {
        self.names.register(ty)
    }

    fn label(&mut self) -> Label {
        self.names.label()
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        // the open case falls into the case of the label
        let label = label.0;
        self.put(format!("b = {label}u; break;"))?;
        self.text.body += &format!("      }}\n      case {label}u: {{\n");
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.put(format!("b = {}u; break;", to.0))
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        let zero = self.is_zero(condition)?;
        self.put(format!("if !({zero}) {{ b = {}u; break; }}", to.0))
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        let index = self.selector(index)?;
        let mut line = format!("switch {index} {{");
        for (k, target) in (0_u64..).zip(targets) {
            line += &format!(" case {k}u: {{ b = {}u; }}", target.0);
        }
        self.put(format!(
            "{line} default: {{ b = {}u; }} }} break;",
            default.0
        ))
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let Some(callee) = self.program.records.get(record.to_usize()) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        let signature = crate::signature(callee)?;
        let answers = !signature.1.is_empty();
        self.text.calls.insert(record, signature);
        self.call(
            format!("r{record}"),
            Vec::new(),
            arguments,
            results,
            answers,
        )
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let tags = |registers: &[Register]| {
            crate::tags(registers.iter().map(|each| each.ty))
        };
        let (parameters, answers) = (tags(arguments)?, tags(results)?);
        let callee = self.selector(callee)?;
        let (passes, spelled) =
            (crate::spell(&parameters), crate::spell(&answers));
        let function = format!("d{passes}_{spelled}");
        let answered = !answers.is_empty();
        self.text.indirect.insert((parameters, answers));
        self.call(function, Vec::from([callee]), arguments, results, answered)
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        let mut names = Vec::new();
        for &value in values {
            names.push(self.reg(value)?);
        }
        let results = &self.text.signature.1;
        let value = if results.is_empty() {
            String::new()
        } else {
            format!(" S{}({})", crate::spell(results), names.join(", "))
        };
        self.put(format!("return{value};"))
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.trap("true")
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        self.set(to, self::constant(value.ty(), crate::bits(value)))
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        let from = self.reg(from)?;
        self.set(to, from)
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        let zero = self.is_zero(condition)?;
        let (then, otherwise) = (self.reg(then)?, self.reg(otherwise)?);
        self.set(to, format!("select({then}, {otherwise}, {zero})"))
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let x = self.reg(from)?;
        let low = match from.ty {
            Type::I64 => format!("{x}.x"),
            _ => x.clone(),
        };
        let extend = |bits: u8| {
            format!(
                "bitcast<u32>(extractBits(bitcast<i32>({low}), 0u, {bits}u))"
            )
        };
        let value = match (from.ty, op) {
            (Type::I32, Unary::Clz) => format!("countLeadingZeros({x})"),
            (Type::I32, Unary::Ctz) => format!("countTrailingZeros({x})"),
            (Type::I32, Unary::Popcnt) => format!("countOneBits({x})"),
            (Type::I32, Unary::Extend8S) => extend(8),
            (Type::I32, Unary::Extend16S) => extend(16),
            (Type::I64, Unary::Clz) => format!(
                "vec2(select(countLeadingZeros({x}.y), 32u + \
                 countLeadingZeros({x}.x), {x}.y == 0u), 0u)"
            ),
            (Type::I64, Unary::Ctz) => format!(
                "vec2(select(countTrailingZeros({x}.x), 32u + \
                 countTrailingZeros({x}.y), {x}.x == 0u), 0u)"
            ),
            (Type::I64, Unary::Popcnt) => {
                format!("vec2(countOneBits({x}.x) + countOneBits({x}.y), 0u)")
            }
            (Type::I64, Unary::Extend8S) => format!("wide({})", extend(8)),
            (Type::I64, Unary::Extend16S) => format!("wide({})", extend(16)),
            (Type::I64, Unary::Extend32S) => format!("wide({low})"),
            (Type::I32 | Type::I64, Unary::Eqz) => {
                format!("select(0u, 1u, {})", self.is_zero(from)?)
            }
            (Type::F32, Unary::Abs) => {
                format!("bitcast<f32>(bitcast<u32>({x}) & 0x7fffffffu)")
            }
            (Type::F32, Unary::Neg) => {
                format!("bitcast<f32>(bitcast<u32>({x}) ^ 0x80000000u)")
            }
            (Type::F32, Unary::Sqrt) => format!("sqrt({x})"),
            (Type::F32, Unary::Ceil) => format!("ceil({x})"),
            (Type::F32, Unary::Floor) => format!("floor({x})"),
            (Type::F32, Unary::Trunc) => format!("trunc({x})"),
            (Type::F32, Unary::Nearest) => format!("round({x})"),
            (ty, _) => {
                bail!(Unsupported, "{op:?} over {ty:?} lies outside WGSL")
            }
        };
        self.set(to, value)
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let division = matches!(
            op,
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU
        );
        let (x, y) = (self.reg(a)?, self.reg(b)?);
        if division && !a.ty.float() {
            // integer division traps on a zero divisor, and the signed
            // quotient traps on the least value divided by -1
            let zero = self.is_zero(b)?;
            self.trap(&zero)?;
            if op == Binary::DivS {
                let least = match a.ty {
                    Type::I64 => format!(
                        "all({x} == vec2(0u, 0x80000000u)) && \
                         all({y} == vec2(0xffffffffu))"
                    ),
                    _ => format!("{x} == 0x80000000u && {y} == 0xffffffffu"),
                };
                self.trap(&least)?;
            }
        }
        let Some(value) = self::arithmetic(op, a.ty, &x, &y) else {
            bail!(Unsupported, "{op:?} over {:?} lies outside WGSL", a.ty)
        };
        self.set(to, value)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let (x, y) = (self.reg(a)?, self.reg(b)?);
        let symbol = match op {
            Compare::Eq => "==",
            Compare::Ne => "!=",
            Compare::LtS | Compare::LtU | Compare::Lt => "<",
            Compare::GtS | Compare::GtU | Compare::Gt => ">",
            Compare::LeS | Compare::LeU | Compare::Le => "<=",
            Compare::GeS | Compare::GeU | Compare::Ge => ">=",
        };
        let signed = matches!(
            op,
            Compare::LtS | Compare::GtS | Compare::LeS | Compare::GeS
        );
        let float =
            matches!(op, Compare::Lt | Compare::Gt | Compare::Le | Compare::Ge);
        let either = matches!(op, Compare::Eq | Compare::Ne);
        if !either && float != a.ty.float() {
            bail!(Unsupported, "{op:?} over {:?} lies outside WGSL", a.ty)
        }
        let flag = match (a.ty, op) {
            (Type::I64, Compare::Eq) => format!("all({x} == {y})"),
            (Type::I64, Compare::Ne) => format!("any({x} != {y})"),
            // a NaN on either side of an inequality answers one
            (Type::F32, Compare::Ne) => format!("!({x} == {y})"),
            (Type::I64, _) => {
                // each order over 64 bits reads `a < b` on its two sides
                let less = if signed { "lts64" } else { "ltu64" };
                let (p, q) = match symbol {
                    ">" | "<=" => (&y, &x),
                    _ => (&x, &y),
                };
                let flip = if matches!(symbol, "<=" | ">=") {
                    "!"
                } else {
                    ""
                };
                format!("{flip}{less}({p}, {q})")
            }
            (Type::I32, _) if signed => {
                format!("bitcast<i32>({x}) {symbol} bitcast<i32>({y})")
            }
            _ => format!("{x} {symbol} {y}"),
        };
        self.set(to, format!("select(0u, 1u, {flag})"))
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let x = self.reg(from)?;
        let value = match (op, from.ty, to.ty) {
            (Convert::Wrap, Type::I64, Type::I32) => format!("{x}.x"),
            (Convert::ExtendS, Type::I32, Type::I64) => format!("wide({x})"),
            (Convert::ExtendU, Type::I32, Type::I64) => {
                format!("vec2({x}, 0u)")
            }
            (Convert::FloatS, Type::I32, Type::F32) => {
                format!("f32(bitcast<i32>({x}))")
            }
            (Convert::FloatU, Type::I32, Type::F32) => format!("f32({x})"),
            (Convert::FloatS, Type::I64, Type::F32) => format!("i64_f32({x})"),
            (Convert::FloatU, Type::I64, Type::F32) => format!("u64_f32({x})"),
            (Convert::Reinterpret, Type::I32, Type::F32) => {
                format!("bitcast<f32>({x})")
            }
            (Convert::Reinterpret, Type::F32, Type::I32) => {
                format!("bitcast<u32>({x})")
            }
            (
                Convert::TruncS
                | Convert::TruncU
                | Convert::TruncSatS
                | Convert::TruncSatU,
                Type::F32,
                Type::I32 | Type::I64,
            ) => {
                let signed = matches!(op, Convert::TruncS | Convert::TruncSatS);
                let k =
                    2 * usize::from(to.ty == Type::I64) + usize::from(!signed);
                if matches!(op, Convert::TruncS | Convert::TruncU) {
                    // a trapping truncation traps outside its range
                    let [lower, upper] = BOUNDS_F32[k].map(f32::to_bits);
                    self.trap(&format!(
                        "!({x} > fbits({lower}u) && {x} < fbits({upper}u))"
                    ))?;
                }
                let truncation = ["sat_s32", "sat_u32", "sat_s64", "sat_u64"];
                format!("{}({x})", truncation[k])
            }
            (op, from, to) => bail!(
                Unsupported,
                "{op:?} from {from:?} to {to:?} lies outside WGSL"
            ),
        };
        self.set(to, value)
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let at = self.address(access, access.atomic)?;
        self.set(to, self::loaded(to.ty, access.bytes, &at, signed))
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let at = self.address(access, access.atomic)?;
        let value = self.reg(from)?;
        self.put(self::stored(from.ty, access.bytes, &at, &value))
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        // one invocation runs the record, so the access reads and writes in
        // turn
        let at = self.address(access, true)?;
        let value = self.reg(value)?;
        let binary = match op {
            Atomic::Add => Some(Binary::Add),
            Atomic::Sub => Some(Binary::Sub),
            Atomic::And => Some(Binary::And),
            Atomic::Or => Some(Binary::Or),
            Atomic::Xor => Some(Binary::Xor),
            Atomic::Swap => None,
        };
        let new = match binary {
            Some(binary) => self::arithmetic(binary, to.ty, "o", &value),
            None => Some(value),
        };
        let Some(new) = new else {
            bail!(Unsupported, "{op:?} over {:?} lies outside WGSL", to.ty)
        };
        let old = self::loaded(to.ty, access.bytes, &at, false);
        let write = self::stored(to.ty, access.bytes, &at, "n");
        let to = self.reg(to)?;
        self.put(format!(
            "{{ let o = {old}; let n = {new}; {write} {to} = o; }}"
        ))
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        // one invocation runs the record, so the access reads and writes in
        // turn, the expected value cut to the bytes of the access
        let at = self.address(access, true)?;
        let (expected, replacement) =
            (self.reg(expected)?, self.reg(replacement)?);
        let bits = 8 * u32::from(access.bytes.count());
        let mask = (u64::MAX >> (64 - bits)).low_half();
        let same = match (to.ty, bits) {
            (Type::I64, 64) => format!("all(o == {expected})"),
            (Type::I64, _) => {
                format!("all(o == vec2({expected}.x & {mask}u, 0u))")
            }
            _ => format!("o == ({expected} & {mask}u)"),
        };
        let old = self::loaded(to.ty, access.bytes, &at, false);
        let write = self::stored(to.ty, access.bytes, &at, &replacement);
        let to = self.reg(to)?;
        self.put(format!(
            "{{ let o = {old}; if {same} {{ {write} }} {to} = o; }}"
        ))
    }

    fn emit_fence(&mut self) -> Result<()> {
        // one invocation runs the record, so its accesses stand in order
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        let at = self.global(global)?;
        self.set(to, crate::words(crate::tag(to.ty)?, &at))
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        let (at, value) = (self.global(global)?, self.reg(from)?);
        self.put(crate::write_words(crate::tag(from.ty)?, &at, &value))
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.set(to, self::constant(to.ty, self.program.pages))
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        // linear memory keeps its size: zero pages answer the size, and every
        // other count answers all ones
        let kept = self.is_zero(pages)?;
        let size = self::constant(to.ty, self.program.pages);
        let ones = self::constant(to.ty, u64::MAX);
        self.set(to, format!("select({ones}, {size}, {kept})"))
    }
}

impl ShaderMachine {
    /// Writes `line` into the open case.
    fn put(&mut self, line: impl Display) -> Result<()> {
        self.text.body += &format!("        {line}\n");
        Ok(())
    }

    /// Writes `value` into `to`.
    fn set(&mut self, to: Register, value: String) -> Result<()> {
        let to = self.reg(to)?;
        self.put(format!("{to} = {value};"))
    }

    /// Writes the trap of the open record where `condition` holds.
    fn trap(&mut self, condition: &str) -> Result<()> {
        let zeros = crate::zeros(&self.text.signature.1);
        self.put(format!(
            "if {condition} {{ stopped = true; return{zeros}; }}"
        ))
    }

    /// Answers the condition that `register` holds zero.
    fn is_zero(&mut self, register: Register) -> Result<String> {
        let name = self.reg(register)?;
        Ok(match register.ty {
            Type::I64 => format!("all({name} == vec2(0u))"),
            _ => format!("{name} == 0u"),
        })
    }

    /// Answers the word `index` holds, all ones where its value passes 32
    /// bits.
    fn selector(&mut self, index: Register) -> Result<String> {
        let name = self.reg(index)?;
        Ok(match index.ty {
            Type::I64 => {
                format!("select({name}.x, 0xffffffffu, {name}.y != 0u)")
            }
            _ => name,
        })
    }

    /// Answers the byte of linear memory `access` reaches, after the trap of
    /// an access off its alignment where `aligned` holds.
    fn address(&mut self, access: Access, aligned: bool) -> Result<String> {
        let base = self.reg(access.address)?;
        let offset = access.offset.low_half();
        let at = match access.address.ty {
            Type::I64 => format!("({base}.x + {offset}u)"),
            _ => format!("({base} + {offset}u)"),
        };
        let mask = access.bytes.count() - 1;
        if aligned && mask != 0 {
            // an atomic access traps off its alignment
            self.trap(&format!("({at} & {mask}u) != 0u"))?;
        }
        Ok(at)
    }

    /// Answers the words of the state that hold `global`.
    fn global(&self, global: u32) -> Result<String> {
        if global.to_usize() >= self.program.globals.len() {
            bail!(InvalidData, "global {global} lies outside the program")
        }
        Ok(format!("GLOBALS + {}u", 2 * u64::from(global)))
    }

    /// Writes a call of `function` over `leading` and the values of
    /// `arguments`, the values it answers into `results` where `answers`
    /// holds, and the stop of the open record where the callee stops.
    fn call(
        &mut self,
        function: String,
        mut leading: Vec<String>,
        arguments: &[Register],
        results: &[Register],
        answers: bool,
    ) -> Result<()> {
        for &argument in arguments {
            leading.push(self.reg(argument)?);
        }
        let call = format!("{function}({})", leading.join(", "));
        if answers {
            let mut line = format!("{{ let t = {call};");
            for (k, &result) in results.iter().enumerate() {
                line += &format!(" {} = t.v{k};", self.reg(result)?);
            }
            self.put(format!("{line} }}"))?;
        } else {
            self.put(format!("{call};"))?;
        }
        let zeros = crate::zeros(&self.text.signature.1);
        self.put(format!("if stopped {{ return{zeros}; }}"))
    }
}

/// Answers the WGSL constant of `ty` holding `bits`.
fn constant(ty: Type, bits: u64) -> String {
    let (low, high) = (bits.low_half(), bits.high_half());
    match ty {
        Type::I32 => format!("{low}u"),
        Type::F32 => format!("fbits({low}u)"),
        _ => format!("vec2({low}u, {high}u)"),
    }
}

/// Answers the value of `ty` that `bytes` bytes of linear memory at `at`
/// hold, widened with their sign where `signed` holds and with zero bits
/// elsewhere.
fn loaded(ty: Type, bytes: Bytes, at: &str, signed: bool) -> String {
    let bits = 8 * bytes.count();
    let word = format!("load{bits}({at})");
    let word = if signed && bits < 32 {
        format!("bitcast<u32>(extractBits(bitcast<i32>({word}), 0u, {bits}u))")
    } else {
        word
    };
    match ty {
        Type::F32 => format!("bitcast<f32>({word})"),
        Type::I64 if bits == 64 => word,
        Type::I64 if signed => format!("wide({word})"),
        Type::I64 => format!("vec2({word}, 0u)"),
        _ => word,
    }
}

/// Answers the statement writing the low `bytes` bytes of `value` of `ty`
/// to linear memory at `at`.
fn stored(ty: Type, bytes: Bytes, at: &str, value: &str) -> String {
    let bits = 8 * bytes.count();
    match ty {
        Type::F32 => format!("store{bits}({at}, bitcast<u32>({value}));"),
        Type::I64 if bits < 64 => format!("store{bits}({at}, {value}.x);"),
        _ => format!("store{bits}({at}, {value});"),
    }
}

/// Answers the WGSL expression of `op` over `a` and `b` of `ty`, or `None`
/// where `op` lies outside `ty`.
fn arithmetic(op: Binary, ty: Type, a: &str, b: &str) -> Option<String> {
    let signed = |x: &str| format!("bitcast<i32>({x})");
    Some(match (ty, op) {
        (Type::I32 | Type::F32, Binary::Add) => format!("{a} + {b}"),
        (Type::I32 | Type::F32, Binary::Sub) => format!("{a} - {b}"),
        (Type::I32 | Type::F32, Binary::Mul) => format!("{a} * {b}"),
        (Type::I32, Binary::DivU) | (Type::F32, Binary::Div) => {
            format!("{a} / {b}")
        }
        (Type::I32, Binary::RemU) => format!("{a} % {b}"),
        (Type::I32, Binary::DivS) => {
            format!("bitcast<u32>({} / {})", signed(a), signed(b))
        }
        // the remainder by -1 answers zero
        (Type::I32, Binary::RemS) => format!(
            "select(bitcast<u32>({} % {}), 0u, {b} == 0xffffffffu)",
            signed(a),
            signed(b)
        ),
        (Type::I32 | Type::I64, Binary::And) => format!("{a} & {b}"),
        (Type::I32 | Type::I64, Binary::Or) => format!("{a} | {b}"),
        (Type::I32 | Type::I64, Binary::Xor) => format!("{a} ^ {b}"),
        (Type::I32, Binary::Shl) => format!("{a} << ({b} & 31u)"),
        (Type::I32, Binary::ShrU) => format!("{a} >> ({b} & 31u)"),
        (Type::I32, Binary::ShrS) => {
            format!("bitcast<u32>({} >> ({b} & 31u))", signed(a))
        }
        (Type::I32, Binary::Rotl) => {
            format!("({a} << ({b} & 31u)) | ({a} >> ((32u - {b}) & 31u))")
        }
        (Type::I32, Binary::Rotr) => {
            format!("({a} >> ({b} & 31u)) | ({a} << ((32u - {b}) & 31u))")
        }
        (Type::I64, Binary::Add) => format!("add64({a}, {b})"),
        (Type::I64, Binary::Sub) => format!("sub64({a}, {b})"),
        (Type::I64, Binary::Mul) => format!("mul64({a}, {b})"),
        (Type::I64, Binary::DivU) => format!("divu64({a}, {b}).xy"),
        (Type::I64, Binary::RemU) => format!("divu64({a}, {b}).zw"),
        (Type::I64, Binary::DivS) => format!("divs64({a}, {b}).xy"),
        (Type::I64, Binary::RemS) => format!("divs64({a}, {b}).zw"),
        (Type::I64, Binary::Shl) => format!("shl64({a}, {b}.x)"),
        (Type::I64, Binary::ShrU) => format!("shru64({a}, {b}.x)"),
        (Type::I64, Binary::ShrS) => format!("shrs64({a}, {b}.x)"),
        (Type::I64, Binary::Rotl) => format!("rotl64({a}, {b}.x)"),
        (Type::I64, Binary::Rotr) => format!("rotr64({a}, {b}.x)"),
        (Type::F32, Binary::Min) => format!("min_f32({a}, {b})"),
        (Type::F32, Binary::Max) => format!("max_f32({a}, {b})"),
        (Type::F32, Binary::Copysign) => format!(
            "bitcast<f32>((bitcast<u32>({a}) & 0x7fffffffu) | \
             (bitcast<u32>({b}) & 0x80000000u))"
        ),
        _ => return None,
    })
}
