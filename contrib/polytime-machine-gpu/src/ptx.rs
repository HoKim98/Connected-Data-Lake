//! The PTX the machine writes: registers, operands, lines and functions, the
//! spelling of each, and the bits of each operation.

use ::alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    format,
    vec::Vec,
};
use ::core::fmt::{self, Debug, Display, Formatter};

use ::polytime_core::ir::{Register, Type};
use ::wasm_direct_core::primitive::SplitPrimitive;

use crate::consts::{HEAD, SHARED};

/// The signature of a dispatch of `CallIndirect`: the kind of the callee,
/// and the kinds of the arguments and of the answers.
pub(crate) type Signature = (Kind, Vec<Kind>, Vec<Kind>);

/// The kind of one register: a word or a float of 32 or 64 bits, or a
/// predicate.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    #[default]
    B32,
    B64,
    F32,
    F64,
    Pred,
}

impl Kind {
    /// Answers the kind of a register holding `ty`.
    pub(crate) const fn of(ty: Type) -> Self {
        match ty {
            Type::I32 => Self::B32,
            Type::I64 => Self::B64,
            Type::F32 => Self::F32,
            Type::F64 => Self::F64,
        }
    }

    /// Answers the bits one value of the kind spans.
    pub(crate) const fn bits(self) -> u32 {
        match self {
            Self::B32 | Self::F32 => 32,
            Self::B64 | Self::F64 => 64,
            Self::Pred => 1,
        }
    }

    /// Answers the word kind of the width of the kind.
    pub(crate) const fn integer(self) -> Self {
        match self {
            Self::B32 | Self::F32 => Self::B32,
            Self::B64 | Self::F64 => Self::B64,
            Self::Pred => Self::Pred,
        }
    }

    /// Answers the type of a whole value of the kind.
    pub(crate) const fn whole(self) -> Ty {
        match self {
            Self::B32 => Ty::B32,
            Self::B64 => Ty::B64,
            Self::F32 => Ty::F32,
            Self::F64 => Ty::F64,
            Self::Pred => Ty::Pred,
        }
    }

    /// Answers the bit type of the width of the kind.
    pub(crate) const fn word(self) -> Ty {
        self.integer().whole()
    }

    /// Answers the integer type of the width of the kind, signed where
    /// `signed` holds.
    pub(crate) const fn int(self, signed: bool) -> Ty {
        match (self.bits(), signed) {
            (64, true) => Ty::S64,
            (64, false) => Ty::U64,
            (_, true) => Ty::S32,
            _ => Ty::U32,
        }
    }
}

/// Writes the type of the kind in its declarations.
impl Display for Kind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Lower(self).fmt(f)
    }
}

/// One register: its kind and its number.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Reg {
    pub(crate) kind: Kind,
    pub(crate) index: u32,
}

/// The register holding a virtual register of PolyASM IR.
impl From<Register> for Reg {
    fn from(register: Register) -> Self {
        Self {
            kind: Kind::of(register.ty),
            index: register.index,
        }
    }
}

/// Writes the name of the register: the prefix of its kind and its number.
impl Display for Reg {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let prefix = match self.kind {
            Kind::B32 => "%r",
            Kind::B64 => "%rd",
            Kind::F32 => "%f",
            Kind::F64 => "%fd",
            Kind::Pred => "%p",
        };
        write!(f, "{prefix}{}", self.index)
    }
}

/// The type an instruction names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ty {
    B32,
    B64,
    S8,
    S16,
    S32,
    S64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
    Pred,
}

impl Ty {
    /// Answers the bits one value of the type spans.
    pub(crate) const fn bits(self) -> u32 {
        match self {
            Self::S8 | Self::U8 => 8,
            Self::S16 | Self::U16 => 16,
            Self::B32 | Self::S32 | Self::U32 | Self::F32 => 32,
            Self::B64 | Self::S64 | Self::U64 | Self::F64 => 64,
            Self::Pred => 1,
        }
    }

    /// Answers `true` for the signed integers.
    pub(crate) const fn signed(self) -> bool {
        matches!(self, Self::S8 | Self::S16 | Self::S32 | Self::S64)
    }

    /// Answers `true` for the floats.
    pub(crate) const fn float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

/// Writes the name of the type.
impl Display for Ty {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Lower(self).fmt(f)
    }
}

/// One operand: a register, an immediate value, the lane of the thread or
/// the count of lanes of its block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Arg {
    Reg(Reg),
    Imm(u64),
    Tid,
    Ntid,
}

impl From<Reg> for Arg {
    fn from(reg: Reg) -> Self {
        Self::Reg(reg)
    }
}

impl Display for Arg {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reg(reg) => Display::fmt(reg, f),
            Self::Imm(bits) => write!(f, "{bits:#x}"),
            Self::Tid => f.write_str("%tid.x"),
            Self::Ntid => f.write_str("%ntid.x"),
        }
    }
}

/// One address: a register plus a count of bytes, or a byte of the shared
/// array.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum At {
    Reg(Reg, u64),
    Shared(u64),
}

impl Display for At {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Reg(reg, 0) => write!(f, "[{reg}]"),
            Self::Reg(reg, offset) => write!(f, "[{reg}+{offset}]"),
            Self::Shared(0) => f.write_str("[polytime_shared]"),
            Self::Shared(offset) => write!(f, "[polytime_shared+{offset}]"),
        }
    }
}

/// The state space of an access: global memory, the shared array of the
/// block, or global memory ordered at the scope of the device, an acquire for
/// a read and a release for a write.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Space {
    Global,
    Shared,
    Ordered,
}

/// The operation of one arithmetic line, each following the PTX instruction
/// of its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Mov,
    Cvta,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Neg,
    Clz,
    Popc,
    Brev,
    Selp,
    Sqrt,
    Min,
    Max,
    Copysign,
    Setp(Cmp),
    /// Converts a value of the type it holds.
    Cvt(Ty, Round),
}

/// The comparison of `setp`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cmp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Nan,
}

/// The rounding of `cvt`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Round {
    Exact,
    Rn,
    Rni,
    Rmi,
    Rpi,
    Rzi,
}

/// The name of one function of the module.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Name {
    Record(u32),
    Site(u32),
    Indirect(u32),
    Stop,
    Entry,
}

impl Display for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(record) => write!(f, "polytime_r{record}"),
            Self::Site(site) => write!(f, "polytime_s{site}"),
            Self::Indirect(ordinal) => write!(f, "polytime_c{ordinal}"),
            Self::Stop => f.write_str("polytime_stop"),
            Self::Entry => f.write_str("polytime"),
        }
    }
}

/// One line of the body of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Line {
    /// Marks the landing of the label.
    Label(u32),
    /// Writes the operation of `ty` over `args` into `to`.
    Alu {
        op: Op,
        ty: Ty,
        to: Reg,
        args: Vec<Arg>,
    },
    /// Reads a value of `ty` into `to`, widened with its sign for a signed
    /// type and with zero bits elsewhere.
    Load {
        space: Space,
        ty: Ty,
        to: Reg,
        at: At,
    },
    /// Writes the low bits of `from`.
    Store {
        space: Space,
        ty: Ty,
        at: At,
        from: Reg,
    },
    /// Transfers to the landing where the predicate holds the flag beside it,
    /// and at once where `when` holds `None`.
    Bra { when: Option<(Reg, bool)>, to: u32 },
    /// Transfers to the landing of `targets` the index selects.
    Brx { index: Reg, targets: Vec<u32> },
    /// Calls a function and writes its answers into `results`.
    Call {
        to: Name,
        args: Vec<Arg>,
        results: Vec<Reg>,
    },
    /// Answers the values to the caller.
    Ret(Vec<Reg>),
    /// Orders every access around it, sequentially consistent at the scope
    /// of the device.
    Fence,
    /// Holds the thread until every thread of its block arrives.
    Barrier,
    /// Ends the thread.
    Exit,
}

impl Line {
    /// Answers the line of `op` of `ty` over `args` into `to`.
    pub(crate) fn alu<const N: usize>(
        op: Op,
        ty: Ty,
        to: Reg,
        args: [Arg; N],
    ) -> Self {
        Self::Alu {
            op,
            ty,
            to,
            args: args.into(),
        }
    }

    /// Answers the call of `to` with `args` and zero answers.
    pub(crate) const fn call(to: Name, args: Vec<Arg>) -> Self {
        Self::Call {
            to,
            args,
            results: Vec::new(),
        }
    }
}

/// Writes the line, one PTX statement or the block of a call; the function
/// writes labels and indexed transfers.
impl Display for Line {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Label(_) | Self::Brx { .. } => Ok(()),
            Self::Alu { op, ty, to, args } => {
                op.spell(f, *ty)?;
                write!(f, " {to}")?;
                args.iter().try_for_each(|arg| write!(f, ", {arg}"))?;
                f.write_str(";")
            }
            Self::Load { space, ty, to, at } => {
                let space = space.spell(false);
                write!(f, "ld.{space}.{ty} {to}, {at};")
            }
            Self::Store {
                space,
                ty,
                at,
                from,
            } => {
                let space = space.spell(true);
                write!(f, "st.{space}.{ty} {at}, {from};")
            }
            Self::Bra { when, to } => {
                if let Some((flag, holds)) = when {
                    write!(f, "@{}{flag} ", if *holds { "" } else { "!" })?;
                }
                write!(f, "bra $L{to};")
            }
            Self::Call { to, args, results } if results.is_empty() => {
                write!(f, "call {to}, (")?;
                self::commas(f, args)?;
                f.write_str(");")
            }
            Self::Call { to, args, results } => {
                let bytes = 8 * results.len();
                write!(f, "{{\n\t.param .align 8 .b8 q[{bytes}];\n\t")?;
                write!(f, "call (q), {to}, (")?;
                self::commas(f, args)?;
                f.write_str(");")?;
                for (offset, result) in (0..).step_by(8).zip(results) {
                    let kind = result.kind;
                    write!(f, "\n\tld.param.{kind} {result}, [q+{offset}];")?;
                }
                f.write_str("\n\t}")
            }
            Self::Ret(values) => {
                for (offset, value) in (0..).step_by(8).zip(values) {
                    let kind = value.kind;
                    write!(f, "st.param.{kind} [x+{offset}], {value};\n\t")?;
                }
                f.write_str("ret;")
            }
            Self::Fence => f.write_str("fence.sc.gpu;"),
            Self::Barrier => f.write_str("barrier.sync 0;"),
            Self::Exit => f.write_str("exit;"),
        }
    }
}

impl Space {
    /// Answers the spelling of the space for a write where `write` holds and
    /// for a read elsewhere.
    const fn spell(self, write: bool) -> &'static str {
        match (self, write) {
            (Self::Global, _) => "global",
            (Self::Shared, _) => "shared",
            (Self::Ordered, false) => "acquire.gpu.global",
            (Self::Ordered, true) => "release.gpu.global",
        }
    }
}

impl Op {
    /// Writes the instruction of the operation of `ty`.
    fn spell(self, f: &mut Formatter<'_>, ty: Ty) -> fmt::Result {
        let rounding = if ty.float() { ".rn" } else { "" };
        match self {
            Self::Mul if !ty.float() => write!(f, "mul.lo.{ty}"),
            Self::Add | Self::Sub | Self::Mul | Self::Div | Self::Sqrt => {
                write!(f, "{}{rounding}.{ty}", Lower(self))
            }
            Self::Cvta => f.write_str("cvta.to.global.u64"),
            Self::Setp(Cmp::Ne) if ty.float() => write!(f, "setp.neu.{ty}"),
            Self::Setp(cmp) => write!(f, "setp.{}.{ty}", Lower(cmp)),
            Self::Cvt(from, Round::Exact) => write!(f, "cvt.{ty}.{from}"),
            Self::Cvt(from, round) => {
                write!(f, "cvt.{}.{ty}.{from}", Lower(round))
            }
            _ => write!(f, "{}.{ty}", Lower(self)),
        }
    }

    /// Answers the bits of the operation of `ty` over the bits of its
    /// operands.
    pub(crate) fn apply(self, ty: Ty, [a, b, c]: [u64; 3]) -> u64 {
        let bits = ty.bits();
        let (x, y) = (self::extend(a, bits), self::extend(b, bits));
        let count = u32::try_from(b).unwrap_or(u32::MAX);
        let float = || {
            float!(ty, use math, |a, b| match self {
                Self::Sub => a - b,
                Self::Mul => a * b,
                Self::Div => a / b,
                Self::Sqrt => math::sqrt(a),
                Self::Copysign => b.copysign(a),
                Self::Min | Self::Max if a.is_nan() => b,
                Self::Min | Self::Max if b.is_nan() => a,
                Self::Min if a == b && a.is_sign_negative() => a,
                Self::Max if a == b && a.is_sign_positive() => a,
                Self::Min | Self::Max if a == b => b,
                Self::Min => a.min(b),
                Self::Max => a.max(b),
                _ => a + b,
            })
        };
        match self {
            Self::Mov | Self::Cvta => a,
            Self::Selp if c == 0 => b,
            Self::Selp => a,
            Self::Setp(cmp) => u64::from(self::compare(cmp, ty, a, b)),
            Self::Cvt(from, round) => self::convert(ty, from, round, a),
            // the machine writes these four operations over floats alone
            Self::Sqrt | Self::Min | Self::Max | Self::Copysign => float(),
            _ if ty.float() => float(),
            Self::Add => a.wrapping_add(b),
            Self::Sub => a.wrapping_sub(b),
            Self::Mul => a.wrapping_mul(b),
            Self::Div if ty.signed() => {
                x.checked_div(y).unwrap_or_default().cast_unsigned()
            }
            Self::Div => a.checked_div(b).unwrap_or_default(),
            Self::Rem if ty.signed() => {
                x.checked_rem(y).unwrap_or_default().cast_unsigned()
            }
            Self::Rem => a.checked_rem(b).unwrap_or_default(),
            Self::And => a & b,
            Self::Or => a | b,
            Self::Xor => a ^ b,
            Self::Shl if count < bits => a << count,
            Self::Shr if ty.signed() => (x >> count.min(63)).cast_unsigned(),
            Self::Shr if count < bits => a >> count,
            Self::Shl | Self::Shr => 0,
            Self::Neg => x.wrapping_neg().cast_unsigned(),
            Self::Clz => u64::from(a.leading_zeros() - (64 - bits)),
            Self::Popc => u64::from(a.count_ones()),
            Self::Brev => a.reverse_bits() >> (64 - bits),
        }
    }
}

/// One function: the registers its parameters fill, the kinds of its
/// answers, its lines and every register it names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Function {
    pub(crate) parameters: Vec<Reg>,
    pub(crate) results: Vec<Kind>,
    pub(crate) lines: Vec<Line>,
    pub(crate) regs: BTreeSet<Reg>,
}

impl Function {
    /// Answers a fresh register of `kind`, numbered by the count of registers
    /// the function names.
    pub(crate) fn fresh(&mut self, kind: Kind) -> Reg {
        let index = u32::try_from(self.regs.len()).unwrap_or(u32::MAX);
        let reg = Reg { kind, index };
        self.regs.insert(reg);
        reg
    }

    /// Writes the head of the function `name`: the entry a launch reaches,
    /// or a function with the parameter of its answers, eight bytes each.
    fn head(&self, f: &mut Formatter<'_>, name: Name) -> fmt::Result {
        match name {
            Name::Entry => f.write_str(".visible .entry ")?,
            _ if self.results.is_empty() => f.write_str(".func ")?,
            _ => {
                let bytes = 8 * self.results.len();
                write!(f, ".func (.param .align 8 .b8 x[{bytes}]) ")?;
            }
        }
        write!(f, "{name} (")?;
        let parameters = (0..).zip(&self.parameters);
        let parameters =
            parameters.map(|(k, reg)| format!(".param .{} p{k}", reg.kind));
        self::commas(f, parameters)?;
        f.write_str(")")
    }
}

/// One function of the module under its name.
pub(crate) struct Named<'a>(pub(crate) Name, pub(crate) &'a Function);

/// Writes the definition of the function: its head, its registers, the reads
/// of its parameters and its lines.
impl Display for Named<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self(name, function) = *self;
        function.head(f, name)?;
        f.write_str("\n{\n")?;
        for kind in [Kind::B32, Kind::B64, Kind::F32, Kind::F64, Kind::Pred] {
            let mut regs = function.regs.iter().filter(|reg| reg.kind == kind);
            if let Some(first) = regs.next() {
                write!(f, "\t.reg .{kind} {first}")?;
                regs.try_for_each(|reg| write!(f, ", {reg}"))?;
                f.write_str(";\n")?;
            }
        }
        for (k, reg) in function.parameters.iter().enumerate() {
            writeln!(f, "\tld.param.{} {reg}, [p{k}];", reg.kind)?;
        }
        for (k, line) in function.lines.iter().enumerate() {
            match line {
                Line::Label(label) => writeln!(f, "$L{label}:")?,
                Line::Brx { index, targets } => {
                    write!(f, "$Ty{k}: .branchtargets ")?;
                    let targets = targets.iter().map(|to| format!("$L{to}"));
                    self::commas(f, targets)?;
                    writeln!(f, ";\n\tbrx.idx {index}, $Ty{k};")?;
                }
                _ => writeln!(f, "\t{line}")?,
            }
        }
        f.write_str("}\n")
    }
}

/// The module: every function under its name.
pub(crate) struct Module<'a> {
    pub(crate) functions: BTreeMap<Name, Cow<'a, Function>>,
}

/// Writes the module: its head, the shared array of the block, the prototype
/// of every function and the definition of every function, the entry last.
impl Display for Module<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(HEAD)?;
        writeln!(f, "\n.shared .align 8 .b64 polytime_shared[{SHARED}];")?;
        for (&name, function) in &self.functions {
            if name != Name::Entry {
                function.head(f, name)?;
                f.write_str(";\n")?;
            }
        }
        for (&name, function) in &self.functions {
            write!(f, "\n{}", Named(name, function))?;
        }
        Ok(())
    }
}

/// The name of an item: its Debug spelling in lower case.
struct Lower<I>(I);

impl<I: Debug> Display for Lower<I> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&format!("{:?}", self.0).to_ascii_lowercase())
    }
}

/// Writes `items` with a comma between each two.
fn commas<I: Display>(
    f: &mut Formatter<'_>,
    items: impl IntoIterator<Item = I>,
) -> fmt::Result {
    for (k, item) in items.into_iter().enumerate() {
        let comma = if k == 0 { "" } else { ", " };
        write!(f, "{comma}{item}")?;
    }
    Ok(())
}

/// Answers the comparison `cmp` of the bits `a` and `b` of `ty`.
fn compare(cmp: Cmp, ty: Ty, a: u64, b: u64) -> bool {
    let bits = ty.bits();
    if ty.float() {
        self::order(cmp, self::wide(ty, a), self::wide(ty, b))
    } else if ty.signed() {
        self::order(cmp, self::extend(a, bits), self::extend(b, bits))
    } else {
        self::order(cmp, a, b)
    }
}

/// Answers the comparison `cmp` of `x` and `y`, `Nan` holding where the two
/// stand unordered.
fn order<V: PartialOrd>(cmp: Cmp, x: V, y: V) -> bool {
    match cmp {
        Cmp::Eq => x == y,
        Cmp::Ne => x != y,
        Cmp::Lt => x < y,
        Cmp::Gt => x > y,
        Cmp::Le => x <= y,
        Cmp::Ge => x >= y,
        Cmp::Nan => x.partial_cmp(&y).is_none(),
    }
}

/// Answers the bits `cvt` writes into a value of `to` from the bits `a` of
/// `from` under `round`.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to nearest and saturates as `cvt` does"
)]
fn convert(to: Ty, from: Ty, round: Round, a: u64) -> u64 {
    let (n, x) = (self::extend(a, from.bits()), self::wide(from, a));
    match (to, from.float()) {
        (Ty::F32 | Ty::F64, true) if to == from => {
            float!(to, use math, |a| match round {
                Round::Rni => math::round_ties_even(a),
                Round::Rmi => math::floor(a),
                Round::Rpi => math::ceil(a),
                _ => math::trunc(a),
            })
        }
        (Ty::F32, true) => u64::from((x as f32).to_bits()),
        (Ty::F64, true) => x.to_bits(),
        (Ty::F32, false) if from.signed() => u64::from((n as f32).to_bits()),
        (Ty::F32, false) => u64::from((a as f32).to_bits()),
        (Ty::F64, false) if from.signed() => (n as f64).to_bits(),
        (Ty::F64, false) => (a as f64).to_bits(),
        (Ty::S32, true) => u64::from((x as i32).cast_unsigned()),
        (Ty::U32, true) => u64::from(x as u32),
        (Ty::S64, true) => (x as i64).cast_unsigned(),
        (_, true) => x as u64,
        _ if from.signed() => n.cast_unsigned(),
        _ => a,
    }
}

/// Answers the low `bits` bits of `number` widened with their sign.
pub(crate) const fn extend(number: u64, bits: u32) -> i64 {
    (number << (64 - bits)).cast_signed() >> (64 - bits)
}

/// Answers the float of `ty` the bits `bits` hold, at 64 bits.
fn wide(ty: Ty, bits: u64) -> f64 {
    match ty {
        Ty::F32 => f64::from(f32::from_bits(bits.low_half())),
        _ => f64::from_bits(bits),
    }
}

/// Answers the bits of `$body` over the floats of `$ty` the bits of each `$x`
/// hold, at the precision of `$ty`, the float functions of that precision
/// standing as `$math`.
macro float($ty:expr, use $math:ident, |$($x:ident),*| $body:expr) {
    match $ty {
        Ty::F32 => {
            use ::core::f32::math as $math;
            $(let $x = f32::from_bits($x.low_half());)*
            u64::from(($body).to_bits())
        }
        _ => {
            use ::core::f64::math as $math;
            $(let $x = f64::from_bits($x);)*
            ($body).to_bits()
        }
    }
}
