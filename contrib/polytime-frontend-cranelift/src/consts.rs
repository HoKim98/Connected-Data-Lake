//! Every constant of this crate.

use ::cranelift_codegen::ir::{
    self, AtomicRmwOp, Opcode, TrapCode,
    condcodes::{FloatCC, IntCC},
    types,
};
use ::polytime_core::ir::{
    Atomic, Binary, Compare, Convert, Register, Type, Unary,
};

/// The operation each atomic read-modify-write names in Cranelift IR.
pub(crate) const ATOMICS: [(Atomic, AtomicRmwOp); 6] = [
    (Atomic::Add, AtomicRmwOp::Add),
    (Atomic::Sub, AtomicRmwOp::Sub),
    (Atomic::And, AtomicRmwOp::And),
    (Atomic::Or, AtomicRmwOp::Or),
    (Atomic::Xor, AtomicRmwOp::Xor),
    (Atomic::Swap, AtomicRmwOp::Xchg),
];

/// The address of the bottom of the stack, which keeps the low addresses,
/// the null pointer among them, free of frames.
pub(crate) const BASE: u64 = 1024;

/// The binary operations a row names, by ordinal, each with its opcode over
/// integers and over floats, `Nop` where the type lacks it.
pub(crate) const BINARY: [(Binary, [Opcode; 2]); 19] = [
    (Binary::Add, [Opcode::Iadd, Opcode::Fadd]),
    (Binary::Sub, [Opcode::Isub, Opcode::Fsub]),
    (Binary::Mul, [Opcode::Imul, Opcode::Fmul]),
    (Binary::DivS, [Opcode::Sdiv, Opcode::Nop]),
    (Binary::DivU, [Opcode::Udiv, Opcode::Nop]),
    (Binary::RemS, [Opcode::Srem, Opcode::Nop]),
    (Binary::RemU, [Opcode::Urem, Opcode::Nop]),
    (Binary::And, [Opcode::Band, Opcode::Nop]),
    (Binary::Or, [Opcode::Bor, Opcode::Nop]),
    (Binary::Xor, [Opcode::Bxor, Opcode::Nop]),
    (Binary::Shl, [Opcode::Ishl, Opcode::Nop]),
    (Binary::ShrS, [Opcode::Sshr, Opcode::Nop]),
    (Binary::ShrU, [Opcode::Ushr, Opcode::Nop]),
    (Binary::Rotl, [Opcode::Rotl, Opcode::Nop]),
    (Binary::Rotr, [Opcode::Rotr, Opcode::Nop]),
    (Binary::Div, [Opcode::Nop, Opcode::Fdiv]),
    (Binary::Min, [Opcode::Nop, Opcode::Fmin]),
    (Binary::Max, [Opcode::Nop, Opcode::Fmax]),
    (Binary::Copysign, [Opcode::Nop, Opcode::Fcopysign]),
];

/// The opcode of each conversion.
pub(crate) const CONVERTS: [(Convert, Opcode); 12] = [
    (Convert::Wrap, Opcode::Ireduce),
    (Convert::ExtendS, Opcode::Sextend),
    (Convert::ExtendU, Opcode::Uextend),
    (Convert::TruncS, Opcode::FcvtToSint),
    (Convert::TruncU, Opcode::FcvtToUint),
    (Convert::TruncSatS, Opcode::FcvtToSintSat),
    (Convert::TruncSatU, Opcode::FcvtToUintSat),
    (Convert::FloatS, Opcode::FcvtFromSint),
    (Convert::FloatU, Opcode::FcvtFromUint),
    (Convert::Demote, Opcode::Fdemote),
    (Convert::Promote, Opcode::Fpromote),
    (Convert::Reinterpret, Opcode::Bitcast),
];

/// The name of the function a run enters.
pub(crate) const ENTRY: &str = "main";

/// The condition code of each comparison of floats.
pub(crate) const FLOATS: [(Compare, FloatCC); 6] = [
    (Compare::Eq, FloatCC::Equal),
    (Compare::Ne, FloatCC::NotEqual),
    (Compare::Lt, FloatCC::LessThan),
    (Compare::Gt, FloatCC::GreaterThan),
    (Compare::Le, FloatCC::LessThanOrEqual),
    (Compare::Ge, FloatCC::GreaterThanOrEqual),
];

/// The namespace of the user names that stand for the imports.
pub(crate) const IMPORTS: u32 = 1;

/// The condition code of each comparison of integers.
pub(crate) const INTS: [(Compare, IntCC); 10] = [
    (Compare::Eq, IntCC::Equal),
    (Compare::Ne, IntCC::NotEqual),
    (Compare::LtS, IntCC::SignedLessThan),
    (Compare::LtU, IntCC::UnsignedLessThan),
    (Compare::GtS, IntCC::SignedGreaterThan),
    (Compare::GtU, IntCC::UnsignedGreaterThan),
    (Compare::LeS, IntCC::SignedLessThanOrEqual),
    (Compare::LeU, IntCC::UnsignedLessThanOrEqual),
    (Compare::GeS, IntCC::SignedGreaterThanOrEqual),
    (Compare::GeU, IntCC::UnsignedGreaterThanOrEqual),
];

/// The register of an instruction that answers zero values.
pub(crate) const NOWHERE: Register = Register {
    index: u32::MAX,
    ty: Type::I32,
};

/// The namespace of the user names that stand for the records.
pub(crate) const RECORDS: u32 = 0;

/// The prefix of the name of each call that spells a row of PolyASM IR.
pub(crate) const ROW: &str = "polyasm_";

/// The bytes the stack spans, above `BASE`.
pub(crate) const STACK: u64 = 1 << 20;

/// The code each trap of the target direction carries.
pub(crate) const TRAP: TrapCode = TrapCode::unwrap_user(1);

/// The types a row names, by ordinal, each with its type in Cranelift IR.
pub(crate) const TYPES: [(Type, ir::Type); 4] = [
    (Type::I32, types::I32),
    (Type::I64, types::I64),
    (Type::F32, types::F32),
    (Type::F64, types::F64),
];

/// The unary operations a row names, by ordinal, each with its opcode over
/// integers and over floats, `Nop` where the type lacks it.
pub(crate) const UNARY: [(Unary, [Opcode; 2]); 14] = [
    (Unary::Clz, [Opcode::Clz, Opcode::Nop]),
    (Unary::Ctz, [Opcode::Ctz, Opcode::Nop]),
    (Unary::Popcnt, [Opcode::Popcnt, Opcode::Nop]),
    (Unary::Eqz, [Opcode::Nop, Opcode::Nop]),
    (Unary::Extend8S, [Opcode::Nop, Opcode::Nop]),
    (Unary::Extend16S, [Opcode::Nop, Opcode::Nop]),
    (Unary::Extend32S, [Opcode::Nop, Opcode::Nop]),
    (Unary::Abs, [Opcode::Iabs, Opcode::Fabs]),
    (Unary::Neg, [Opcode::Ineg, Opcode::Fneg]),
    (Unary::Sqrt, [Opcode::Nop, Opcode::Sqrt]),
    (Unary::Ceil, [Opcode::Nop, Opcode::Ceil]),
    (Unary::Floor, [Opcode::Nop, Opcode::Floor]),
    (Unary::Trunc, [Opcode::Nop, Opcode::Trunc]),
    (Unary::Nearest, [Opcode::Nop, Opcode::Nearest]),
];
