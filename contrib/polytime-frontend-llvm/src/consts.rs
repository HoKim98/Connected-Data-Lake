//! Every constant of this crate.

use ::core::ffi::CStr;
use ::polytime_core::ir::{Binary, Register, Type, Unary};

/// The attributes of every function the target direction writes: each record
/// stays one function, and the pipeline adds zero tables of data and zero
/// calls of string functions.
pub(crate) const ATTRIBUTES: &str = "attributes #0 = { noinline \
    \"no-builtin-strlen\" \"no-builtin-wcslen\" \"no-jump-tables\"=\"true\" }\n";

/// The address of the first datum, which keeps the low addresses, the null
/// pointer among them, free of data.
pub(crate) const BASE: u64 = 1024;

/// The binary operations a complex row names, by ordinal.
pub(crate) const BINARY: [Binary; 19] = [
    Binary::Add,
    Binary::Sub,
    Binary::Mul,
    Binary::DivS,
    Binary::DivU,
    Binary::RemS,
    Binary::RemU,
    Binary::And,
    Binary::Or,
    Binary::Xor,
    Binary::Shl,
    Binary::ShrS,
    Binary::ShrU,
    Binary::Rotl,
    Binary::Rotr,
    Binary::Div,
    Binary::Min,
    Binary::Max,
    Binary::Copysign,
];

/// The name of the function a run enters.
pub(crate) const ENTRY: &str = "main";

/// The address space whose globals stand for the globals of PolyASM IR.
pub(crate) const GLOBALS: u32 = 1;

/// The register of an instruction that answers zero values.
pub(crate) const NOWHERE: Register = Register {
    index: u32::MAX,
    ty: Type::I32,
};

/// The machine-neutral pipeline LLVM runs over PolyASM IR on its way to the
/// target.
pub(crate) const PIPELINE: &CStr = c"default<O2>";

/// The bytes the stack spans, above the data.
pub(crate) const STACK: u64 = 1 << 20;

/// The types a complex row names, by ordinal.
pub(crate) const TYPES: [Type; 4] =
    [Type::I32, Type::I64, Type::F32, Type::F64];

/// The unary operations a complex row names, by ordinal.
pub(crate) const UNARY: [Unary; 14] = [
    Unary::Clz,
    Unary::Ctz,
    Unary::Popcnt,
    Unary::Eqz,
    Unary::Extend8S,
    Unary::Extend16S,
    Unary::Extend32S,
    Unary::Abs,
    Unary::Neg,
    Unary::Sqrt,
    Unary::Ceil,
    Unary::Floor,
    Unary::Trunc,
    Unary::Nearest,
];
