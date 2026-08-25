//! Scalar, operand, address, and value formatting for structural Rust.

extern crate alloc;

use alloc::{format, string::String};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, ByteOrder, CompareOperator, Immediate, MemoryAddress,
        Operand, ValueType,
    },
};

pub(super) fn rust_binary(
    operator: BinaryOperator,
    ty: ValueType,
    lhs: Operand,
    rhs: Operand,
) -> Result<String> {
    let lhs = rust_operand(lhs);
    let rhs = rust_operand(rhs);
    if ty.is_float() {
        let operator = match operator {
            BinaryOperator::Add => "+",
            BinaryOperator::Sub => "-",
            BinaryOperator::Mul => "*",
            BinaryOperator::DivSigned => "/",
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        };
        return Ok(format!("({lhs} {operator} {rhs})"));
    }
    let expression = match operator {
        BinaryOperator::Add => format!("({lhs}).wrapping_add({rhs})"),
        BinaryOperator::Sub => format!("({lhs}).wrapping_sub({rhs})"),
        BinaryOperator::Mul => format!("({lhs}).wrapping_mul({rhs})"),
        BinaryOperator::DivSigned => format!("({lhs} / {rhs})"),
        BinaryOperator::DivUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "(((({lhs}) as {unsigned}).wrapping_div(({rhs}) as {unsigned})) as {})",
                rust_type(ty)
            )
        }
        BinaryOperator::RemSigned => format!("({lhs}).wrapping_rem({rhs})"),
        BinaryOperator::RemUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "(((({lhs}) as {unsigned}).wrapping_rem(({rhs}) as {unsigned})) as {})",
                rust_type(ty)
            )
        }
        BinaryOperator::And => format!("({lhs} & {rhs})"),
        BinaryOperator::Or => format!("({lhs} | {rhs})"),
        BinaryOperator::Xor => format!("({lhs} ^ {rhs})"),
        BinaryOperator::ShiftLeft => {
            format!("({lhs}).wrapping_shl(({rhs}) as u32)")
        }
        BinaryOperator::ShiftRightSigned => {
            format!("({lhs}).wrapping_shr(({rhs}) as u32)")
        }
        BinaryOperator::ShiftRightUnsigned => {
            let unsigned = rust_unsigned(ty)?;
            format!(
                "(((({lhs}) as {unsigned}).wrapping_shr(({rhs}) as u32)) as {})",
                rust_type(ty)
            )
        }
    };
    Ok(expression)
}

pub(super) fn rust_compare(
    operator: CompareOperator,
    ty: ValueType,
    lhs: Operand,
    rhs: Operand,
) -> Result<String> {
    let mut lhs = rust_operand(lhs);
    let mut rhs = rust_operand(rhs);
    if matches!(
        operator,
        CompareOperator::LessUnsigned
            | CompareOperator::LessOrEqualUnsigned
            | CompareOperator::GreaterUnsigned
            | CompareOperator::GreaterOrEqualUnsigned
    ) && !ty.is_float()
    {
        let unsigned = rust_unsigned(ty)?;
        lhs = format!("({lhs} as {unsigned})");
        rhs = format!("({rhs} as {unsigned})");
    }
    let operator = operator.relation_symbol();
    Ok(format!("({lhs} {operator} {rhs})"))
}

fn rust_operand(operand: Operand) -> String {
    match operand {
        Operand::Register(register) => format!("r{register}"),
        Operand::Immediate(value) => rust_immediate(value),
    }
}

macro_rules! rust_scalars {
    [ $( { $variant:ident($value:ident) => $immediate:expr,
        $native:literal, $unsigned:expr, $zero:literal } ),+ $(,)? ] => {
        pub(super) fn rust_immediate(value: Immediate) -> String {
            match value {
                $(Immediate::$variant($value) => $immediate),+
            }
        }

        pub(super) fn rust_type(ty: ValueType) -> &'static str {
            match ty {
                $(ValueType::$variant => $native),+
            }
        }

        fn rust_unsigned(ty: ValueType) -> Result<&'static str> {
            match ty {
                $(ValueType::$variant => $unsigned),+
            }
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedOpcode))
        }

        pub(super) fn rust_zero(ty: ValueType) -> &'static str {
            match ty {
                $(ValueType::$variant => $zero),+
            }
        }
    };
}

rust_scalars![
    { I32(value) => format!("{value}_i32"), "i32", Some("u32"), "0_i32" },
    { I64(value) => format!("{value}_i64"), "i64", Some("u64"), "0_i64" },
    { U32(value) => format!("{value}_u32"), "u32", Some("u32"), "0_u32" },
    { U64(value) => format!("{value}_u64"), "u64", Some("u64"), "0_u64" },
    { F32(value) => format!("f32::from_bits(0x{value:08x})"), "f32", None, "0.0_f32" },
    { F64(value) => format!("f64::from_bits(0x{value:016x})"), "f64", None, "0.0_f64" },
];

pub(super) fn rust_address(address: MemoryAddress) -> Result<String> {
    match address {
        MemoryAddress::Fixed(offset) => Ok(format!("{offset}_usize")),
        MemoryAddress::Register { base, offset, .. } => {
            Ok(format!("__polyasm_address(r{base} as u64, {offset}_i64)"))
        }
        MemoryAddress::Stack(_) => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

pub(super) fn rust_load(
    order: ByteOrder,
    ty: ValueType,
    address: &str,
    width: u8,
) -> String {
    let load = match order {
        ByteOrder::Little => {
            format!("__polyasm_load(__memory, {address}, {width})")
        }
        ByteOrder::Big => {
            format!("__polyasm_load_big(__memory, {address}, {width})")
        }
    };
    match ty {
        ValueType::F32 => format!("f32::from_bits({load} as u32)"),
        ValueType::F64 => format!("f64::from_bits({load})"),
        _ => format!("{load} as {}", rust_type(ty)),
    }
}

pub(super) fn rust_register_bits(register: u16, ty: ValueType) -> String {
    match ty {
        ValueType::F32 | ValueType::F64 => {
            format!("r{register}.to_bits() as u64")
        }
        _ => format!("r{register} as u64"),
    }
}
