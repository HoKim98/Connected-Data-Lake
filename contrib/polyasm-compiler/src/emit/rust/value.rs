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
    let operator = match operator {
        CompareOperator::Equal => "==",
        CompareOperator::NotEqual => "!=",
        CompareOperator::LessSigned | CompareOperator::LessUnsigned => "<",
        CompareOperator::LessOrEqualSigned
        | CompareOperator::LessOrEqualUnsigned => "<=",
        CompareOperator::GreaterSigned | CompareOperator::GreaterUnsigned => {
            ">"
        }
        CompareOperator::GreaterOrEqualSigned
        | CompareOperator::GreaterOrEqualUnsigned => ">=",
    };
    Ok(format!("({lhs} {operator} {rhs})"))
}

fn rust_operand(operand: Operand) -> String {
    match operand {
        Operand::Register(register) => format!("r{register}"),
        Operand::Immediate(value) => rust_immediate(value),
    }
}

pub(super) fn rust_immediate(value: Immediate) -> String {
    match value {
        Immediate::I32(value) => format!("{value}_i32"),
        Immediate::I64(value) => format!("{value}_i64"),
        Immediate::U32(value) => format!("{value}_u32"),
        Immediate::U64(value) => format!("{value}_u64"),
        Immediate::F32(value) => format!("f32::from_bits(0x{value:08x})"),
        Immediate::F64(value) => format!("f64::from_bits(0x{value:016x})"),
    }
}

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

pub(super) fn rust_type(ty: ValueType) -> &'static str {
    match ty {
        ValueType::I32 => "i32",
        ValueType::I64 => "i64",
        ValueType::U32 => "u32",
        ValueType::U64 => "u64",
        ValueType::F32 => "f32",
        ValueType::F64 => "f64",
    }
}

fn rust_unsigned(ty: ValueType) -> Result<&'static str> {
    match ty {
        ValueType::I32 | ValueType::U32 => Ok("u32"),
        ValueType::I64 | ValueType::U64 => Ok("u64"),
        ValueType::F32 | ValueType::F64 => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

pub(super) fn rust_zero(ty: ValueType) -> &'static str {
    match ty {
        ValueType::I32 => "0_i32",
        ValueType::I64 => "0_i64",
        ValueType::U32 => "0_u32",
        ValueType::U64 => "0_u64",
        ValueType::F32 => "0.0_f32",
        ValueType::F64 => "0.0_f64",
    }
}
