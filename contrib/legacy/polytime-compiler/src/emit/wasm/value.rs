extern crate alloc;

use alloc::vec::Vec;

use crate::{
    emit::binary::{push_i32_leb, push_i64_leb, push_u32_leb},
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, CompareOperator, Function, Immediate, MemoryWidth,
        Operand, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

macro_rules! wasm_storage_type {
    ($ty:expr) => {
        match $ty {
            ValueType::U32 => ValueType::I32,
            ValueType::U64 => ValueType::I64,
            ty => ty,
        }
    };
}

pub(super) fn emit_immediate(value: Immediate, output: &mut Vec<u8>) {
    match value {
        Immediate::I32(value) => emit_i32_const(value, output),
        Immediate::I64(value) => emit_i64_const(value, output),
        Immediate::U32(value) => emit_i32_const(value as i32, output),
        Immediate::U64(value) => emit_i64_const(value.to_i64(), output),
        Immediate::F32(value) => {
            output.push(0x43);
            output.extend_from_slice(&value.to_le_bytes());
        }
        Immediate::F64(value) => {
            output.push(0x44);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

pub(super) fn emit_operand(operand: Operand, output: &mut Vec<u8>) {
    match operand {
        Operand::Register(register) => {
            emit_local_get(u32::from(register), output)
        }
        Operand::Immediate(value) => emit_immediate(value, output),
    }
}

pub(super) fn emit_i32_const(value: i32, output: &mut Vec<u8>) {
    output.push(0x41);
    push_i32_leb(value, output);
}

pub(super) fn emit_i64_const(value: i64, output: &mut Vec<u8>) {
    output.push(0x42);
    push_i64_leb(value, output);
}

pub(super) fn emit_local_get(local: u32, output: &mut Vec<u8>) {
    output.push(0x20);
    push_u32_leb(local, output);
}

pub(super) fn emit_condition(
    function: &Function,
    register: u16,
    output: &mut Vec<u8>,
) -> Result<()> {
    emit_local_get(u32::from(register), output);
    match function.registers[register.to_usize()] {
        ValueType::I32 | ValueType::U32 => {}
        ValueType::I64 | ValueType::U64 => {
            emit_i64_const(0, output);
            output.push(0x52);
        }
        ValueType::F32 | ValueType::F64 => {
            return Err(Error::new(ErrorKind::InvalidSignature));
        }
    }
    Ok(())
}

pub(super) fn emit_local_set(local: u32, output: &mut Vec<u8>) {
    output.push(0x21);
    push_u32_leb(local, output);
}

pub(super) fn emit_local_tee(local: u32, output: &mut Vec<u8>) {
    output.push(0x22);
    push_u32_leb(local, output);
}

pub(super) fn emit_memarg(width: MemoryWidth, output: &mut Vec<u8>) {
    push_u32_leb(width.bytes().ilog2(), output);
    push_u32_leb(0, output);
}

pub(super) fn wasm_binary(
    operator: BinaryOperator,
    ty: ValueType,
) -> Result<u8> {
    use BinaryOperator as B;
    use ValueType as T;
    let ty = wasm_storage_type!(ty);
    match (operator, ty) {
        (B::Add, T::I32) => Ok(0x6a),
        (B::Sub, T::I32) => Ok(0x6b),
        (B::Mul, T::I32) => Ok(0x6c),
        (B::DivSigned, T::I32) => Ok(0x6d),
        (B::DivUnsigned, T::I32) => Ok(0x6e),
        (B::RemSigned, T::I32) => Ok(0x6f),
        (B::RemUnsigned, T::I32) => Ok(0x70),
        (B::And, T::I32) => Ok(0x71),
        (B::Or, T::I32) => Ok(0x72),
        (B::Xor, T::I32) => Ok(0x73),
        (B::ShiftLeft, T::I32) => Ok(0x74),
        (B::ShiftRightSigned, T::I32) => Ok(0x75),
        (B::ShiftRightUnsigned, T::I32) => Ok(0x76),
        (B::Add, T::I64) => Ok(0x7c),
        (B::Sub, T::I64) => Ok(0x7d),
        (B::Mul, T::I64) => Ok(0x7e),
        (B::DivSigned, T::I64) => Ok(0x7f),
        (B::DivUnsigned, T::I64) => Ok(0x80),
        (B::RemSigned, T::I64) => Ok(0x81),
        (B::RemUnsigned, T::I64) => Ok(0x82),
        (B::And, T::I64) => Ok(0x83),
        (B::Or, T::I64) => Ok(0x84),
        (B::Xor, T::I64) => Ok(0x85),
        (B::ShiftLeft, T::I64) => Ok(0x86),
        (B::ShiftRightSigned, T::I64) => Ok(0x87),
        (B::ShiftRightUnsigned, T::I64) => Ok(0x88),
        (B::Add, T::F32) => Ok(0x92),
        (B::Sub, T::F32) => Ok(0x93),
        (B::Mul, T::F32) => Ok(0x94),
        (B::DivSigned, T::F32) => Ok(0x95),
        (B::Add, T::F64) => Ok(0xa0),
        (B::Sub, T::F64) => Ok(0xa1),
        (B::Mul, T::F64) => Ok(0xa2),
        (B::DivSigned, T::F64) => Ok(0xa3),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

pub(super) fn wasm_compare(
    operator: CompareOperator,
    ty: ValueType,
) -> Result<u8> {
    use CompareOperator as C;
    use ValueType as T;
    let ty = wasm_storage_type!(ty);
    match (operator, ty) {
        (C::Equal, T::I32) => Ok(0x46),
        (C::NotEqual, T::I32) => Ok(0x47),
        (C::LessSigned, T::I32) => Ok(0x48),
        (C::LessUnsigned, T::I32) => Ok(0x49),
        (C::GreaterSigned, T::I32) => Ok(0x4a),
        (C::GreaterUnsigned, T::I32) => Ok(0x4b),
        (C::LessOrEqualSigned, T::I32) => Ok(0x4c),
        (C::LessOrEqualUnsigned, T::I32) => Ok(0x4d),
        (C::GreaterOrEqualSigned, T::I32) => Ok(0x4e),
        (C::GreaterOrEqualUnsigned, T::I32) => Ok(0x4f),
        (C::Equal, T::I64) => Ok(0x51),
        (C::NotEqual, T::I64) => Ok(0x52),
        (C::LessSigned, T::I64) => Ok(0x53),
        (C::LessUnsigned, T::I64) => Ok(0x54),
        (C::GreaterSigned, T::I64) => Ok(0x55),
        (C::GreaterUnsigned, T::I64) => Ok(0x56),
        (C::LessOrEqualSigned, T::I64) => Ok(0x57),
        (C::LessOrEqualUnsigned, T::I64) => Ok(0x58),
        (C::GreaterOrEqualSigned, T::I64) => Ok(0x59),
        (C::GreaterOrEqualUnsigned, T::I64) => Ok(0x5a),
        (C::Equal, T::F32) => Ok(0x5b),
        (C::NotEqual, T::F32) => Ok(0x5c),
        (C::LessSigned | C::LessUnsigned, T::F32) => Ok(0x5d),
        (C::GreaterSigned | C::GreaterUnsigned, T::F32) => Ok(0x5e),
        (C::LessOrEqualSigned | C::LessOrEqualUnsigned, T::F32) => Ok(0x5f),
        (C::GreaterOrEqualSigned | C::GreaterOrEqualUnsigned, T::F32) => {
            Ok(0x60)
        }
        (C::Equal, T::F64) => Ok(0x61),
        (C::NotEqual, T::F64) => Ok(0x62),
        (C::LessSigned | C::LessUnsigned, T::F64) => Ok(0x63),
        (C::GreaterSigned | C::GreaterUnsigned, T::F64) => Ok(0x64),
        (C::LessOrEqualSigned | C::LessOrEqualUnsigned, T::F64) => Ok(0x65),
        (C::GreaterOrEqualSigned | C::GreaterOrEqualUnsigned, T::F64) => {
            Ok(0x66)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

macro_rules! wasm_memory_opcodes {
    ($(($ty:ident, $width:ident) => ($load:literal, $store:literal)),+ $(,)?) => {
        pub(super) fn wasm_load(ty: ValueType, width: MemoryWidth) -> Result<u8> {
            use MemoryWidth as W;
            use ValueType as T;
            let ty = wasm_storage_type!(ty);
            match (ty, width) {
                $((T::$ty, W::$width) => Ok($load),)+
                _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
            }
        }

        pub(super) fn wasm_store(ty: ValueType, width: MemoryWidth) -> Result<u8> {
            use MemoryWidth as W;
            use ValueType as T;
            let ty = wasm_storage_type!(ty);
            match (ty, width) {
                $((T::$ty, W::$width) => Ok($store),)+
                _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
            }
        }
    };
}

wasm_memory_opcodes! {
    (I32, U8) => (0x2d, 0x3a),
    (I32, U16) => (0x2f, 0x3b),
    (I32, U32) => (0x28, 0x36),
    (I64, U8) => (0x31, 0x3c),
    (I64, U16) => (0x33, 0x3d),
    (I64, U32) => (0x35, 0x3e),
    (I64, U64) => (0x29, 0x37),
    (F32, U32) => (0x2a, 0x38),
    (F64, U64) => (0x2b, 0x39),
}

pub(super) fn wasm_type(ty: ValueType) -> u8 {
    match ty {
        ValueType::I32 | ValueType::U32 => 0x7f,
        ValueType::I64 | ValueType::U64 => 0x7e,
        ValueType::F32 => 0x7d,
        ValueType::F64 => 0x7c,
    }
}

pub(super) fn push_len(value: usize, output: &mut Vec<u8>) -> Result<()> {
    push_u32_leb(
        u32::try_from(value)
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
        output,
    );
    Ok(())
}
