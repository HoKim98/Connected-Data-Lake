use cranelift_codegen::{
    cursor::FuncCursor,
    ir::{
        InstBuilder, StackSlot, Value,
        condcodes::{FloatCC, IntCC},
        immediates::{Ieee32, Ieee64},
        types,
    },
};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BinaryOperator, CompareOperator, Function, Immediate, Operand,
        ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

pub(super) fn load(
    function: &Function,
    register: u16,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Value {
    cursor.ins().stack_load(
        clif_type(function.registers[register.to_usize()]),
        slots[register.to_usize()],
        0,
    )
}

pub(super) fn store(
    register: u16,
    value: Value,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) {
    cursor.ins().stack_store(value, slots[register.to_usize()], 0);
}

pub(super) fn operand(
    function: &Function,
    operand: Operand,
    slots: &[StackSlot],
    cursor: &mut FuncCursor<'_>,
) -> Value {
    match operand {
        Operand::Register(register) => load(function, register, slots, cursor),
        Operand::Immediate(value) => immediate(value, cursor),
    }
}

pub(super) fn immediate(
    value: Immediate,
    cursor: &mut FuncCursor<'_>,
) -> Value {
    match value {
        Immediate::I32(value) => {
            cursor.ins().iconst(types::I32, i64::from(value))
        }
        Immediate::I64(value) => cursor.ins().iconst(types::I64, value),
        Immediate::U32(value) => {
            cursor.ins().iconst(types::I32, i64::from(value))
        }
        Immediate::U64(value) => cursor.ins().iconst(types::I64, value.to_i64()),
        Immediate::F32(value) => {
            cursor.ins().f32const(Ieee32::with_bits(value))
        }
        Immediate::F64(value) => {
            cursor.ins().f64const(Ieee64::with_bits(value))
        }
    }
}

macro_rules! clif_scalar_types {
    (
        integers { $($integer:ident => $integer_ty:ident),+ $(,)? }
        floats {
            $($float:ident => $float_ty:ident, $immediate:ident, $constant:ident),+
            $(,)?
        }
    ) => {
        pub(super) fn zero(
            ty: ValueType,
            cursor: &mut FuncCursor<'_>,
        ) -> Value {
            match ty {
                $(ValueType::$integer => {
                    cursor.ins().iconst(types::$integer_ty, 0)
                }),+,
                $(ValueType::$float => {
                    cursor.ins().$constant($immediate::with_bits(0))
                }),+
            }
        }

        pub(super) fn clif_type(
            ty: ValueType,
        ) -> ::cranelift_codegen::ir::Type {
            match ty {
                $(ValueType::$integer => types::$integer_ty),+,
                $(ValueType::$float => types::$float_ty),+
            }
        }
    };
}

clif_scalar_types! {
    integers {
        I32 => I32,
        I64 => I64,
        U32 => I32,
        U64 => I64,
    }
    floats {
        F32 => F32, Ieee32, f32const,
        F64 => F64, Ieee64, f64const,
    }
}

pub(super) fn binary(
    operator: BinaryOperator,
    ty: ValueType,
    lhs: Value,
    rhs: Value,
    cursor: &mut FuncCursor<'_>,
) -> Result<Value> {
    use BinaryOperator as B;
    if ty.is_float() {
        return Ok(match operator {
            B::Add => cursor.ins().fadd(lhs, rhs),
            B::Sub => cursor.ins().fsub(lhs, rhs),
            B::Mul => cursor.ins().fmul(lhs, rhs),
            B::DivSigned => cursor.ins().fdiv(lhs, rhs),
            _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
        });
    }
    Ok(match operator {
        B::Add => cursor.ins().iadd(lhs, rhs),
        B::Sub => cursor.ins().isub(lhs, rhs),
        B::Mul => cursor.ins().imul(lhs, rhs),
        B::DivSigned => cursor.ins().sdiv(lhs, rhs),
        B::DivUnsigned => cursor.ins().udiv(lhs, rhs),
        B::RemSigned => cursor.ins().srem(lhs, rhs),
        B::RemUnsigned => cursor.ins().urem(lhs, rhs),
        B::And => cursor.ins().band(lhs, rhs),
        B::Or => cursor.ins().bor(lhs, rhs),
        B::Xor => cursor.ins().bxor(lhs, rhs),
        B::ShiftLeft => cursor.ins().ishl(lhs, rhs),
        B::ShiftRightSigned => cursor.ins().sshr(lhs, rhs),
        B::ShiftRightUnsigned => cursor.ins().ushr(lhs, rhs),
    })
}

macro_rules! comparison_conditions {
    ($($operator:ident => $integer:ident, $float:ident),+ $(,)?) => {
        pub(super) fn int_condition(operator: CompareOperator) -> IntCC {
            match operator {
                $(CompareOperator::$operator => IntCC::$integer),+
            }
        }

        pub(super) fn float_condition(operator: CompareOperator) -> FloatCC {
            match operator {
                $(CompareOperator::$operator => FloatCC::$float),+
            }
        }
    };
}

comparison_conditions! {
    Equal => Equal, Equal,
    NotEqual => NotEqual, NotEqual,
    LessSigned => SignedLessThan, LessThan,
    LessUnsigned => UnsignedLessThan, LessThan,
    LessOrEqualSigned => SignedLessThanOrEqual, LessThanOrEqual,
    LessOrEqualUnsigned => UnsignedLessThanOrEqual, LessThanOrEqual,
    GreaterSigned => SignedGreaterThan, GreaterThan,
    GreaterUnsigned => UnsignedGreaterThan, GreaterThan,
    GreaterOrEqualSigned => SignedGreaterThanOrEqual, GreaterThanOrEqual,
    GreaterOrEqualUnsigned => UnsignedGreaterThanOrEqual, GreaterThanOrEqual,
}

pub(super) const fn register_stack_alignment(ty: ValueType) -> u8 {
    // Cranelift integers are signless. A harmless over-alignment is retained
    // in the verified DFG so canonical portable-AOT reconstruction can recover
    // the exact PolyASM scalar type without consulting the source graph.
    match ty {
        ValueType::I32 | ValueType::F32 => 2,
        ValueType::U32 | ValueType::I64 | ValueType::F64 => 3,
        ValueType::U64 => 4,
    }
}
