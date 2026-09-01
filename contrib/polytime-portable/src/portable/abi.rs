//! The PolyASM machine's argument, result and stack-frame contract.
//!
//! Both lanes enter a guest through this one module. A lane that reimplemented
//! argument placement would give the same guest different inputs than the
//! other lane for the same call -- a float argument landing in an integer
//! register produces a confident wrong answer rather than a refusal -- so the
//! classification, the canonicalization and the register ceilings live here
//! and are shared rather than restated.

use crate::{
    error::{Error, ErrorKind, Result},
    portable::decode::Function,
};

use polyasm_format::executable::{
    AbiParam, Purpose as AbiPurpose, ScalarType as AbiType,
};

/// The absent link register, meaning a return leaves the entered call.
pub const LINK_REGISTER_SENTINEL: u32 = u32::MAX;
/// Width of one pushed machine word on the guest stack.
pub const POINTER_BYTES: usize = 8;
/// The integer register holding the guest stack pointer.
pub const STACK_POINTER: usize = 30;
/// How many registers one packed operand field can name in each bank.
pub const REGISTER_SET_WIDTH: usize = u32::BITS as usize;

/// How many integer arguments one call lands in registers.
///
/// Source: `compute_arg_locs` in cranelift-codegen
/// `src/isa/pulley_shared/abi.rs`, which allocates x0 through `x_end = 14`
/// and reserves x15 as the caller-saved register `ReturnCallIndirect` jumps
/// through. The rule reads nothing about the host, so it is the same on every
/// machine and inside every virtual machine.
pub const INTEGER_ARGUMENT_REGISTERS: usize = 15;
/// How many float arguments one call lands in registers.
///
/// Source: the same function, `f_end = 15`.
pub const FLOAT_ARGUMENT_REGISTERS: usize = 16;
/// How many vector arguments one call lands in registers.
///
/// Source: the same function, `v_end = 15`.
pub const VECTOR_ARGUMENT_REGISTERS: usize = 16;

/// Where one entered call leaves its result.
#[derive(Copy, Clone, Debug)]
pub enum ResultRegister {
    None,
    Float(AbiType),
    Integer(AbiType),
}

impl ResultRegister {
    /// Classifies where one function's declared result is read back from.
    pub fn of(function: &Function, entry: u32) -> Result<Self> {
        match function.returns.as_slice() {
            [] => Ok(Self::None),
            [result] if normal_scalar(*result) => match result.ty() {
                AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                    Ok(Self::Integer(result.ty()))
                }
                AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                    Ok(Self::Float(result.ty()))
                }
                AbiType::I128 | AbiType::F128 => Err(failure(
                    ErrorKind::InvalidArgument,
                    function.record,
                    entry,
                )),
            },
            _ => {
                Err(failure(ErrorKind::InvalidArgument, function.record, entry))
            }
        }
    }

    /// Reads this result out of the register file the call left behind.
    pub fn read<const INTEGER: usize, const FLOAT: usize>(
        self,
        registers: &[u64; INTEGER],
        floating: &[u64; FLOAT],
    ) -> u64 {
        match self {
            Self::None => 0,
            Self::Float(ty) => canonical_argument(ty, floating[0]),
            Self::Integer(ty) => canonical_argument(ty, registers[0]),
        }
    }
}

pub fn initialize_arguments<const INTEGER: usize, const FLOAT: usize>(
    function: &Function,
    args: &[u64],
    registers: &mut [u64; INTEGER],
    floating: &mut [u64; FLOAT],
    entry: u32,
) -> Result<()> {
    if args.len() != function.params.len() {
        return Err(failure(
            ErrorKind::InvalidArgument,
            function.record,
            entry,
        ));
    }
    let mut next_float = 0;
    let mut next_integer = 0;
    for (&argument, &param) in args.iter().zip(&function.params) {
        if !normal_scalar(param) {
            return Err(failure(
                ErrorKind::InvalidArgument,
                function.record,
                entry,
            ));
        }
        match param.ty() {
            AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                if next_integer == INTEGER_ARGUMENT_REGISTERS {
                    return Err(failure(
                        ErrorKind::InvalidArgument,
                        function.record,
                        entry,
                    ));
                }
                registers[next_integer] =
                    canonical_argument(param.ty(), argument);
                next_integer += 1;
            }
            AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                if next_float == FLOAT_ARGUMENT_REGISTERS {
                    return Err(failure(
                        ErrorKind::InvalidArgument,
                        function.record,
                        entry,
                    ));
                }
                floating[next_float] = canonical_argument(param.ty(), argument);
                next_float += 1;
            }
            AbiType::I128 | AbiType::F128 => {
                return Err(failure(
                    ErrorKind::InvalidArgument,
                    function.record,
                    entry,
                ));
            }
        }
    }
    Ok(())
}

#[inline]
pub fn canonical_argument(ty: AbiType, argument: u64) -> u64 {
    match ty {
        AbiType::I8 => argument as u8 as u64,
        AbiType::I16 | AbiType::F16 => argument as u16 as u64,
        AbiType::I32 | AbiType::F32 => argument as u32 as u64,
        AbiType::I64 | AbiType::F64 => argument,
        AbiType::I128 | AbiType::F128 => unreachable!(),
    }
}

#[inline]
pub fn normal_scalar(param: AbiParam) -> bool {
    param.purpose() == AbiPurpose::Normal && param.struct_size() == 0
}

#[inline]
pub fn failure(kind: ErrorKind, function: u32, pc: u32) -> Error {
    Error::new(kind, function, pc)
}
