//! The PolyASM machine's argument, result and stack-frame contract.
//!
//! Both lanes enter a guest through this one module. A lane that reimplemented
//! argument placement would give the same guest different inputs than the other
//! lane for the same call (a float argument landing in an integer register
//! produces a confident wrong answer, and never a refusal), so the
//! classification, the canonicalization and the register ceilings live here and
//! are shared rather than restated.

pub use ::polyasm_format::executable::{
    FLOAT_ARGUMENT_REGISTERS, FLOATING_REGISTERS, INTEGER_ARGUMENT_REGISTERS,
    INTEGER_REGISTERS, REGISTER_SET_WIDTH, STACK_POINTER,
    VECTOR_ARGUMENT_REGISTERS,
};
use polyasm_format::executable::{
    AbiParam, Purpose as AbiPurpose, ScalarType as AbiType,
};

use crate::{
    consts::{BYTE_MASK, HALF_WORD_MASK, WORD_MASK},
    portable::{
        decode::Function,
        error::{Error, ErrorKind, Result},
        site::Site,
    },
};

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
                    Site {
                        function: function.record,
                        pc: entry,
                    },
                )),
            },
            [_] => Err(failure(
                ErrorKind::InvalidArgument,
                Site {
                        function: function.record,
                        pc: entry,
                    },
            )),
            [_, _, ..] => Err(failure(
                ErrorKind::InvalidArgument,
                Site {
                        function: function.record,
                        pc: entry,
                    },
            )),
        }
    }

    /// Reads this result out of the register file the call left behind.
    ///
    /// A `Result` even though [`ResultRegister::of`] refuses every
    /// width that has no register to be read from: the bank arrives as a
    /// const-generic array whose length this function does not fix, so a
    /// caller with no result register at all is a case the signature has to
    /// answer rather than one a comment can rule out.
    pub fn read<const INTEGER: usize, const FLOAT: usize>(
        self,
        registers: &[u64; INTEGER],
        floating: &[u64; FLOAT],
    ) -> Result<u64> {
        let (ty, bank) = match self {
            Self::None => return Ok(0),
            Self::Float(ty) => (ty, floating.first()),
            Self::Integer(ty) => (ty, registers.first()),
        };
        bank.copied()
            .and_then(|value| canonical_argument(ty, value))
            .ok_or_else(|| Error::in_module(ErrorKind::InvalidArgument))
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
            Site {
                        function: function.record,
                        pc: entry,
                    },
        ));
    }
    let mut next_float = 0;
    let mut next_integer = 0;
    for (&argument, &param) in args.iter().zip(&function.params) {
        if !normal_scalar(param) {
            return Err(failure(
                ErrorKind::InvalidArgument,
                Site {
                        function: function.record,
                        pc: entry,
                    },
            ));
        }
        match param.ty() {
            AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                if next_integer == INTEGER_ARGUMENT_REGISTERS {
                    return Err(failure(
                        ErrorKind::InvalidArgument,
                        Site {
                        function: function.record,
                        pc: entry,
                    },
                    ));
                }
                let slot =
                    registers.get_mut(next_integer).ok_or_else(|| {
                        failure(
                            ErrorKind::InvalidArgument,
                            Site {
                        function: function.record,
                        pc: entry,
                    },
                        )
                    })?;
                *slot = canonical_argument(param.ty(), argument).ok_or_else(
                    || {
                        failure(
                            ErrorKind::InvalidArgument,
                            Site {
                        function: function.record,
                        pc: entry,
                    },
                        )
                    },
                )?;
                next_integer = next_integer.saturating_add(1);
            }
            AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                if next_float == FLOAT_ARGUMENT_REGISTERS {
                    return Err(failure(
                        ErrorKind::InvalidArgument,
                        Site {
                        function: function.record,
                        pc: entry,
                    },
                    ));
                }
                let slot = floating.get_mut(next_float).ok_or_else(|| {
                    failure(
                        ErrorKind::InvalidArgument,
                        Site {
                        function: function.record,
                        pc: entry,
                    },
                    )
                })?;
                *slot = canonical_argument(param.ty(), argument).ok_or_else(
                    || {
                        failure(
                            ErrorKind::InvalidArgument,
                            Site {
                        function: function.record,
                        pc: entry,
                    },
                        )
                    },
                )?;
                next_float = next_float.saturating_add(1);
            }
            AbiType::I128 | AbiType::F128 => {
                return Err(failure(
                    ErrorKind::InvalidArgument,
                    Site {
                        function: function.record,
                        pc: entry,
                    },
                ));
            }
        }
    }
    Ok(())
}

/// Narrows one argument or result to the width its declared type names.
///
/// Answers nothing for the 128-bit widths, which name no single register and so
/// have no canonical form here. That is absence, because
/// every caller refuses those widths for a reason of its own (an
/// unsupported signature, an invalid module), and each is better placed than
/// this function to say which.
#[inline]
pub fn canonical_argument(ty: AbiType, argument: u64) -> Option<u64> {
    match ty {
        AbiType::I8 => Some(argument & BYTE_MASK),
        AbiType::I16 | AbiType::F16 => Some(argument & HALF_WORD_MASK),
        AbiType::I32 | AbiType::F32 => Some(argument & WORD_MASK),
        AbiType::I64 | AbiType::F64 => Some(argument),
        AbiType::I128 | AbiType::F128 => None,
    }
}

#[inline]
pub fn normal_scalar(param: AbiParam) -> bool {
    param.purpose() == AbiPurpose::Normal && param.struct_size().is_none()
}

/// Answers the integer register one scalar argument position arrives in.
///
/// [`initialize_arguments`] fills the integer file from its first register
/// upwards, one register to a scalar argument, so an argument's position *is*
/// the register it lands in. This reads that rule rather than restating a
/// numbering of its own: a caller that wants to name where an argument sits
/// asks here, and the two cannot part.
///
/// `None` where the position reaches past [`INTEGER_ARGUMENT_REGISTERS`],
/// which is an argument the register file does not carry at all and never a
/// register number wrapped back into range.
#[inline]
pub fn integer_argument_register(position: usize) -> Option<u8> {
    if position >= INTEGER_ARGUMENT_REGISTERS {
        return None;
    }
    u8::try_from(position).ok()
}

/// One ABI refusal at the parameter slot the walk had reached.
#[inline]
pub fn failure(kind: ErrorKind, site: Site) -> Error {
    Error::at_site(kind, site)
}
