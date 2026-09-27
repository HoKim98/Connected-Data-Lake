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
use ::polyasm_format::register::Register;
use polyasm_format::executable::{
    AbiParam, Purpose as AbiPurpose, ScalarType as AbiType,
};

use crate::portable::{
    decode::Function,
    error::{AtSite, Error, ErrorKind, Result},
    site::Site,
};

/// One call being entered: the body, and the step it is entered at.
///
/// The two stood as a `function: &Function` at one end of a parameter list and
/// an `entry: u32` at the other, with three register banks between them, and
/// every refusal in this module rebuilt the same [`Site`] out of them by hand.
/// Bound into one value the pair travels together, the site is formed once,
/// and a caller cannot hand over an entry belonging to some other body.
#[derive(Copy, Clone, Debug)]
pub struct Entered<'a> {
    /// The body being entered.
    pub function: &'a Function,

    /// The step the body is entered at.
    pub entry: u32,
}

impl Entered<'_> {
    /// The place a refusal about this call belongs to.
    #[inline]
    const fn site(&self) -> Site {
        Site {
            function: self.function.record,
            pc: self.entry,
        }
    }
}

/// One argument or result, and the declared width it is read at.
///
/// The width and the value stood as two parameters. They differ in type
/// today, which is the only thing that caught a call written the other way
/// round, and a width that ever became a number would leave nothing to catch
/// it.
#[derive(Copy, Clone, Debug)]
pub struct Argument {
    /// The declared type the value is narrowed to.
    pub ty: AbiType,

    /// The value as the register file carries it.
    pub value: u64,
}

/// The register banks one entered call reads its result out of.
#[derive(Copy, Clone, Debug)]
pub struct RegisterFile<'a, const INTEGER: usize, const FLOAT: usize> {
    /// The integer bank.
    pub registers: &'a [u64; INTEGER],

    /// The floating-point bank.
    pub floating: &'a [u64; FLOAT],
}

/// One call's arguments, and the banks they are placed into.
///
/// Five parameters stood here, and two of them were the banks: both are
/// `&mut [u64; _]` and only the const parameter tells them apart, so a call
/// handing the floating bank where the integer bank belongs placed every
/// integer argument in the wrong file whenever the two widths matched.
pub struct Arguments<'a, const INTEGER: usize, const FLOAT: usize> {
    /// The call being entered.
    pub entered: Entered<'a>,

    /// The arguments, in declaration order.
    pub args: &'a [u64],

    /// The integer bank the integer arguments are placed into.
    pub registers: &'a mut [u64; INTEGER],

    /// The floating-point bank the float arguments are placed into.
    pub floating: &'a mut [u64; FLOAT],
}

/// Where one entered call leaves its result.
#[derive(Copy, Clone, Debug)]
pub enum ResultRegister {
    None,
    Float(AbiType),
    Integer(AbiType),
}

impl ResultRegister {
    /// Classifies where one function's declared result is read back from.
    pub fn of(entered: Entered<'_>) -> Result<Self> {
        let site = entered.site();
        match entered.function.returns.as_slice() {
            [] => Ok(Self::None),
            [result] if normal_scalar(*result) => match result.ty {
                AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                    Ok(Self::Integer(result.ty))
                }
                AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                    Ok(Self::Float(result.ty))
                }
                AbiType::I128 | AbiType::F128 => Err(Error::at_site(AtSite {
                    kind: ErrorKind::InvalidArgument,
                    site,
                })),
            },
            [_] => Err(Error::at_site(AtSite {
                kind: ErrorKind::InvalidArgument,
                site,
            })),
            [_, _, ..] => Err(Error::at_site(AtSite {
                kind: ErrorKind::InvalidArgument,
                site,
            })),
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
        file: RegisterFile<'_, INTEGER, FLOAT>,
    ) -> Result<u64> {
        let (ty, bank) = match self {
            Self::None => return Ok(0),
            Self::Float(ty) => (ty, file.floating.first()),
            Self::Integer(ty) => (ty, file.registers.first()),
        };
        bank.copied()
            .and_then(|value| canonical_argument(Argument { ty, value }))
            .ok_or_else(|| Error::in_module(ErrorKind::InvalidArgument))
    }
}

pub fn initialize_arguments<const INTEGER: usize, const FLOAT: usize>(
    arguments: Arguments<'_, INTEGER, FLOAT>,
) -> Result<()> {
    initialize_arguments_kind(arguments, false)
}

/// Offline constructor entry admits one leading hidden structure-return
/// pointer. Ordinary work entries retain their normal-scalar ABI.
pub fn initialize_capture_arguments<const INTEGER: usize, const FLOAT: usize>(
    arguments: Arguments<'_, INTEGER, FLOAT>,
) -> Result<()> {
    initialize_arguments_kind(arguments, true)
}

fn initialize_arguments_kind<const INTEGER: usize, const FLOAT: usize>(
    arguments: Arguments<'_, INTEGER, FLOAT>,
    capture_sret: bool,
) -> Result<()> {
    let Arguments {
        entered,
        args,
        registers,
        floating,
    } = arguments;
    let site = entered.site();
    let invalid = Error::at_site(AtSite {
        kind: ErrorKind::InvalidArgument,
        site,
    });
    if args.len() != entered.function.params.len() {
        return Err(invalid);
    }
    let mut next_float = 0;
    let mut next_integer = 0;
    for (position, (&value, &param)) in args.iter()
        .zip(&entered.function.params).enumerate() {
        let hidden_result = capture_sret && position == 0
            && param.purpose == AbiPurpose::StructReturn
            && matches!(param.ty, AbiType::I32 | AbiType::I64);
        if !normal_scalar(param) && !hidden_result {
            return Err(invalid);
        }
        match param.ty {
            AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                if next_integer == INTEGER_ARGUMENT_REGISTERS {
                    return Err(invalid);
                }
                let slot = registers.get_mut(next_integer).ok_or(invalid)?;
                *slot = canonical_argument(Argument {
                    ty: param.ty,
                    value,
                })
                .ok_or(invalid)?;
                next_integer = next_integer.saturating_add(1);
            }
            AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                if next_float == FLOAT_ARGUMENT_REGISTERS {
                    return Err(invalid);
                }
                let slot = floating.get_mut(next_float).ok_or(invalid)?;
                *slot = canonical_argument(Argument {
                    ty: param.ty,
                    value,
                })
                .ok_or(invalid)?;
                next_float = next_float.saturating_add(1);
            }
            AbiType::I128 | AbiType::F128 => {
                return Err(invalid);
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
pub fn canonical_argument(argument: Argument) -> Option<u64> {
    argument.ty.narrowed(argument.value)
}

#[inline]
pub fn normal_scalar(param: AbiParam) -> bool {
    param.purpose == AbiPurpose::Normal && param.struct_size.is_none()
}

/// Answers the integer register one scalar argument position arrives in.
///
/// [`initialize_arguments`] fills the integer file from its first register
/// upwards, one register to a scalar argument, so an argument's position *is*
/// the register it lands in. This reads that rule rather than restating a
/// numbering of its own: a caller that wants to name where an argument sits
/// asks here, and the two cannot part.
///
/// The answer is a [`Register`] and not a wire byte. A `u8` here named two
/// hundred and fifty-six values where the format declares thirty-two, so a
/// position past the end of the argument registers and a register the format
/// names were the same type and only this function's own test told them
/// apart.
///
/// `None` where the position reaches past [`INTEGER_ARGUMENT_REGISTERS`],
/// which is an argument the register file does not carry at all and never a
/// register number wrapped back into range.
#[inline]
pub fn integer_argument_register(position: usize) -> Option<Register> {
    if position >= INTEGER_ARGUMENT_REGISTERS {
        return None;
    }
    u8::try_from(position).ok().and_then(Register::named)
}
