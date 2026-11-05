//! The PolyASM machine's argument, result and stack-frame convention.
//!
//! Both lanes enter a guest through this one module, so one call hands the
//! guest the same inputs on either lane. Argument placement decides a result
//! silently (a float argument landing in an integer register produces a
//! confident wrong answer and runs on), so the classification, the
//! canonicalization and the register ceilings live here once and both lanes
//! share them.

use ::polyasm_format::executable::{
    AbiParam, Purpose as AbiPurpose, ScalarType as AbiType,
};
pub use ::polyasm_format::executable::{
    FLOAT_ARGUMENT_REGISTERS, FLOATING_REGISTERS, INTEGER_ARGUMENT_REGISTERS,
    INTEGER_REGISTERS, REGISTER_SET_WIDTH, STACK_POINTER,
    VECTOR_ARGUMENT_REGISTERS,
};

use crate::portable::{
    decode::Function,
    error::{AtSite, Error, ErrorKind, Result},
    site::Site,
};

/// One call being entered: the body, and the step it is entered at.
///
/// Bound into one value, the body and its entry step travel together, every
/// stop in this module forms its [`Site`] from them in one place, and an entry
/// always arrives beside the body it belongs to.
#[derive(Copy, Clone, Debug)]
pub struct Entered<'a> {
    /// The step the body is entered at.
    pub entry: u32,

    /// The body being entered.
    pub function: &'a Function,
}

impl Entered<'_> {
    /// The stop this call raises for an argument or result outside the ABI.
    #[inline]
    const fn invalid(&self) -> Error {
        Error::at_site(AtSite {
            kind: ErrorKind::InvalidArgument,
            site: Site {
                function: self.function.record,
                pc: self.entry,
            },
        })
    }
}

/// One argument or result, and the declared width it is read at.
///
/// The width and the value travel as named fields, so every call names each
/// at its place whatever types the two carry.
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
    /// The floating-point bank.
    pub floating: &'a [u64; FLOAT],

    /// The integer bank.
    pub registers: &'a [u64; INTEGER],
}

/// One call's arguments, and the banks they are placed into.
///
/// Both banks are `&mut [u64; _]` and only the const parameter tells them
/// apart, so they travel as named fields: whenever the two widths match, the
/// field name alone keeps every integer argument in the integer file.
pub struct Arguments<'a, const INTEGER: usize, const FLOAT: usize> {
    /// The arguments, in declaration order.
    pub args: &'a [u64],

    /// The call being entered.
    pub entered: Entered<'a>,

    /// The floating-point bank the float arguments are placed into.
    pub floating: &'a mut [u64; FLOAT],

    /// The integer bank the integer arguments are placed into.
    pub registers: &'a mut [u64; INTEGER],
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
        match entered.function.returns.as_slice() {
            [] => Ok(Self::None),
            [result] if normal_scalar(*result) => match result.ty {
                AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => {
                    Ok(Self::Integer(result.ty))
                }
                AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                    Ok(Self::Float(result.ty))
                }
                AbiType::I128 | AbiType::F128 => Err(entered.invalid()),
            },
            _ => Err(entered.invalid()),
        }
    }

    /// Reads this result out of the register file the call left behind.
    ///
    /// [`ResultRegister::of`] stops every width that has no register to be
    /// read from. The bank arrives as a const-generic array of any length, an
    /// empty one included, and the signature answers that case with a
    /// `Result`.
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
pub fn initialize_capture_arguments<
    const INTEGER: usize,
    const FLOAT: usize,
>(
    arguments: Arguments<'_, INTEGER, FLOAT>,
) -> Result<()> {
    initialize_arguments_kind(arguments, true)
}

fn initialize_arguments_kind<const INTEGER: usize, const FLOAT: usize>(
    arguments: Arguments<'_, INTEGER, FLOAT>,
    capture_sret: bool,
) -> Result<()> {
    let Arguments {
        args,
        entered,
        floating,
        registers,
    } = arguments;
    let invalid = entered.invalid();
    if args.len() != entered.function.params.len() {
        return Err(invalid);
    }
    let mut next_float = 0;
    let mut next_integer = 0;
    for (position, (&value, &param)) in
        args.iter().zip(&entered.function.params).enumerate()
    {
        let hidden_result = capture_sret
            && position == 0
            && param.purpose == AbiPurpose::StructReturn
            && matches!(param.ty, AbiType::I32 | AbiType::I64);
        if !normal_scalar(param) && !hidden_result {
            return Err(invalid);
        }
        let (bank, next, ceiling) = match param.ty {
            AbiType::I8 | AbiType::I16 | AbiType::I32 | AbiType::I64 => (
                &mut registers[..],
                &mut next_integer,
                INTEGER_ARGUMENT_REGISTERS,
            ),
            AbiType::F16 | AbiType::F32 | AbiType::F64 => {
                (&mut floating[..], &mut next_float, FLOAT_ARGUMENT_REGISTERS)
            }
            AbiType::I128 | AbiType::F128 => return Err(invalid),
        };
        if *next == ceiling {
            return Err(invalid);
        }
        let slot = bank.get_mut(*next).ok_or(invalid)?;
        *slot = canonical_argument(Argument {
            ty: param.ty,
            value,
        })
        .ok_or(invalid)?;
        *next = next.saturating_add(1);
    }
    Ok(())
}

/// Narrows one argument or result to the width its declared type names.
///
/// Answers nothing for the 128-bit widths, which name no single register and so
/// have no canonical form here. That is absence, because
/// every caller stops those widths for a reason of its own (an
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
