use crate::portable::decode::Function;
use crate::portable::machine::{
    AbiParam, AbiPurpose, AbiType, ErrorKind, Result, state::failure,
};

pub(super) const FLOAT_ARGUMENT_REGISTERS: usize = 16;
pub(super) const INTEGER_ARGUMENT_REGISTERS: usize = 15;

pub(super) fn initialize_arguments(
    function: &Function,
    args: &[u64],
    registers: &mut [u64; 32],
    floating: &mut [u64; 32],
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
pub(super) fn canonical_argument(ty: AbiType, argument: u64) -> u64 {
    match ty {
        AbiType::I8 => argument as u8 as u64,
        AbiType::I16 | AbiType::F16 => argument as u16 as u64,
        AbiType::I32 | AbiType::F32 => argument as u32 as u64,
        AbiType::I64 | AbiType::F64 => argument,
        AbiType::I128 | AbiType::F128 => unreachable!(),
    }
}

#[inline]
pub(super) fn normal_scalar(param: AbiParam) -> bool {
    param.purpose() == AbiPurpose::Normal && param.struct_size() == 0
}
