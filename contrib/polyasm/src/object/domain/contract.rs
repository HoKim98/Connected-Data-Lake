//! Scalar semantic-graph ABI contracts shared by collection and linkage.

use alloc::vec::Vec;
use polyasm_format::executable::{AbiParam, Extension, Purpose, ScalarType};

use super::{ClosureEnvironment, ValueType};
use crate::object::callable::{CallableKind, FunctionContract};

/// Classifies the interchange representation requested by an exact scalar
/// contract. This is not an attestation: `FunctionEmitter` applies it only
/// after proving the MIR callable is a unit-upvar closure with no explicit
/// arguments.
pub fn closure_environment(contract: &FunctionContract) -> ClosureEnvironment {
    if contract.callable_kind != CallableKind::Closure {
        return ClosureEnvironment::None;
    }
    match domain_signature(contract).map(|(params, _)| params) {
        Some(params) if params.is_empty() => ClosureEnvironment::Elided,
        Some(params) if matches!(params.as_slice(), [ValueType::U32 | ValueType::U64]) => {
            ClosureEnvironment::Retained
        }
        _ => ClosureEnvironment::None,
    }
}

/// Returns the target-width scalar reserved for a retained unit environment.
pub fn closure_environment_parameter(contract: &FunctionContract) -> Option<ValueType> {
    if contract.callable_kind != CallableKind::Closure {
        return None;
    }
    let (params, _) = domain_signature(contract)?;
    match params.as_slice() {
        [parameter @ (ValueType::U32 | ValueType::U64)] => Some(*parameter),
        _ => None,
    }
}

/// Reads the widest scalar signature this contract alone can name. An interchange
/// parameter spells a machine class and only the extension a narrow value
/// needs, so a full-width integer carries no sign at all and this reading
/// picks the unsigned one. It is the last resort for a contract that has no
/// MIR in this compilation: wherever a body exists, its own signature decides
/// and this contract only admits it.
pub fn domain_signature(
    contract: &FunctionContract,
) -> Option<(Vec<ValueType>, Option<ValueType>)> {
    let params =
        contract.params.iter().copied().map(domain_abi_type).collect::<Option<Vec<_>>>()?;
    let result = match contract.returns.as_slice() {
        [] => None,
        [result] => Some(domain_abi_type(*result)?),
        _ => return None,
    };
    Some((params, result))
}

/// Reports whether one exact scalar signature is a domain reading of this
/// contract. Both readings of an unextended integer are admitted, because the
/// contract holds no sign to disagree with; every other position must match
/// exactly.
pub fn domain_signature_admits(
    contract: &FunctionContract,
    params: &[ValueType],
    result: Option<ValueType>,
) -> bool {
    let returns = match (contract.returns.as_slice(), result) {
        ([], None) => true,
        ([returned], Some(result)) => domain_abi_admits(*returned, result),
        _ => false,
    };
    returns
        && contract.params.len() == params.len()
        && contract
            .params
            .iter()
            .zip(params)
            .all(|(parameter, ty)| domain_abi_admits(*parameter, *ty))
}

fn domain_abi_type(parameter: AbiParam) -> Option<ValueType> {
    if parameter.purpose != Purpose::Normal || parameter.struct_size.is_some() {
        return None;
    }
    Some(match (parameter.ty, parameter.extension) {
        (ScalarType::F32, Extension::None) => ValueType::F32,
        (ScalarType::F64, Extension::None) => ValueType::F64,
        (ScalarType::I8 | ScalarType::I16 | ScalarType::I32, Extension::Signed) => ValueType::I32,
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::None | Extension::Unsigned,
        ) => ValueType::U32,
        (ScalarType::I64, Extension::Signed) => ValueType::I64,
        (ScalarType::I64, Extension::None | Extension::Unsigned) => ValueType::U64,
        _ => return None,
    })
}

fn domain_abi_admits(parameter: AbiParam, ty: ValueType) -> bool {
    if parameter.purpose != Purpose::Normal || parameter.struct_size.is_some() {
        return false;
    }
    match (parameter.ty, parameter.extension) {
        (ScalarType::F32, Extension::None) => ty == ValueType::F32,
        (ScalarType::F64, Extension::None) => ty == ValueType::F64,
        (ScalarType::I8 | ScalarType::I16 | ScalarType::I32, Extension::Signed) => {
            ty == ValueType::I32
        }
        (ScalarType::I8 | ScalarType::I16 | ScalarType::I32, Extension::Unsigned) => {
            ty == ValueType::U32
        }
        (ScalarType::I8 | ScalarType::I16 | ScalarType::I32, Extension::None) => {
            matches!(ty, ValueType::I32 | ValueType::U32)
        }
        (ScalarType::I64, Extension::Signed) => ty == ValueType::I64,
        (ScalarType::I64, Extension::Unsigned) => ty == ValueType::U64,
        (ScalarType::I64, Extension::None) => matches!(ty, ValueType::I64 | ValueType::U64),
        _ => false,
    }
}
