//! Scalar semantic-graph ABI signatures shared by collection and linkage.

use alloc::vec::Vec;
use polyasm_format::executable::{AbiParam, Extension, Purpose, ScalarType};

use super::{ClosureEnvironment, ValueType};
use crate::object::callable::{CallableKind, FunctionSignature};

/// Classifies the interchange representation requested by an exact scalar
/// signature. The class is a request rather than an attestation:
/// `FunctionEmitter` applies it only after proving the MIR callable is a
/// unit-upvar closure with zero explicit arguments.
pub fn closure_environment(
    signature: &FunctionSignature,
) -> ClosureEnvironment {
    if signature.callable_kind != CallableKind::Closure {
        return ClosureEnvironment::None;
    }
    match domain_signature(signature).map(|(params, _)| params) {
        Some(params) if params.is_empty() => ClosureEnvironment::Elided,
        Some(params)
            if matches!(
                params.as_slice(),
                [ValueType::U32 | ValueType::U64]
            ) =>
        {
            ClosureEnvironment::Retained
        }
        _ => ClosureEnvironment::None,
    }
}

/// Returns the target-width scalar reserved for a retained unit environment.
pub fn closure_environment_parameter(
    signature: &FunctionSignature,
) -> Option<ValueType> {
    if signature.callable_kind != CallableKind::Closure {
        return None;
    }
    let (params, _) = domain_signature(signature)?;
    match params.as_slice() {
        [parameter @ (ValueType::U32 | ValueType::U64)] => Some(*parameter),
        _ => None,
    }
}

/// Reads the widest scalar signature this ABI signature alone names. An
/// interchange parameter spells a machine class and only the extension a narrow
/// value needs, so a full-width integer carries zero sign and this reading
/// picks the unsigned one. It is the last resort for a signature that has zero
/// MIR in this compilation: wherever a body exists, its own signature decides
/// and this one only admits it.
pub fn domain_signature(
    signature: &FunctionSignature,
) -> Option<(Vec<ValueType>, Option<ValueType>)> {
    let params = signature
        .params
        .iter()
        .copied()
        .map(domain_abi_type)
        .collect::<Option<Vec<_>>>()?;
    let result = match signature.returns.as_slice() {
        [] => None,
        [result] => Some(domain_abi_type(*result)?),
        _ => return None,
    };
    Some((params, result))
}

/// Reports whether one exact scalar signature is a domain reading of this ABI
/// signature. Both readings of an unextended integer are admitted, because the
/// ABI signature holds zero sign to disagree with; every other position matches
/// exactly.
pub fn domain_signature_admits(
    signature: &FunctionSignature,
    params: &[ValueType],
    result: Option<ValueType>,
) -> bool {
    let returns = match (signature.returns.as_slice(), result) {
        ([], None) => true,
        ([returned], Some(result)) => domain_abi_admits(*returned, result),
        _ => false,
    };
    returns
        && signature.params.len() == params.len()
        && signature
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
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::Signed,
        ) => ValueType::I32,
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::None | Extension::Unsigned,
        ) => ValueType::U32,
        (ScalarType::I64, Extension::Signed) => ValueType::I64,
        (ScalarType::I64, Extension::None | Extension::Unsigned) => {
            ValueType::U64
        }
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
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::Signed,
        ) => ty == ValueType::I32,
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::Unsigned,
        ) => ty == ValueType::U32,
        (
            ScalarType::I8 | ScalarType::I16 | ScalarType::I32,
            Extension::None,
        ) => {
            matches!(ty, ValueType::I32 | ValueType::U32)
        }
        (ScalarType::I64, Extension::Signed) => ty == ValueType::I64,
        (ScalarType::I64, Extension::Unsigned) => ty == ValueType::U64,
        (ScalarType::I64, Extension::None) => {
            matches!(ty, ValueType::I64 | ValueType::U64)
        }
        _ => false,
    }
}
