//! Calling boundaries preserved by the portable executable.
//!
//! The scalar domain is an optional specialization of that executable. A
//! Rust aggregate returned through caller-owned memory has no scalar result;
//! its leading argument still describes a real address that an executor must
//! supply. An empty domain record does not turn that function into `fn()`.

use crate::{
    ValueType,
    error::{Error, ErrorKind},
    executable::{Extension, Function, Purpose, ScalarType},
    result::Result,
};

/// Caller-owned storage receiving an aggregate result.
///
/// This describes the calling convention, not the aggregate's layout or a
/// memory-safety proof. The executable has no aggregate-size field for this
/// argument. A caller must obtain the layout from its typed call contract and
/// provide suitably aligned, writable storage before invoking the function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AggregateReturn {
    /// The leading argument carrying the destination address.
    pub parameter_index: usize,

    /// The exact unsigned address type, with no narrowing or sign extension.
    pub pointer_type: ValueType,
}

/// Reads an aggregate-return convention, and stops on an ambiguous boundary.
///
/// One leading `StructReturn` pointer and no register returns describe this
/// convention. Remaining arguments must be normal scalar values. Other
/// special-purpose arguments cannot be silently interpreted as scalars.
///
/// `None` means the signature contains no aggregate-return marker; it does
/// not certify any other calling convention.
pub fn aggregate_return(
    function: &Function,
) -> Result<Option<AggregateReturn>> {
    let has_aggregate = function
        .params()
        .iter()
        .chain(function.returns())
        .any(|parameter| parameter.purpose == Purpose::StructReturn);
    if !has_aggregate {
        return Ok(None);
    }
    let invalid = || Error::module(ErrorKind::InvalidType);
    let (destination, parameters) =
        function.params().split_first().ok_or_else(invalid)?;
    if destination.purpose != Purpose::StructReturn
        || destination.extension != Extension::None
        || destination.struct_size.is_some()
        || !function.returns().is_empty()
        || parameters.iter().any(|parameter| {
            parameter.purpose != Purpose::Normal
                || parameter.struct_size.is_some()
                || !matches!(
                    (parameter.ty, parameter.extension),
                    (
                        ScalarType::I8 | ScalarType::I16,
                        Extension::None
                            | Extension::Signed
                            | Extension::Unsigned,
                    ) | (
                        ScalarType::I32
                            | ScalarType::I64
                            | ScalarType::I128
                            | ScalarType::F32
                            | ScalarType::F64,
                        Extension::None,
                    )
                )
        })
    {
        return Err(invalid());
    }
    let pointer_type = match destination.ty {
        ScalarType::I32 => ValueType::U32,
        ScalarType::I64 => ValueType::U64,
        _ => return Err(invalid()),
    };
    Ok(Some(AggregateReturn {
        parameter_index: 0,
        pointer_type,
    }))
}
