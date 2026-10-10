//! Calling boundaries preserved by the portable executable.
//!
//! The scalar domain is an optional specialization of that executable. A
//! Rust aggregate returned through caller-owned memory has zero scalar results;
//! its leading argument still describes a real address that an executor
//! supplies. An empty domain record keeps that function's real signature.

use crate::{
    ValueType,
    error::{Error, ErrorKind},
    executable::{Extension, Function, Purpose, ScalarType},
    result::Result,
};

/// Caller-owned storage receiving an aggregate result.
///
/// This describes the calling convention alone; the aggregate's layout and its
/// memory safety live with the caller. The executable has zero aggregate-size
/// field for this argument. A caller obtains the layout from its typed call
/// signature and provides suitably aligned, writable storage before invoking
/// the function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AggregateReturn {
    /// The leading argument carrying the destination address.
    pub parameter_index: usize,

    /// The exact unsigned address type, kept at full width and unsigned.
    pub pointer_type: ValueType,
}

/// Reads an aggregate-return convention, and stops on an ambiguous boundary.
///
/// One leading `StructReturn` pointer and zero register returns describe this
/// convention. Remaining arguments are normal scalar values, and every other
/// special-purpose argument is an error rather than a scalar.
///
/// `None` means the signature contains zero aggregate-return markers; every
/// other calling convention stays for its own reader to settle.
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
