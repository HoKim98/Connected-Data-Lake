// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Typed boundary between closed graph regions and the user-space eBPF machine.

extern crate alloc;

use alloc::vec::Vec;

use polyasm_compiler::{
    emit::ebpf::{USER_EBPF_MAX_PARAMETERS, UserEbpfAbi},
    graph::{Function, ValueType as GraphValueType},
};

use crate::{
    error::{Error, ErrorKind, Result},
    value::Value,
};

/// Bound scalar values for one compiler-validated user-space eBPF region.
#[derive(Debug)]
pub(super) struct UserRegionAbi {
    parameter_count: u8,
    parameters: [Option<(u8, u64)>; USER_EBPF_MAX_PARAMETERS],
    result: Option<polyasm::ValueType>,
}

impl UserRegionAbi {
    /// Binds typed runtime values to the compiler-issued physical registers.
    pub(super) fn bind(
        function: &Function,
        region_inputs: usize,
        region_outputs: usize,
        inputs: &[Value],
        block: u32,
    ) -> Result<Self> {
        let abi =
            validate_region(function, region_inputs, region_outputs, block)?;
        if inputs.len() != abi.parameter_count() {
            return Err(error(ErrorKind::UnsupportedEbpfArity, block));
        }
        let mut parameters = [None; USER_EBPF_MAX_PARAMETERS];
        for (index, (slot, value)) in
            parameters.iter_mut().zip(inputs).enumerate()
        {
            let (register, ty) = abi
                .parameter(index)
                .ok_or_else(|| error(ErrorKind::UnsupportedEbpfArity, block))?;
            if value.ty() != runtime_type(ty) {
                return Err(error(ErrorKind::UnsupportedEbpfAbiType, block));
            }
            *slot = Some((register, canonical_bits(ty, value.bits(), block)?));
        }
        Ok(Self {
            parameter_count: abi.parameter_count() as u8,
            parameters,
            result: abi.result().map(|(_, ty)| runtime_type(ty)),
        })
    }

    /// Restores the optional typed result from eBPF `r0`.
    pub(super) fn decode(&self, bits: u64) -> Vec<Value> {
        self.result
            .map(|ty| Value::from_bits(ty, bits))
            .into_iter()
            .collect()
    }

    /// Returns one physical parameter register and its canonical bits.
    #[inline]
    pub(super) fn parameter(&self, index: usize) -> Option<(u8, u64)> {
        self.parameters.get(index).copied().flatten()
    }

    /// Returns the number of bound parameters.
    #[inline]
    pub(super) const fn parameter_count(&self) -> usize {
        self.parameter_count as usize
    }
}

pub(super) fn validate(
    function: &Function,
    region_inputs: usize,
    region_outputs: usize,
    block: u32,
) -> Result<()> {
    validate_region(function, region_inputs, region_outputs, block).map(|_| ())
}

fn validate_region(
    function: &Function,
    region_inputs: usize,
    region_outputs: usize,
    block: u32,
) -> Result<UserEbpfAbi> {
    let abi = UserEbpfAbi::for_function(function)
        .map_err(|source| compiler_error(source.kind(), block))?;
    if region_inputs != abi.parameter_count()
        || region_outputs != usize::from(abi.result().is_some())
    {
        return Err(error(ErrorKind::OpenEbpfRegion, block));
    }
    Ok(abi)
}

fn canonical_bits(ty: GraphValueType, bits: u64, block: u32) -> Result<u64> {
    match ty {
        GraphValueType::I32 | GraphValueType::U32 => Ok(bits as u32 as u64),
        GraphValueType::I64 | GraphValueType::U64 => Ok(bits),
        GraphValueType::F32 | GraphValueType::F64 => {
            Err(error(ErrorKind::UnsupportedEbpfAbiType, block))
        }
    }
}

fn compiler_error(kind: polyasm_compiler::ErrorKind, block: u32) -> Error {
    let kind = match kind {
        polyasm_compiler::ErrorKind::OpenEbpfRegion => {
            ErrorKind::OpenEbpfRegion
        }
        polyasm_compiler::ErrorKind::UnsupportedEbpfAbiType => {
            ErrorKind::UnsupportedEbpfAbiType
        }
        polyasm_compiler::ErrorKind::UnsupportedEbpfArity => {
            ErrorKind::UnsupportedEbpfArity
        }
        _ => ErrorKind::InvalidModule,
    };
    error(kind, block)
}

const fn error(kind: ErrorKind, block: u32) -> Error {
    Error::new(kind, u32::MAX, block)
}

const fn runtime_type(ty: GraphValueType) -> polyasm::ValueType {
    match ty {
        GraphValueType::F32 => polyasm::ValueType::F32,
        GraphValueType::F64 => polyasm::ValueType::F64,
        GraphValueType::I32 => polyasm::ValueType::I32,
        GraphValueType::I64 => polyasm::ValueType::I64,
        GraphValueType::U32 => polyasm::ValueType::U32,
        GraphValueType::U64 => polyasm::ValueType::U64,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm_compiler::graph::{Function, Signature, ValueType};

    use super::UserRegionAbi;
    use crate::{ErrorKind, Value};

    #[test]
    fn binds_integer_and_canonical_boolean_values_in_signature_order() {
        let function = Function::new(
            "parameters",
            Signature {
                params: vec![ValueType::I32, ValueType::U32, ValueType::U64],
                returns: vec![ValueType::U32],
            },
        );
        let abi = UserRegionAbi::bind(
            &function,
            3,
            1,
            &[Value::i32(-1), Value::u32(1), Value::u64(42)],
            7,
        )
        .unwrap();

        assert_eq!(abi.parameter_count(), 3);
        assert_eq!(abi.parameter(0), Some((1, u64::from(u32::MAX))));
        assert_eq!(abi.parameter(1), Some((2, 1)));
        assert_eq!(abi.parameter(2), Some((3, 42)));
        assert_eq!(abi.decode(u64::MAX), vec![Value::u32(u32::MAX)]);
    }

    #[test]
    fn rejects_runtime_type_and_arity_mismatches_separately() {
        let function = Function::new(
            "parameter",
            Signature {
                params: vec![ValueType::U64],
                returns: vec![],
            },
        );
        assert_eq!(
            UserRegionAbi::bind(&function, 1, 0, &[], 3)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedEbpfArity
        );
        assert_eq!(
            UserRegionAbi::bind(&function, 1, 0, &[Value::i64(1)], 3)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedEbpfAbiType
        );
    }

    #[test]
    fn rejects_unsupported_types_and_open_region_mappings() {
        let float = Function::new(
            "float",
            Signature {
                params: vec![ValueType::F32],
                returns: vec![],
            },
        );
        assert_eq!(
            UserRegionAbi::bind(&float, 1, 0, &[Value::f32(1.0)], 5)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedEbpfAbiType
        );

        let closed = Function::new(
            "closed",
            Signature {
                params: vec![ValueType::U64],
                returns: vec![ValueType::U64],
            },
        );
        assert_eq!(
            UserRegionAbi::bind(&closed, 0, 1, &[Value::u64(1)], 5)
                .unwrap_err()
                .kind(),
            ErrorKind::OpenEbpfRegion
        );
        assert_eq!(
            UserRegionAbi::bind(&closed, 1, 0, &[Value::u64(1)], 5)
                .unwrap_err()
                .kind(),
            ErrorKind::OpenEbpfRegion
        );
    }
}
