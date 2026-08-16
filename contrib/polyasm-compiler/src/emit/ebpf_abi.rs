// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Closed scalar ABI for compiler-emitted user-space eBPF regions.

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{Function, Signature, ValueType},
};

/// First eBPF register carrying a closed-region parameter.
pub const USER_EBPF_FIRST_PARAMETER_REGISTER: u8 = 1;
/// Maximum scalar parameter count supported by the user-space ABI.
pub const USER_EBPF_MAX_PARAMETERS: usize = 8;
/// eBPF register carrying the optional scalar result.
pub const USER_EBPF_RESULT_REGISTER: u8 = 0;

/// A validated register contract for one closed user-space eBPF region.
///
/// Parameters occupy `r1..=r8` in signature order. `r9` remains reserved for
/// emitter temporaries, `r10` remains the eBPF frame pointer, and an optional
/// scalar result leaves through `r0`. Rust `bool` and narrow integer arguments
/// are already extended to `I32` or `U32` by the compiler-owned domain ABI, so
/// the bytecode needs no separate Boolean wire type.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UserEbpfAbi {
    parameter_count: u8,
    parameters: [Option<ValueType>; USER_EBPF_MAX_PARAMETERS],
    result: Option<ValueType>,
}

impl UserEbpfAbi {
    /// Validates the scalar ABI and the leading-parameter register invariant.
    pub fn for_function(function: &Function) -> Result<Self> {
        let abi = Self::for_signature(&function.signature)?;
        if function.registers.get(..abi.parameter_count()).is_none_or(
            |parameters| parameters != function.signature.params.as_slice(),
        ) {
            return Err(Error::new(ErrorKind::OpenEbpfRegion));
        }
        Ok(abi)
    }

    /// Validates a user-space eBPF scalar signature.
    pub fn for_signature(signature: &Signature) -> Result<Self> {
        if signature.params.len() > USER_EBPF_MAX_PARAMETERS
            || signature.returns.len() > 1
        {
            return Err(Error::new(ErrorKind::UnsupportedEbpfArity));
        }
        if signature
            .params
            .iter()
            .chain(&signature.returns)
            .any(|ty| ty.is_float())
        {
            return Err(Error::new(ErrorKind::UnsupportedEbpfAbiType));
        }
        let mut parameters = [None; USER_EBPF_MAX_PARAMETERS];
        for (slot, &ty) in parameters.iter_mut().zip(&signature.params) {
            *slot = Some(ty);
        }
        Ok(Self {
            parameter_count: signature.params.len() as u8,
            parameters,
            result: signature.returns.first().copied(),
        })
    }

    /// Returns one physical parameter register and its scalar type.
    #[inline]
    pub fn parameter(&self, index: usize) -> Option<(u8, ValueType)> {
        self.parameters
            .get(index)
            .copied()
            .flatten()
            .map(|ty| (USER_EBPF_FIRST_PARAMETER_REGISTER + index as u8, ty))
    }

    /// Returns the number of scalar parameters.
    #[inline]
    pub const fn parameter_count(&self) -> usize {
        self.parameter_count as usize
    }

    /// Returns the optional physical result register and scalar type.
    #[inline]
    pub fn result(&self) -> Option<(u8, ValueType)> {
        self.result.map(|ty| (USER_EBPF_RESULT_REGISTER, ty))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{USER_EBPF_MAX_PARAMETERS, UserEbpfAbi};
    use crate::{
        ErrorKind,
        graph::{Function, Signature, ValueType},
    };

    #[test]
    fn maps_integer_and_canonical_boolean_parameters_to_registers() {
        let signature = Signature {
            params: vec![
                ValueType::I32,
                ValueType::I64,
                ValueType::U32,
                ValueType::U64,
            ],
            returns: vec![ValueType::U32],
        };
        let abi = UserEbpfAbi::for_signature(&signature).unwrap();

        assert_eq!(abi.parameter_count(), 4);
        assert_eq!(abi.parameter(0), Some((1, ValueType::I32)));
        assert_eq!(abi.parameter(2), Some((3, ValueType::U32)));
        assert_eq!(abi.parameter(3), Some((4, ValueType::U64)));
        assert_eq!(abi.parameter(4), None);
        assert_eq!(abi.result(), Some((0, ValueType::U32)));
    }

    #[test]
    fn rejects_unsupported_scalar_types_and_arity_separately() {
        let float = Signature {
            params: vec![ValueType::F32],
            returns: vec![],
        };
        assert_eq!(
            UserEbpfAbi::for_signature(&float).unwrap_err().kind(),
            ErrorKind::UnsupportedEbpfAbiType
        );

        let too_many = Signature {
            params: vec![ValueType::U64; USER_EBPF_MAX_PARAMETERS + 1],
            returns: vec![],
        };
        assert_eq!(
            UserEbpfAbi::for_signature(&too_many).unwrap_err().kind(),
            ErrorKind::UnsupportedEbpfArity
        );

        let multiple_results = Signature {
            params: vec![],
            returns: vec![ValueType::U32, ValueType::U64],
        };
        assert_eq!(
            UserEbpfAbi::for_signature(&multiple_results)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedEbpfArity
        );
    }

    #[test]
    fn rejects_a_signature_without_leading_parameter_registers_as_open() {
        let mut function = Function::new(
            "open",
            Signature {
                params: vec![ValueType::U64],
                returns: vec![],
            },
        );
        function.registers[0] = ValueType::I64;

        assert_eq!(
            UserEbpfAbi::for_function(&function).unwrap_err().kind(),
            ErrorKind::OpenEbpfRegion
        );
    }
}
