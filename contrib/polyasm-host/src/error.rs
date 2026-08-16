//! Error conversion at the PolyASM-to-core runtime boundary.

use wasm_direct_core::{error::ErrorKind, result::Result};

/// Converts a location-aware PolyASM result into the common core result.
pub fn map_result<T>(result: polyasm_runtime::Result<T>) -> Result<T> {
    result.map_err(|error| {
        let kind = match error.kind() {
            polyasm_runtime::ErrorKind::MemoryUnavailable => {
                ErrorKind::OutOfMemory
            }
            polyasm_runtime::ErrorKind::MemoryReadOnly => {
                ErrorKind::PermissionDenied
            }
            polyasm_runtime::ErrorKind::FuelExhausted => ErrorKind::TimedOut,
            polyasm_runtime::ErrorKind::UnsupportedInstruction
            | polyasm_runtime::ErrorKind::UnsupportedSyscall => {
                ErrorKind::Unsupported
            }
            _ => ErrorKind::InvalidData,
        };
        wasm_direct_core::error::Error::from_kind(kind)
    })
}

#[cfg(test)]
mod tests {
    use polyasm_runtime::{Error, ErrorKind};
    use wasm_direct_core::error::ErrorKind as CoreErrorKind;

    use super::map_result;

    #[test]
    fn maps_every_public_boundary_category_fail_closed() {
        let cases = [
            (ErrorKind::CallDepthExceeded, CoreErrorKind::InvalidData),
            (ErrorKind::DivisionByZero, CoreErrorKind::InvalidData),
            (ErrorKind::MemoryUnavailable, CoreErrorKind::OutOfMemory),
            (ErrorKind::MemoryReadOnly, CoreErrorKind::PermissionDenied),
            (ErrorKind::FuelExhausted, CoreErrorKind::TimedOut),
            (ErrorKind::InvalidArgument, CoreErrorKind::InvalidData),
            (ErrorKind::InvalidModule, CoreErrorKind::InvalidData),
            (ErrorKind::InvalidWasm, CoreErrorKind::InvalidData),
            (ErrorKind::MemoryOutOfBounds, CoreErrorKind::InvalidData),
            (ErrorKind::NumericOverflow, CoreErrorKind::InvalidData),
            (ErrorKind::Trap, CoreErrorKind::InvalidData),
            (
                ErrorKind::UnsupportedInstruction,
                CoreErrorKind::Unsupported,
            ),
            (ErrorKind::UnsupportedSyscall, CoreErrorKind::Unsupported),
        ];

        for (source, expected) in cases {
            let error =
                map_result::<()>(Err(Error::new(source, 1, 2))).unwrap_err();
            assert_eq!(error.kind(), &expected);
        }
    }
}
