//! Sequential eight-element integer tensor layers executed entirely on RNGD.
use super::{arithmetic::IntegerScalar, task};
use crate::{Error, Result};

pub const INTEGER_LAYER_BYTES: usize = 2816;

/// Emit a sequence with one firmware entry and exit. Intermediate tensors stay
/// in the caller-owned 32-byte device DRAM scratch window. Every layer waits
/// for its output DMA before entering the next layer; errors exit immediately.
///
/// All three windows must be 32-byte aligned, accessible and distinct. The
/// fixed SRAM windows and control registers have the ownership requirements
/// of `task::integer_scalar_8`. Scratch contents are unspecified after return.
/// The caller must load the resulting code at a 256-byte aligned address.
pub fn integer_8(
    source: u64,
    destination: u64,
    scratch: u64,
    operations: &[IntegerScalar],
    into: &mut [u8],
) -> Result<usize> {
    if operations.is_empty() {
        return Err(Error::Invalid(
            "an integer pipeline needs at least one layer",
        ));
    }
    for address in [source, destination, scratch] {
        if address & 31 != 0 || address.checked_add(32).is_none() {
            return Err(Error::Invalid(
                "pipeline windows must be aligned and non-wrapping",
            ));
        }
    }
    if source == destination || source == scratch || destination == scratch {
        return Err(Error::Invalid("pipeline windows must be distinct"));
    }
    let required = operations
        .len()
        .checked_mul(INTEGER_LAYER_BYTES)
        .ok_or(Error::Invalid("pipeline code size overflow"))?;
    if into.len() < required {
        return Err(Error::BufferTooSmall {
            required,
            available: into.len(),
        });
    }
    for (index, operation) in operations.iter().copied().enumerate() {
        let first = index == 0;
        let last = index + 1 == operations.len();
        let input = if first { source } else { scratch };
        let output = if last { destination } else { scratch };
        let mut layer = task::integer_scalar_8(input, output, operation)?;
        if !last {
            // The verified task restores SP and puts firmware's exit in x9.
            // On error, preserve that exit. Success branches over inline
            // descriptors/configuration to the next position-independent task.
            layer[0x1e0..0x1e4].copy_from_slice(&0xb5000040_u32.to_le_bytes()); // cbnz x0, +8
            let branch = 0x14000000
                | ((u32::try_from(INTEGER_LAYER_BYTES)
                    .expect("fixed layer size fits u32")
                    - 0x1e4)
                    / 4);
            layer[0x1e4..0x1e8].copy_from_slice(&branch.to_le_bytes());
            layer[0x1e8..0x1ec].copy_from_slice(&0xd61f0120_u32.to_le_bytes()); // br x9
        }
        into[index * INTEGER_LAYER_BYTES..(index + 1) * INTEGER_LAYER_BYTES]
            .copy_from_slice(&layer);
    }
    Ok(required)
}
