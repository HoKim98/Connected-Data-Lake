//! Canonical Pulley32 executable-section model and codec.

mod codec;
mod model;
mod validation;

#[cfg(test)]
mod tests;

pub use self::{
    codec::{decode, encode},
    model::{
        AbiExtension, AbiParam, AbiPurpose, AbiType, CallConv, Data, Function,
        Image, Linkage, NO_SYSCALL_ID, Relocation, RelocationKind,
        RelocationTarget, VERSION,
    },
    validation::verify,
};
