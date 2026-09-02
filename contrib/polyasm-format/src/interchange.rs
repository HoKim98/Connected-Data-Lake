//! Canonical interchange executable-section model and codec.

mod codec;
mod model;
mod validation;

#[cfg(test)]
mod tests;

pub use self::{
    codec::{decode, decode_atomic, encode, encode_atomic},
    model::{
        ATOMIC_FENCE_OPCODE, ATOMIC_OPCODE_BASE, AbiExtension, AbiParam,
        AbiPurpose, AbiType, AtomicAccess, AtomicInstruction, AtomicOperation,
        AtomicSpelling, ByteOrder, CallConv, Data, EXTENDED_OPCODE_ESCAPE,
        Function, Image, Linkage, NO_SYSCALL_ID, REGISTER_COUNT, Relocation,
        RelocationKind, RelocationTarget, INTERCHANGE_VERSION,
    },
    validation::{verify, verify_atomic},
};
