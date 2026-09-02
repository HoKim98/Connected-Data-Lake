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
        Function, INTERCHANGE_VERSION, Image, Linkage, NO_ENTRY,
        NO_SYSCALL_ID, NO_TARGET_INDEX, REGISTER_COUNT, Relocation,
        RelocationKind, RelocationTarget,
    },
    validation::{verify, verify_atomic},
};
