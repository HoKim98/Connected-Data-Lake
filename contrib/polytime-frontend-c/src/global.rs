//! Every static this crate defines.
//!
//! There is one, and it exists because the placement policy has to name a
//! register set rather than a register: everything else this frontend
//! decides is either a constant in [`crate::consts`] or a field on
//! [`crate::Options`].

/// The registers a record may keep a C object in across a call.
///
/// PolyASM's frame-save spellings take a mask over `x16` upward, so those are
/// the only registers a value can be held in while a call runs. The set is
/// listed rather than computed so that a reader sees exactly which registers
/// a local may land in, and it stops below the stack pointer because
/// [`::polytime_portable::portable::abi`] gives that register another job.
pub static CALLEE_SAVED: [u8; 14] = [
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
];
