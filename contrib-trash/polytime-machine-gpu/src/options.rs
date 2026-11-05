//! Every choice this machine lets a caller make.
//!
//! Three of these fields lie outside what PolyASM carries. A record says
//! what one thread does; how many threads take it, whether they agree at a
//! branch, and how far an atomic's ordering has to reach are decisions
//! nothing upstream of a machine has anywhere to put. They are fields of
//! [`crate::GpuMachine`] so that the decision is visible and a caller owns
//! it, rather than being compiled in and pretended to be a property of the
//! program. This module holds the view of them the PTX framing reads.

/// The policy one PTX emission is asked for, lent from the fields of
/// [`crate::GpuMachine`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct GpuMachineOptions<'p> {
    /// How many bytes of per-thread frame one body reserves.
    pub(crate) frame_bytes: u32,

    /// The name every emitted body and the entry that reaches them carries.
    pub(crate) module_prefix: &'p str,

    /// The architecture the emitted image names.
    pub(crate) target: &'p str,

    /// How many threads one launched block holds.
    pub(crate) threads: u32,
}
