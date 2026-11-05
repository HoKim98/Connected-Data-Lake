//! Every choice this machine lets a caller make.
//!
//! One of these fields lies outside what PolyASM carries. A record says what
//! one thread of one data-path unit does; whether the window it addresses is
//! registered for the bus is a property of the placement rather than of the
//! body, and [`::polytime_core::capability::Windows`] holds zero fields for
//! it. It is a field of [`crate::DpuMachine`] so that the decision is visible
//! and a caller owns it. This module holds the view of the fields the
//! assembly framing reads.

/// The policy one data-path emission is asked for, lent from the fields of
/// [`crate::DpuMachine`].
///
/// A selected body borrows the policy of the machine that selected it, so
/// the view carries the prefix as a borrow and copies the rest.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DpuMachineOptions<'p> {
    /// How many bytes of frame one record reserves.
    pub(crate) frame_bytes: u32,

    /// The name every emitted body and the table that reaches them carries.
    pub(crate) module_prefix: &'p str,

    /// How many of the part's thirty-two vector registers the packed bank
    /// takes, and nothing where this machine is to hold no packed bank.
    pub(crate) vector_registers: Option<u8>,
}
