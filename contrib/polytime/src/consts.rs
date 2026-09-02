//! The constants this crate owns, of which there are none.
//!
//! A facade owns no value. Every number a run is held to belongs to the crate
//! that defines the thing it measures: a register count is
//! [`::polytime_core::machine::Machine::REGISTERS`] because the machine is
//! what has registers, the machine a placement answers when it moves nothing
//! is [`::polytime_core::consts::DEFAULT_MACHINE`] because placement is what
//! declines, and a tuning figure is the `consts.rs` of the backend or the
//! machine it tunes. Naming any of them again here would put a second
//! spelling of one value in the tree, and the two would drift.
//!
//! The module stands although it is empty because the workspace convention
//! places every `const` in exactly one file per crate. A constant that
//! appears in this crate later appears here, so a reader looking for one
//! never has to establish that the file was simply never written.
