//! Lowerings of scheduled regions to device programs.
//!
//! The schedule ([`schedule`]) reads every record into tensor operations,
//! places them in stages and tiles them; [`rngd`] lowers each operation to
//! the RNGD units.

pub use crate::schedule;

pub mod rngd;
