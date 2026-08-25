//! Live graph replanning from bounded, protocol-neutral telemetry epochs.

extern crate alloc;

mod measured;
mod optimizer;
mod refresh;
mod replacement;
#[cfg(test)]
mod tests;
mod types;

pub use self::{
    optimizer::RuntimeOptimizer,
    types::{AdaptiveError, AdaptiveUpdate},
};
