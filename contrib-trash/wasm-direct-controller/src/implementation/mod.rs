//! Replaceable operations receive values and retain resident resource owners.

mod consts;
pub(crate) mod files;
mod native;

pub use native::Native;
pub(crate) use native::Operation;
