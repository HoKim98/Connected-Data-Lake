//! The two numbers this format states, and who owns each.
//!
//! Neither refuses anything here. A count is bounded by the field that
//! carries it, and `crate::executable` states that bound with a `try_from` at
//! the one place the count is written; a declared count at decode is bounded
//! by the bytes in front of the cursor, and the cursor states that bound from
//! its own remainder. A ceiling on top of either would be a policy, and a
//! plugin owns every policy that refuses a body.

pub use crate::consts::{MAX_EXECUTABLE_FUNCTIONS, MAX_MEMORY_BYTES};
