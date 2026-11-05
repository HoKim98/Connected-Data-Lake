//! Device plans for any lifted PolyASM image.
//!
//! [`read`] turns each lifted record into loop domains, quantities and
//! actions ([`facts`] settles the predicates every answering run takes,
//! [`normal`] rewrites carried quantities over loop counters), and
//! [`tensor`] reads its stores as tensor operations. [`graph`] holds the
//! records and their call instances, [`cut`] the stages, [`tile`] the unit
//! and shape of every operation, [`memory`] residency and donation,
//! [`classes`] the capacity classes of run-time extents. [`eval`] runs an
//! operation over guest memory, [`domain`] makes its adversarial calls.
//! Every step reads computation, memory access, data type and cost; names
//! of records play no part.

pub mod classes;
pub mod cut;
pub mod domain;
pub mod eval;
pub mod facts;
pub mod graph;
pub mod memory;
pub mod normal;
pub mod read;
pub mod tensor;
pub mod tile;
