//! Every `static` this crate defines.
//!
//! One: the provenance an uncaptured operand answers by reference. A run's
//! whole state (where it is, how deep it has called, and what its stack
//! pointer holds) lives on the stack of the one function that steps it, and
//! the guest's own state belongs to the environment it is handed. Every run
//! holds its own state, so two runs proceed at once, each apart from the
//! other.

use crate::packet::provenance::Snapshot;

/// The provenance of an uncaptured operand, answered by reference.
pub(crate) static NO_PROVENANCE: Snapshot = Snapshot {
    pointer: None,
    predicate: None,
};
