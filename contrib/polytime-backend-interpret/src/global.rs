//! Every `static` this crate defines.
//!
//! One: the provenance an operand nothing captured answers by reference. A
//! run's whole state (where it is, how deep it has called, and what its stack
//! pointer holds) lives on the stack of the one function that steps it, and
//! the guest's own state belongs to the environment it is handed. Nothing is
//! shared between two runs, so two may proceed at once without either learning
//! of the other.

use crate::packet::provenance::Snapshot;

/// The provenance of an operand nothing captured, answered by reference.
pub(crate) static NO_PROVENANCE: Snapshot = Snapshot {
    pointer: None,
    predicate: None,
};
