//! The device architectures the machine targets, one branch each, RNGD first.
//!
//! An architecture names the width of the card the stages span and the EXEC
//! unit masks of its engines; the schedule reads these to place each operation
//! on the unit the official task uses.

use crate::consts::{MASK_DPE, MASK_VECTOR};

/// One device architecture.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Arch {
    /// Furiosa RNGD: a cluster of four fused PEs over sixty-four slices, each
    /// slice a DPE matrix engine and a vector unit.
    #[default]
    Rngd,
}

impl Arch {
    /// The slices one cluster spans.
    pub(crate) const fn slices(self) -> u32 {
        match self {
            Self::Rngd => 64,
        }
    }

    /// The fused PEs of one cluster.
    pub(crate) const fn cluster_pes(self) -> u32 {
        match self {
            Self::Rngd => 4,
        }
    }

    /// The EXEC unit mask of the matrix engine.
    pub(crate) const fn matrix_mask(self) -> u16 {
        match self {
            Self::Rngd => MASK_DPE,
        }
    }

    /// The EXEC unit mask of the vector unit.
    pub(crate) const fn vector_mask(self) -> u16 {
        match self {
            Self::Rngd => MASK_VECTOR,
        }
    }
}
