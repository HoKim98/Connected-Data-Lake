//! The device architectures the machine targets, one branch each, RNGD first.
//!
//! An architecture names the width of the card the stages span and its
//! command sets; the schedule reads these to place each operation on the
//! units the official task uses.

pub(crate) mod rngd;

/// One device architecture.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Arch {
    /// Furiosa RNGD: a cluster of four fused PEs over sixty-four slices, each
    /// slice a DPE matrix engine and a vector unit.
    #[default]
    Rngd,
}

impl Arch {
    /// The fused PEs of one cluster, one transfer engine each.
    pub(crate) const fn cluster_pes(self) -> usize {
        match self {
            Self::Rngd => 4,
        }
    }
}
