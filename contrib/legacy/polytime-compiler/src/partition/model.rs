use alloc::vec::Vec;

use crate::{
    capability::CapabilityReport,
    cost::{Placement, PlacementCandidate},
    error::{Error, ErrorKind, Result},
    graph::{BlockId, Function, Register, Terminator},
};

/// One independently executable basic-block subgraph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub(crate) block: BlockId,
    pub(crate) candidates: Vec<PlacementCandidate>,
    pub(crate) inputs: Vec<Register>,
    pub(crate) outputs: Vec<Register>,
    pub(crate) function: Function,
    pub(crate) report: CapabilityReport,
    pub(crate) placement: Placement,
    pub(crate) terminator: Terminator,
    pub(crate) visits: u128,
}

impl Region {
    /// Returns the original basic-block index.
    #[inline]
    pub const fn block(&self) -> BlockId {
        self.block
    }

    /// Returns every eligible target/device cost compared for this region.
    #[inline]
    pub fn candidates(&self) -> &[PlacementCandidate] {
        &self.candidates
    }

    /// Returns the original registers read before the region defines them.
    #[inline]
    pub fn inputs(&self) -> &[Register] {
        &self.inputs
    }

    /// Returns original registers that must be merged into the host frame.
    #[inline]
    pub fn outputs(&self) -> &[Register] {
        &self.outputs
    }

    /// Returns the closed, register-remapped subgraph used by emitters.
    #[inline]
    pub const fn function(&self) -> &Function {
        &self.function
    }

    /// Returns the subgraph capability proof report.
    #[inline]
    pub const fn report(&self) -> &CapabilityReport {
        &self.report
    }

    /// Returns the selected execution placement.
    #[inline]
    pub const fn placement(&self) -> &Placement {
        &self.placement
    }

    /// Returns host-side control flow evaluated after output merging.
    #[inline]
    pub const fn terminator(&self) -> &Terminator {
        &self.terminator
    }

    /// Returns the conservative number of executions charged by placement.
    ///
    /// Both branch arms are charged independently, while only enclosing
    /// natural-loop ceilings multiply this region's upper bound. A distinct
    /// loop header, or another member reachable on the final non-latch exit,
    /// is charged once beyond the bounded latch visits.
    #[inline]
    pub const fn visits(&self) -> u128 {
        self.visits
    }

    /// Clones this closed region with one exact retained candidate selected.
    pub fn with_candidate(&self, candidate: usize) -> Result<Self> {
        let mut region = self.clone();
        region.select_candidate(candidate)?;
        Ok(region)
    }

    pub(crate) fn select_candidate(&mut self, candidate: usize) -> Result<()> {
        let candidate = self
            .candidates
            .get(candidate)
            .ok_or(Error::new(ErrorKind::TargetIneligible))?;
        self.placement = candidate.placement();
        Ok(())
    }
}

/// A complete graph-unit offload plan for one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphPlan {
    pub(crate) entry: BlockId,
    pub(crate) regions: Vec<Region>,
}

impl GraphPlan {
    pub(crate) fn deferred_unreachable(entry: BlockId) -> Self {
        Self {
            entry,
            regions: Vec::new(),
        }
    }

    /// Returns the original entry block.
    #[inline]
    pub const fn entry(&self) -> BlockId {
        self.entry
    }

    /// Returns reachable regions in original block order.
    #[inline]
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    /// Finds the region for an original block.
    #[inline]
    pub fn region(&self, block: BlockId) -> Option<&Region> {
        self.regions
            .binary_search_by_key(&block, Region::block)
            .ok()
            .map(|index| &self.regions[index])
    }

    #[inline]
    pub(crate) fn regions_mut(&mut self) -> &mut [Region] {
        &mut self.regions
    }
}
