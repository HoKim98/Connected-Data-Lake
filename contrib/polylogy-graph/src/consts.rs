//! Every constant this crate defines.

pub(crate) mod model {
    /// Subsets enumerated whole up to this many; larger choices grow greedily.
    pub(crate) const SUBSET_BUDGET: u64 = 4096;

    /// Ring orders enumerated whole up to this many cards; larger rings follow
    /// the domain tree's depth-first order, which crosses each tree edge once
    /// per direction.
    pub(crate) const ORDER_EXHAUSTIVE: usize = 7;

    /// PCIe framing per TLP: STP token, sequence number, 4-DW header and LCRC.
    pub(crate) const TLP_OVERHEAD_BYTES: u32 = 26;

    /// The class of a route between two machines.
    pub const NETWORK: &str = "network";
}

pub(crate) mod path {
    /// The cost of one dotted hop against one solid hop.
    pub(crate) const DOTTED_COST: u64 = 1 << 20;
}

pub(crate) mod placement {
    /// Calls between two placement lines.
    pub(crate) const REPORT_EVERY: u64 = 256;

    /// Weight the newest completed generation takes in
    /// [`crate::placement::Reuse`].
    pub(crate) const REUSE_DECAY: f64 = 1.0 / 64.0;

    /// Weight of the newest sample in a running rate.
    pub(crate) const SMOOTHING: f64 = 0.25;
}

pub(crate) mod plan {
    /// The relative margin under which two step times count as tied.
    pub(crate) const TIE: f64 = 1e-9;
}

#[cfg(feature = "works")]
pub(crate) mod works {
    /// Bytes one read of standard input asks for.
    pub(crate) const CHUNK: u64 = 1 << 16;
}
