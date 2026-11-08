//! Every constant of this crate, each a budget of the circuit of one record.

/// The most frames a run spans, the frame of the record itself among them; a
/// call past them stops the run, as a call past the eighth frame stops a run
/// of eBPF.
pub(crate) const FRAMES: usize = 8;

/// The nodes the decision diagram of one circuit stays below.
pub(crate) const NODES: usize = 1 << 20;

/// The most rows the walk of one circuit steps.
pub(crate) const STEPS: usize = 1 << 20;
