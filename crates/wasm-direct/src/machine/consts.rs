//! Bounded arenas for the explicit machine runner.

/// Alignment of the initial PolyASM stack offset used by the GPU launcher.
pub(super) const GPU_STACK_ALIGNMENT: u64 = 16;

/// Includes every reachable record, not just the selected entry function.
pub(super) const UBPF_INSTRUCTION_CAPACITY: usize = 8192;
