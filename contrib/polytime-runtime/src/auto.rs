extern crate alloc;

mod defaults;
mod executor;
#[cfg(test)]
mod tests;

use alloc::{boxed::Box, string::String, vec::Vec};

use polytime_compiler::{
    AnalysisHints, CostModel, ExecutionLane,
    cost::Workload,
    emit::{FPGA_TARGET_NAMES, FpgaBoard},
    environment::PlacementEnvironment,
    target::Target,
};
#[cfg(test)]
use polytime_compiler::{CandidateAvailabilityReason, Region};

use crate::ebpf::EbpfCacheCheckpoint;
#[cfg(test)]
use crate::{
    DevicePreparation, RegionContext, RegionFailurePolicy, Result, Value,
};
use crate::{
    EbpfUserSpaceExecutor, Error, ErrorKind, ExecutionScope,
    PreparedDeviceRuntime, VerilogEmulator, hybrid::ExecutionIdentity,
};
#[cfg(feature = "compiler-cranelift")]
use crate::{NativeRegionExecutor, native_region::NativeCacheCheckpoint};

#[cfg(test)]
use self::defaults::local_target_cost;
pub use self::defaults::{local_host_bound_environment, local_host_identity};

pub use crate::consts::{
    AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE,
};

/// One actual target invocation made by the automatic region executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendExecution {
    /// Which activation the placement bound this execution to, kept whole rather
    /// than reduced to an identifier so that a receipt can be re-checked against
    /// the plan it claims to come from.
    pub activation: ::polytime_compiler::ActivationIdentity,
    /// The block within the function that was entered, since placement is per
    /// region and a function may have several.
    pub block: u32,
    /// Whether the target ran to completion. Recorded even when false: an attempt
    /// that failed is still evidence about the lane, and dropping it would make a
    /// failing device look merely unused.
    pub completed: bool,
    /// Device cycles, where the target counts them. `None` means the lane does not
    /// report cycles at all -- not that it reported zero, which is why
    /// [`receipt_cycles_are_valid`](BackendExecution::receipt_cycles_are_valid)
    /// treats the two differently.
    pub cycles: Option<u64>,
    /// The opaque device identity, `None` for lanes that are not device-backed. A
    /// `String` rather than an index because the identity has to survive a replan
    /// that reorders the registration table.
    pub device: Option<String>,
    /// Which fallback engine ran, when this execution was a fallback. Present only
    /// on the wasm lane, which is the only one that has a fallback to name.
    pub fallback_engine: Option<crate::FallbackEngine>,
    /// The function ordinal, so a receipt can be matched back to the module without
    /// holding a borrow of it.
    pub function_index: u32,
    /// The invocation and plan epoch this execution belongs to. Taken from the
    /// executor once per invocation, so two receipts carrying the same identity
    /// would be a double-report rather than two runs.
    pub identity: ExecutionIdentity,
    /// Where it ran -- user space, the Linux kernel, a device, or native. The same
    /// target can appear in more than one scope, so the target alone does not say
    /// which.
    pub scope: ExecutionScope,
    /// The target the region was placed on, recorded as it was planned rather than
    /// as it was reached, so a mismatch between plan and execution is visible.
    pub target: Target,
}

impl BackendExecution {
    /// Whether this receipt's cycle count can be believed.
    ///
    /// A reported zero is always wrong: no lane executes a region in no cycles, so
    /// `Some(0)` is a device that answered without measuring. An absent count is
    /// acceptable for every lane except the Verilog emulator, which counts cycles
    /// as its whole purpose -- a Verilog receipt with no cycles means the emulator
    /// did not actually run.
    #[inline]
    pub(crate) const fn receipt_cycles_are_valid(&self) -> bool {
        match self.cycles {
            Some(cycles) => cycles != 0,
            None => {
                !matches!(self.activation.lane, ExecutionLane::VerilogEmulator)
            }
        }
    }
}

/// Proof, cost, telemetry, and DRA inputs shared by planning and execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoPlacement {
    board: FpgaBoard,
    environment: PlacementEnvironment,
    hints: AnalysisHints,
    model: CostModel,
    workload: Workload,
}

/// eBPF, Verilog, and optional Cranelift execution for one placed guest.
pub struct Tier1RegionExecutor {
    committed_devices: Vec<String>,
    devices: Vec<Box<dyn PreparedDeviceRuntime>>,
    ebpf: EbpfUserSpaceExecutor,
    ebpf_checkpoint: Option<EbpfCacheCheckpoint>,
    events: Vec<BackendExecution>,
    identity: Option<ExecutionIdentity>,
    updating: bool,
    #[cfg(feature = "compiler-cranelift")]
    native: NativeRegionExecutor,
    #[cfg(feature = "compiler-cranelift")]
    native_checkpoint: Option<NativeCacheCheckpoint>,
    transactional_devices: Vec<usize>,
    staged_devices: Option<Vec<String>>,
    verilog: VerilogEmulator,
}

/// A region this executor cannot enter, named by block rather than by
/// instruction: placement is per region, so the block is the finest coordinate
/// that means anything here. The function is `u32::MAX` because the refusal is
/// about the placement, not about a particular function's body.
#[inline]
const fn unsupported(block: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, u32::MAX, block)
}

/// The refusal for executor state that cannot be true -- a nested transaction,
/// a committed device that is no longer registered, an invocation with no
/// identity armed. All carry `u32::MAX` coordinates because none of them is
/// about a place in the guest.
#[inline]
const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}
