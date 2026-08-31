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

/// The kernel eBPF lane's fixed ABI payload for one region visit.
///
/// `ebpf::kernel` hands the loaded program one fixed-length input buffer per
/// visit through `BPF_PROG_TEST_RUN`, so this length is the lane's own ABI
/// fact and never a property of the guest workload. Declaring it keeps the
/// lane's cost independent of guest payload size. No rate is charged against
/// it: this runtime has never measured the boundary it crosses, and inventing
/// one would make the lane's cost a function of a number nobody observed.
const KERNEL_PACKET_BYTES_PER_VISIT: u64 = 64;

/// The paper's measured offload interval `Eoffload`, synchronous per-query
/// latency `L`, and one-time synchronization setup `S`.
///
/// LANG rule 15 fixes `paper-indis-2026` as the default equation; these are
/// the published terms that equation was reported with, and they are seeded
/// only onto generation-1 reference lanes. Every production candidate is
/// generation-2 and telemetry-bound, so no measurement of another machine can
/// reach an executed placement.
const PAPER_OFFLOAD_ELAPSED_NS: u64 = 18_935_000_000;
const PAPER_SYNC_LATENCY_NS: u64 = 6_148_000_000;
const PAPER_SYNC_SETUP_NS: u64 = 81_570_000_000;

/// The local FPGA contract used by automatic tier-one placement.
pub const AUTO_FPGA_TARGET: &str = FPGA_TARGET_NAMES[0];
/// Opaque inventory identity reserved for the in-process Verilog emulator.
pub const AUTO_VERILOG_EMULATOR_DEVICE: &str =
    ::polytime_compiler::environment::INTERNAL_VERILOG_EMULATOR_DEVICE;

/// One actual target invocation made by the automatic region executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendExecution {
    pub activation: ::polytime_compiler::ActivationIdentity,
    pub block: u32,
    pub completed: bool,
    pub cycles: Option<u64>,
    pub device: Option<String>,
    pub fallback_engine: Option<crate::FallbackEngine>,
    pub function_index: u32,
    pub identity: ExecutionIdentity,
    pub scope: ExecutionScope,
    pub target: Target,
}

impl BackendExecution {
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

#[inline]
const fn unsupported(block: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, u32::MAX, block)
}

#[inline]
const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}
