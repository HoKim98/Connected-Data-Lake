extern crate alloc;

mod defaults;
mod executor;
#[cfg(test)]
mod tests;

use alloc::{boxed::Box, string::String, vec::Vec};

use polyasm_compiler::{
    AnalysisHints, CostModel,
    cost::Workload,
    emit::{FPGA_TARGET_NAMES, FpgaBoard},
    environment::PlacementEnvironment,
    target::Target,
};
#[cfg(test)]
use polyasm_compiler::{CandidateAvailabilityReason, Region};

use crate::ebpf::EbpfCacheCheckpoint;
#[cfg(test)]
use crate::{
    DevicePreparation, RegionContext, RegionFailurePolicy, Result, Value,
};
use crate::{
    EbpfUserSpaceExecutor, Error, ErrorKind, ExecutionScope,
    PreparedDeviceRuntime, VerilogEmulator, hybrid::ExecutionIdentity,
};
#[cfg(feature = "jit")]
use crate::{NativeRegionExecutor, native_region::NativeCacheCheckpoint};

#[cfg(test)]
use self::defaults::local_target_cost;

const KERNEL_PACKET_BYTES_PER_VISIT: u64 = 64;
const KERNEL_PACKET_NS_PER_VISIT: u64 = 6_400_000;
const OFFLOAD_BANDWIDTH_BYTES_PER_SECOND: u64 = 10_000;
const PAPER_OFFLOAD_ELAPSED_NS: u64 = 18_935_000_000;
const PAPER_SYNC_LATENCY_NS: u64 = 6_148_000_000;
const PAPER_SYNC_SETUP_NS: u64 = 81_570_000_000;

/// The local FPGA contract used by automatic tier-one placement.
pub const AUTO_FPGA_TARGET: &str = FPGA_TARGET_NAMES[0];
/// Opaque inventory identity reserved for the in-process Verilog emulator.
pub const AUTO_VERILOG_EMULATOR_DEVICE: &str =
    polyasm_compiler::environment::INTERNAL_VERILOG_EMULATOR_DEVICE;

/// One actual target invocation made by the automatic region executor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendExecution {
    pub activation: polyasm_compiler::ActivationIdentity,
    pub block: u32,
    pub completed: bool,
    pub cycles: Option<u64>,
    pub device: Option<String>,
    pub function_index: u32,
    pub function: String,
    pub invocation_id: u64,
    pub plan_epoch: u64,
    pub region_sequence: u64,
    pub scope: ExecutionScope,
    pub target: Target,
}

/// Proof, cost, telemetry, and DRA inputs shared by planning and execution.
#[derive(Clone, Debug, Eq, PartialEq)]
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
    #[cfg(feature = "jit")]
    native: NativeRegionExecutor,
    #[cfg(feature = "jit")]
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
