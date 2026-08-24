#![feature(core_float_math)]
#![no_std]

#[cfg(all(
    any(feature = "jit", feature = "pinned-memory"),
    not(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))
))]
compile_error!(
    "PolyASM runtime features `jit` or `pinned-memory` require Linux on \
     x86_64, aarch64, or riscv64"
);

extern crate alloc;

pub extern crate polyasm;
#[cfg(feature = "compiler")]
pub extern crate polyasm_compiler;
pub extern crate wasm_direct_core;

#[cfg(feature = "compiler")]
mod auto;
#[cfg(feature = "compiler")]
mod device;
mod direct;
#[cfg(feature = "compiler")]
mod ebpf;
mod error;
#[cfg(feature = "compiler")]
mod feedback;
mod fixed;
#[cfg(feature = "compiler")]
mod hybrid;
mod interpreter;
#[cfg(all(
    feature = "jit",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
mod jit;
mod limits;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub mod linux;
mod loopback;
mod memory;
#[cfg(all(
    feature = "jit",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
mod native_region;
mod portable;
#[cfg(feature = "compiler")]
mod static_transfer;
mod syscall;
mod value;
#[cfg(feature = "compiler")]
mod verilog;
#[cfg(all(
    any(feature = "jit", feature = "pinned-memory"),
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
mod virtual_memory;
#[cfg(feature = "compiler")]
mod wasm;

pub use self::{
    direct::{
        DirectHost, DirectTransfer, TransferDescriptor, TransferDirection,
    },
    error::{Error, ErrorKind, Result},
    fixed::{FixedMemory, GuestMemory, MemoryLayout},
    interpreter::Interpreter,
    limits::Limits,
    loopback::LoopbackHost,
    memory::{DefaultMemory, LINEAR_MEMORY_BASE, LinearMemory, PAGE_SIZE},
    portable::{
        HostAdapter as PortableHostAdapter, PORTABLE_MAX_MEMORY_PAGES,
        PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES, PolyasmWork,
        PolyasmWorkModule, PolyasmWorkTemplate, PortableArtifact,
        PortableGuestMemory, PortableHost, PortableInstance,
        UnsupportedPortableHost, WorkHost,
    },
    syscall::{Host, SyscallBuffer, SyscallRequest, UnsupportedHost},
    value::Value,
};

#[cfg(feature = "compiler")]
pub use self::{
    auto::{
        AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement,
        BackendExecution, Tier1RegionExecutor, local_host_bound_environment,
        local_host_identity,
    },
    device::{DeviceExecution, DevicePreparation, PreparedDeviceRuntime},
    ebpf::{EbpfFixedMemoryExecutor, EbpfUserSpaceExecutor},
    feedback::{AdaptiveError, AdaptiveUpdate, RuntimeOptimizer},
    hybrid::{
        ExecutionIdentity, ExecutionScope, ExecutionStats, FallbackEngine,
        HybridExecutor, LaneMeasurement, LaneMeasurements, MonotonicClock,
        RegionContext, RegionExecution, RegionExecutor, RegionFailurePolicy,
        RegionPreparation, RegionRoute, UnsupportedRegionExecutor,
        publish_lane_measurements,
    },
    portable::{
        WorkDemand, WorkExecutionEvidence, WorkExecutionSummary,
        WorkInvocationEvidence, WorkLaneReceipt, WorkOutputIdentity,
        WorkOutputKind, WorkOutputReceipt, WorkPollDemand,
        WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,
        WorkSelectedOutputReceipt,
    },
    static_transfer::StaticTransferArtifact,
    verilog::{VerilogEmulator, VerilogExecution},
    wasm::{
        WasmArtifact, WasmExecutionProfile, WasmMemoryProtection,
        WasmProtectionPlan,
    },
};

#[cfg(feature = "compiler")]
pub use polyasm_compiler::{
    ActivationIdentity, ActivationTelemetrySample, CandidateAvailability,
    DemandEvidence, GlobalPlacementEvidence, MeasuredDemandSnapshot,
    MeasuredRegionCounter, MetricStream, ModuleDigest, RegionTelemetryIdentity,
    RegionTelemetrySample, Workload, WorkloadGeometry,
};

#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub use self::memory::PinnedMemory;

#[cfg(all(
    feature = "jit",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub use self::jit::JitFunction;
#[cfg(all(
    feature = "jit",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub use self::native_region::NativeRegionExecutor;
