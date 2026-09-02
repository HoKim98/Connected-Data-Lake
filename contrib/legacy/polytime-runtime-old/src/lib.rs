#![no_std]
#[cfg(all(feature = "runtime-interpreter", feature = "runtime-jit"))]
compile_error!(
    "polytime-runtime accepts exactly one of `interpreter` and `jit`"
);
::polyasm_format::polyasm_supported_host! {
    all(any(feature = "compiler-cranelift", feature = "host-pinned-memory")) not()
    compile_error!(
        "PolyASM runtime features `jit` or `pinned-memory` require Linux on \
         x86_64, aarch64, or riscv64"
    );
}
extern crate alloc;
pub extern crate polyasm;
#[cfg(feature = "compiler-graph")]
pub extern crate polytime_compiler;
pub extern crate wasm_direct_core;
#[cfg(feature = "compiler-auto")]
mod auto;
mod consts;
#[cfg(feature = "compiler-device")]
mod device;
mod direct;
#[cfg(feature = "compiler-ebpf")]
mod ebpf;
#[cfg(feature = "compiler-feedback")]
mod feedback;
mod global;
#[cfg(feature = "compiler-hybrid")]
mod hybrid;
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    mod jit;
}
::polyasm_format::polyasm_supported_host! { all()
    pub use ::polytime_machine_host::linux;
}
mod loopback;
mod memory;
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    mod native_region;
}
mod plugin;
mod portable;
#[cfg(feature = "compiler-graph")]
mod static_transfer;
#[cfg(feature = "compiler-verilog")]
mod verilog;
::polyasm_format::polyasm_supported_host! { all()
    pub use ::polytime_machine_host::virtual_memory;
}
#[cfg(feature = "compiler-wasm")]
mod wasm;
#[cfg(feature = "runtime-jit")]
pub use ::polytime_jit::portable::native::LoweringOptions as JitLoweringOptions;
/// The invocation budget a caller arms an instance with.
///
/// Re-exported because a caller that builds an executor has to name the type
/// to call `set_limits`, and reaching into the module that declares it would
/// make the budget look like a detail of the portable lane rather than a
/// property of the instance every lane shares.
pub use ::polytime_machine_host::Limits;

/// The failure a running guest answers, with the record and the program
/// counter it happened at.
///
/// Read from `polytime-core`, which is where the linker and the decoder that
/// raise it live. One declaration serves the whole path a `.poly` takes, so a
/// refusal the decoder raised and one the machine raised are the same type
/// and compare as one.
pub(crate) use ::polytime_core::portable::error;

pub(crate) use ::polytime_machine_host::{limits, value};

pub(crate) mod fixed;
pub(crate) mod syscall;
#[cfg(feature = "compiler-graph")]
pub use polytime_compiler::{
    ActivationIdentity, ActivationTelemetrySample, CandidateAvailability,
    DemandEvidence, GlobalPlacementEvidence, MeasuredDemandSnapshot,
    MeasuredRegionCounter, MetricStream, ModuleId, RegionTelemetryIdentity,
    RegionTelemetrySample, Workload, WorkloadGeometry,
    environment::PlacementEnvironment,
};

/// The automatic placement lane's public names.
///
/// This re-export and every one below it carries the gate of the module it
/// names, not the gate of the lane they all belong to. Every `compiler-*`
/// lane implies `compiler-graph`, so one shared `compiler-graph` gate here
/// would publish names out of modules that are still compiled out.
#[cfg(feature = "compiler-auto")]
pub use self::auto::{
    AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement,
    BackendExecution, Tier1RegionExecutor, local_host_bound_environment,
    local_host_identity,
};
#[cfg(feature = "compiler-device")]
pub use self::device::{
    DeviceExecution, DevicePreparation, PreparedDeviceRuntime,
};
#[cfg(feature = "compiler-ebpf")]
pub use self::ebpf::{EbpfFixedMemoryExecutor, EbpfUserSpaceExecutor};
#[cfg(feature = "compiler-feedback")]
pub use self::feedback::{AdaptiveError, AdaptiveUpdate, RuntimeOptimizer};
#[cfg(feature = "compiler-hybrid")]
pub use self::hybrid::{
    ExecutionIdentity, ExecutionScope, ExecutionStats, FallbackEngine,
    HybridExecutor, LaneMeasurement, LaneMeasurements, MonotonicClock,
    RegionContext, RegionExecution, RegionExecutor, RegionFailurePolicy,
    RegionPreparation, RegionRoute, UnsupportedRegionExecutor,
    publish_lane_measurements,
};
#[cfg(feature = "compiler-graph")]
pub use self::portable::{
    WorkDemand, WorkExecutionEvidence, WorkExecutionSummary,
    WorkInvocationEvidence, WorkLaneReceipt, WorkOutputIdentity,
    WorkOutputKind, WorkOutputReceipt, WorkPollDemand,
    WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,
    WorkSelectedOutputReceipt,
};
#[cfg(feature = "compiler-graph")]
pub use self::static_transfer::StaticTransferArtifact;
#[cfg(feature = "compiler-verilog")]
pub use self::verilog::{VerilogEmulator, VerilogExecution};
#[cfg(feature = "compiler-wasm")]
pub use self::wasm::{
    WasmArtifact, WasmExecutionProfile, WasmMemoryProtection,
    WasmProtectionPlan,
};
pub use self::{
    direct::{
        DirectHost, DirectTransfer, TransferDescriptor, TransferDirection,
    },
    error::{Error, ErrorKind, Result},
    fixed::{FixedMemory, GuestMemory, MemoryLayout},
    loopback::LoopbackHost,
    memory::{DefaultMemory, LINEAR_MEMORY_BASE, LinearMemory, PAGE_SIZE},
    plugin::{ChainPlugin, Plugin, SelectedPlugin},
    portable::{
        HostAdapter as PortableHostAdapter, PORTABLE_MAX_MEMORY_PAGES,
        PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES, PolytimeWork,
        PolytimeWorkModule, PolytimeWorkTemplate, PortableArtifact,
        PortableGuestMemory, PortableHost, PortableInstance, PortableLane,
        UnsupportedPortableHost, WorkHost,
    },
    syscall::{Host, SyscallBuffer, SyscallRequest, UnsupportedHost},
    value::Value,
};
::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    pub use self::memory::PinnedMemory;
}
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    pub use self::jit::JitFunction;
    pub use self::native_region::NativeRegionExecutor;
}
