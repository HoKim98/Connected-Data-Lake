#![feature(core_float_math)]
#![no_std]
#[cfg(all(feature = "runtime-interpreter", feature = "runtime-jit"))]
compile_error!("polytime-runtime accepts exactly one of `interpreter` and `jit`");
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
#[cfg(feature = "compiler-device")]
mod device;
mod direct;
#[cfg(feature = "compiler-ebpf")]
mod ebpf;
#[cfg(feature = "compiler-feedback")]
mod feedback;
#[cfg(feature = "compiler-hybrid")]
mod hybrid;
#[cfg(feature = "runtime-interpreter")]
mod interpreter;
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    mod jit;
}
::polyasm_format::polyasm_supported_host! { all()
    pub use ::polytime_portable::linux;
}
mod loopback;
mod memory;
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    mod native_region;
}
mod portable;
#[cfg(feature = "compiler-graph")]
mod static_transfer;
#[cfg(feature = "compiler-verilog")]
mod verilog;
::polyasm_format::polyasm_supported_host! { all()
    pub(crate) use ::polytime_portable::virtual_memory;
}
#[cfg(feature = "compiler-wasm")]
mod wasm;
pub(crate) use ::polytime_portable::{error, fixed, limits, syscall, value};
#[cfg(feature = "compiler-graph")]
pub use polytime_compiler::{
    ActivationIdentity, ActivationTelemetrySample, CandidateAvailability,
    DemandEvidence, GlobalPlacementEvidence, MeasuredDemandSnapshot,
    MeasuredRegionCounter, MetricStream, ModuleId, RegionTelemetryIdentity,
    RegionTelemetrySample, Workload, WorkloadGeometry,
    environment::PlacementEnvironment,
};
#[cfg(feature = "runtime-interpreter")]
pub use self::interpreter::Interpreter;
pub use self::{
    direct::{
        DirectHost, DirectTransfer, TransferDescriptor, TransferDirection,
    },
    error::{Error, ErrorKind, Result},
    fixed::{FixedMemory, GuestMemory, MemoryLayout},
    limits::Limits,
    loopback::LoopbackHost,
    memory::{DefaultMemory, LINEAR_MEMORY_BASE, LinearMemory, PAGE_SIZE},
    portable::{
        HostAdapter as PortableHostAdapter,
        PORTABLE_MAX_MEMORY_PAGES,
        PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES, PolytimeWork,
        PolytimeWorkTemplate, PolytimeWorkModule, PortableArtifact,
        PortableGuestMemory, PortableHost, PortableInstance, PortableLane,
        UnsupportedPortableHost, WorkHost,
    },
    syscall::{Host, SyscallBuffer, SyscallRequest, UnsupportedHost},
    value::Value,
};
#[cfg(feature = "runtime-jit")]
pub use ::polytime_jit::portable::native::set_inline_instruction_limit as set_jit_inline_instruction_limit;
#[cfg(feature = "compiler-graph")]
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
::polyasm_format::polyasm_supported_host! { all(feature = "host-pinned-memory")
    pub use self::memory::PinnedMemory;
}
::polyasm_format::polyasm_supported_host! { all(feature = "compiler-cranelift")
    pub use self::jit::JitFunction;
    pub use self::native_region::NativeRegionExecutor;
}
