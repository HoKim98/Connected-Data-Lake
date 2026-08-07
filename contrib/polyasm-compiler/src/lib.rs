#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate polyasm;
pub extern crate wasm_direct_core;

#[cfg(feature = "cranelift")]
pub mod bridge;
pub mod capability;
pub mod cost;
#[cfg(feature = "cranelift")]
mod elf;
pub mod emit;
pub mod environment;
pub mod error;
pub mod feedback;
pub mod graph;
pub mod lower;
#[cfg(feature = "cranelift")]
pub mod native;
pub mod partition;
pub mod performance;
pub mod target;
pub mod telemetry;

#[cfg(feature = "cranelift")]
pub use self::bridge::{CraneliftBridge, ValidatedClif};
pub use self::{
    capability::{
        Always, AnalysisHints, Capability, CapabilityReport, FunctionAnalyzer,
        Verified,
    },
    cost::{
        BuiltinCost, Cost, CostModel, PaperIndis2026, Placement,
        PlacementPlanner, SteadyState, Workload,
    },
    environment::{DeviceInventory, PlacementEnvironment, TelemetrySnapshot},
    error::{Error, ErrorKind, Result},
    feedback::{
        MAX_RUNTIME_PROFILES, MAX_RUNTIME_SAMPLES_PER_EPOCH,
        RuntimeFeedbackError, RuntimeFeedbackUpdate, RuntimeHintFeedback,
        RuntimeProfile,
    },
    graph::{Function, Module},
    lower::{lower_function, lower_module},
    partition::{GraphPartitioner, GraphPlan, Region},
    target::Target,
    telemetry::{
        DeviceStream, MetricStream, collect_devices, collect_metrics,
        dra::{
            Device as DraDevice, DeviceClass as DraDeviceClass, DraError,
            KubernetesDra, ResourceClaim, ResourceSlice,
        },
        kernel::{
            KPROBE_RECORD_MAGIC, KPROBE_RECORD_VERSION, KernelRecordError,
            KernelRecordErrorKind, KprobeRingBuffer,
        },
        prometheus::{PrometheusError, PrometheusErrorKind, PrometheusMetrics},
    },
};
