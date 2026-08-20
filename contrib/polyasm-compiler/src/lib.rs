#![no_std]

extern crate alloc;

pub extern crate polyasm;
pub extern crate wasm_direct_core;

pub mod bridge;
pub mod capability;
pub mod closed_calls;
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
mod normalize;
pub mod partition;
pub mod performance;
pub mod placement;
pub mod target;
pub mod telemetry;

pub use self::{
    bridge::{CraneliftBridge, ValidatedClif},
    capability::{
        AnalysisHints, Capability, CapabilityReport, FunctionAnalyzer, Verified,
    },
    closed_calls::specialize_closed_calls,
    cost::{
        ActivationIdentity, AdditiveCost, BuiltinCost, Cost, CostEquation,
        CostModel, LaneTargetCost, PaperEquationEvidence, PaperIndis2026,
        Placement, PlacementCandidate, PlacementPlanner,
        RegionalExecutionAccounting, SharedActivationCost, SteadyState,
        TransferMode, Workload,
    },
    environment::{
        ActivationTelemetrySample, DeviceInventory, PlacementEnvironment,
        RegionTelemetryIdentity, RegionTelemetrySample, TelemetrySnapshot,
    },
    error::{Error, ErrorKind, Result},
    feedback::{
        MAX_RUNTIME_PROFILES, MAX_RUNTIME_SAMPLES_PER_EPOCH,
        MeasuredDemandSnapshot, MeasuredRegionCounter, ModuleDigest,
        RuntimeFeedbackError, RuntimeFeedbackUpdate, RuntimeHintFeedback,
        RuntimeProfile, WorkloadGeometry,
    },
    graph::{Function, Module},
    lower::{lower_function, lower_module, lower_module_with_block_starts},
    partition::{
        GraphPartitioner, GraphPlan, Region, apply_measured_region_counters,
    },
    placement::{
        CandidateAvailability, CandidateAvailabilityReason, DemandEvidence,
        DemandRoot, DemandRootProvenance, ExecutionLane,
        GlobalPlacementConstraints, GlobalPlacementEvidence,
        GlobalPlacementProof, GlobalSelection, GuestCandidateGraphs,
        GuestPlacement, GuestPlacementPlanner, RegionAssignment,
        root_multiset_digest, validate_measured_root_counters,
    },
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
pub use polyasm::property::Always;
