//! Protocol-neutral ingestion for cloud metrics and Kubernetes DRA resources.

extern crate alloc;

pub mod dra;
pub mod kernel;
pub mod prometheus;
mod wire;

use alloc::vec::Vec;

use crate::environment::{
    ActivationTelemetrySample, DeviceInventory, DeviceResource, MetricOrigin,
    RegionTelemetrySample, TelemetrySample, TelemetrySnapshot,
};

/// A pull-based stream of normalized metric observations.
///
/// One source publishes three independent boundaries, drained in turn: the
/// target/device series every lane shares, the activation series that
/// separates kernel eBPF from user eBPF and one runtime generation from the
/// next, and the closed-region series bound to exact code, host and workload
/// identities. A collector that observes only the first implements
/// `next_sample` alone, and the other two boundaries are then empty.
pub trait MetricStream {
    type Error;

    /// Returns the next activation-scoped sample, or `None` at the boundary.
    fn next_activation_sample(
        &mut self,
    ) -> ::core::result::Result<Option<ActivationTelemetrySample>, Self::Error>
    {
        Ok(None)
    }

    /// Returns the next closed-region sample, or `None` at the boundary.
    fn next_region_sample(
        &mut self,
    ) -> ::core::result::Result<Option<RegionTelemetrySample>, Self::Error>
    {
        Ok(None)
    }

    /// Returns the next sample, or `None` at the current snapshot boundary.
    fn next_sample(
        &mut self,
    ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error>;
}

/// A pull-based stream of normalized Kubernetes DRA resources.
pub trait DeviceStream {
    type Error;

    /// Returns the next resource, or `None` at the current snapshot boundary.
    fn next_device(
        &mut self,
    ) -> ::core::result::Result<Option<DeviceResource>, Self::Error>;
}

/// Collects one bounded metric stream into the planner's unified snapshot.
///
/// Every boundary is drained before any of them is published, so a source
/// that fails part way through never leaves a half-collected snapshot.
pub fn collect_metrics<S>(
    snapshot: &mut TelemetrySnapshot,
    source: &mut S,
) -> ::core::result::Result<(), S::Error>
where
    S: MetricStream,
{
    let mut samples = Vec::new();
    while let Some(sample) = source.next_sample()? {
        samples.push(sample);
    }
    let mut activation_samples = Vec::new();
    while let Some(sample) = source.next_activation_sample()? {
        activation_samples.push(sample);
    }
    let mut region_samples = Vec::new();
    while let Some(sample) = source.next_region_sample()? {
        region_samples.push(sample);
    }
    for sample in samples {
        snapshot.push(sample);
    }
    for sample in activation_samples {
        snapshot.push_activation(sample);
    }
    for sample in region_samples {
        snapshot.push_region(sample);
    }
    Ok(())
}

/// Collects one bounded DRA stream into the heterogeneous inventory.
pub fn collect_devices<S>(
    inventory: &mut DeviceInventory,
    source: &mut S,
) -> ::core::result::Result<(), S::Error>
where
    S: DeviceStream,
{
    let mut devices = Vec::new();
    while let Some(device) = source.next_device()? {
        devices.push(device);
    }
    for device in devices {
        inventory.insert(device);
    }
    Ok(())
}

macro_rules! origin_stream {
    ($name:ident, $origin:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Debug)]
        pub struct $name<S>(pub S);

        impl<S> MetricStream for $name<S>
        where
            S: MetricStream,
        {
            type Error = S::Error;

            origin_stream!(@stamp next_sample, TelemetrySample, $origin);
            origin_stream!(
                @stamp next_activation_sample,
                ActivationTelemetrySample,
                $origin
            );
            origin_stream!(
                @stamp next_region_sample,
                RegionTelemetrySample,
                $origin
            );
        }
    };
    (@stamp $method:ident, $sample:ident, $origin:ident) => {
        fn $method(
            &mut self,
        ) -> ::core::result::Result<Option<$sample>, Self::Error> {
            self.0.$method().map(|sample| {
                sample.map(|mut sample| {
                    sample.origin = MetricOrigin::$origin;
                    sample
                })
            })
        }
    };
}

origin_stream!(
    ExternalMetrics,
    External,
    "Marks normalized samples supplied by Prometheus or another external collector."
);
origin_stream!(
    KernelProbeMetrics,
    KernelProbe,
    "Marks normalized samples supplied from kprobe/eBPF observation below the runtime."
);
origin_stream!(
    RuntimeMetrics,
    Runtime,
    "Marks normalized samples measured directly by the PolyASM runtime."
);

/// An OpenTelemetry relay that deliberately preserves the source origin.
///
/// This type has no OpenTelemetry wire-format decoder. A collector must first
/// normalize its data through an external, kernel-probe, or runtime adapter;
/// the relay merely forwards those observations.
#[derive(Clone, Debug)]
pub struct OpenTelemetryRelay<S>(pub S);

macro_rules! relay_stream {
    ($method:ident, $sample:ident) => {
        #[inline]
        fn $method(
            &mut self,
        ) -> ::core::result::Result<Option<$sample>, Self::Error> {
            self.0.$method()
        }
    };
}

impl<S> MetricStream for OpenTelemetryRelay<S>
where
    S: MetricStream,
{
    type Error = S::Error;

    relay_stream!(next_sample, TelemetrySample);

    relay_stream!(next_activation_sample, ActivationTelemetrySample);

    relay_stream!(next_region_sample, RegionTelemetrySample);
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec, vec::Vec};
    use core::convert::Infallible;

    use crate::{
        capability::{
            AnalysisHints, Capability, CapabilityReport, FunctionAnalyzer,
        },
        cost::{
            CostModel, ExecutionCost, PlacementPlanner, TargetCost,
            TransferCost, Workload,
        },
        emit::verilog::FpgaBoard,
        environment::{
            DeviceClass, DeviceInventory, DeviceResource, DraClaim, MetricKind,
            MetricOrigin, PlacementEnvironment, TelemetrySample,
            TelemetrySnapshot,
        },
        graph::{BasicBlock, Function, Signature, Terminator},
        target::Target,
        telemetry::{
            DeviceStream, ExternalMetrics, KernelProbeMetrics, MetricStream,
            OpenTelemetryRelay, collect_devices, collect_metrics,
            dra::{
                Device as DraDevice, DeviceClass as DraDeviceClass,
                KubernetesDra, ResourceClaim, ResourceSlice,
            },
            kernel::KprobeRingBuffer,
            prometheus::PrometheusMetrics,
        },
    };

    struct Metrics(Vec<TelemetrySample>);

    impl MetricStream for Metrics {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(self.0.pop())
        }
    }

    struct Devices(Vec<DeviceResource>);

    impl DeviceStream for Devices {
        type Error = Infallible;

        fn next_device(
            &mut self,
        ) -> ::core::result::Result<Option<DeviceResource>, Self::Error>
        {
            Ok(self.0.pop())
        }
    }

    fn sample(origin: MetricOrigin) -> TelemetrySample {
        TelemetrySample {
            sequence: 1,
            origin,
            kind: MetricKind::ExecutionNsPerQuery,
            target: Target::Cuda,
            device: Some(String::from("gpu0")),
            value: 7,
        }
    }

    #[test]
    fn unifies_external_probe_and_relay_samples_without_otel_protocol() {
        let mut snapshot = TelemetrySnapshot::default();
        collect_metrics(
            &mut snapshot,
            &mut ExternalMetrics(Metrics(vec![sample(MetricOrigin::Runtime)])),
        )
        .unwrap();
        collect_metrics(
            &mut snapshot,
            &mut OpenTelemetryRelay(KernelProbeMetrics(Metrics(vec![sample(
                MetricOrigin::External,
            )]))),
        )
        .unwrap();
        assert_eq!(snapshot.samples()[0].origin, MetricOrigin::External);
        assert_eq!(snapshot.samples()[1].origin, MetricOrigin::KernelProbe);
    }

    #[test]
    fn collects_heterogeneous_dra_devices() {
        let mut inventory = DeviceInventory::default();
        let resources = [
            ("cxl0", DeviceClass::Cxl, Target::Cxl),
            ("dpu0", DeviceClass::Dpu, Target::Dpa),
            (
                "fpga0",
                DeviceClass::Fpga,
                Target::Verilog(String::from("a")),
            ),
            ("gpu0", DeviceClass::Gpu, Target::Cuda),
        ]
        .map(|(id, class, target)| {
            DeviceResource::new(id, class, vec![target])
        });
        collect_devices(&mut inventory, &mut Devices(resources.into()))
            .unwrap();
        assert_eq!(inventory.resources().len(), 4);
    }

    /// The four heterogeneous classes DRA advertises, cheapest lane first.
    const HETEROGENEOUS: [(&str, DeviceClass, u64); 4] = [
        ("fpga0", DeviceClass::Fpga, 10),
        ("gpu0", DeviceClass::Gpu, 20),
        ("dpu0", DeviceClass::Dpu, 30),
        ("cxl0", DeviceClass::Cxl, 40),
    ];

    /// The registered board the FPGA class of `HETEROGENEOUS` advertises.
    const BOARD: &str = "xilinx-zynq-7000-100mhz";

    fn heterogeneous_target(class: DeviceClass) -> Target {
        match class {
            DeviceClass::Cxl => Target::Cxl,
            DeviceClass::Dpu => Target::Dpa,
            DeviceClass::Fpga => Target::Verilog(String::from(BOARD)),
            DeviceClass::Gpu => Target::Cuda,
            DeviceClass::Cpu => Target::Wasm,
        }
    }

    /// Analyzes one trivial function under the machine hint of `BOARD`.
    ///
    /// The static, predictable hint kind is what makes `StaticClock` — and so
    /// the FPGA lane itself — provable, so a heterogeneous plan that reaches
    /// silicon starts here and not at any measurement.
    fn clocked_report(function: &Function) -> CapabilityReport {
        let report = FunctionAnalyzer
            .analyze(
                function,
                AnalysisHints {
                    machine_clock: Some(
                        FpgaBoard::from_target(BOARD).unwrap().clock(),
                    ),
                },
            )
            .unwrap();
        assert!(report.proves(Capability::StaticClock));
        assert!(report.proves(Capability::Verilog));
        assert!(report.static_cycles().is_some());
        report
    }

    fn heterogeneous_identity(id: &str) -> DraClaim {
        DraClaim {
            namespace: String::from("default"),
            name: String::from(id),
            uid: format!("claim-{id}"),
        }
    }

    /// Advertises and claims one opaque device of each heterogeneous class.
    fn claim_heterogeneous_devices(
        environment: &mut PlacementEnvironment,
        costs: &mut CostModel,
    ) -> KubernetesDra {
        let mut dra = KubernetesDra::default();
        for (id, class, ns_per_query) in HETEROGENEOUS {
            let target = heterogeneous_target(class);
            costs.insert(TargetCost {
                target: target.clone(),
                transfer: TransferCost::LOCAL,
                execute: ExecutionCost {
                    setup_ns: 0,
                    ns_per_query,
                },
            });
            let class_name = format!("example.io/{id}");
            dra.apply_device_class(DraDeviceClass {
                driver: String::from("example.io"),
                kind: class,
                name: class_name.clone(),
                targets: vec![target],
            })
            .unwrap();
            dra.apply_resource_slice(
                &mut environment.devices,
                ResourceSlice {
                    class_name: class_name.clone(),
                    devices: vec![DraDevice {
                        opaque_id: String::from(id),
                    }],
                    driver: String::from("example.io"),
                    node_name: Some(String::from("worker-a")),
                    pool: format!("pool-{id}"),
                    uid: format!("slice-{id}"),
                },
            )
            .unwrap();
            dra.prepare_claim(
                &mut environment.devices,
                &ResourceClaim {
                    class_name,
                    devices: vec![String::from(id)],
                    identity: heterogeneous_identity(id),
                },
            )
            .unwrap();
        }
        dra
    }

    #[test]
    fn every_dra_class_offloads_and_yields_to_the_next_when_withdrawn() {
        let mut function = Function::new("heterogeneous", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let report = clocked_report(&function);
        let mut costs = CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 100,
            },
        })
        .unwrap();
        let mut environment = PlacementEnvironment::local();
        let dra = claim_heterogeneous_devices(&mut environment, &mut costs);

        // Withdrawing the cheapest claim must expose the next class rather
        // than collapsing straight to the portable Wasm lane: an FPGA, a GPU,
        // a DPU and a CXL device are each an offload target on their own.
        for (id, class, ns_per_query) in HETEROGENEOUS {
            let placement = PlacementPlanner
                .plan_with_environment(
                    &report,
                    &costs,
                    Workload::queries(1),
                    &environment,
                )
                .unwrap();
            assert_eq!(placement.target, heterogeneous_target(class));
            assert_eq!(placement.device.as_deref(), Some(id));
            assert_eq!(placement.cost.total_ns, u128::from(ns_per_query));
            dra.unprepare_claim(
                &mut environment.devices,
                &heterogeneous_identity(id),
            )
            .unwrap();
        }
        let portable = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        assert_eq!(portable.target, Target::Wasm);
        assert_eq!(portable.device, None);
        assert_eq!(portable.cost.total_ns, 100);
    }

    #[test]
    fn a_runtime_hint_overlay_arrives_from_below_through_the_relay() {
        const KEY: u64 = 0x9e37_79b9_7f4a_7c15;

        let mut function = Function::new("hinted", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        function.runtime_hints.push(KEY);
        let report = clocked_report(&function);
        assert_eq!(report.runtime_hints(), [KEY]);

        let mut costs = CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 5,
            },
        })
        .unwrap();
        let mut environment = PlacementEnvironment::local();
        claim_heterogeneous_devices(&mut environment, &mut costs);
        assert_eq!(
            PlacementPlanner
                .plan_with_environment(
                    &report,
                    &costs,
                    Workload::queries(1),
                    &environment,
                )
                .unwrap()
                .target,
            Target::Wasm,
        );

        // The unpredictable, telemetry-driven hint kind: an observation keyed
        // by the function's own runtime hint, measured below the runtime and
        // relayed rather than spoken as a protocol, re-prices the FPGA lane.
        let observed = TelemetrySample {
            sequence: 2,
            origin: MetricOrigin::External,
            kind: MetricKind::RuntimeHint(KEY),
            target: heterogeneous_target(DeviceClass::Fpga),
            device: Some(String::from("fpga0")),
            value: 1,
        };
        let bytes = KprobeRingBuffer::encode(&observed).unwrap();
        collect_metrics(
            &mut environment.telemetry,
            &mut OpenTelemetryRelay(KprobeRingBuffer::decode(&bytes).unwrap()),
        )
        .unwrap();
        assert_eq!(
            environment.telemetry.samples().last().unwrap().origin,
            MetricOrigin::KernelProbe,
        );

        let hinted = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        assert_eq!(hinted.target, heterogeneous_target(DeviceClass::Fpga));
        assert_eq!(hinted.device.as_deref(), Some("fpga0"));
        assert_eq!(hinted.cost.total_ns, 1);

        // An observation keyed to a hint the function does not carry is not
        // its profile, so the same access must leave the plan untouched.
        let mut foreign = observed.clone();
        foreign.sequence = 3;
        foreign.kind = MetricKind::RuntimeHint(KEY ^ 1);
        foreign.value = 0;
        let bytes = KprobeRingBuffer::encode(&foreign).unwrap();
        collect_metrics(
            &mut environment.telemetry,
            &mut KernelProbeMetrics(KprobeRingBuffer::decode(&bytes).unwrap()),
        )
        .unwrap();
        assert_eq!(
            PlacementPlanner
                .plan_with_environment(
                    &report,
                    &costs,
                    Workload::queries(1),
                    &environment,
                )
                .unwrap(),
            hinted,
        );
    }

    #[test]
    fn external_kernel_and_dra_inputs_change_one_placement_environment() {
        let mut function = Function::new("cloud", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        let mut costs = CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 20,
            },
        })
        .unwrap();
        costs.insert(TargetCost {
            target: Target::Cuda,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 50,
            },
        });

        let mut environment = PlacementEnvironment::local();
        let mut dra = KubernetesDra::default();
        dra.apply_device_class(DraDeviceClass {
            driver: String::from("gpu.example.io"),
            kind: DeviceClass::Gpu,
            name: String::from("gpu.example.io/fast"),
            targets: vec![Target::Cuda],
        })
        .unwrap();
        dra.apply_resource_slice(
            &mut environment.devices,
            ResourceSlice {
                class_name: String::from("gpu.example.io/fast"),
                devices: vec![DraDevice {
                    opaque_id: String::from("opaque-gpu-a"),
                }],
                driver: String::from("gpu.example.io"),
                node_name: Some(String::from("worker-a")),
                pool: String::from("pool-a"),
                uid: String::from("slice-a"),
            },
        )
        .unwrap();
        let claim = ResourceClaim {
            class_name: String::from("gpu.example.io/fast"),
            devices: vec![String::from("opaque-gpu-a")],
            identity: DraClaim {
                namespace: String::from("default"),
                name: String::from("job"),
                uid: String::from("claim-a"),
            },
        };
        dra.prepare_claim(&mut environment.devices, &claim).unwrap();

        let mut external = PrometheusMetrics::decode(concat!(
            "polyasm_execution_ns_per_query{target=\"cuda\",",
            "device=\"opaque-gpu-a\",sequence=\"10\"} 5\n",
            "# EOF\n",
        ))
        .unwrap();
        collect_metrics(&mut environment.telemetry, &mut external).unwrap();
        let accelerated = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        assert_eq!(accelerated.target, Target::Cuda);
        assert_eq!(accelerated.device.as_deref(), Some("opaque-gpu-a"));
        assert_eq!(accelerated.cost.total_ns, 5);

        let unavailable = TelemetrySample {
            sequence: 11,
            origin: MetricOrigin::External,
            kind: MetricKind::Available,
            target: Target::Cuda,
            device: Some(String::from("opaque-gpu-a")),
            value: 0,
        };
        let bytes = KprobeRingBuffer::encode(&unavailable).unwrap();
        let mut relay =
            OpenTelemetryRelay(KprobeRingBuffer::decode(&bytes).unwrap());
        collect_metrics(&mut environment.telemetry, &mut relay).unwrap();
        assert_eq!(
            environment.telemetry.samples().last().unwrap().origin,
            MetricOrigin::KernelProbe
        );
        let fallback = PlacementPlanner
            .plan_with_environment(
                &report,
                &costs,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        assert_eq!(fallback.target, Target::Wasm);
        assert_eq!(fallback.cost.total_ns, 20);
    }
}
