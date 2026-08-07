//! Protocol-neutral ingestion for cloud metrics and Kubernetes DRA resources.

extern crate alloc;

use alloc::vec::Vec;

use crate::environment::{
    DeviceInventory, DeviceResource, MetricOrigin, TelemetrySample,
    TelemetrySnapshot,
};

pub mod dra;
pub mod kernel;
pub mod prometheus;
mod wire;

/// A pull-based stream of normalized metric observations.
pub trait MetricStream {
    type Error;

    /// Returns the next sample, or `None` at the current snapshot boundary.
    fn next_sample(
        &mut self,
    ) -> core::result::Result<Option<TelemetrySample>, Self::Error>;
}

/// A pull-based stream of normalized Kubernetes DRA resources.
pub trait DeviceStream {
    type Error;

    /// Returns the next resource, or `None` at the current snapshot boundary.
    fn next_device(
        &mut self,
    ) -> core::result::Result<Option<DeviceResource>, Self::Error>;
}

/// Collects one bounded metric stream into the planner's unified snapshot.
pub fn collect_metrics<S>(
    snapshot: &mut TelemetrySnapshot,
    source: &mut S,
) -> core::result::Result<(), S::Error>
where
    S: MetricStream,
{
    let mut samples = Vec::new();
    while let Some(sample) = source.next_sample()? {
        samples.push(sample);
    }
    for sample in samples {
        snapshot.push(sample);
    }
    Ok(())
}

/// Collects one bounded DRA stream into the heterogeneous inventory.
pub fn collect_devices<S>(
    inventory: &mut DeviceInventory,
    source: &mut S,
) -> core::result::Result<(), S::Error>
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

            fn next_sample(
                &mut self,
            ) -> core::result::Result<Option<TelemetrySample>, Self::Error>
            {
                self.0.next_sample().map(|sample| {
                    sample.map(|mut sample| {
                        sample.origin = MetricOrigin::$origin;
                        sample
                    })
                })
            }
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

impl<S> MetricStream for OpenTelemetryRelay<S>
where
    S: MetricStream,
{
    type Error = S::Error;

    #[inline]
    fn next_sample(
        &mut self,
    ) -> core::result::Result<Option<TelemetrySample>, Self::Error> {
        self.0.next_sample()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use core::convert::Infallible;

    use super::{
        DeviceStream, ExternalMetrics, KernelProbeMetrics, MetricStream,
        OpenTelemetryRelay, collect_devices, collect_metrics,
        dra::{
            Device as DraDevice, DeviceClass as DraDeviceClass, KubernetesDra,
            ResourceClaim, ResourceSlice,
        },
        kernel::KprobeRingBuffer,
        prometheus::PrometheusMetrics,
    };
    use crate::{
        capability::{AnalysisHints, FunctionAnalyzer},
        cost::{
            CostModel, ExecutionCost, PlacementPlanner, TargetCost,
            TransferCost, Workload,
        },
        environment::{
            DeviceClass, DeviceInventory, DeviceResource, DraClaim, MetricKind,
            MetricOrigin, PlacementEnvironment, TelemetrySample,
            TelemetrySnapshot,
        },
        graph::{BasicBlock, Function, Signature, Terminator},
        target::Target,
    };

    struct Metrics(Vec<TelemetrySample>);

    impl MetricStream for Metrics {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(self.0.pop())
        }
    }

    struct Devices(Vec<DeviceResource>);

    impl DeviceStream for Devices {
        type Error = Infallible;

        fn next_device(
            &mut self,
        ) -> core::result::Result<Option<DeviceResource>, Self::Error> {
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
