extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{cost::TargetCost, target::Target};

/// A heterogeneous cloud-native device class.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeviceClass {
    Cpu,
    Cxl,
    Dpu,
    Fpga,
    Gpu,
}

/// An opaque Kubernetes Dynamic Resource Allocation claim identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DraClaim {
    pub namespace: String,
    pub name: String,
    pub uid: String,
}

/// One available heterogeneous device advertised by a DRA-aware inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceResource {
    pub id: String,
    pub class: DeviceClass,
    pub claim: Option<DraClaim>,
    pub targets: Vec<Target>,
    pub available: bool,
}

impl DeviceResource {
    /// Creates an available resource with explicit compiler targets.
    pub fn new(
        id: impl Into<String>,
        class: DeviceClass,
        targets: Vec<Target>,
    ) -> Self {
        Self {
            id: id.into(),
            class,
            claim: None,
            targets,
            available: true,
        }
    }

    /// Attaches an opaque DRA claim.
    #[inline]
    pub fn with_claim(mut self, claim: DraClaim) -> Self {
        self.claim = Some(claim);
        self
    }
}

/// A deterministic inventory of devices available to one placement scope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceInventory {
    devices: Vec<DeviceResource>,
}

impl DeviceInventory {
    /// Returns one resource by its opaque identity.
    #[inline]
    pub fn resource(&self, id: &str) -> Option<&DeviceResource> {
        self.devices.iter().find(|device| device.id == id)
    }

    /// Inserts or replaces a device, preserving stable ID order.
    pub fn insert(&mut self, device: DeviceResource) {
        if let Some(existing) = self
            .devices
            .iter_mut()
            .find(|existing| existing.id == device.id)
        {
            *existing = device;
        } else {
            self.devices.push(device);
        }
        self.devices.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    }

    /// Removes and returns one resource by its opaque identity.
    pub fn remove(&mut self, id: &str) -> Option<DeviceResource> {
        let index = self.devices.iter().position(|device| device.id == id)?;
        Some(self.devices.remove(index))
    }

    /// Returns all resources in deterministic ID order.
    #[inline]
    pub fn resources(&self) -> &[DeviceResource] {
        &self.devices
    }

    pub(crate) fn resource_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut DeviceResource> {
        self.devices.iter_mut().find(|device| device.id == id)
    }

    pub(crate) fn matching<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Iterator<Item = &'a DeviceResource> {
        let class = target_device_class(target);
        self.devices.iter().filter(move |device| {
            device.available
                && (device.targets.iter().any(|candidate| candidate == target)
                    || device.class == class && device.targets.is_empty())
        })
    }
}

/// Protocol-neutral metric provenance.
///
/// Prometheus-like systems feed `External`; kprobe/eBPF feeds
/// `KernelProbe`. OpenTelemetry may relay either source but is deliberately
/// not encoded as a compiler protocol.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MetricOrigin {
    External,
    KernelProbe,
    Runtime,
}

/// A cost or availability measurement understood by the planner.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MetricKind {
    Available,
    BandwidthBytesPerSecond,
    ExecutionNsPerQuery,
    ExecutionSetupNs,
    RuntimeHint(u64),
    TransferLatencyNsPerQuery,
    TransferSetupNs,
}

/// One ordered protocol-neutral telemetry observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TelemetrySample {
    pub sequence: u64,
    pub origin: MetricOrigin,
    pub kind: MetricKind,
    pub target: Target,
    pub device: Option<String>,
    pub value: u64,
}

/// Unified metrics from external collectors, kernel probes, and runtime data.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TelemetrySnapshot {
    samples: Vec<TelemetrySample>,
}

impl TelemetrySnapshot {
    /// Appends an observation. Querying always selects the greatest sequence.
    pub fn push(&mut self, sample: TelemetrySample) {
        self.samples.push(sample);
    }

    /// Replaces the latest value in one metric series when `sample` is newer.
    ///
    /// A series is identified without its transport provenance so external,
    /// kernel-probe, and runtime collectors converge on one planner input.
    pub fn update(&mut self, sample: TelemetrySample) -> bool {
        let latest = self
            .samples
            .iter()
            .enumerate()
            .filter(|(_, existing)| {
                existing.kind == sample.kind
                    && existing.target == sample.target
                    && existing.device == sample.device
            })
            .max_by_key(|(_, existing)| existing.sequence)
            .map(|(index, _)| index);
        match latest {
            Some(index) if self.samples[index].sequence >= sample.sequence => {
                false
            }
            Some(index) => {
                self.samples[index] = sample;
                true
            }
            None => {
                self.samples.push(sample);
                true
            }
        }
    }

    /// Returns all raw observations without binding to a transport protocol.
    #[inline]
    pub fn samples(&self) -> &[TelemetrySample] {
        &self.samples
    }

    pub(crate) fn available(
        &self,
        target: &Target,
        device: Option<&str>,
    ) -> bool {
        self.latest(target, device, MetricKind::Available)
            .is_none_or(|value| value != 0)
    }

    pub(crate) fn overlay(
        &self,
        cost: &TargetCost,
        device: Option<&str>,
        runtime_hints: &[u64],
    ) -> TargetCost {
        macro_rules! metric {
            ($output:ident, $kind:ident => $($field:ident).+
                $(, $wrap:ident)?) => {
                if let Some(value) =
                    self.latest(&cost.target, device, MetricKind::$kind)
                {
                    $output$(.$field)+ = metric!(@value value $(, $wrap)?);
                }
            };
            (@value $value:ident) => { $value };
            (@value $value:ident, $wrap:ident) => { $wrap($value) };
        }

        let mut output = cost.clone();
        metric!(output, TransferSetupNs => transfer.setup_ns);
        metric!(
            output,
            TransferLatencyNsPerQuery => transfer.latency_ns_per_query
        );
        metric!(
            output,
            BandwidthBytesPerSecond => transfer.bandwidth_bytes_per_second,
            Some
        );
        metric!(output, ExecutionSetupNs => execute.setup_ns);
        metric!(output, ExecutionNsPerQuery => execute.ns_per_query);
        if let Some(value) =
            self.latest_runtime(&cost.target, device, runtime_hints)
        {
            output.execute.ns_per_query = value;
        }
        output
    }

    fn latest_runtime(
        &self,
        target: &Target,
        device: Option<&str>,
        keys: &[u64],
    ) -> Option<u64> {
        self.samples
            .iter()
            .filter(|sample| {
                Self::matches_scope(sample, target, device)
                    && matches!(
                        sample.kind,
                        MetricKind::RuntimeHint(key) if keys.contains(&key)
                    )
            })
            .max_by_key(|sample| sample.sequence)
            .map(|sample| sample.value)
    }

    fn latest(
        &self,
        target: &Target,
        device: Option<&str>,
        kind: MetricKind,
    ) -> Option<u64> {
        self.samples
            .iter()
            .filter(|sample| {
                Self::matches_scope(sample, target, device)
                    && sample.kind == kind
            })
            .max_by_key(|sample| sample.sequence)
            .map(|sample| sample.value)
    }

    fn matches_scope(
        sample: &TelemetrySample,
        target: &Target,
        device: Option<&str>,
    ) -> bool {
        sample.target == *target
            && match (&sample.device, device) {
                (Some(sample), Some(device)) => sample == device,
                (None, _) => true,
                (Some(_), None) => false,
            }
    }
}

/// Device and telemetry inputs for one placement decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementEnvironment {
    pub devices: DeviceInventory,
    pub telemetry: TelemetrySnapshot,
    pub host_available: bool,
}

impl PlacementEnvironment {
    /// A local environment with the current CPU available.
    pub const fn local() -> Self {
        Self {
            devices: DeviceInventory {
                devices: Vec::new(),
            },
            telemetry: TelemetrySnapshot {
                samples: Vec::new(),
            },
            host_available: true,
        }
    }

    pub(crate) fn candidates<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Iterator<Item = Option<&'a str>> {
        let host = (target_device_class(target) == DeviceClass::Cpu
            && self.host_available)
            .then_some(None)
            .into_iter();
        host.chain(
            self.devices
                .matching(target)
                .map(|device| Some(device.id.as_str())),
        )
    }
}

impl Default for PlacementEnvironment {
    fn default() -> Self {
        Self::local()
    }
}

pub(crate) fn target_device_class(target: &Target) -> DeviceClass {
    match target {
        Target::Wasm
        | Target::Rust
        | Target::Ebpf
        | Target::Xdp
        | Target::Native(_) => DeviceClass::Cpu,
        Target::Cxl => DeviceClass::Cxl,
        Target::Verilog(_) => DeviceClass::Fpga,
        Target::Cuda | Target::Ptx | Target::LlvmBridge => DeviceClass::Gpu,
        Target::Dpa | Target::P4 => DeviceClass::Dpu,
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::{
        DeviceClass, DeviceInventory, DeviceResource, DraClaim, MetricKind,
        MetricOrigin, TelemetrySample, TelemetrySnapshot,
    };
    use crate::target::Target;

    #[test]
    fn selects_dra_device_and_latest_protocol_neutral_metric() {
        let mut devices = DeviceInventory::default();
        devices.insert(
            DeviceResource::new("gpu0", DeviceClass::Gpu, vec![Target::Cuda])
                .with_claim(DraClaim {
                    namespace: String::from("default"),
                    name: String::from("gpu"),
                    uid: String::from("1"),
                }),
        );
        devices.insert(DeviceResource::new("cxl0", DeviceClass::Cxl, vec![]));
        assert_eq!(devices.matching(&Target::Cuda).next().unwrap().id, "gpu0");
        assert_eq!(devices.matching(&Target::Cxl).next().unwrap().id, "cxl0");

        let mut telemetry = TelemetrySnapshot::default();
        for sequence in [1, 2] {
            telemetry.push(TelemetrySample {
                sequence,
                origin: if sequence == 1 {
                    MetricOrigin::External
                } else {
                    MetricOrigin::KernelProbe
                },
                kind: MetricKind::ExecutionNsPerQuery,
                target: Target::Cuda,
                device: Some(String::from("gpu0")),
                value: 10 / sequence,
            });
        }
        assert_eq!(
            telemetry.latest(
                &Target::Cuda,
                Some("gpu0"),
                MetricKind::ExecutionNsPerQuery
            ),
            Some(5)
        );
    }

    #[test]
    fn runtime_hint_is_keyed_by_target_and_device() {
        let mut telemetry = TelemetrySnapshot::default();
        for (sequence, key, device, value) in [
            (1, 7, "gpu0", 30),
            (2, 7, "gpu0", 12),
            (3, 8, "gpu0", 1),
            (4, 7, "gpu1", 2),
        ] {
            telemetry.push(TelemetrySample {
                sequence,
                origin: MetricOrigin::Runtime,
                kind: MetricKind::RuntimeHint(key),
                target: Target::Cuda,
                device: Some(String::from(device)),
                value,
            });
        }
        assert_eq!(
            telemetry.latest_runtime(&Target::Cuda, Some("gpu0"), &[7]),
            Some(12)
        );
    }
}
