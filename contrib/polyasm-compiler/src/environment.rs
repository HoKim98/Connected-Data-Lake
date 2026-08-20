extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    cost::{ActivationIdentity, TargetCost},
    feedback::ModuleDigest,
    target::Target,
};

/// Inventory identity reserved for PolyASM's in-process Verilog emulator.
pub const INTERNAL_VERILOG_EMULATOR_DEVICE: &str = "polyasm-verilog-emulator";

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
    authority: DeviceAuthority,
    pub id: String,
    pub class: DeviceClass,
    pub claim: Option<DraClaim>,
    pub targets: Vec<Target>,
    pub available: bool,
    runtime_fingerprint: Option<ModuleDigest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DeviceAuthority {
    External,
    InternalVerilogEmulator,
}

impl DeviceResource {
    /// Creates an available resource with explicit compiler targets.
    pub fn new(
        id: impl Into<String>,
        class: DeviceClass,
        targets: Vec<Target>,
    ) -> Self {
        Self {
            authority: DeviceAuthority::External,
            id: id.into(),
            class,
            claim: None,
            targets,
            available: true,
            runtime_fingerprint: None,
        }
    }

    /// Attaches an opaque DRA claim.
    #[inline]
    pub fn with_claim(mut self, claim: DraClaim) -> Self {
        self.claim = Some(claim);
        self
    }

    /// Creates the reserved inventory record for PolyASM's linked in-process
    /// Verilog emulator. Ordinary [`Self::new`] records never carry this
    /// private authority, even if every public field copies the reserved
    /// record exactly.
    pub fn internal_verilog_emulator(target: Target) -> Option<Self> {
        matches!(&target, Target::Verilog(_)).then(|| Self {
            authority: DeviceAuthority::InternalVerilogEmulator,
            id: String::from(INTERNAL_VERILOG_EMULATOR_DEVICE),
            class: DeviceClass::Cpu,
            claim: None,
            targets: alloc::vec![target],
            available: true,
            runtime_fingerprint: None,
        })
    }

    /// Binds an external resource to one immutable executable, firmware, and
    /// driver generation. A zero digest is the legacy sentinel and is never
    /// accepted as measurement authority.
    pub fn with_runtime_fingerprint(
        mut self,
        fingerprint: ModuleDigest,
    ) -> Option<Self> {
        if fingerprint == ModuleDigest::ZERO
            || self.authority != DeviceAuthority::External
        {
            return None;
        }
        self.runtime_fingerprint = Some(fingerprint);
        Some(self)
    }

    /// Returns the immutable runtime generation bound to this resource.
    #[inline]
    pub const fn runtime_fingerprint(&self) -> Option<ModuleDigest> {
        self.runtime_fingerprint
    }

    pub(crate) fn is_internal_verilog_emulator_for(
        &self,
        target: &Target,
    ) -> bool {
        self.id == INTERNAL_VERILOG_EMULATOR_DEVICE
            && self.authority == DeviceAuthority::InternalVerilogEmulator
            && self.class == DeviceClass::Cpu
            && self.claim.is_none()
            && self.targets.as_slice() == core::slice::from_ref(target)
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

    /// Binds an existing external inventory record to the exact prepared
    /// runtime generation that will execute it.
    pub fn bind_runtime_fingerprint(
        &mut self,
        id: &str,
        fingerprint: ModuleDigest,
    ) -> bool {
        let Some(resource) = self.resource_mut(id) else {
            return false;
        };
        if fingerprint == ModuleDigest::ZERO
            || resource.authority != DeviceAuthority::External
        {
            return false;
        }
        resource.runtime_fingerprint = Some(fingerprint);
        true
    }

    pub(crate) fn resource_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut DeviceResource> {
        self.devices.iter_mut().find(|device| device.id == id)
    }

    pub(crate) fn declared_matching<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Iterator<Item = &'a DeviceResource> {
        let class = target_device_class(target);
        self.devices.iter().filter(move |device| {
            device.targets.iter().any(|candidate| candidate == target)
                || device.class == class && device.targets.is_empty()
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
    RegionExecutionNsPerVisit,
    RegionPreparationNs,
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

/// One exact activation-scoped cost observation.
///
/// This distinguishes kernel/user eBPF and runtime generations even when
/// their target ISA and device identity are otherwise equal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationTelemetrySample {
    pub activation: ActivationIdentity,
    /// Exact host identity that produced this activation cost.
    ///
    /// Device or board identity remains part of `activation`. `None` preserves
    /// target-wide availability and compatibility metrics; regional
    /// optimization accepts setup measurements only when this is the same
    /// nonzero host identity carried by its region identity.
    pub host: Option<ModuleDigest>,
    pub kind: MetricKind,
    pub origin: MetricOrigin,
    pub sequence: u64,
    pub value: u64,
}

/// Exact identity of one measured closed-region execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionTelemetryIdentity {
    pub activation: ActivationIdentity,
    pub artifact: ModuleDigest,
    pub block: u32,
    pub function: u32,
    pub host: ModuleDigest,
    pub workload: crate::cost::Workload,
}

/// One observation bound to exact code, placement, and workload identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionTelemetrySample {
    pub region: RegionTelemetryIdentity,
    pub kind: MetricKind,
    pub origin: MetricOrigin,
    pub sequence: u64,
    pub value: u64,
}

/// Unified metrics from external collectors, kernel probes, and runtime data.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TelemetrySnapshot {
    activation_samples: Vec<ActivationTelemetrySample>,
    region_samples: Vec<RegionTelemetrySample>,
    samples: Vec<TelemetrySample>,
}

/// Replaces the newest observation of one series, or appends a new series.
///
/// Every telemetry series is read by greatest sequence and an equal-sequence
/// pair is ambiguous, so ingestion keeps exactly one record per series.
macro_rules! update_series {
    ($series:expr, $sample:ident, |$existing:ident| $matches:block) => {{
        let latest = $series
            .iter()
            .enumerate()
            .filter(|(_, $existing)| $matches)
            .max_by_key(|(_, existing)| existing.sequence)
            .map(|(index, _)| index);
        match latest {
            Some(index) if $series[index].sequence >= $sample.sequence => false,
            Some(index) => {
                $series[index] = $sample;
                true
            }
            None => {
                $series.push($sample);
                true
            }
        }
    }};
}

impl TelemetrySnapshot {
    /// Appends an observation. Querying always selects the greatest sequence.
    #[inline]
    pub fn push(&mut self, sample: TelemetrySample) {
        self.samples.push(sample);
    }

    /// Appends a full activation-scoped observation.
    #[inline]
    pub fn push_activation(&mut self, sample: ActivationTelemetrySample) {
        self.activation_samples.push(sample);
    }

    /// Appends an exact closed-region observation.
    #[inline]
    pub fn push_region(&mut self, sample: RegionTelemetrySample) {
        self.region_samples.push(sample);
    }

    /// Replaces the latest value in one metric series when `sample` is newer.
    ///
    /// A series is identified without its transport provenance so external,
    /// kernel-probe, and runtime collectors converge on one planner input.
    pub fn update(&mut self, sample: TelemetrySample) -> bool {
        update_series!(self.samples, sample, |existing| {
            existing.kind == sample.kind
                && existing.target == sample.target
                && existing.device == sample.device
        })
    }

    /// Replaces the latest value in one activation-scoped series when newer.
    ///
    /// The series is the exact activation, the host authority that measured
    /// it, and the metric kind, so a repeatedly polled collector never leaves
    /// two equal-sequence observations that reading must reject as ambiguous.
    pub fn update_activation(
        &mut self,
        sample: ActivationTelemetrySample,
    ) -> bool {
        update_series!(self.activation_samples, sample, |existing| {
            existing.activation == sample.activation
                && existing.host == sample.host
                && existing.kind == sample.kind
        })
    }

    /// Replaces the latest value in one region-scoped series when newer.
    ///
    /// The series is the complete region identity — activation, artifact,
    /// function, block, host and workload — together with the metric kind,
    /// which is exactly the key a regional candidate reads back.
    pub fn update_region(&mut self, sample: RegionTelemetrySample) -> bool {
        update_series!(self.region_samples, sample, |existing| {
            existing.region == sample.region && existing.kind == sample.kind
        })
    }

    /// Returns all raw observations without binding to a transport protocol.
    #[inline]
    pub fn samples(&self) -> &[TelemetrySample] {
        &self.samples
    }

    /// Returns exact activation-scoped observations.
    #[inline]
    pub fn activation_samples(&self) -> &[ActivationTelemetrySample] {
        &self.activation_samples
    }

    /// Returns exact closed-region observations.
    #[inline]
    pub fn region_samples(&self) -> &[RegionTelemetrySample] {
        &self.region_samples
    }

    /// Returns whether one complete activation has an exact execution sample.
    ///
    /// Target/device-wide observations deliberately do not satisfy this gate:
    /// they cannot distinguish kernel eBPF from user eBPF or runtime versions.
    pub(crate) fn has_exact_region_execution_observation(
        &self,
        region: &RegionTelemetryIdentity,
    ) -> bool {
        self.latest_region(region, MetricKind::RegionExecutionNsPerVisit)
            .is_some()
    }

    /// Returns whether code-dependent preparation has one unique positive
    /// observation for this exact host, artifact, function, block, and
    /// workload.
    pub(crate) fn has_exact_region_preparation_observation(
        &self,
        region: &RegionTelemetryIdentity,
    ) -> bool {
        self.latest_region(region, MetricKind::RegionPreparationNs)
            .is_some()
    }

    /// Returns whether one activation has a unique positive setup observation
    /// on the exact host that will execute the selected regions.
    pub(crate) fn has_exact_activation_setup_observation(
        &self,
        activation: &ActivationIdentity,
        host: ModuleDigest,
    ) -> bool {
        self.latest_activation(
            activation,
            Some(host),
            MetricKind::ExecutionSetupNs,
        )
        .is_some_and(|value| value != 0)
    }

    pub(crate) fn overlay_region_execution(
        &self,
        cost: &mut TargetCost,
        region: &RegionTelemetryIdentity,
    ) {
        if let Some(value) =
            self.latest_region(region, MetricKind::RegionExecutionNsPerVisit)
        {
            cost.execute.ns_per_query = value;
        }
    }

    pub(crate) fn region_preparation_ns(
        &self,
        region: &RegionTelemetryIdentity,
    ) -> Option<u64> {
        self.latest_region(region, MetricKind::RegionPreparationNs)
    }

    pub(crate) fn overlay_exact_activation_setup(
        &self,
        cost: &mut TargetCost,
        activation: &ActivationIdentity,
        host: ModuleDigest,
    ) {
        if let Some(value) = self.latest_activation(
            activation,
            Some(host),
            MetricKind::ExecutionSetupNs,
        ) && value != 0
        {
            cost.execute.setup_ns = value;
        }
    }

    fn activation_available_override(
        &self,
        activation: &ActivationIdentity,
    ) -> Option<bool> {
        self.latest_activation(activation, None, MetricKind::Available)
            .map(|value| value != 0)
            .or_else(|| {
                self.latest_exact(
                    &activation.target,
                    activation.device.as_deref(),
                    MetricKind::Available,
                )
                .map(|value| value != 0)
            })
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

    pub(crate) fn overlay_activation(
        &self,
        cost: &TargetCost,
        activation: &ActivationIdentity,
        runtime_hints: &[u64],
    ) -> TargetCost {
        let mut output =
            self.overlay(cost, activation.device.as_deref(), runtime_hints);
        let latest =
            |kind: MetricKind| self.latest_activation(activation, None, kind);
        if let Some(value) = latest(MetricKind::TransferSetupNs) {
            output.transfer.setup_ns = value;
        }
        if let Some(value) = latest(MetricKind::TransferLatencyNsPerQuery) {
            output.transfer.latency_ns_per_query = value;
        }
        if let Some(value) = latest(MetricKind::BandwidthBytesPerSecond) {
            output.transfer.bandwidth_bytes_per_second = Some(value);
        }
        if let Some(value) = latest(MetricKind::ExecutionSetupNs) {
            output.execute.setup_ns = value;
        }
        if let Some(value) = latest(MetricKind::ExecutionNsPerQuery) {
            output.execute.ns_per_query = value;
        }
        output
    }

    pub(crate) fn overlay_activation_transfer(
        &self,
        cost: &TargetCost,
        activation: &ActivationIdentity,
        runtime_hints: &[u64],
    ) -> TargetCost {
        let mut output =
            self.overlay_activation(cost, activation, runtime_hints);
        output.execute = cost.execute;
        output
    }

    fn latest_activation(
        &self,
        activation: &ActivationIdentity,
        host: Option<ModuleDigest>,
        kind: MetricKind,
    ) -> Option<u64> {
        if kind == MetricKind::ExecutionSetupNs
            && host.is_some_and(|host| host == ModuleDigest::ZERO)
        {
            return None;
        }
        let mut latest = None;
        let mut duplicate = false;
        for sample in self.activation_samples.iter().filter(|sample| {
            sample.activation == *activation
                && sample.host == host
                && sample.kind == kind
        }) {
            match latest {
                None => latest = Some(sample),
                Some(current) if sample.sequence > current.sequence => {
                    latest = Some(sample);
                    duplicate = false;
                }
                Some(current) if sample.sequence == current.sequence => {
                    duplicate = true;
                }
                Some(_) => {}
            }
        }
        (!duplicate)
            .then(|| latest.map(|sample| sample.value))
            .flatten()
    }

    fn latest_region(
        &self,
        region: &RegionTelemetryIdentity,
        kind: MetricKind,
    ) -> Option<u64> {
        if region.artifact == ModuleDigest::ZERO
            || region.host == ModuleDigest::ZERO
            || region.workload.queries == 0
        {
            return None;
        }
        let mut latest = None;
        let mut duplicate = false;
        for sample in self
            .region_samples
            .iter()
            .filter(|sample| sample.region == *region && sample.kind == kind)
        {
            match latest {
                None => latest = Some(sample),
                Some(current) if sample.sequence > current.sequence => {
                    latest = Some(sample);
                    duplicate = false;
                }
                Some(current) if sample.sequence == current.sequence => {
                    duplicate = true;
                }
                Some(_) => {}
            }
        }
        if duplicate {
            return None;
        }
        let latest = latest?;
        if latest.value == 0 || latest.region.workload.queries == 0 {
            return None;
        }
        let invalid_newer_workload = self.region_samples.iter().any(|sample| {
            sample.kind == kind
                && sample.region.activation == region.activation
                && sample.region.artifact == region.artifact
                && sample.region.block == region.block
                && sample.region.function == region.function
                && sample.region.host == region.host
                && sample.region.workload.queries == 0
                && sample.region.workload.input_bytes_per_query
                    == region.workload.input_bytes_per_query
                && sample.region.workload.output_bytes_per_query
                    == region.workload.output_bytes_per_query
                && sample.sequence >= latest.sequence
        });
        (!invalid_newer_workload).then_some(latest.value)
    }

    fn latest_runtime(
        &self,
        target: &Target,
        device: Option<&str>,
        keys: &[u64],
    ) -> Option<u64> {
        unique_latest_sample(self.samples.iter().filter(|sample| {
            Self::matches_scope(sample, target, device)
                && matches!(
                    sample.kind,
                    MetricKind::RuntimeHint(key) if keys.contains(&key)
                )
        }))
        .map(|sample| sample.value)
    }

    fn latest(
        &self,
        target: &Target,
        device: Option<&str>,
        kind: MetricKind,
    ) -> Option<u64> {
        unique_latest_sample(self.samples.iter().filter(|sample| {
            Self::matches_scope(sample, target, device) && sample.kind == kind
        }))
        .map(|sample| sample.value)
    }

    fn latest_exact(
        &self,
        target: &Target,
        device: Option<&str>,
        kind: MetricKind,
    ) -> Option<u64> {
        unique_latest_sample(self.samples.iter().filter(|sample| {
            sample.target == *target
                && sample.device.as_deref() == device
                && sample.kind == kind
        }))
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

fn unique_latest_sample<'a>(
    samples: impl Iterator<Item = &'a TelemetrySample>,
) -> Option<&'a TelemetrySample> {
    let mut latest = None;
    let mut duplicate = false;
    for sample in samples {
        match latest {
            None => latest = Some(sample),
            Some(current) if sample.sequence > current.sequence => {
                latest = Some(sample);
                duplicate = false;
            }
            Some(current) if sample.sequence == current.sequence => {
                duplicate = true;
            }
            Some(_) => {}
        }
    }
    (!duplicate).then_some(latest).flatten()
}

/// Device and telemetry inputs for one placement decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementEnvironment {
    pub devices: DeviceInventory,
    pub telemetry: TelemetrySnapshot,
    pub host_identity: Option<ModuleDigest>,
    pub host_available: bool,
    /// Exact raw-loader implementation generation used by the Linux-kernel
    /// lane. `None` makes that lane statically unavailable without
    /// affecting other host-executed lanes.
    pub kernel_runtime_fingerprint: Option<ModuleDigest>,
}

impl PlacementEnvironment {
    /// A local environment with the current CPU available.
    pub const fn local() -> Self {
        Self {
            devices: DeviceInventory {
                devices: Vec::new(),
            },
            telemetry: TelemetrySnapshot {
                activation_samples: Vec::new(),
                region_samples: Vec::new(),
                samples: Vec::new(),
            },
            host_identity: None,
            host_available: true,
            kernel_runtime_fingerprint: None,
        }
    }

    pub(crate) fn candidates<'a>(
        &'a self,
        target: &'a Target,
    ) -> impl Iterator<Item = Option<&'a str>> {
        let host = (*target == Target::Wasm
            || target_device_class(target) == DeviceClass::Cpu)
            .then_some(None)
            .into_iter();
        host.chain(
            self.devices
                .declared_matching(target)
                .map(|device| Some(device.id.as_str())),
        )
    }

    pub(crate) fn activation_available(
        &self,
        activation: &ActivationIdentity,
    ) -> bool {
        let statically_available = match activation.device.as_deref() {
            None => {
                self.host_available
                    && match activation.lane {
                        crate::ExecutionLane::EbpfKernel
                            if activation.runtime_generation >= 2 =>
                        {
                            activation.runtime_fingerprint.is_some()
                                && activation.runtime_fingerprint
                                    == self.kernel_runtime_fingerprint
                        }
                        _ => activation.runtime_fingerprint.is_none(),
                    }
            }
            Some(device) => {
                self.devices.resource(device).is_some_and(|resource| {
                    resource.available
                        && (resource.class != DeviceClass::Cpu
                            || self.host_available)
                        && match resource.authority {
                            DeviceAuthority::InternalVerilogEmulator => {
                                activation.runtime_fingerprint.is_none()
                            }
                            DeviceAuthority::External
                                if activation.runtime_generation >= 2 =>
                            {
                                resource.runtime_fingerprint.is_some()
                                    && resource.runtime_fingerprint
                                        == activation.runtime_fingerprint
                            }
                            DeviceAuthority::External => {
                                activation.runtime_fingerprint.is_none()
                            }
                        }
                })
            }
        };
        if !statically_available {
            return false;
        }
        if let Some(available) =
            self.telemetry.activation_available_override(activation)
        {
            return available;
        }
        true
    }

    pub(crate) fn declares_scope(
        &self,
        target: &Target,
        device: Option<&str>,
    ) -> bool {
        match device {
            None => target_device_class(target) == DeviceClass::Cpu,
            Some(device) => self
                .devices
                .declared_matching(target)
                .any(|resource| resource.id == device),
        }
    }
}

impl Default for PlacementEnvironment {
    #[inline]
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
    use alloc::{string::String, vec, vec::Vec};

    use super::{
        ActivationTelemetrySample, DeviceClass, DeviceInventory,
        DeviceResource, DraClaim, MetricKind, MetricOrigin,
        PlacementEnvironment, RegionTelemetryIdentity, RegionTelemetrySample,
        TelemetrySample, TelemetrySnapshot,
    };
    use crate::{
        ActivationIdentity, ExecutionLane, ModuleDigest, Workload,
        target::Target,
    };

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
        assert_eq!(
            devices.declared_matching(&Target::Cuda).next().unwrap().id,
            "gpu0"
        );
        assert_eq!(
            devices.declared_matching(&Target::Cxl).next().unwrap().id,
            "cxl0"
        );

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
    fn target_metric_series_rejects_a_duplicate_latest_sequence() {
        let mut telemetry = TelemetrySnapshot::default();
        for value in [7, 9] {
            telemetry.push(TelemetrySample {
                sequence: 3,
                origin: MetricOrigin::External,
                kind: MetricKind::ExecutionNsPerQuery,
                target: Target::Cuda,
                device: Some(String::from("gpu0")),
                value,
            });
        }
        assert_eq!(
            telemetry.latest_exact(
                &Target::Cuda,
                Some("gpu0"),
                MetricKind::ExecutionNsPerQuery,
            ),
            None,
        );
        assert_eq!(
            telemetry.latest(
                &Target::Cuda,
                Some("gpu0"),
                MetricKind::ExecutionNsPerQuery,
            ),
            None,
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

    #[test]
    fn availability_metrics_never_resurrect_static_resources() {
        let mut environment = PlacementEnvironment::local();
        let mut declared = DeviceResource::new(
            "fpga0",
            DeviceClass::Fpga,
            vec![Target::Verilog(String::from("board"))],
        );
        declared.available = false;
        environment.devices.insert(declared);
        environment.telemetry.push(TelemetrySample {
            sequence: 1,
            origin: MetricOrigin::External,
            kind: MetricKind::Available,
            target: Target::Verilog(String::from("board")),
            device: Some(String::from("fpga0")),
            value: 1,
        });
        assert_eq!(
            environment
                .candidates(&Target::Verilog(String::from("board")))
                .collect::<Vec<_>>(),
            [Some("fpga0")],
        );
        assert!(!environment.activation_available(&ActivationIdentity {
            device: Some(String::from("fpga0")),
            lane: ExecutionLane::VerilogDevice,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Verilog(String::from("board")),
            transport: String::from("dra-verilog"),
        }));

        environment.telemetry.push(TelemetrySample {
            sequence: 2,
            origin: MetricOrigin::External,
            kind: MetricKind::Available,
            target: Target::Verilog(String::from("board")),
            device: Some(String::from("unknown")),
            value: 1,
        });
        assert!(!environment.declares_scope(
            &Target::Verilog(String::from("board")),
            Some("unknown"),
        ));

        environment.host_available = false;
        environment.telemetry.push(TelemetrySample {
            sequence: 3,
            origin: MetricOrigin::KernelProbe,
            kind: MetricKind::Available,
            target: Target::Ebpf,
            device: None,
            value: 1,
        });
        assert_eq!(
            environment.candidates(&Target::Ebpf).collect::<Vec<_>>(),
            [None],
        );
        assert_eq!(
            environment.candidates(&Target::Wasm).collect::<Vec<_>>(),
            [None],
        );
        assert!(!environment.activation_available(&ActivationIdentity {
            device: None,
            lane: ExecutionLane::EbpfUser,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Ebpf,
            transport: String::from("user-region"),
        }));
        assert!(!environment.activation_available(&ActivationIdentity {
            device: None,
            lane: ExecutionLane::Wasm,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Wasm,
            transport: String::from("wasm-region"),
        }));

        environment.devices.insert(DeviceResource::new(
            "emulator",
            DeviceClass::Cpu,
            vec![Target::Verilog(String::from("board"))],
        ));
        assert!(!environment.activation_available(&ActivationIdentity {
            device: Some(String::from("emulator")),
            lane: ExecutionLane::VerilogEmulator,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Verilog(String::from("board")),
            transport: String::from("emulator-region"),
        }));
    }

    #[test]
    fn activation_availability_separates_kernel_and_user_lanes() {
        let kernel_fingerprint = ModuleDigest::from_bytes(b"kernel-runtime");
        let activation = |lane, transport: &str| ActivationIdentity {
            device: None,
            lane,
            runtime_fingerprint: (lane == ExecutionLane::EbpfKernel)
                .then_some(kernel_fingerprint),
            runtime_generation: 4,
            target: Target::Ebpf,
            transport: String::from(transport),
        };
        let kernel = activation(ExecutionLane::EbpfKernel, "kernel-loader");
        let user = activation(ExecutionLane::EbpfUser, "user-machine");
        let mut environment = PlacementEnvironment::local();
        environment.kernel_runtime_fingerprint = Some(kernel_fingerprint);
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: kernel.clone(),
                host: None,
                kind: MetricKind::Available,
                origin: MetricOrigin::KernelProbe,
                sequence: 1,
                value: 0,
            });
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: user.clone(),
                host: None,
                kind: MetricKind::Available,
                origin: MetricOrigin::Runtime,
                sequence: 2,
                value: 1,
            });

        assert_eq!(
            environment.candidates(&Target::Ebpf).collect::<Vec<_>>(),
            [None]
        );
        assert!(!environment.activation_available(&kernel));
        assert!(environment.activation_available(&user));
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: kernel.clone(),
                host: None,
                kind: MetricKind::Available,
                origin: MetricOrigin::KernelProbe,
                sequence: 3,
                value: 1,
            });
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: user.clone(),
                host: None,
                kind: MetricKind::Available,
                origin: MetricOrigin::Runtime,
                sequence: 4,
                value: 0,
            });
        assert!(environment.activation_available(&kernel));
        assert!(!environment.activation_available(&user));
        environment.host_available = false;
        assert!(!environment.activation_available(&kernel));
        assert!(!environment.activation_available(&user));
    }

    #[test]
    fn exact_runtime_authority_requires_the_bound_nonzero_fingerprint() {
        let target = Target::Verilog(String::from("board"));
        let fingerprint = ModuleDigest::from_bytes(b"device-runtime");
        let other = ModuleDigest::from_bytes(b"other-runtime");
        let mut environment = PlacementEnvironment::local();
        environment.devices.insert(
            DeviceResource::new(
                "fpga0",
                DeviceClass::Fpga,
                vec![target.clone()],
            )
            .with_runtime_fingerprint(fingerprint)
            .unwrap(),
        );
        let activation =
            |runtime_fingerprint, runtime_generation| ActivationIdentity {
                device: Some(String::from("fpga0")),
                lane: ExecutionLane::VerilogDevice,
                runtime_fingerprint,
                runtime_generation,
                target: target.clone(),
                transport: String::from("dra-verilog-region-inclusive-v1"),
            };
        assert!(
            environment
                .activation_available(&activation(Some(fingerprint), 2,))
        );
        assert!(!environment.activation_available(&activation(None, 2)));
        assert!(!environment.activation_available(&activation(Some(other), 2)));
        assert!(environment.activation_available(&activation(None, 1)));
        assert!(
            !environment
                .activation_available(&activation(Some(fingerprint), 1,))
        );
        assert!(
            DeviceResource::new("zero", DeviceClass::Fpga, vec![target])
                .with_runtime_fingerprint(ModuleDigest::ZERO)
                .is_none()
        );
    }

    #[test]
    fn exact_region_series_requires_one_unique_positive_latest_sequence() {
        let region = RegionTelemetryIdentity {
            activation: ActivationIdentity {
                device: None,
                lane: ExecutionLane::Wasm,
                runtime_fingerprint: None,
                runtime_generation: 2,
                target: Target::Wasm,
                transport: String::from("wasm-region"),
            },
            artifact: ModuleDigest::from_bytes(b"region-series"),
            block: 4,
            function: 3,
            host: ModuleDigest::from_bytes(b"host-a"),
            workload: Workload::queries(1),
        };
        let sample = |sequence, value| RegionTelemetrySample {
            region: region.clone(),
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::Runtime,
            sequence,
            value,
        };
        let mut telemetry = TelemetrySnapshot::default();
        telemetry.push_region(sample(1, 9));
        telemetry.push_region(sample(2, 7));
        assert_eq!(
            telemetry
                .latest_region(&region, MetricKind::RegionExecutionNsPerVisit),
            Some(7)
        );
        telemetry.push_region(sample(2, 7));
        assert_eq!(
            telemetry
                .latest_region(&region, MetricKind::RegionExecutionNsPerVisit),
            None
        );
        telemetry.push_region(sample(3, 0));
        assert_eq!(
            telemetry
                .latest_region(&region, MetricKind::RegionExecutionNsPerVisit),
            None
        );
        telemetry.push_region(sample(4, 5));
        assert_eq!(
            telemetry
                .latest_region(&region, MetricKind::RegionExecutionNsPerVisit),
            Some(5)
        );
        let mut zero_query = sample(5, 4);
        zero_query.region.workload.queries = 0;
        telemetry.push_region(zero_query);
        assert_eq!(
            telemetry
                .latest_region(&region, MetricKind::RegionExecutionNsPerVisit),
            None
        );
        let mut zero_artifact = region.clone();
        zero_artifact.artifact = ModuleDigest::ZERO;
        telemetry.push_region(RegionTelemetrySample {
            region: zero_artifact.clone(),
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::Runtime,
            sequence: 6,
            value: 4,
        });
        assert_eq!(
            telemetry.latest_region(
                &zero_artifact,
                MetricKind::RegionExecutionNsPerVisit
            ),
            None,
        );
        let mut zero_host = region.clone();
        zero_host.host = ModuleDigest::ZERO;
        telemetry.push_region(RegionTelemetrySample {
            region: zero_host.clone(),
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::Runtime,
            sequence: 7,
            value: 4,
        });
        assert_eq!(
            telemetry.latest_region(
                &zero_host,
                MetricKind::RegionExecutionNsPerVisit
            ),
            None,
        );
    }

    #[test]
    fn exact_activation_setup_requires_host_unique_positive_latest_sequence() {
        let activation = ActivationIdentity {
            device: None,
            lane: ExecutionLane::Wasm,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Wasm,
            transport: String::from("wasm-region"),
        };
        let host = ModuleDigest::from_bytes(b"setup-host");
        let sample = |sequence, value| ActivationTelemetrySample {
            activation: activation.clone(),
            host: Some(host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence,
            value,
        };
        let mut telemetry = TelemetrySnapshot::default();
        telemetry.push_activation(ActivationTelemetrySample {
            activation: activation.clone(),
            host: None,
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence: 9,
            value: 1,
        });
        assert!(
            !telemetry
                .has_exact_activation_setup_observation(&activation, host,)
        );
        telemetry.push_activation(sample(1, 9));
        assert!(
            telemetry
                .has_exact_activation_setup_observation(&activation, host,)
        );
        telemetry.push_activation(sample(1, 9));
        assert!(
            !telemetry
                .has_exact_activation_setup_observation(&activation, host,)
        );
        telemetry.push_activation(sample(2, 0));
        assert!(
            !telemetry
                .has_exact_activation_setup_observation(&activation, host,)
        );
        telemetry.push_activation(sample(3, 7));
        assert!(
            telemetry
                .has_exact_activation_setup_observation(&activation, host,)
        );
        assert!(!telemetry.has_exact_activation_setup_observation(
            &activation,
            ModuleDigest::from_bytes(b"other-host"),
        ));
        telemetry.push_activation(ActivationTelemetrySample {
            activation: activation.clone(),
            host: Some(ModuleDigest::ZERO),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::Runtime,
            sequence: 4,
            value: 7,
        });
        assert!(!telemetry.has_exact_activation_setup_observation(
            &activation,
            ModuleDigest::ZERO,
        ));
    }
}
