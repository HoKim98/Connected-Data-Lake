//! Bounded, protocol-neutral runtime-hint profile updates.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    cost::{CostModel, Workload},
    environment::{
        ActivationTelemetrySample, MetricKind, PlacementEnvironment,
        RegionTelemetrySample, TelemetrySample,
    },
    error::{Error, ErrorKind, Result},
    graph::Module,
    placement::{DemandRoot, DemandRootProvenance},
    target::Target,
    telemetry::MetricStream,
};
use ::wasm_direct_core::primitive::ShortPrimitive;

/// Maximum bytes in one declared identity name.
pub const MODULE_ID_BYTES: usize = 128;

/// Declared identity of one module, host, or runtime generation.
///
/// The identity is the name its owner already has - a module leaf name, a
/// host name, a runtime generation name - kept verbatim in a NUL-padded
/// ASCII field. Nothing is ever computed from content: two parties agree
/// because they name the same module, host, or runtime.
#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct ModuleId([u8; MODULE_ID_BYTES]);

impl ModuleId {
    /// Accepts one nonempty printable name that fits the identity field.
    ///
    /// `"`, `,`, `:`, `=`, `@`, `{`, `}` and backslash separate a name from
    /// the other fields of the text, wire and command-line records that
    /// carry it, so a name never contains one.
    #[inline]
    pub fn new(name: &str) -> Option<Self> {
        Self::from_field(name.as_bytes())
    }

    /// Restores one name from a fixed-width NUL-padded record field.
    pub fn from_field(field: &[u8]) -> Option<Self> {
        let name = match field.iter().position(|&byte| byte == 0) {
            Some(end) => &field[..end],
            None => field,
        };
        if name.is_empty()
            || name.len() > MODULE_ID_BYTES
            || field[name.len()..].iter().any(|&byte| byte != 0)
            || name.iter().any(|&byte| !admits_name_byte(byte))
        {
            return None;
        }
        let mut bytes = [0; MODULE_ID_BYTES];
        bytes[..name.len()].copy_from_slice(name);
        Some(Self(bytes))
    }

    /// Returns the declared name.
    ///
    /// Never empty: both constructors refuse a field with no name in it, so a
    /// value of this type is always some module, host or generation that was
    /// actually declared. An identity nobody declared is `None` at the place
    /// that holds it rather than a value of this type that reads as blank.
    pub fn as_str(&self) -> &str {
        let end = self
            .0
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(MODULE_ID_BYTES);
        ::core::str::from_utf8(&self.0[..end]).unwrap_or_default()
    }

    /// Returns the fixed-width NUL-padded record field.
    #[inline]
    pub const fn as_field(&self) -> &[u8; MODULE_ID_BYTES] {
        &self.0
    }

    /// Returns whether this identity names nothing.
    #[inline]
    pub const fn is_none(&self) -> bool {
        self.0[0] == 0
    }
}

const fn admits_name_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'"' | b',' | b':' | b'=' | b'@' | b'\\' | b'{' | b'}'
        )
}

/// Returns one guest artifact's declared identity.
///
/// A `.poly` module names its own code: the identity is the entry function's
/// name, or, when the module declares no entry, the first declared name that
/// fits the identity field. Both a producer and a consumer of the same module
/// read the same name, so no content is ever summarized to make them agree.
///
/// The fallback names a *fitting* symbol rather than the first one because a
/// module's identity is not a property of how long one mangled symbol happens
/// to be. A generic instance that sorts first is chosen by optimisation, not
/// declared by the module: the same guest built on the production profile led
/// with a 145-byte symbol and lost its identity outright, while the dev-profile
/// build of the same source kept one. Only a module declaring no name that fits
/// at all has no identity.
pub fn module_artifact_id(module: &::polyasm::Module) -> Option<ModuleId> {
    let functions = module.functions();
    if let Some(id) = module
        .entry()
        .and_then(|entry| functions.get(entry.to_usize()))
        .and_then(|function| ModuleId::new(function.name()))
    {
        return Some(id);
    }
    functions
        .iter()
        .find_map(|function| ModuleId::new(function.name()))
}

impl ::core::fmt::Debug for ModuleId {
    fn fmt(
        &self,
        output: &mut ::core::fmt::Formatter<'_>,
    ) -> ::core::fmt::Result {
        write!(output, "ModuleId({:?})", self.as_str())
    }
}

impl ::core::fmt::Display for ModuleId {
    fn fmt(
        &self,
        output: &mut ::core::fmt::Formatter<'_>,
    ) -> ::core::fmt::Result {
        output.write_str(self.as_str())
    }
}

/// One measured execution count for an exact reachable graph region.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MeasuredRegionCounter {
    pub block: u32,
    pub function: u32,
    pub visits: u64,
}

/// Exact workload and named scenario dimensions bound to measured demand.
///
/// Scenario code names every path-shaping dimension that is not already
/// represented by [`Workload`] (for example queue depth and input geometry).
/// A measured profile is reusable only for an equal name and workload.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkloadGeometry {
    dimensions: ModuleId,
    workload: Workload,
}

impl WorkloadGeometry {
    /// Binds one exact workload to a nonempty, caller-declared dimension name.
    pub fn new(workload: Workload, dimensions: &str) -> Result<Self> {
        let dimensions = ModuleId::new(dimensions)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if workload.queries == 0 {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        Ok(Self {
            dimensions,
            workload,
        })
    }

    /// Creates the ordinary entry-invocation geometry used outside scenarios.
    #[inline]
    pub fn entry(workload: Workload) -> Result<Self> {
        Self::new(workload, "polyasm-entry-workload-v1")
    }

    /// Returns the exact declared dimension name.
    #[inline]
    pub const fn dimensions(self) -> ModuleId {
        self.dimensions
    }

    /// Returns the exact workload represented by the measured query.
    #[inline]
    pub const fn workload(self) -> Workload {
        self.workload
    }
}

/// A complete measured-demand boundary for one committed guest plan.
///
/// Consumers must validate the module name and epoch and must reject any
/// missing, duplicate, or extra reachable-region counter before using these
/// visits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasuredDemandSnapshot {
    counters: Vec<MeasuredRegionCounter>,
    geometry: WorkloadGeometry,
    module_id: ModuleId,
    plan_epoch: u64,
    roots: Vec<DemandRoot>,
}

impl MeasuredDemandSnapshot {
    /// Creates an untrusted snapshot that must be validated by a planner.
    pub fn new(
        module_id: ModuleId,
        plan_epoch: u64,
        geometry: WorkloadGeometry,
        roots: Vec<DemandRoot>,
        counters: Vec<MeasuredRegionCounter>,
    ) -> Self {
        Self {
            counters,
            geometry,
            module_id,
            plan_epoch,
            roots,
        }
    }

    /// Returns the exact workload and opaque path geometry measured.
    #[inline]
    pub const fn geometry(&self) -> WorkloadGeometry {
        self.geometry
    }

    /// Returns every claimed reachable-region counter.
    #[inline]
    pub fn counters(&self) -> &[MeasuredRegionCounter] {
        &self.counters
    }

    /// Returns the exact total visits measured across every counter.
    pub fn measured_visits(&self) -> Result<u64> {
        self.counters.iter().try_fold(0_u64, |total, counter| {
            total
                .checked_add(counter.visits)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
        })
    }

    /// Returns the exact declared-module identity claimed by the producer.
    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
    }

    /// Returns the committed plan epoch claimed by the producer.
    #[inline]
    pub const fn plan_epoch(&self) -> u64 {
        self.plan_epoch
    }

    /// Returns the normalized root invocation multiset measured by counters.
    #[inline]
    pub fn roots(&self) -> &[DemandRoot] {
        &self.roots
    }

    /// Merges complete invocations from one module and committed plan epoch.
    ///
    /// Every input must carry the exact same reachable-region key set,
    /// including explicit zero counters. Root and counter counts are summed
    /// with checked arithmetic and normalized into stable function order.
    pub fn merge(snapshots: &[Self]) -> Result<Self> {
        let first = snapshots
            .first()
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        let mut counters = first.counters.clone();
        counters
            .sort_unstable_by_key(|counter| (counter.function, counter.block));
        if counters.windows(2).any(|pair| {
            (pair[0].function, pair[0].block)
                == (pair[1].function, pair[1].block)
        }) {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        let mut roots = Vec::<DemandRoot>::new();
        for snapshot in snapshots {
            if snapshot.module_id != first.module_id
                || snapshot.plan_epoch != first.plan_epoch
                || snapshot.geometry != first.geometry
                || snapshot.roots.is_empty()
            {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
            }
            let mut current = snapshot.counters.clone();
            current.sort_unstable_by_key(|counter| {
                (counter.function, counter.block)
            });
            if current.len() != counters.len()
                || current.iter().zip(&counters).any(|(current, total)| {
                    current.function != total.function
                        || current.block != total.block
                })
            {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
            }
            if !::core::ptr::eq(snapshot, first) {
                for (total, current) in counters.iter_mut().zip(current) {
                    total.visits = total
                        .visits
                        .checked_add(current.visits)
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                }
            }
            for root in &snapshot.roots {
                if root.invocations_per_query == 0
                    || root.provenance != DemandRootProvenance::MeasuredComplete
                {
                    return Err(Error::new(
                        ErrorKind::UnmodeledGlobalConstraint,
                    ));
                }
                if let Some(total) = roots
                    .iter_mut()
                    .find(|total| total.function == root.function)
                {
                    total.invocations_per_query = total
                        .invocations_per_query
                        .checked_add(root.invocations_per_query)
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                } else {
                    roots.push(*root);
                }
            }
        }
        roots.sort_unstable();
        Ok(Self::new(
            first.module_id,
            first.plan_epoch,
            first.geometry,
            roots,
            counters,
        ))
    }
}

/// Maximum normalized observations accepted at one snapshot boundary.
pub const MAX_RUNTIME_SAMPLES_PER_EPOCH: usize = 256;

/// Maximum distinct `(hint, target, device)` runtime profiles retained.
pub const MAX_RUNTIME_PROFILES: usize = 256;

/// One latest runtime profile selected by an opaque `wrap fn` hint key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProfile {
    pub device: Option<String>,
    pub key: u64,
    pub sequence: u64,
    pub target: Target,
    pub value: u64,
}

/// A committed telemetry epoch that requires graph replanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeFeedbackUpdate {
    affected_functions: Vec<u32>,
    newest_sequence: u64,
}

impl RuntimeFeedbackUpdate {
    /// Returns function indices whose opaque runtime keys were updated.
    #[inline]
    pub fn affected_functions(&self) -> &[u32] {
        &self.affected_functions
    }

    /// Returns the greatest relevant sequence committed in this epoch.
    #[inline]
    pub const fn newest_sequence(&self) -> u64 {
        self.newest_sequence
    }
}

/// A bounded-ingestion failure that never partially commits an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeFeedbackError<E> {
    LimitExceeded,
    Source(E),
}

/// Latest runtime profiles and their monotonic observation sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeHintFeedback {
    profiles: Vec<RuntimeProfile>,
}

impl RuntimeHintFeedback {
    /// Creates an empty runtime-profile set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            profiles: Vec::new(),
        }
    }

    /// Returns the latest accepted profiles in first-observation order.
    #[inline]
    pub fn profiles(&self) -> &[RuntimeProfile] {
        &self.profiles
    }

    /// Reads and atomically commits one bounded normalized metric epoch.
    ///
    /// Newer cost or availability observations replan every function that can
    /// use their target. `RuntimeHint` observations remain narrowed to the
    /// functions carrying the matching opaque hint key. An activation-scoped
    /// observation reaches the same functions as its target but is accepted
    /// only from this host, and a closed-region observation reaches exactly
    /// the one function its identity names. Every generation-2 regional lane
    /// therefore acquires its measurements through this one epoch, on the
    /// same commit boundary as every other planner input.
    pub fn ingest<S>(
        &mut self,
        environment: &mut PlacementEnvironment,
        source: &mut S,
        graph: &Module,
        model: &CostModel,
    ) -> ::core::result::Result<
        Option<RuntimeFeedbackUpdate>,
        RuntimeFeedbackError<S::Error>,
    >
    where
        S: MetricStream,
    {
        macro_rules! drain {
            ($boundary:ident) => {{
                let mut samples = Vec::new();
                loop {
                    let sample = source
                        .$boundary()
                        .map_err(RuntimeFeedbackError::Source)?;
                    let Some(sample) = sample else {
                        break;
                    };
                    if samples.len() == MAX_RUNTIME_SAMPLES_PER_EPOCH {
                        return Err(RuntimeFeedbackError::LimitExceeded);
                    }
                    samples.push(sample);
                }
                samples
            }};
        }

        let samples = drain!(next_sample);
        let activation_samples = drain!(next_activation_sample);
        let region_samples = drain!(next_region_sample);

        let mut affected_functions = Vec::new();
        let mut candidate_environment = environment.clone();
        let mut newest_sequence = 0_u64;
        let mut profiles = self.profiles.clone();
        for sample in samples {
            let functions = relevant_functions(
                &sample,
                graph,
                model,
                &candidate_environment,
            );
            if functions.is_empty() {
                continue;
            }
            let changed =
                candidate_environment.telemetry.update(sample.clone());
            if !changed {
                continue;
            }
            if let MetricKind::RuntimeHint(key) = sample.kind
                && !Self::update_profile(&mut profiles, &sample, key)?
            {
                continue;
            }
            newest_sequence = newest_sequence.max(sample.sequence);
            record(&mut affected_functions, functions);
        }
        for sample in activation_samples {
            let functions = relevant_activation_functions(
                &sample,
                graph,
                model,
                &candidate_environment,
            );
            if functions.is_empty() {
                continue;
            }
            let changed = candidate_environment
                .telemetry
                .update_activation(sample.clone());
            if !changed {
                continue;
            }
            newest_sequence = newest_sequence.max(sample.sequence);
            record(&mut affected_functions, functions);
        }
        for sample in region_samples {
            let Some(function) = relevant_region_function(
                &sample,
                graph,
                model,
                &candidate_environment,
            ) else {
                continue;
            };
            let changed = candidate_environment
                .telemetry
                .update_region(sample.clone());
            if !changed {
                continue;
            }
            newest_sequence = newest_sequence.max(sample.sequence);
            record(&mut affected_functions, [function]);
        }
        affected_functions.sort_unstable();
        *environment = candidate_environment;
        self.profiles = profiles;
        Ok(
            (!affected_functions.is_empty()).then_some(RuntimeFeedbackUpdate {
                affected_functions,
                newest_sequence,
            }),
        )
    }

    fn update_profile<E>(
        profiles: &mut Vec<RuntimeProfile>,
        sample: &TelemetrySample,
        key: u64,
    ) -> ::core::result::Result<bool, RuntimeFeedbackError<E>> {
        let existing = profiles.iter_mut().find(|profile| {
            profile.key == key
                && profile.target == sample.target
                && profile.device == sample.device
        });
        match existing {
            Some(profile) if profile.sequence >= sample.sequence => Ok(false),
            Some(profile) => {
                profile.sequence = sample.sequence;
                profile.value = sample.value;
                Ok(true)
            }
            None => {
                if profiles.len() == MAX_RUNTIME_PROFILES {
                    return Err(RuntimeFeedbackError::LimitExceeded);
                }
                profiles.push(RuntimeProfile {
                    device: sample.device.clone(),
                    key,
                    sequence: sample.sequence,
                    target: sample.target.clone(),
                    value: sample.value,
                });
                Ok(true)
            }
        }
    }
}

fn record(
    affected_functions: &mut Vec<u32>,
    functions: impl IntoIterator<Item = u32>,
) {
    for function in functions {
        if !affected_functions.contains(&function) {
            affected_functions.push(function);
        }
    }
}

fn relevant_functions(
    sample: &TelemetrySample,
    graph: &Module,
    model: &CostModel,
    environment: &PlacementEnvironment,
) -> Vec<u32> {
    if !observable_scope(
        model,
        environment,
        sample.kind,
        &sample.target,
        sample.device.as_deref(),
    ) {
        return Vec::new();
    }
    kind_functions(graph, sample.kind)
}

fn relevant_activation_functions(
    sample: &ActivationTelemetrySample,
    graph: &Module,
    model: &CostModel,
    environment: &PlacementEnvironment,
) -> Vec<u32> {
    // An activation snapshot carries no opaque `wrap fn` key: a runtime-hint
    // profile is a target-wide series and is read back only from there.
    if matches!(sample.kind, MetricKind::RuntimeHint(_))
        || !measuring_host(sample.host, environment)
        || !observable_scope(
            model,
            environment,
            sample.kind,
            &sample.activation.target,
            sample.activation.device.as_deref(),
        )
    {
        return Vec::new();
    }
    kind_functions(graph, sample.kind)
}

fn relevant_region_function(
    sample: &RegionTelemetrySample,
    graph: &Module,
    model: &CostModel,
    environment: &PlacementEnvironment,
) -> Option<u32> {
    // A region series is read back under these two kinds alone, and only for
    // a code artifact and host authority a candidate here can name. Anything
    // else can never change a solve and is not a replanning cause. A
    // zero-query workload is kept: that is the explicit invalidation of one
    // stale reading, not a measurement.
    let region = &sample.region;
    if !matches!(
        sample.kind,
        MetricKind::RegionExecutionNsPerVisit | MetricKind::RegionPreparationNs
    ) || !measuring_host(Some(region.host), environment)
        || !observable_scope(
            model,
            environment,
            sample.kind,
            &region.activation.target,
            region.activation.device.as_deref(),
        )
    {
        return None;
    }
    let index = usize::try_from(region.function).ok()?;
    (index < graph.functions.len()).then_some(region.function)
}

fn measuring_host(
    host: Option<ModuleId>,
    environment: &PlacementEnvironment,
) -> bool {
    match host {
        // Target-wide availability and compatibility carry no host authority.
        None => true,
        Some(host) => environment.host_identity == Some(host),
    }
}

fn observable_scope(
    model: &CostModel,
    environment: &PlacementEnvironment,
    kind: MetricKind,
    target: &Target,
    device: Option<&str>,
) -> bool {
    if kind == MetricKind::Available && *target == Target::Wasm {
        return false;
    }
    let modeled = model.targets().iter().any(|cost| cost.target == *target);
    let declared = if kind == MetricKind::Available {
        environment.declares_scope(target, device)
    } else {
        environment.candidates(target).any(|candidate| {
            device.is_none_or(|expected| candidate == Some(expected))
        })
    };
    modeled && declared
}

fn kind_functions(graph: &Module, kind: MetricKind) -> Vec<u32> {
    graph
        .functions
        .iter()
        .enumerate()
        .filter(|(_, function)| match kind {
            MetricKind::RuntimeHint(key) => {
                function.runtime_hints.contains(&key)
            }
            MetricKind::Available
            | MetricKind::BandwidthBytesPerSecond
            | MetricKind::ExecutionNsPerQuery
            | MetricKind::ExecutionSetupNs
            | MetricKind::TransferLatencyNsPerQuery
            | MetricKind::TransferSetupNs => true,
            MetricKind::RegionExecutionNsPerVisit
            | MetricKind::RegionPreparationNs => false,
        })
        .filter_map(|(index, _)| u32::try_from(index).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use core::convert::Infallible;

    use crate::{
        DemandRoot, Workload,
        feedback::{
            MAX_RUNTIME_PROFILES, MAX_RUNTIME_SAMPLES_PER_EPOCH,
            MeasuredDemandSnapshot, MeasuredRegionCounter, ModuleId,
            RuntimeFeedbackError, RuntimeHintFeedback, WorkloadGeometry,
        },
    };
    use ::wasm_direct_core::primitive::U64Primitive;

    #[test]
    fn measured_snapshot_preserves_exact_identity_epoch_and_zero_counters() {
        let module_id = ModuleId::new("poly-module").unwrap();
        let geometry = WorkloadGeometry::new(
            Workload::queries(1),
            "feedback-unit-geometry",
        )
        .unwrap();
        let snapshot = MeasuredDemandSnapshot::new(
            module_id,
            7,
            geometry,
            vec![DemandRoot::measured(2, 1)],
            vec![MeasuredRegionCounter {
                block: 3,
                function: 2,
                visits: 0,
            }],
        );
        assert_eq!(snapshot.module_id(), module_id);
        assert_eq!(snapshot.plan_epoch(), 7);
        assert_eq!(snapshot.roots(), &[DemandRoot::measured(2, 1)]);
        assert_eq!(snapshot.counters()[0].visits, 0);
        assert_eq!(snapshot.measured_visits().unwrap(), 0);
        assert_eq!(
            snapshot,
            MeasuredDemandSnapshot::new(
                module_id,
                7,
                geometry,
                vec![DemandRoot::measured(2, 1)],
                vec![MeasuredRegionCounter {
                    block: 3,
                    function: 2,
                    visits: 0,
                }],
            ),
        );
        assert_eq!(module_id, ModuleId::new("poly-module").unwrap());
        assert_ne!(module_id, ModuleId::new("poly-modulf").unwrap());
    }

    #[test]
    fn measured_snapshot_merge_preserves_multi_root_complete_multiset() {
        let module_id = ModuleId::new("poly-work").unwrap();
        let geometry = WorkloadGeometry::new(
            Workload::queries(1),
            "work-lifecycle-geometry",
        )
        .unwrap();
        let snapshot = |root, first, second| {
            MeasuredDemandSnapshot::new(
                module_id,
                9,
                geometry,
                vec![DemandRoot::measured(root, 1)],
                vec![
                    MeasuredRegionCounter {
                        block: 0,
                        function: 0,
                        visits: first,
                    },
                    MeasuredRegionCounter {
                        block: 0,
                        function: 1,
                        visits: second,
                    },
                ],
            )
        };
        let merged = MeasuredDemandSnapshot::merge(&[
            snapshot(0, 1, 0),
            snapshot(1, 0, 2),
            snapshot(1, 0, 3),
        ])
        .unwrap();
        assert_eq!(
            merged.roots(),
            &[DemandRoot::measured(0, 1), DemandRoot::measured(1, 2)],
        );
        assert_eq!(merged.counters()[0].visits, 1);
        assert_eq!(merged.counters()[1].visits, 5);
        let incomplete = MeasuredDemandSnapshot::new(
            module_id,
            9,
            geometry,
            vec![DemandRoot::measured(1, 1)],
            vec![MeasuredRegionCounter {
                block: 0,
                function: 1,
                visits: 1,
            }],
        );
        assert!(
            MeasuredDemandSnapshot::merge(&[snapshot(0, 1, 0), incomplete,])
                .is_err()
        );
        let unmeasured = MeasuredDemandSnapshot::new(
            module_id,
            9,
            geometry,
            vec![DemandRoot::entry(0)],
            snapshot(0, 1, 0).counters().to_vec(),
        );
        assert!(MeasuredDemandSnapshot::merge(&[unmeasured]).is_err());
    }
    use crate::{
        cost::{
            ActivationIdentity, CostModel, ExecutionCost, TargetCost,
            TransferCost,
        },
        environment::{
            ActivationTelemetrySample, DeviceClass, DeviceResource, MetricKind,
            MetricOrigin, PlacementEnvironment, RegionTelemetryIdentity,
            RegionTelemetrySample, TelemetrySample,
        },
        graph::{Function, Module, Signature},
        placement::ExecutionLane,
        target::Target,
        telemetry::MetricStream,
    };

    struct Samples(Vec<TelemetrySample>);

    impl MetricStream for Samples {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(self.0.pop())
        }
    }

    /// A source that publishes only the two exact-identity boundaries.
    struct ExactSamples {
        activation: Vec<ActivationTelemetrySample>,
        region: Vec<RegionTelemetrySample>,
    }

    impl MetricStream for ExactSamples {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> ::core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(None)
        }

        fn next_activation_sample(
            &mut self,
        ) -> ::core::result::Result<
            Option<ActivationTelemetrySample>,
            Self::Error,
        > {
            Ok(self.activation.pop())
        }

        fn next_region_sample(
            &mut self,
        ) -> ::core::result::Result<Option<RegionTelemetrySample>, Self::Error>
        {
            Ok(self.region.pop())
        }
    }

    fn regional_activation() -> ActivationIdentity {
        ActivationIdentity {
            device: None,
            lane: ExecutionLane::EbpfUser,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Ebpf,
            transport: String::from("internal-user-ebpf-region-v1"),
        }
    }

    fn regional_model() -> CostModel {
        let mut model = model();
        model.insert(TargetCost {
            target: Target::Ebpf,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        });
        model
    }

    fn two_function_graph() -> Module {
        Module {
            functions: vec![
                Function::new("entry", Signature::default()),
                Function::new("region", Signature::default()),
            ],
            ..Module::default()
        }
    }

    fn graph(key: u64) -> Module {
        let mut function = Function::new("hinted", Signature::default());
        function.runtime_hints.push(key);
        Module {
            functions: vec![function],
            ..Module::default()
        }
    }

    fn model() -> CostModel {
        CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        })
        .unwrap()
    }

    fn sample(sequence: u64, key: u64, value: u64) -> TelemetrySample {
        TelemetrySample {
            sequence,
            origin: MetricOrigin::Runtime,
            kind: MetricKind::RuntimeHint(key),
            target: Target::Wasm,
            device: None,
            value,
        }
    }

    #[test]
    fn accepts_only_newer_relevant_runtime_profiles() {
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let graph = graph(7);
        let update = feedback
            .ingest(
                &mut environment,
                &mut Samples(vec![sample(2, 7, 12)]),
                &graph,
                &model(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(update.affected_functions(), [0]);
        assert_eq!(update.newest_sequence(), 2);
        assert_eq!(feedback.profiles()[0].value, 12);

        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut Samples(vec![sample(1, 7, 99)]),
                    &graph,
                    &model(),
                )
                .unwrap()
                .is_none()
        );
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut Samples(vec![sample(100, 8, 1)]),
                    &graph,
                    &model(),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            feedback.profiles(),
            [super::RuntimeProfile {
                device: None,
                key: 7,
                sequence: 2,
                target: Target::Wasm,
                value: 12,
            }]
        );
    }

    #[test]
    fn cost_telemetry_replans_target_compatible_functions() {
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let mut execution = sample(9, 0, 37);
        execution.kind = MetricKind::ExecutionNsPerQuery;

        let update = feedback
            .ingest(
                &mut environment,
                &mut Samples(vec![execution.clone()]),
                &graph(7),
                &model(),
            )
            .unwrap()
            .unwrap();

        assert_eq!(update.affected_functions(), [0]);
        assert_eq!(update.newest_sequence(), 9);
        assert!(feedback.profiles().is_empty());
        assert_eq!(environment.telemetry.samples(), [execution]);
    }

    #[test]
    fn availability_reenables_declared_but_never_invents_opaque_device() {
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let mut device =
            DeviceResource::new("gpu0", DeviceClass::Gpu, vec![Target::Cuda]);
        device.available = false;
        environment.devices.insert(device);
        let mut costs = model();
        costs.insert(TargetCost {
            target: Target::Cuda,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        });
        let available = TelemetrySample {
            sequence: 1,
            origin: MetricOrigin::External,
            kind: MetricKind::Available,
            target: Target::Cuda,
            device: Some(String::from("gpu0")),
            value: 1,
        };
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut Samples(vec![available]),
                    &graph(7),
                    &costs,
                )
                .unwrap()
                .is_some()
        );
        assert_eq!(
            environment.candidates(&Target::Cuda).collect::<Vec<_>>(),
            [Some("gpu0")],
        );

        let unknown = TelemetrySample {
            sequence: 2,
            origin: MetricOrigin::External,
            kind: MetricKind::Available,
            target: Target::Cuda,
            device: Some(String::from("unknown")),
            value: 1,
        };
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut Samples(vec![unknown]),
                    &graph(7),
                    &costs,
                )
                .unwrap()
                .is_none()
        );
        assert!(!environment.declares_scope(&Target::Cuda, Some("unknown")));
        assert!(
            !environment
                .telemetry
                .samples()
                .iter()
                .any(|sample| { sample.device.as_deref() == Some("unknown") })
        );
    }

    #[test]
    fn exact_activation_and_region_epochs_reach_a_running_solve() {
        let host = ModuleId::new("feedback-ingest-host").unwrap();
        let artifact = ModuleId::new("feedback-ingest-artifact").unwrap();
        let region = RegionTelemetryIdentity {
            activation: regional_activation(),
            artifact,
            block: 0,
            function: 1,
            host,
            workload: Workload::queries(1),
        };
        let setup = ActivationTelemetrySample {
            activation: regional_activation(),
            host: Some(host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::External,
            sequence: 1,
            value: 5,
        };
        let visit = RegionTelemetrySample {
            region: region.clone(),
            kind: MetricKind::RegionExecutionNsPerVisit,
            origin: MetricOrigin::External,
            sequence: 2,
            value: 9,
        };
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        environment.host_identity = Some(host);
        let graph = two_function_graph();
        let model = regional_model();

        // An activation-scoped setup cost reaches every function that can use
        // its target; an exact region observation reaches only the one
        // function its identity names.
        let update = feedback
            .ingest(
                &mut environment,
                &mut ExactSamples {
                    activation: vec![setup.clone()],
                    region: vec![visit.clone()],
                },
                &graph,
                &model,
            )
            .unwrap()
            .unwrap();
        assert_eq!(update.affected_functions(), [0, 1]);
        assert_eq!(update.newest_sequence(), 2);
        assert_eq!(environment.telemetry.activation_samples(), [setup.clone()]);
        assert_eq!(environment.telemetry.region_samples(), [visit.clone()]);

        // Replaying the same epoch is not newer, so nothing is replanned and
        // neither series gains a second, ambiguous equal-sequence record.
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut ExactSamples {
                        activation: vec![setup],
                        region: vec![visit.clone()],
                    },
                    &graph,
                    &model,
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(environment.telemetry.activation_samples().len(), 1);
        assert_eq!(environment.telemetry.region_samples().len(), 1);
    }

    #[test]
    fn exact_observations_of_another_host_never_enter_this_solve() {
        let host = ModuleId::new("feedback-ingest-local-host").unwrap();
        let foreign = ModuleId::new("feedback-ingest-other-host").unwrap();
        let artifact = ModuleId::new("feedback-ingest-artifact").unwrap();
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        environment.host_identity = Some(host);
        let graph = two_function_graph();
        let model = regional_model();

        // Region and activation costs are bound to the exact host that
        // produced them, so another host's measurements are inert here and
        // must not be reported as a cause for replanning.
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut ExactSamples {
                        activation: vec![ActivationTelemetrySample {
                            activation: regional_activation(),
                            host: Some(foreign),
                            kind: MetricKind::ExecutionSetupNs,
                            origin: MetricOrigin::External,
                            sequence: 3,
                            value: 5,
                        }],
                        region: vec![RegionTelemetrySample {
                            region: RegionTelemetryIdentity {
                                activation: regional_activation(),
                                artifact,
                                block: 0,
                                function: 1,
                                host: foreign,
                                workload: Workload::queries(1),
                            },
                            kind: MetricKind::RegionExecutionNsPerVisit,
                            origin: MetricOrigin::External,
                            sequence: 4,
                            value: 9,
                        }],
                    },
                    &graph,
                    &model,
                )
                .unwrap()
                .is_none()
        );
        assert!(environment.telemetry.activation_samples().is_empty());
        assert!(environment.telemetry.region_samples().is_empty());

        // A region naming a function this graph does not have is equally
        // inert: no candidate here can ever read it back.
        assert!(
            feedback
                .ingest(
                    &mut environment,
                    &mut ExactSamples {
                        activation: Vec::new(),
                        region: vec![RegionTelemetrySample {
                            region: RegionTelemetryIdentity {
                                activation: regional_activation(),
                                artifact,
                                block: 0,
                                function: 7,
                                host,
                                workload: Workload::queries(1),
                            },
                            kind: MetricKind::RegionPreparationNs,
                            origin: MetricOrigin::External,
                            sequence: 5,
                            value: 1,
                        }],
                    },
                    &graph,
                    &model,
                )
                .unwrap()
                .is_none()
        );
        assert!(environment.telemetry.region_samples().is_empty());
    }

    #[test]
    fn rejects_an_oversized_epoch_without_partial_state() {
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let samples = (0..=MAX_RUNTIME_SAMPLES_PER_EPOCH)
            .map(|sequence| sample(sequence.to_u64() + 1, 7, 1))
            .collect();
        let error = feedback
            .ingest(
                &mut environment,
                &mut Samples(samples),
                &graph(7),
                &model(),
            )
            .unwrap_err();
        assert!(matches!(error, RuntimeFeedbackError::LimitExceeded));
        assert!(feedback.profiles().is_empty());
        assert!(environment.telemetry.samples().is_empty());
    }

    #[test]
    fn rejects_a_new_profile_when_the_bounded_table_is_full() {
        let mut function = Function::new("bounded", Signature::default());
        function.runtime_hints = (0..=MAX_RUNTIME_PROFILES.to_u64()).collect();
        let graph = Module {
            functions: vec![function],
            ..Module::default()
        };
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let initial = (0..MAX_RUNTIME_PROFILES)
            .map(|key| sample(key.to_u64() + 1, key.to_u64(), 1))
            .collect();
        feedback
            .ingest(&mut environment, &mut Samples(initial), &graph, &model())
            .unwrap()
            .unwrap();
        assert_eq!(feedback.profiles().len(), MAX_RUNTIME_PROFILES);
        assert_eq!(environment.telemetry.samples().len(), MAX_RUNTIME_PROFILES);

        let error = feedback
            .ingest(
                &mut environment,
                &mut Samples(vec![sample(
                    1_000,
                    MAX_RUNTIME_PROFILES.to_u64(),
                    2,
                )]),
                &graph,
                &model(),
            )
            .unwrap_err();
        assert!(matches!(error, RuntimeFeedbackError::LimitExceeded));
        assert_eq!(feedback.profiles().len(), MAX_RUNTIME_PROFILES);
        assert_eq!(environment.telemetry.samples().len(), MAX_RUNTIME_PROFILES);
    }
}
