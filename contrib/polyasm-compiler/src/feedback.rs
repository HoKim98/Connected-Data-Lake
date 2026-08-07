//! Bounded, protocol-neutral runtime-hint profile updates.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    cost::CostModel,
    environment::{MetricKind, PlacementEnvironment, TelemetrySample},
    graph::Module,
    target::Target,
    telemetry::MetricStream,
};

/// Maximum normalized observations accepted at one snapshot boundary.
pub const MAX_RUNTIME_SAMPLES_PER_EPOCH: usize = 256;

/// Maximum distinct `(hint, target, device)` runtime profiles retained.
pub const MAX_RUNTIME_PROFILES: usize = 256;

/// One latest runtime profile selected by an opaque `wrap fn` hint key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeProfile {
    pub device: Option<String>,
    pub key: u64,
    pub sequence: u64,
    pub target: Target,
    pub value: u64,
}

/// A committed telemetry epoch that requires graph replanning.
#[derive(Clone, Debug, Eq, PartialEq)]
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeFeedbackError<E> {
    LimitExceeded,
    Source(E),
}

/// Latest runtime profiles and their monotonic observation sequences.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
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
    /// Only newer `RuntimeHint` observations whose key, target, and device are
    /// usable by this graph and cost model request replanning. Other normalized
    /// observations still update the shared placement environment.
    pub fn ingest<S>(
        &mut self,
        environment: &mut PlacementEnvironment,
        source: &mut S,
        graph: &Module,
        model: &CostModel,
    ) -> core::result::Result<
        Option<RuntimeFeedbackUpdate>,
        RuntimeFeedbackError<S::Error>,
    >
    where
        S: MetricStream,
    {
        let mut samples = Vec::new();
        loop {
            let sample =
                source.next_sample().map_err(RuntimeFeedbackError::Source)?;
            let Some(sample) = sample else {
                break;
            };
            if samples.len() == MAX_RUNTIME_SAMPLES_PER_EPOCH {
                return Err(RuntimeFeedbackError::LimitExceeded);
            }
            samples.push(sample);
        }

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
            let changed =
                candidate_environment.telemetry.update(sample.clone());
            let MetricKind::RuntimeHint(key) = sample.kind else {
                continue;
            };
            if !changed
                || functions.is_empty()
                || !Self::update_profile(&mut profiles, &sample, key)?
            {
                continue;
            }
            newest_sequence = newest_sequence.max(sample.sequence);
            for function in functions {
                if !affected_functions.contains(&function) {
                    affected_functions.push(function);
                }
            }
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
    ) -> core::result::Result<bool, RuntimeFeedbackError<E>> {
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

fn relevant_functions(
    sample: &TelemetrySample,
    graph: &Module,
    model: &CostModel,
    environment: &PlacementEnvironment,
) -> Vec<u32> {
    let MetricKind::RuntimeHint(key) = sample.kind else {
        return Vec::new();
    };
    if !model
        .targets()
        .iter()
        .any(|cost| cost.target == sample.target)
        || !environment.candidates(&sample.target).any(|device| {
            sample
                .device
                .as_deref()
                .is_none_or(|expected| device == Some(expected))
        })
    {
        return Vec::new();
    }
    graph
        .functions
        .iter()
        .enumerate()
        .filter(|(_, function)| function.runtime_hints.contains(&key))
        .filter_map(|(index, _)| u32::try_from(index).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::convert::Infallible;

    use super::{
        MAX_RUNTIME_PROFILES, MAX_RUNTIME_SAMPLES_PER_EPOCH,
        RuntimeFeedbackError, RuntimeHintFeedback,
    };
    use crate::{
        cost::{CostModel, ExecutionCost, TargetCost, TransferCost},
        environment::{
            MetricKind, MetricOrigin, PlacementEnvironment, TelemetrySample,
        },
        graph::{Function, Module, Signature},
        target::Target,
        telemetry::MetricStream,
    };

    struct Samples(Vec<TelemetrySample>);

    impl MetricStream for Samples {
        type Error = Infallible;

        fn next_sample(
            &mut self,
        ) -> core::result::Result<Option<TelemetrySample>, Self::Error>
        {
            Ok(self.0.pop())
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
    fn rejects_an_oversized_epoch_without_partial_state() {
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let samples = (0..=MAX_RUNTIME_SAMPLES_PER_EPOCH)
            .map(|sequence| sample(sequence as u64 + 1, 7, 1))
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
        function.runtime_hints = (0..=MAX_RUNTIME_PROFILES as u64).collect();
        let graph = Module {
            functions: vec![function],
            ..Module::default()
        };
        let mut feedback = RuntimeHintFeedback::new();
        let mut environment = PlacementEnvironment::local();
        let initial = (0..MAX_RUNTIME_PROFILES)
            .map(|key| sample(key as u64 + 1, key as u64, 1))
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
                    MAX_RUNTIME_PROFILES as u64,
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
