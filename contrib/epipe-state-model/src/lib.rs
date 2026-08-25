//! Exhaustive finite-state models for the local ePipe safety obligations.
//!
//! The explorer deliberately depends on `core` and `alloc` alone.  Each
//! model exposes an acyclic transition relation, a safety predicate, and an
//! explicit premise-weakened variant.  Breadth-first and depth-first traversals
//! must agree on the reachable state set before a positive result is accepted.
//!
//! State containers are ordered rather than hashed: `alloc` offers no hasher,
//! and every model node is a tuple of scalars that already orders totally.

#![no_std]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    string::String,
    vec,
    vec::Vec,
};
use core::fmt;

/// Hard limits supplied by the experiment contract rather than compiled into
/// the model.  A run fails closed when any limit is exhausted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_states: usize,
    /// Complete terminal paths allowed in the positive depth-first traversal.
    /// Mutant search is bounded by `max_states` and `max_depth`.
    pub max_terminal_paths: u128,
    pub max_depth: usize,
}

impl Limits {
    pub fn validate(self) -> Result<Self, ExploreError> {
        if self.max_states == 0
            || self.max_terminal_paths == 0
            || self.max_depth == 0
        {
            return Err(ExploreError::InvalidConfiguration(
                "all exploration limits must be positive".into(),
            ));
        }
        Ok(self)
    }
}

/// The four bounded local obligations evaluated by the paper.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModelKind {
    Publication,
    GenerationAdoption,
    ReuseIdentity,
    ReferenceLifetime,
}

impl ModelKind {
    pub const ALL: [Self; 4] = [
        Self::Publication,
        Self::GenerationAdoption,
        Self::ReuseIdentity,
        Self::ReferenceLifetime,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Publication => "publication",
            Self::GenerationAdoption => "generation-adoption",
            Self::ReuseIdentity => "reuse-identity",
            Self::ReferenceLifetime => "reference-lifetime",
        }
    }
}

impl fmt::Display for ModelKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Selects the complete protocol or the corresponding one-premise mutant.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Variant {
    Complete,
    WeakenedPremise,
}

impl Variant {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::WeakenedPremise => "weakened-premise",
        }
    }
}

/// Run-time model parameters.  `reuse_generations` controls how many
/// publications reuse the descriptor in the identity model.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModelConfig {
    pub reuse_generations: u32,
}

impl ModelConfig {
    pub fn validate(self) -> Result<Self, ExploreError> {
        if self.reuse_generations < 2 {
            return Err(ExploreError::InvalidConfiguration(
                "reuse_generations must be at least two".into(),
            ));
        }
        Ok(self)
    }
}

/// One labelled edge in a counterexample.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Action(pub &'static str);

impl fmt::Display for Action {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum State {
    Publication(PublicationState),
    Generation(GenerationState),
    Reuse(ReuseState),
    Lifetime(LifetimeState),
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PublicationState {
    producer_pc: u8,
    consumer_pc: u8,
    producer_marker: bool,
    payload: u8,
    descriptor_published: bool,
    checksum: u8,
    completion_published: bool,
    payload_view: u8,
    checksum_view: u8,
    descriptor_observed: bool,
    completion_observed: bool,
    observed_payload: u8,
    observed_checksum: u8,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct GenerationState {
    publisher_pc: u8,
    recycler_pc: u8,
    consumer_pc: u8,
    slot_epoch: u32,
    slot_value: u32,
    descriptor_epoch: u32,
    observed_descriptor: u32,
    accepted_epoch: u32,
    accepted_value: u32,
    rejected: bool,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ReuseState {
    publisher_pc: u8,
    published_generations: u32,
    consumer_pc: u8,
    slot_epoch: u32,
    slot_value: u32,
    descriptor_epoch: u32,
    snapshot_epoch: u32,
    accepted_epoch: u32,
    accepted_value: u32,
    rejected: bool,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ReferenceOwner {
    Producer,
    Published,
    Consumer,
    Released,
    Recycled,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct LifetimeState {
    producer_pc: u8,
    consumer_pc: u8,
    recycler_pc: u8,
    owner: ReferenceOwner,
    slot_epoch: u32,
    slot_value: u32,
    observed_epoch: u32,
    observed_value: u32,
    adopted: bool,
    released: bool,
}

#[derive(Clone, Debug)]
struct Transition<S> {
    action: Action,
    state: S,
}

/// Declarative transition relation consumed by both traversal algorithms.
/// The explorer is independent of the protocol state's concrete shape.
trait Relation {
    type Node: Clone + Eq + Ord;

    fn kind(&self) -> ModelKind;
    fn initial(&self) -> Self::Node;
    fn transitions(&self, state: &Self::Node) -> Vec<Transition<Self::Node>>;
    fn is_terminal(&self, state: &Self::Node) -> bool;
    fn invariant(&self, state: &Self::Node) -> Result<(), String>;
}

/// A shortest safety counterexample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counterexample {
    pub reason: String,
    pub trace: Vec<Action>,
}

/// Complete positive-run statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositiveReport {
    pub model: ModelKind,
    pub reachable_states: usize,
    pub terminal_paths: u128,
    pub maximum_depth: usize,
}

/// Complete mutant-run statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutantReport {
    pub model: ModelKind,
    pub counterexample: Counterexample,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExploreError {
    InvalidConfiguration(String),
    StateLimit {
        limit: usize,
    },
    PathLimit {
        limit: u128,
    },
    DepthLimit {
        limit: usize,
    },
    DeadEnd {
        model: ModelKind,
    },
    SafetyViolation(Counterexample),
    TraversalDisagreement {
        model: ModelKind,
        breadth_first_states: usize,
        depth_first_states: usize,
    },
    MutantSurvived {
        model: ModelKind,
    },
    CountOverflow,
}

impl fmt::Display for ExploreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(formatter, "invalid configuration: {message}")
            }
            Self::StateLimit { limit } => {
                write!(formatter, "reachable-state limit {limit} exhausted")
            }
            Self::PathLimit { limit } => {
                write!(
                    formatter,
                    "complete-terminal-path limit {limit} exhausted"
                )
            }
            Self::DepthLimit { limit } => {
                write!(formatter, "transition-depth limit {limit} exhausted")
            }
            Self::DeadEnd { model } => {
                write!(formatter, "{model} reached a nonterminal dead end")
            }
            Self::SafetyViolation(counterexample) => {
                write!(formatter, "safety violation: {}", counterexample.reason)
            }
            Self::TraversalDisagreement {
                model,
                breadth_first_states,
                depth_first_states,
            } => write!(
                formatter,
                "{model} traversal disagreement: breadth-first={breadth_first_states}, depth-first={depth_first_states}"
            ),
            Self::MutantSurvived { model } => {
                write!(formatter, "{model} weakened-premise mutant survived")
            }
            Self::CountOverflow => {
                formatter.write_str("exploration counter overflow")
            }
        }
    }
}

impl ::core::error::Error for ExploreError {}

/// Exhaustively verifies one complete model with independent breadth-first and
/// depth-first traversals over the same declarative transition relation.
pub fn verify_complete(
    kind: ModelKind,
    config: ModelConfig,
    limits: Limits,
) -> Result<PositiveReport, ExploreError> {
    let config = config.validate()?;
    let limits = limits.validate()?;
    let model = ProtocolModel {
        kind,
        variant: Variant::Complete,
        config,
    };
    let summary = explore_complete_relation(&model, limits)?;
    Ok(PositiveReport {
        model: kind,
        reachable_states: summary.reachable_states,
        terminal_paths: summary.terminal_paths,
        maximum_depth: summary.maximum_depth,
    })
}

#[derive(Debug)]
struct ExplorationSummary {
    reachable_states: usize,
    terminal_paths: u128,
    maximum_depth: usize,
}

fn explore_complete_relation<R>(
    model: &R,
    limits: Limits,
) -> Result<ExplorationSummary, ExploreError>
where
    R: Relation,
{
    let breadth = breadth_first(model, limits)?;
    let depth = depth_first(model, limits)?;
    if breadth.states != depth.states {
        return Err(ExploreError::TraversalDisagreement {
            model: model.kind(),
            breadth_first_states: breadth.states.len(),
            depth_first_states: depth.states.len(),
        });
    }
    Ok(ExplorationSummary {
        reachable_states: breadth.states.len(),
        terminal_paths: depth.terminal_paths,
        maximum_depth: depth.maximum_depth,
    })
}

/// Verifies that removing exactly the named local premise exposes a concrete
/// safety counterexample.
pub fn verify_mutant(
    kind: ModelKind,
    config: ModelConfig,
    limits: Limits,
) -> Result<MutantReport, ExploreError> {
    let config = config.validate()?;
    let limits = limits.validate()?;
    let model = ProtocolModel {
        kind,
        variant: Variant::WeakenedPremise,
        config,
    };
    match breadth_first(&model, limits) {
        Err(ExploreError::SafetyViolation(counterexample)) => {
            Ok(MutantReport {
                model: kind,
                counterexample,
            })
        }
        Err(error) => Err(error),
        Ok(_) => Err(ExploreError::MutantSurvived { model: kind }),
    }
}

struct ProtocolModel {
    kind: ModelKind,
    variant: Variant,
    config: ModelConfig,
}

impl Relation for ProtocolModel {
    type Node = State;

    fn kind(&self) -> ModelKind {
        self.kind
    }

    fn initial(&self) -> Self::Node {
        ProtocolModel::initial(self)
    }

    fn transitions(&self, state: &Self::Node) -> Vec<Transition<Self::Node>> {
        ProtocolModel::transitions(self, state)
    }

    fn is_terminal(&self, state: &Self::Node) -> bool {
        ProtocolModel::is_terminal(self, state)
    }

    fn invariant(&self, state: &Self::Node) -> Result<(), String> {
        ProtocolModel::invariant(self, state)
    }
}

impl ProtocolModel {
    fn initial(&self) -> State {
        match self.kind {
            ModelKind::Publication => State::Publication(PublicationState {
                producer_pc: 0,
                consumer_pc: 0,
                producer_marker: false,
                payload: 0,
                descriptor_published: false,
                checksum: 0,
                completion_published: false,
                payload_view: 0,
                checksum_view: 0,
                descriptor_observed: false,
                completion_observed: false,
                observed_payload: 0,
                observed_checksum: 0,
            }),
            ModelKind::GenerationAdoption => {
                State::Generation(GenerationState {
                    publisher_pc: 0,
                    recycler_pc: 0,
                    consumer_pc: 0,
                    slot_epoch: 0,
                    slot_value: 0,
                    descriptor_epoch: 0,
                    observed_descriptor: 0,
                    accepted_epoch: 0,
                    accepted_value: 0,
                    rejected: false,
                })
            }
            ModelKind::ReuseIdentity => State::Reuse(ReuseState {
                publisher_pc: 0,
                published_generations: 0,
                consumer_pc: 0,
                slot_epoch: 0,
                slot_value: 0,
                descriptor_epoch: 0,
                snapshot_epoch: 0,
                accepted_epoch: 0,
                accepted_value: 0,
                rejected: false,
            }),
            ModelKind::ReferenceLifetime => State::Lifetime(LifetimeState {
                producer_pc: 0,
                consumer_pc: 0,
                recycler_pc: 0,
                owner: ReferenceOwner::Producer,
                slot_epoch: 0,
                slot_value: 0,
                observed_epoch: 0,
                observed_value: 0,
                adopted: false,
                released: false,
            }),
        }
    }

    fn transitions(&self, state: &State) -> Vec<Transition<State>> {
        match state {
            State::Publication(state) => self.publication_transitions(*state),
            State::Generation(state) => self.generation_transitions(*state),
            State::Reuse(state) => self.reuse_transitions(*state),
            State::Lifetime(state) => self.lifetime_transitions(*state),
        }
    }

    fn is_terminal(&self, state: &State) -> bool {
        match state {
            State::Publication(state) => {
                state.producer_pc == 5 && state.consumer_pc == 7
            }
            State::Generation(state) => {
                state.publisher_pc == 2
                    && state.recycler_pc == 1
                    && (state.consumer_pc == 3 || state.rejected)
            }
            State::Reuse(state) => {
                state.published_generations == self.config.reuse_generations
                    && state.publisher_pc == 0
                    && (state.consumer_pc == 3 || state.rejected)
            }
            State::Lifetime(state) => {
                state.producer_pc == 2
                    && state.consumer_pc == 3
                    && state.recycler_pc == 1
            }
        }
    }

    fn invariant(&self, state: &State) -> Result<(), String> {
        match state {
            State::Publication(state) => {
                if state.consumer_pc == 7 {
                    if state.descriptor_observed && state.observed_payload != 1
                    {
                        return Err(
                            "acquire-observed descriptor exposed a stale payload"
                                .into(),
                        );
                    }
                    if state.completion_observed && state.observed_checksum != 1
                    {
                        return Err(
                            "acquire-observed completion exposed a stale checksum"
                                .into(),
                        );
                    }
                }
                Ok(())
            }
            State::Generation(state) => {
                if state.consumer_pc == 3
                    && (state.accepted_epoch != state.observed_descriptor
                        || state.accepted_value != state.accepted_epoch)
                {
                    Err("generation adoption accepted a value whose epoch differs from the captured descriptor".into())
                } else {
                    Ok(())
                }
            }
            State::Reuse(state) => {
                if state.consumer_pc == 3
                    && state.accepted_value != state.accepted_epoch
                {
                    Err("reuse admitted an earlier descriptor identity at point of use".into())
                } else {
                    Ok(())
                }
            }
            State::Lifetime(state) => {
                if state.adopted
                    && state.consumer_pc >= 2
                    && (state.observed_epoch != 1 || state.observed_value != 1)
                {
                    Err("consumer dereferenced a slot recycled before reference release".into())
                } else if state.adopted
                    && state.consumer_pc == 3
                    && !state.released
                {
                    Err("consumer completed without a valid live-to-released transition".into())
                } else {
                    Ok(())
                }
            }
        }
    }

    fn publication_transitions(
        &self,
        state: PublicationState,
    ) -> Vec<Transition<State>> {
        let mut output = Vec::with_capacity(4);
        match state.producer_pc {
            0 => {
                let mut next = state;
                next.producer_marker = true;
                next.producer_pc = 1;
                output.push(transition(
                    "producer.publish-initialized-marker-release",
                    State::Publication(next),
                ));
            }
            1 => {
                let mut next = state;
                next.payload = 1;
                next.producer_pc = 2;
                output.push(transition(
                    "producer.write-sealed-payload",
                    State::Publication(next),
                ));
            }
            2 => {
                let mut next = state;
                next.descriptor_published = true;
                next.producer_pc = 3;
                output.push(transition(
                    "producer.publish-descriptor-release",
                    State::Publication(next),
                ));
            }
            3 => {
                let mut next = state;
                next.checksum = 1;
                next.producer_pc = 4;
                output.push(transition(
                    "producer.write-terminal-checksum",
                    State::Publication(next),
                ));
            }
            4 => {
                let mut next = state;
                next.completion_published = true;
                next.producer_pc = 5;
                output.push(transition(
                    "producer.publish-completion-release",
                    State::Publication(next),
                ));
            }
            _ => {}
        }
        match state.consumer_pc {
            0 => {
                let mut missed = state;
                missed.consumer_pc = 7;
                output.push(transition(
                    "consumer.observe-producer-marker-miss",
                    State::Publication(missed),
                ));
                if state.producer_marker {
                    let mut observed = state;
                    observed.consumer_pc = 1;
                    output.push(transition(
                        "consumer.observe-producer-marker-acquire",
                        State::Publication(observed),
                    ));
                }
            }
            1 => {
                let mut missed = state;
                missed.consumer_pc = 4;
                output.push(transition(
                    "consumer.observe-descriptor-miss",
                    State::Publication(missed),
                ));
                if state.descriptor_published {
                    let mut fresh = state;
                    fresh.descriptor_observed = true;
                    fresh.payload_view = state.payload;
                    fresh.consumer_pc = 2;
                    output.push(transition(
                        "consumer.observe-descriptor-acquire-fresh",
                        State::Publication(fresh),
                    ));
                    if self.variant == Variant::WeakenedPremise {
                        let mut stale = state;
                        stale.descriptor_observed = true;
                        stale.consumer_pc = 2;
                        output.push(transition(
                            "consumer.observe-descriptor-relaxed-stale",
                            State::Publication(stale),
                        ));
                    }
                }
            }
            2 => {
                let mut next = state;
                next.observed_payload = state.payload_view;
                next.consumer_pc = 3;
                output.push(transition(
                    "consumer.read-payload-from-acquired-view",
                    State::Publication(next),
                ));
            }
            3 => {
                let mut next = state;
                next.consumer_pc = 4;
                output.push(transition(
                    "consumer.finish-payload-observation",
                    State::Publication(next),
                ));
            }
            4 => {
                let mut missed = state;
                missed.consumer_pc = 7;
                output.push(transition(
                    "consumer.observe-completion-miss",
                    State::Publication(missed),
                ));
                if state.completion_published {
                    let mut fresh = state;
                    fresh.completion_observed = true;
                    fresh.checksum_view = state.checksum;
                    fresh.consumer_pc = 5;
                    output.push(transition(
                        "consumer.observe-completion-acquire-fresh",
                        State::Publication(fresh),
                    ));
                    if self.variant == Variant::WeakenedPremise {
                        let mut stale = state;
                        stale.completion_observed = true;
                        stale.consumer_pc = 5;
                        output.push(transition(
                            "consumer.observe-completion-relaxed-stale",
                            State::Publication(stale),
                        ));
                    }
                }
            }
            5 => {
                let mut next = state;
                next.observed_checksum = state.checksum_view;
                next.consumer_pc = 6;
                output.push(transition(
                    "consumer.read-checksum-from-acquired-view",
                    State::Publication(next),
                ));
            }
            6 => {
                let mut next = state;
                next.consumer_pc = 7;
                output.push(transition(
                    "consumer.accept-observation",
                    State::Publication(next),
                ));
            }
            _ => {}
        }
        output
    }

    fn generation_transitions(
        &self,
        state: GenerationState,
    ) -> Vec<Transition<State>> {
        let mut output = Vec::with_capacity(3);
        match state.publisher_pc {
            0 => {
                let mut next = state;
                next.slot_epoch = 1;
                next.slot_value = 1;
                next.publisher_pc = 1;
                output.push(transition(
                    "publisher.write-generation-1",
                    State::Generation(next),
                ));
            }
            1 => {
                let mut next = state;
                next.descriptor_epoch = 1;
                next.publisher_pc = 2;
                output.push(transition(
                    "publisher.publish-generation-1",
                    State::Generation(next),
                ));
            }
            _ => {}
        }
        if state.recycler_pc == 0 && state.descriptor_epoch == 1 {
            let mut next = state;
            next.slot_epoch = 2;
            next.slot_value = 2;
            next.recycler_pc = 1;
            output.push(transition(
                "recycler.overwrite-slot-generation-2",
                State::Generation(next),
            ));
        }
        match state.consumer_pc {
            0 if state.descriptor_epoch != 0 => {
                let mut next = state;
                next.observed_descriptor = state.descriptor_epoch;
                next.consumer_pc = 1;
                output.push(transition(
                    "consumer.capture-descriptor",
                    State::Generation(next),
                ));
            }
            1 if !state.rejected => {
                let matches = state.observed_descriptor == state.slot_epoch;
                let mut next = state;
                if matches || self.variant == Variant::WeakenedPremise {
                    next.accepted_epoch = state.observed_descriptor;
                    next.accepted_value = state.slot_value;
                    next.consumer_pc = 2;
                    output.push(transition(
                        "consumer.adopt-after-generation-check",
                        State::Generation(next),
                    ));
                } else {
                    next.rejected = true;
                    output.push(transition(
                        "consumer.reject-generation-mismatch",
                        State::Generation(next),
                    ));
                }
            }
            2 => {
                let mut next = state;
                next.consumer_pc = 3;
                output.push(transition(
                    "consumer.accept-slot",
                    State::Generation(next),
                ));
            }
            _ => {}
        }
        output
    }

    fn reuse_transitions(&self, state: ReuseState) -> Vec<Transition<State>> {
        let mut output = Vec::with_capacity(2);
        if state.published_generations < self.config.reuse_generations {
            match state.publisher_pc {
                0 => {
                    let Some(generation) =
                        state.published_generations.checked_add(1)
                    else {
                        return output;
                    };
                    let mut next = state;
                    next.slot_epoch = generation;
                    next.slot_value = generation;
                    next.publisher_pc = 1;
                    output.push(transition(
                        "publisher.write-next-generation",
                        State::Reuse(next),
                    ));
                }
                1 => {
                    let mut next = state;
                    next.descriptor_epoch = state.slot_epoch;
                    next.published_generations += 1;
                    next.publisher_pc = 0;
                    output.push(transition(
                        "publisher.reuse-descriptor-publish",
                        State::Reuse(next),
                    ));
                }
                _ => {}
            }
        }
        match state.consumer_pc {
            0 if state.descriptor_epoch != 0 => {
                let mut next = state;
                next.snapshot_epoch = state.descriptor_epoch;
                next.consumer_pc = 1;
                output.push(transition(
                    "consumer.capture-descriptor-snapshot",
                    State::Reuse(next),
                ));
            }
            1 if !state.rejected && state.publisher_pc == 0 => {
                let matches = state.snapshot_epoch == state.descriptor_epoch
                    && state.snapshot_epoch == state.slot_epoch;
                let mut next = state;
                if matches || self.variant == Variant::WeakenedPremise {
                    next.accepted_epoch = state.snapshot_epoch;
                    next.accepted_value = state.slot_value;
                    next.consumer_pc = 3;
                    output.push(transition(
                        "consumer.point-of-use-identity-check",
                        State::Reuse(next),
                    ));
                } else {
                    next.rejected = true;
                    output.push(transition(
                        "consumer.reject-superseded-identity",
                        State::Reuse(next),
                    ));
                }
            }
            _ => {}
        }
        output
    }

    fn lifetime_transitions(
        &self,
        state: LifetimeState,
    ) -> Vec<Transition<State>> {
        let mut output = Vec::with_capacity(3);
        match state.producer_pc {
            0 => {
                let mut next = state;
                next.slot_epoch = 1;
                next.slot_value = 1;
                next.producer_pc = 1;
                output.push(transition(
                    "producer.write-owned-slot",
                    State::Lifetime(next),
                ));
            }
            1 => {
                let mut next = state;
                next.owner = ReferenceOwner::Published;
                next.producer_pc = 2;
                output.push(transition(
                    "producer.publish-and-transfer-reference",
                    State::Lifetime(next),
                ));
            }
            _ => {}
        }
        match state.consumer_pc {
            0 => {
                let mut missed = state;
                missed.consumer_pc = 3;
                output.push(transition(
                    "consumer.observe-publication-miss",
                    State::Lifetime(missed),
                ));
                if state.owner == ReferenceOwner::Published {
                    let mut adopted = state;
                    adopted.owner = ReferenceOwner::Consumer;
                    adopted.adopted = true;
                    adopted.consumer_pc = 1;
                    output.push(transition(
                        "consumer.adopt-sole-reference",
                        State::Lifetime(adopted),
                    ));
                }
            }
            1 if matches!(
                state.owner,
                ReferenceOwner::Consumer | ReferenceOwner::Recycled
            ) =>
            {
                let mut next = state;
                next.observed_epoch = state.slot_epoch;
                next.observed_value = state.slot_value;
                next.consumer_pc = 2;
                output.push(transition(
                    "consumer.dereference-live-slot",
                    State::Lifetime(next),
                ));
            }
            2 => {
                let mut next = state;
                if state.owner == ReferenceOwner::Consumer {
                    next.owner = ReferenceOwner::Released;
                    next.released = true;
                }
                next.consumer_pc = 3;
                output.push(transition(
                    "consumer.release-reference",
                    State::Lifetime(next),
                ));
            }
            _ => {}
        }
        if state.recycler_pc == 0 {
            let mut missed = state;
            missed.recycler_pc = 1;
            output.push(transition(
                "recycler.observe-release-miss",
                State::Lifetime(missed),
            ));
            let enabled = state.released
                || (self.variant == Variant::WeakenedPremise
                    && state.producer_pc == 2
                    && !state.released);
            if enabled {
                let mut next = state;
                next.owner = ReferenceOwner::Recycled;
                next.slot_epoch = 2;
                next.slot_value = 2;
                next.recycler_pc = 1;
                output.push(transition(
                    "recycler.reuse-slot",
                    State::Lifetime(next),
                ));
            }
        }
        output
    }
}

fn transition(action: &'static str, state: State) -> Transition<State> {
    Transition {
        action: Action(action),
        state,
    }
}

struct BreadthReport<S> {
    states: BTreeSet<S>,
}

fn breadth_first<R>(
    model: &R,
    limits: Limits,
) -> Result<BreadthReport<R::Node>, ExploreError>
where
    R: Relation,
{
    let initial = model.initial();
    let mut queue = VecDeque::from([(initial.clone(), 0_usize)]);
    let mut predecessor: BTreeMap<R::Node, Option<(R::Node, Action)>> =
        BTreeMap::from([(initial, None)]);

    while let Some((state, depth)) = queue.pop_front() {
        if let Err(reason) = model.invariant(&state) {
            return Err(ExploreError::SafetyViolation(Counterexample {
                reason,
                trace: reconstruct_trace(&predecessor, &state),
            }));
        }
        let transitions = model.transitions(&state);
        if transitions.is_empty() {
            if !model.is_terminal(&state) {
                return Err(ExploreError::DeadEnd {
                    model: model.kind(),
                });
            }
            continue;
        }
        if depth >= limits.max_depth {
            return Err(ExploreError::DepthLimit {
                limit: limits.max_depth,
            });
        }
        for transition in transitions {
            if predecessor.contains_key(&transition.state) {
                continue;
            }
            if predecessor.len() >= limits.max_states {
                return Err(ExploreError::StateLimit {
                    limit: limits.max_states,
                });
            }
            predecessor.insert(
                transition.state.clone(),
                Some((state.clone(), transition.action)),
            );
            queue.push_back((transition.state, depth + 1));
        }
    }
    Ok(BreadthReport {
        states: predecessor.into_keys().collect(),
    })
}

fn reconstruct_trace<S>(
    predecessor: &BTreeMap<S, Option<(S, Action)>>,
    state: &S,
) -> Vec<Action>
where
    S: Ord,
{
    let mut cursor = state;
    let mut reversed = Vec::new();
    while let Some(Some((previous, action))) = predecessor.get(cursor) {
        reversed.push(action.clone());
        cursor = previous;
    }
    reversed.reverse();
    reversed
}

struct DepthReport<S> {
    states: BTreeSet<S>,
    terminal_paths: u128,
    maximum_depth: usize,
}

fn depth_first<R>(
    model: &R,
    limits: Limits,
) -> Result<DepthReport<R::Node>, ExploreError>
where
    R: Relation,
{
    let initial = model.initial();
    let mut stack = vec![(initial, 0_usize)];
    let mut states = BTreeSet::new();
    let mut terminal_paths = 0_u128;
    let mut maximum_depth = 0_usize;
    while let Some((state, depth)) = stack.pop() {
        model.invariant(&state).map_err(|reason| {
            ExploreError::SafetyViolation(Counterexample {
                reason,
                trace: Vec::new(),
            })
        })?;
        if !states.contains(&state) && states.len() >= limits.max_states {
            return Err(ExploreError::StateLimit {
                limit: limits.max_states,
            });
        }
        states.insert(state.clone());
        maximum_depth = maximum_depth.max(depth);
        let transitions = model.transitions(&state);
        if transitions.is_empty() {
            if !model.is_terminal(&state) {
                return Err(ExploreError::DeadEnd {
                    model: model.kind(),
                });
            }
            terminal_paths = advance_terminal_paths(
                terminal_paths,
                limits.max_terminal_paths,
            )?;
            continue;
        }
        if depth >= limits.max_depth {
            return Err(ExploreError::DepthLimit {
                limit: limits.max_depth,
            });
        }
        for transition in transitions.into_iter().rev() {
            stack.push((transition.state, depth + 1));
        }
    }
    Ok(DepthReport {
        states,
        terminal_paths,
        maximum_depth,
    })
}

fn advance_terminal_paths(
    current: u128,
    limit: u128,
) -> Result<u128, ExploreError> {
    let next = current.checked_add(1).ok_or(ExploreError::CountOverflow)?;
    if next > limit {
        return Err(ExploreError::PathLimit { limit });
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_states: 100_000,
        max_terminal_paths: 10_000_000,
        max_depth: 128,
    };
    const CONFIG: ModelConfig = ModelConfig {
        reuse_generations: 2,
    };

    #[test]
    fn complete_models_match_the_exhaustive_oracle() {
        let expected = [
            (ModelKind::Publication, 40, 142, 12),
            (ModelKind::GenerationAdoption, 11, 4, 6),
            (ModelKind::ReuseIdentity, 14, 4, 6),
            (ModelKind::ReferenceLifetime, 19, 19, 6),
        ];
        for (kind, reachable_states, terminal_paths, maximum_depth) in expected
        {
            assert_eq!(
                verify_complete(kind, CONFIG, LIMITS).unwrap(),
                PositiveReport {
                    model: kind,
                    reachable_states,
                    terminal_paths,
                    maximum_depth,
                }
            );
        }
    }

    #[test]
    fn every_weakened_premise_matches_its_shortest_counterexample() {
        let expected = [
            (
                ModelKind::Publication,
                "acquire-observed descriptor exposed a stale payload",
                vec![
                    "producer.publish-initialized-marker-release",
                    "producer.write-sealed-payload",
                    "producer.publish-descriptor-release",
                    "consumer.observe-producer-marker-acquire",
                    "consumer.observe-descriptor-relaxed-stale",
                    "consumer.read-payload-from-acquired-view",
                    "consumer.finish-payload-observation",
                    "consumer.observe-completion-miss",
                ],
            ),
            (
                ModelKind::GenerationAdoption,
                "generation adoption accepted a value whose epoch differs from the captured descriptor",
                vec![
                    "publisher.write-generation-1",
                    "publisher.publish-generation-1",
                    "recycler.overwrite-slot-generation-2",
                    "consumer.capture-descriptor",
                    "consumer.adopt-after-generation-check",
                    "consumer.accept-slot",
                ],
            ),
            (
                ModelKind::ReuseIdentity,
                "reuse admitted an earlier descriptor identity at point of use",
                vec![
                    "publisher.write-next-generation",
                    "publisher.reuse-descriptor-publish",
                    "publisher.write-next-generation",
                    "consumer.capture-descriptor-snapshot",
                    "publisher.reuse-descriptor-publish",
                    "consumer.point-of-use-identity-check",
                ],
            ),
            (
                ModelKind::ReferenceLifetime,
                "consumer dereferenced a slot recycled before reference release",
                vec![
                    "producer.write-owned-slot",
                    "producer.publish-and-transfer-reference",
                    "consumer.adopt-sole-reference",
                    "recycler.reuse-slot",
                    "consumer.dereference-live-slot",
                ],
            ),
        ];
        for (kind, reason, trace) in expected {
            let report = verify_mutant(kind, CONFIG, LIMITS).unwrap();
            assert_eq!(report.counterexample.reason, reason);
            assert_eq!(
                report
                    .counterexample
                    .trace
                    .iter()
                    .map(|action| action.0)
                    .collect::<Vec<_>>(),
                trace
            );
        }
    }

    #[test]
    fn reuse_bound_is_runtime_configurable() {
        let two = verify_complete(
            ModelKind::ReuseIdentity,
            ModelConfig {
                reuse_generations: 2,
            },
            LIMITS,
        )
        .unwrap();
        let four = verify_complete(
            ModelKind::ReuseIdentity,
            ModelConfig {
                reuse_generations: 4,
            },
            LIMITS,
        )
        .unwrap();
        assert!(four.reachable_states > two.reachable_states);
        assert!(four.terminal_paths > two.terminal_paths);
    }

    #[test]
    fn limits_fail_closed() {
        let oracles = [
            (ModelKind::Publication, 40, 142, 12),
            (ModelKind::GenerationAdoption, 11, 4, 6),
            (ModelKind::ReuseIdentity, 14, 4, 6),
            (ModelKind::ReferenceLifetime, 19, 19, 6),
        ];
        for (kind, max_states, max_terminal_paths, max_depth) in oracles {
            let exact = Limits {
                max_states,
                max_terminal_paths,
                max_depth,
            };
            verify_complete(kind, CONFIG, exact).unwrap();

            let cases = [
                (
                    Limits {
                        max_states: exact.max_states - 1,
                        ..exact
                    },
                    ExploreError::StateLimit {
                        limit: exact.max_states - 1,
                    },
                ),
                (
                    Limits {
                        max_terminal_paths: exact.max_terminal_paths - 1,
                        ..exact
                    },
                    ExploreError::PathLimit {
                        limit: exact.max_terminal_paths - 1,
                    },
                ),
                (
                    Limits {
                        max_depth: exact.max_depth - 1,
                        ..exact
                    },
                    ExploreError::DepthLimit {
                        limit: exact.max_depth - 1,
                    },
                ),
            ];
            for (limits, expected) in cases {
                assert_eq!(
                    verify_complete(kind, CONFIG, limits).unwrap_err(),
                    expected
                );
            }
        }
    }

    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    enum InjectedNode {
        Initial,
    }

    struct DeadEndRelation;

    impl Relation for DeadEndRelation {
        type Node = InjectedNode;

        fn kind(&self) -> ModelKind {
            ModelKind::Publication
        }

        fn initial(&self) -> Self::Node {
            InjectedNode::Initial
        }

        fn transitions(
            &self,
            _state: &Self::Node,
        ) -> Vec<Transition<Self::Node>> {
            Vec::new()
        }

        fn is_terminal(&self, _state: &Self::Node) -> bool {
            false
        }

        fn invariant(&self, _state: &Self::Node) -> Result<(), String> {
            Ok(())
        }
    }

    struct CycleRelation;

    impl Relation for CycleRelation {
        type Node = InjectedNode;

        fn kind(&self) -> ModelKind {
            ModelKind::Publication
        }

        fn initial(&self) -> Self::Node {
            InjectedNode::Initial
        }

        fn transitions(
            &self,
            state: &Self::Node,
        ) -> Vec<Transition<Self::Node>> {
            vec![Transition {
                action: Action("cycle"),
                state: state.clone(),
            }]
        }

        fn is_terminal(&self, _state: &Self::Node) -> bool {
            false
        }

        fn invariant(&self, _state: &Self::Node) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn injected_engine_failures_fail_closed() {
        assert_eq!(
            explore_complete_relation(&DeadEndRelation, LIMITS).unwrap_err(),
            ExploreError::DeadEnd {
                model: ModelKind::Publication,
            }
        );
        assert_eq!(
            explore_complete_relation(
                &CycleRelation,
                Limits {
                    max_depth: 3,
                    ..LIMITS
                },
            )
            .unwrap_err(),
            ExploreError::DepthLimit { limit: 3 }
        );
        assert_eq!(
            advance_terminal_paths(u128::MAX, u128::MAX).unwrap_err(),
            ExploreError::CountOverflow
        );
    }

    #[test]
    fn invalid_runtime_parameters_fail_closed() {
        assert!(matches!(
            verify_complete(
                ModelKind::ReuseIdentity,
                ModelConfig {
                    reuse_generations: 1,
                },
                LIMITS,
            ),
            Err(ExploreError::InvalidConfiguration(_))
        ));
        for limits in [
            Limits {
                max_states: 0,
                ..LIMITS
            },
            Limits {
                max_terminal_paths: 0,
                ..LIMITS
            },
            Limits {
                max_depth: 0,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                verify_complete(ModelKind::Publication, CONFIG, limits),
                Err(ExploreError::InvalidConfiguration(_))
            ));
        }
    }
}
