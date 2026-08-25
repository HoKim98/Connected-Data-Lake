extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use crate::{
    cost::{ActivationIdentity, Workload},
    error::{Error, ErrorKind, Result},
    partition::{GraphPlan, Region},
    target::Target,
};

use super::{
    CandidateAvailability, CandidateAvailabilityIndex,
    CandidateAvailabilityReason, ExecutionLane, MAX_ACTIVATIONS,
    MAX_STATE_CANDIDATES, SemanticCandidateKey, candidate_available,
    compare_activations,
};

const MAX_CANDIDATES_PER_REGION: usize = 16;
const MAX_REGIONS: usize = 65_536;

pub(super) struct FixedChargeSolution {
    pub(super) activation_cost_ns: u128,
    pub(super) activation_setup_ns: u128,
    pub(super) activation_variable_ns: u128,
    pub(super) candidate_evaluations: u64,
    pub(super) choices: Vec<usize>,
    pub(super) objective_ns: u128,
    pub(super) region_cost_ns: u128,
    pub(super) states_examined: u64,
}

struct BestSolution {
    activation_setup_ns: u128,
    activation_variable_ns: u128,
    choices: Vec<usize>,
    objective_ns: u128,
    region_cost_ns: u128,
    semantics: Vec<SemanticCandidateKey>,
}

fn has_enabled_portable_reference(
    availability: &CandidateAvailabilityIndex<'_>,
    function: u32,
    region: &Region,
) -> bool {
    region
        .candidates()
        .iter()
        .filter(|candidate| {
            candidate.reference_only
                && candidate.environment_available
                && candidate.target == Target::Wasm
                && availability
                    .get(function, region.block(), &candidate.activation)
                    .is_some_and(|record| {
                        record.available
                            && record.reason
                                == CandidateAvailabilityReason::PortableBootstrap
                    })
        })
        .count()
        == 1
}

pub(super) fn validate_availability<'a>(
    graphs: &[GraphPlan],
    availability: &'a [CandidateAvailability],
) -> Result<CandidateAvailabilityIndex<'a>> {
    let availability = CandidateAvailabilityIndex::new(availability)?;
    let mut expected = 0_usize;
    for graph in graphs {
        for region in graph.regions() {
            expected = expected
                .checked_add(region.candidates().len())
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        }
    }
    if availability.records.len() != expected {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let reason_valid = |record: &CandidateAvailability| match record.reason {
        CandidateAvailabilityReason::InternalWasm
        | CandidateAvailabilityReason::PortableBootstrap
        | CandidateAvailabilityReason::Ready => record.available,
        CandidateAvailabilityReason::BootstrapDeferred
        | CandidateAvailabilityReason::MissingRuntime
        | CandidateAvailabilityReason::MissingTelemetry
        | CandidateAvailabilityReason::NonTransactionalRuntime
        | CandidateAvailabilityReason::PrepareRejected
        | CandidateAvailabilityReason::EnvironmentUnavailable => {
            !record.available
        }
    };
    if availability.iter().any(|record| !reason_valid(record)) {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let incomplete_telemetry = graphs.iter().enumerate().any(|(function, graph)| {
        graph.regions().iter().any(|region| {
            region.visits() != 0
                && region.candidates().iter().any(|candidate| {
                    !candidate.reference_only
                        && candidate.environment_available
                        && !candidate.region_telemetry_available
                        && availability
                            .get(
                                function as u32,
                                region.block(),
                                &candidate.activation,
                            )
                            .is_some_and(|record| {
                                !record.available
                                    && matches!(
                                        record.reason,
                                        CandidateAvailabilityReason::BootstrapDeferred
                                            | CandidateAvailabilityReason::MissingTelemetry
                                    )
                            })
                        && has_enabled_portable_reference(
                            &availability,
                            function as u32,
                            region,
                        )
                })
        })
    });
    for (function, graph) in graphs.iter().enumerate() {
        for region in graph.regions() {
            let portable_reference = has_enabled_portable_reference(
                &availability,
                function as u32,
                region,
            );
            for candidate in region.candidates() {
                let record = availability
                    .get(function as u32, region.block(), &candidate.activation)
                    .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
                let identity_valid = if !candidate.environment_available {
                    !record.available
                        && record.reason
                            == CandidateAvailabilityReason::EnvironmentUnavailable
                } else if candidate.reference_only {
                    (!record.available
                        && record.reason
                            == CandidateAvailabilityReason::BootstrapDeferred)
                        || (candidate.target == Target::Wasm
                            && record.available
                                && record.reason
                                    == CandidateAvailabilityReason::PortableBootstrap)
                } else if incomplete_telemetry && record.available {
                    false
                } else if record.reason
                    == CandidateAvailabilityReason::BootstrapDeferred
                {
                    !record.available
                        && incomplete_telemetry
                        && portable_reference
                        && (region.visits() != 0
                            || candidate.region_telemetry_available)
                } else if !candidate.region_telemetry_available {
                    // A demanded candidate the executor probed is reported by
                    // the executor. Only an attested runtime inside a fully
                    // deferred bootstrap keeps the first fail-closed static
                    // reason instead, because nothing this process can probe
                    // ever prices a claim it cannot measure.
                    !record.available
                        && (region.visits() == 0
                            && record.reason
                                == CandidateAvailabilityReason::MissingTelemetry
                            || region.visits() != 0
                                && candidate.activation.lane
                                    != ExecutionLane::Wasm
                                && candidate.target != Target::Wasm
                                && (matches!(
                                    record.reason,
                                    CandidateAvailabilityReason::MissingRuntime
                                        | CandidateAvailabilityReason::NonTransactionalRuntime
                                        | CandidateAvailabilityReason::PrepareRejected
                                ) || incomplete_telemetry
                                    && portable_reference
                                    && candidate
                                        .activation
                                        .runtime_fingerprint
                                        .is_some()
                                    && record.reason
                                        == CandidateAvailabilityReason::MissingTelemetry))
                } else if let Some(reason) =
                    CandidateAvailabilityReason::static_unavailable(candidate)
                {
                    !record.available && record.reason == reason
                } else if candidate.target == Target::Wasm {
                    record.available
                        && record.reason
                            == CandidateAvailabilityReason::InternalWasm
                } else {
                    record.reason
                        != CandidateAvailabilityReason::BootstrapDeferred
                        && record.reason
                            != CandidateAvailabilityReason::EnvironmentUnavailable
                        && record.reason
                        != CandidateAvailabilityReason::InternalWasm
                        && record.reason
                            != CandidateAvailabilityReason::MissingTelemetry
                        && record.reason
                            != CandidateAvailabilityReason::PortableBootstrap
                };
                if !identity_valid {
                    return Err(Error::new(
                        ErrorKind::UnmodeledGlobalConstraint,
                    ));
                }
            }
        }
    }
    Ok(availability)
}
pub(super) fn exact_fixed_charge(
    functions: &[&GraphPlan],
    availability: &[CandidateAvailability],
    workload: Workload,
) -> Result<FixedChargeSolution> {
    let availability = CandidateAvailabilityIndex::new(availability)?;
    exact_fixed_charge_indexed(functions, &availability, workload)
}

pub(super) fn exact_fixed_charge_indexed(
    functions: &[&GraphPlan],
    availability: &CandidateAvailabilityIndex<'_>,
    workload: Workload,
) -> Result<FixedChargeSolution> {
    if availability.is_empty()
        && functions.iter().any(|graph| {
            graph.regions().iter().any(|region| {
                region.visits() != 0
                    && region.candidates().iter().any(|candidate| {
                        !candidate.reference_only
                            && candidate.environment_available
                            && !candidate.region_telemetry_available
                    })
            })
        })
    {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    let regions = functions
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph
                .regions()
                .iter()
                .map(move |region| (function as u32, region))
        })
        .collect::<Vec<_>>();
    if regions.len() > MAX_REGIONS {
        return Err(Error::new(ErrorKind::GlobalPlacementLimit));
    }
    for &(function, region) in &regions {
        let available = region
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate_available(
                    availability,
                    function,
                    region.block(),
                    candidate,
                )
            })
            .count();
        if available == 0 {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        if available > MAX_CANDIDATES_PER_REGION {
            return Err(Error::new(ErrorKind::GlobalPlacementLimit));
        }
    }
    for &(function, region) in &regions {
        let mut activations = region
            .candidates()
            .iter()
            .filter(|candidate| {
                candidate_available(
                    availability,
                    function,
                    region.block(),
                    candidate,
                )
            })
            .map(|candidate| candidate.activation.clone())
            .collect::<Vec<_>>();
        activations.sort_by(compare_activations);
        if activations.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
    }
    let mut activations = Vec::<ActivationIdentity>::new();
    for &(function, region) in &regions {
        for candidate in region.candidates().iter().filter(|candidate| {
            candidate_available(
                availability,
                function,
                region.block(),
                candidate,
            )
        }) {
            if candidate.additive.is_none() {
                return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
            }
            if activations
                .binary_search_by(|activation| {
                    compare_activations(activation, &candidate.activation)
                })
                .is_err()
            {
                activations.push(candidate.activation.clone());
                activations.sort_by(compare_activations);
            }
        }
    }
    if activations.len() > MAX_ACTIVATIONS {
        return Err(Error::new(ErrorKind::GlobalPlacementLimit));
    }
    let states = 1_u64
        .checked_shl(activations.len() as u32)
        .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))?;
    let candidates =
        regions.iter().try_fold(0_u64, |sum, (function, region)| {
            let available = region
                .candidates()
                .iter()
                .filter(|candidate| {
                    candidate_available(
                        availability,
                        *function,
                        region.block(),
                        candidate,
                    )
                })
                .count() as u64;
            sum.checked_add(available)
                .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))
        })?;
    let candidate_evaluation_bound = states
        .checked_mul(candidates)
        .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))?;
    if candidate_evaluation_bound > MAX_STATE_CANDIDATES {
        return Err(Error::new(ErrorKind::GlobalPlacementLimit));
    }

    let mut activation_costs = Vec::with_capacity(activations.len());
    for identity in &activations {
        let representative = regions
            .iter()
            .flat_map(|(function, region)| {
                region.candidates().iter().filter(|candidate| {
                    candidate_available(
                        availability,
                        *function,
                        region.block(),
                        candidate,
                    )
                })
            })
            .find(|candidate| candidate.activation == *identity)
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        let representative = representative
            .additive
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if regions
            .iter()
            .flat_map(|(function, region)| {
                region.candidates().iter().filter(|candidate| {
                    candidate_available(
                        availability,
                        *function,
                        region.block(),
                        candidate,
                    )
                })
            })
            .filter(|candidate| candidate.activation == *identity)
            .any(|candidate| {
                candidate.additive.is_none_or(|cost| {
                    cost.activation_setup_ns
                        != representative.activation_setup_ns
                        || cost.activation_variable_ns_per_query
                            != representative.activation_variable_ns_per_query
                })
            })
        {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        activation_costs.push((
            representative.activation_setup_ns,
            representative.activation_variable_ns_per_query,
        ));
    }

    let mut best: Option<BestSolution> = None;
    let mut candidate_evaluations = 0_u64;
    for mask in 0..states {
        let mut choices = Vec::with_capacity(regions.len());
        let mut region_cost_ns = 0_u128;
        let mut feasible = true;
        for &(function, region) in &regions {
            let mut choice: Option<(u128, SemanticCandidateKey, usize)> = None;
            for (candidate_index, candidate) in
                region.candidates().iter().enumerate()
            {
                if !candidate_available(
                    availability,
                    function,
                    region.block(),
                    candidate,
                ) {
                    continue;
                }
                candidate_evaluations = candidate_evaluations
                    .checked_add(1)
                    .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))?;
                let activation = activations
                    .binary_search_by(|activation| {
                        compare_activations(activation, &candidate.activation)
                    })
                    .map_err(|_| {
                        Error::new(ErrorKind::UnmodeledGlobalConstraint)
                    })?;
                if mask & (1_u64 << activation) == 0 {
                    continue;
                }
                let additive = candidate
                    .additive
                    .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
                let total = additive.region_total(region.visits())?;
                let semantic = SemanticCandidateKey::from(candidate);
                if choice.as_ref().is_none_or(
                    |(best_total, best_semantic, _)| {
                        total < *best_total
                            || (total == *best_total
                                && semantic < *best_semantic)
                    },
                ) {
                    choice = Some((total, semantic, candidate_index));
                }
            }
            let Some((total, _, candidate)) = choice else {
                feasible = false;
                break;
            };
            region_cost_ns = region_cost_ns
                .checked_add(total)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            choices.push(candidate);
        }
        if !feasible {
            continue;
        }
        let full_path_activation = choices
            .iter()
            .enumerate()
            .filter(|(region, _)| regions[*region].1.visits() != 0)
            .filter_map(|(region, &candidate)| {
                let candidate = &regions[region].1.candidates()[candidate];
                candidate
                    .activation_execution
                    .then_some(&candidate.activation)
            })
            .next();
        if full_path_activation.is_some_and(|activation| {
            choices.iter().enumerate().any(|(region, &candidate)| {
                regions[region].1.visits() != 0
                    && regions[region].1.candidates()[candidate].activation
                        != *activation
            })
        }) {
            continue;
        }
        let mut reached_activations = vec![false; activations.len()];
        for (region_index, &candidate_index) in choices.iter().enumerate() {
            let region = regions[region_index].1;
            let candidate = &region.candidates()[candidate_index];
            let activation = activations
                .binary_search_by(|activation| {
                    compare_activations(activation, &candidate.activation)
                })
                .map_err(|_| {
                    Error::new(ErrorKind::UnmodeledGlobalConstraint)
                })?;
            reached_activations[activation] |= region.visits() != 0;
        }
        let mut activation_setup_ns = 0_u128;
        let mut activation_variable_ns = 0_u128;
        for (activation, &(setup, variable)) in
            activation_costs.iter().enumerate()
        {
            if reached_activations[activation] {
                activation_setup_ns = activation_setup_ns
                    .checked_add(setup)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                let variable = variable
                    .checked_mul(u128::from(workload.queries))
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                activation_variable_ns = activation_variable_ns
                    .checked_add(variable)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
        let activation_cost_ns = activation_setup_ns
            .checked_add(activation_variable_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let objective_ns = activation_cost_ns
            .checked_add(region_cost_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let choice_semantics = choices
            .iter()
            .enumerate()
            .map(|(region, &candidate)| {
                SemanticCandidateKey::from(
                    &regions[region].1.candidates()[candidate],
                )
            })
            .collect::<Vec<_>>();
        let key = (objective_ns, &choice_semantics);
        if best
            .as_ref()
            .is_none_or(|best| key < (best.objective_ns, &best.semantics))
        {
            best = Some(BestSolution {
                activation_setup_ns,
                activation_variable_ns,
                choices,
                objective_ns,
                region_cost_ns,
                semantics: choice_semantics,
            });
        }
    }
    let BestSolution {
        activation_setup_ns,
        activation_variable_ns,
        choices,
        objective_ns,
        region_cost_ns,
        ..
    } = best.ok_or(Error::new(ErrorKind::TargetIneligible))?;
    let activation_cost_ns = activation_setup_ns
        .checked_add(activation_variable_ns)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(FixedChargeSolution {
        activation_cost_ns,
        activation_setup_ns,
        activation_variable_ns,
        candidate_evaluations,
        choices,
        objective_ns,
        region_cost_ns,
        states_examined: states,
    })
}

pub(super) fn apply_choices(
    functions: &mut [&mut GraphPlan],
    choices: &[usize],
) -> Result<()> {
    let mut choices = choices.iter().copied();
    for function in functions {
        for region in function.regions_mut() {
            region.select_candidate(
                choices
                    .next()
                    .ok_or(Error::new(ErrorKind::InvalidControlFlow))?,
            )?;
        }
    }
    if choices.next().is_some() {
        return Err(Error::new(ErrorKind::InvalidControlFlow));
    }
    Ok(())
}
