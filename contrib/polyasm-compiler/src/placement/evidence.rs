extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use crate::{
    cost::{
        ActivationIdentity, AdditiveCost, CostEquation, PaperEquationEvidence,
        PaperIndis2026, PlacementCandidate, Workload,
    },
    error::{Error, ErrorKind, Result},
    feedback::ModuleDigest,
    partition::{GraphPlan, Region},
    target::{NativeArchitecture, Target},
};

use super::{
    CandidateAvailability, CandidateAvailabilityIndex, DemandEvidence,
    MAX_ACTIVATIONS, MAX_STATE_CANDIDATES, RegionAssignment,
    SemanticCandidateKey, candidate_available, compare_activations,
};

pub(super) fn graph_assignments(graphs: &[GraphPlan]) -> Vec<RegionAssignment> {
    graphs
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph.regions().iter().map(move |region| RegionAssignment {
                block: region.block(),
                function: function as u32,
                lane: region.placement().lane,
                placement: region.placement().clone(),
                visits: region.visits(),
            })
        })
        .collect()
}

pub(super) fn paper_evidence_from_candidates(
    functions: &[&GraphPlan],
    availability: &[CandidateAvailability],
    equation: CostEquation,
    workload: Workload,
) -> Result<Option<PaperEquationEvidence>> {
    let availability = CandidateAvailabilityIndex::new(availability)?;
    paper_evidence_from_indexed_candidates(
        functions,
        &availability,
        equation,
        workload,
    )
}

pub(super) fn paper_evidence_from_indexed_candidates(
    functions: &[&GraphPlan],
    availability: &CandidateAvailabilityIndex<'_>,
    equation: CostEquation,
    workload: Workload,
) -> Result<Option<PaperEquationEvidence>> {
    if equation.name != PaperIndis2026::NAME
        || equation.version != PaperIndis2026::VERSION
        || workload.queries == 0
    {
        return Ok(None);
    }
    let demanded = functions
        .iter()
        .enumerate()
        .flat_map(|(function, graph)| {
            graph
                .regions()
                .iter()
                .filter(|region| region.visits() != 0)
                .map(move |region| (function as u32, region))
        })
        .collect::<Vec<_>>();
    if demanded.is_empty() {
        return Ok(None);
    }
    let complete =
        demanded.iter().all(|&(function, region)| {
            let available = |candidate: &&crate::cost::PlacementCandidate| {
                candidate_available(
                    availability,
                    function,
                    region.block(),
                    candidate,
                ) && candidate.additive.is_some()
            };
            region
                .candidates()
                .iter()
                .filter(available)
                .any(|candidate| {
                    candidate.target == Target::Wasm
                        && candidate.activation_execution
                        && candidate
                            .additive
                            .is_some_and(|cost| cost.region_setup_ns == 0)
                })
                && region.candidates().iter().filter(available).any(
                    |candidate| {
                        candidate.target != Target::Wasm
                            && candidate.activation_execution
                            && candidate
                                .additive
                                .is_some_and(|cost| cost.region_setup_ns == 0)
                    },
                )
        });
    if !complete {
        return Ok(None);
    }
    let sync =
        exact_path_cost(&demanded, availability, workload, |candidate| {
            candidate.target == Target::Wasm
                && candidate.activation_execution
                && candidate
                    .additive
                    .is_some_and(|cost| cost.region_setup_ns == 0)
        })?
        .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
    let offload =
        exact_path_cost(&demanded, availability, workload, |candidate| {
            candidate.target != Target::Wasm
                && candidate.activation_execution
                && candidate
                    .additive
                    .is_some_and(|cost| cost.region_setup_ns == 0)
        })?
        .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
    if offload.fixed_ns != 0 {
        return Ok(None);
    }
    let queries = u128::from(workload.queries);
    if sync.variable_ns % queries != 0 || offload.variable_ns % queries != 0 {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let sync_latency_ns = sync.variable_ns / queries;
    let offload_elapsed_ns = offload.variable_ns / queries;
    let sync_total_ns = sync
        .fixed_ns
        .checked_add(sync.variable_ns)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(Some(PaperEquationEvidence {
        equation_name: PaperIndis2026::NAME,
        equation_version: PaperIndis2026::VERSION,
        sync_setup_ns: sync.fixed_ns,
        sync_latency_ns,
        offload_elapsed_ns,
        sync_total_ns,
        offload_total_ns: offload.variable_ns,
        workload,
    }))
}

#[derive(Copy, Clone)]
struct PathCost {
    fixed_ns: u128,
    variable_ns: u128,
}

fn exact_path_cost<P>(
    regions: &[(u32, &Region)],
    availability: &CandidateAvailabilityIndex<'_>,
    workload: Workload,
    included: P,
) -> Result<Option<PathCost>>
where
    P: Fn(&PlacementCandidate) -> bool + Copy,
{
    let mut activations = Vec::<ActivationIdentity>::new();
    for &(function, region) in regions {
        for candidate in region.candidates().iter().filter(|candidate| {
            candidate_available(
                availability,
                function,
                region.block(),
                candidate,
            ) && included(candidate)
        }) {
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
    if activations.is_empty() || activations.len() > MAX_ACTIVATIONS {
        return Ok(None);
    }
    let states = 1_u64
        .checked_shl(activations.len() as u32)
        .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))?;
    let candidates =
        regions
            .iter()
            .try_fold(0_u64, |total, (function, region)| {
                let count = region
                    .candidates()
                    .iter()
                    .filter(|candidate| {
                        candidate_available(
                            availability,
                            *function,
                            region.block(),
                            candidate,
                        ) && included(candidate)
                    })
                    .count() as u64;
                total
                    .checked_add(count)
                    .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))
            })?;
    if states
        .checked_mul(candidates)
        .ok_or(Error::new(ErrorKind::GlobalPlacementLimit))?
        > MAX_STATE_CANDIDATES
    {
        return Err(Error::new(ErrorKind::GlobalPlacementLimit));
    }
    let mut activation_costs = Vec::with_capacity(activations.len());
    for identity in &activations {
        let mut costs = regions
            .iter()
            .flat_map(|(function, region)| {
                region.candidates().iter().filter(|candidate| {
                    candidate_available(
                        availability,
                        *function,
                        region.block(),
                        candidate,
                    ) && included(candidate)
                        && candidate.activation == *identity
                })
            })
            .map(|candidate| candidate.additive)
            .collect::<Vec<_>>();
        let first = costs
            .pop()
            .flatten()
            .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
        if costs.into_iter().any(|cost| {
            cost.is_none_or(|cost| {
                cost.activation_setup_ns != first.activation_setup_ns
                    || cost.activation_variable_ns_per_query
                        != first.activation_variable_ns_per_query
            })
        }) {
            return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
        }
        activation_costs.push((
            first.activation_setup_ns,
            first.activation_variable_ns_per_query,
        ));
    }
    let mut best: Option<(u128, Vec<SemanticCandidateKey>, PathCost)> = None;
    for mask in 0..states {
        let mut choices = Vec::with_capacity(regions.len());
        let mut semantics = Vec::with_capacity(regions.len());
        let mut region_fixed_ns = 0_u128;
        let mut region_variable_ns = 0_u128;
        for &(function, region) in regions {
            let mut choice: Option<(
                u128,
                SemanticCandidateKey,
                usize,
                AdditiveCost,
            )> = None;
            for (index, candidate) in region.candidates().iter().enumerate() {
                if !candidate_available(
                    availability,
                    function,
                    region.block(),
                    candidate,
                ) || !included(candidate)
                {
                    continue;
                }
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
                if choice.as_ref().is_none_or(|(best, key, _, _)| {
                    total < *best || (total == *best && semantic < *key)
                }) {
                    choice = Some((total, semantic, index, additive));
                }
            }
            let Some((_, semantic, index, additive)) = choice else {
                choices.clear();
                break;
            };
            region_fixed_ns = region_fixed_ns
                .checked_add(additive.region_setup_ns)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            region_variable_ns = region_variable_ns
                .checked_add(
                    region
                        .visits()
                        .checked_mul(additive.variable_ns_per_visit)
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                )
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            choices.push(index);
            semantics.push(semantic);
        }
        if choices.len() != regions.len() {
            continue;
        }
        let mut selected = vec![false; activations.len()];
        for (region, &candidate) in regions.iter().zip(&choices) {
            let candidate = &region.1.candidates()[candidate];
            let activation = activations
                .binary_search_by(|activation| {
                    compare_activations(activation, &candidate.activation)
                })
                .map_err(|_| {
                    Error::new(ErrorKind::UnmodeledGlobalConstraint)
                })?;
            selected[activation] = true;
        }
        let mut fixed_ns = region_fixed_ns;
        let mut variable_ns = region_variable_ns;
        for (activation, &(setup, variable)) in
            activation_costs.iter().enumerate()
        {
            if selected[activation] {
                fixed_ns = fixed_ns
                    .checked_add(setup)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                variable_ns = variable_ns
                    .checked_add(
                        variable
                            .checked_mul(u128::from(workload.queries))
                            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                    )
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
        let total = fixed_ns
            .checked_add(variable_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        if best.as_ref().is_none_or(|(best, key, _)| {
            total < *best || (total == *best && semantics < *key)
        }) {
            best = Some((
                total,
                semantics,
                PathCost {
                    fixed_ns,
                    variable_ns,
                },
            ));
        }
    }
    Ok(best.map(|(_, _, cost)| cost))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_fingerprint(
    entry: u32,
    assignments: &[RegionAssignment],
    equation: CostEquation,
    workload: Workload,
    objective_ns: u128,
    activation_setup_ns: u128,
    activation_variable_ns: u128,
    region_cost_ns: u128,
    demand: DemandEvidence,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    fingerprint_absorb(&mut hash, &entry.to_le_bytes());
    fingerprint_str(&mut hash, equation.name);
    fingerprint_absorb(&mut hash, &equation.version.to_le_bytes());
    fingerprint_absorb(&mut hash, &workload.queries.to_le_bytes());
    fingerprint_absorb(
        &mut hash,
        &workload.input_bytes_per_query.to_le_bytes(),
    );
    fingerprint_absorb(
        &mut hash,
        &workload.output_bytes_per_query.to_le_bytes(),
    );
    fingerprint_absorb(&mut hash, &objective_ns.to_le_bytes());
    fingerprint_absorb(&mut hash, &activation_setup_ns.to_le_bytes());
    fingerprint_absorb(&mut hash, &activation_variable_ns.to_le_bytes());
    fingerprint_absorb(&mut hash, &region_cost_ns.to_le_bytes());
    match demand {
        DemandEvidence::Bootstrap {
            geometry_digest,
            module_digest,
            workload,
        } => {
            fingerprint_absorb(&mut hash, &[0]);
            fingerprint_digest(&mut hash, module_digest);
            fingerprint_digest(&mut hash, geometry_digest);
            fingerprint_absorb(&mut hash, &workload.queries.to_le_bytes());
            fingerprint_absorb(
                &mut hash,
                &workload.input_bytes_per_query.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &workload.output_bytes_per_query.to_le_bytes(),
            );
        }
        DemandEvidence::Conservative {
            derivation,
            root_multiset_digest,
            version,
        } => {
            fingerprint_absorb(&mut hash, &[1]);
            fingerprint_str(&mut hash, derivation);
            fingerprint_digest(&mut hash, root_multiset_digest);
            fingerprint_absorb(&mut hash, &version.to_le_bytes());
        }
        DemandEvidence::Measured {
            counter_multiset_digest,
            geometry_digest,
            module_digest,
            root_multiset_digest,
            source_plan_epoch,
        } => {
            fingerprint_absorb(&mut hash, &[2]);
            fingerprint_digest(&mut hash, module_digest);
            fingerprint_absorb(&mut hash, &source_plan_epoch.to_le_bytes());
            fingerprint_digest(&mut hash, root_multiset_digest);
            fingerprint_digest(&mut hash, geometry_digest);
            fingerprint_digest(&mut hash, counter_multiset_digest);
        }
    }
    for assignment in assignments {
        fingerprint_absorb(&mut hash, &assignment.function.to_le_bytes());
        fingerprint_absorb(&mut hash, &assignment.block.to_le_bytes());
        fingerprint_absorb(&mut hash, &assignment.visits.to_le_bytes());
        fingerprint_absorb(
            &mut hash,
            &assignment.placement.abi_bytes_per_visit.to_le_bytes(),
        );
        fingerprint_absorb(
            &mut hash,
            &[u8::from(assignment.placement.activation_execution)],
        );
        fingerprint_absorb(
            &mut hash,
            &[u8::from(assignment.placement.guest_path_boundary)],
        );
        fingerprint_absorb(
            &mut hash,
            &[match assignment.placement.regional_execution_accounting {
                crate::cost::RegionalExecutionAccounting::Configured => 0,
                crate::cost::RegionalExecutionAccounting::ExactPerVisitInclusive => 1,
            }],
        );
        if let Some(additive) = assignment.placement.additive {
            fingerprint_absorb(&mut hash, &[1]);
            fingerprint_absorb(
                &mut hash,
                &additive.activation_setup_ns.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &additive.region_setup_ns.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &additive.activation_variable_ns_per_query.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &additive.variable_ns_per_visit.to_le_bytes(),
            );
        } else {
            fingerprint_absorb(&mut hash, &[0]);
        }
        fingerprint_target(&mut hash, &assignment.placement.target);
        fingerprint_absorb(&mut hash, &(assignment.lane as u8).to_le_bytes());
        fingerprint_target(&mut hash, &assignment.placement.activation.target);
        fingerprint_absorb(
            &mut hash,
            &(assignment.placement.activation.lane as u8).to_le_bytes(),
        );
        fingerprint_absorb(
            &mut hash,
            &assignment
                .placement
                .activation
                .runtime_generation
                .to_le_bytes(),
        );
        fingerprint_optional_digest(
            &mut hash,
            assignment.placement.activation.runtime_fingerprint,
        );
        fingerprint_str(&mut hash, &assignment.placement.activation.transport);
        if let Some(device) = &assignment.placement.activation.device {
            fingerprint_absorb(&mut hash, &[1]);
            fingerprint_str(&mut hash, device);
        } else {
            fingerprint_absorb(&mut hash, &[0]);
        }
        if let Some(device) = &assignment.placement.device {
            fingerprint_absorb(&mut hash, &[1]);
            fingerprint_str(&mut hash, device);
        } else {
            fingerprint_absorb(&mut hash, &[0]);
        }
        if let Some(region) = &assignment.placement.region_telemetry {
            fingerprint_absorb(&mut hash, &[1]);
            fingerprint_target(&mut hash, &region.activation.target);
            fingerprint_absorb(
                &mut hash,
                &(region.activation.lane as u8).to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &region.activation.runtime_generation.to_le_bytes(),
            );
            fingerprint_optional_digest(
                &mut hash,
                region.activation.runtime_fingerprint,
            );
            fingerprint_str(&mut hash, &region.activation.transport);
            if let Some(device) = &region.activation.device {
                fingerprint_absorb(&mut hash, &[1]);
                fingerprint_str(&mut hash, device);
            } else {
                fingerprint_absorb(&mut hash, &[0]);
            }
            fingerprint_digest(&mut hash, region.artifact);
            fingerprint_absorb(&mut hash, &region.function.to_le_bytes());
            fingerprint_absorb(&mut hash, &region.block.to_le_bytes());
            fingerprint_digest(&mut hash, region.host);
            fingerprint_absorb(
                &mut hash,
                &region.workload.queries.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &region.workload.input_bytes_per_query.to_le_bytes(),
            );
            fingerprint_absorb(
                &mut hash,
                &region.workload.output_bytes_per_query.to_le_bytes(),
            );
        } else {
            fingerprint_absorb(&mut hash, &[0]);
        }
    }
    hash
}

fn fingerprint_absorb(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn fingerprint_digest(hash: &mut u64, digest: ModuleDigest) {
    for word in digest.words() {
        fingerprint_absorb(hash, &word.to_le_bytes());
    }
}

fn fingerprint_optional_digest(hash: &mut u64, digest: Option<ModuleDigest>) {
    match digest {
        Some(digest) => {
            fingerprint_absorb(hash, &[1]);
            fingerprint_digest(hash, digest);
        }
        None => fingerprint_absorb(hash, &[0]),
    }
}

fn fingerprint_str(hash: &mut u64, value: &str) {
    fingerprint_absorb(hash, &(value.len() as u64).to_le_bytes());
    fingerprint_absorb(hash, value.as_bytes());
}

fn fingerprint_target(hash: &mut u64, target: &Target) {
    let tag = match target {
        Target::Wasm => 0,
        Target::Rust => 1,
        Target::Ebpf => 2,
        Target::Xdp => 3,
        Target::Verilog(board) => {
            fingerprint_absorb(hash, &[4]);
            fingerprint_str(hash, board);
            return;
        }
        Target::Cxl => 5,
        Target::Cuda => 6,
        Target::Dpa => 7,
        Target::Ptx => 8,
        Target::P4 => 9,
        Target::LlvmBridge => 10,
        Target::Native(architecture) => {
            fingerprint_absorb(hash, &[11]);
            fingerprint_absorb(
                hash,
                &[match architecture {
                    NativeArchitecture::Aarch64 => 0,
                    NativeArchitecture::Riscv64 => 1,
                    NativeArchitecture::X86_64 => 2,
                }],
            );
            return;
        }
    };
    fingerprint_absorb(hash, &[tag]);
}
