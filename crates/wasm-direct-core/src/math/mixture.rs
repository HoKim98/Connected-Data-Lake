//! Sparse mixture-of-experts routing and the clamped gated activation the
//! open-weight mixture models ship with.
//!
//! A router scores every expert from the layer input, the highest scoring
//! experts run, and their outputs combine under weights that renormalize over
//! the selected set alone. Nothing allocates: the caller owns the score
//! buffer, the selection buffer and the accumulator.

use super::{
    consts::{F32_ONE, F32_ZERO, ONE, ZERO},
    decoder::Math,
};

/// One selected expert and the weight its route carries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Route {
    /// Index of the expert inside the layer.
    pub expert: usize,
    /// Weight this expert's output takes in the combination.
    pub weight: f32,
}

/// How a router turns its scores into combination weights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Softmax over the selected scores alone, as the open-weight mixture
    /// models apply it after the top-k choice.
    SoftmaxAfterSelection,
    /// Softmax over every score, selecting afterwards and renormalizing the
    /// selected weights so they sum to one.
    SoftmaxBeforeSelection,
    /// Sigmoid on every score, selecting afterwards and renormalizing.
    Sigmoid,
}

/// Choose `active` experts from `scores`, highest score first, and return the
/// routes in that order. Ties keep the lower expert index, so one score
/// vector always selects one route set.
pub fn select<M: Math>(
    math: &mut M,
    scores: &[f32],
    active: usize,
    gate: Gate,
    routes: &mut [Route],
) -> Option<usize> {
    if active == ZERO || active > scores.len() || routes.len() < active {
        return None;
    }
    let mut chosen = ZERO;
    while chosen < active {
        let mut best: Option<usize> = None;
        for (index, score) in scores.iter().enumerate() {
            if routes[..chosen].iter().any(|route| route.expert == index) {
                continue;
            }
            let better = match best {
                None => true,
                Some(current) => {
                    score.total_cmp(&scores[current]) == core::cmp::Ordering::Greater
                }
            };
            if better {
                best = Some(index);
            }
        }
        let expert = best?;
        routes[chosen] = Route {
            expert,
            weight: scores[expert],
        };
        chosen += ONE;
    }
    weigh(math, scores, gate, &mut routes[..active])?;
    Some(active)
}

/// Turn the selected raw scores into combination weights.
fn weigh<M: Math>(
    math: &mut M,
    scores: &[f32],
    gate: Gate,
    routes: &mut [Route],
) -> Option<()> {
    match gate {
        Gate::SoftmaxAfterSelection => {
            let peak = routes
                .iter()
                .fold(f32::NEG_INFINITY, |best, route| best.max(route.weight));
            let mut total = F32_ZERO;
            for route in routes.iter_mut() {
                route.weight = math.exp(route.weight - peak);
                total += route.weight;
            }
            if total == F32_ZERO {
                return None;
            }
            for route in routes.iter_mut() {
                route.weight /= total;
            }
        }
        Gate::SoftmaxBeforeSelection => {
            let peak = scores
                .iter()
                .fold(f32::NEG_INFINITY, |best, value| best.max(*value));
            let mut whole = F32_ZERO;
            for value in scores {
                whole += math.exp(*value - peak);
            }
            if whole == F32_ZERO {
                return None;
            }
            let mut total = F32_ZERO;
            for route in routes.iter_mut() {
                route.weight = math.exp(route.weight - peak) / whole;
                total += route.weight;
            }
            if total == F32_ZERO {
                return None;
            }
            for route in routes.iter_mut() {
                route.weight /= total;
            }
        }
        Gate::Sigmoid => {
            let mut total = F32_ZERO;
            for route in routes.iter_mut() {
                route.weight = F32_ONE / (F32_ONE + math.exp(-route.weight));
                total += route.weight;
            }
            if total == F32_ZERO {
                return None;
            }
            for route in routes.iter_mut() {
                route.weight /= total;
            }
        }
    }
    Some(())
}

/// The clamped gated activation the open-weight mixture models apply inside
/// each expert: the gate branch saturates at `limit`, the value branch
/// saturates on both sides, and the gate passes through a sigmoid whose input
/// is scaled by `alpha`. The unit offset on the value branch keeps the
/// product well defined when the gate closes.
pub fn clamped_swiglu<M: Math>(
    math: &mut M,
    gate: f32,
    value: f32,
    alpha: f32,
    limit: f32,
) -> f32 {
    let gate = gate.min(limit);
    let value = value.clamp(-limit, limit);
    let activated = gate / (F32_ONE + math.exp(-alpha * gate));
    activated * (value + F32_ONE)
}

/// Combine one expert output into the accumulator under its route weight.
pub fn accumulate(total: &mut [f32], output: &[f32], weight: f32) -> Option<()> {
    if total.len() != output.len() {
        return None;
    }
    for (slot, value) in total.iter_mut().zip(output) {
        *slot += value * weight;
    }
    Some(())
}
