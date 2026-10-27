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
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Route {
    /// Index of the expert inside the layer.
    pub expert: usize,
    /// Weight this expert's output takes in the combination.
    pub weight: f32,
}

/// How a router turns its scores into combination weights.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
/// routes in that order.
///
/// Reference: the released mixture routers score every expert, take the
/// `active` highest, and weigh the selection under `gate`. The selection is
/// by score alone, so nothing a router holds beyond the scores reaches it.
///
/// Ties keep the lower expert index, so one score vector always selects one
/// route set in one order. A released implementation whose top-k leaves ties
/// unordered may answer the same set in another order; the set and its
/// weights agree, and only the order in which the expert outputs are summed
/// differs.
///
/// Accuracy: the weights are whatever `gate` computes over binary32 scores,
/// stated at [`Gate`]. Selection itself is exact, being comparisons alone.
///
/// A zero or oversized `active`, a `routes` shorter than `active`, and any
/// non-finite score answer `None` with `routes` untouched, so a router that
/// produced a value it cannot rank never silently routes on it.
pub fn select<M: Math>(
    math: &mut M,
    scores: &[f32],
    active: usize,
    gate: Gate,
    routes: &mut [Route],
) -> Option<usize> {
    if active == ZERO
        || active > scores.len()
        || routes.len() < active
        || scores.iter().any(|score| !score.is_finite())
    {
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
                    score.total_cmp(&scores[current])
                        == core::cmp::Ordering::Greater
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
///
/// Reference: the released expert activation,
/// `(min(gate, limit)) * sigmoid(alpha * min(gate, limit))` multiplied by
/// `clamp(value, -limit, limit) + 1`.
///
/// Accuracy: four binary32 operations over the supplied exponential, so the
/// relative error is that exponential's error plus at most four roundings.
/// A gate far below zero drives the exponential to infinity and the answer
/// to a signed zero, which is the limit the definition takes there.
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
///
/// Reference: the released mixture sums every selected expert's output
/// scaled by that expert's routing weight.
///
/// Accuracy: one product and one sum in binary32 per component, so two
/// roundings per expert over an accumulator that is summed in call order.
///
/// A length disagreement answers `None` with the accumulator untouched.
pub fn accumulate(
    total: &mut [f32],
    output: &[f32],
    weight: f32,
) -> Option<()> {
    if total.len() != output.len() {
        return None;
    }
    for (slot, value) in total.iter_mut().zip(output) {
        *slot += value * weight;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{
        super::{approx::ulps, elementary::Portable},
        *,
    };

    /// How far a routing weight or an activation may sit from the value an
    /// independent implementation computed, counted in representable
    /// binary32 values.
    ///
    /// The tables state a float64 evaluation of the same definition, so
    /// this covers the exponential's own error as well as the four binary32
    /// roundings the activation takes. Measured: one value for the routing
    /// weights and two for the clamped gate.
    const ALLOWED: u64 = 2;

    fn agrees(answer: f32, expected: f32, what: &str) {
        let distance = ulps(answer, expected);
        assert!(
            distance.is_some_and(|distance| distance <= ALLOWED),
            "{what}: answered {answer:e} against {expected:e}, \
{distance:?} representable values apart"
        );
    }

    #[test]
    fn the_router_answers_the_experts_and_weights_torch_answers() {
        // Source: `GptOssTopKRouter`'s own steps under torch 2.14.0,
        // `torch.topk` then `softmax` over the selected values. Run at
        // `/mnt/build/polytime-npu-work/math-stream/reference2.py`,
        // section "router with distinct logits".
        let scores = [-0.25_f32, 1.5, 0.75, 4.0, -2.0, 2.25, 3.5, 0.125];
        const EXPERTS: [usize; 4] = [3, 6, 5, 1];
        const WEIGHTS: [u32; 4] =
            [0x3f09_7533, 0x3ea6_bea8, 0x3dbf_17ba, 0x3d34_8816];
        let mut routes = [Route {
            expert: 0,
            weight: 0.0,
        }; 4];
        let chosen = select(
            &mut Portable,
            &scores,
            4,
            Gate::SoftmaxAfterSelection,
            &mut routes,
        )
        .expect("four of eight experts are selectable");
        assert_eq!(chosen, 4);
        for (index, route) in routes.iter().enumerate() {
            assert_eq!(route.expert, EXPERTS[index], "route {index}");
            agrees(
                route.weight,
                f32::from_bits(WEIGHTS[index]),
                "a routing weight",
            );
        }
        let total: f32 = routes.iter().map(|route| route.weight).sum();
        agrees(total, 1.0, "the routing weights together");
    }

    #[test]
    fn the_router_breaks_a_tie_toward_the_lower_expert() {
        // Two experts carry the same highest score. The set and the weights
        // are what the released router answers; the order is this one's own
        // and is stated, so a caller summing expert outputs sums them in one
        // order whatever the scores are.
        let scores = [0.5_f32, -1.25, 3.0, 2.5, -0.75, 3.0, 1.0, 0.0];
        let mut routes = [Route {
            expert: 0,
            weight: 0.0,
        }; 4];
        select(
            &mut Portable,
            &scores,
            4,
            Gate::SoftmaxAfterSelection,
            &mut routes,
        )
        .expect("four of eight experts are selectable");
        assert_eq!(
            routes.map(|route| route.expert),
            [2, 5, 3, 6],
            "the tie between experts two and five"
        );
        // Source: the same torch run, section 6 of reference.py, whose
        // `topk` answered the same set in the order [5, 2, 3, 6].
        const WEIGHTS: [u32; 4] =
            [0x3eba_bbf1, 0x3eba_bbf1, 0x3e62_851d, 0x3d4a_2c7b];
        for (index, route) in routes.iter().enumerate() {
            agrees(
                route.weight,
                f32::from_bits(WEIGHTS[index]),
                "a routing weight under a tie",
            );
        }
    }

    #[test]
    fn a_router_that_scored_a_value_it_cannot_rank_routes_nothing() {
        let mut routes = [Route {
            expert: 0,
            weight: 0.0,
        }; 2];
        for poison in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let scores = [1.0_f32, poison, 0.5];
            assert_eq!(
                select(
                    &mut Portable,
                    &scores,
                    2,
                    Gate::SoftmaxAfterSelection,
                    &mut routes,
                ),
                None,
                "a score of {poison}"
            );
            assert_eq!(routes[ZERO].expert, ZERO);
            assert_eq!(routes[ZERO].weight, F32_ZERO);
        }
        assert_eq!(
            select(
                &mut Portable,
                &[1.0, 0.5],
                ZERO,
                Gate::SoftmaxAfterSelection,
                &mut routes,
            ),
            None
        );
        assert_eq!(
            select(
                &mut Portable,
                &[1.0, 0.5],
                3,
                Gate::SoftmaxAfterSelection,
                &mut routes,
            ),
            None
        );
    }

    #[test]
    fn the_clamped_gate_answers_the_released_activation() {
        // Source: `GptOssExperts._apply_gate` of transformers 5.17.0 with
        // alpha 1.702 and limit 7.0, evaluated in float64 under torch
        // 2.14.0. Run at
        // `/mnt/build/polytime-npu-work/math-stream/reference.py`,
        // section 5.
        const CASES: [(f32, f32, f64); 9] = [
            (0.0, 0.0, 0.0),
            (1.0, 2.0, 2.5373872977984639),
            (-1.0, 0.5, -0.23130635110076805),
            (9.0, 3.0, 27.999812513213271),
            (2.0, -12.0, -11.613951738865250),
            (-3.5, 7.25, -0.072267569078240973),
            (0.25, -0.75, 0.037799912475048547),
            (7.0, 7.0, 55.999625026426543),
            (-0.5, -0.5, -0.074805781696809945),
        ];
        for (gate, value, expected) in CASES {
            let answer = clamped_swiglu(&mut Portable, gate, value, 1.702, 7.0);
            agrees(answer, expected as f32, "the clamped gate");
        }
    }

    #[test]
    fn the_clamped_gate_closes_on_a_signed_zero() {
        let answer = clamped_swiglu(&mut Portable, -1.0e30, 1.0, 1.702, 7.0);
        assert_eq!(answer.to_bits(), (-F32_ZERO).to_bits());
    }

    #[test]
    fn expert_accumulation_sums_under_the_route_weights() {
        let mut total = [0.0_f32; 3];
        accumulate(&mut total, &[1.0, -2.0, 0.5], 0.25)
            .expect("the lengths agree");
        accumulate(&mut total, &[4.0, 8.0, -1.0], 0.5)
            .expect("the lengths agree");
        assert_eq!(total, [2.25, 3.5, -0.375]);
        assert_eq!(accumulate(&mut total, &[1.0, 2.0], 1.0), None);
        assert_eq!(total, [2.25, 3.5, -0.375]);
    }
}
