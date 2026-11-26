//! Deterministic selection policies for decoder outputs.

use core::cmp::Ordering;

use super::consts::*;

/// Index of the greatest comparable value, retaining the first index on ties.
/// Empty inputs and unordered values (including floating NaNs) return `None`.
pub fn argmax<T: PartialOrd>(values: &[T]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (index, value) in values.iter().enumerate() {
        value.partial_cmp(value)?;
        if let Some(previous) = best {
            if value.partial_cmp(&values[previous])? == Ordering::Greater {
                best = Some(index);
            }
        } else {
            best = Some(ZERO);
        }
    }
    best
}

/// Greedy autoregressive generation into const-capacity optional token slots.
/// Prompt tokens are consumed first. The stop token, when selected, is included
/// in output. The last emitted token is not consumed by `step`; a continuation
/// must feed that token next. Zero requested output performs no decoder calls.
/// Invalid arguments are rejected before calling `step`. A later callback
/// failure returns `None`; earlier successful callback state is not rolled back
/// here.
pub fn greedy<const VOCABULARY: usize, const CAPACITY: usize>(
    prompt: &[usize],
    limit: usize,
    stop: Option<usize>,
    mut step: impl FnMut(usize) -> Option<[f32; VOCABULARY]>,
) -> Option<[Option<usize>; CAPACITY]> {
    if prompt.is_empty()
        || limit > CAPACITY
        || prompt.iter().any(|token| *token >= VOCABULARY)
        || stop.is_some_and(|token| token >= VOCABULARY)
    {
        return None;
    }
    let mut result = [None; CAPACITY];
    if limit == ZERO {
        return Some(result);
    }
    let mut next = None;
    for &token in prompt {
        next = Some(argmax(&step(token)?)?);
    }
    let mut next = next?;
    for (index, output) in result[..limit].iter_mut().enumerate() {
        *output = Some(next);
        if Some(next) == stop || index + ONE == limit {
            break;
        }
        next = argmax(&step(next)?)?;
    }
    Some(result)
}
