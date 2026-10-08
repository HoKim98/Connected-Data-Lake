//! The heterogeneous admission measurement: second views vary by input, and
//! the copy reserve sits around the exact feasibility boundary.

use std::{fs, path::Path};

use crate::{
    consts::{
        admission::{POLICIES, PROFILES},
        experiment::{BATCHES, BLOCK, FANOUT, VIEW_WIDTHS},
    },
    experiment::{E, Request, Stream, bad, stream},
};

/// Answers whether input `i` of a batch carries a small second view under
/// `profile`.
fn small(profile: &str, i: usize, batch: usize) -> bool {
    match profile {
        "ascending" => i < batch / 2,
        "descending" => i >= batch / 2,
        "alternating" => i.is_multiple_of(2),
        _ => (i * 17 + 11) % batch < batch / 2,
    }
}

/// Measures one batch stream with second views ordered by the request's
/// `profile` and writes `result.csv`.
pub(crate) fn execute(out: &Path, request: &Request) -> Result<(), E> {
    let policy = request.get("policy")?;
    let batch: usize = request.parse("batch")?;
    let profile = request.get("profile")?;
    let frames: usize = request.parse("frames")?;
    let reserve: usize = request.parse("reserve")?;
    if !POLICIES.contains(&policy)
        || !BATCHES.contains(&batch)
        || !PROFILES.contains(&profile)
        || !frames.is_multiple_of(batch)
    {
        return Err(bad("protocol input").into());
    }
    let [small_width, large_width] = VIEW_WIDTHS;
    let widths: Vec<usize> = (0..batch)
        .map(|i| {
            if small(profile, i, batch) {
                small_width
            } else {
                large_width
            }
        })
        .collect();
    let Stream {
        capacity,
        copied,
        consumed,
        elapsed,
        groups,
        outcome,
        peak,
        produced,
        region,
        waits,
    } = stream(policy, batch, frames, reserve, |id| widths[id % batch])?;
    let mut prefix_costs: Vec<_> = widths[..batch - 1]
        .iter()
        .map(|width| BLOCK + width)
        .collect();
    prefix_costs.sort_unstable();
    let exact_reserve: usize = prefix_costs
        .into_iter()
        .take(batch.saturating_sub(capacity))
        .sum();
    fs::write(
        out.join("result.csv"),
        format!(
            "policy,batch,profile,fanout,source_slots,source_region_bytes,\
             copy_reserve_bytes,frames_requested,frames_produced,\
             frames_consumed,elapsed_ns,copied_bytes,peak_copy_bytes,\
             reclaimed_groups,allocation_failures,outcome,\
             exact_reserve_bytes\n\
             {policy},{batch},{profile},{FANOUT},{capacity},{region},\
             {reserve},{frames},{produced},{consumed},{elapsed},{copied},\
             {peak},{groups},{waits},{outcome},{exact_reserve}\n",
        ),
    )?;
    Ok(())
}
