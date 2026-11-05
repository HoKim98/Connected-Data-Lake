//! A stage over several PE clusters of one chip.
//!
//! [`split`] deals the steps of one stage to `clusters` fused PE clusters:
//! a row whose form parts along one axis runs as one part per cluster, every
//! guard runs on every cluster, every store runs on cluster 0, a row that
//! reads no bytes runs on the one cluster that wrote the other bytes the
//! first later step touching its bytes reads, any other row
//! runs whole on the cluster with the least work since the last barrier among
//! the clusters it meets no other cluster's bytes on (cluster 0 where it
//! meets them on every cluster), and a [`Step::Barrier`] stands wherever a
//! cluster would read
//! or overwrite bytes another cluster wrote, or overwrite bytes another
//! cluster read, since the last barrier (a guard and a late index read their
//! integer).
//! Ahead of the dealing, every whole row that a later step's late index
//! reads, itself or through whole rows since the last guard, moves ahead of
//! the parted rows just before it that stand apart from it
//! ([`early_indices`]): the integer stands before the barrier those rows'
//! readers meet, and the index reader past them reads it in their epoch.
//! Every guard and every whole row that writes linear memory alone and that
//! a later guard or late index reads then moves ahead of the rows of other
//! work just before it that stand apart from it ([`early_blocks`]), and a
//! whole row that writes at a run-time index an allocation a later row
//! writes at a run-time index before any row reads it moves past the rows
//! after it that stand apart from it ([`late_writes`]); a guard passes the
//! index rows before it and sinks past the index steps after it that read
//! neither its integer nor the bytes the rows it closes wrote: the integers
//! of every selected block stand ahead of the blocks' products, the blocks
//! and the products of the selected blocks run side by side.
//! Each cluster's steps then compile to their own command schedule
//! ([`super::rows::compile`]) whose barriers meet the others at shared words
//! ([`super::rows::Sync`]).
//!
//! The rules read operation kinds, ranks, extents, strides, encodings and
//! roles alone:
//!
//! | Row | Parts |
//! |---|---|
//! | `Gemm` whose B the stage selects at run time (B's address counts a late index) | the whole row on one cluster, the other selected blocks' products on the other clusters |
//! | any other `Gemm` (block exponents of B go with B's channels) | the outermost batch axis of two or more points; else the channels N from 256 on where N is four rows' worth or more and B holds 64 MiB or more, in runs of 64; else the rows M from 32 on; else the channels N from 256 on |
//! | `MapUnary`, `MapBinary`, `MapTernary`, `Gated`, `Select`, `Convert` of 64 Ki elements or more | the outermost output axis every operand walks or broadcasts |
//! | `Softmax`, `Normalize` (RMS, layer) of 64 Ki elements or more | the outermost axis before the last one every operand walks or broadcasts |
//! | `Attend` whose KV heads divide among the clusters | whole KV heads with their query heads' groups and sinks |
//! | an elementwise row below 64 Ki elements that reads a parted row's whole output, or every `q`-th element of its parted axis | that row's parts: the same axis, the same bounds (divided by `q`) |
//!
//! An elementwise row that follows a parted row's parts keeps each cluster on
//! its own bytes: the gate projection's channel parts reach its `SiLU` row
//! and the `SiLU × up` row on the same cluster, each cluster over its own
//! channels, and the gate and up halves of one interleaved projection reach
//! their gated row the same way.

use polyasm_format::{
    executable::Opcode,
    operator::{Encoding, Role},
};

use super::rows::{Base, Form, Step, View};
use crate::consts::compiler::lower::rngd::clusters::{
    CHANNEL_BYTES, CHANNEL_RUN, CHANNEL_WEIGHT, GATHER_WINDOW, PART_CHANNELS,
    PART_ELEMENTS, PART_ROWS, PARTED_KEPT, PATH_BARRIER, PATH_STEP,
    STEP_WEIGHT,
};

/// One axis of one operand a part narrows.
#[derive(Copy, Clone, Debug)]
struct Cut {
    slot: usize,
    axis: usize,
}

/// The steps of each cluster over `pes` fused PEs, barriers included.
pub(crate) fn split(
    steps: &[Step],
    clusters: usize,
    pes: u8,
) -> Vec<Vec<Step>> {
    let clusters = clusters.max(1);
    if clusters == 1 {
        return vec![steps.to_vec()];
    }
    let (steps, cuts) = early_indices(steps, clusters, pes);
    let (steps, cuts) = early_blocks(steps, cuts, pes);
    let (steps, cuts) = late_writes(steps, cuts, pes);
    let groups = gathered(&steps, &cuts);
    // The dealing that copies every whole row of settled inputs where that
    // meets fewer barriers or its path weighs less, else the dealing of one
    // cluster a whole row. The path: per barrier epoch the heaviest cluster's
    // steps, each its operand bytes and `PATH_STEP`, and `PATH_BARRIER` a
    // barrier (every cluster passes the same barriers).
    let alone = deal(&steps, cuts.clone(), clusters, pes, &groups, false);
    let copied = deal(&steps, cuts, clusters, pes, &groups, true);
    let path = |lists: &[Vec<Step>]| {
        let mut heaviest = Vec::<u64>::new();
        for list in lists {
            let mut loads = vec![0_u64];
            for step in list {
                if matches!(step, Step::Barrier) {
                    loads.push(0);
                } else if let Some(load) = loads.last_mut() {
                    *load += weight(step) - STEP_WEIGHT + PATH_STEP;
                }
            }
            if heaviest.len() < loads.len() {
                heaviest.resize(loads.len(), 0);
            }
            for (held, load) in heaviest.iter_mut().zip(loads) {
                *held = (*held).max(load);
            }
        }
        let barriers = heaviest.len().saturating_sub(1) as u64;
        heaviest.iter().sum::<u64>() + barriers * PATH_BARRIER
    };
    let barriers = |lists: &[Vec<Step>]| {
        lists[0]
            .iter()
            .filter(|step| matches!(step, Step::Barrier))
            .count()
    };
    if barriers(&copied) < barriers(&alone) || path(&copied) < path(&alone) {
        copied
    } else {
        alone
    }
}

/// The steps dealt over `clusters` clusters ([`split`]). With `copies`
/// every whole row whose operands name no run-time index, whose reads
/// stand settled for every cluster (or past the barrier it meets on every
/// cluster) and whose writes take linear bytes that
/// its reads, the rows copied since the last barrier and the steps after it
/// up to the first whole row that reads a later parted row's bytes (within
/// [`GATHER_WINDOW`] steps) leave untouched runs on every cluster: every
/// cluster writes the same bytes, every cluster then reads them with no
/// barrier, and a later write of them meets a barrier first.
fn deal(
    steps: &[Step],
    cuts: Vec<Option<Vec<Step>>>,
    clusters: usize,
    pes: u8,
    groups: &[usize],
    copies: bool,
) -> Vec<Vec<Step>> {
    let mut lists = vec![Vec::new(); clusters];
    // Bytes each cluster read and wrote since the last barrier, and the
    // work it took since then.
    let mut read = vec![Vec::<Span>::new(); clusters];
    let mut written = vec![Vec::<Span>::new(); clusters];
    let mut load = vec![0_u64; clusters];
    // The bytes the copied rows wrote since the last barrier.
    let mut common = Vec::<Span>::new();
    // The written operands of the parted rows, latest last.
    let mut parted = Vec::<Parted>::new();
    // The cluster each group's rows took since the last barrier.
    let mut taken = std::collections::BTreeMap::<usize, usize>::new();
    let cut_at = cuts.iter().map(Option::is_some).collect::<Vec<_>>();
    // Whether a step after `index` writes `own` before the first whole row
    // that reads a parted row's bytes past `index`.
    let written_ahead = |index: usize, own: &[Span]| {
        let mut parted_writes = Vec::<Span>::new();
        for (at, later) in
            steps.iter().enumerate().skip(index + 1).take(GATHER_WINDOW)
        {
            let (reads, writes) = spans(later);
            if !cut_at[at]
                && matches!(later, Step::Row(_))
                && reads.iter().any(|read| {
                    parted_writes.iter().any(|held| held.meets(read))
                })
            {
                return false;
            }
            if writes
                .iter()
                .any(|written| own.iter().any(|held| held.meets(written)))
            {
                return true;
            }
            if cut_at[at] {
                parted_writes.extend(writes);
            }
        }
        false
    };
    for (index, (step, cut)) in steps.iter().zip(cuts).enumerate() {
        // Every cluster ends a loop pass at one barrier: a later pass reads
        // what any cluster wrote in an earlier one.
        if matches!(step, Step::Again { .. }) {
            for list in &mut lists {
                list.push(Step::Barrier);
            }
            for held in read.iter_mut().chain(written.iter_mut()) {
                held.clear();
            }
            load.fill(0);
            taken.clear();
            common.clear();
        }
        let meets =
            |cluster: usize, (reads, writes): &(Vec<Span>, Vec<Span>)| {
                (0..clusters)
                    .filter(|&other| other != cluster)
                    .any(|other| {
                        reads.iter().chain(writes).any(|span| {
                            written[other].iter().any(|held| held.meets(span))
                        }) || writes.iter().any(|span| {
                            read[other].iter().any(|held| held.meets(span))
                        })
                    })
                    || writes
                        .iter()
                        .any(|span| common.iter().any(|held| held.meets(span)))
            };
        // Where the parts a row follows would meet another cluster's bytes
        // and one cluster runs the whole row on its own bytes, that cluster
        // takes the row whole: the residual over a sum one cluster gathered
        // shares the sum's epoch, one barrier fewer.
        let followed = cut.is_none();
        let parts =
            cut.or_else(|| follow(step, &parted, pes)).filter(|parts| {
                !followed
                    || !parts
                        .iter()
                        .enumerate()
                        .any(|(cluster, part)| meets(cluster, &spans(part)))
                    || (0..clusters).all(|cluster| meets(cluster, &spans(step)))
            });
        if let (Some(parts), Step::Row(form)) = (&parts, step) {
            record(&mut parted, form, parts);
        }
        let copied = copies
            && parts.is_none()
            && matches!(step, Step::Row(form)
                if form.operands.iter().flatten().all(|view| view.at.index.is_none()))
            && {
                let touched = spans(step);
                !touched.0.is_empty()
                    && touched.1.iter().all(|span| {
                        span.base == Base::Linear
                            && !touched.0.iter().any(|held| held.meets(span))
                    })
                    && {
                        // A row that meets other clusters' bytes on every
                        // cluster takes the barrier any placement of it
                        // takes; past it every read stands settled.
                        let met = (0..clusters)
                            .filter(|&cluster| meets(cluster, &touched))
                            .count();
                        met == 0 || met == clusters
                    }
                    && !written_ahead(index, &touched.1)
            };
        let work: Vec<Option<Step>> = match (parts, step) {
            (Some(parts), _) => parts.into_iter().map(Some).collect(),
            _ if copied => (0..clusters).map(|_| Some(step.clone())).collect(),
            // Every cluster checks a guard, so all of them leave together;
            // every cluster reads a skip and holds its landing, so all of
            // them pass the same steps and meet at the same barriers.
            (
                None,
                Step::Guard(_)
                | Step::Skip { .. }
                | Step::Land(_)
                | Step::Again { .. },
            ) => (0..clusters).map(|_| Some(step.clone())).collect(),
            // A whole row goes to the cluster its group took since the last
            // barrier, else to the least loaded cluster it runs on without a
            // barrier; a row that reads no bytes goes to the one cluster that
            // wrote the other bytes the first later step touching its bytes
            // reads.
            (None, Step::Row(_)) => {
                let touched = spans(step);
                let beside = touched
                    .0
                    .is_empty()
                    .then(|| {
                        companion(&steps[index + 1..], &touched.1, &written)
                    })
                    .flatten()
                    .filter(|&cluster| !meets(cluster, &touched));
                let taker = beside.unwrap_or_else(|| {
                    taken
                        .get(&groups[index])
                        .copied()
                        .filter(|&cluster| !meets(cluster, &touched))
                        .unwrap_or_else(|| {
                            (0..clusters)
                                .filter(|&cluster| !meets(cluster, &touched))
                                .min_by_key(|&cluster| (load[cluster], cluster))
                                .unwrap_or(0)
                        })
                });
                (0..clusters)
                    .map(|cluster| (cluster == taker).then(|| step.clone()))
                    .collect()
            }
            (None, _) => std::iter::once(Some(step.clone()))
                .chain((1..clusters).map(|_| None))
                .collect(),
        };
        let touched = work
            .iter()
            .map(|part| part.as_ref().map(spans).unwrap_or_default())
            .collect::<Vec<_>>();
        if touched
            .iter()
            .enumerate()
            .any(|(cluster, spans)| meets(cluster, spans))
        {
            for list in &mut lists {
                list.push(Step::Barrier);
            }
            for held in read.iter_mut().chain(written.iter_mut()) {
                held.clear();
            }
            load.fill(0);
            taken.clear();
            common.clear();
        }
        let whole = work.iter().filter(|part| part.is_some()).count() == 1
            && matches!(step, Step::Row(_));
        for (cluster, (part, (reads, writes))) in
            work.into_iter().zip(touched).enumerate()
        {
            let Some(part) = part else { continue };
            if whole {
                taken.insert(groups[index], cluster);
            }
            load[cluster] += weight(&part);
            lists[cluster].push(part);
            read[cluster].extend(reads);
            if copied {
                if cluster == 0 {
                    common.extend(writes);
                }
            } else {
                written[cluster].extend(writes);
            }
        }
    }
    lists
}

/// The group of each step: a whole elementwise row with no run-time index
/// that reads the outputs of two or more such rows of the [`GATHER_WINDOW`]
/// steps before it joins their group, so the rows one sum or product
/// gathers run on one cluster with no barrier between them (the
/// routing-weighted sum of the expert rows: its FP32 products and
/// depth-order sums).
fn gathered(steps: &[Step], cuts: &[Option<Vec<Step>>]) -> Vec<usize> {
    let whole = |index: usize| {
        cuts[index].is_none()
            && matches!(&steps[index], Step::Row(form)
                if matches!(
                    form.row,
                    Opcode::MapUnary
                        | Opcode::MapBinary
                        | Opcode::MapTernary
                        | Opcode::Gated
                        | Opcode::Select
                        | Opcode::Convert
                ) && form
                    .operands
                    .iter()
                    .flatten()
                    .all(|view| view.at.index.is_none()))
    };
    fn root(roots: &mut [usize], mut at: usize) -> usize {
        while roots[at] != at {
            roots[at] = roots[roots[at]];
            at = roots[at];
        }
        at
    }
    let touched = steps.iter().map(spans).collect::<Vec<_>>();
    let mut roots = (0..steps.len()).collect::<Vec<_>>();
    for later in 0..steps.len() {
        if !whole(later) {
            continue;
        }
        let writers = (later.saturating_sub(GATHER_WINDOW)..later)
            .filter(|&earlier| {
                whole(earlier)
                    && touched[earlier].1.iter().any(|written| {
                        touched[later].0.iter().any(|read| read.meets(written))
                    })
            })
            .collect::<Vec<_>>();
        if writers.len() < 2 {
            continue;
        }
        for earlier in writers {
            let (from, to) =
                (root(&mut roots, earlier), root(&mut roots, later));
            roots[from] = to;
        }
    }
    (0..steps.len())
        .map(|index| root(&mut roots, index))
        .collect()
}

/// The steps, each with its parts where its form parts it ([`parts`]), and
/// every whole row that a later step's late index reads, itself or through
/// whole rows since the last guard, store, skip, landing or loop end, moved
/// ahead of the parted rows just before it (parted by their own form or by
/// the parts they follow) that stand apart from it ([`apart`]).
fn early_indices(
    steps: &[Step],
    clusters: usize,
    pes: u8,
) -> (Vec<Step>, Vec<Option<Vec<Step>>>) {
    let cuts = steps
        .iter()
        .map(|step| parts(step, clusters, pes))
        .collect::<Vec<_>>();
    // Per step: whether it parts, by its own form or by the parts of a
    // parted row it follows ([`follow`]).
    let mut parted = Vec::<Parted>::new();
    let mut parting = vec![false; steps.len()];
    for (index, step) in steps.iter().enumerate() {
        let parts = cuts[index].clone().or_else(|| follow(step, &parted, pes));
        if let (Some(parts), Step::Row(form)) = (&parts, step) {
            record(&mut parted, form, parts);
        }
        parting[index] = parts.is_some();
    }
    // Per step: whether a later late index reads through it, and the bytes
    // the late indices and their rows read, from the last bound on.
    let mut feeds = vec![false; steps.len()];
    let mut wanted = Vec::<Span>::new();
    for (index, step) in steps.iter().enumerate().rev() {
        if !matches!(step, Step::Row(_)) {
            wanted.clear();
            continue;
        }
        let (reads, writes) = spans(step);
        if cuts[index].is_none()
            && writes
                .iter()
                .any(|span| wanted.iter().any(|held| held.meets(span)))
        {
            feeds[index] = true;
            wanted.extend(reads);
        }
        wanted.extend(late(step));
    }
    let mut order = (0..steps.len()).collect::<Vec<_>>();
    for index in (0..steps.len()).filter(|&index| feeds[index]) {
        let Some(mut at) = order.iter().position(|&held| held == index) else {
            continue;
        };
        while at > 0
            && parting[order[at - 1]]
            && apart(&steps[order[at - 1]], &steps[index])
        {
            order.swap(at - 1, at);
            at -= 1;
        }
    }
    let mut held = cuts.into_iter().map(Some).collect::<Vec<_>>();
    (
        order.iter().map(|&index| steps[index].clone()).collect(),
        order
            .iter()
            .map(|&index| held[index].take().flatten())
            .collect(),
    )
}

/// Per step: whether it parts, by its own form (`cuts`) or by the parts of
/// a parted row it follows ([`follow`]).
fn parting(steps: &[Step], cuts: &[Option<Vec<Step>>], pes: u8) -> Vec<bool> {
    let mut parted = Vec::<Parted>::new();
    let mut parting = vec![false; steps.len()];
    for (index, step) in steps.iter().enumerate() {
        let parts = cuts[index].clone().or_else(|| follow(step, &parted, pes));
        if let (Some(parts), Step::Row(form)) = (&parts, step) {
            record(&mut parted, form, parts);
        }
        parting[index] = parts.is_some();
    }
    parting
}

/// The steps with every guard and every whole row that writes linear
/// memory alone and that a later guard or late index reads, itself or
/// through such rows, from the last store, skip, landing or loop end on,
/// moved ahead of the rows of other work just before it that stand apart
/// from it ([`apart`]); a guard also moves ahead of such index rows, and an
/// index row ahead of a guard whose integer none of its late indices reads.
/// Each guard then sinks past the index steps after it that read neither its
/// integer nor the bytes the rows it closes wrote. The integers of every
/// selected block then stand before the rows that use the blocks, the blocks
/// deal over the clusters side by side, and their guards' barriers meet once
/// ahead of the blocks' products.
fn early_blocks(
    steps: Vec<Step>,
    cuts: Vec<Option<Vec<Step>>>,
    pes: u8,
) -> (Vec<Step>, Vec<Option<Vec<Step>>>) {
    let parting = parting(&steps, &cuts, pes);
    let mut indexing = vec![false; steps.len()];
    let mut wanted = Vec::<Span>::new();
    for (index, step) in steps.iter().enumerate().rev() {
        match step {
            Step::Guard(_) => {
                indexing[index] = true;
                wanted.extend(spans(step).0);
            }
            Step::Row(_) => {
                let (reads, writes) = spans(step);
                if !parting[index]
                    && writes.iter().all(|span| span.base == Base::Linear)
                    && writes
                        .iter()
                        .any(|span| wanted.iter().any(|held| held.meets(span)))
                {
                    indexing[index] = true;
                    wanted.extend(reads);
                }
                wanted.extend(late(step));
            }
            _ => wanted.clear(),
        }
    }
    let meets = |touched: &[Span], held: &[Span]| {
        touched
            .iter()
            .any(|span| held.iter().any(|other| other.meets(span)))
    };
    let mut order = Vec::<usize>::with_capacity(steps.len());
    for index in 0..steps.len() {
        order.push(index);
        if !indexing[index] {
            continue;
        }
        let mut at = order.len() - 1;
        while at > 0 {
            let before = order[at - 1];
            // An index step passes a row of other work; a guard passes an
            // index row; an index row passes a guard whose integer none of
            // its late indices reads.
            let passes = match (&steps[before], &steps[index]) {
                (Step::Row(_), _) if !indexing[before] => true,
                (Step::Row(_), Step::Guard(_)) => true,
                (Step::Guard(_), Step::Row(_)) => {
                    !meets(&late(&steps[index]), &spans(&steps[before]).0)
                }
                _ => false,
            };
            if !passes || !apart(&steps[before], &steps[index]) {
                break;
            }
            order.swap(at - 1, at);
            at -= 1;
        }
    }
    // Each guard then sinks past the index steps after it that read neither
    // its integer nor the bytes the rows since the step before them that is
    // no row wrote: the blocks it closes run beside the blocks past it.
    for position in (0..order.len()).rev() {
        let index = order[position];
        if !matches!(steps[index], Step::Guard(_)) {
            continue;
        }
        let held = spans(&steps[index]).0;
        let start = order[..position]
            .iter()
            .rposition(|&before| !matches!(steps[before], Step::Row(_)))
            .map_or(0, |at| at + 1);
        let protected = order[start..position]
            .iter()
            .flat_map(|&before| spans(&steps[before]).1)
            .collect::<Vec<_>>();
        let mut at = position;
        while at + 1 < order.len() {
            let next = order[at + 1];
            let reads = spans(&steps[next]).0;
            if !indexing[next]
                || !matches!(steps[next], Step::Row(_) | Step::Guard(_))
                || meets(&reads, &held)
                || meets(&reads, &protected)
                || !apart(&steps[index], &steps[next])
            {
                break;
            }
            order.swap(at, at + 1);
            at += 1;
        }
    }
    reorder(steps, cuts, &order)
}

/// The steps with every whole row that writes at a run-time index an
/// allocation a later row before the next bound also writes at a run-time
/// index moved past the rows after it that stand apart from it ([`apart`]),
/// the later writes first: the rows that make each write's bytes run ahead
/// of the writes, beside the rows of the others.
fn late_writes(
    steps: Vec<Step>,
    cuts: Vec<Option<Vec<Step>>>,
    pes: u8,
) -> (Vec<Step>, Vec<Option<Vec<Step>>>) {
    let parting = parting(&steps, &cuts, pes);
    let indexed = steps
        .iter()
        .map(|step| match step {
            Step::Row(form) => form
                .operands
                .iter()
                .flatten()
                .filter(|view| {
                    matches!(view.role, Role::Write | Role::ReadWrite)
                })
                .filter_map(|view| {
                    let (start, end) =
                        view.at.index.filter(|index| index.late)?.bounds?;
                    span_at(
                        view.at.base,
                        start,
                        end.saturating_sub(start) as u64,
                        false,
                    )
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect::<Vec<_>>();
    let mut order = (0..steps.len()).collect::<Vec<_>>();
    for index in (0..steps.len()).rev() {
        if parting[index] || indexed[index].is_empty() {
            continue;
        }
        let Some(mut at) = order.iter().position(|&held| held == index) else {
            continue;
        };
        let meets = |touched: &[Span]| {
            touched
                .iter()
                .any(|span| indexed[index].iter().any(|held| held.meets(span)))
        };
        let rewritten = order[at + 1..]
            .iter()
            .take_while(|&&next| matches!(steps[next], Step::Row(_)))
            .find(|&&next| {
                meets(&spans(&steps[next]).0) || meets(&indexed[next])
            })
            .is_some_and(|&next| !meets(&spans(&steps[next]).0));
        if !rewritten {
            continue;
        }
        while at + 1 < order.len()
            && matches!(steps[order[at + 1]], Step::Row(_))
            && apart(&steps[index], &steps[order[at + 1]])
        {
            order.swap(at, at + 1);
            at += 1;
        }
    }
    reorder(steps, cuts, &order)
}

/// `steps` with their `cuts` in `order`.
fn reorder(
    steps: Vec<Step>,
    cuts: Vec<Option<Vec<Step>>>,
    order: &[usize],
) -> (Vec<Step>, Vec<Option<Vec<Step>>>) {
    let mut held = steps.into_iter().zip(cuts).map(Some).collect::<Vec<_>>();
    order.iter().filter_map(|&index| held[index].take()).unzip()
}

/// The one cluster that wrote, since the last barrier, the bytes the first
/// of `later` that reads or writes `outputs` reads beside them; `None`
/// where the later steps leave them untouched or those other bytes have
/// zero or several writers.
fn companion(
    later: &[Step],
    outputs: &[Span],
    written: &[Vec<Span>],
) -> Option<usize> {
    let (reads, _) = later.iter().map(spans).find(|(reads, writes)| {
        reads
            .iter()
            .chain(writes)
            .any(|span| outputs.iter().any(|held| held.meets(span)))
    })?;
    let others = reads
        .iter()
        .filter(|span| !outputs.iter().any(|held| held.meets(span)))
        .collect::<Vec<_>>();
    let mut writers = (0..written.len()).filter(|&cluster| {
        others
            .iter()
            .any(|span| written[cluster].iter().any(|held| held.meets(span)))
    });
    let first = writers.next()?;
    writers.next().is_none().then_some(first)
}

/// The integers the late indices of `step` read at run time.
fn late(step: &Step) -> Vec<Span> {
    match step {
        Step::Row(form) => form
            .operands
            .iter()
            .flatten()
            .filter_map(|view| counted(&view.at))
            .collect(),
        Step::Store { at, .. } => counted(at).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// The integer a late index of `at` reads at run time.
fn counted(at: &super::rows::Address) -> Option<Span> {
    at.index.filter(|index| index.late).and_then(|index| {
        span_at(
            index.word.map_or(Base::Linear, Base::Word),
            index.offset,
            u64::from(index.bytes),
            false,
        )
    })
}

/// The work of one step: the bytes its operands span and one step's
/// weight.
fn weight(step: &Step) -> u64 {
    let bytes = match step {
        Step::Row(form) => form
            .operands
            .iter()
            .flatten()
            .filter_map(|view| view.span().map(|(_, bytes)| bytes))
            .sum(),
        Step::Store { bytes, .. } => bytes.len() as u64,
        _ => 0,
    };
    bytes.saturating_add(STEP_WEIGHT)
}

/// The bytes one operand names, by base: an index read at run time spans
/// the allocation its index moves in where the address names it, else, as
/// an unknown span, its whole base.
#[derive(Copy, Clone, Debug)]
struct Span {
    base: Base,
    low: i64,
    high: i64,
}

impl Span {
    fn meets(&self, other: &Span) -> bool {
        self.base == other.base
            && self.low < other.high
            && other.low < self.high
    }
}

/// The spans one step reads and writes. Scratch is each cluster's own and
/// constants and schedule blocks stay unwritten, so they take no span.
fn spans(step: &Step) -> (Vec<Span>, Vec<Span>) {
    let (mut reads, mut writes) = (Vec::new(), Vec::new());
    match step {
        Step::Barrier | Step::Land(_) => {}
        Step::Guard(guard)
        | Step::Skip { guard, .. }
        | Step::Again { guard, .. } => {
            if let Some(span) = span_at(
                guard.at.base,
                guard.at.addend,
                u64::from(guard.bytes),
                false,
            ) {
                reads.push(span);
            }
        }
        Step::Store { at, bytes, .. } => {
            reads.extend(counted(at));
            if let Some(span) = span_at(
                at.base,
                at.addend,
                bytes.len() as u64,
                at.index.is_some(),
            ) {
                writes.push(span)
            }
        }
        Step::Row(form) => {
            for view in form.operands.iter().flatten() {
                reads.extend(counted(&view.at));
                let bounds = view.at.index.and_then(|index| index.bounds);
                let span = match (view.span(), bounds) {
                    (Some(_), Some((start, end))) => span_at(
                        view.at.base,
                        start,
                        end.saturating_sub(start) as u64,
                        false,
                    ),
                    (Some((offset, bytes)), None) => span_at(
                        view.at.base,
                        view.at.addend + offset,
                        bytes,
                        view.at.index.is_some(),
                    ),
                    (None, _) => span_at(view.at.base, 0, 0, true),
                };
                let Some(span) = span else { continue };
                if matches!(view.role, Role::Read | Role::ReadWrite) {
                    reads.push(span);
                }
                if matches!(view.role, Role::Write | Role::ReadWrite) {
                    writes.push(span);
                }
            }
        }
    }
    (reads, writes)
}

/// Whether steps `a` and `b` run in either order: neither writes bytes the
/// other reads or writes (a run-time index or an unknown span covers its
/// whole base).
pub(super) fn apart(a: &Step, b: &Step) -> bool {
    let ((a_reads, a_writes), (b_reads, b_writes)) = (spans(a), spans(b));
    let meets = |written: &[Span], touched: &[Span]| {
        written
            .iter()
            .any(|span| touched.iter().any(|held| held.meets(span)))
    };
    !meets(&a_writes, &b_reads)
        && !meets(&a_writes, &b_writes)
        && !meets(&b_writes, &a_reads)
}

fn span_at(base: Base, low: i64, bytes: u64, whole: bool) -> Option<Span> {
    match base {
        Base::Linear | Base::Word(_) => Some(if whole {
            Span {
                base,
                low: i64::MIN,
                high: i64::MAX,
            }
        } else {
            Span {
                base,
                low,
                high: low + bytes.max(1) as i64,
            }
        }),
        _ => None,
    }
}

/// One part of `step` per cluster, or `None` where the step runs whole on
/// cluster 0.
fn parts(step: &Step, clusters: usize, pes: u8) -> Option<Vec<Step>> {
    let Step::Row(form) = step else { return None };
    if form.row == Opcode::Attend {
        return attend_parts(form, clusters, pes);
    }
    let (cuts, extent, run) = cuts(form, clusters)?;
    let share = (extent / clusters as u64).next_multiple_of(run);
    let mut parts = Vec::with_capacity(clusters);
    for cluster in 0..clusters as u64 {
        let start = (cluster * share).min(extent);
        let stop = ((cluster + 1) * share).min(extent);
        if cluster + 1 == clusters as u64 && stop < extent {
            return None;
        }
        if start >= stop {
            return None;
        }
        let mut part = form.clone();
        for cut in &cuts {
            let view = part.operands[cut.slot].as_mut()?;
            *view = narrow(view, cut.axis, start, stop - start)?;
        }
        parts.push(Step::Row(part));
    }
    // Every part must compile as the whole row would.
    for part in &parts {
        super::rows::compile(std::slice::from_ref(part), pes).ok()?;
    }
    Some(parts)
}

/// One written operand of a parted row: the whole view, then each
/// cluster's part of it.
type Parted = (View, Vec<View>);

/// Keeps the written operands of `form`, whose `parts` the clusters take.
fn record(parted: &mut Vec<Parted>, form: &Form, parts: &[Step]) {
    for (slot, whole) in form.operands.iter().enumerate() {
        let Some(whole) = whole.filter(|view| view.role == Role::Write) else {
            continue;
        };
        let narrowed = parts
            .iter()
            .map(|part| match part {
                Step::Row(part) => part.operand(slot).copied(),
                _ => None,
            })
            .collect::<Option<Vec<_>>>();
        if let Some(narrowed) = narrowed {
            parted.push((whole, narrowed));
        }
    }
    let kept = parted.len().saturating_sub(PARTED_KEPT);
    parted.drain(..kept);
}

/// An elementwise row that reads the whole written operand of a parted row,
/// or every `q`-th element of its parted axis, as one part per cluster over
/// that row's axis and bounds (divided by `q`); every part must compile as
/// the whole row would.
fn follow(step: &Step, parted: &[Parted], pes: u8) -> Option<Vec<Step>> {
    let Step::Row(form) = step else { return None };
    if !matches!(
        form.row,
        Opcode::MapUnary
            | Opcode::MapBinary
            | Opcode::MapTernary
            | Opcode::Gated
            | Opcode::Select
            | Opcode::Convert
    ) {
        return None;
    }
    let present = form
        .operands
        .iter()
        .enumerate()
        .filter_map(|(slot, view)| view.map(|view| (slot, view)))
        .collect::<Vec<_>>();
    let (whole, narrowed, axis, every) =
        parted.iter().rev().find_map(|(whole, narrowed)| {
            let axis = (0..whole.rank).find(|&axis| {
                narrowed
                    .iter()
                    .any(|view| view.extents[axis] != whole.extents[axis])
            })?;
            present
                .iter()
                .filter(|(_, view)| view.role == Role::Read)
                .find_map(|(_, view)| within(view, whole, axis))
                .map(|every| (whole, narrowed, axis, every))
        })?;
    let (bytes, stride) = (whole.element_bytes()? as i64, whole.strides[axis]);
    let cuts = walked(&present, axis, whole.extents[axis] / every)?;
    if stride <= 0
        || !cuts.iter().any(|cut| {
            form.operand(cut.slot)
                .is_some_and(|view| view.role == Role::Write)
        })
    {
        return None;
    }
    let mut parts = Vec::with_capacity(narrowed.len());
    for view in narrowed {
        let moved = view.at.addend - whole.at.addend;
        if view.at.base != whole.at.base
            || moved % (bytes * stride) != 0
            || view.extents[axis] == 0
        {
            return None;
        }
        let start = u64::try_from(moved / (bytes * stride)).ok()?;
        if !start.is_multiple_of(every)
            || !view.extents[axis].is_multiple_of(every)
        {
            return None;
        }
        let mut part = form.clone();
        for cut in &cuts {
            let held = part.operands[cut.slot].as_mut()?;
            *held = narrow(
                held,
                cut.axis,
                start / every,
                view.extents[axis] / every,
            )?;
        }
        parts.push(Step::Row(part));
    }
    for part in &parts {
        super::rows::compile(std::slice::from_ref(part), pes).ok()?;
    }
    Some(parts)
}

/// Every how many elements of `whole`'s `axis` the read view `view` takes:
/// 1 where `view` is `whole` itself, `q` where it takes every `q`-th
/// element of that axis from one of its first `q`, every other axis as
/// `whole` walks it.
fn within(view: &View, whole: &View, axis: usize) -> Option<u64> {
    if view.at.base != whole.at.base
        || view.at.index.is_some()
        || whole.at.index.is_some()
        || view.encoding != whole.encoding
        || view.rank != whole.rank
        || (0..view.rank).any(|held| {
            held != axis
                && (view.extents[held] != whole.extents[held]
                    || view.strides[held] != whole.strides[held])
        })
    {
        return None;
    }
    let (bytes, stride) = (whole.element_bytes()? as i64, whole.strides[axis]);
    if stride <= 0 || view.strides[axis] % stride != 0 {
        return None;
    }
    let every = u64::try_from(view.strides[axis] / stride).ok()?;
    let moved = view.at.addend - whole.at.addend;
    if every == 0 || moved % (bytes * stride) != 0 {
        return None;
    }
    let phase = u64::try_from(moved / (bytes * stride)).ok()?;
    (phase < every && view.extents[axis] * every == whole.extents[axis])
        .then_some(every)
}

/// An `Attend` row (Q `[B, Q, H, D]`, K and V `[B, A, KV, D]`, Y `[B, Q, H,
/// DV]`, sinks `[H]`) as one part per cluster over whole KV heads: each
/// part takes `KV / clusters` KV heads with the query heads of their groups;
/// the mask, positions and lengths reach every part whole.
fn attend_parts(form: &Form, clusters: usize, pes: u8) -> Option<Vec<Step>> {
    let (q, k) = (form.operand(0)?, form.operand(1)?);
    if q.rank != 4 || k.rank != 4 {
        return None;
    }
    let (heads, kv) = (q.extents[2], k.extents[2]);
    let clusters = clusters as u64;
    if kv == 0 || heads % kv != 0 || kv % clusters != 0 {
        return None;
    }
    let (group, share) = (heads / kv, kv / clusters);
    let mut parts = Vec::with_capacity(clusters as usize);
    for cluster in 0..clusters {
        let (first, count) = (cluster * share, share);
        let mut part = form.clone();
        for (slot, axis, start, length) in [
            (0, 2, first * group, count * group),
            (1, 2, first, count),
            (2, 2, first, count),
            (3, 2, first * group, count * group),
            (5, 0, first * group, count * group),
        ] {
            if let Some(view) =
                part.operands.get_mut(slot).and_then(Option::as_mut)
            {
                *view = narrow(view, axis, start, length)?;
            }
        }
        parts.push(Step::Row(part));
    }
    for part in &parts {
        if let Err((_, reason)) =
            super::rows::compile(std::slice::from_ref(part), pes)
        {
            ::wasm_direct_core::tracing::info!(
                "Attend over {kv} KV heads stays whole on one cluster: its \
                part answers {reason}"
            );
            return None;
        }
    }
    Some(parts)
}

/// `view` over elements `[start, start + length)` of `axis`; a block
/// encoding narrows on whole blocks.
fn narrow(view: &View, axis: usize, start: u64, length: u64) -> Option<View> {
    let (per, bytes) = view.encoding.block();
    let elements = start as i64 * view.strides[axis];
    if per == 0 || elements % per as i64 != 0 {
        return None;
    }
    let mut narrowed = *view;
    narrowed.at = view.at.offset(elements / per as i64 * bytes as i64);
    narrowed.extents[axis] = length;
    Some(narrowed)
}

/// Bytes of `elements` elements of `view`'s encoding.
fn bytes_of(view: &View, elements: u64) -> Option<u64> {
    let (per, bytes) = view.encoding.block();
    (per > 0).then(|| elements.div_ceil(per) * bytes)
}

/// The operand axes one part narrows, the extent they share and the run
/// each part's share rounds to.
fn cuts(form: &Form, clusters: usize) -> Option<(Vec<Cut>, u64, u64)> {
    let present = form
        .operands
        .iter()
        .enumerate()
        .filter_map(|(slot, view)| view.map(|view| (slot, view)))
        .collect::<Vec<_>>();
    match form.row {
        Opcode::Gemm => {
            // A B the stage selects at run time (one expert's weights)
            // keeps its product whole on one cluster: the products of the
            // other selected blocks take the other clusters.
            if form.operand(1)?.at.index.is_some_and(|index| index.late) {
                return None;
            }
            // Slots past the bias hold block exponents of B: each part
            // takes the exponents of its own channels.
            let exponents = present
                .iter()
                .filter(|&&(slot, _)| slot > 3)
                .map(|&(slot, view)| {
                    (view.encoding == Encoding::E8m0).then_some(slot)
                })
                .collect::<Option<Vec<_>>>()?;
            let y = form.operand(2)?;
            let rank = y.rank;
            if rank < 2 || present.iter().any(|(_, view)| view.rank != rank) {
                return None;
            }
            // The outermost batch axis of two or more points.
            if let Some(axis) =
                (0..rank - 2).find(|&axis| y.extents[axis] >= clusters as u64)
            {
                return walked(&present, axis, y.extents[axis])
                    .map(|cuts| (cuts, y.extents[axis], 1));
            }
            let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
            // Channels part where B outweighs the rows: each cluster reads its
            // share of B whole and every row, the fewest bytes per cluster.
            let k = form.operand(0)?.extents[rank - 1];
            let channels = n >= PART_CHANNELS
                && n >= CHANNEL_WEIGHT * m
                && bytes_of(form.operand(1)?, n * k)? >= CHANNEL_BYTES;
            if m >= PART_ROWS && !channels {
                return Some((
                    vec![
                        Cut {
                            slot: 0,
                            axis: rank - 2,
                        },
                        Cut {
                            slot: 2,
                            axis: rank - 2,
                        },
                    ],
                    m,
                    16,
                ));
            }
            if n >= PART_CHANNELS {
                let mut cuts = vec![
                    Cut {
                        slot: 1,
                        axis: rank - 1,
                    },
                    Cut {
                        slot: 2,
                        axis: rank - 1,
                    },
                ];
                if form.operand(3).is_some() {
                    cuts.push(Cut {
                        slot: 3,
                        axis: rank - 1,
                    });
                }
                cuts.extend(exponents.iter().map(|&slot| Cut {
                    slot,
                    axis: rank - 1,
                }));
                return Some((cuts, n, CHANNEL_RUN));
            }
            None
        }
        Opcode::MapUnary
        | Opcode::MapBinary
        | Opcode::MapTernary
        | Opcode::Gated
        | Opcode::Select
        | Opcode::Convert => outer(form, &present, false),
        Opcode::Softmax => outer(form, &present, true),
        Opcode::Normalize if form.attribute(0) != 2 => {
            outer(form, &present, true)
        }
        _ => None,
    }
}

/// The outermost axis of the written operand every operand walks with the
/// same extent or broadcasts; `rows` keeps the last axis whole.
fn outer(
    form: &Form,
    present: &[(usize, View)],
    rows: bool,
) -> Option<(Vec<Cut>, u64, u64)> {
    let written = present
        .iter()
        .filter(|(_, view)| matches!(view.role, Role::Write | Role::ReadWrite))
        .collect::<Vec<_>>();
    let [(_, out)] = written.as_slice() else {
        return None;
    };
    if out.elements() < PART_ELEMENTS
        || present.iter().any(|(_, view)| view.rank != out.rank)
    {
        return None;
    }
    let _ = form;
    let last = if rows {
        out.rank.checked_sub(1)?
    } else {
        out.rank
    };
    (0..last)
        .filter(|&axis| out.extents[axis] >= 2)
        .find_map(|axis| {
            walked(present, axis, out.extents[axis])
                .map(|cuts| (cuts, out.extents[axis], 1))
        })
}

/// The cuts of `axis` over the operands that walk it with `extent`
/// elements; `None` where an operand walks it with another extent.
fn walked(
    present: &[(usize, View)],
    axis: usize,
    extent: u64,
) -> Option<Vec<Cut>> {
    let mut cuts = Vec::new();
    for &(slot, view) in present {
        let broadcast = view.extents[axis] == 1 || view.strides[axis] == 0;
        if broadcast {
            continue;
        }
        if view.extents[axis] != extent {
            return None;
        }
        cuts.push(Cut { slot, axis });
    }
    Some(cuts)
}
