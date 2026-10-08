//! A stage over several PE clusters of one chip.
//!
//! [`split`] deals the steps of one stage to `clusters` fused PE clusters:
//! a row whose form parts along one axis runs as one part per cluster, any
//! other row and every store runs on cluster 0, and a [`Step::Barrier`]
//! stands wherever a cluster would read or overwrite bytes another cluster
//! wrote, or overwrite bytes another cluster read, since the last barrier.
//! Each cluster's steps then compile to their own command schedule
//! ([`super::rows::compile`]) whose barriers meet the others at shared words
//! ([`super::rows::Sync`]).
//!
//! The rules read operation kinds, ranks, extents, strides, encodings and
//! roles alone:
//!
//! | Row | Parts |
//! |---|---|
//! | `Gemm` (no block scales) | the outermost batch axis of two or more points; else the channels N from 256 on where N is four rows' worth or more and B holds 64 MiB or more, in runs of 64; else the rows M from 32 on; else the channels N from 256 on |
//! | `MapUnary`, `MapBinary`, `MapTernary`, `Gated`, `Select`, `Convert` of 64 Ki elements or more | the outermost output axis every operand walks or broadcasts |
//! | `Softmax`, `Normalize` (RMS, layer) of 64 Ki elements or more | the outermost axis before the last one every operand walks or broadcasts |

use polyasm_format::{executable::Opcode, operator::Role};

use super::rows::{Base, Form, Step, View};
use crate::consts::compiler::lower::rngd::clusters::{
    CHANNEL_BYTES, CHANNEL_RUN, CHANNEL_WEIGHT, PART_CHANNELS, PART_ELEMENTS,
    PART_ROWS,
};

/// One axis of one operand a part narrows.
#[derive(Copy, Clone, Debug)]
struct Cut {
    slot: usize,
    axis: usize,
}

/// The steps of each cluster over `pes` fused PEs, barriers included.
pub fn split(steps: &[Step], clusters: usize, pes: u8) -> Vec<Vec<Step>> {
    let clusters = clusters.max(1);
    let mut lists = vec![Vec::new(); clusters];
    if clusters == 1 {
        lists[0] = steps.to_vec();
        return lists;
    }
    // Bytes each cluster read and wrote since the last barrier.
    let mut read = vec![Vec::<Span>::new(); clusters];
    let mut written = vec![Vec::<Span>::new(); clusters];
    for step in steps {
        let parts = parts(step, clusters, pes);
        let work: Vec<Option<Step>> = match parts {
            Some(parts) => parts.into_iter().map(Some).collect(),
            None => std::iter::once(Some(step.clone()))
                .chain((1..clusters).map(|_| None))
                .collect(),
        };
        let touched = work
            .iter()
            .map(|part| part.as_ref().map(spans).unwrap_or_default())
            .collect::<Vec<_>>();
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
            };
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
        }
        for (cluster, (part, (reads, writes))) in
            work.into_iter().zip(touched).enumerate()
        {
            let Some(part) = part else { continue };
            lists[cluster].push(part);
            read[cluster].extend(reads);
            written[cluster].extend(writes);
        }
    }
    lists
}

/// The bytes one operand names, by base: an index read at run time, or an
/// unknown span, covers its whole base.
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
        Step::Barrier => {}
        Step::Store { at, bytes, .. } => {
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
                let span = match view.span() {
                    Some((offset, bytes)) => span_at(
                        view.at.base,
                        view.at.addend + offset,
                        bytes,
                        view.at.index.is_some(),
                    ),
                    None => span_at(view.at.base, 0, 0, true),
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

/// `view` over elements `[start, start + length)` of `axis`.
fn narrow(view: &View, axis: usize, start: u64, length: u64) -> Option<View> {
    let bytes = view.element_bytes()? as i64;
    let mut narrowed = *view;
    narrowed.at = view.at.offset(start as i64 * view.strides[axis] * bytes);
    narrowed.extents[axis] = length;
    Some(narrowed)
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
            if present.iter().any(|&(slot, _)| slot > 3) {
                return None;
            }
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
                && n * k * form.operand(1)?.element_bytes()? >= CHANNEL_BYTES;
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
