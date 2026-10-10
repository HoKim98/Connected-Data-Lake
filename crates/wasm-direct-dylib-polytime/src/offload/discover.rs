//! Candidate callees of any image, read from its lift.
//!
//! Every record a direct call enters is a root, the language allocator's
//! entry points and the records they reach aside, and so is every record
//! only an indirect call enters whose closure carries an operator row: its
//! call sites are the image's indirect calls, each entering it where the
//! call names its entry. A root whose closure repeats
//! work in lifted loops ([`Tracer::looped`]) or carries an operator row, and
//! passes the static
//! portability scan ([`polytime_machine_npu::compiler::trace::candidates`]) is
//! a candidate of the port class. The linear class runs a closure over the
//! whole guest block at the CPU's addresses; it stays with the roots a
//! placement hint names. A hint orders its candidate first and selects it
//! alone: the warm-up profile ([`super::profile`]) ranks the rest by
//! inclusive cost, and the static work of each closure orders the candidates
//! outside the profile.

use alloc::{string::String, vec::Vec};
use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::ir::Architecture;
use polytime_machine_npu::compiler::{
    source::SourcePlan,
    trace::{CalleeClass, Candidate, Tracer, candidates},
};

/// The candidates of one image in placement order.
pub(super) struct Discovery {
    pub candidates: Vec<Candidate>,
    /// Statements inside the loops of each candidate's closure.
    pub work: Vec<u64>,
    /// The records each candidate's closure reaches, sorted.
    pub closures: Vec<Vec<u32>>,
    /// Roots whose closure repeats loops and stays with its CPU body, with
    /// the reason.
    pub retained: Vec<(u32, String)>,
}

/// Discover the candidates of `image`. `inclusive` holds the inclusive warm-up
/// time a stored profile gives each record; `linear` admits the linear class
/// for hinted roots.
pub(super) fn discover(
    image: &polytime::core::ir::Image,
    tracer: &Tracer,
    inclusive: &BTreeMap<u32, u64>,
    linear: bool,
) -> Result<Discovery, String> {
    let called = SourcePlan::called_records(image, Architecture::Npu)?;
    // The language allocator's entry points and every record they reach are
    // the allocator: a call reaches them as an allocation of its own.
    let entries = called
        .keys()
        .copied()
        .filter(|&record| tracer.allocates(record))
        .collect::<BTreeSet<_>>();
    let allocator = SourcePlan::of_roots(image, &entries)?
        .roots()
        .iter()
        .flat_map(|root| root.reachable_records.iter().copied())
        .collect::<BTreeSet<_>>();
    let rooted = |record: &u32| {
        tracer.lifted(*record)
            && !allocator.contains(record)
            && !tracer.allocates(*record)
    };
    // A record only an indirect call enters roots its own candidate where
    // its closure carries an operator row: its sites are the indirect calls.
    let addressed =
        polytime_machine_npu::compiler::source::addressed_records(image)?
            .into_iter()
            .filter(|record| !called.contains_key(record) && rooted(record))
            .collect::<BTreeSet<_>>();
    let entered = SourcePlan::of_roots(image, &addressed)?
        .roots()
        .iter()
        .filter(|root| {
            polytime_machine_npu::compiler::source::computes_rows(
                image,
                &root.reachable_records,
            )
        })
        .map(|root| root.root_record)
        .collect::<BTreeSet<_>>();
    let roots = called
        .keys()
        .copied()
        .filter(rooted)
        .chain(entered.iter().copied())
        .collect::<BTreeSet<_>>();
    let source = SourcePlan::of_entered_roots(image, &roots, &entered)?;
    let work = source
        .roots()
        .iter()
        .map(|root| {
            (
                root.root_record,
                root.reachable_records
                    .iter()
                    .map(|&inner| tracer.looped(inner))
                    .sum::<u64>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let work_of = |record: u32| work.get(&record).copied().unwrap_or(0);
    // Loop nests and operator rows both carry device work. A row keeps its
    // candidate even where its primitive expresses the whole iteration.
    let worked = source
        .roots()
        .iter()
        .filter(|root| {
            work_of(root.root_record) > 0
                || polytime_machine_npu::compiler::source::computes_rows(
                    image,
                    &root.reachable_records,
                )
        })
        .map(|root| root.root_record)
        .collect::<BTreeSet<_>>();
    let (admitted, mut retained) =
        candidates(image, &source.retaining_roots(&worked))?;
    let mut kept = Vec::with_capacity(admitted.len());
    for candidate in admitted {
        match candidate.class {
            CalleeClass::Linear if !candidate.hinted => retained.push((
                candidate.record,
                String::from(
                    "the linear class runs the whole guest block and stays \
                     with hinted roots",
                ),
            )),
            CalleeClass::Linear if !linear => retained.push((
                candidate.record,
                String::from(
                    "the linear class runs on a lane with the linear call \
                     protocol",
                ),
            )),
            _ => kept.push(candidate),
        }
    }
    // Hinted candidates first, then by the stored inclusive time, then by
    // the static work of the closure.
    kept.sort_by_key(|candidate| {
        (
            !candidate.hinted,
            core::cmp::Reverse(
                inclusive.get(&candidate.record).copied().unwrap_or(0),
            ),
            core::cmp::Reverse(work_of(candidate.record)),
            candidate.record,
        )
    });
    let work = kept
        .iter()
        .map(|candidate| work_of(candidate.record))
        .collect();
    let closures = kept
        .iter()
        .map(|candidate| {
            source
                .roots()
                .iter()
                .find(|root| root.root_record == candidate.record)
                .map(|root| root.reachable_records.clone())
                .unwrap_or_default()
        })
        .collect();
    // The widest retained closures first.
    retained.sort_by_key(|(record, _)| {
        (core::cmp::Reverse(work_of(*record)), *record)
    });
    Ok(Discovery {
        candidates: kept,
        work,
        closures,
        retained,
    })
}
