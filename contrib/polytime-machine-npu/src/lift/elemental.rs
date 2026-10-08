//! Pure scalar records as expressions.
//!
//! A record whose effect is [`Effect::Elemental`] reads and writes nothing
//! beyond its own frame, so what it answers is a function of the registers it
//! reads: its returned values are expression graphs over its entry atoms,
//! branches already chosen by `Select` and bounded loops carried as loops.
//! [`apply`] runs one such record on given inputs; [`agrees`] holds it to a
//! candidate operation over probes within an ulp bound, which is how an
//! elemental body takes a target operation the target offers.

use std::collections::BTreeMap;

use crate::consts::lift::elemental::SCRATCH_STACK;
use crate::lift::{
    calls::Effect,
    eval::{CapturedMemory, Evaluator},
    ir::{Bank, FILE, Node, Region, STACK, V, slot},
};

/// One pure scalar record.
#[derive(Clone, Debug)]
pub struct Elemental {
    pub record: u32,
    /// The positions of [`FILE`] the record reads.
    pub inputs: Vec<usize>,
    /// The positions of [`FILE`] it answers in, with the value of each.
    pub outputs: Vec<(usize, V)>,
    /// Whether the body holds a loop.
    pub loops: bool,
}

/// Every elemental record of a lift.
pub(crate) fn elementals(
    regions: &BTreeMap<u32, Region>,
    effects: &BTreeMap<u32, Effect>,
    parameters: &BTreeMap<u32, Vec<bool>>,
    answers: &dyn Fn(u32) -> Vec<bool>,
) -> BTreeMap<u32, Elemental> {
    let mut found = BTreeMap::new();
    for (&record, region) in regions {
        if effects.get(&record) != Some(&Effect::Elemental)
            || region.returns.is_empty()
        {
            continue;
        }
        let read = parameters
            .get(&record)
            .cloned()
            .unwrap_or_else(|| vec![true; FILE]);
        let inputs: Vec<usize> = (0..FILE)
            .filter(|&position| {
                read[position] && position != slot(Bank::Int, STACK)
            })
            .collect();
        let answered = answers(record);
        let outputs: Vec<(usize, V)> = (0..FILE)
            .filter(|&position| {
                answered[position] && !region.transparent[position]
            })
            .map(|position| (position, region.returns[position]))
            .collect();
        found.insert(
            record,
            Elemental {
                record,
                inputs,
                outputs,
                loops: region.loops > 0,
            },
        );
    }
    found
}

/// Runs one elemental record with the given registers set and every other
/// register zero, and answers its outputs.
pub fn apply(
    regions: &BTreeMap<u32, Region>,
    entries: &BTreeMap<u32, u32>,
    elemental: &Elemental,
    inputs: &[u128],
) -> Option<Vec<u128>> {
    let mut arguments = vec![0_u128; FILE];
    for (&position, &value) in elemental.inputs.iter().zip(inputs) {
        arguments[position] = value;
    }
    arguments[slot(Bank::Int, STACK)] = u128::from(SCRATCH_STACK);
    let mut memory = CapturedMemory::new(&[]);
    let mut evaluator = Evaluator {
        regions,
        entries,
        memory: &mut memory,
        budget: 1 << 24,
        depth: 0,
        counted: None,
    };
    let answered = evaluator.call(elemental.record, &arguments).ok()?;
    Some(
        elemental
            .outputs
            .iter()
            .map(|&(position, _)| answered[position])
            .collect(),
    )
}

/// The distance in units of the last place between two binary32 values.
pub fn ulps(left: f32, right: f32) -> u64 {
    if left.is_nan() && right.is_nan() {
        return 0;
    }
    let ordered = |value: f32| {
        let bits = value.to_bits() as i64;
        if bits < 0 {
            i64::from(i32::MIN) - bits
        } else {
            bits
        }
    };
    ordered(left).abs_diff(ordered(right))
}

/// Whether an elemental record answers what `operation` answers, within
/// `bound` ulps of binary32, on every probe.
pub fn agrees(
    regions: &BTreeMap<u32, Region>,
    entries: &BTreeMap<u32, u32>,
    elemental: &Elemental,
    operation: &dyn Fn(&[u128]) -> Vec<u128>,
    probes: &[Vec<u128>],
    bound: u64,
) -> bool {
    probes.iter().all(|probe| {
        let Some(answered) = apply(regions, entries, elemental, probe) else {
            return false;
        };
        let expected = operation(probe);
        answered.len() == expected.len()
            && answered.iter().zip(&expected).all(|(&left, &right)| {
                ulps(f32::from_bits(left as u32), f32::from_bits(right as u32))
                    <= bound
            })
    })
}

/// The leaf atoms one output of an elemental record is computed from.
pub fn reads(region: &Region, value: V) -> Vec<Node> {
    crate::lift::format::inputs(region, value, usize::MAX)
        .unwrap_or_default()
        .into_iter()
        .map(|leaf| region.node(leaf))
        .collect()
}
