//! The program graph: records, their tensor operations, and the call
//! instances between them.
//!
//! Every record is read once ([`crate::schedule::read`]) into operations and
//! transfers ([`crate::schedule::tensor`]); a call action is an edge with its
//! multiplicity: the trip counts of the loops around the call (a run-time
//! trip counts once). A record's work is the product of the trips of each
//! of its sums of products; its inclusive work adds its callees' work times
//! the multiplicity. The regions of an image are the call closure of the
//! records whose inclusive work reaches a hundredth of the heaviest: where
//! the program's products are, by their counts alone. A record entered from
//! more than one instance (several call sites, or one site inside a loop)
//! runs one stage code for every instance, each instance with its own
//! buffers.

use std::collections::{BTreeMap, BTreeSet};

use crate::schedule::{
    read::{self, Action, Context, Ex, Read, X},
    tensor::{self, Class, Op, Transfer},
};

/// One record of the graph.
pub struct Record {
    pub read: Read,
    pub ops: Vec<Op>,
    pub transfers: Vec<Transfer>,
    /// Callee → instances per entry of this record.
    pub calls: BTreeMap<u32, u64>,
    /// Calls through a computed address.
    pub computed_calls: usize,
    pub own_work: f64,
}

pub struct Graph {
    pub records: BTreeMap<u32, Record>,
    pub inclusive: BTreeMap<u32, f64>,
}

/// A trip count as a number: its constant, or one for a run-time trip.
fn constant_trip(read: &Read, trip: Option<X>) -> u64 {
    match trip.map(|trip| read.node(trip).clone()) {
        Some(Ex::Const(trip)) => u64::try_from(trip).unwrap_or(1),
        _ => 1,
    }
}

/// The work of a record's own sums of products: the product of the trips of
/// each sum of products (a run-time trip weighs `runtime`).
pub fn own_work(read: &Read, ops: &[Op], runtime: f64) -> f64 {
    let trip =
        |value: Option<X>| match value.map(|value| read.node(value).clone()) {
            Some(Ex::Const(trip)) => trip as f64,
            _ => runtime,
        };
    ops.iter()
        .filter_map(|op| match &op.class {
            Class::Products(products) => Some(
                op.domain.iter().map(|dim| trip(dim.trip)).product::<f64>()
                    * trip(
                        read.looped(products.looped)
                            .and_then(|looped| looped.trip),
                    ),
            ),
            _ => None,
        })
        .sum()
}

impl Graph {
    pub fn of(
        regions: &BTreeMap<u32, crate::lift::ir::Region>,
        context: &Context,
    ) -> Self {
        let mut records = BTreeMap::new();
        for (&record, region) in regions {
            let mut read = read::read(region, context);
            let (ops, transfers) = tensor::ops(&mut read);
            let mut calls: BTreeMap<u32, u64> = BTreeMap::new();
            let mut computed_calls = 0;
            for action in &read.actions {
                if let Action::Call { record: callee, .. } = action.action {
                    if callee == u32::MAX {
                        computed_calls += 1;
                        continue;
                    }
                    let multiplicity: u64 = action
                        .scope
                        .iter()
                        .map(|&looped| {
                            constant_trip(
                                &read,
                                read.looped(looped)
                                    .and_then(|looped| looped.trip),
                            )
                        })
                        .product();
                    *calls.entry(callee).or_default() += multiplicity.max(1);
                }
            }
            let own_work = own_work(&read, &ops, 64.0);
            records.insert(
                record,
                Record {
                    read,
                    ops,
                    transfers,
                    calls,
                    computed_calls,
                    own_work,
                },
            );
        }
        let mut inclusive = BTreeMap::new();
        for &record in records.keys() {
            let mut stack = BTreeSet::new();
            Self::total(record, &records, &mut inclusive, &mut stack);
        }
        Self { records, inclusive }
    }

    fn total(
        record: u32,
        records: &BTreeMap<u32, Record>,
        memo: &mut BTreeMap<u32, f64>,
        stack: &mut BTreeSet<u32>,
    ) -> f64 {
        if let Some(&known) = memo.get(&record) {
            return known;
        }
        let Some(node) = records.get(&record) else {
            return 0.0;
        };
        if !stack.insert(record) {
            return 0.0;
        }
        let called: f64 = node
            .calls
            .iter()
            .map(|(&callee, &count)| {
                count as f64 * Self::total(callee, records, memo, stack)
            })
            .sum();
        stack.remove(&record);
        let total = node.own_work + called;
        memo.insert(record, total);
        total
    }

    /// Records whose inclusive work reaches `fraction` of the heaviest and
    /// that no other such record reaches through its calls.
    pub fn roots(&self, fraction: f64) -> Vec<u32> {
        let top = self.inclusive.values().copied().fold(0.0, f64::max);
        if top <= 0.0 {
            return Vec::new();
        }
        let heavy: Vec<u32> = self
            .inclusive
            .iter()
            .filter(|(_, work)| **work >= top * fraction)
            .map(|(record, _)| *record)
            .collect();
        let mut reached = BTreeSet::new();
        for &record in &heavy {
            let mut closure = self.closure(&[record]);
            closure.remove(&record);
            reached.extend(closure);
        }
        heavy
            .into_iter()
            .filter(|record| !reached.contains(record))
            .collect()
    }

    /// The call closure of `roots`.
    pub fn closure(&self, roots: &[u32]) -> BTreeSet<u32> {
        let mut closure = BTreeSet::new();
        let mut stack = roots.to_vec();
        while let Some(record) = stack.pop() {
            if !self.records.contains_key(&record) || !closure.insert(record) {
                continue;
            }
            stack.extend(self.records[&record].calls.keys().copied());
        }
        closure
    }

    /// Instances of every record of `closure` per entry of the roots: the
    /// product of the call multiplicities along each path, summed.
    pub fn instances(
        &self,
        roots: &[u32],
        closure: &BTreeSet<u32>,
    ) -> BTreeMap<u32, u64> {
        let mut instances: BTreeMap<u32, u64> = BTreeMap::new();
        // Callers before callees: a depth-first order over the closure.
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        fn visit(
            graph: &Graph,
            record: u32,
            closure: &BTreeSet<u32>,
            seen: &mut BTreeSet<u32>,
            order: &mut Vec<u32>,
        ) {
            if !closure.contains(&record) || !seen.insert(record) {
                return;
            }
            for &callee in graph.records[&record].calls.keys() {
                visit(graph, callee, closure, seen, order);
            }
            order.push(record);
        }
        for &root in roots {
            visit(self, root, closure, &mut seen, &mut order);
        }
        order.reverse();
        for &root in roots {
            *instances.entry(root).or_default() += 1;
        }
        for record in order {
            let count = instances.get(&record).copied().unwrap_or(0);
            for (&callee, &multiplicity) in &self.records[&record].calls {
                if closure.contains(&callee) {
                    *instances.entry(callee).or_default() +=
                        count * multiplicity;
                }
            }
        }
        instances
    }
}
