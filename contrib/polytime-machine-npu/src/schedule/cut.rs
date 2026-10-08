//! Stages of a region graph.
//!
//! Every record of the regions that holds operations is one stage code; a
//! record entered by several instances (call sites, or one site inside a
//! loop) runs that one code for every instance with the instance's own
//! buffers, so a chain of repeated instances is one stage. A stage holds
//! its record's lowered operations; the record's other steps run as its own
//! code on the task core of the same stage.

use std::collections::{BTreeMap, BTreeSet};

use crate::schedule::graph::Graph;

#[derive(Clone, Debug)]
pub struct Stage {
    pub record: u32,
    /// Instances per entry of the regions' roots.
    pub instances: u64,
    pub ops: usize,
    pub lowered: usize,
}

/// The stages of `closure`; `lowered(record, op index)` names the
/// operations the lowering takes.
pub fn stages(
    graph: &Graph,
    closure: &BTreeSet<u32>,
    instances: &BTreeMap<u32, u64>,
    lowered: &dyn Fn(u32, usize) -> bool,
) -> Vec<Stage> {
    closure
        .iter()
        .filter_map(|&record| {
            let node = graph.records.get(&record)?;
            if node.ops.is_empty() {
                return None;
            }
            let count = (0..node.ops.len())
                .filter(|&index| lowered(record, index))
                .count();
            Some(Stage {
                record,
                instances: instances.get(&record).copied().unwrap_or(0),
                ops: node.ops.len(),
                lowered: count,
            })
        })
        .collect()
}
