//! Blocks, natural loops and the loop forest of one record body.
//!
//! A body is cut into blocks at every landing and after every transfer. Each
//! block names its successors with the edge that reaches each one, so the
//! lifter can say under which condition an edge is taken. Natural loops come
//! from the back edges of one depth-first walk; a body whose loop is entered
//! anywhere but its header is irreducible and answers no shape.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::executable::{Opcode, OperandLayout};
use polytime_core::portable::decode::{Function, Instruction, Program};

/// How control leaves one block for one successor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Edge {
    /// The only way out.
    Always,
    /// A conditional branch taken.
    Taken,
    /// A conditional branch falling through.
    Fallthrough,
    /// Jump-table arm `k`, reached by the index `k`.
    Arm(u32),
    /// The jump-table arm every other index reaches.
    Default(u32),
    /// A dispatch block's way to the entry its route value names.
    Route(u32),
}

/// How one block ends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// Falls into or jumps to its successors.
    Onward,
    /// Returns from the record.
    Return,
    /// Stops the run.
    Trap,
}

#[derive(Clone, Debug)]
pub struct Block {
    /// Record-local index of the first step.
    pub start: u32,
    /// Record-local index past the last step; equal to `start` for a
    /// dispatch block, which holds no step.
    pub end: u32,
    pub successors: Vec<(u32, Edge)>,
    /// The route value each successor edge sets, beside `successors`.
    pub routes: Vec<Option<u32>>,
    pub ends: End,
}

#[derive(Clone, Debug)]
pub struct LoopShape {
    pub header: u32,
    pub blocks: BTreeSet<u32>,
    pub parent: Option<u32>,
}

/// The blocks and loops of one body.
#[derive(Clone, Debug)]
pub struct Shape {
    /// Program index of the body's first step.
    pub first: u32,
    pub blocks: Vec<Block>,
    pub block_of: Vec<u32>,
    pub loops: Vec<LoopShape>,
    /// The innermost loop holding each block.
    pub innermost: Vec<Option<u32>>,
    /// Blocks no walk from the entry reaches.
    pub unreached: BTreeSet<u32>,
    /// Whether some edge sets the route value of a dispatch block.
    pub routed: bool,
}

/// Why a body has no shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unshaped {
    Empty,
    /// A transfer lands outside the body.
    Outside(u32),
    /// A loop is entered past its header.
    Irreducible(u32),
}

enum Transfer {
    Next,
    Jump(u32),
    Branch(u32),
    Table(Vec<u32>),
    Stop(End),
}

fn transfer(
    step: &Instruction,
    first: u32,
    count: u32,
    local: u32,
) -> Result<Transfer, Unshaped> {
    let target = || {
        step.target_index
            .and_then(|target| target.checked_sub(first))
            .filter(|&target| target < count)
            .ok_or(Unshaped::Outside(local))
    };
    Ok(match step.opcode {
        Opcode::Ret => Transfer::Stop(End::Return),
        Opcode::Trap => Transfer::Stop(End::Trap),
        Opcode::Jump => Transfer::Jump(target()?),
        Opcode::BrTable32 => {
            let mut arms = Vec::with_capacity(step.arms.len());
            for arm in &step.arms {
                let arm = arm
                    .filter(|&arm| arm < count)
                    .ok_or(Unshaped::Outside(local))?;
                arms.push(arm);
            }
            if arms.is_empty() {
                return Err(Unshaped::Outside(local));
            }
            Transfer::Table(arms)
        }
        opcode => match opcode.operand_layout() {
            OperandLayout::RegisterTarget
            | OperandLayout::TwoRegistersTarget
            | OperandLayout::RegisterImmediate8Target
            | OperandLayout::RegisterImmediate32Target
            | OperandLayout::SteppedTarget => Transfer::Branch(target()?),
            _ => Transfer::Next,
        },
    })
}

impl Shape {
    pub fn read(
        program: &Program,
        function: &Function,
    ) -> Result<Self, Unshaped> {
        let (first, count) = (function.first, function.count);
        if count == 0 {
            return Err(Unshaped::Empty);
        }
        let step = |local: u32| {
            program.at(first + local).ok_or(Unshaped::Outside(local))
        };
        let mut leaders = BTreeSet::from([0_u32]);
        for local in 0..count {
            match transfer(step(local)?, first, count, local)? {
                Transfer::Next => {}
                Transfer::Jump(target) | Transfer::Branch(target) => {
                    leaders.insert(target);
                    leaders.insert(local + 1);
                }
                Transfer::Table(arms) => {
                    leaders.extend(arms);
                    leaders.insert(local + 1);
                }
                Transfer::Stop(_) => {
                    leaders.insert(local + 1);
                }
            }
        }
        let starts: Vec<u32> =
            leaders.into_iter().filter(|&start| start < count).collect();
        let mut block_of = vec![0_u32; count as usize];
        let mut blocks = Vec::with_capacity(starts.len());
        for (ordinal, &start) in starts.iter().enumerate() {
            let end = starts.get(ordinal + 1).copied().unwrap_or(count);
            for local in start..end {
                block_of[local as usize] = ordinal as u32;
            }
            blocks.push(Block {
                start,
                end,
                successors: Vec::new(),
                routes: Vec::new(),
                ends: End::Onward,
            });
        }
        for ordinal in 0..blocks.len() {
            let last = blocks[ordinal].end - 1;
            let next = blocks[ordinal].end;
            let fall = || {
                if next < count {
                    Ok(block_of[next as usize])
                } else {
                    Err(Unshaped::Outside(last))
                }
            };
            let (successors, ends) =
                match transfer(step(last)?, first, count, last)? {
                    Transfer::Next => (
                        if next < count {
                            vec![(block_of[next as usize], Edge::Always)]
                        } else {
                            Vec::new()
                        },
                        End::Onward,
                    ),
                    Transfer::Jump(target) => (
                        vec![(block_of[target as usize], Edge::Always)],
                        End::Onward,
                    ),
                    Transfer::Branch(target) => (
                        vec![
                            (block_of[target as usize], Edge::Taken),
                            (fall()?, Edge::Fallthrough),
                        ],
                        End::Onward,
                    ),
                    Transfer::Table(arms) => {
                        let last_arm = arms.len() as u32 - 1;
                        let successors = arms
                            .iter()
                            .enumerate()
                            .map(|(index, &arm)| {
                                let edge = if index as u32 == last_arm {
                                    Edge::Default(last_arm)
                                } else {
                                    Edge::Arm(index as u32)
                                };
                                (block_of[arm as usize], edge)
                            })
                            .collect();
                        (successors, End::Onward)
                    }
                    Transfer::Stop(end) => (Vec::new(), end),
                };
            blocks[ordinal].routes = vec![None; successors.len()];
            blocks[ordinal].successors = successors;
            blocks[ordinal].ends = ends;
        }
        // A cycle entered at more than one block gets one dispatch block in
        // front of its entries: every edge into an entry reaches the dispatch
        // block instead and sets the route value naming that entry.
        let ceiling = blocks.len() + 64;
        let mut routed = false;
        let (loops, unreached) = loop {
            match natural_loops(&blocks) {
                Ok(found) => break found,
                Err(Entered { mut entries }) => {
                    if blocks.len() >= ceiling {
                        return Err(Unshaped::Irreducible(entries[0]));
                    }
                    // The body's own entry moves out of block 0, which becomes
                    // an empty block reaching the dispatch block.
                    if let Some(position) =
                        entries.iter().position(|&entry| entry == 0)
                    {
                        let moved = blocks.len() as u32;
                        let held = blocks[0].clone();
                        blocks.push(held);
                        for block in blocks.iter_mut() {
                            for successor in block.successors.iter_mut() {
                                if successor.0 == 0 {
                                    successor.0 = moved;
                                }
                            }
                        }
                        entries[position] = moved;
                        blocks[0] = Block {
                            start: 0,
                            end: 0,
                            successors: vec![(moved, Edge::Always)],
                            routes: vec![None],
                            ends: End::Onward,
                        };
                    }
                    let dispatch = blocks.len() as u32;
                    for block in blocks.iter_mut() {
                        for (successor, route) in block
                            .successors
                            .iter_mut()
                            .zip(block.routes.iter_mut())
                        {
                            if let Some(position) = entries
                                .iter()
                                .position(|&entry| entry == successor.0)
                            {
                                successor.0 = dispatch;
                                *route = Some(position as u32);
                            }
                        }
                    }
                    let successors: Vec<(u32, Edge)> = entries
                        .iter()
                        .enumerate()
                        .map(|(position, &entry)| {
                            (entry, Edge::Route(position as u32))
                        })
                        .collect();
                    blocks.push(Block {
                        start: 0,
                        end: 0,
                        routes: vec![None; successors.len()],
                        successors,
                        ends: End::Onward,
                    });
                    routed = true;
                }
            }
        };
        let mut innermost = vec![None; blocks.len()];
        for (block, slot) in innermost.iter_mut().enumerate() {
            *slot = loops
                .iter()
                .enumerate()
                .filter(|(_, shape)| shape.blocks.contains(&(block as u32)))
                .min_by_key(|(_, shape)| shape.blocks.len())
                .map(|(ordinal, _)| ordinal as u32);
        }
        Ok(Self {
            first,
            blocks,
            block_of,
            loops,
            innermost,
            unreached,
            routed,
        })
    }

    /// The node standing for one block inside a region: the block itself or
    /// the header of the child loop holding it; nothing where the block lies
    /// outside the region.
    pub fn node_of(&self, region: Option<u32>, block: u32) -> Option<u32> {
        let mut current = self.innermost[block as usize];
        if current == region {
            return Some(block);
        }
        while let Some(ordinal) = current {
            let parent = self.loops[ordinal as usize].parent;
            if parent == region {
                return Some(self.loops[ordinal as usize].header);
            }
            current = parent;
        }
        None
    }

    /// The child loop a node of a region stands for.
    pub fn child_at(&self, region: Option<u32>, node: u32) -> Option<u32> {
        if self.innermost[node as usize] == region {
            return None;
        }
        self.loops
            .iter()
            .position(|shape| shape.header == node && shape.parent == region)
            .map(|ordinal| ordinal as u32)
    }

    /// The blocks a node reaches when it is left: a block's successors, or
    /// the targets outside a child loop that its blocks reach.
    pub fn node_successors(&self, region: Option<u32>, node: u32) -> Vec<u32> {
        match self.child_at(region, node) {
            None => self.blocks[node as usize]
                .successors
                .iter()
                .map(|&(target, _)| target)
                .collect(),
            Some(child) => {
                let blocks = &self.loops[child as usize].blocks;
                blocks
                    .iter()
                    .flat_map(|&block| {
                        self.blocks[block as usize]
                            .successors
                            .iter()
                            .map(|&(target, _)| target)
                            .filter(|target| !blocks.contains(target))
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            }
        }
    }

    /// The nodes of a region in reverse postorder from its start.
    pub fn order(&self, region: Option<u32>) -> Vec<u32> {
        let start = match region {
            Some(ordinal) => self.loops[ordinal as usize].header,
            None => 0,
        };
        let mut seen = BTreeSet::from([start]);
        let mut post = Vec::new();
        let mut stack = vec![(start, 0_usize)];
        while let Some((node, cursor)) = stack.pop() {
            let successors = self.node_successors(region, node);
            if let Some(&target) = successors.get(cursor) {
                stack.push((node, cursor + 1));
                if region.is_some() && target == start {
                    continue;
                }
                if let Some(next) = self.node_of(region, target)
                    && seen.insert(next)
                {
                    stack.push((next, 0));
                }
            } else {
                post.push(node);
            }
        }
        post.reverse();
        post
    }

    /// For each node of a region's order, whether it runs on every path that
    /// runs its immediate dominator: such a node takes that dominator's
    /// predicate. Edges back to the head and edges out of the region end at
    /// one sink.
    pub fn joins(
        &self,
        region: Option<u32>,
        order: &[u32],
    ) -> BTreeMap<u32, u32> {
        let start = order.first().copied().unwrap_or(0);
        let position: BTreeMap<u32, usize> = order
            .iter()
            .enumerate()
            .map(|(index, &node)| (node, index))
            .collect();
        let sink = order.len();
        // successors in position space
        let mut forward: Vec<Vec<usize>> = vec![Vec::new(); order.len()];
        let mut backward: Vec<Vec<usize>> = vec![Vec::new(); order.len() + 1];
        for (index, &node) in order.iter().enumerate() {
            let successors = self.node_successors(region, node);
            let mut leaves = successors.is_empty();
            for target in successors {
                let inside = if region.is_some() && target == start {
                    None
                } else {
                    self.node_of(region, target)
                        .and_then(|next| position.get(&next).copied())
                };
                match inside {
                    Some(next) => {
                        if !forward[index].contains(&next) {
                            forward[index].push(next);
                            backward[next].push(index);
                        }
                    }
                    None => leaves = true,
                }
            }
            if leaves {
                backward[sink].push(index);
                forward[index].push(sink);
            }
        }
        // dominators over the order (reverse postorder of a DAG)
        let mut dominator = vec![usize::MAX; order.len()];
        if !order.is_empty() {
            dominator[0] = 0;
        }
        for index in 1..order.len() {
            let mut held: Option<usize> = None;
            for &predecessor in &backward[index] {
                if dominator[predecessor] == usize::MAX {
                    continue;
                }
                held = Some(match held {
                    None => predecessor,
                    Some(current) => {
                        intersect(&dominator, current, predecessor)
                    }
                });
            }
            dominator[index] = held.unwrap_or(0);
        }
        // postdominators: reverse order, sink is the root
        let mut post = vec![usize::MAX; order.len() + 1];
        post[sink] = sink;
        let rank =
            |index: usize| if index == sink { usize::MAX } else { index };
        for index in (0..order.len()).rev() {
            let mut held: Option<usize> = None;
            for &successor in &forward[index] {
                if post[successor] == usize::MAX {
                    continue;
                }
                held = Some(match held {
                    None => successor,
                    Some(current) => {
                        let (mut left, mut right) = (current, successor);
                        while left != right {
                            while rank(left) < rank(right) {
                                left = post[left];
                            }
                            while rank(right) < rank(left) {
                                right = post[right];
                            }
                        }
                        left
                    }
                });
            }
            post[index] = held.unwrap_or(sink);
        }
        let mut joins = BTreeMap::new();
        for index in 1..order.len() {
            let above = dominator[index];
            if above == usize::MAX || above == index {
                continue;
            }
            // does `index` postdominate `above`?
            let mut walk = above;
            let mut found = false;
            while walk != sink {
                walk = post[walk];
                if walk == index {
                    found = true;
                    break;
                }
                if walk == usize::MAX {
                    break;
                }
            }
            if found {
                joins.insert(order[index], order[above]);
            }
        }
        joins
    }
}

fn intersect(dominator: &[usize], mut left: usize, mut right: usize) -> usize {
    while left != right {
        while left > right {
            left = dominator[left];
        }
        while right > left {
            right = dominator[right];
        }
    }
    left
}

/// The blocks one cycle is entered at, earliest first.
struct Entered {
    entries: Vec<u32>,
}

fn natural_loops(
    blocks: &[Block],
) -> Result<(Vec<LoopShape>, BTreeSet<u32>), Entered> {
    let mut predecessors = vec![Vec::new(); blocks.len()];
    for (source, block) in blocks.iter().enumerate() {
        for &(target, _) in &block.successors {
            predecessors[target as usize].push(source as u32);
        }
    }
    let mut colour = vec![0_u8; blocks.len()];
    let mut latches: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut post = Vec::with_capacity(blocks.len());
    let mut stack = vec![(0_u32, 0_usize)];
    colour[0] = 1;
    while let Some((node, cursor)) = stack.pop() {
        if let Some(&(target, _)) = blocks[node as usize].successors.get(cursor)
        {
            stack.push((node, cursor + 1));
            match colour[target as usize] {
                0 => {
                    colour[target as usize] = 1;
                    stack.push((target, 0));
                }
                1 => latches.entry(target).or_default().push(node),
                _ => {}
            }
        } else {
            colour[node as usize] = 2;
            post.push(node);
        }
    }
    let unreached: BTreeSet<u32> = (0..blocks.len() as u32)
        .filter(|&block| colour[block as usize] == 0)
        .collect();
    // Immediate dominators over the reachable blocks, in reverse postorder.
    let order: Vec<u32> = post.iter().rev().copied().collect();
    let mut rank = vec![usize::MAX; blocks.len()];
    for (index, &block) in order.iter().enumerate() {
        rank[block as usize] = index;
    }
    let mut dominator = vec![usize::MAX; order.len()];
    dominator[0] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for index in 1..order.len() {
            let mut held: Option<usize> = None;
            for &predecessor in &predecessors[order[index] as usize] {
                let at = rank[predecessor as usize];
                if at == usize::MAX || dominator[at] == usize::MAX {
                    continue;
                }
                held = Some(match held {
                    None => at,
                    Some(current) => {
                        let (mut left, mut right) = (current, at);
                        while left != right {
                            while left > right {
                                left = dominator[left];
                            }
                            while right > left {
                                right = dominator[right];
                            }
                        }
                        left
                    }
                });
            }
            if let Some(held) = held
                && dominator[index] != held
            {
                dominator[index] = held;
                changed = true;
            }
        }
    }
    let dominates = |above: u32, below: u32| {
        let (top, mut at) = (rank[above as usize], rank[below as usize]);
        loop {
            if at == top {
                return true;
            }
            if at == 0 || at == usize::MAX {
                return false;
            }
            at = dominator[at];
        }
    };
    // A back edge whose target does not dominate its source closes a cycle
    // entered at more than one block: the latest entry is split off.
    for (&header, sources) in &latches {
        for &source in sources {
            if dominates(header, source) {
                continue;
            }
            let mut reaches = BTreeSet::from([source]);
            let mut work = vec![source];
            while let Some(block) = work.pop() {
                for &predecessor in &predecessors[block as usize] {
                    if !unreached.contains(&predecessor)
                        && reaches.insert(predecessor)
                    {
                        work.push(predecessor);
                    }
                }
            }
            let mut cycle = BTreeSet::from([header]);
            let mut work = vec![header];
            while let Some(block) = work.pop() {
                for &(target, _) in &blocks[block as usize].successors {
                    if reaches.contains(&target) && cycle.insert(target) {
                        work.push(target);
                    }
                }
            }
            let mut entries: Vec<u32> = cycle
                .iter()
                .copied()
                .filter(|&block| {
                    block == 0
                        || predecessors[block as usize].iter().any(|source| {
                            !cycle.contains(source)
                                && !unreached.contains(source)
                        })
                })
                .collect();
            entries.sort_by_key(|&block| rank[block as usize]);
            if entries.len() < 2 {
                continue;
            }
            return Err(Entered { entries });
        }
    }
    let mut loops = Vec::new();
    for (header, sources) in latches {
        let mut body = BTreeSet::from([header]);
        let mut work = sources;
        while let Some(block) = work.pop() {
            if body.insert(block) {
                work.extend(
                    predecessors[block as usize]
                        .iter()
                        .copied()
                        .filter(|predecessor| !unreached.contains(predecessor)),
                );
            }
        }
        for &block in &body {
            if block == header {
                continue;
            }
            let outside: Vec<u32> = predecessors[block as usize]
                .iter()
                .copied()
                .filter(|source| {
                    !body.contains(source) && !unreached.contains(source)
                })
                .collect();
            if !outside.is_empty() {
                return Err(Entered {
                    entries: vec![header, block],
                });
            }
        }
        loops.push(LoopShape {
            header,
            blocks: body,
            parent: None,
        });
    }
    for ordinal in 0..loops.len() {
        loops[ordinal].parent = (0..loops.len())
            .filter(|&other| {
                other != ordinal
                    && loops[other].blocks.len() > loops[ordinal].blocks.len()
                    && loops[other].blocks.is_superset(&loops[ordinal].blocks)
            })
            .min_by_key(|&other| loops[other].blocks.len())
            .map(|other| other as u32);
    }
    // Two loops that overlap without one holding the other share blocks no
    // single forest can place.
    for left in 0..loops.len() {
        for right in left + 1..loops.len() {
            let (a, b) = (&loops[left].blocks, &loops[right].blocks);
            if !a.is_disjoint(b) && !a.is_subset(b) && !b.is_subset(a) {
                return Err(Entered {
                    entries: vec![loops[left].header, loops[right].header],
                });
            }
        }
    }
    Ok((loops, unreached))
}
