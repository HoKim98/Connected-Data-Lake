//! Stack-depth constraints for streaming control-flow emission.
//!
//! A block emitted before its predecessors has an unknown initial depth.
//! Weighted parent links retain that unknown until an incoming edge fixes it.
//! Bounds collected in the meantime are checked when components are joined.

use alloc::vec::Vec;

#[derive(Copy, Clone)]
struct State {
    node: usize,
    offset: i64,
}

struct Node {
    parent: Option<State>,
    lower: i64,
    upper: i64,
}

pub(super) struct Frame {
    current: Option<State>,
    labels: Vec<(u32, State)>,
    limit: u32,
    nodes: Vec<Node>,
}

impl Frame {
    pub(super) const fn new(limit: u32) -> Self {
        Self {
            current: Some(State { node: 0, offset: 0 }),
            labels: Vec::new(),
            limit,
            nodes: Vec::new(),
        }
    }

    fn current(&mut self) -> Option<State> {
        if self.nodes.is_empty() {
            self.nodes.try_reserve(1).ok()?;
            self.nodes.push(Node {
                parent: None,
                lower: 0,
                upper: 0,
            });
        }
        if let Some(state) = self.current {
            return Some(state);
        }
        self.nodes.try_reserve(1).ok()?;
        let state = State {
            node: self.nodes.len(),
            offset: 0,
        };
        self.nodes.push(Node {
            parent: None,
            lower: 0,
            upper: i64::from(self.limit),
        });
        self.current = Some(state);
        Some(state)
    }

    fn root(&self, mut state: State) -> Option<State> {
        while let Some(parent) = self.nodes.get(state.node)?.parent {
            state.offset = state.offset.checked_add(parent.offset)?;
            state.node = parent.node;
        }
        Some(state)
    }

    fn join(&mut self, left: State, right: State) -> Option<()> {
        let left = self.root(left)?;
        let right = self.root(right)?;
        let offset = right.offset.checked_sub(left.offset)?;
        if left.node == right.node {
            return (offset == 0).then_some(());
        }
        // left.root = right.root + offset.
        let lower = self.nodes[right.node]
            .lower
            .max(self.nodes[left.node].lower.checked_sub(offset)?);
        let upper = self.nodes[right.node]
            .upper
            .min(self.nodes[left.node].upper.checked_sub(offset)?);
        if lower > upper {
            return None;
        }
        self.nodes[left.node].parent = Some(State {
            node: right.node,
            offset,
        });
        self.nodes[right.node].lower = lower;
        self.nodes[right.node].upper = upper;
        Some(())
    }

    pub(super) fn branch(&mut self, target: u32) -> Option<()> {
        let current = self.current()?;
        if let Some((_, state)) =
            self.labels.iter().find(|(label, _)| *label == target)
        {
            return self.join(current, *state);
        }
        self.labels.try_reserve(1).ok()?;
        self.labels.push((target, current));
        Some(())
    }

    pub(super) fn land(&mut self, target: u32) -> Option<()> {
        if let Some((_, state)) =
            self.labels.iter().find(|(label, _)| *label == target)
        {
            let state = *state;
            if let Some(current) = self.current {
                self.join(current, state)?;
            }
            self.current = Some(state);
            return Some(());
        }
        self.branch(target)
    }

    pub(super) fn change(&mut self, delta: i64) -> Option<()> {
        let current = self.current()?;
        let mut state = self.root(current)?;
        state.offset = state.offset.checked_add(delta)?;
        let lower = self.nodes[state.node]
            .lower
            .max(state.offset.checked_neg()?);
        let upper = self.nodes[state.node]
            .upper
            .min(i64::from(self.limit).checked_sub(state.offset)?);
        if lower > upper {
            return None;
        }
        self.nodes[state.node].lower = lower;
        self.nodes[state.node].upper = upper;
        self.current = Some(state);
        Some(())
    }

    pub(super) fn stop(&mut self) {
        self.current = None;
    }
}
