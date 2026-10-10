//! Truth of predicates on every run of a record that reaches no trap.
//!
//! A trap ends the run, so on a run that serves an answer every trap
//! predicate is false. Bounds checks, overflow checks and the exits of
//! loops that lead to them all come out of that one rule: a predicate
//! conjoined with a false trap condition, a loop exit whose ordinal only a
//! trap reads, a comparison negated by `x == 0`. The facts propagate forward
//! through `and`, `or`, `x == 0`, `x != 0` and `x ^ 1` of booleans, and
//! backward from a known result to the operand it settles.

use std::collections::BTreeMap;

use crate::lift::ir::{Bin, Kind, Node, Region, Stmt, V};

/// Known truth of predicate nodes.
pub struct Facts {
    known: BTreeMap<V, bool>,
    /// The exit conditions of each loop, by its exit-ordinal atom.
    exits: BTreeMap<V, Vec<V>>,
}

/// Whether `op` compares its operands.
pub fn compares(op: Bin) -> bool {
    is_compare(op)
}

fn is_compare(op: Bin) -> bool {
    use Bin::*;
    matches!(
        op,
        Eq16 | Eq32
            | Eq64
            | Ne16
            | Ne32
            | Ne64
            | Ult32
            | Ult64
            | Ule32
            | Ule64
            | Ugt32
            | Ugt64
            | Uge32
            | Uge64
            | Slt32
            | Slt64
            | Sle32
            | Sle64
            | Sgt32
            | Sgt64
            | Sge32
            | Sge64
            | FEq32
            | FEq64
            | FNe32
            | FNe64
            | FLt32
            | FLt64
            | FLe32
            | FLe64
    )
}

fn is_and(op: Bin) -> bool {
    matches!(op, Bin::And32 | Bin::And64)
}
fn is_or(op: Bin) -> bool {
    matches!(op, Bin::Or32 | Bin::Or64)
}
fn is_eq(op: Bin) -> bool {
    matches!(op, Bin::Eq16 | Bin::Eq32 | Bin::Eq64)
}
fn is_ne(op: Bin) -> bool {
    matches!(op, Bin::Ne16 | Bin::Ne32 | Bin::Ne64)
}
fn is_xor(op: Bin) -> bool {
    matches!(op, Bin::Xor32 | Bin::Xor64)
}

impl Facts {
    /// Whether `value` reads as 0 or 1 alone.
    fn boolean(region: &Region, value: V, depth: u32) -> bool {
        if depth == 0 {
            return false;
        }
        match region.node(value) {
            Node::Const(constant) => constant <= 1,
            Node::Bin(op, left, right) if is_compare(op) => {
                let _ = (left, right);
                true
            }
            Node::Bin(op, left, right)
                if is_and(op) || is_or(op) || is_xor(op) =>
            {
                Self::boolean(region, left, depth - 1)
                    && Self::boolean(region, right, depth - 1)
            }
            Node::Select { taken, other, .. } => {
                Self::boolean(region, taken, depth - 1)
                    && Self::boolean(region, other, depth - 1)
            }
            _ => false,
        }
    }

    pub fn of(region: &Region) -> Self {
        let mut traps = Vec::new();
        let mut exits: BTreeMap<V, Vec<V>> = BTreeMap::new();
        fn walk(
            statements: &[Stmt],
            traps: &mut Vec<V>,
            exits: &mut BTreeMap<V, Vec<V>>,
        ) {
            for statement in statements {
                match &statement.kind {
                    Kind::Trap => traps.push(statement.when),
                    Kind::Loop(looped) => {
                        exits.insert(
                            looped.which,
                            looped.exits.iter().map(|exit| exit.when).collect(),
                        );
                        walk(&looped.body, traps, exits);
                    }
                    _ => {}
                }
            }
        }
        walk(&region.body, &mut traps, &mut exits);
        let count = region.nodes.len();
        let mut users: Vec<Vec<V>> = vec![Vec::new(); count];
        for (index, node) in region.nodes.iter().enumerate() {
            let operands: Vec<V> = match *node {
                Node::Un(_, a) => vec![a],
                Node::Bin(_, a, b) => vec![a, b],
                Node::Select {
                    condition,
                    taken,
                    other,
                    ..
                } => vec![condition, taken, other],
                _ => Vec::new(),
            };
            for operand in operands {
                users[operand as usize].push(index as V);
            }
        }
        // An exit condition settles the ordinal comparisons of its loop.
        for (index, node) in region.nodes.iter().enumerate() {
            if let Node::Bin(op, a, _) = *node
                && is_eq(op)
                && let Some(list) = exits.get(&a)
            {
                for &when in list {
                    users[when as usize].push(index as V);
                }
            }
        }
        let booleans: Vec<bool> = (0..count)
            .map(|index| Self::boolean(region, index as V, 8))
            .collect();
        let mut facts = Self {
            known: BTreeMap::new(),
            exits: exits.clone(),
        };
        let mut work: Vec<V> = Vec::new();
        for (index, node) in region.nodes.iter().enumerate() {
            if let Node::Const(constant) = node {
                facts.known.insert(index as V, *constant != 0);
            }
        }
        for &trap in &traps {
            if facts.set(trap, false) {
                work.push(trap);
            }
        }
        // Forward evaluation of every node once, then the worklist.
        for index in 0..count {
            if let Some(value) = facts.forward(region, &booleans, index as V)
                && facts.set(index as V, value)
            {
                work.push(index as V);
            }
        }
        let mut spread = vec![false; count];
        while let Some(value) = work.pop() {
            let truth = facts.known[&value];
            // Backward to the operands this result settles.
            let mut settled: Vec<(V, bool)> = Vec::new();
            match region.node(value) {
                Node::Bin(op, a, b)
                    if is_and(op)
                        && booleans[a as usize]
                        && booleans[b as usize] =>
                {
                    if truth {
                        settled.extend([(a, true), (b, true)]);
                    } else if facts.get(a) == Some(true) {
                        settled.push((b, false));
                    } else if facts.get(b) == Some(true) {
                        settled.push((a, false));
                    }
                }
                Node::Bin(op, a, b)
                    if is_or(op)
                        && booleans[a as usize]
                        && booleans[b as usize] =>
                {
                    if !truth {
                        settled.extend([(a, false), (b, false)]);
                    } else if facts.get(a) == Some(false) {
                        settled.push((b, true));
                    } else if facts.get(b) == Some(false) {
                        settled.push((a, true));
                    }
                }
                Node::Bin(op, a, b) if is_eq(op) && exits.contains_key(&a) => {
                    if !truth
                        && let Node::Const(ordinal) = region.node(b)
                        && let Some(&when) = exits[&a].get(ordinal as usize)
                    {
                        // This exit's condition is false: the loop leaves
                        // through another exit.
                        settled.push((when, false));
                    }
                }
                Node::Bin(op, a, b) if is_eq(op) => {
                    if region.node(b) == Node::Const(0) {
                        settled.push((a, !truth));
                    } else if region.node(a) == Node::Const(0) {
                        settled.push((b, !truth));
                    }
                }
                Node::Bin(op, a, b) if is_ne(op) => {
                    if region.node(b) == Node::Const(0) {
                        settled.push((a, truth));
                    } else if region.node(a) == Node::Const(0) {
                        settled.push((b, truth));
                    }
                }
                Node::Bin(op, a, b) if is_xor(op) && booleans[a as usize] => {
                    if region.node(b) == Node::Const(1) {
                        settled.push((a, !truth));
                    } else if region.node(b) == Node::Const(0) {
                        settled.push((a, truth));
                    }
                }
                _ => {}
            }
            for (operand, truth) in settled {
                if facts.set(operand, truth) {
                    work.push(operand);
                }
            }
            if spread[value as usize] {
                continue;
            }
            spread[value as usize] = true;
            for &user in &users[value as usize] {
                if facts.known.contains_key(&user) {
                    continue;
                }
                if let Some(result) = facts.forward(region, &booleans, user)
                    && facts.set(user, result)
                {
                    work.push(user);
                }
            }
            // A newly known operand joins an already known user on the work
            // list, which settles the user's other operand.
            for &user in &users[value as usize] {
                if facts.known.contains_key(&user) {
                    work.push(user);
                }
            }
        }
        facts
    }

    fn set(&mut self, value: V, truth: bool) -> bool {
        match self.known.get(&value) {
            Some(_) => false,
            None => {
                self.known.insert(value, truth);
                true
            }
        }
    }

    pub fn get(&self, value: V) -> Option<bool> {
        self.known.get(&value).copied()
    }

    /// The truth of a predicate node: a comparison or a boolean combination;
    /// a data value the facts only know nonzero answers `None`.
    pub fn predicate(&self, region: &Region, value: V) -> Option<bool> {
        if !Self::boolean(region, value, 8) {
            return None;
        }
        self.get(value)
    }

    pub fn len(&self) -> usize {
        self.known.len()
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    fn forward(
        &self,
        region: &Region,
        booleans: &[bool],
        value: V,
    ) -> Option<bool> {
        match region.node(value) {
            Node::Const(constant) => Some(constant != 0),
            Node::Bin(op, a, b)
                if is_and(op)
                    && booleans[a as usize]
                    && booleans[b as usize] =>
            {
                match (self.get(a), self.get(b)) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                }
            }
            Node::Bin(op, a, b)
                if is_or(op)
                    && booleans[a as usize]
                    && booleans[b as usize] =>
            {
                match (self.get(a), self.get(b)) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                }
            }
            Node::Bin(op, a, b) if is_eq(op) && self.exits.contains_key(&a) => {
                let Node::Const(ordinal) = region.node(b) else {
                    return None;
                };
                let list = &self.exits[&a];
                let when = *list.get(ordinal as usize)?;
                if self.get(when) == Some(false) {
                    return Some(false);
                }
                // The one exit left open is the one the loop leaves by.
                list.iter()
                    .enumerate()
                    .all(|(index, &other)| {
                        index == ordinal as usize
                            || self.get(other) == Some(false)
                    })
                    .then_some(true)
            }
            Node::Bin(op, a, b) if is_eq(op) => {
                if region.node(b) == Node::Const(0) {
                    self.get(a).map(|truth| !truth)
                } else if region.node(a) == Node::Const(0) {
                    self.get(b).map(|truth| !truth)
                } else {
                    None
                }
            }
            Node::Bin(op, a, b) if is_ne(op) => {
                if region.node(b) == Node::Const(0) {
                    self.get(a)
                } else if region.node(a) == Node::Const(0) {
                    self.get(b)
                } else {
                    None
                }
            }
            Node::Bin(op, a, b) if is_xor(op) && booleans[a as usize] => {
                match region.node(b) {
                    Node::Const(1) => self.get(a).map(|truth| !truth),
                    Node::Const(0) => self.get(a),
                    _ => None,
                }
            }
            Node::Select {
                condition,
                taken,
                other,
                ..
            } => match self.get(condition) {
                Some(true) => self.get(taken),
                Some(false) => self.get(other),
                None => None,
            },
            _ => None,
        }
    }
}
