// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

#[derive(Copy, Clone)]
pub(super) struct Domain {
    parts: [(u64, u64); 2],
    count: usize,
}

impl Domain {
    fn interval(low: u64, high: u64) -> Self {
        Self { parts: [(low, high), (0, 0)], count: usize::from(low <= high) }
    }

    fn collected(mut parts: Vec<(u64, u64)>) -> Self {
        parts.retain(|&(low, high)| low <= high);
        parts.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (low, high) in parts {
            if let Some(last) = merged.last_mut() {
                if low <= last.1.saturating_add(1) {
                    last.1 = last.1.max(high);
                    continue;
                }
            }
            merged.push((low, high));
        }
        // A hull keeps every value when a path creates more than two pieces.
        while merged.len() > 2 {
            let at = (0..merged.len() - 1)
                .min_by_key(|&at| merged[at + 1].0 - merged[at].1).unwrap();
            merged[at].1 = merged.remove(at + 1).1;
        }
        let mut result = Self::interval(1, 0);
        result.count = merged.len();
        result.parts[..merged.len()].copy_from_slice(&merged);
        result
    }

    fn intersect(self, other: Self) -> Self {
        let mut parts = Vec::new();
        for &(a, b) in &self.parts[..self.count] {
            for &(c, d) in &other.parts[..other.count] {
                parts.push((a.max(c), b.min(d)));
            }
        }
        Self::collected(parts)
    }

    fn without(self, value: u64) -> Self {
        let mut parts = Vec::new();
        for &(low, high) in &self.parts[..self.count] {
            if value < low || value > high { parts.push((low, high)); }
            else {
                if value > low { parts.push((low, value - 1)); }
                if value < high { parts.push((value + 1, high)); }
            }
        }
        Self::collected(parts)
    }

    fn ranked(self, width: usize, signed: bool) -> Self {
        if !signed { return self; }
        let sign = 1 << (width - 1);
        let mut parts = Vec::new();
        for &(low, high) in &self.parts[..self.count] {
            if low < sign && high >= sign {
                parts.push((low ^ sign, (sign - 1) ^ sign));
                parts.push((0, high ^ sign));
            } else { parts.push((low ^ sign, high ^ sign)); }
        }
        Self::collected(parts)
    }

    pub(super) fn minimum(self) -> u64 { self.parts[0].0 }
    pub(super) fn maximum(self) -> u64 { self.parts[self.count.saturating_sub(1)].1 }
    fn singleton(self) -> Option<u64> {
        (self.count == 1 && self.parts[0].0 == self.parts[0].1).then_some(self.parts[0].0)
    }

    pub(super) fn values(self, limit: u32) -> Option<Vec<u64>> {
        let mut count = 0u64;
        for &(low, high) in &self.parts[..self.count] {
            count = count.checked_add(high.checked_sub(low)?.checked_add(1)?)?;
        }
        if count > u64::from(limit) { return None; }
        let mut values = Vec::new();
        values.try_reserve(usize::try_from(count).ok()?).ok()?;
        for &(low, high) in &self.parts[..self.count] { values.extend(low..=high); }
        Some(values)
    }
}

pub(super) fn domain(value: Value, width: usize) -> Option<Domain> {
    if !value.defined_scalar() { return None; }
    let mut low = 0;
    let mut high = 0;
    for bit in 0..width {
        if value.open & (1 << bit) != 0 || value.word.bits[bit] > 1 {
            high |= 1 << bit;
        } else if value.word.bits[bit] == 1 {
            low |= 1 << bit;
            high |= 1 << bit;
        }
    }
    let result = Domain::interval(low, high);
    let whole = width == 64 || value.open >> width == 0
        && value.word.bits[width..].iter().all(|&bit| bit == 0);
    Some(if whole { value.range.map_or(result, |range| result.intersect(range)) } else { result })
}

fn ordered(operation: Arithmetic) -> Option<(bool, bool)> {
    match operation {
        Arithmetic::Less => Some((false, false)),
        Arithmetic::LessEqual => Some((false, true)),
        Arithmetic::LessSigned => Some((true, false)),
        Arithmetic::LessEqualSigned => Some((true, true)),
        _ => None,
    }
}

pub(super) fn comparison(left: Value, right: Value, width: usize, operation: Arithmetic) -> Option<bool> {
    if !matches!(operation, Arithmetic::Equal | Arithmetic::Different)
        && ordered(operation).is_none() { return None; }
    if left.identity != 0 && left.identity == right.identity {
        return Some(matches!(operation, Arithmetic::Equal | Arithmetic::LessEqual | Arithmetic::LessEqualSigned));
    }
    let (a, b) = (domain(left, width)?, domain(right, width)?);
    if matches!(operation, Arithmetic::Equal | Arithmetic::Different) {
        if a.intersect(b).count == 0 { return Some(matches!(operation, Arithmetic::Different)); }
        if a.singleton().is_some() && a.singleton() == b.singleton() {
            return Some(matches!(operation, Arithmetic::Equal));
        }
        return None;
    }
    let (signed, inclusive) = ordered(operation)?;
    let (a, b) = (a.ranked(width, signed), b.ranked(width, signed));
    if inclusive {
        if a.maximum() <= b.minimum() { Some(true) }
        else if a.minimum() > b.maximum() { Some(false) } else { None }
    } else if a.maximum() < b.minimum() { Some(true) }
    else if a.minimum() >= b.maximum() { Some(false) } else { None }
}

#[derive(Copy, Clone)]
pub(super) struct Refinement { left: Value, right: Value, width: usize, operation: Arithmetic }

pub(super) fn relation(left: Value, right: Value, width: usize, operation: Arithmetic) -> Option<Refinement> {
    if !left.defined_scalar() || !right.defined_scalar() { return None; }
    Some(Refinement { left, right, width, operation })
}

fn apply(state: &mut State, value: Value, width: usize, range: Domain) {
    if range.count == 0 { state.path = 0; return; }
    if value.identity == 0 || width < 64
        && (value.open >> width != 0 || value.word.bits[width..].iter().any(|&bit| bit != 0))
    { return; }
    let change = |held: &mut Value| {
        if held.identity != value.identity { return; }
        let range = domain(*held, 64).unwrap().intersect(range);
        held.range = Some(range);
        if let Some(value) = range.singleton() {
            held.word = Word::literal(value);
            held.open = 0;
        }
    };
    for held in &mut state.registers { change(held); }
    for held in state.slots.values_mut() { change(held); }
    for byte in state.memory.values_mut() {
        if let Some(held) = byte.value.as_mut() { change(held); }
    }
    for call in &mut state.calls { for held in &mut call.registers { change(held); } }
}

pub(super) fn refine(state: &mut State, relation: Option<Refinement>, taken: bool) {
    let Some(Refinement { left, right, width, operation }) = relation else { return; };
    let (Some(a), Some(b)) = (domain(left, width), domain(right, width)) else { return; };
    let (mut ar, mut br) = (a, b);
    if matches!(operation, Arithmetic::Equal | Arithmetic::Different) {
        if taken == matches!(operation, Arithmetic::Equal) {
            ar = a.intersect(b); br = ar;
        } else {
            if let Some(value) = b.singleton() { ar = ar.without(value); }
            if let Some(value) = a.singleton() { br = br.without(value); }
        }
    } else if let Some((signed, inclusive)) = ordered(operation) {
        let (a, b) = (a.ranked(width, signed), b.ranked(width, signed));
        let maximum = u64::MAX >> (64 - width);
        let empty = Domain::interval(1, 0);
        if taken {
            ar = b.maximum().checked_sub(u64::from(!inclusive))
                .map_or(empty, |bound| a.intersect(Domain::interval(0, bound)));
            br = a.minimum().checked_add(u64::from(!inclusive))
                .map_or(empty, |bound| b.intersect(Domain::interval(bound, maximum)));
        } else {
            ar = b.minimum().checked_add(u64::from(inclusive))
                .map_or(empty, |bound| a.intersect(Domain::interval(bound, maximum)));
            br = a.maximum().checked_sub(u64::from(inclusive))
                .map_or(empty, |bound| b.intersect(Domain::interval(0, bound)));
        }
        ar = ar.ranked(width, signed); br = br.ranked(width, signed);
    }
    apply(state, left, width, ar);
    apply(state, right, width, br);
}

pub(super) fn identify(state: &mut State) -> Option<()> {
    for value in &mut state.registers {
        if value.open != 0 && value.identity == 0 {
            state.next_identity = state.next_identity.checked_add(1)?;
            value.identity = state.next_identity;
        }
    }
    Some(())
}

pub(super) fn select(state: &mut State, identity: u64, value: u64) {
    if let Some(held) = state.registers.iter().find(|held| held.identity == identity).copied() {
        apply(state, held, 64, Domain::interval(value, value));
    } else { state.path = 0; }
}

pub(super) fn split(left: Value, right: Value, operation: Arithmetic) -> Option<Flow> {
    if !matches!(operation, Arithmetic::Add | Arithmetic::Subtract) { return None; }
    let value = if left.address.is_some() { right } else if right.address.is_some()
        && matches!(operation, Arithmetic::Add) { left } else { return None; };
    if value.open == 0 || value.identity == 0 { return None; }
    Some(Flow::Split { identity: value.identity, values: domain(value, 64)? })
}

pub(super) fn arithmetic(mut result: Value, left: Value, right: Value, width: usize, operation: Arithmetic) -> Value {
    let (Some(a), Some(b)) = (domain(left, width), domain(right, width)) else { return result; };
    let mask = u64::MAX >> (64 - width);
    let interval = match operation {
        Arithmetic::Add => a.minimum().checked_add(b.minimum())
            .zip(a.maximum().checked_add(b.maximum())).filter(|&(_, high)| high <= mask),
        Arithmetic::Subtract => a.minimum().checked_sub(b.maximum())
            .zip(a.maximum().checked_sub(b.minimum())),
        Arithmetic::Multiply => a.minimum().checked_mul(b.minimum())
            .zip(a.maximum().checked_mul(b.maximum())).filter(|&(_, high)| high <= mask),
        Arithmetic::ShiftRight => b.singleton().map(|by| {
            let by = by & (width as u64 - 1); (a.minimum() >> by, a.maximum() >> by)
        }),
        Arithmetic::ShiftLeft => b.singleton().and_then(|by| {
            let by = by & (width as u64 - 1);
            (a.maximum() <= mask >> by).then_some((a.minimum() << by, a.maximum() << by))
        }),
        _ => None,
    };
    if let Some((low, high)) = interval { result.range = Some(Domain::interval(low, high)); }
    result
}
