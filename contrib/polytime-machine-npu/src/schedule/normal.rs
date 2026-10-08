//! Loop quantities read as inductions, invariants and reductions, and the
//! expression graph rewritten over loop counters.
//!
//! Each pass classifies every carried quantity on the current expressions,
//! substitutes `init + step·counter` for an induction, the entering value
//! for an invariant, a [`Ex::Reduce`] or the value at the last iteration for
//! what a quantity leaves its loop with, and folds what the substitution
//! made constant. Passes repeat until nothing changes, so an inner loop's
//! bounds and initial values over outer counters settle as well.

use std::collections::BTreeMap;

use crate::lift::{
    eval,
    ir::{Bin, Un},
};

use crate::schedule::read::{Choice, Combiner, Ex, Form, Read, X};

/// The operands of one node.
pub fn operands(node: &Ex) -> Vec<X> {
    match node {
        Ex::Load(_, address) => vec![*address],
        Ex::Un(_, a) => vec![*a],
        Ex::Bin(_, a, b) => vec![*a, *b],
        Ex::Select {
            condition,
            taken,
            other,
            ..
        } => vec![*condition, *taken, *other],
        Ex::Madd {
            left,
            right,
            addend,
            ..
        } => vec![*left, *right, *addend],
        Ex::Wide(_, operands) => operands.to_vec(),
        Ex::Call { arguments, .. } => arguments.clone(),
        Ex::Reduce { init, value, .. } => vec![*init, *value],
        _ => Vec::new(),
    }
}

/// `node` with its operands replaced in order.
pub(crate) fn with_operands(node: &Ex, operands: &[X]) -> Ex {
    match node {
        Ex::Load(mem, _) => Ex::Load(*mem, operands[0]),
        Ex::Un(op, _) => Ex::Un(*op, operands[0]),
        Ex::Bin(op, ..) => Ex::Bin(*op, operands[0], operands[1]),
        Ex::Select {
            condition_bits,
            bits,
            ..
        } => Ex::Select {
            condition: operands[0],
            condition_bits: *condition_bits,
            taken: operands[1],
            other: operands[2],
            bits: *bits,
        },
        Ex::Madd { bits, .. } => Ex::Madd {
            bits: *bits,
            left: operands[0],
            right: operands[1],
            addend: operands[2],
        },
        Ex::Wide(op, _) => {
            Ex::Wide(*op, [operands[0], operands[1], operands[2], operands[3]])
        }
        Ex::Call { record, slot, .. } => Ex::Call {
            record: *record,
            arguments: operands.to_vec(),
            slot: *slot,
        },
        Ex::Reduce {
            looped, combiner, ..
        } => Ex::Reduce {
            looped: *looped,
            combiner: *combiner,
            init: operands[0],
            value: operands[1],
        },
        other => other.clone(),
    }
}

/// Interns `node` folding constants and identities.
pub fn make(read: &mut Read, node: Ex) -> X {
    let constant = |read: &Read, value: X| match read.node(value) {
        Ex::Const(c) => Some(*c),
        _ => None,
    };
    if let Ex::Un(Un::Zext32, a) = &node
        && matches!(
            read.node(*a),
            Ex::Un(Un::Zext32 | Un::Zext16 | Un::Zext8, _)
        )
    {
        return *a;
    }
    match &node {
        Ex::Un(op, a) => {
            if let Some(c) = constant(read, *a)
                && let Some(folded) = eval::unary(*op, c)
            {
                return read.intern(Ex::Const(folded));
            }
        }
        Ex::Bin(op, a, b) => {
            if let (Some(x), Some(y)) = (constant(read, *a), constant(read, *b))
                && let Some(folded) = eval::binary(*op, x, y)
            {
                return read.intern(Ex::Const(folded));
            }
            match op {
                Bin::Add32
                | Bin::Add64
                | Bin::Sub32
                | Bin::Sub64
                | Bin::Or32
                | Bin::Or64
                | Bin::Xor32
                | Bin::Xor64
                | Bin::Shl32
                | Bin::Shl64
                | Bin::ShrU32
                | Bin::ShrU64
                    if constant(read, *b) == Some(0) =>
                {
                    return *a;
                }
                Bin::Add32 | Bin::Add64 | Bin::Or32 | Bin::Or64
                    if constant(read, *a) == Some(0) =>
                {
                    return *b;
                }
                Bin::Mul32 | Bin::Mul64 if constant(read, *b) == Some(1) => {
                    return *a;
                }
                Bin::Mul32 | Bin::Mul64 if constant(read, *a) == Some(1) => {
                    return *b;
                }
                Bin::Mul32 | Bin::Mul64
                    if constant(read, *a) == Some(0)
                        || constant(read, *b) == Some(0) =>
                {
                    return read.intern(Ex::Const(0));
                }
                // `1 & b` of a boolean b is b; `0 & b` is 0.
                Bin::And32 | Bin::And64
                    if constant(read, *a) == Some(1) && boolean(read, *b) =>
                {
                    return *b;
                }
                Bin::And32 | Bin::And64
                    if constant(read, *b) == Some(1) && boolean(read, *a) =>
                {
                    return *a;
                }
                Bin::And32 | Bin::And64
                    if constant(read, *a) == Some(0)
                        || constant(read, *b) == Some(0) =>
                {
                    return read.intern(Ex::Const(0));
                }
                _ => {}
            }
        }
        Ex::Select {
            condition,
            taken,
            other,
            condition_bits,
            bits,
        } => {
            if taken == other {
                return *taken;
            }
            if let Some(c) = constant(read, *condition) {
                return if c != 0 { *taken } else { *other };
            }
            // `select(t == 0, a, b)` of a boolean t reads `select(t, b, a)`.
            if let Ex::Bin(Bin::Eq64 | Bin::Eq32, inner, zero) =
                *read.node(*condition)
                && constant(read, zero) == Some(0)
                && boolean(read, inner)
            {
                return make(
                    read,
                    Ex::Select {
                        condition: inner,
                        condition_bits: 64,
                        taken: *other,
                        other: *taken,
                        bits: *bits,
                    },
                );
            }
            // A choice nested under its own condition takes the arm that
            // condition already chose.
            let (mut taken, mut other) = (*taken, *other);
            if let Ex::Select {
                condition: inner,
                taken: chosen,
                ..
            } = *read.node(taken)
                && inner == *condition
            {
                taken = chosen;
            }
            if let Ex::Select {
                condition: inner,
                other: chosen,
                ..
            } = *read.node(other)
                && inner == *condition
            {
                other = chosen;
            }
            if taken == other {
                return taken;
            }
            let _ = condition_bits;
            return read.intern(Ex::Select {
                condition: *condition,
                condition_bits: *condition_bits,
                taken,
                other,
                bits: *bits,
            });
        }
        _ => {}
    }
    read.intern(node)
}

/// `value` with every key of `map` replaced; a replacement is itself
/// rewritten, so chains of substitutions settle in one call.
pub fn rewrite(
    read: &mut Read,
    value: X,
    map: &BTreeMap<X, X>,
    memo: &mut BTreeMap<X, X>,
) -> X {
    rewrite_in(read, value, map, memo, None, 0)
}

/// [`rewrite`] that leaves the inside of every reduction over loop
/// `frozen` as it is: its value reads that loop's counter per iteration.
pub(crate) fn rewrite_outside(
    read: &mut Read,
    value: X,
    map: &BTreeMap<X, X>,
    memo: &mut BTreeMap<X, X>,
    frozen: u32,
) -> X {
    rewrite_in(read, value, map, memo, Some(frozen), 0)
}

fn rewrite_in(
    read: &mut Read,
    value: X,
    map: &BTreeMap<X, X>,
    memo: &mut BTreeMap<X, X>,
    frozen: Option<u32>,
    depth: u32,
) -> X {
    if let Some(&done) = memo.get(&value) {
        return done;
    }
    if depth > 100_000 {
        return value;
    }
    let answer = match map.get(&value) {
        Some(&replaced) if replaced != value => {
            rewrite_in(read, replaced, map, memo, frozen, depth + 1)
        }
        Some(_) => value,
        None => {
            let node = read.node(value).clone();
            if let (Ex::Reduce { looped, .. }, Some(frozen)) = (&node, frozen)
                && *looped == frozen
            {
                memo.insert(value, value);
                return value;
            }
            let children = operands(&node);
            if children.is_empty() {
                value
            } else {
                let mapped: Vec<X> = children
                    .iter()
                    .map(|&child| {
                        rewrite_in(read, child, map, memo, frozen, depth + 1)
                    })
                    .collect();
                if mapped == children {
                    value
                } else {
                    make(read, with_operands(&node, &mapped))
                }
            }
        }
    };
    memo.insert(value, answer);
    answer
}

/// Whether `value` reads `target`.
pub fn mentions(read: &Read, value: X, target: &dyn Fn(&Ex) -> bool) -> bool {
    let mut stack = vec![value];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        let node = read.node(at);
        if target(node) {
            return true;
        }
        stack.extend(operands(node));
    }
    false
}

/// Whether `value` reads as 0 or 1 alone.
pub fn boolean(read: &Read, value: X) -> bool {
    use Bin::*;
    match read.node(value) {
        Ex::Const(constant) => *constant <= 1,
        Ex::Bin(op, a, b) => {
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
            ) || (matches!(op, And32 | And64 | Or32 | Or64 | Xor32 | Xor64)
                && boolean(read, *a)
                && boolean(read, *b))
        }
        _ => false,
    }
}

fn commutative(op: Bin) -> bool {
    use Bin::*;
    matches!(
        op,
        Add32
            | Add64
            | Mul32
            | Mul64
            | And32
            | And64
            | Or32
            | Or64
            | Xor32
            | Xor64
            | FAdd32
            | FAdd64
            | FMul32
            | FMul64
            | FMax32
            | FMax64
            | FMin32
            | FMin64
            | MinU32
            | MinU64
            | MaxU32
            | MaxU64
            | MinS32
            | MinS64
            | MaxS32
            | MaxS64
    )
}

fn compare(op: Bin) -> bool {
    use Bin::*;
    matches!(
        op,
        Ult32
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
            | FLt32
            | FLt64
            | FLe32
            | FLe64
    )
}

/// A choosing fold: `select(compare(value, acc) [or value is NaN], value,
/// acc)`.
fn choice(read: &Read, next: X, header: X) -> Option<(Choice, X)> {
    let Ex::Select {
        condition,
        taken,
        other,
        ..
    } = *read.node(next)
    else {
        return None;
    };
    if other != header
        || mentions(read, taken, &|node| node == read.node(header))
    {
        return None;
    }
    let value = taken;
    let (compared, nan) = match *read.node(condition) {
        Ex::Bin(Bin::Or32 | Bin::Or64, a, b) => {
            let is_nan = |x: X| matches!(*read.node(x), Ex::Bin(Bin::FNe32 | Bin::FNe64, l, r) if l == value && r == value);
            if is_nan(b) {
                (a, true)
            } else if is_nan(a) {
                (b, true)
            } else {
                return None;
            }
        }
        _ => (condition, false),
    };
    let compared = match *read.node(compared) {
        Ex::Bin(Bin::Ne64 | Bin::Ne32, inner, zero)
            if matches!(read.node(zero), Ex::Const(0)) =>
        {
            inner
        }
        _ => compared,
    };
    match *read.node(compared) {
        Ex::Bin(op, a, b) if compare(op) && a == value && b == header => {
            Some((
                Choice {
                    compare: op,
                    swapped: false,
                    nan,
                },
                value,
            ))
        }
        Ex::Bin(op, a, b) if compare(op) && a == header && b == value => {
            Some((
                Choice {
                    compare: op,
                    swapped: true,
                    nan,
                },
                value,
            ))
        }
        _ => None,
    }
}

/// Classifies every quantity on the current expressions.
fn classify(read: &mut Read) {
    for index in 0..read.loops.len() {
        let id = read.loops[index].id;
        for slot in 0..read.loops[index].quantities.len() {
            let header = read.intern(Ex::Carried(id, slot as u32));
            let next = read.loops[index].quantities[slot].next;
            // A quantity a pass already substituted keeps its form.
            if read.loops[index].quantities[slot].form != Form::Recurrence
                && !mentions(read, next, &|node| {
                    *node == Ex::Carried(id, slot as u32)
                })
            {
                continue;
            }
            let form = if next == header {
                Form::Invariant
            } else {
                match read.node(next).clone() {
                    Ex::Bin(op @ (Bin::Add32 | Bin::Add64), a, b)
                        if a == header
                            && let Ex::Const(step) = *read.node(b) =>
                    {
                        let step = if op == Bin::Add32 {
                            step as u32 as i32 as i64
                        } else {
                            step as u64 as i64
                        };
                        Form::Induction(step)
                    }
                    Ex::Bin(op, a, b)
                        if a == header
                            && !mentions(read, b, &|node| {
                                *node == Ex::Carried(id, slot as u32)
                            }) =>
                    {
                        Form::Reduction {
                            combiner: Combiner::Op(op),
                            value: b,
                        }
                    }
                    Ex::Bin(op, a, b)
                        if commutative(op)
                            && b == header
                            && !mentions(read, a, &|node| {
                                *node == Ex::Carried(id, slot as u32)
                            }) =>
                    {
                        Form::Reduction {
                            combiner: Combiner::Op(op),
                            value: a,
                        }
                    }
                    _ => match choice(read, next, header) {
                        Some((choice, value)) => Form::Reduction {
                            combiner: Combiner::Choose(choice),
                            value,
                        },
                        None => Form::Recurrence,
                    },
                }
            };
            read.loops[index].quantities[slot].form = form;
        }
    }
}

/// The substitutions one pass makes: carried quantities, leaving values.
fn substitutions(read: &mut Read) -> BTreeMap<X, X> {
    let mut map = BTreeMap::new();
    for index in 0..read.loops.len() {
        let id = read.loops[index].id;
        let trip = read.loops[index].trip;
        let counter = read.intern(Ex::Counter(id));
        for slot in 0..read.loops[index].quantities.len() {
            let quantity = read.loops[index].quantities[slot].clone();
            let header = read.intern(Ex::Carried(id, slot as u32));
            let left = read.intern(Ex::Left(id, slot as u32));
            let carried_is = |read: &Read, value: X| {
                mentions(
                    read,
                    value,
                    &|node| matches!(node, Ex::Carried(l, _) if *l == id),
                )
            };
            match &quantity.form {
                Form::Invariant => {
                    map.insert(header, quantity.init);
                    map.insert(left, quantity.init);
                }
                Form::Induction(step) => {
                    let wide = matches!(
                        read.node(quantity.next),
                        Ex::Bin(Bin::Add64, ..)
                    );
                    let (mul, add) = if wide {
                        (Bin::Mul64, Bin::Add64)
                    } else {
                        (Bin::Mul32, Bin::Add32)
                    };
                    let step_value = read.intern(Ex::Const(
                        *step as u64 as u128
                            & if wide {
                                u128::from(u64::MAX)
                            } else {
                                u128::from(u32::MAX)
                            },
                    ));
                    let scaled = make(read, Ex::Bin(mul, counter, step_value));
                    let value = make(read, Ex::Bin(add, quantity.init, scaled));
                    map.insert(header, value);
                    if let Some(trip) = trip {
                        // Left: the leaving expression at the last iteration.
                        if !carried_is(read, quantity.left)
                            || quantity.left == quantity.next
                        {
                            let one = read.intern(Ex::Const(1));
                            let last =
                                make(read, Ex::Bin(Bin::Sub64, trip, one));
                            let mut at_last = BTreeMap::new();
                            at_last.insert(counter, last);
                            at_last.insert(header, value);
                            let mut memo = BTreeMap::new();
                            let closed = rewrite(
                                read,
                                quantity.left,
                                &at_last,
                                &mut memo,
                            );
                            map.insert(left, closed);
                        }
                    }
                }
                Form::Reduction { combiner, value } => {
                    if quantity.left == quantity.next
                        && !carried_is(read, *value)
                        && !carried_is(read, quantity.init)
                    {
                        let reduce = make(
                            read,
                            Ex::Reduce {
                                looped: id,
                                combiner: *combiner,
                                init: quantity.init,
                                value: *value,
                            },
                        );
                        map.insert(left, reduce);
                    }
                }
                Form::Recurrence => {}
            }
        }
        // Leaving values close over the last iteration: the counter at its
        // last value, a reduction's next value as the whole reduction.
        if let Some(trip) = trip {
            let one = read.intern(Ex::Const(1));
            let last = make(read, Ex::Bin(Bin::Sub64, trip, one));
            let mut at_last = BTreeMap::new();
            at_last.insert(counter, last);
            for slot in 0..read.loops[index].quantities.len() {
                let quantity = read.loops[index].quantities[slot].clone();
                if let Form::Reduction { combiner, value } = quantity.form
                    && !mentions(
                        read,
                        value,
                        &|node| matches!(node, Ex::Carried(l, _) if *l == id),
                    )
                    && !mentions(
                        read,
                        quantity.init,
                        &|node| matches!(node, Ex::Carried(l, _) if *l == id),
                    )
                {
                    let reduce = make(
                        read,
                        Ex::Reduce {
                            looped: id,
                            combiner,
                            init: quantity.init,
                            value,
                        },
                    );
                    at_last.insert(quantity.next, reduce);
                }
            }
            for slot in 0..read.loops[index].quantities.len() {
                let left = read.intern(Ex::Left(id, slot as u32));
                if map.contains_key(&left) {
                    continue;
                }
                let leaving = read.loops[index].quantities[slot].left;
                if leaving == left {
                    continue;
                }
                // Reductions first, then the counter at its last value
                // outside them.
                let mut reductions = at_last.clone();
                reductions.remove(&counter);
                let mut memo = BTreeMap::new();
                let reduced = rewrite(read, leaving, &reductions, &mut memo);
                let mut last_only = BTreeMap::new();
                last_only.insert(counter, at_last[&counter]);
                let mut memo = BTreeMap::new();
                let closed =
                    rewrite_outside(read, reduced, &last_only, &mut memo, id);
                if mentions(
                    read,
                    closed,
                    &|node| matches!(node, Ex::Carried(l, _) if *l == id),
                ) {
                    continue;
                }
                map.insert(left, closed);
            }
        }
    }
    map
}

/// Rewrites every expression the reading holds.
fn apply(read: &mut Read, map: &BTreeMap<X, X>) -> bool {
    let mut memo = BTreeMap::new();
    let mut changed = false;
    let mut go = |read: &mut Read, value: X| -> X {
        let answer = rewrite(read, value, map, &mut memo);
        if answer != value {
            changed = true;
        }
        answer
    };
    for index in 0..read.loops.len() {
        if let Some(trip) = read.loops[index].trip {
            let trip = go(read, trip);
            read.loops[index].trip = Some(trip);
        }
        let guards = read.loops[index].guards.clone();
        let mut kept = Vec::new();
        for guard in guards {
            let guard = go(read, guard);
            if !matches!(read.node(guard), Ex::Const(_)) {
                kept.push(guard);
            }
        }
        read.loops[index].guards = kept;
        for slot in 0..read.loops[index].quantities.len() {
            let quantity = read.loops[index].quantities[slot].clone();
            let (init, next, left) = (
                go(read, quantity.init),
                go(read, quantity.next),
                go(read, quantity.left),
            );
            let form = match quantity.form {
                Form::Reduction { combiner, value } => Form::Reduction {
                    combiner,
                    value: go(read, value),
                },
                other => other,
            };
            read.loops[index].quantities[slot] =
                crate::schedule::read::Quantity {
                    init,
                    next,
                    left,
                    form,
                };
        }
    }
    for index in 0..read.actions.len() {
        let mut action = read.actions[index].clone();
        action.when = go(read, action.when);
        action.action = match action.action {
            crate::schedule::read::Action::Store {
                mem,
                address,
                value,
            } => crate::schedule::read::Action::Store {
                mem,
                address: go(read, address),
                value: go(read, value),
            },
            crate::schedule::read::Action::Copy {
                destination,
                source,
                bytes,
                overlapping,
            } => crate::schedule::read::Action::Copy {
                destination: go(read, destination),
                source: go(read, source),
                bytes: go(read, bytes),
                overlapping,
            },
            crate::schedule::read::Action::Fill {
                destination,
                byte,
                bytes,
            } => crate::schedule::read::Action::Fill {
                destination: go(read, destination),
                byte: go(read, byte),
                bytes: go(read, bytes),
            },
            crate::schedule::read::Action::Call {
                record,
                arguments,
                effect,
            } => crate::schedule::read::Action::Call {
                record,
                arguments: arguments
                    .into_iter()
                    .map(|argument| go(read, argument))
                    .collect(),
                effect,
            },
            crate::schedule::read::Action::Free { block } => {
                crate::schedule::read::Action::Free {
                    block: go(read, block),
                }
            }
            crate::schedule::read::Action::Residue => {
                crate::schedule::read::Action::Residue
            }
        };
        read.actions[index] = action;
    }
    for index in 0..read.returns.len() {
        let value = read.returns[index];
        read.returns[index] = go(read, value);
    }
    changed
}

/// `value` holding `truth`, with what that settles: the operand of a
/// negation, the conjuncts of a true `and`, the disjuncts of a false `or`.
fn implied(read: &Read, value: X, truth: bool, found: &mut BTreeMap<X, bool>) {
    if found.insert(value, truth).is_some() {
        return;
    }
    let zero = |read: &Read, value: X| matches!(read.node(value), Ex::Const(0));
    match *read.node(value) {
        Ex::Bin(Bin::Eq64 | Bin::Eq32, inner, other)
            if zero(read, other) && boolean(read, inner) =>
        {
            implied(read, inner, !truth, found)
        }
        Ex::Bin(Bin::Ne64 | Bin::Ne32, inner, other)
            if zero(read, other) && boolean(read, inner) =>
        {
            implied(read, inner, truth, found)
        }
        Ex::Bin(Bin::And64 | Bin::And32, a, b)
            if truth && boolean(read, a) && boolean(read, b) =>
        {
            implied(read, a, true, found);
            implied(read, b, true, found);
        }
        Ex::Bin(Bin::Or64 | Bin::Or32, a, b)
            if !truth && boolean(read, a) && boolean(read, b) =>
        {
            implied(read, a, false, found);
            implied(read, b, false, found);
        }
        _ => {}
    }
}

/// Every loop guard and what it settles, as constants: the guards hold on
/// every answering run.
fn guard_facts(read: &mut Read) -> BTreeMap<X, X> {
    let mut found = BTreeMap::new();
    for index in 0..read.loops.len() {
        for guard in read.loops[index].guards.clone() {
            implied(read, guard, true, &mut found);
        }
    }
    found
        .into_iter()
        .map(|(value, truth)| {
            (value, read.intern(Ex::Const(u128::from(truth))))
        })
        .collect()
}

/// Rewrites the reading over loop counters until it settles.
pub fn normalize(read: &mut Read) {
    for _ in 0..16 {
        classify(read);
        let mut map = substitutions(read);
        for (value, truth) in guard_facts(read) {
            map.entry(value).or_insert(truth);
        }
        if map.is_empty() || !apply(read, &map) {
            break;
        }
    }
    classify(read);
}
