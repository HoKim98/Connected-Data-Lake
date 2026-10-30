// SPDX-License-Identifier: GPL-2.0-or-later

use super::{BTreeMap, BTreeSet, Frame, State, Value};
use ::wasm_direct_core::primitive::SplitPrimitive;

#[derive(Default)]
pub(super) struct Joins {
    states: BTreeMap<State, BTreeSet<State>>,
    count: usize,
    ranges: bool,
}

impl Joins {
    pub fn new(ranges: bool) -> Self {
        Self {
            ranges,
            ..Self::default()
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn contains(&self, state: &State) -> bool {
        self.states.get(&shape(state)).is_some_and(|states| {
            states.contains(state)
                || self.ranges && states.iter().any(|old| covers(old, state))
        })
    }

    pub fn insert(&mut self, state: State) {
        let states = self.states.entry(shape(&state)).or_default();
        if states.contains(&state)
            || self.ranges && states.iter().any(|old| covers(old, &state))
        {
            return;
        }
        let previous = states.len();
        if self.ranges {
            states.retain(|old| !covers(&state, old));
        }
        self.count -= previous - states.len();
        self.count += usize::from(states.insert(state));
    }

    pub fn pop_first(&mut self) {
        if let Some(mut entry) = self.states.first_entry() {
            if entry.get_mut().pop_first().is_some() {
                self.count -= 1;
            }
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }
}

fn shape(state: &State) -> State {
    let mut shape = state.clone();
    super::visit_values(&mut shape, |value| {
        if value.number().is_some() {
            *value = Value::Scalar(None);
        } else if let Some((map, fixed, _)) = value.map_address() {
            *value = Value::MapRange {
                map,
                fixed,
                offset: super::Number::unknown(),
                identity: value.map_identity().unwrap(),
            };
        }
    });
    for frame in &mut shape.frames {
        for byte in &mut frame.stack {
            if *byte <= 256 {
                *byte = 256;
            }
        }
        frame.zero_bytes.fill(false);
        frame
            .scalar_slots
            .retain(|_, (_, value)| value.number().is_none());
    }
    shape
}

type Relations<'a> = BTreeMap<usize, (i32, bool, &'a Value)>;

fn scalar<'a>(
    wide: &Value,
    narrow: &'a Value,
    relations: &mut Relations<'a>,
) -> bool {
    if let (Some((map, fixed, old)), Some((other, at, current))) =
        (wide.map_address(), narrow.map_address())
    {
        return map == other
            && fixed == at
            && wide.map_identity() == narrow.map_identity()
            && old.contains(current);
    }
    let (Some(old), Some(current)) = (wide.number(), narrow.number()) else {
        return wide == narrow;
    };
    if !old.contains(current) {
        return false;
    }
    let Value::Bounded {
        identity, offset, ..
    } = *wide
    else {
        return true;
    };
    if identity == usize::MAX {
        return true;
    }
    let (delta, full) = offset.unwrap_or((0, true));
    let Some(&(base, base_full, before)) = relations.get(&identity) else {
        relations.insert(identity, (delta, full, narrow));
        return true;
    };
    if full != base_full {
        // Preserve the existing representation for mixed-width relations.
        // Uniform-width groups also admit renamed identities and constants.
        let original = |value: &Value, delta, full| {
            matches!(value, Value::Bounded {
                identity: id, offset, ..
            } if *id == identity && offset.unwrap_or((0, true)) == (delta, full))
        };
        return original(before, base, base_full)
            && original(narrow, delta, full);
    }
    let expected = i64::from(delta) - i64::from(base);
    let difference = |left: u64, right: u64| {
        if full {
            left.wrapping_sub(right) == expected.cast_unsigned()
        } else {
            left.low_half().wrapping_sub(right.low_half())
                == expected.cast_unsigned().low_half()
        }
    };
    if let (Some(left), Some(right)) = (
        current.exact(),
        before.number().and_then(super::Number::exact),
    ) {
        return difference(left, right);
    }
    match (narrow, before) {
        (
            Value::Bounded {
                identity: left,
                offset: lo,
                ..
            },
            Value::Bounded {
                identity: right,
                offset: ro,
                ..
            },
        ) if *left != usize::MAX && left == right => {
            let (lo, lw) = lo.unwrap_or((0, true));
            let (ro, rw) = ro.unwrap_or((0, true));
            lw == rw
                && (!full || lw)
                && difference(
                    i64::from(lo).cast_unsigned(),
                    i64::from(ro).cast_unsigned(),
                )
        }
        _ => false,
    }
}

fn frame<'a>(
    wide: &Frame,
    narrow: &'a Frame,
    relations: &mut Relations<'a>,
) -> bool {
    if wide.function != narrow.function
        || wide.return_pc != narrow.return_pc
        || wide.allocated_stack != narrow.allocated_stack
        || wide.callback_depth != narrow.callback_depth
        || wide.iterators != narrow.iterators
        || wide.dynptrs != narrow.dynptrs
        || wide.asynchronous != narrow.asynchronous
        || wide.callback_entry != narrow.callback_entry
        || wide.tree_callback != narrow.tree_callback
        || wide.spills.len() != narrow.spills.len()
        || wide
            .saved
            .iter()
            .zip(&narrow.saved)
            .any(|(a, b)| !scalar(a, b, relations))
    {
        return false;
    }
    match (&wide.callback, &narrow.callback) {
        (Some(old), Some(values)) => {
            if old
                .iter()
                .zip(values)
                .any(|(a, b)| !scalar(a, b, relations))
            {
                return false;
            }
        }
        (None, None) => {}
        _ => return false,
    }
    for ((at, old), (offset, value)) in wide.spills.iter().zip(&narrow.spills) {
        if at != offset || !scalar(old, value, relations) {
            return false;
        }
    }
    for (at, (width, old)) in &wide.scalar_slots {
        if narrow.scalar_slots.get(at).is_none_or(|(size, value)| {
            size != width || !scalar(old, value, relations)
        }) {
            return false;
        }
    }
    for (at, (width, value)) in &narrow.scalar_slots {
        if !wide.scalar_slots.contains_key(at)
            && (value.number().is_none()
                || at.checked_add(*width).is_none_or(|end| {
                    wide.stack.get(*at..end).is_none_or(|bytes| {
                        bytes.iter().any(|&byte| byte > 256)
                    })
                }))
        {
            return false;
        }
    }
    wide.stack
        .iter()
        .zip(&narrow.stack)
        .all(|(old, byte)| old == byte || *old == 256 && *byte <= 256)
        && wide
            .zero_bytes
            .iter()
            .zip(&narrow.zero_bytes)
            .all(|(old, zero)| !old || *zero)
}

fn covers(wide: &State, narrow: &State) -> bool {
    if wide.pc != narrow.pc
        || wide.frames.len() != narrow.frames.len()
        || wide.references != narrow.references
        || wide.context_references != narrow.context_references
        || wide.object_layouts != narrow.object_layouts
        || wide.map_origins != narrow.map_origins
        || wide.modified_context != narrow.modified_context
        || wide.may_goto_depth != narrow.may_goto_depth
        || wide.locks != narrow.locks
        || wide.irq != narrow.irq
        || wide.inherited_irq != narrow.inherited_irq
        || wide.rcu_depth != narrow.rcu_depth
        || wide.inherited_rcu != narrow.inherited_rcu
        || wide.preempt_depth != narrow.preempt_depth
        || wide.inherited_preempt != narrow.inherited_preempt
        || wide.buffer_access != narrow.buffer_access
        || wide.syscall_access != narrow.syscall_access
    {
        return false;
    }
    let mut relations = Relations::new();
    wide.regs
        .iter()
        .zip(&narrow.regs)
        .all(|(a, b)| scalar(a, b, &mut relations))
        && wide
            .frames
            .iter()
            .zip(&narrow.frames)
            .all(|(a, b)| frame(a, b, &mut relations))
}
