//! Warm-up profile of the bound candidates: calls and inclusive CPU-lane time
//! per candidate.
//!
//! Every bound call site hands the guest stack pointer of the call. A call
//! entered below the stack pointer of an open call, from a site inside that
//! call's closure, runs inside it; every other call follows that call's
//! return, and so does a host call, since a port-class closure holds zero
//! host calls. The time from a call's arrival to its return is its inclusive
//! time; the calls outside every other open call are the outermost ones, and
//! their time is the work the candidates cover.
//!
//! The ranking orders candidates by inclusive time. A candidate is selected
//! for tracing when its inclusive time reaches [`share`] of the outermost
//! time; a selected call inside an open call whose trace bound a plan is
//! covered by that plan and stays untraced. The profile of one image lives in
//! `artifacts/stages/<poly key>/profile.json` ([`super::cache`]), so a later
//! process ranks and selects at open.

use alloc::{
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};

use serde_json::{Value, json};

use super::Execution;

/// Selected candidates take at least one part in this many of the
/// outermost candidate time; `POLYTIME_PROFILE_SHARE` sets another count.
pub(super) fn share() -> u64 {
    static SHARE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SHARE.get_or_init(|| {
        std::env::var("POLYTIME_PROFILE_SHARE")
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|&share| share > 0)
            .unwrap_or(100)
    })
}

/// Counters of the bound candidates of one execution, by candidate ordinal.
pub(super) struct Profile {
    pub records: Vec<u32>,
    pub calls: Vec<AtomicU64>,
    pub nanos: Vec<AtomicU64>,
    pub selected: Vec<AtomicBool>,
    /// Time of the outermost candidate calls.
    pub outer: AtomicU64,
}

impl Profile {
    pub fn new(records: Vec<u32>) -> Self {
        let count = records.len();
        Self {
            records,
            calls: (0..count).map(|_| AtomicU64::new(0)).collect(),
            nanos: (0..count).map(|_| AtomicU64::new(0)).collect(),
            selected: (0..count).map(|_| AtomicBool::new(false)).collect(),
            outer: AtomicU64::new(0),
        }
    }

    pub fn selected(&self, ordinal: usize) -> bool {
        self.selected
            .get(ordinal)
            .is_some_and(|selected| selected.load(Ordering::Acquire))
    }

    /// Ordinals whose inclusive time reaches [`share`] of the outermost
    /// time, the widest first.
    pub fn ranking(&self) -> Vec<usize> {
        let outer = self.outer.load(Ordering::Acquire);
        let mut ranked = (0..self.records.len())
            .map(|ordinal| {
                (ordinal, self.nanos[ordinal].load(Ordering::Acquire))
            })
            .filter(|&(_, nanos)| {
                nanos > 0 && nanos.saturating_mul(share()) >= outer
            })
            .collect::<Vec<_>>();
        ranked.sort_by_key(|&(ordinal, nanos)| {
            (core::cmp::Reverse(nanos), ordinal)
        });
        ranked.into_iter().map(|(ordinal, _)| ordinal).collect()
    }

    /// The profile as stored: records with their calls and inclusive time.
    pub fn json(&self, names: &dyn Fn(u32) -> String) -> Value {
        let rows = (0..self.records.len())
            .filter(|&ordinal| self.calls[ordinal].load(Ordering::Acquire) > 0)
            .map(|ordinal| {
                json!({
                    "record": self.records[ordinal],
                    "entry": names(self.records[ordinal]),
                    "calls": self.calls[ordinal].load(Ordering::Acquire),
                    "inclusive_ns": self.nanos[ordinal].load(Ordering::Acquire),
                    "selected": self.selected(ordinal),
                })
            })
            .collect::<Vec<_>>();
        json!({
            "outer_ns": self.outer.load(Ordering::Acquire),
            "share": share(),
            "records": rows,
        })
    }
}

/// Inclusive time per record and the outermost time of a stored profile.
pub(super) fn stored(value: &Value) -> (BTreeMap<u32, u64>, u64) {
    let rows = value
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some((
                u32::try_from(row.get("record")?.as_u64()?).ok()?,
                row.get("inclusive_ns")?.as_u64()?,
            ))
        })
        .collect();
    (
        rows,
        value.get("outer_ns").and_then(Value::as_u64).unwrap_or(0),
    )
}

/// One bound call still running.
struct Open {
    execution: Weak<Execution>,
    ordinal: usize,
    stack: u64,
    started: Instant,
    /// A plan of this call's bucket covers every call it makes.
    covering: bool,
}

std::thread_local! {
    static OPEN: RefCell<Vec<Open>> = const { RefCell::new(Vec::new()) };
}

/// The call `open` returned at `now`: its time joins its candidate, and its
/// execution completes the capture the call left pending.
fn returned(open: Open, outermost: bool, now: Instant) {
    let Some(execution) = open.execution.upgrade() else {
        return;
    };
    let nanos = now.saturating_duration_since(open.started).as_nanos() as u64;
    if let Some(total) = execution.profile.nanos.get(open.ordinal) {
        total.fetch_add(nanos, Ordering::Relaxed);
    }
    if outermost {
        execution.profile.outer.fetch_add(nanos, Ordering::Relaxed);
    }
    execution.complete_pending(open.ordinal, open.stack);
}

/// A bound call of candidate `ordinal` arrives at guest stack pointer
/// `stack` from a site in record `caller`: every open call outside of which
/// it runs has returned. Answers whether an open call of the same execution
/// covers this one.
pub(super) fn arrive(
    execution: &Arc<Execution>,
    ordinal: usize,
    stack: u64,
    caller: u32,
) -> Option<usize> {
    let now = Instant::now();
    if let Some(calls) = execution.profile.calls.get(ordinal) {
        calls.fetch_add(1, Ordering::Relaxed);
    }
    let (left, covered) = OPEN.with(|open| {
        let Ok(mut open) = open.try_borrow_mut() else {
            return (Vec::new(), None);
        };
        let mut left = Vec::new();
        let inside = |held: &Open| {
            held.stack > stack
                && held.execution.upgrade().is_some_and(|owner| {
                    owner.closures.get(held.ordinal).is_some_and(|closure| {
                        closure.binary_search(&caller).is_ok()
                    })
                })
        };
        while open.last().is_some_and(|held| !inside(held)) {
            if let Some(held) = open.pop() {
                left.push(held);
            }
        }
        let own = Arc::downgrade(execution);
        let covered = open
            .iter()
            .find(|held| held.covering && held.execution.ptr_eq(&own))
            .map(|held| held.ordinal);
        let outermost = left.len();
        let base = open
            .iter()
            .filter(|held| held.execution.ptr_eq(&own))
            .count();
        open.push(Open {
            execution: own,
            ordinal,
            stack,
            started: now,
            covering: false,
        });
        (
            left.into_iter()
                .enumerate()
                .map(|(index, held)| {
                    (held, base == 0 && index + 1 == outermost)
                })
                .collect::<Vec<_>>(),
            covered,
        )
    });
    for (held, outermost) in left {
        returned(held, outermost, now);
    }
    covered
}

/// The latest arrived call binds a plan: it covers the calls it makes.
pub(super) fn cover() {
    OPEN.with(|open| {
        if let Ok(mut open) = open.try_borrow_mut()
            && let Some(last) = open.last_mut()
        {
            last.covering = true;
        }
    });
}

/// Every open call of this thread has returned: a host call or a work
/// answer follows them.
pub(super) fn leave_all() {
    let now = Instant::now();
    let left = OPEN.with(|open| {
        open.try_borrow_mut()
            .map(|mut open| core::mem::take(&mut *open))
            .unwrap_or_default()
    });
    let count = left.len();
    for (index, held) in left.into_iter().enumerate().rev() {
        returned(held, index == 0 && count > 0, now);
    }
}

/// Whether this thread holds an open bound call.
pub(super) fn holds_open() -> bool {
    OPEN.with(|open| open.try_borrow().is_ok_and(|open| !open.is_empty()))
}
