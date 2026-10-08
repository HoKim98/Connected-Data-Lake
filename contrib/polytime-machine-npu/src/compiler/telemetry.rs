//! Device phase counters of profiled compiles. A body that times its phases
//! takes `{count, ticks}` pairs (16 bytes each) from the counter area of a
//! compile whose layout asks for `profile`; every body of one kind shares
//! its pairs, which accumulate over its calls. The compile log names each
//! kind's pairs, and the runtime reads them through the lead PE's window
//! into `telemetry/` rows.

use std::{collections::BTreeMap, sync::Mutex};

/// Counter area: the phase pairs past the matrix bodies' sixteen in IPC
/// queue 56, up to the end of the queues.
const AREA_START: u64 = 0x40_e100;
const AREA_END: u64 = 0x41_0000;

struct Area {
    next: u64,
    kinds: BTreeMap<String, u64>,
}

static AREA: Mutex<Option<Area>> = Mutex::new(None);

/// Opens the counter area for a profiled compile, or closes it.
pub fn enable(on: bool) {
    if let Ok(mut area) = AREA.lock() {
        *area = on.then(|| Area { next: AREA_START, kinds: BTreeMap::new() });
    }
}

/// Base of `phases` pairs for bodies of `kind`, when the compile is
/// profiled and the area holds them.
pub fn counters(kind: &str, phases: u64) -> Option<u64> {
    let mut guard = AREA.lock().ok()?;
    let area = guard.as_mut()?;
    if let Some(base) = area.kinds.get(kind) {
        return Some(*base);
    }
    let base = area.next;
    let end = base + 16 * phases;
    if end > AREA_END {
        return None;
    }
    area.next = end;
    area.kinds.insert(kind.to_owned(), base);
    eprintln!("telemetry counters {kind} {base:#x} pairs {phases}");
    Some(base)
}
