//! Guest copies of stored objects re-backed by the objects' own pages.
//!
//! A guest that reads an object often copies its bytes into a buffer of its
//! own (a typed vector, a weight table). Once every work on a guest memory has
//! answered, [`settle`] finds every whole host page of that memory that holds
//! the same bytes as a page of an object the guest read, and maps the object
//! page over it as a private file mapping, locked on its present pages. The
//! guest reads the same bytes, a write still copies its page, and the
//! anonymous copy goes back to the host: every instance of a module, and
//! every module that holds the same object, reads one page-cache copy. While
//! a load grows the anonymous memory a step ([`super::origin`]), a [`pass`]
//! inside the host call of the next object read does the same.
//!
//! Candidates come from the object reads [`super::origin`] kept: each read
//! range of an object indexes the first bytes of one of its pages, and one
//! pass over the present anonymous pages of the guest memory (the
//! `PAGEMAP_SCAN` runs of `/proc/self/pagemap`) looks each page's first
//! bytes up there. A hit compares whole pages forward and backward over the
//! read range and maps the run that matches.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};
use std::{
    os::fd::AsRawFd,
    sync::{Condvar, Mutex},
    time::Instant,
};

use wasm_direct_core::primitive::{Primitive, U64Primitive, UnsignedPrimitive};

use super::origin;
use crate::consts::offload::reback::{
    KEY_SEARCH, MLOCK_ONFAULT, PAGE_IS_FILE, PAGE_IS_PRESENT, PAGEMAP_SCAN,
    PREFIX,
};

fn page() -> u64 {
    // SAFETY: `sysconf` reads a process constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
        .unwrap_or(4096)
}

/// One object mapped shared and read-only for the comparisons.
struct Object {
    file: std::fs::File,
    bytes: *const u8,
    size: u64,
}

impl Object {
    fn open(path: &str) -> Option<Self> {
        let file = std::fs::File::open(path).ok()?;
        let size = file.metadata().ok()?.len();
        if size == 0 {
            return None;
        }
        // SAFETY: a read-only shared view of an immutable file.
        let bytes = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                size.to_usize_or_max(),
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        (bytes != libc::MAP_FAILED).then(|| Self {
            file,
            bytes: bytes.cast(),
            size,
        })
    }

    fn page(&self, offset: u64, page: u64) -> &[u8] {
        // SAFETY: callers keep `offset + page` inside the object.
        unsafe {
            core::slice::from_raw_parts(
                self.bytes.add(offset.to_usize_or_max()),
                page.to_usize_or_max(),
            )
        }
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: the view this value mapped.
        unsafe {
            libc::munmap(
                self.bytes.cast_mut().cast(),
                self.size.to_usize_or_max(),
            )
        };
    }
}

/// One indexed read range: object, keyed page, and the whole pages
/// `[first, end)` the range covers.
struct Range {
    object: usize,
    keyed: u64,
    first: u64,
    end: u64,
}

/// Merges the read spans of each object into ascending disjoint ranges.
fn ranges(spans: Vec<origin::Span>) -> BTreeMap<String, Vec<(u64, u64)>> {
    let mut by_key: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    for span in spans {
        by_key
            .entry(span.key)
            .or_default()
            .push((span.offset, span.offset + span.length));
    }
    for ranges in by_key.values_mut() {
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for &(start, end) in ranges.iter() {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        *ranges = merged;
    }
    by_key
}

/// Guest memories a settle runs on, by base.
static SETTLING: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());
static SETTLED: Condvar = Condvar::new();

/// Settles the guest memory `[base, base + len)` on a thread of its own, so
/// the answer of the work that read the objects leaves at once; the next
/// work on that memory waits for it ([`wait_settled`]).
pub(crate) fn settle_later(base: *mut u8, len: usize, module: &str) {
    let (base, module) = (base.expose_provenance(), String::from(module));
    if let Ok(mut settling) = SETTLING.lock() {
        settling.insert(base);
    }
    let spawned = std::thread::Builder::new()
        .name(String::from("polytime-settle"))
        .spawn(move || {
            settle(core::ptr::with_exposed_provenance_mut(base), len, &module);
            if let Ok(mut settling) = SETTLING.lock() {
                settling.remove(&base);
            }
            SETTLED.notify_all();
        });
    if spawned.is_err() {
        if let Ok(mut settling) = SETTLING.lock() {
            settling.remove(&base);
        }
        SETTLED.notify_all();
    }
}

/// Waits until the guest memory at `base` rests: a work starts on it once
/// its settle has mapped every page.
pub(crate) fn wait_settled(base: usize) {
    let Ok(mut settling) = SETTLING.lock() else {
        return;
    };
    while settling.contains(&base) {
        let Ok(next) = SETTLED.wait(settling) else {
            return;
        };
        settling = next;
    }
}

/// Re-backs the copies of the objects the guest memory `[base, base + len)`
/// read, then publishes the read tally of `module`. Runs while the memory
/// rests between works.
pub(crate) fn settle(base: *mut u8, len: usize, module: &str) {
    let Some(loading) = origin::take_loading(base.addr()) else {
        return;
    };
    let usage = ranges(loading.spans.clone());
    pass(base, len, loading.spans, &[]);
    if loading.huge_off {
        origin::advise_huge_pages(base, len, true);
    }
    origin::report(module);
    usage_rows(module, &usage);
}

/// Publishes the object ranges `module` read as one `usage/reads` row file:
/// one row per object range, with its offset and length, in read order of
/// the object's bytes.
fn usage_rows(module: &str, usage: &BTreeMap<String, Vec<(u64, u64)>>) {
    let Some(store) = wasm_direct_fs::store::attached() else {
        return;
    };
    let rows: Vec<(&str, u64, u64)> = usage
        .iter()
        .flat_map(|(key, ranges)| {
            ranges
                .iter()
                .map(move |&(start, end)| (key.as_str(), start, end - start))
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let integer = |values: Vec<u64>| {
        wasm_direct_fs::Values::Integer(
            values
                .into_iter()
                .map(UnsignedPrimitive::to_signed)
                .collect(),
        )
    };
    let columns = vec![
        (
            String::from("module"),
            wasm_direct_fs::Values::Text(vec![
                String::from(module);
                rows.len()
            ]),
        ),
        (
            String::from("object"),
            wasm_direct_fs::Values::Text(
                rows.iter().map(|row| String::from(row.0)).collect(),
            ),
        ),
        (
            String::from("offset"),
            integer(rows.iter().map(|row| row.1).collect()),
        ),
        (
            String::from("length"),
            integer(rows.iter().map(|row| row.2).collect()),
        ),
    ];
    if let Err(error) = store.publish_rows("usage/reads", columns) {
        ::wasm_direct_core::tracing::warn!("Polytime usage rows: {error}");
    }
}

/// One re-backing pass over the guest memory `[base, base + len)` for the
/// object reads `spans`; `pending` lists guest ranges a host operation still
/// writes, which keep their own pages.
pub(crate) fn pass(
    base: *mut u8,
    len: usize,
    spans: Vec<origin::Span>,
    pending: &[(u64, u64)],
) {
    if spans.is_empty() || super::devices_active() {
        return;
    }
    let began = Instant::now();
    let rebacked = rebacked(
        base.expose_provenance().to_u64(),
        len.to_u64(),
        spans,
        pending,
    );
    origin::tally(|tally| {
        tally.rebacked += rebacked;
        tally.settle_micros +=
            u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
    });
    ::wasm_direct_core::tracing::info!(
        "Polytime re-backs {rebacked} guest bytes with object pages in {:.2} s",
        began.elapsed().as_secs_f64()
    );
}

fn rebacked(
    base: u64,
    len: u64,
    spans: Vec<origin::Span>,
    pending: &[(u64, u64)],
) -> u64 {
    let Some(store) = wasm_direct_fs::store::attached() else {
        return 0;
    };
    let page = page();
    let mut objects = Vec::new();
    let mut index: BTreeMap<[u8; PREFIX], Vec<Range>> = BTreeMap::new();
    for (key, ranges) in ranges(spans) {
        let Some(object) =
            store.object_path(&key).and_then(|path| Object::open(&path))
        else {
            continue;
        };
        for (start, end) in ranges {
            let first = start.next_multiple_of(page);
            let end = (end.min(object.size)) & !(page - 1);
            let keyed = (0..KEY_SEARCH)
                .map(|step| first + step * page)
                .take_while(|&at| at + page <= end)
                .find(|&at| {
                    object.page(at, page)[..PREFIX]
                        .iter()
                        .any(|&byte| byte != 0)
                });
            let Some(keyed) = keyed else { continue };
            let prefix: [u8; PREFIX] = object.page(keyed, page)[..PREFIX]
                .try_into()
                .unwrap_or([0; PREFIX]);
            index.entry(prefix).or_default().push(Range {
                object: objects.len(),
                keyed,
                first,
                end,
            });
        }
        objects.push(object);
    }
    if index.is_empty() {
        return 0;
    }
    let Some(anonymous) = anonymous_ranges(base, base + len) else {
        return 0;
    };
    let mut pending: Vec<(u64, u64)> = pending
        .iter()
        .map(|&(start, end)| {
            (
                (base + start) & !(page - 1),
                (base + end).next_multiple_of(page),
            )
        })
        .collect();
    pending.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::with_capacity(pending.len());
    for (start, end) in pending {
        match joined.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => joined.push((start, end)),
        }
    }
    let within = |ranges: &[(u64, u64)], at: u64| {
        let index = ranges.partition_point(|&(start, _)| start <= at);
        index > 0 && at < ranges[index - 1].1
    };
    let resident = |at: u64| within(&anonymous, at) && !within(&joined, at);
    let guest = |at: u64| -> &[u8] {
        // SAFETY: `at` names a present page of the guest window.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(at.to_usize_or_max()),
                page.to_usize_or_max(),
            )
        }
    };
    let mut total = 0u64;
    // Pages below `floor` belong to a run already re-backed.
    let mut floor = base;
    for &(run_start, run_end) in &anonymous {
        let mut at = run_start.max(floor);
        while at < run_end {
            if !resident(at) {
                at += page;
                continue;
            }
            let prefix: [u8; PREFIX] =
                guest(at)[..PREFIX].try_into().unwrap_or([0; PREFIX]);
            let Some(candidates) = index.get(&prefix) else {
                at += page;
                continue;
            };
            // The candidate whose pages match the longest run around this page.
            let mut best: Option<(usize, u64, u64, u64)> = None;
            for range in candidates {
                let object = &objects[range.object];
                if guest(at) != object.page(range.keyed, page) {
                    continue;
                }
                let mut low = 0u64;
                while range.keyed >= range.first + (low + 1) * page
                    && at >= floor + (low + 1) * page
                    && resident(at - (low + 1) * page)
                    && guest(at - (low + 1) * page)
                        == object.page(range.keyed - (low + 1) * page, page)
                {
                    low += 1;
                }
                let mut high = 1u64;
                while range.keyed + (high + 1) * page <= range.end
                    && at + (high + 1) * page <= base + len
                    && resident(at + high * page)
                    && guest(at + high * page)
                        == object.page(range.keyed + high * page, page)
                {
                    high += 1;
                }
                if best.is_none_or(|(_, _, held_low, held_high)| {
                    low + high > held_low + held_high
                }) {
                    best = Some((range.object, range.keyed, low, high));
                }
            }
            let Some((object, keyed, low, high)) = best else {
                at += page;
                continue;
            };
            let start = at - low * page;
            let pages = low + high;
            let Ok(offset) = libc::off_t::try_from(keyed - low * page) else {
                at += page;
                continue;
            };
            let window = core::ptr::with_exposed_provenance_mut::<libc::c_void>(
                start.to_usize_or_max(),
            );
            let length = (pages * page).to_usize_or_max();
            // SAFETY: `[start, start + pages * page)` lies in the guest window,
            // every work on it has answered, and the object pages
            // hold exactly its bytes.
            let mapped = unsafe {
                libc::mmap(
                    window,
                    length,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    objects[object].file.as_raw_fd(),
                    offset,
                )
            };
            if mapped.addr().to_u64() == start {
                total += pages * page;
                // SAFETY: the mapping just made. Read population keeps it
                // shared, and the lock (on present pages and later faults, so
                // it copies nothing) keeps the guest's constants resident as
                // its anonymous copy stood, wherever the lock limit admits it.
                unsafe {
                    libc::madvise(window, length, libc::MADV_POPULATE_READ);
                    libc::mlock2(window.cast_const(), length, MLOCK_ONFAULT);
                }
            }
            at = start + pages * page;
            floor = at;
        }
    }
    total
}

/// `struct pm_scan_arg`.
#[repr(C)]
struct ScanArgument {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

/// The present private anonymous runs of `[start, end)`, ascending: the
/// kernel walks the page tables and skips every hole.
fn anonymous_ranges(start: u64, end: u64) -> Option<Vec<(u64, u64)>> {
    let file = std::fs::File::open("/proc/self/pagemap").ok()?;
    let mut regions = vec![[0u64; 3]; 4096];
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut from = start;
    while from < end {
        let mut argument = ScanArgument {
            size: core::mem::size_of::<ScanArgument>().to_u64(),
            flags: 0,
            start: from,
            end,
            walk_end: 0,
            vec: regions.as_mut_ptr().expose_provenance().to_u64(),
            vec_len: regions.len().to_u64(),
            max_pages: 0,
            category_inverted: PAGE_IS_FILE,
            category_mask: PAGE_IS_PRESENT | PAGE_IS_FILE,
            category_anyof_mask: 0,
            return_mask: PAGE_IS_PRESENT,
        };
        // SAFETY: the argument and the region vector live across the call.
        let found = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                PAGEMAP_SCAN,
                core::ptr::from_mut(&mut argument),
            )
        };
        let Ok(found) = usize::try_from(found) else {
            return None;
        };
        for region in &regions[..found] {
            match ranges.last_mut() {
                Some(last) if last.1 == region[0] => last.1 = region[1],
                _ => ranges.push((region[0], region[1])),
            }
        }
        if argument.walk_end <= from {
            break;
        }
        from = argument.walk_end;
    }
    Some(ranges)
}
