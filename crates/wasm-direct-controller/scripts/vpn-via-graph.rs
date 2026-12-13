#![no_std]
#![no_main]

// rustc --edition=2024 -C panic=abort -O vpn-via-graph.rs -o vpn-via-graph
// vpn-via-graph <current graphs.tsv> <latest vpn-auto matrix> > candidate.tsv
// Submit the candidate to MEMORY's graph check before publishing it.
extern crate alloc;

use alloc::{
    alloc::{GlobalAlloc, Layout},
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{
    ffi::{c_char, c_int, c_void},
    fmt::{self, Write},
    panic::PanicInfo,
};

#[link(name = "c")]
unsafe extern "C" {
    fn posix_memalign(out: *mut *mut u8, align: usize, size: usize) -> c_int;
    fn free(ptr: *mut u8);
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn fread(
        buf: *mut u8,
        size: usize,
        count: usize,
        file: *mut c_void,
    ) -> usize;
    fn ferror(file: *mut c_void) -> c_int;
    fn fclose(file: *mut c_void) -> c_int;
    fn write(fd: c_int, buf: *const u8, len: usize) -> isize;
    fn _exit(status: c_int) -> !;
}

struct Allocator;

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut ptr = core::ptr::null_mut();
        let align = layout.align().max(core::mem::size_of::<*mut u8>());
        unsafe { posix_memalign(&mut ptr, align, layout.size()) };
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _: Layout) {
        unsafe { free(ptr) };
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

struct Output(c_int);

impl Write for Output {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let mut bytes = value.as_bytes();
        while !bytes.is_empty() {
            let count = unsafe { write(self.0, bytes.as_ptr(), bytes.len()) };
            if count <= 0 {
                return Err(fmt::Error);
            }
            bytes = &bytes[count as usize..];
        }
        Ok(())
    }
}

fn read_file(path: *const c_char) -> Result<Vec<u8>, &'static str> {
    let file = unsafe { fopen(path, c"rb".as_ptr()) };
    if file.is_null() {
        return Err("Cannot open input");
    }
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let count =
            unsafe { fread(buffer.as_mut_ptr(), 1, buffer.len(), file) };
        bytes.extend_from_slice(&buffer[..count]);
        if count < buffer.len() {
            let failed = unsafe { ferror(file) != 0 };
            unsafe { fclose(file) };
            return if failed {
                Err("Cannot read input")
            } else {
                Ok(bytes)
            };
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Path {
    Via,
    Direct,
    Unobserved,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Observation<'a> {
    kind: &'a str,
    evidence: &'a str,
}

fn path(kind: &str, evidence: &str) -> Result<Path, &'static str> {
    match (kind, evidence) {
        ("via", "relay:path" | "local:path") => Ok(Path::Via),
        // The legacy fallback records a configured hop. Only an explicit
        // path certifies that the controller received a via probe reply.
        ("via", "relay:connected=true;via" | "local:connected=true;via") => {
            Ok(Path::Unobserved)
        }
        ("l3_direct" | "vpn_direct", "relay:path" | "local:path") => {
            Ok(Path::Direct)
        }
        ("NA", _) => Ok(Path::Unobserved),
        _ => Err("Invalid VPN path evidence"),
    }
}

fn count_pairs(matrix: &str) -> Result<(usize, usize, usize), &'static str> {
    let mut lines = matrix.lines();
    let columns: Vec<_> = lines
        .next()
        .ok_or("Missing matrix header")?
        .split('\t')
        .collect();
    let index = |name| {
        columns
            .iter()
            .position(|&column| column == name)
            .ok_or("Missing matrix column")
    };
    let [
        time,
        source,
        target,
        source_kind,
        source_evidence,
        target_kind,
        target_evidence,
    ] = [
        index("time_kst")?,
        index("source_id")?,
        index("target_id")?,
        index("peer_path")?,
        index("source_path_evidence")?,
        index("target_peer_path")?,
        index("target_path_evidence")?,
    ];
    let mut devices = BTreeSet::new();
    let mut pairs = BTreeMap::new();
    let mut stamp = None;
    for line in lines {
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != columns.len() {
            return Err("Invalid matrix row width");
        }
        let (a, b) = (fields[source], fields[target]);
        if a.is_empty()
            || b.is_empty()
            || a == b
            || fields[time].is_empty()
            || *stamp.get_or_insert(fields[time]) != fields[time]
        {
            return Err("Invalid matrix cycle or endpoints");
        }
        devices.extend([a, b]);
        let (key, direction) = if a < b { ((a, b), 0) } else { ((b, a), 1) };
        let observations = [
            Observation {
                kind: fields[source_kind],
                evidence: fields[source_evidence],
            },
            Observation {
                kind: fields[target_kind],
                evidence: fields[target_evidence],
            },
        ];
        let rows = pairs.entry(key).or_insert([None; 2]);
        if rows[direction].replace(observations).is_some() {
            return Err("Duplicate matrix direction");
        }
    }
    let total = devices.len() * devices.len().saturating_sub(1) / 2;
    if total == 0 || pairs.len() != total {
        return Err("Incomplete matrix");
    }
    let mut via = 0;
    let mut unknown = 0;
    for rows in pairs.into_values() {
        let [Some([a, b]), Some([reverse_b, reverse_a])] = rows else {
            return Err("Incomplete matrix");
        };
        if a != reverse_a || b != reverse_b {
            return Err("Inconsistent VPN path evidence for reverse direction");
        }
        let paths = [path(a.kind, a.evidence)?, path(b.kind, b.evidence)?];
        if paths.contains(&Path::Via) {
            via += 1;
        } else if paths.contains(&Path::Unobserved) {
            unknown += 1;
        }
    }
    Ok((via, unknown, total))
}

fn update(
    graph: &str,
    via: usize,
    unknown: usize,
    mut output: impl Write,
) -> Result<(), &'static str> {
    let mut rows = graph.split_inclusive('\n');
    let header = rows.next().ok_or("Missing graph header")?;
    if header.trim_end_matches(['\r', '\n'])
        != "그래프\t항목\t처음\t지금\t목표\t단위"
    {
        return Err("Invalid graph header");
    }
    let mut offset = header.len();
    let mut via_row = None;
    for row in rows {
        let body = row.trim_end_matches(['\r', '\n']);
        let fields: Vec<_> = body.split('\t').collect();
        let [group, item, baseline, current, goal, unit] = fields[..] else {
            return Err("Invalid graph row width");
        };
        if (group, item) == ("최적화", "VPN 경유 쌍") {
            let start = offset + group.len() + item.len() + baseline.len() + 3;
            if via_row
                .replace((start, baseline, current, goal, unit))
                .is_some()
            {
                return Err("Duplicate VPN 경유 쌍 graph row");
            }
        }
        offset += row.len();
    }
    let (start, baseline, current, goal, unit) =
        via_row.ok_or("Missing VPN 경유 쌍 graph row")?;
    let current_value = current
        .parse::<usize>()
        .map_err(|_| "Invalid VPN graph value")?;
    baseline
        .parse::<usize>()
        .map_err(|_| "Invalid VPN graph baseline")?;
    goal.parse::<usize>()
        .map_err(|_| "Invalid VPN graph goal")?;
    if unit != "쌍" {
        return Err("Invalid VPN graph unit");
    }
    if unknown != 0 {
        return Err(
            "Incomplete relay evidence for verifying the total pair count",
        );
    }
    if via == current_value {
        output.write_str(graph)
    } else {
        write!(
            output,
            "{}{via}{}",
            &graph[..start],
            &graph[start + current.len()..]
        )
    }
    .map_err(|_| "Cannot write graph candidate")
}

fn run(
    graph: *const c_char,
    matrix: *const c_char,
) -> Result<(), &'static str> {
    let graph = read_file(graph)?;
    let matrix = read_file(matrix)?;
    let decode =
        |bytes| core::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8 input");
    let (via, unknown, total) = count_pairs(decode(&matrix)?)?;
    writeln!(
        Output(2),
        "VPN 경유 쌍 {via}/{total}, 경로 미관측 {unknown}쌍"
    )
    .map_err(|_| "Cannot write evidence summary")?;
    update(decode(&graph)?, via, unknown, Output(1))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    let result = if argc == 3 {
        unsafe { run(*argv.add(1), *argv.add(2)) }
    } else {
        Err("Usage: vpn-via-graph GRAPHS_TSV VPN_MATRIX_TSV")
    };
    if let Err(error) = result {
        let _ = writeln!(Output(2), "{error}");
        return 2;
    }
    0
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { _exit(2) }
}

// Prebuilt alloc references this symbol even when this binary aborts on panic.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() -> ! {
    unsafe { _exit(2) }
}
