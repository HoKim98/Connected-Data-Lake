use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

use object::{
    Object, ObjectSection, ObjectSymbol, RelocationTarget, SymbolKind,
};

static ARTIFACT_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn optimized_static_selection_has_no_slower_call_edge() {
    let dependencies = dependencies();
    let library = polyasm_library(&dependencies);
    let object = artifact("o");
    let mut compiler = rustc(&dependencies, &library)
        .args([
            "--crate-type=lib",
            "-O",
            "-C",
            "panic=abort",
            "--emit=obj",
            "-o",
        ])
        .arg(&object)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    compiler
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"
#![feature(const_trait_impl)]

use polyasm::property::{
    Architecture, ClockSchedule, Proof, StaticClock, StaticClockProof, arch,
    bind_static_clock_unchecked, invoke_static_faster_proven,
};

static mut FAST_FUNCTION_VALUE: u64 = 42;
static mut SLOW_FUNCTION_VALUE: u64 = 7;
static mut FAST_CLOSURE_VALUE: u64 = 84;
static mut SLOW_CLOSURE_VALUE: u64 = 14;

#[inline(never)]
pub fn polyasm_static_fast_function() -> u64 {
    unsafe { ::core::ptr::read_volatile(&raw const FAST_FUNCTION_VALUE) }
}

#[inline(never)]
pub fn polyasm_static_slow_function() -> u64 {
    unsafe { ::core::ptr::read_volatile(&raw const SLOW_FUNCTION_VALUE) }
}

#[inline(never)]
pub fn polyasm_static_fast_closure_body() -> u64 {
    unsafe { ::core::ptr::read_volatile(&raw const FAST_CLOSURE_VALUE) }
}

#[inline(never)]
pub fn polyasm_static_slow_closure_body() -> u64 {
    unsafe { ::core::ptr::read_volatile(&raw const SLOW_CLOSURE_VALUE) }
}

const MHZ_300: ::core::num::NonZeroU64 =
    ::core::num::NonZeroU64::new(300_000_000).unwrap();
const MHZ_250: ::core::num::NonZeroU64 =
    ::core::num::NonZeroU64::new(250_000_000).unwrap();

const fn proof<Arch: Architecture>(schedule: ClockSchedule) -> StaticClockProof<Arch> {
    let property = unsafe { Proof::<StaticClock, Arch>::new_unchecked() };
    unsafe { StaticClockProof::new_unchecked(property, schedule) }
}

pub fn choose() -> u64 {
    let fast = const {
        unsafe {
            bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
                polyasm_static_fast_function,
                proof(ClockSchedule { clock_hz: MHZ_300, cycles: 3 }),
            )
        }.unwrap()
    };
    let slow = const {
        unsafe {
            bind_static_clock_unchecked::<_, arch::XilinxAlveoU250At250Mhz, 3>(
                polyasm_static_slow_function,
                proof(ClockSchedule { clock_hz: MHZ_250, cycles: 3 }),
            )
        }.unwrap()
    };
    invoke_static_faster_proven(fast, slow)
}

pub fn choose_closure() -> u64 {
    let fast = const {
        unsafe {
            bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
                || polyasm_static_fast_closure_body(),
                proof(ClockSchedule { clock_hz: MHZ_300, cycles: 3 }),
            )
        }.unwrap()
    };
    let slow = const {
        unsafe {
            bind_static_clock_unchecked::<_, arch::XilinxAlveoU250At250Mhz, 3>(
                || polyasm_static_slow_closure_body(),
                proof(ClockSchedule { clock_hz: MHZ_250, cycles: 3 }),
            )
        }.unwrap()
    };
    invoke_static_faster_proven(fast, slow)
}
"#,
        )
        .unwrap();
    let output = compiler.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = fs::read(&object).unwrap();
    fs::remove_file(&object).unwrap();
    assert_selected_edge(
        &output,
        "choose",
        "polyasm_static_fast_function",
        "polyasm_static_slow_function",
    );
    assert_selected_edge(
        &output,
        "choose_closure",
        "polyasm_static_fast_closure_body",
        "polyasm_static_slow_closure_body",
    );
}

#[test]
fn safe_code_cannot_swap_a_clock_proof_onto_a_callable() {
    let dependencies = dependencies();
    let library = polyasm_library(&dependencies);
    let mut compiler = rustc(&dependencies, &library)
        .args(["--crate-type=lib"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    compiler
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"
use polyasm::property::{
    ClockSchedule, Proof, StaticClock, StaticClockProof, arch,
    bind_static_clock_unchecked,
};

fn rejected() {
    let schedule = ClockSchedule {
        clock_hz: ::core::num::NonZeroU64::new(300_000_000).unwrap(),
        cycles: 3,
    };
    let property = unsafe {
        Proof::<StaticClock, arch::IntelAgilexAt300Mhz>::new_unchecked()
    };
    let proof = unsafe {
        StaticClockProof::new_unchecked(property, schedule)
    };
    let _ = bind_static_clock_unchecked::<_, arch::IntelAgilexAt300Mhz, 3>(
        || 42,
        proof,
    );
}
"#,
        )
        .unwrap();
    let output = compiler.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("call to unsafe function"), "{stderr}");
    assert!(stderr.contains("bind_static_clock_unchecked"), "{stderr}");
}

fn artifact(extension: &str) -> PathBuf {
    let id = ARTIFACT_ID.fetch_add(1, Ordering::Relaxed);
    ::std::env::temp_dir().join(format!(
        "polyasm-static-clock-{}-{id}.{extension}",
        ::std::process::id(),
    ))
}

fn dependencies() -> PathBuf {
    ::std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Finds the built PolyASM rlib these fixtures compile against.
///
/// The candidates are tried newest first. They used to be tried in name
/// order, which is hash order and says nothing about age, and a stale rlib
/// from an earlier build compiles the marker below just as well — so the
/// fixtures were judged against source this crate no longer holds, and the
/// test stayed green while the library it named had moved.
fn polyasm_library(dependencies: &Path) -> PathBuf {
    let mut libraries = fs::read_dir(dependencies)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "rlib")
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("libpolyasm-"))
        })
        .collect::<Vec<_>>();
    libraries.sort_by_key(|path| {
        ::std::cmp::Reverse(
            fs::metadata(path)
                .and_then(|metadata| metadata.modified())
                .ok(),
        )
    });
    let mut attempts = String::new();
    for library in libraries {
        let output = artifact("rlib");
        let mut compiler = rustc(dependencies, &library)
            .args(["--crate-type=lib", "-o"])
            .arg(&output)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        compiler
            .stdin
            .take()
            .unwrap()
            .write_all(
                b"pub use polyasm::property::invoke_static_faster_proven as marker;",
            )
            .unwrap();
        let result = compiler.wait_with_output().unwrap();
        if result.status.success() {
            fs::remove_file(output).unwrap();
            return library;
        }
        attempts.push_str(&format!(
            "{}:\n{}\n",
            library.display(),
            String::from_utf8_lossy(&result.stderr),
        ));
    }
    panic!("no compatible PolyASM library is found:\n{attempts}");
}

fn rustc(dependencies: &Path, library: &Path) -> Command {
    let mut command = Command::new("rustc");
    command
        .args(["--edition=2024", "--extern"])
        .arg(format!("polyasm={}", library.display()))
        .arg("-L")
        .arg(format!("dependency={}", dependencies.display()))
        .arg("-");
    command
}

fn assert_selected_edge(object: &[u8], caller: &str, fast: &str, slow: &str) {
    let file = ::object::File::parse(object).unwrap();
    let targets = reachable_functions(&file, caller);
    assert!(
        !targets
            .iter()
            .any(|target| target.contains("bind_static_clock_unchecked")),
        "{caller}: static-clock binding is not folded: {targets:?}"
    );
    assert!(targets.contains(fast), "{caller}: {targets:?}");
    assert!(!targets.contains(slow), "{caller}: {targets:?}");
    assert!(
        !targets
            .iter()
            .any(|target| target.contains("compare_schedules")),
        "{caller}: {targets:?}"
    );
}

fn reachable_functions<'data>(
    file: &::object::File<'data>,
    caller: &str,
) -> BTreeSet<String> {
    let mut pending = vec![caller.to_owned()];
    let mut reachable = BTreeSet::new();
    while let Some(function) = pending.pop() {
        if !reachable.insert(function.clone()) {
            continue;
        }
        pending.extend(relocation_targets(file, &function));
    }
    reachable
}

fn relocation_targets<'data>(
    file: &::object::File<'data>,
    caller: &str,
) -> Vec<String> {
    let Some(symbol) = file.symbols().find(|symbol| {
        symbol.kind() == SymbolKind::Text
            && symbol.is_definition()
            && symbol
                .name()
                .is_ok_and(|name| canonical_symbol(name) == caller)
    }) else {
        return Vec::new();
    };
    let section = file
        .section_by_index(symbol.section_index().unwrap())
        .unwrap();
    let start = symbol.address().checked_sub(section.address()).unwrap();
    let size = if symbol.size() == 0 {
        file.symbols()
            .filter(|candidate| {
                candidate.kind() == SymbolKind::Text
                    && candidate.section_index() == symbol.section_index()
                    && candidate.address() > symbol.address()
            })
            .map(|candidate| candidate.address())
            .min()
            .unwrap_or_else(|| {
                section.address().checked_add(section.size()).unwrap()
            })
            .checked_sub(symbol.address())
            .unwrap()
    } else {
        symbol.size()
    };
    assert_ne!(size, 0, "function symbol `{caller}` has no extent");
    let end = start.checked_add(size).unwrap();
    section
        .relocations()
        .filter(|(offset, _)| (start..end).contains(offset))
        .filter_map(|(_, relocation)| match relocation.target() {
            RelocationTarget::Symbol(index) => {
                let target = file.symbol_by_index(index).unwrap();
                (target.kind() == SymbolKind::Text)
                    .then(|| canonical_symbol(target.name().unwrap()))
            }
            RelocationTarget::Section(_) | RelocationTarget::Absolute => None,
            _ => None,
        })
        .collect()
}

/// Names a symbol by its Rust path inside the snippet crate.
///
/// The snippet's functions keep ordinary Rust linkage, so the object spells
/// them mangled. The demangled path, read past the `rust_out` crate name
/// rustc gives standard input, is the name the edge checks compare.
fn canonical_symbol(symbol: &str) -> String {
    let path = format!("{:#}", ::rustc_demangle::demangle(symbol));
    match path.strip_prefix("rust_out::") {
        Some(item) => item.to_owned(),
        None => path,
    }
}
