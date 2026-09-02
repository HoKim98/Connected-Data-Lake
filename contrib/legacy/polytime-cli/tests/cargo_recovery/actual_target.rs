use crate::{
    mixed_artifact::{
        assert_automatic_scopes_exact, assert_compiler_markers_erased,
        assert_mixed_module, assert_no_wrapper_sidecar,
        assert_one_reachable_mixed_run, assert_single_cfg_macro_free_lib,
        decode_executable, is_direct_source_function,
        specialized_reinterpret_entry_block,
    },
    test_support::*,
};

pub(super) fn vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once()
{
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = root.join("contrib/polyasm-cargo-example/src/lib.rs");
    let target = directory.path().join("target");

    assert_linked_sysroots();
    assert_single_cfg_macro_free_lib(&root);
    cargo_build(&root, &target, false);
    let debug = artifact(&target, "debug");
    assert_mixed_module(&debug, true);
    assert_no_wrapper_sidecar(&debug);
    let recovered_debug = directory.path().join("debug.rs");
    recover_source(&debug, &recovered_debug);
    assert_eq!(
        fs::read(&recovered_debug).unwrap(),
        fs::read(&source).unwrap()
    );

    cargo_build(&root, &target, true);
    let release = artifact(&target, "release");
    assert_mixed_module(&release, false);
    assert_one_reachable_mixed_run(&release);
}

pub(super) fn current_static_selection_erases_the_marker_and_unselected_edges()
{
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-current-static-selection\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\npolyasm = {{ path = {:?}, default-features = false }}\n",
            root.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};
use polyasm::property::{arch, invoke_static_faster_on};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

#[inline(never)]
fn selected_function() -> u32 {
    41
}

#[inline(never)]
fn unselected_function() -> u32 {
    let value = 40_u32;
    value ^ 1_u32
}

#[inline(never)]
fn choose_function() -> u32 {
    invoke_static_faster_on::<_, _, arch::Current, _>(
        selected_function,
        unselected_function,
    )
}

#[inline(never)]
fn choose_closure() -> u32 {
    invoke_static_faster_on::<_, _, arch::Current, _>(
        || 43_u32,
        || {
            let value = 42_u32;
            value ^ 1_u32
        },
    )
}

pub fn polyasm_entry() -> u32 {
    choose_function() + choose_closure()
}
"#,
    )
    .unwrap();

    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--release",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(&target);
    run_required(&mut build, "current-architecture static selection build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_current_static_selection.poly");
    let module = ::polyasm::decode(&fs::read(&artifact).unwrap()).unwrap();
    let executable = decode_executable(&module);
    assert!(module.functions().iter().all(|function| {
        !function.name().contains("invoke_static_faster_on")
    }));
    assert!(executable.functions().iter().all(|function| {
        !function.name().contains("invoke_static_faster_on")
    }));
    // LANG rule 17: a static-clock comparison compiles one side. The rejected
    // function keeps no artifact record, and the rejected closure owns the
    // only `Xor` in this crate, so its absence is exact without naming it.
    assert!(
        module.functions().iter().all(|function| {
            !is_direct_source_function(function.name(), "unselected_function")
        }),
        "unselected_function lost the comparison and was still compiled",
    );
    assert!(
        module.functions().iter().all(|function| {
            function
                .code()
                .iter()
                .all(|instruction| instruction.opcode != ::polyasm::Opcode::Xor)
        }),
        "the rejected static-clock closure body was still compiled",
    );

    let domain_index = |item| {
        let matches = module
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| {
                is_direct_source_function(function.name(), item)
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1, "wrong Domain functions for {item}");
        matches[0].0
    };
    let selected = domain_index("selected_function");
    let choice = &module.functions()[domain_index("choose_function")];
    let calls = choice
        .code()
        .iter()
        .filter(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
        .map(|instruction| usize::try_from(instruction.immediate).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(calls, [selected]);
    let closure_choice = &module.functions()[domain_index("choose_closure")];
    assert_eq!(
        closure_choice
            .code()
            .iter()
            .filter(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
            .count(),
        1,
    );

    let executable_index = |item| {
        let matches = executable
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| {
                is_direct_source_function(function.name(), item)
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1, "wrong executable functions for {item}");
        matches[0].0
    };
    let selected =
        u32::try_from(executable_index("selected_function")).unwrap();
    let executable_calls = |item| {
        executable.functions()[executable_index(item)]
            .relocations()
            .iter()
            .filter(|relocation| {
                relocation.target()
                    == ::polyasm::executable::RelocationTarget::Function
            })
            .map(|relocation| relocation.target_index())
            .collect::<Vec<_>>()
    };
    let calls = executable_calls("choose_function");
    assert_eq!(calls, [selected]);
    assert_eq!(executable_calls("choose_closure").len(), 1);

    let mut run = Command::new(env!("CARGO_BIN_EXE_polytime"));
    run.arg("run").arg(&artifact);
    let output =
        run_required(&mut run, "current-architecture static selection run");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "84\n");
}

pub(super) fn actual_target_preserves_exact_bom_crlf_and_erases_release_source()
{
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-exact-debug-source\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    let source = b"\xef\xbb\xbf#![no_std]\r\n\r\nuse core::panic::PanicInfo;\r\n\r\n#[panic_handler]\r\nfn panic(_information: &PanicInfo<'_>) -> ! { loop {} }\r\n\r\npub fn polyasm_entry() -> u32 {\r\n    let answer = identity(42);\r\n    answer\r\n}\r\n\r\n#[inline(never)]\r\nfn identity(value: u32) -> u32 {\r\n    value\r\n}\r\n";
    fs::write(package.join("src/lib.rs"), source).unwrap();

    for release in [false, true] {
        let mut build = Command::new("cargo");
        build
            .current_dir(package)
            .args([
                RUST_TOOLCHAIN,
                "build",
                "--offline",
                "--target",
                RUST_TARGET,
                "--target-dir",
            ])
            .arg(&target);
        if release {
            build.arg("--release");
        }
        run_required(&mut build, "exact-source Cargo PolyASM target build");
    }

    let debug = target
        .join(RUST_TARGET)
        .join("debug/polyasm_exact_debug_source.poly");
    let module = ::polyasm::decode(&fs::read(&debug).unwrap()).unwrap();
    let entry = &module.functions()[module.entry() as usize];
    let source_index = entry.source().expect("debug entry has no Rust source");
    assert_eq!(module.sources()[source_index as usize].contents(), source);
    let constant_pc = entry
        .code()
        .iter()
        .position(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.immediate == 42
        })
        .expect("debug entry has no constant 42") as u32;
    assert!(entry.locations().iter().any(|location| {
        location.pc == constant_pc
            && location.source == source_index
            && location.line == 9
            && location.column == 18
    }));
    let answer = entry
        .debug_variables()
        .iter()
        .find(|variable| variable.name() == "answer")
        .expect("MIR VarDebugInfo did not reach the public artifact");
    assert!(answer.register().is_some());
    assert!((answer.scope() as usize) < entry.debug_scopes().len());
    assert!(answer.ranges().iter().all(|range| {
        range.start < range.end && range.end <= entry.code().len() as u32
    }));
    let lowered = lower_module(&module).unwrap();
    let debug_source = lowered.debug.expect("debug source did not lower");
    let expected_offset = source
        .windows(b"identity(42)".len())
        .position(|window| window == b"identity(42)")
        .unwrap() as u32;
    assert!(debug_source.mappings.iter().any(|mapping| {
        mapping.function == module.entry()
            && mapping.source_start == expected_offset
    }));
    let recovered_debug = package.join("recovered-debug.rs");
    recover(&debug, &recovered_debug);
    let recovered_debug = fs::read(recovered_debug).unwrap();
    assert!(recovered_debug.starts_with(b"#![no_std]"));
    assert_ne!(recovered_debug, source);
    assert!(!recovered_debug.starts_with(&[0xef, 0xbb, 0xbf]));
    assert!(
        ::core::str::from_utf8(&recovered_debug)
            .unwrap()
            .contains("answer")
    );

    let release = target
        .join(RUST_TARGET)
        .join("release/polyasm_exact_debug_source.poly");
    let module = ::polyasm::decode(&fs::read(&release).unwrap()).unwrap();
    assert!(module.sources().is_empty());
    assert!(
        module
            .functions()
            .iter()
            .all(|function| function.locations().is_empty())
    );
    let recovered_release = package.join("recovered-release.rs");
    recover(&release, &recovered_release);
    let recovered_release = fs::read_to_string(recovered_release).unwrap();
    assert!(recovered_release.starts_with("#![no_std]"));
    assert!(
        !recovered_release
            .as_bytes()
            .starts_with(&[0xef, 0xbb, 0xbf])
    );
}

pub(super) fn actual_target_recovers_multiple_debug_sources_as_one_executable_rust_file()
 {
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let target = package.join("polyasm-target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-multi-source-recovery\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    let root_source = b"#![no_std]\r\n\r\nuse core::panic::PanicInfo;\r\n\r\nmod helper;\r\n\r\n#[panic_handler]\r\nfn panic(_information: &PanicInfo<'_>) -> ! { loop {} }\r\n\r\npub fn polyasm_entry() -> u32 {\r\n    helper::answer()\r\n}\r\n";
    let helper_source =
        b"\xef\xbb\xbf#[inline(never)]\r\npub fn answer() -> u32 {\r\n    42\r\n}\r\n";
    fs::write(package.join("src/lib.rs"), root_source).unwrap();
    fs::write(package.join("src/helper.rs"), helper_source).unwrap();

    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(&target);
    run_required(&mut build, "multi-source Cargo PolyASM target build");

    let artifact = target
        .join(RUST_TARGET)
        .join("debug/polyasm_multi_source_recovery.poly");
    let bytes = fs::read(&artifact).unwrap();
    let module = ::polyasm::decode(&bytes).unwrap();
    assert!(
        module.functions().iter().all(|function| {
            function.code().iter().all(|instruction| {
                instruction.opcode != ::polyasm::Opcode::PortableFallback
            })
        }),
        "the simple multi-source graph unexpectedly needs portable fallback",
    );
    let root_index = module
        .sources()
        .iter()
        .position(|source| source.contents() == root_source)
        .expect("root debug source was not preserved");
    let helper_index = module
        .sources()
        .iter()
        .position(|source| source.contents() == helper_source)
        .expect("module debug source was not preserved");
    assert_ne!(root_index, helper_index);
    for source in [root_index, helper_index] {
        assert!(
            module.functions().iter().any(|function| {
                function.locations().iter().any(|location| {
                    location.source == u32::try_from(source).unwrap()
                })
            }),
            "source {source} has no bytecode-PC identity",
        );
    }
    let entry = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "polyasm_entry")
        })
        .expect("multi-source artifact lost its crate-root entry");
    let call_pc = entry
        .code()
        .iter()
        .position(|instruction| instruction.opcode == ::polyasm::Opcode::Call)
        .expect("multi-source entry lost its helper call")
        as u32;
    assert!(entry.locations().iter().any(|location| {
        location.pc == call_pc
            && location.source == u32::try_from(root_index).unwrap()
            && location.line == 11
            && location.column == 5
    }));
    let helper = module
        .functions()
        .iter()
        .find(|function| is_direct_source_function(function.name(), "answer"))
        .expect("multi-source artifact lost its helper function");
    let constant_pc = helper
        .code()
        .iter()
        .position(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.immediate == 42
        })
        .expect("multi-source helper lost its constant")
        as u32;
    assert!(helper.locations().iter().any(|location| {
        location.pc == constant_pc
            && location.source == u32::try_from(helper_index).unwrap()
            && location.line == 3
            && location.column == 5
    }));

    let recovered = package.join("recovered-debug.rs");
    recover(&artifact, &recovered);
    let recovered_source = fs::read_to_string(&recovered).unwrap();
    assert!(recovered_source.starts_with("#![no_std]"));
    assert!(recovered_source.contains("POLYASM_DEBUG_SOURCES"));
    assert!(recovered_source.contains("POLYASM_DEBUG_LOCATIONS"));
    for (index, original) in [
        (root_index, &root_source[..]),
        (helper_index, &helper_source[..]),
    ] {
        let original = ::core::str::from_utf8(original).unwrap();
        let source = &module.sources()[index];
        assert!(
            recovered_source.contains(&format!(
                "({index}, {:?}, {original:?})",
                source.path()
            )),
            "recovered source record {index} is not byte exact",
        );
    }
    for (function, source) in module.functions().iter().enumerate() {
        for location in source.locations() {
            if !matches!(
                module.sources()[location.source as usize].language(),
                ::polyasm::SourceLanguage::Rust
            ) {
                continue;
            }
            assert!(recovered_source.contains(&format!(
                "({function}, {}, {}, {}, {})",
                location.pc, location.source, location.line, location.column
            )));
        }
    }

    let mut original = Command::new(env!("CARGO_BIN_EXE_polytime"));
    original
        .arg("run")
        .arg(&artifact)
        .args(["--engine", "interpreter"]);
    let original =
        run_required(&mut original, "multi-source original execution").stdout;

    let recovered_package = package.join("recovered-debug-package");
    fs::create_dir(&recovered_package).unwrap();
    fs::rename(&recovered, recovered_package.join("lib.rs")).unwrap();
    fs::write(
        recovered_package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-recovered-debug\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\npath = \"lib.rs\"\n\n[[bin]]\nname = \"run-recovered-debug\"\npath = \"main.rs\"\n\n[workspace]\n",
    )
    .unwrap();
    fs::write(
        recovered_package.join("main.rs"),
        format!(
            "fn main() {{\n    let sources = polyasm_recovered_debug::POLYASM_DEBUG_SOURCES;\n    assert_eq!(sources.iter().find(|source| source.0 == {root_index}).unwrap().2.as_bytes(), include_bytes!(\"../src/lib.rs\"));\n    assert_eq!(sources.iter().find(|source| source.0 == {helper_index}).unwrap().2.as_bytes(), include_bytes!(\"../src/helper.rs\"));\n    let mut memory = vec![0_u8; {}];\n    let result = polyasm_recovered_debug::polyasm_entry(&mut memory);\n    println!(\"{{result}}\");\n}}\n",
            module.memory_pages() as usize * ::polyasm::PAGE_SIZE,
        ),
    )
    .unwrap();
    let mut run = Command::new("cargo");
    run.current_dir(&root)
        .args(["run", "--offline", "--quiet", "--manifest-path"])
        .arg(recovered_package.join("Cargo.toml"))
        .args(["--target-dir"])
        .arg(package.join("recovered-debug-target"));
    let recovered =
        run_required(&mut run, "multi-source recovered Rust execution").stdout;
    assert_eq!(recovered, original);
}

pub(super) fn actual_release_fallback_recovers_and_executes_the_exact_poly_artifact()
 {
    use polyasm::executable::{AbiParam, ScalarType};

    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let target = package.join("polyasm-target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-release-fallback-recovery\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\npolyasm = {{ path = {:?}, default-features = false }}\n",
            root.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};
use polyasm::property::{
    EBPF, arch, require_always, require_not_always, require_statement,
};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry(
    scale: f32,
    counter: u32,
    selected: f64,
    offset: i64,
) -> f64 {
    register_positive();
    register_ordinary_no_fragment();
    register_zero_no_fragment();
    register_capturing_no_fragment(counter);
    portable_only(scale, counter, selected, offset)
}

#[inline(never)]
fn supported_statement() -> u32 {
    require_statement::<EBPF, arch::Ebpf, _>(1_u32 + 1)
}

#[inline(never)]
fn ordinary_no_fragment(value: u32) -> u128 {
    u128::from(value).wrapping_add(1)
}

#[inline(never)]
fn register_positive() {
    require_always::<EBPF, arch::Ebpf, _>(supported_statement);
    require_always::<EBPF, arch::Ebpf, _>(|| supported_statement());
}

#[inline(never)]
fn register_ordinary_no_fragment() {
    require_not_always::<EBPF, arch::Ebpf, _>(ordinary_no_fragment);
}

#[inline(never)]
fn register_zero_no_fragment() {
    require_not_always::<EBPF, arch::Ebpf, _>(|| ordinary_no_fragment(3));
}

#[inline(never)]
fn register_capturing_no_fragment(value: u32) {
    require_not_always::<EBPF, arch::Ebpf, _>(move || {
        ordinary_no_fragment(value)
    });
}

#[inline(never)]
fn portable_only(
    scale: f32,
    counter: u32,
    selected: f64,
    offset: i64,
) -> f64 {
    let wide = u128::from(counter).wrapping_add(u128::from(offset as u64));
    core::hint::black_box(scale);
    core::hint::black_box(wide);
    selected
}
"#,
    )
    .unwrap();

    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--release",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(&target);
    run_required(&mut build, "release fallback Cargo PolyASM target build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_release_fallback_recovery.poly");
    let bytes = fs::read(&artifact).unwrap();
    let module = ::polyasm::decode(&bytes).unwrap();
    assert_eq!(::polyasm::encode(&module).unwrap(), bytes);
    ::polyasm::verify(&module).unwrap();
    assert!(module.sources().is_empty());

    let supported = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "supported_statement")
        })
        .expect("release artifact lost supported_statement");
    assert!(
        supported.params().is_empty(),
        "supported_statement is not a closed parameter-free eBPF root",
    );
    assert_automatic_scopes_exact(
        &module,
        supported,
        ::polyasm::AlwaysScopeKind::Function,
    );
    let ranges = supported
        .always_scopes()
        .iter()
        .filter(|scope| {
            scope.kind() == ::polyasm::AlwaysScopeKind::StatementRange
        })
        .collect::<Vec<_>>();
    assert_eq!(ranges.len(), 1, "compiler-required range is not unique");
    assert_ne!(
        ranges[0].capabilities() & Capability::Ebpf.bit(),
        0,
        "compiler-required range lost its positive eBPF property",
    );
    assert!(ranges[0].range().is_some_and(|range| {
        range.start < range.end && range.end as usize <= supported.code().len()
    }));

    let explicit_root = |needle: &str, kind: ::polyasm::AlwaysScopeKind| {
        let matches = module
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| {
                function.name().contains(needle)
                    && function.always_scopes().first().is_some_and(|scope| {
                        scope.kind() == kind
                            && scope.block() == u32::MAX
                            && scope.instruction() == u32::MAX
                    })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "{needle} has no unique explicit {kind:?} root: {matches:?}",
        );
        matches[0]
    };
    let ordinary = explicit_root(
        "ordinary_no_fragment",
        ::polyasm::AlwaysScopeKind::Function,
    );
    let zero = explicit_root(
        "register_zero_no_fragment",
        ::polyasm::AlwaysScopeKind::Closure,
    );
    let capturing = explicit_root(
        "register_capturing_no_fragment",
        ::polyasm::AlwaysScopeKind::Closure,
    );
    for (index, function) in [ordinary, zero, capturing] {
        assert_eq!(
            function.code(),
            &[::polyasm::Instruction::portable_fallback(index as u32)],
            "{} did not use its explicit no-fragment root",
            function.name(),
        );
        assert_eq!(
            function.always_scopes()[0].capabilities() & Capability::Ebpf.bit(),
            0,
            "{} lost its compiler-proved negative eBPF property",
            function.name(),
        );
    }
    let positive_closure =
        explicit_root("register_positive", ::polyasm::AlwaysScopeKind::Closure);
    assert_ne!(
        positive_closure.1.always_scopes()[0].capabilities()
            & Capability::Ebpf.bit(),
        0,
        "positive closure lost its compiler-proved eBPF property",
    );
    assert_automatic_scopes_exact(
        &module,
        positive_closure.1,
        ::polyasm::AlwaysScopeKind::Closure,
    );
    let fallbacks = module
        .functions()
        .iter()
        .enumerate()
        .flat_map(|(function, source)| {
            source
                .code()
                .iter()
                .filter(|instruction| {
                    instruction.opcode == ::polyasm::Opcode::PortableFallback
                })
                .map(move |instruction| (function, instruction.immediate))
        })
        .collect::<Vec<_>>();
    let portable = module
        .functions()
        .iter()
        .enumerate()
        .find(|(_, function)| {
            is_direct_source_function(function.name(), "portable_only")
        })
        .expect("release artifact lost portable_only");
    assert!(
        fallbacks
            .iter()
            .any(|(function, record)| *function == portable.0
                && *record == portable.0 as i64),
        "portable_only did not retain its authoritative portable fallback: {fallbacks:?}",
    );
    assert_eq!(
        portable.1.params(),
        &[
            ::polyasm::ValueType::F32,
            ::polyasm::ValueType::U32,
            ::polyasm::ValueType::F64,
            ::polyasm::ValueType::I64,
        ],
        "the domain fallback lost its mixed parameter signature",
    );
    assert_eq!(
        portable.1.result(),
        Some(::polyasm::ValueType::F64),
        "the domain fallback lost its f64 result signature",
    );
    let executable = decode_executable(&module);
    let portable_record = &executable.functions()[portable.0];
    assert_eq!(portable_record.name(), portable.1.name());
    assert_eq!(
        (portable_record.params(), portable_record.returns()),
        (
            &[
                AbiParam::normal(ScalarType::F32),
                AbiParam::normal(ScalarType::I32),
                AbiParam::normal(ScalarType::F64),
                AbiParam::normal(ScalarType::I64),
            ][..],
            &[AbiParam::normal(ScalarType::F64)][..],
        ),
        "the linked executable record drifted from the mixed source signature",
    );
    let entry = &module.functions()[module.entry() as usize];
    assert!(entry.code().iter().all(|instruction| {
        instruction.opcode != ::polyasm::Opcode::PortableFallback
    }));
    assert!(
        entry.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Call
                && instruction.immediate == portable.0 as i64
        }),
        "domain entry does not route its mixed call to portable_only",
    );

    let mut original = Command::new(env!("CARGO_BIN_EXE_polytime"));
    original.arg("run").arg(&artifact).args([
        "--engine",
        "interpreter",
        "--",
        "1.25",
        "7",
        "-9.5",
        "-17",
    ]);
    let original =
        run_required(&mut original, "release fallback original execution")
            .stdout;
    assert_eq!(original, b"-9.5\n");

    let recovered_package = package.join("recovered-release-package");
    fs::create_dir(&recovered_package).unwrap();
    let recovered = recovered_package.join("lib.rs");
    recover(&artifact, &recovered);
    let recovered_source = fs::read_to_string(&recovered).unwrap();
    assert!(recovered_source.starts_with("#![no_std]"));
    assert!(recovered_source.contains("PortableArtifact::decode"));
    assert!(recovered_source.contains("POLYASM_PORTABLE_FALLBACKS"));
    let artifact_values = bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    assert!(recovered_source.contains(&format!(
        "pub const POLYASM_ARTIFACT: &[u8] = &[{artifact_values}]"
    )));
    assert!(
        recovered_source.contains(&format!("({}, {})", portable.0, portable.0))
    );
    for fragment in [
        "r0: f32",
        "r1: u32",
        "r2: f64",
        "r3: i64",
        "u64::from(r0.to_bits())",
        "u64::from(r1)",
        "r2.to_bits()",
        "r3 as u64",
        ") -> polytime_runtime::Result<f64>",
    ] {
        assert!(
            recovered_source.contains(fragment),
            "mixed recovered entry is missing {fragment:?}",
        );
    }
    assert!(!recovered_source.contains("let wide"));

    // The recovered entry retires through `portable::retire`, whose lane
    // match is ungated, so a dependency naming no lane does not compile at
    // all. The switch loop is named because it is the reference lane every
    // recovered artifact must reproduce byte for byte.
    fs::write(
        recovered_package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-recovered-release\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\npath = \"lib.rs\"\n\n[[bin]]\nname = \"run-recovered-release\"\npath = \"main.rs\"\n\n[dependencies]\npolytime-runtime = {{ path = {:?}, default-features = false, features = [\"interpreter\"] }}\n\n[workspace]\n",
            root.join("contrib/polytime-runtime"),
        ),
    )
    .unwrap();
    fs::write(
        recovered_package.join("main.rs"),
        "fn main() {\n    let memory = polytime_runtime::LinearMemory::new(\n        polyasm_recovered_release::POLYASM_MEMORY_PAGES,\n    )\n    .unwrap();\n    let result = polyasm_recovered_release::polyasm_entry(\n        memory,\n        polytime_runtime::UnsupportedPortableHost,\n        1.25_f32,\n        7_u32,\n        -9.5_f64,\n        -17_i64,\n        polytime_runtime::Limits::default(),\n    )\n    .unwrap();\n    println!(\"{result}\");\n}\n",
    )
    .unwrap();
    let mut run = Command::new("cargo");
    run.current_dir(&root)
        .args(["run", "--offline", "--quiet", "--manifest-path"])
        .arg(recovered_package.join("Cargo.toml"))
        .args(["--target-dir"])
        .arg(package.join("recovered-release-target"));
    let recovered =
        run_required(&mut run, "release fallback recovered Rust execution")
            .stdout;
    assert_eq!(recovered, original);
}

pub(super) fn actual_release_raw_pointer_executes_on_both_ebpf_lanes_without_fallback()
 {
    use polytime_compiler::{emit::UserEbpfEmitter, lower_function};
    use polytime_runtime::{EbpfFixedMemoryExecutor, LinearMemory};

    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = directory.path().join("target");
    cargo_build(&root, &target, true);
    let artifact = artifact(&target, "release");
    let module = ::polyasm::decode(&fs::read(&artifact).unwrap()).unwrap();
    let (raw_pointer_index, raw_pointer) = module
        .functions()
        .iter()
        .enumerate()
        .find(|(_, function)| {
            is_direct_source_function(function.name(), "ebpf_only")
        })
        .expect("release artifact lost the exact raw-pointer function");
    let checked_wrapper = module
        .functions()
        .iter()
        .find(|function| {
            is_direct_source_function(function.name(), "ebpf_only_u32")
        })
        .expect("release artifact lost the checked raw-pointer wrapper");

    assert_eq!(raw_pointer.result(), Some(::polyasm::ValueType::I32));
    assert_eq!(checked_wrapper.result(), Some(::polyasm::ValueType::U32));
    for function in [raw_pointer, checked_wrapper] {
        assert!(
            function.code().iter().all(|instruction| {
                instruction.opcode != ::polyasm::Opcode::PortableFallback
            }),
            "raw-pointer release path retained a portable fallback: {:?}",
            function.code(),
        );
    }
    assert!(raw_pointer.code().iter().any(|instruction| {
        instruction.opcode == ::polyasm::Opcode::Const
            && instruction.ty == ::polyasm::ValueType::I32
            && instruction.immediate == 42
    }));
    assert!(raw_pointer.code().iter().any(|instruction| {
        instruction.opcode == ::polyasm::Opcode::Const
            && instruction.ty == ::polyasm::ValueType::U32
            && instruction.immediate != 0
    }));
    assert!(raw_pointer.code().iter().any(|instruction| {
        instruction.opcode == ::polyasm::Opcode::Move
            && instruction.ty == ::polyasm::ValueType::I32
    }));

    let call = checked_wrapper
        .code()
        .iter()
        .find(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Call
                && instruction.immediate == raw_pointer_index as i64
        })
        .expect("checked wrapper does not execute the exact raw-pointer body");
    assert_eq!(call.ty, ::polyasm::ValueType::I32);
    let expected = checked_wrapper
        .code()
        .iter()
        .find(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.ty == ::polyasm::ValueType::I32
                && instruction.immediate == 42
        })
        .expect("checked wrapper lost the expected dereference value");
    assert!(
        checked_wrapper.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::CompareEq
                && instruction.ty == ::polyasm::ValueType::I32
                && ((instruction.src0 == call.dst
                    && instruction.src1 == expected.dst)
                    || (instruction.src1 == call.dst
                        && instruction.src0 == expected.dst))
        }),
        "the U32 result is not selected from the executed I32 pointer value"
    );
    for expected in [0_i64, 42_i64] {
        assert!(checked_wrapper.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.ty == ::polyasm::ValueType::U32
                && instruction.immediate == expected
        }));
    }

    let graph = lower_function(raw_pointer).unwrap();
    let program = UserEbpfEmitter
        .emit_with_memory(&graph, module.memory_pages())
        .unwrap();
    let mut memory = LinearMemory::new(module.memory_pages()).unwrap();
    assert_eq!(
        EbpfFixedMemoryExecutor
            .execute(&program, &mut memory, 0)
            .unwrap(),
        42,
    );

    // The mixed execution selects this exact source-anchored raw-pointer
    // block for EbpfKernel and joins its preparation, route, Linux scope, and
    // completed backend receipt. Unlike the internal machine above, that
    // path invokes the production raw bpf(2) loader and kernel test-run.
    assert_one_reachable_mixed_run(&artifact);
}

pub(super) fn actual_release_mixed_entry_plans_every_lane_and_runs_once() {
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = directory.path().join("target");
    cargo_build(&root, &target, true);
    let artifact = artifact(&target, "release");
    let module = ::polyasm::decode(&fs::read(&artifact).unwrap()).unwrap();
    let entry_index = usize::try_from(module.entry()).unwrap();
    let entry = &module.functions()[entry_index];
    assert!(is_direct_source_function(entry.name(), "polyasm_entry"));
    assert_eq!(entry.result(), Some(::polyasm::ValueType::U32));
    assert!(entry.code().iter().all(|instruction| {
        instruction.opcode != ::polyasm::Opcode::PortableFallback
    }));

    let source_function = |name: &str| {
        module
            .functions()
            .iter()
            .enumerate()
            .find(|(_, function)| {
                is_direct_source_function(function.name(), name)
            })
            .unwrap_or_else(|| panic!("release artifact lost {name}"))
    };
    for name in [
        "ebpf_only_u32",
        "ebpf_compatible",
        "ebpf_user_only",
        "verilog_only",
        "universal",
        "static_function_choice",
        "static_closure_choice",
        "static_current_function_choice",
        "static_current_closure_choice",
        "static_safe_function_choice",
        "wasm_only_bits",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
    ] {
        let (callee, _) = source_function(name);
        assert!(
            entry.code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Call
                    && instruction.immediate == callee as i64
            }),
            "release entry does not execute {name}"
        );
    }
    let (difference_index, difference) = source_function("tier_difference");
    assert!(difference.code().iter().all(|instruction| {
        instruction.opcode != ::polyasm::Opcode::PortableFallback
    }));
    assert_eq!(
        entry
            .code()
            .iter()
            .filter(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Call
                    && instruction.immediate == difference_index as i64
            })
            .count(),
        14,
        "entry does not check every tier result against its exact value",
    );

    let (_, wasm) = source_function("wasm_only_bits");
    assert_eq!(
        wasm.code()
            .iter()
            .filter(|instruction| {
                instruction.opcode == ::polyasm::Opcode::ReinterpretLittle
                    && instruction.ty == ::polyasm::ValueType::U32
            })
            .count(),
        1,
        "wasm_only_bits lost its explicit little-endian bit reinterpretation",
    );
    assert!(wasm.code().iter().all(|instruction| {
        instruction.opcode != ::polyasm::Opcode::PortableFallback
    }));
    for name in [
        "ebpf_only",
        "ebpf_only_u32",
        "ebpf_compatible",
        "ebpf_user_only",
        "verilog_only",
        "universal",
        "wasm_only",
        "fixed_pointer_filter",
        "fixed_chunk_sum",
        "generic_registered",
    ] {
        let (_, function) = source_function(name);
        assert!(
            function.code().iter().all(|instruction| {
                instruction.opcode != ::polyasm::Opcode::PortableFallback
            }),
            "{name} survived only as a portable fallback"
        );
    }

    let mut plan = Command::new(env!("CARGO_BIN_EXE_polytime"));
    plan.arg("plan").arg(&artifact);
    let plan = run_required(&mut plan, "release mixed-artifact plan");
    let plan = String::from_utf8(plan.stdout).unwrap();
    assert!(
        plan.lines()
            .any(|line| { line == format!("entry: {entry_index}") })
    );
    let entry_field = format!("function={entry_index}");
    for lane in ["EbpfKernel", "EbpfUser", "VerilogEmulator", "Wasm"] {
        let lane_field = format!("lane={lane}");
        assert!(
            plan.lines().any(|line| {
                line.starts_with("candidate:")
                    && line
                        .split_ascii_whitespace()
                        .any(|field| field == entry_field)
                    && line
                        .split_ascii_whitespace()
                        .any(|field| field == lane_field)
            }),
            "release entry has no {lane} placement candidate"
        );
    }
    let lowered = lower_module(&module).unwrap();
    let specialized = specialize_closed_calls(&lowered).unwrap();
    let reinterpret_block =
        specialized_reinterpret_entry_block(&module, &lowered, &specialized);
    let wasm_field = format!("function={entry_index}");
    let reinterpret_field = format!("block={reinterpret_block}");
    let reinterpret_candidates = plan
        .lines()
        .filter(|line| {
            line.starts_with("candidate:")
                && line
                    .split_ascii_whitespace()
                    .any(|field| field == wasm_field)
                && line
                    .split_ascii_whitespace()
                    .any(|field| field == reinterpret_field)
        })
        .collect::<Vec<_>>();
    assert!(
        !reinterpret_candidates.is_empty(),
        "wasm_only_bits ReinterpretLittle block has no candidate"
    );
    assert!(
        reinterpret_candidates.iter().all(|line| {
            line.split_ascii_whitespace()
                .any(|field| field == "lane=Wasm")
        }),
        "wasm_only_bits ReinterpretLittle block admitted a non-Wasm candidate: {reinterpret_candidates:?}"
    );

    let panic_index = module
        .functions()
        .iter()
        .position(|function| function.name().contains("rust_begin_unwind"))
        .expect("release artifact lost its unreachable panic implementation");
    let panic_field = format!("function={panic_index}");
    assert!(plan.lines().any(|line| {
        line.starts_with(&format!("function: index={panic_index} "))
    }));
    assert!(
        plan.lines().all(|line| {
            !line.starts_with("candidate:")
                || !line
                    .split_ascii_whitespace()
                    .any(|field| field == panic_field)
        }),
        "unreachable panic loop was not represented as a deferred graph"
    );

    let mut automatic = Command::new(env!("CARGO_BIN_EXE_polytime"));
    automatic.arg("run").arg(&artifact);
    let automatic =
        run_required(&mut automatic, "release mixed-artifact automatic run");
    let mut interpreter = Command::new(env!("CARGO_BIN_EXE_polytime"));
    interpreter
        .arg("run")
        .arg(&artifact)
        .args(["--engine", "interpreter"]);
    let interpreter = run_required(
        &mut interpreter,
        "release mixed-artifact interpreter oracle",
    );
    assert_eq!(automatic.stdout, interpreter.stdout);
    assert_eq!(
        automatic.stdout,
        "0\n".as_bytes(),
        "a mixed tier returned something other than its own exact value",
    );
    assert_one_reachable_mixed_run(&artifact);
}

pub(super) fn release_retains_private_evidence_roots_and_prunes_unused_private_code()
 {
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-evidence-roots\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\npolyasm = {{ path = {:?}, default-features = false }}\n",
            root.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};
use polyasm::property::{EBPF, Verilog, arch, require_always};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

#[inline(never)]
fn evidence_helper<T: Copy>(value: T) -> T {
    value
}

#[inline(never)]
fn evidence_generic<T: Copy>(value: T) -> T {
    evidence_helper(value)
}

#[inline(never)]
fn evidence_closure_helper() -> u32 {
    73
}

#[inline(never)]
fn unused_private() -> u32 {
    97
}

#[inline(never)]
fn register_evidence() {
    require_always::<Verilog, arch::Fpga, _>(evidence_generic::<u32>);
    require_always::<EBPF, arch::Ebpf, _>(|| evidence_closure_helper());
}

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    register_evidence();
    42
}
"#,
    )
    .unwrap();

    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--release",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(&target);
    run_required(&mut build, "release private evidence-root build");

    let release = target.join(RUST_TARGET).join("release");
    let artifact = release.join("polyasm_evidence_roots.poly");
    let temporary_objects = files_below(&release)
        .into_iter()
        .filter(|path| {
            path.file_name().and_then(|name| name.to_str()).is_some_and(
                |name| {
                    name.contains("polyasm_evidence_roots")
                        && name.ends_with(".rcgu.o")
                },
            )
        })
        .collect::<Vec<_>>();
    assert!(
        temporary_objects.is_empty(),
        "direct publication leaked temporary objects: {temporary_objects:?}",
    );
    let module =
        ::polyasm::decode(&fs::read(&artifact).unwrap_or_else(|error| {
            panic!(
                "missing release evidence artifact {}: {error}",
                artifact.display()
            )
        }))
        .unwrap();
    let executable = decode_executable(&module);
    assert_compiler_markers_erased(&module, &executable);
    let indices = |needle: &str| {
        module
            .functions()
            .iter()
            .enumerate()
            .filter_map(|(index, function)| {
                function.name().contains(needle).then_some(index)
            })
            .collect::<Vec<_>>()
    };
    let generic = indices("evidence_generic");
    let helper = indices("evidence_helper");
    let closure_helper = indices("evidence_closure_helper");
    assert!(
        !generic.is_empty(),
        "generic evidence-only function was pruned"
    );
    assert!(!helper.is_empty(), "generic evidence helper was pruned");
    assert!(!closure_helper.is_empty(), "closure-only helper was pruned");
    assert!(
        generic.iter().any(|&index| {
            module.functions()[index].code().iter().any(|instruction| {
                instruction.opcode == ::polyasm::Opcode::Call
                    && usize::try_from(instruction.immediate)
                        .is_ok_and(|callee| helper.contains(&callee))
            })
        }),
        "generic evidence root has no closed call to its helper",
    );
    assert!(
        module.functions().iter().any(|function| {
            function.name().contains("register_evidence")
                && function.always_scopes().first().is_some_and(|scope| {
                    scope.kind() == ::polyasm::AlwaysScopeKind::Closure
                })
                && function.code().iter().any(|instruction| {
                    instruction.opcode == ::polyasm::Opcode::Call
                        && usize::try_from(instruction.immediate).is_ok_and(
                            |callee| closure_helper.contains(&callee),
                        )
                })
        }),
        "evidence-only closure root has no closed call to its helper"
    );
    assert!(
        indices("unused_private").is_empty(),
        "unused private function survived release reachability pruning",
    );
}

pub(super) fn release_preserves_cross_crate_generic_evidence_call_boundary() {
    let directory = TemporaryDirectory::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let dependency = package.join("evidence-dependency");
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::create_dir_all(dependency.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-cross-crate-evidence\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nevidence-dependency = {{ path = \"evidence-dependency\" }}\npolyasm = {{ path = {:?}, default-features = false }}\n",
            root.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        dependency.join("Cargo.toml"),
        format!(
            "[package]\nname = \"evidence-dependency\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n\n[dependencies]\npolyasm = {{ path = {:?}, default-features = false }}\n",
            root.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        dependency.join("src/lib.rs"),
        r#"#![no_std]

use polyasm::property::{Always, EBPF, arch, require_always};

#[inline(never)]
fn register_inner<F>(function: F)
where
    F: Always<EBPF, arch::Ebpf>,
{
    require_always::<EBPF, arch::Ebpf, _>(function);
}

#[inline(never)]
pub fn register<F>(function: F)
where
    F: Always<EBPF, arch::Ebpf>,
{
    register_inner(function);
}
"#,
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

fn downstream_target() -> u32 {
    61
}

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    evidence_dependency::register(downstream_target);
    42
}
"#,
    )
    .unwrap();

    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--release",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(&target);
    run_required(&mut build, "cross-crate generic evidence build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_cross_crate_evidence.poly");
    let module = ::polyasm::decode(&fs::read(&artifact).unwrap()).unwrap();
    let matches = module
        .functions()
        .iter()
        .enumerate()
        .filter(|(_, function)| {
            is_direct_source_function(function.name(), "downstream_target")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "wrong cross-crate evidence roots: {matches:?}"
    );
    let entry = &module.functions()[usize::try_from(module.entry()).unwrap()];
    assert!(
        module.functions().iter().all(|function| {
            function.code().iter().all(|instruction| {
                instruction.opcode != ::polyasm::Opcode::Call
                    || instruction.immediate
                        != i64::try_from(matches[0].0).unwrap()
            })
        }),
        "the evidence-only cross-crate target gained a runtime call edge",
    );
    assert!(
        matches[0].1.code().iter().all(|instruction| {
            instruction.opcode != ::polyasm::Opcode::PortableFallback
        }),
        "cross-crate evidence root was retained only as a portable fallback",
    );
    assert!(
        entry.code().iter().any(|instruction| {
            instruction.opcode == ::polyasm::Opcode::Const
                && instruction.immediate == 42
        }),
        "cross-crate entry lost its evidence-independent runtime result: {:?}",
        entry.code(),
    );
    let executable = decode_executable(&module);
    assert_compiler_markers_erased(&module, &executable);
    let target = executable
        .functions()
        .iter()
        .enumerate()
        .filter(|(_, function)| {
            is_direct_source_function(function.name(), "downstream_target")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        target.len(),
        1,
        "wrong executable evidence-only roots: {target:?}",
    );
    assert!(
        executable.functions().iter().all(|function| {
            function.relocations().iter().all(|relocation| {
                relocation.target()
                    != ::polyasm::executable::RelocationTarget::Function
                    || relocation.target_index()
                        != u32::try_from(target[0].0).unwrap()
            })
        }),
        "the executable evidence-only root gained an execution-authoritative relocation",
    );
}
