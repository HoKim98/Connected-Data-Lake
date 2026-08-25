use crate::test_support::{
    Command, PathBuf, RUST_TARGET, RUST_TOOLCHAIN, TemporaryDirectory,
    cargo_build_source_with_dependency, fs, run_required,
};

pub(super) fn final_entry_is_owned_only_by_the_root_crate() {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let dependency = package.join("library-entry");
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::create_dir_all(dependency.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-root-entry-owner\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nlibrary-entry = { path = \"library-entry\" }\n",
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

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    library_entry::library_value()
}
"#,
    )
    .unwrap();
    fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname = \"library-entry\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n",
    )
    .unwrap();
    fs::write(
        dependency.join("src/lib.rs"),
        "#![no_std]\n\n#[inline(never)]\npub fn polyasm_entry() -> u32 { 7 }\n\n#[inline(never)]\npub fn library_value() -> u32 { polyasm_entry() + 4 }\n",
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
    run_required(&mut build, "root-owned final entry build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_root_entry_owner.poly");
    let module =
        ::polyasm::decode(&fs::read(&artifact).unwrap_or_else(|error| {
            panic!(
                "missing root-entry artifact {}: {error}",
                artifact.display()
            )
        }))
        .unwrap();
    let entry = &module.functions()[usize::try_from(module.entry()).unwrap()];
    assert!(
        entry.name().contains("polyasm_root_entry_owner")
            && entry.name().contains("polyasm_entry"),
        "dependency entry replaced the root entry: {}",
        entry.name(),
    );
    let section = module
        .sections()
        .iter()
        .find(|section| {
            section.standardized_kind()
                == Some(::polyasm::SectionKind::PolytimeExecutable)
        })
        .expect("root-owned image has no PolyASM executable section");
    let executable = ::polyasm::executable::decode(section).unwrap();
    let executable_entry =
        &executable.functions()[usize::try_from(executable.entry()).unwrap()];
    assert_eq!(
        executable_entry.linkage(),
        ::polyasm::executable::Linkage::Hidden,
        "the compiler-selected root entry was internalized",
    );
    assert_eq!(
        module
            .functions()
            .iter()
            .filter(|function| function.name().contains("polyasm_entry"))
            .count(),
        2,
        "the reachable dependency entry was not retained independently from executable authority",
    );
}

pub(super) fn polyasm_target_keeps_allocator_shim_out_of_mixed_rlib_dependencies()
 {
    let directory = TemporaryDirectory::new();
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let dependency = package.join("allocator-provider");
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::create_dir_all(dependency.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"polyasm-allocator-consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nallocator-provider = {{ path = \"allocator-provider\" }}\n\n[patch.crates-io]\nportable-atomic = {{ path = {:?} }}\nzerocopy = {{ path = {:?} }}\n",
            repository.join("3rd/contrib/portable-atomic"),
            repository.join("3rd/contrib/zerocopy"),
        ),
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

pub fn polyasm_entry() -> u32 {
    allocator_provider::library_value()
}
"#,
    )
    .unwrap();
    fs::write(
        dependency.join("Cargo.toml"),
        format!(
            "[package]\nname = \"allocator-provider\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\nwasm-direct-core = {{ path = {:?}, default-features = false, features = [\"alloc\", \"foreign-lang-items\"] }}\n",
            repository.join("crates/wasm-direct-core"),
        ),
    )
    .unwrap();
    fs::write(
        dependency.join("src/lib.rs"),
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

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    library_value()
}

#[inline(never)]
pub fn library_value() -> u32 {
    size_of::<wasm_direct_core::fd::Fd>() as u32 + 38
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
    run_required(&mut build, "mixed-rlib allocator downstream build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_allocator_consumer.poly");
    let mut run = Command::new(env!("CARGO_BIN_EXE_polytime"));
    run.arg("run").arg(&artifact);
    let output =
        run_required(&mut run, "mixed-rlib allocator downstream execution");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "42\n");
}

pub(super) fn a_nested_polyasm_entry_cannot_replace_the_crate_root_entry() {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-nested-entry-owner\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

mod nested {
    #[inline(never)]
    #[unsafe(export_name = "nested_polyasm_entry")]
    pub fn polyasm_entry() -> u32 {
        7
    }
}

#[inline(never)]
#[unsafe(export_name = "root_polyasm_entry")]
pub fn polyasm_entry() -> u32 {
    nested::polyasm_entry() + 35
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
    run_required(&mut build, "nested root-entry ownership build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_nested_entry_owner.poly");
    let module =
        ::polyasm::decode(&fs::read(&artifact).unwrap_or_else(|error| {
            panic!(
                "missing nested-entry artifact {}: {error}",
                artifact.display()
            )
        }))
        .unwrap();
    let entry = &module.functions()[usize::try_from(module.entry()).unwrap()];
    assert_eq!(
        entry.name(),
        "root_polyasm_entry",
        "a nested module's same-named function replaced the crate-root entry",
    );
    assert!(
        module
            .functions()
            .iter()
            .any(|function| function.name() == "nested_polyasm_entry"),
        "the reachable nested function was not retained independently",
    );
}

pub(super) fn a_track_caller_reify_shim_cannot_replace_the_crate_root_entry() {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-reified-entry-owner\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

static REIFIED_ENTRY: fn() -> u32 = polyasm_entry;

#[track_caller]
#[unsafe(export_name = "root_polyasm_entry")]
pub fn polyasm_entry() -> u32 {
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
    run_required(&mut build, "track-caller reified root-entry build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/polyasm_reified_entry_owner.poly");
    let module = ::polyasm::decode(&fs::read(&artifact).unwrap()).unwrap();
    let entry = &module.functions()[usize::try_from(module.entry()).unwrap()];
    assert_eq!(
        entry.name(),
        "root_polyasm_entry",
        "a compiler-generated reify shim replaced its source entry item",
    );
}

pub(super) fn identical_no_mangle_strong_functions_are_rejected_across_crates()
{
    let source = r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn polyasm_strong_function_collision() -> u32 {
    17
}

pub fn polyasm_entry() -> u32 {
    native_endian_dependency::library_value() + polyasm_strong_function_collision()
}
"#;
    let dependency = r#"#![no_std]

#[unsafe(no_mangle)]
pub extern "C" fn polyasm_strong_function_collision() -> u32 {
    17
}

#[inline(never)]
pub fn library_value() -> u32 {
    polyasm_strong_function_collision()
}
"#;
    let build = cargo_build_source_with_dependency(source, dependency);
    assert!(
        !build.output.status.success(),
        "identical cross-crate no_mangle strong functions unexpectedly linked",
    );
    let stderr = String::from_utf8_lossy(&build.output.stderr);
    for fragment in [
        "duplicate strong cross-crate Pulley function definition",
        "polyasm_strong_function_collision",
    ] {
        assert!(
            stderr.contains(fragment),
            "strong function collision diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}

pub(super) fn identical_no_mangle_strong_data_are_rejected_across_crates() {
    let source = r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub static mut POLYASM_STRONG_DATA_COLLISION: u32 = 17;

#[inline(never)]
fn read_collision() -> u32 {
    unsafe { core::ptr::read_volatile(&raw const POLYASM_STRONG_DATA_COLLISION) }
}

pub fn polyasm_entry() -> u32 {
    native_endian_dependency::library_value() + read_collision()
}
"#;
    let dependency = r#"#![no_std]

#[unsafe(no_mangle)]
pub static mut POLYASM_STRONG_DATA_COLLISION: u32 = 17;

#[inline(never)]
pub fn library_value() -> u32 {
    unsafe { core::ptr::read_volatile(&raw const POLYASM_STRONG_DATA_COLLISION) }
}
"#;
    let build = cargo_build_source_with_dependency(source, dependency);
    assert!(
        !build.output.status.success(),
        "identical cross-crate no_mangle strong data unexpectedly linked",
    );
    let stderr = String::from_utf8_lossy(&build.output.stderr);
    for fragment in [
        "duplicate strong cross-crate Pulley data definition",
        "POLYASM_STRONG_DATA_COLLISION",
    ] {
        assert!(
            stderr.contains(fragment),
            "strong data collision diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}

pub(super) fn polyasm_build_scripts_observe_real_target_identity() {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    fs::create_dir(package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-build-script-identity\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n",
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        "#![no_std]\npub fn value() -> u32 { 42 }\n",
    )
    .unwrap();
    fs::write(
        package.join("build.rs"),
        r#"fn main() {
    assert_eq!(std::env::var("TARGET").unwrap(), "polyasm-unknown-unknown");
    assert_eq!(std::env::var("CARGO_CFG_TARGET_ABI").unwrap(), "polyasm");
    assert!(std::env::var_os("CARGO_CFG_TARGET_ENDIAN").is_none());
}
"#,
    )
    .unwrap();

    let output = Command::new("cargo")
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(package.join("target"))
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run build-script identity case: {error}")
        });
    assert!(
        output.status.success(),
        "build script did not observe the real PolyASM target:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
pub(super) fn host_proc_macro_expands_for_a_polyasm_no_std_consumer() {
    let directory = TemporaryDirectory::new();
    let package = directory.path();
    let macro_package = package.join("polyasm-value-macro");
    fs::create_dir_all(package.join("src")).unwrap();
    fs::create_dir_all(macro_package.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-proc-macro-consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"rlib\"]\n\n[dependencies]\npolyasm-value-macro = { path = \"polyasm-value-macro\" }\n",
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        "#![no_std]\n\nuse polyasm_value_macro::polyasm_value;\n\npolyasm_value!();\n\npub fn polyasm_entry() -> u32 { GENERATED_VALUE }\n",
    )
    .unwrap();
    fs::write(
        macro_package.join("Cargo.toml"),
        "[package]\nname = \"polyasm-value-macro\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(
        macro_package.join("src/lib.rs"),
        r#"extern crate proc_macro;

use proc_macro::TokenStream;

#[proc_macro]
pub fn polyasm_value(_input: TokenStream) -> TokenStream {
    "pub const GENERATED_VALUE: u32 = 42;".parse().unwrap()
}
"#,
    )
    .unwrap();

    let output = Command::new("cargo")
        .current_dir(package)
        .args([
            RUST_TOOLCHAIN,
            "build",
            "--offline",
            "--target",
            RUST_TARGET,
            "--target-dir",
        ])
        .arg(package.join("target"))
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run proc-macro consumer case: {error}")
        });
    assert!(
        output.status.success(),
        "host proc_macro did not expand for the PolyASM no_std consumer:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
