use crate::test_support::{
    Command, ENDIAN_DIAGNOSTIC, Output, PathBuf, RUST_TARGET, RUST_TOOLCHAIN,
    TemporaryDirectory, cargo_build_source, cargo_build_source_with_dependency,
    cargo_build_source_with_polyasm, fs,
};

pub(super) fn target_json_cannot_claim_polyasm_abi() {
    let directory = TemporaryDirectory::new();
    let output = Command::new("rustc")
        .args([
            RUST_TOOLCHAIN,
            "--target",
            "wasm32-unknown-unknown",
            "-Zunstable-options",
            "--print",
            "target-spec-json",
        ])
        .output()
        .unwrap_or_else(|error| {
            panic!("could not print reference target JSON: {error}")
        });
    assert!(
        output.status.success(),
        "could not print reference target JSON"
    );
    let mut json = String::from_utf8(output.stdout).unwrap();
    assert!(
        !json.contains("\"abi\":"),
        "reference target already specifies an ABI"
    );
    json.insert_str(json.find('{').unwrap() + 1, "\n  \"abi\": \"polyasm\",");
    let target = directory.path().join("forged-polyasm.json");
    fs::write(&target, json).unwrap();

    let output = Command::new("rustc")
        .args([RUST_TOOLCHAIN, "-Zunstable-options", "--target"])
        .arg(&target)
        .args(["--print", "cfg"])
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run forged target JSON case: {error}")
        });
    assert!(
        !output.status.success(),
        "target JSON unexpectedly claimed the PolyASM ABI"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("reserved for rustc's built-in PolyASM target"),
        "forged target JSON did not use the reserved-ABI diagnostic:\n{stderr}"
    );
}

pub(super) fn polyasm_target_accepts_explicit_byte_orders() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![feature(portable_simd)]
#![no_std]

use core::simd::{Simd, ToBytes};

pub fn explicit_orders(value: u32) -> u32 {
    let little = value.to_le_bytes();
    let big = value.to_be_bytes();
    u32::from_le_bytes(little) ^ u32::from_be_bytes(big)
}

pub fn explicit_simd_orders(value: Simd<u32, 2>) -> Simd<u8, 8> {
    value.to_le_bytes() ^ value.to_be_bytes()
}

pub fn explicit_simd_decode(bytes: Simd<u8, 8>) -> Simd<u32, 2> {
    Simd::<u32, 2>::from_le_bytes(bytes) ^ Simd::<u32, 2>::from_be_bytes(bytes)
}
"#;
    let output = cargo_build_source(&root, source);
    assert!(
        output.status.success(),
        "explicit endian package failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(super) fn polyasm_target_accepts_core_native_endian_internals() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

pub fn core_byte_algorithms(bytes: &[u8], needle: u8) -> bool {
    bytes.is_ascii() && bytes.contains(&needle)
}
"#;
    let output = cargo_build_source(&root, source);
    assert!(
        output.status.success(),
        "public core APIs backed by sysroot-native byte operations failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(super) fn polyasm_target_accepts_ordinary_raw_pointers() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

pub fn ordinary_raw_pointer() -> i32 {
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c
}
"#;
    let output = cargo_build_source(&root, source);
    assert!(
        output.status.success(),
        "ordinary raw-pointer package failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(super) fn polyasm_target_accepts_endian_neutral_byte_storage_casts() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU8, Ordering},
};

pub unsafe fn atomic_u8_view(pointer: *mut u8) -> u8 {
    unsafe { (&*(pointer as *mut AtomicU8)).load(Ordering::Relaxed) }
}

pub unsafe fn assume_initialized<const N: usize>(
    bytes: &[MaybeUninit<u8>; N],
) -> [u8; N] {
    unsafe { *(bytes as *const [MaybeUninit<u8>; N] as *const [u8; N]) }
}

pub fn endian_neutral_byte_identity(value: u8) -> u8 {
    value
}

pub fn endian_neutral_value_identity(value: u32) -> u32 {
    value
}
"#;
    let output = cargo_build_source(&root, source);
    assert!(
        output.status.success(),
        "endian-neutral byte-storage package failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(super) fn polyasm_target_rejects_every_native_or_unspecified_byte_conversion()
 {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cases = [
        (
            "to_ne_bytes",
            r#"#![no_std]
pub fn forbidden(value: u32) -> [u8; 4] { value.to_ne_bytes() }
"#,
            "value.to_ne_bytes()",
        ),
        (
            "from_ne_bytes",
            r#"#![no_std]
pub fn forbidden(bytes: [u8; 4]) -> u32 { u32::from_ne_bytes(bytes) }
"#,
            "u32::from_ne_bytes(bytes)",
        ),
        (
            "byte_transmute",
            r#"#![no_std]
pub fn forbidden(value: u32) -> [u8; 4] {
    unsafe { core::mem::transmute::<u32, [u8; 4]>(value) }
}
"#,
            "transmute::<u32, [u8; 4]>(value)",
        ),
        (
            "byte_pointer_cast",
            r#"#![no_std]
pub fn forbidden(value: &u32) -> u8 {
    let scalar = value as *const u32;
    let bytes = scalar as *const u8;
    unsafe { *bytes }
}
"#,
            "*bytes",
        ),
        (
            "byte_array_pointer_cast",
            r#"#![no_std]
pub fn forbidden(bytes: &[u8; 4]) -> u32 {
    unsafe { *(bytes as *const [u8; 4] as *const u32) }
}
"#,
            "as *const u32",
        ),
        (
            "signed_byte_transmute",
            r#"#![no_std]
pub fn forbidden(value: u32) -> [i8; 4] {
    unsafe { core::mem::transmute(value) }
}
"#,
            "core::mem::transmute(value)",
        ),
        (
            "byte_tuple_transmute",
            r#"#![no_std]
pub fn forbidden(value: u32) -> (u8, i8, u8, i8) {
    unsafe { core::mem::transmute(value) }
}
"#,
            "core::mem::transmute(value)",
        ),
        (
            "byte_simd_transmute",
            r#"#![feature(portable_simd)]
#![no_std]
use core::simd::Simd;
pub fn forbidden(value: u32) -> Simd<i8, 4> {
    unsafe { core::mem::transmute(value) }
}
"#,
            "core::mem::transmute(value)",
        ),
        (
            "byte_struct_transmute",
            r#"#![no_std]
pub struct Bytes(u8, i8, u8, i8);
pub fn forbidden(value: u32) -> Bytes {
    unsafe { core::mem::transmute(value) }
}
"#,
            "core::mem::transmute(value)",
        ),
        (
            "simd_to_ne_bytes",
            r#"#![feature(portable_simd)]
#![no_std]
use core::simd::{Simd, ToBytes};
pub fn forbidden(value: Simd<u32, 2>) -> Simd<u8, 8> {
    value.to_ne_bytes()
}
"#,
            "value.to_ne_bytes()",
        ),
        (
            "union_byte_observation_forward",
            r#"#![no_std]
union WordBytes { word: u32, bytes: [i8; 4] }
pub unsafe fn forbidden(value: u32) -> [i8; 4] {
    let value = WordBytes { word: value };
    unsafe { value.bytes }
}
"#,
            "value.bytes",
        ),
        (
            "union_byte_observation_reverse",
            r#"#![no_std]
union WordBytes { word: u32, bytes: [i8; 4] }
pub unsafe fn forbidden_reverse(bytes: [i8; 4]) -> u32 {
    let value = WordBytes { bytes };
    unsafe { value.word }
}
"#,
            "value.word",
        ),
        (
            "slice_align_to_bytes_forward",
            r#"#![no_std]
pub unsafe fn forbidden(values: &[u32]) -> &[u8] {
    unsafe { values.align_to::<u8>() }.1
}
"#,
            "align_to::<u8>()",
        ),
        (
            "slice_align_to_bytes_reverse",
            r#"#![no_std]
pub unsafe fn forbidden_reverse(values: &[i8]) -> &[u32] {
    unsafe { values.align_to::<u32>() }.1
}
"#,
            "align_to::<u32>()",
        ),
        (
            "address_aggregate_byte_pointer_forward",
            r#"#![no_std]
struct Address { value: usize }
pub unsafe fn forbidden(value: &u32) -> i8 {
    let address = Address { value: value as *const u32 as usize };
    let bytes = address.value as *const i8;
    unsafe { *bytes }
}
"#,
            "*bytes",
        ),
        (
            "address_aggregate_byte_pointer_reverse",
            r#"#![no_std]
struct Address { value: usize }
pub unsafe fn forbidden_reverse(value: &[i8; 4]) -> u32 {
    let address = Address { value: value as *const [i8; 4] as usize };
    let scalar = address.value as *const u32;
    unsafe { *scalar }
}
"#,
            "*scalar",
        ),
        (
            "byte_pointer_core_read",
            r#"#![no_std]
pub unsafe fn read(value: &u32) -> i8 {
    let bytes = value as *const u32 as *const i8;
    unsafe { core::ptr::read(bytes) }
}
"#,
            "core::ptr::read(bytes)",
        ),
        (
            "byte_pointer_core_read_unaligned",
            r#"#![no_std]
pub unsafe fn read_unaligned(value: &u32) -> i8 {
    let bytes = value as *const u32 as *const i8;
    unsafe { core::ptr::read_unaligned(bytes) }
}
"#,
            "core::ptr::read_unaligned(bytes)",
        ),
        (
            "byte_pointer_core_copy",
            r#"#![no_std]
pub unsafe fn copy(value: &u32, output: &mut i8) {
    let bytes = value as *const u32 as *const i8;
    unsafe { core::ptr::copy_nonoverlapping(bytes, output, 1) }
}
"#,
            "core::ptr::copy_nonoverlapping(bytes, output, 1)",
        ),
        (
            "byte_pointer_indirect_call",
            r#"#![no_std]
pub unsafe fn forbidden(value: &u32, reader: unsafe fn(*const i8) -> i8) -> i8 {
    let bytes = value as *const u32 as *const i8;
    unsafe { reader(bytes) }
}
"#,
            "reader(bytes)",
        ),
        (
            "byte_pointer_escape",
            r#"#![no_std]
pub fn forbidden(value: &u32) -> *const i8 {
    value as *const u32 as *const i8
}
"#,
            "as *const i8",
        ),
    ];
    for (name, source, source_token) in cases {
        let output = cargo_build_source(&root, source);
        assert!(
            !output.status.success(),
            "{name} unexpectedly compiled for {RUST_TARGET}",
        );
        assert_one_endian_diagnostic(name, &output, source_token);
    }
}

pub(super) fn polyasm_target_rejects_native_endian_even_when_lints_are_capped()
{
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("direct-native-endian.rs");
    fs::write(
        &source,
        "#![no_std]\npub fn forbidden(value: u32) -> [u8; 4] { value.to_ne_bytes() }\n",
    )
    .unwrap();

    let mut command = Command::new("rustc");
    command
        .args([
            RUST_TOOLCHAIN,
            "--crate-name",
            "direct_native_endian",
            "--crate-type",
            "rlib",
            "--target",
            RUST_TARGET,
            "--cap-lints",
            "allow",
            "--out-dir",
        ])
        .arg(directory.path())
        .arg(&source)
        .env_remove("CARGO_CRATE_NAME")
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_PRIMARY_PACKAGE");
    let output = command.output().unwrap_or_else(|error| {
        panic!("could not run direct PolyASM rustc: {error}")
    });
    assert!(
        !output.status.success(),
        "--cap-lints allow unexpectedly bypassed the PolyASM endian rule",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(ENDIAN_DIAGNOSTIC),
        "direct rustc did not use the dedicated endian diagnostic:\n{stderr}",
    );
}

pub(super) fn polyasm_target_rejects_forged_builtin_cfgs() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("forged-cfg.rs");
    fs::write(&source, "#![no_std]\npub fn value() -> u32 { 42 }\n").unwrap();

    for cfg in [
        "target_endian=\"little\"",
        "target_endian=\"big\"",
        "getrandom_backend=\"wasm_js\"",
    ] {
        let output = Command::new("rustc")
            .args([
                RUST_TOOLCHAIN,
                "--crate-name",
                "forged_cfg",
                "--crate-type",
                "rlib",
                "--target",
                RUST_TARGET,
                "--cfg",
                cfg,
                "--out-dir",
            ])
            .arg(directory.path())
            .arg(&source)
            .output()
            .unwrap_or_else(|error| {
                panic!("could not run PolyASM cfg rejection: {error}")
            });
        assert!(
            !output.status.success(),
            "forged builtin cfg {cfg:?} unexpectedly compiled"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not permitted"),
            "forged cfg {cfg:?} did not fail with a hard diagnostic:\n{stderr}"
        );
    }
}

pub(super) fn polyasm_final_images_reject_dynamic_dependency_preference() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("prefer-dynamic.rs");
    fs::write(&source, "#![no_std]\npub fn value() -> u32 { 42 }\n").unwrap();

    for crate_type in ["bin", "cdylib"] {
        let output = Command::new("rustc")
            .args([
                RUST_TOOLCHAIN,
                "--crate-name",
                "prefer_dynamic",
                "--crate-type",
                crate_type,
                "--target",
                RUST_TARGET,
                "-Cprefer-dynamic",
                "--out-dir",
            ])
            .arg(directory.path())
            .arg(&source)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "could not run {crate_type} dynamic-link rejection: {error}"
                )
            });
        assert!(
            !output.status.success(),
            "PolyASM {crate_type} unexpectedly accepted dynamic dependency preference"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("final images link only static target archives"),
            "{crate_type} dynamic-link rejection did not use the dedicated diagnostic:\n{stderr}"
        );
    }
}

pub(super) fn polyasm_target_rejects_non_cranelift_codegen_backends() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("wrong-backend.rs");
    fs::write(&source, "#![no_std]\npub fn value() -> u32 { 42 }\n").unwrap();

    let output = Command::new("rustc")
        .args([
            RUST_TOOLCHAIN,
            "--crate-name",
            "wrong_backend",
            "--crate-type",
            "rlib",
            "--target",
            RUST_TARGET,
            "-Zcodegen-backend=llvm",
            "--out-dir",
        ])
        .arg(directory.path())
        .arg(&source)
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run codegen-backend rejection: {error}")
        });
    assert!(
        !output.status.success(),
        "PolyASM unexpectedly accepted a non-Cranelift codegen backend"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .contains("PolyASM target requires the Cranelift codegen backend"),
        "backend rejection did not use the dedicated diagnostic:\n{stderr}"
    );
}

pub(super) fn staged_api_cannot_bypass_polyasm_endian_rule() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("forged-staged-api.rs");
    fs::write(
        &source,
        "#![feature(staged_api)]\n#![stable(feature = \"forged\", since = \"1.0.0\")]\n#![no_std]\n#[stable(feature = \"forged\", since = \"1.0.0\")]\npub fn forbidden(value: u32) -> [u8; 4] { value.to_ne_bytes() }\n",
    )
    .unwrap();

    let output = Command::new("rustc")
        .args([
            RUST_TOOLCHAIN,
            "--crate-name",
            "forged_staged_api",
            "--crate-type",
            "rlib",
            "--target",
            RUST_TARGET,
            "--out-dir",
        ])
        .arg(directory.path())
        .arg(&source)
        .env("RUSTC_BOOTSTRAP", "1")
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run staged-api bypass case: {error}")
        });
    assert!(
        !output.status.success(),
        "staged_api unexpectedly bypassed the PolyASM endian rule"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(ENDIAN_DIAGNOSTIC),
        "staged_api bypass did not reach the endian diagnostic:\n{stderr}"
    );
}

pub(super) fn linked_rustc_preserves_vt_color_for_polyasm_target_diagnostics() {
    let directory = TemporaryDirectory::new();
    let source = directory.path().join("direct-vt-diagnostic.rs");
    fs::write(
        &source,
        "#![no_std]\npub fn forbidden(value: u32) -> [u8; 4] { value.to_ne_bytes() }\n",
    )
    .unwrap();

    let output = Command::new("rustc")
        .args([
            RUST_TOOLCHAIN,
            "--crate-name",
            "direct_vt_diagnostic",
            "--crate-type",
            "rlib",
            "--target",
            RUST_TARGET,
            "--color",
            "always",
            "--out-dir",
        ])
        .arg(directory.path())
        .arg(&source)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .output()
        .unwrap_or_else(|error| {
            panic!("could not run linked PolyASM rustc directly: {error}")
        });
    assert!(
        !output.status.success(),
        "the intentional direct target error unexpectedly compiled",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for fragment in [
        "\u{1b}[",
        ENDIAN_DIAGNOSTIC,
        "direct-vt-diagnostic.rs",
        "value.to_ne_bytes()",
    ] {
        assert!(
            stderr.contains(fragment),
            "direct linked-rustc diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}

pub(super) fn polyasm_target_rejects_native_endian_in_dependencies() {
    let cases = [
        (
            "dependency_encode",
            r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    let value = 0x0102_0304;
    native_endian_dependency::encode(value)
}
"#,
            r#"#![no_std]

#[inline(never)]
pub fn encode(value: u32) -> u32 {
    u32::from_le_bytes(value.to_ne_bytes())
}
"#,
            "value.to_ne_bytes()",
        ),
        (
            "dependency_decode",
            r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    let value = 0x0102_0304;
    native_endian_dependency::decode(value)
}
"#,
            r#"#![no_std]

#[inline(never)]
pub fn decode(value: u32) -> u32 {
    u32::from_ne_bytes(value.to_le_bytes())
}
"#,
            "u32::from_ne_bytes(value.to_le_bytes())",
        ),
    ];
    for (name, source, dependency, source_token) in cases {
        let build = cargo_build_source_with_dependency(source, dependency);
        assert!(
            !build.output.status.success(),
            "{name} unexpectedly compiled",
        );
        assert_one_endian_diagnostic(name, &build.output, source_token);
    }
}

fn assert_one_endian_diagnostic(
    operation: &str,
    output: &Output,
    source_token: &str,
) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.matches(ENDIAN_DIAGNOSTIC).count(),
        1,
        "{operation} did not produce exactly one dedicated endian diagnostic:\n{stderr}",
    );
    assert!(
        stderr.contains(source_token),
        "{operation} did not diagnose its own source operation {source_token:?}:\n{stderr}",
    );
}

pub(super) fn polyasm_target_rejects_unspecified_byte_casts_in_dependencies() {
    let source = r#"#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

pub fn polyasm_entry() -> u32 {
    native_endian_dependency::forbidden(0x0102_0304)[0] as u32
}
"#;
    let dependency = r#"#![no_std]

pub fn forbidden(value: u32) -> [u8; 4] {
    unsafe { core::mem::transmute::<u32, [u8; 4]>(value) }
}
"#;
    let build = cargo_build_source_with_dependency(source, dependency);
    assert!(
        !build.output.status.success(),
        "unspecified byte cast in a dependency unexpectedly compiled",
    );
    let stderr = String::from_utf8_lossy(&build.output.stderr);
    assert!(
        stderr.contains(ENDIAN_DIAGNOSTIC),
        "dependency byte cast did not use the dedicated endian diagnostic:\n{stderr}",
    );
}

pub(super) fn polyasm_target_reports_dedicated_always_diagnostic() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

use polyasm::property::{EBPF, arch, require_always};

fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

pub fn require_ebpf() {
    require_always::<EBPF, arch::Ebpf, _>(scale);
}
"#;
    let output = cargo_build_source_with_polyasm(&root, source);
    assert!(
        !output.status.success(),
        "an impossible eBPF Always bound unexpectedly compiled",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("\u{1b}["),
        "--color always diagnostic did not use an ANSI CSI sequence:\n{stderr}",
    );
    for fragment in [
        "error[E0277]",
        "PolyASM cannot prove `Always<EBPF, Ebpf>`",
        "this code does not satisfy the requested PolyASM property",
        "floating-point values are not admitted by the eBPF/XDP/P4 integer subset",
        "the compiler derives `Always` for each statement, closure, and function",
    ] {
        assert!(
            stderr.contains(fragment),
            "target diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}

pub(super) fn polyasm_target_reports_unsound_negative_always_diagnostic() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

use polyasm::property::{EBPF, arch, require_not_always};

fn add() -> u32 {
    20_u32 + 22_u32
}

pub fn reject_unsound_negative_evidence() {
    require_not_always::<EBPF, arch::Ebpf, _>(add);
}
"#;
    let output = cargo_build_source_with_polyasm(&root, source);
    assert!(
        !output.status.success(),
        "an unsound negative eBPF Always bound unexpectedly compiled",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("\u{1b}["),
        "--color always negative diagnostic did not use an ANSI CSI sequence:\n{stderr}",
    );
    for fragment in [
        "error[E0277]",
        "PolyASM cannot prove `NotAlways<EBPF, Ebpf>`",
        "this code has no compiler-issued negative property evidence",
        "the normalized callable body satisfies the requested property, so negative evidence would be unsound",
    ] {
        assert!(
            stderr.contains(fragment),
            "negative target diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}

pub(super) fn polyasm_target_reports_dedicated_inconclusive_always_diagnostics()
{
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = r#"#![no_std]

use polyasm::property::{EBPF, arch, require_always, require_not_always};

fn unresolved_external_body() -> u32 {
    core::hint::black_box(42)
}

pub fn reject_inconclusive_evidence() {
    require_always::<EBPF, arch::Ebpf, _>(unresolved_external_body);
    require_not_always::<EBPF, arch::Ebpf, _>(unresolved_external_body);
}
"#;
    let output = cargo_build_source_with_polyasm(&root, source);
    assert!(
        !output.status.success(),
        "inconclusive eBPF evidence unexpectedly compiled",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for fragment in [
        "error[E0277]",
        "PolyASM cannot prove `Always<EBPF, Ebpf>`",
        "PolyASM cannot prove `NotAlways<EBPF, Ebpf>`",
        "only an owner-local free function can be resolved before owner type checking",
    ] {
        assert!(
            stderr.contains(fragment),
            "inconclusive target diagnostic is missing {fragment:?}:\n{stderr}",
        );
    }
}
