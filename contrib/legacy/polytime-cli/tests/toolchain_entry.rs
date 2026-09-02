use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const ALLOCATOR_SENTINEL: &str = "__rust_no_alloc_shim_is_unstable_v2";
const RUST_ALLOC: &str = "__rust_alloc";
const RUST_TARGET: &str = "polyasm-unknown-unknown";
const RUST_TOOLCHAIN: &str = "+polyasm-stage1";

#[test]
fn link_dead_code_keeps_one_hidden_source_entry_and_closes_dependency_symbols()
{
    let directory = TemporaryDirectory::new();
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let package = directory.path();
    let dependency = package.join("toolchain-entry-dependency");
    let target = package.join("target");
    fs::create_dir(package.join("src")).unwrap();
    fs::create_dir_all(dependency.join("src")).unwrap();
    fs::write(
        package.join("Cargo.toml"),
        format!(
            "[package]\nname = \"toolchain-entry-root\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\npolyasm = {{ path = {:?}, default-features = false }}\ntoolchain-entry-dependency = {{ path = \"toolchain-entry-dependency\" }}\n",
            repository.join("contrib/polyasm"),
        ),
    )
    .unwrap();
    fs::write(
        package.join("src/lib.rs"),
        r#"#![no_std]

use core::panic::PanicInfo;
use polyasm::property::{EBPF, arch, require_not_always};

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

#[inline(never)]
fn ordinary_no_fragment(value: u32) -> u128 {
    u128::from(value).wrapping_add(1)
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
    require_not_always::<EBPF, arch::Ebpf, _>(move || ordinary_no_fragment(value));
}

pub fn polyasm_entry() -> u32 {
    register_ordinary_no_fragment();
    register_zero_no_fragment();
    register_capturing_no_fragment(5);
    toolchain_entry_dependency::library_value()
        + toolchain_entry_dependency::allocator_probe() as u32
        + 19
}
"#,
    )
    .unwrap();
    fs::write(
        dependency.join("Cargo.toml"),
        concat!(
            "[package]\n",
            "name = \"toolchain-entry-dependency\"\n",
            "version = \"0.0.0\"\n",
            "edition = \"2024\"\n\n",
            "[lib]\n",
            "crate-type = [\"rlib\"]\n",
        ),
    )
    .unwrap();
    fs::write(
        dependency.join("src/lib.rs"),
        r#"#![no_std]

extern crate alloc;

use core::{
    alloc::{GlobalAlloc, Layout},
    mem::MaybeUninit,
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

static SOURCE: [u8; 64] = [3; 64];

#[inline(never)]
unsafe fn copy_bytes(destination: *mut u8, source: *const u8, count: usize) {
    unsafe { ptr::copy_nonoverlapping(source, destination, count) }
}

#[inline(never)]
unsafe fn copied_edge_sum(count: usize) -> u32 {
    let mut output = MaybeUninit::<[u8; 64]>::uninit();
    unsafe { copy_bytes(output.as_mut_ptr().cast(), SOURCE.as_ptr(), count) };
    let output = unsafe { output.assume_init() };
    u32::from(output[0]) + u32::from(output[63])
}

#[inline(never)]
unsafe fn fill_bytes(destination: *mut u8, value: u8, count: usize) {
    unsafe { ptr::write_bytes(destination, value, count) }
}

#[inline(never)]
unsafe fn filled_edge_sum(count: usize, value: u8) -> u32 {
    let mut output = MaybeUninit::<[u8; 64]>::uninit();
    unsafe { fill_bytes(output.as_mut_ptr().cast(), value, count) };
    let output = unsafe { output.assume_init() };
    u32::from(output[0]) + u32::from(output[63])
}

#[inline(never)]
pub fn allocator_probe() -> usize {
    let layout = unsafe { Layout::from_size_align_unchecked(8, 8) };
    unsafe { alloc::alloc::alloc(layout) as usize }
}

#[inline(never)]
pub fn polyasm_entry() -> u32 {
    7
}

#[inline(never)]
pub fn library_value() -> u32 {
    polyasm_entry() + unsafe { copied_edge_sum(64) } + unsafe { filled_edge_sum(64, 5) }
}
"#,
    )
    .unwrap();

    let arguments = [
        RUST_TOOLCHAIN,
        "rustc",
        "--offline",
        "--release",
        "--target",
        RUST_TARGET,
        "--target-dir",
    ];
    let rustc_arguments = ["--", "-Clink-dead-code", "-Csave-temps"];
    assert_eq!(
        &rustc_arguments[..2],
        ["--", "-Clink-dead-code"],
        "the entry regression must exercise eager link-dead-code collection",
    );
    let mut build = Command::new("cargo");
    build
        .current_dir(package)
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS")
        .args(arguments)
        .arg(&target)
        .args(rustc_arguments);
    run_required(&mut build, "link-dead-code PolyASM cdylib build");

    let artifact = target
        .join(RUST_TARGET)
        .join("release/toolchain_entry_root.poly");
    let module =
        ::polyasm::decode(&fs::read(&artifact).unwrap_or_else(|error| {
            panic!(
                "missing final PolyASM image {}: {error}",
                artifact.display()
            )
        }))
        .unwrap();
    let section = module
        .sections()
        .iter()
        .find(|section| {
            section.standardized_kind()
                == Some(::polyasm::SectionKind::PolytimeExecutable)
        })
        .expect("final image has no PolyASM executable section");
    let executable = ::polyasm::executable::decode(section).unwrap();
    let private_objects = files_below(&target)
        .into_iter()
        .filter_map(|path| {
            let bytes = fs::read(&path).unwrap();
            decode_private_object(&bytes)
                .unwrap_or_else(|error| {
                    panic!(
                        "invalid private PolyASM object {}: {error}",
                        path.display()
                    )
                })
                .map(|object| (path, object))
        })
        .collect::<Vec<_>>();
    let allocator_objects = private_objects
        .iter()
        .filter(|(_, object)| object.crate_name.ends_with(".allocator"))
        .collect::<Vec<_>>();
    assert_eq!(
        allocator_objects.len(),
        1,
        "the dependency-selected allocator did not produce one private allocator object: {allocator_objects:?}",
    );
    let allocator_sentinels = allocator_objects[0]
        .1
        .functions
        .iter()
        .filter(|function| {
            is_internal_symbol(&function.name, ALLOCATOR_SENTINEL)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        allocator_sentinels.len(),
        1,
        "the private allocator object has the wrong sentinel count: {allocator_sentinels:?}",
    );
    assert_eq!(
        allocator_sentinels[0].linkage,
        PrivateLinkage::Export,
        "the private allocator sentinel is not an exported linker root",
    );
    assert!(
        allocator_sentinels[0].defined,
        "the private allocator sentinel has no definition",
    );
    assert_eq!(
        allocator_sentinels[0].callable_kind,
        PrivateCallableKind::Function,
        "the private allocator definition lost its explicit callable kind",
    );
    let private_callable =
        |needle: &str, direct: bool, kind: PrivateCallableKind| {
            let matches = private_objects
                .iter()
                .flat_map(|(_, object)| object.functions.iter())
                .filter(|function| {
                    function.defined
                        && function.callable_kind == kind
                        && if direct {
                            is_direct_source_function(&function.name, needle)
                        } else {
                            function.name.contains(needle)
                        }
                })
                .collect::<Vec<_>>();
            assert_eq!(
                matches.len(),
                1,
                "private callable {needle} has no unique {kind:?} definition: {matches:?}",
            );
            matches[0].name.clone()
        };
    let ordinary_name = private_callable(
        "ordinary_no_fragment",
        true,
        PrivateCallableKind::Function,
    );
    let zero_name = private_callable(
        "register_zero_no_fragment",
        false,
        PrivateCallableKind::Closure,
    );
    let capturing_name = private_callable(
        "register_capturing_no_fragment",
        false,
        PrivateCallableKind::Closure,
    );
    for (name, kind) in [
        (ordinary_name, ::polyasm::AlwaysScopeKind::Function),
        (zero_name, ::polyasm::AlwaysScopeKind::Closure),
        (capturing_name, ::polyasm::AlwaysScopeKind::Closure),
    ] {
        let matches = module
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, function)| function.name() == name)
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "linked public image lost exact POBJ callable {name}: {matches:?}",
        );
        let (index, function) = matches[0];
        assert_eq!(
            function.code(),
            &[::polyasm::Instruction::portable_fallback(index as u32)],
            "linked no-fragment callable {name} is not its self fallback",
        );
        let roots = function
            .always_scopes()
            .iter()
            .filter(|scope| {
                scope.block() == u32::MAX && scope.instruction() == u32::MAX
            })
            .collect::<Vec<_>>();
        assert_eq!(roots.len(), 1, "linked callable {name} has no unique root");
        assert_eq!(
            roots[0].kind(),
            kind,
            "linked callable {name} disagrees with its exact POBJ kind",
        );
    }
    let entry =
        &executable.functions()[usize::try_from(executable.entry()).unwrap()];
    assert!(
        is_direct_source_function(entry.name(), "polyasm_entry")
            && entry.name().contains("toolchain_entry_root"),
        "the final entry is not the plain crate-root source item: {}",
        entry.name(),
    );
    assert_eq!(
        entry.linkage(),
        ::polyasm::executable::Linkage::Hidden,
        "the compiler-selected source entry was internalized or exported",
    );

    let source_entries = executable
        .functions()
        .iter()
        .filter(|function| {
            is_direct_source_function(function.name(), "polyasm_entry")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        source_entries.len(),
        2,
        "the reachable root and dependency entries were not retained independently: {source_entries:?}",
    );
    let dependency_entry = source_entries
        .iter()
        .find(|function| function.name().contains("toolchain_entry_dependency"))
        .expect("the reachable dependency entry was pruned");
    assert_ne!(
        dependency_entry.name(),
        entry.name(),
        "the dependency crate's entry became executable authority",
    );
    assert_eq!(
        dependency_entry.linkage(),
        ::polyasm::executable::Linkage::Hidden,
        "the dependency entry escaped hidden Rust linkage",
    );

    assert_internal_function_count(
        &executable,
        ALLOCATOR_SENTINEL,
        1,
        Some(::polyasm::executable::Linkage::Export),
    );
    assert_internal_function_count(
        &executable,
        RUST_ALLOC,
        1,
        // The compiler-generated allocator wrapper is an exported symbolic
        // closure root. Linkage in the closed image is audit metadata and is
        // never runtime lookup authority.
        Some(::polyasm::executable::Linkage::Export),
    );
    for pruned in [
        "__rust_alloc_zeroed",
        "__rust_dealloc",
        "__rust_realloc",
        "__rdl_alloc",
        "__rdl_alloc_zeroed",
        "__rdl_dealloc",
        "__rdl_realloc",
    ] {
        assert_internal_function_count(&executable, pruned, 0, None);
    }

    let memcpy = executable
        .functions()
        .iter()
        .filter(|function| function.name() == "__polyasm_internal_memcpy")
        .collect::<Vec<_>>();
    assert_eq!(
        memcpy.len(),
        1,
        "the dependency-origin compiler memcpy helper was not coalesced exactly once: {memcpy:?}",
    );
    assert_eq!(
        memcpy[0].linkage(),
        ::polyasm::executable::Linkage::Local,
        "the compiler-reserved memcpy helper escaped local linkage",
    );
    let memcpy_instructions = memcpy[0].instructions().collect::<Vec<_>>();
    for (opcode, expected) in [
        (::polyasm::executable::Opcode::Zext32, 6),
        (::polyasm::executable::Opcode::XLoad64LeZ, 9),
        (::polyasm::executable::Opcode::XStore64LeZ, 9),
        (::polyasm::executable::Opcode::XLoad8U32Z, 1),
        (::polyasm::executable::Opcode::XStore8Z, 1),
        (::polyasm::executable::Opcode::BrIfXugteq32U8, 2),
        (::polyasm::executable::Opcode::BrIf, 5),
    ] {
        assert_eq!(
            memcpy_instructions
                .iter()
                .filter(|instruction| instruction.opcode() == opcode)
                .count(),
            expected,
            "the compiler memcpy helper lost its bounded 64/8/1-byte shape: {memcpy_instructions:?}",
        );
    }
    assert!(
        memcpy[0].relocations().is_empty(),
        "the closed memcpy helper unexpectedly calls outside itself",
    );

    let memset = executable
        .functions()
        .iter()
        .filter(|function| function.name() == "__polyasm_internal_memset")
        .collect::<Vec<_>>();
    assert_eq!(
        memset.len(),
        1,
        "the dependency-origin compiler memset helper was not coalesced exactly once: {memset:?}",
    );
    assert_eq!(
        memset[0].linkage(),
        ::polyasm::executable::Linkage::Local,
        "the compiler-reserved memset helper escaped local linkage",
    );
    let memset_instructions = memset[0].instructions().collect::<Vec<_>>();
    for (opcode, expected) in [
        (::polyasm::executable::Opcode::Zext32, 3),
        (::polyasm::executable::Opcode::XLoad64LeZ, 0),
        (::polyasm::executable::Opcode::XStore64LeZ, 9),
        (::polyasm::executable::Opcode::XLoad8U32Z, 0),
        (::polyasm::executable::Opcode::XStore8Z, 1),
        (::polyasm::executable::Opcode::BrIfXugteq32U8, 2),
        (::polyasm::executable::Opcode::BrIf, 4),
    ] {
        assert_eq!(
            memset_instructions
                .iter()
                .filter(|instruction| instruction.opcode() == opcode)
                .count(),
            expected,
            "the compiler memset helper lost its bounded 64/8/1-byte shape: {memset_instructions:?}",
        );
    }
    assert!(
        memset[0].relocations().is_empty(),
        "the closed memset helper unexpectedly calls outside itself",
    );
    for absent in ["__polyasm_internal_memcmp", "__polyasm_internal_memmove"] {
        assert!(
            executable
                .functions()
                .iter()
                .all(|function| function.name() != absent),
            "unused compiler-reserved helper {absent} survived final reachability",
        );
    }
    let helper_index = executable
        .functions()
        .iter()
        .position(|function| function.name() == "__polyasm_internal_memcpy")
        .unwrap() as u32;
    let helper_relocations = executable
        .functions()
        .iter()
        .flat_map(|function| function.relocations())
        .filter(|relocation| relocation.name() == "__polyasm_internal_memcpy")
        .collect::<Vec<_>>();
    assert!(
        !helper_relocations.is_empty(),
        "the reachable program lost every memcpy relocation",
    );
    assert!(
        helper_relocations.iter().all(|relocation| {
            relocation.target()
                == ::polyasm::executable::RelocationTarget::Function
                && relocation.target_index() == helper_index
        }),
        "a memcpy call was not closed to the one coalesced helper: {helper_relocations:?}",
    );

    let memset_index = executable
        .functions()
        .iter()
        .position(|function| function.name() == "__polyasm_internal_memset")
        .unwrap() as u32;
    let memset_relocations = executable
        .functions()
        .iter()
        .flat_map(|function| function.relocations())
        .filter(|relocation| relocation.name() == "__polyasm_internal_memset")
        .collect::<Vec<_>>();
    assert!(
        !memset_relocations.is_empty(),
        "the reachable program lost every memset relocation",
    );
    assert!(
        memset_relocations.iter().all(|relocation| {
            relocation.target()
                == ::polyasm::executable::RelocationTarget::Function
                && relocation.target_index() == memset_index
        }),
        "a memset call was not closed to the one coalesced helper: {memset_relocations:?}",
    );

    let mut run = Command::new(env!("CARGO_BIN_EXE_polytime"));
    run.arg("run").arg(&artifact);
    let output = run_required(&mut run, "link-dead-code final image execution");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "42\n");
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PrivateCallableKind {
    Unknown,
    Function,
    Closure,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PrivateLinkage {
    Import,
    Local,
    Hidden,
    Preemptible,
    Export,
}

impl PrivateLinkage {
    fn from_byte(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Import,
            1 => Self::Local,
            2 => Self::Hidden,
            3 => Self::Preemptible,
            4 => Self::Export,
            _ => return None,
        })
    }
}

#[derive(Debug)]
struct PrivateFunction {
    callable_kind: PrivateCallableKind,
    defined: bool,
    linkage: PrivateLinkage,
    name: String,
}

#[derive(Debug)]
struct PrivateObject {
    crate_name: String,
    functions: Vec<PrivateFunction>,
}

fn decode_private_object(
    bytes: &[u8],
) -> Result<Option<PrivateObject>, String> {
    if !bytes.starts_with(b"POBJ") {
        return Ok(None);
    }
    let mut reader = PrivateReader::new(bytes);
    if reader.bytes(4)? != b"POBJ" || reader.u16()? != 9 || reader.u16()? != 0 {
        return Err("unsupported compiler-private object header".to_owned());
    }
    let crate_name = reader.string()?;
    reader.optional_string()?;
    for _ in 0..reader.count()? {
        reader.string()?;
    }
    for _ in 0..reader.count()? {
        reader.string()?;
        reader.string()?;
    }
    let mut functions = Vec::new();
    for _ in 0..reader.count()? {
        let name = reader.string()?;
        let linkage = PrivateLinkage::from_byte(reader.byte()?)
            .ok_or_else(|| format!("invalid private linkage for {name}"))?;
        reader.byte()?;
        let flags = reader.u16()?;
        if flags & !0b111 != 0 {
            return Err(format!("unknown private function flags for {name}"));
        }
        let callable_kind = match flags & 0b110 {
            0 => PrivateCallableKind::Unknown,
            0b010 => PrivateCallableKind::Function,
            0b100 => PrivateCallableKind::Closure,
            _ => {
                return Err(format!(
                    "conflicting private callable flags for {name}"
                ));
            }
        };
        reader.u32()?;
        reader.skip_abi()?;
        reader.skip_abi()?;
        let defined = reader.optional_blob()?;
        reader.skip_relocations()?;
        functions.push(PrivateFunction {
            callable_kind,
            defined,
            linkage,
            name,
        });
    }
    Ok(Some(PrivateObject {
        crate_name,
        functions,
    }))
}

struct PrivateReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PrivateReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn blob(&mut self) -> Result<&'a [u8], String> {
        let length = self.u32()? as usize;
        self.bytes(length)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.bytes(1)?[0])
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| "truncated compiler-private object".to_owned())?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn count(&mut self) -> Result<usize, String> {
        Ok(self.u32()? as usize)
    }

    fn optional_blob(&mut self) -> Result<bool, String> {
        match self.byte()? {
            0 => Ok(false),
            1 => {
                self.blob()?;
                Ok(true)
            }
            _ => Err("invalid private optional-blob tag".to_owned()),
        }
    }

    fn optional_string(&mut self) -> Result<(), String> {
        match self.byte()? {
            0 => Ok(()),
            1 => self.string().map(|_| ()),
            _ => Err("invalid private optional-string tag".to_owned()),
        }
    }

    fn skip_abi(&mut self) -> Result<(), String> {
        let bytes = self
            .count()?
            .checked_mul(8)
            .ok_or_else(|| "private ABI length overflow".to_owned())?;
        self.bytes(bytes)?;
        Ok(())
    }

    fn skip_relocations(&mut self) -> Result<(), String> {
        for _ in 0..self.count()? {
            self.u32()?;
            self.byte()?;
            let tag = self.byte()?;
            self.u16()?;
            match tag {
                0 | 1 | 3 => {
                    self.string()?;
                }
                2 => {
                    self.u32()?;
                }
                _ => return Err("invalid private relocation tag".to_owned()),
            }
            self.bytes(8)?;
        }
        Ok(())
    }

    fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.blob()?.to_vec())
            .map_err(|_| "non-UTF-8 private object string".to_owned())
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
}

fn assert_internal_function_count(
    executable: &::polyasm::executable::Image,
    item: &str,
    expected: usize,
    linkage: Option<::polyasm::executable::Linkage>,
) {
    let functions = executable
        .functions()
        .iter()
        .filter(|function| is_internal_symbol(function.name(), item))
        .collect::<Vec<_>>();
    assert_eq!(
        functions.len(),
        expected,
        "wrong final count for compiler symbol {item}: {functions:?}",
    );
    if let Some(linkage) = linkage {
        assert_eq!(
            functions[0].linkage(),
            linkage,
            "wrong final linkage for compiler symbol {item}",
        );
    }
}

fn is_direct_source_function(symbol: &str, item: &str) -> bool {
    symbol == item || symbol.ends_with(&format!("{}{item}", item.len()))
}

fn is_internal_symbol(symbol: &str, item: &str) -> bool {
    symbol.starts_with("_RNvC")
        && symbol.contains("_7___rustc")
        && symbol.ends_with(&format!("{}_{item}", item.len()))
}

fn run_required(command: &mut Command, context: &str) -> Output {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("could not run {context}: {error}"));
    assert!(
        output.status.success(),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn files_below(root: &Path) -> Vec<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        if !directory.is_dir() {
            continue;
        }
        for entry in directory.read_dir().unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = ::std::env::temp_dir().join(format!(
                "polyasm-toolchain-entry-{}-{}",
                ::std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error)
                    if error.kind() == ::std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    panic!("failed to create temporary directory: {error}")
                }
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
