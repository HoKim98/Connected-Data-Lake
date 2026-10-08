//! Runs one hello-world work on the selected engine.

use std::{
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use clap::{Parser, ValueEnum};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::bail,
    main,
    result::Result,
};

/// Work of the hello-world guest.
#[derive(Copy, Clone, Debug, ValueEnum)]
enum Work {
    /// Yields once and answers.
    BenchEmpty,
    /// Serves one echo request.
    Foo,
}

impl Work {
    /// Export name of the work in the Wasm module.
    #[cfg(all(feature = "wasmtime", not(feature = "polytime")))]
    const fn symbol(self) -> &'static str {
        match self {
            Self::BenchEmpty => "bench-empty",
            Self::Foo => "foo",
        }
    }

    /// Record id of the work in the PolyASM module.
    #[cfg(feature = "polytime")]
    const fn id(self) -> u32 {
        match self {
            Self::BenchEmpty => 3_072_382_659,
            Self::Foo => 3_010_742_253,
        }
    }
}

/// Command-line arguments of the hello-world runner.
#[derive(Debug, Parser)]
struct Args {
    /// Exact `.poly` or `.wasm` artifact loaded by the selected engine.
    #[arg(long, env = "EXAMPLE_HELLO_WORLD_MODULE")]
    module: Option<PathBuf>,

    /// Unchanged hello-world work to execute.
    #[arg(
        long,
        value_enum,
        default_value = "foo",
        env = "EXAMPLE_HELLO_WORLD_WORK"
    )]
    work: Work,

    /// Cargo program that builds the guest when no module is named.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: OsString,

    /// Cargo target directory the guest builds into; a relative path
    /// resolves against the repository root, and an omitted one names the
    /// repository's `target` directory.
    #[arg(long, env = "CARGO_TARGET_DIR")]
    target_dir: Option<PathBuf>,
}

/// Builds the hello-world guest for `wasm32-unknown-unknown` in release
/// mode and answers its module path.
fn build_guest(cargo: &OsStr, target_dir: Option<PathBuf>) -> Result<PathBuf> {
    let repository = wasm_direct_example_base::repository();
    let target = match target_dir {
        Some(path) if path.is_absolute() => path,
        Some(path) => repository.join(path),
        None => repository.join("target"),
    };
    let status = Command::new(cargo)
        .current_dir(&repository)
        .args([
            "build",
            "--release",
            "--manifest-path",
            "examples/hello-world/guest/Cargo.toml",
            "--target",
            "wasm32-unknown-unknown",
        ])
        .arg("--target-dir")
        .arg(&target)
        .status()?;
    if !status.success() {
        bail!(Other, "hello-world guest build failed")
    }
    Ok(target
        .join("wasm32-unknown-unknown/release")
        .join("wasm_direct_example_hello_world_guest.wasm"))
}

/// Reads the module file: a regular, non-empty file.
fn read_module(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    // Cargo uplifts a guest artifact by hard-linking it out of `deps/`, so a
    // built module carries a second link; a regular file of any link count
    // passes and a symlink stops here.
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(InvalidInput, "hello-world module is not a regular file")
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        bail!(InvalidData, "hello-world module is empty")
    }
    Ok(bytes)
}

cfg_select! {
    feature = "polytime" => {
        /// Runs the work on Polytime.
        async fn execute(bytes: &[u8], work: Work) -> Result<()> {
            let module = wasm_direct_dylib_polytime::map_result(
                polytime::RuntimeWorkModule::decode(bytes),
            )?;
            let mut ids = module.ids().collect::<Vec<_>>();
            ids.sort_unstable();
            if ids != [Work::Foo.id(), Work::BenchEmpty.id()] {
                bail!(
                    InvalidData,
                    "hello-world PolyASM module has the wrong work inventory"
                )
            }
            // The host provider is fail-closed: Polytime carries its own
            // runtime, so the guest reaches the core ABI only
            // through the link stage.
            let host = wasm_direct_dylib_polytime::CorePortableHost::new()?;
            let module =
                wasm_direct_dylib_polytime::map_result(module.with_host(host))?;
            let template =
                wasm_direct_dylib_polytime::map_result(module.get(work.id()))?;
            let instance =
                wasm_direct_dylib_polytime::map_result(template.instantiate())?;
            let mut instance: TypedGuestWork<(), u32, _> = instance.typed()?;
            // The common error carries only a category, so the PolyASM record
            // that trapped is read back from the work, exactly as
            // the ePipe and Q6 runners already report theirs.
            instance().await?;
            Ok(())
        }
    }
    feature = "wasmtime" => {
        /// Runs the work on Wasmtime.
        async fn execute(bytes: &[u8], work: Work) -> Result<()> {
            let engine = wasm_direct_core::dylib::wasmtime::WasmtimeEngineBuilder::default().build()?;
            let module = engine.load_bytes::<u32>(bytes)?;
            let template = module.get("env".into(), work.symbol().into())?;
            let mut instance: TypedGuestWork<(), u32, _> =
                template.instantiate()?.typed()?;
            instance().await?;
            Ok(())
        }
    }
    _ => {
        compile_error!("select a hello-world engine: `polytime` or `wasmtime`");
    }
}

/// Loads the module and runs the selected work.
#[main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let module = match args.module {
        Some(path) => path,
        None => build_guest(&args.cargo, args.target_dir)?,
    };
    let bytes = read_module(&module)?;
    execute(&bytes, args.work).await?;
    Ok(())
}
