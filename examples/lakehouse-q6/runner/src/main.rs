mod fixture;
use std::{
    fmt, fs, io,
    mem::align_of,
    path::{Path, PathBuf},
    process::Command,
    ptr,
    str::FromStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polytime::{RuntimeWorkModule, RuntimeWorkTemplate};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::{
    WasmWorkTemplate, WasmtimeEngineBuilder,
};
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::{Error, bail},
    result::Result,
};
#[cfg(feature = "polyasm")]
use wasm_direct_dylib_polytime::{CorePortableHost, LinkedCoreAbi, map_result};

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one Q6 execution engine: `polyasm` or `wasmtime`"
);

#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]
const ENGINE_LABEL: &str = "polyasm";
#[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]
const ENGINE_LABEL: &str = "wasmtime";

#[cfg(feature = "polyasm")]
const Q6_MODULE_NAME: &str = "wasm_direct_example_lakehouse_q6_guest.poly";

#[derive(Copy, Clone, Debug, Default)]
enum Kind {
    #[default]
    Engine,
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(ENGINE_LABEL)
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(value: &str) -> ::core::result::Result<Self, Self::Err> {
        match value {
            #[cfg(feature = "polyasm")]
            "polyasm" => Ok(Self::Engine),
            #[cfg(feature = "wasmtime")]
            "wasm" | "wasmtime" => Ok(Self::Engine),
            _ => bail!(
                InvalidInput,
                "invalid kind for the {ENGINE_LABEL}-only binary; expected `{ENGINE_LABEL}`"
            ),
        }
    }
}

#[derive(Debug, Parser)]
struct Args {
    /// Runtime used for the unchanged lakehouse Q6 guest source.
    #[arg(long, default_value_t)]
    kind: Kind,

    #[arg(long, env = "EXAMPLE_Q6_MODULE")]
    module: Option<String>,

    #[arg(long, env = "EXAMPLE_Q6_PATH")]
    path: Option<String>,

    #[arg(long, default_value_t = 1, value_parser = ::clap::value_parser!(u32).range(1..=8))]
    depth: u32,

    /// Untimed invocations after module compilation and before measurement.
    #[arg(long, default_value_t = 0)]
    warmup: u32,

    /// Timed invocations. Every result must match the first result or
    /// `--expected-result` exactly.
    #[arg(long, default_value_t = 1, value_parser = ::clap::value_parser!(u32).range(1..))]
    samples: u32,

    /// Optional independently known Q6 result oracle.
    #[arg(long)]
    expected_result: Option<i64>,

    /// Print guest and runtime diagnostics.
    #[arg(long)]
    verbose: bool,

    /// Cargo program that builds the guest when `--module` is absent.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,

    /// Cargo target directory; `<repository>/target` when unset, and a
    /// relative path resolves against the repository.
    #[arg(long, env = "CARGO_TARGET_DIR")]
    target_dir: Option<PathBuf>,

    /// Root of the generated example inputs; `<target>/examples` when unset.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,

    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

#[cfg(feature = "polyasm")]
struct WorkTemplate {
    /// The single published Q6 work, ready to be instantiated per sample.
    template: RuntimeWorkTemplate<CorePortableHost<LinkedCoreAbi>>,
}

#[cfg(feature = "polyasm")]
impl WorkTemplate {
    fn load(_kind: Kind, path: &str) -> Result<Self> {
        let path = Path::new(path);
        if path.file_name().and_then(|name| name.to_str())
            != Some(Q6_MODULE_NAME)
        {
            bail!(InvalidInput, "Q6 PolyASM module has the wrong leaf name")
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!(InvalidInput, "Q6 PolyASM module is not a regular file")
        }
        let bytes = fs::read(path)?;
        if bytes.is_empty() {
            bail!(InvalidData, "Q6 PolyASM module is empty")
        }
        // `polyasm::decode` reports the module crate's own error, which the
        // runtime error `map_result` converts leaves untouched.
        if ::polyasm::decode(&bytes).is_err() {
            return staged("module-domain-decode", Err(invalid("decode")));
        }
        let module = staged(
            "module-decode",
            map_result(RuntimeWorkModule::decode(&bytes)),
        )?;
        let host = CorePortableHost::with_abi(LinkedCoreAbi::new())?;
        let module =
            staged("module-host-imports", map_result(module.with_host(host)))?;
        // The work table is addressed by numeric identity alone, and this
        // artifact publishes exactly one work, so the identity to run is the
        // one the artifact carries, and no symbol is resolved here.
        let mut ids = module.ids();
        let Some(id) = ids.next().filter(|_| ids.len() == 0) else {
            eprintln!(
                "POLYASM_WORK_REJECT workload=q6 stage=module-work-table \
                 published={:#010x?}",
                module.ids().collect::<Vec<_>>(),
            );
            return Err(invalid("work-table"));
        };
        let template = staged("module-work-table", map_result(module.get(id)))?;
        Ok(Self { template })
    }

    async fn invoke(&self, path: &str, depth: u32) -> Result<i64> {
        let mut instance = map_result(self.template.instantiate())?;
        let size = path_size(path)?;
        let (virtual_address, physical_address) =
            map_result(instance.alloc_raw(size, path_align()?))?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        let executed = instance(virtual_address, size, depth).await;
        if executed.is_err() {
            // The common error carries only a category, so the PolyASM
            // function and instruction that trapped are read from the work.
            if let Some(trap) = instance.trap() {
                eprintln!("POLYASM_WORK_TRAP workload=q6 trap={trap}");
            }
            return staged("execute", executed);
        }
        executed
    }
}

#[cfg(feature = "wasmtime")]
struct WorkTemplate {
    template: WasmWorkTemplate<u32>,
}

#[cfg(feature = "wasmtime")]
impl WorkTemplate {
    fn load(_kind: Kind, path: &str) -> Result<Self> {
        let engine = WasmtimeEngineBuilder::default().build()?;
        let module = engine.load::<u32>(path)?;
        Ok(Self {
            template: module.get("lakehouse".into(), "q-6".into())?,
        })
    }

    async fn invoke(&self, path: &str, depth: u32) -> Result<i64> {
        let mut instance = self.template.instantiate()?;
        let size = path_size(path)?;
        let (virtual_address, physical_address) =
            instance.alloc_raw(size, path_align()?)?;
        copy_path(path, physical_address);
        let mut instance: TypedGuestWork<(u32, u32, u32), i64, _> =
            instance.typed()?;
        instance(virtual_address, size, depth).await
    }
}

fn path_size(path: &str) -> Result<u32> {
    u32::try_from(path.len())
        .map_err(|_| Error::InvalidInput(format_args!("path is too long")))
}

/// Answers the guest alignment one path copy is allocated under.
///
/// A path is a byte string, so the alignment is `u8`'s, widened through a
/// checked conversion because the allocator states widths in `u32`.
fn path_align() -> Result<u32> {
    u32::try_from(align_of::<u8>()).map_err(|_| {
        Error::InvalidInput(format_args!("path alignment exceeds u32"))
    })
}

fn copy_path(path: &str, physical_address: *mut ::core::ffi::c_void) {
    // SAFETY: each engine allocated `path.len()` writable guest bytes and the
    // source remains valid and disjoint for the complete copy.
    unsafe {
        ptr::copy_nonoverlapping(
            path.as_ptr(),
            physical_address.cast::<u8>(),
            path.len(),
        )
    }
}

/// Names the rejected stage on stderr before propagating its bare category.
///
/// [`Error`] carries only an [`ErrorKind`], so one `InvalidData` exit cannot
/// say which of this runner's checks produced it. Every stage that can fail
/// before the first `POLYASM_WORK_*` line is reported through here, in the
/// same machine-readable schema as those lines.
///
/// [`ErrorKind`]: wasm_direct_core::error::ErrorKind
#[cfg(feature = "polyasm")]
fn invalid(what: &str) -> Error {
    Error::InvalidData(format_args!("Q6 PolyASM module {what} failed"))
}

fn staged<T>(stage: &str, result: Result<T>) -> Result<T> {
    if result.is_err() {
        eprintln!("POLYASM_WORK_REJECT workload=q6 stage={stage}");
    }
    result
}

async fn invoke(
    template: &WorkTemplate,
    path: &str,
    depth: u32,
) -> Result<i64> {
    template.invoke(path, depth).await
}

async fn run(
    kind: Kind,
    module: &str,
    path: &str,
    depth: u32,
    warmup: u32,
    samples: u32,
    expected_result: Option<i64>,
) -> Result<(i64, Vec<Duration>)> {
    // Compilation and module loading occur exactly once, outside both the
    // warmup and timed samples. Each sample still creates a fresh work
    // instance and executes its full exported lifecycle.
    let mut oracle = expected_result;
    #[cfg(feature = "polyasm")]
    if oracle.is_none() {
        return Err(Error::InvalidInput(format_args!(
            "Q6 requires an independent --expected-result oracle"
        )));
    }
    let template = staged("module-load", WorkTemplate::load(kind, module))?;

    let iterations = warmup.checked_add(samples).ok_or_else(|| {
        Error::InvalidInput(format_args!("warmup plus samples exceeds u32"))
    })?;
    let mut durations =
        Vec::with_capacity(usize::try_from(samples).unwrap_or_default());
    for index in 0..iterations {
        let start = Instant::now();
        let result = staged("invoke", invoke(&template, path, depth).await)?;
        let elapsed = start.elapsed();
        match oracle {
            Some(expected) if result != expected => {
                return Err(Error::InvalidData(format_args!(
                    "Q6 result differs: expected {expected}, got {result}"
                )));
            }
            None => oracle = Some(result),
            _ => {}
        }
        if index >= warmup {
            durations.push(elapsed);
        }
    }
    Ok((
        oracle.ok_or_else(|| {
            Error::InvalidData(format_args!("Q6 produced no scalar result"))
        })?,
        durations,
    ))
}

/// Answers the nearest-rank percentile of an ascending sample vector.
///
/// An empty vector answers the zero duration, which is what a caller that
/// reports no samples prints beside a sample count of zero.
fn percentile(samples: &[Duration], numerator: usize) -> Duration {
    let index = samples
        .len()
        .saturating_mul(numerator)
        .div_ceil(100)
        .saturating_sub(1);
    samples
        .get(index)
        .or_else(|| samples.last())
        .copied()
        .unwrap_or_default()
}

fn report(result: i64, warmup: u32, mut samples: Vec<Duration>) {
    // Preserve the original single-invocation output for callers that read
    // the runner as a scalar oracle, with no benchmark summary.
    if warmup == 0 && samples.len() == 1 {
        println!("{result}");
        return;
    }

    samples.sort_unstable();
    let total = samples.iter().map(Duration::as_nanos).sum::<u128>();
    let (Some(min), Some(max), Ok(count)) = (
        samples.first(),
        samples.last(),
        u128::try_from(samples.len()),
    ) else {
        println!("{result}");
        return;
    };
    let mean = total / count;
    println!("result={result}");
    println!(
        "warmup={warmup} samples={count} min_ns={} median_ns={} \
         mean_ns={mean} p95_ns={} max_ns={}",
        min.as_nanos(),
        percentile(&samples, 50).as_nanos(),
        percentile(&samples, 95).as_nanos(),
        max.as_nanos(),
    );
}

/// Answers the absolute Cargo target directory.
fn target(target_dir: Option<PathBuf>) -> PathBuf {
    let repository = wasm_direct_example_base::repository();
    match target_dir {
        Some(path) if path.is_absolute() => path,
        Some(path) => repository.join(path),
        None => repository.join("target"),
    }
}

/// Builds the Q6 guest for `wasm32-unknown-unknown` into `target` and answers
/// its module path.
fn wasm(cargo: &Path, target: &Path) -> io::Result<PathBuf> {
    let status = Command::new(cargo)
        .current_dir(wasm_direct_example_base::repository())
        .args(["build", "--release", "--manifest-path"])
        .arg("examples/lakehouse-q6/guest/Cargo.toml")
        .arg("--target-dir")
        .arg(target)
        .args(["--target", "wasm32-unknown-unknown"])
        .status()?;
    if !status.success() {
        return Err(io::Error::other("example prerequisite build failed"));
    }
    Ok(target.join(
        "wasm32-unknown-unknown/release/wasm_direct_example_lakehouse_q6_guest.wasm",
    ))
}

/// Creates a fresh directory under `root` for the generated Q6 inputs.
fn work_dir(root: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(root)?;
    for index in 0..1000 {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path =
            root.join(format!("q6-{}-{stamp}-{index}", ::std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("could not allocate example directory"))
}

fn main() -> Result<()> {
    let Args {
        kind,
        module,
        path,
        depth,
        warmup,
        samples,
        expected_result,
        verbose,
        cargo,
        target_dir,
        data_root,
        mut runtime,
    } = Args::parse();
    if verbose {
        runtime.edma.openark.log_level =
            ::wasm_direct_core::tracing::Level::TRACE;
    }
    let target = target(target_dir);
    let module = match module {
        Some(path) => path,
        None => wasm(&cargo, &target)?.to_string_lossy().into_owned(),
    };
    let path = match path {
        Some(path) => path,
        None => {
            let root = data_root.unwrap_or_else(|| target.join("examples"));
            let path = work_dir(&root)?.join("lineitem.parquet");
            fixture::write(&path);
            path.to_string_lossy().into_owned()
        }
    };
    let (result, durations) = runtime.try_block_on(async move {
        run(
            kind,
            &module,
            &path,
            depth,
            warmup,
            samples,
            expected_result,
        )
        .await
    })?;
    report(result, warmup, durations);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, time::Duration};

    use crate::{ENGINE_LABEL, Kind, percentile};

    #[test]
    fn percentile_uses_nearest_rank() {
        let samples = [1, 2, 3, 4].map(Duration::from_nanos);
        assert_eq!(percentile(&samples, 50), Duration::from_nanos(2));
        assert_eq!(percentile(&samples, 95), Duration::from_nanos(4));
    }

    #[test]
    fn kind_parser_is_engine_closed() {
        assert!(Kind::from_str(ENGINE_LABEL).is_ok());
        #[cfg(feature = "polyasm")]
        assert!(Kind::from_str("wasmtime").is_err());
        #[cfg(feature = "wasmtime")]
        assert!(Kind::from_str("polyasm").is_err());
    }
}
