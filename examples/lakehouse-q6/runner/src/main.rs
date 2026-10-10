//! Runs TPC-H Q6 through the unchanged lakehouse Q6 guest on the engine this
//! build names, over the Parquet files of a wasm-direct-fs table or a
//! generated `lineitem` sample.

mod consts;
mod lineitem;

use std::{
    fs, io,
    path::{Path, PathBuf},
    ptr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    edma::EDMABuilder,
    error::Error,
    result::Result,
    tracing::{self, Level},
};
use wasm_direct_fs::store::Store;

use self::consts::{
    DATA_DIR, GUEST_MANIFEST, GUEST_MODULE, GUEST_TARGET, INPUT_CAPACITY,
    INPUT_FILE, MEDIAN, TAIL, WORK_DIR_ATTEMPTS, WORK_NAME, WORK_NAMESPACE,
};

/// Command-line arguments of the lakehouse Q6 runner.
#[derive(Debug, Parser)]
struct Args {
    /// Guest module the engine loads; the runner builds the guest when this
    /// stays unset.
    #[arg(long, env = "EXAMPLE_Q6_MODULE")]
    module: Option<PathBuf>,

    /// wasm-direct-fs table root holding the Parquet inputs; the runner
    /// writes the `lineitem` sample into a fresh table when this stays unset.
    #[arg(long, env = "EXAMPLE_Q6_ROOT")]
    root: Option<String>,

    /// Parquet files of the table, comma-separated; every top-level file of
    /// `--root` when empty.
    #[arg(long, env = "EXAMPLE_Q6_FILES", value_delimiter = ',')]
    files: Vec<String>,

    /// Ranged reads the guest keeps in flight per file.
    #[arg(long, default_value_t = 1, value_parser = ::clap::value_parser!(u32).range(1..=8))]
    depth: u32,

    /// Untimed invocations after module loading and before measurement.
    #[arg(long, default_value_t = 0)]
    warmup: u32,

    /// Timed invocations.
    #[arg(long, default_value_t = 1, value_parser = ::clap::value_parser!(u32).range(1..))]
    samples: u32,

    /// Reports guest and runtime events at the trace level.
    #[arg(long)]
    verbose: bool,

    /// Cargo program that builds the guest.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,

    /// Cargo target directory; a relative path starts at the repository
    /// root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,

    /// Root of the generated inputs; `<target>/examples` when unset.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,

    /// The engine the guest opens on.
    #[command(flatten)]
    engine: EngineOptions,

    #[command(flatten)]
    runtime: RuntimeBuilder,
}

cfg_select! {
    feature = "polyasm" => {
        use wasm_direct_core::dylib::Symbol;
        use wasm_direct_dylib_polytime::{
            PolytimeLane, PolytimeLaneBuilder, PolytimeTemplate, PolytimeWork,
        };

        /// The settings of the PolyASM lane the guest container opens on.
        type EngineOptions = PolytimeLaneBuilder;

        /// The Q6 work, opened on the declared PolyASM lane.
        struct WorkTemplate {
            /// The lane the container opened on, held for the whole run.
            _lane: PolytimeLane,
            template: PolytimeTemplate,
        }

        impl WorkTemplate {
            /// Opens the Q6 work of the container at `module`.
            fn load(engine: &EngineOptions, module: &Path) -> Result<Self> {
                let lane = engine.build()?;
                let symbol = Symbol {
                    namespace: WORK_NAMESPACE.into(),
                    name: WORK_NAME.into(),
                };
                let template = lane.open(module)?.get(&symbol)?;
                Ok(Self {
                    _lane: lane,
                    template,
                })
            }

            /// One fresh Q6 work, the guest address of its input buffer and
            /// the host view of that buffer.
            fn instantiate(&self) -> Result<(PolytimeWork, u32, *mut u8)> {
                let mut work = self.template.instantiate()?;
                let (address, pointer) =
                    work.alloc_uninit::<[u8; INPUT_CAPACITY]>()?;
                let address = u32::try_from(address).map_err(|_| {
                    Error::InvalidData(format_args!(
                        "guest address exceeds u32"
                    ))
                })?;
                Ok((work, address, pointer.cast()))
            }
        }
    }
    feature = "wasmtime" => {
        use wasm_direct_core::dylib::wasmtime::{
            WasmWork, WasmWorkTemplate, WasmtimeEngineBuilder,
        };

        /// The settings of the Wasmtime engine.
        type EngineOptions = WasmtimeEngineBuilder;

        /// The Q6 work, loaded through Wasmtime.
        struct WorkTemplate {
            template: WasmWorkTemplate<u32>,
        }

        impl WorkTemplate {
            /// Loads the Q6 work of the module at `module`.
            fn load(engine: &EngineOptions, module: &Path) -> Result<Self> {
                let module = engine.build()?.load::<u32>(module)?;
                Ok(Self {
                    template: module
                        .get(WORK_NAMESPACE.into(), WORK_NAME.into())?,
                })
            }

            /// One fresh Q6 work, the guest address of its input buffer and
            /// the host view of that buffer.
            fn instantiate(&self) -> Result<(WasmWork<u32>, u32, *mut u8)> {
                let mut work = self.template.instantiate()?;
                let (address, pointer) =
                    work.alloc_uninit::<[u8; INPUT_CAPACITY]>()?;
                Ok((work, address, pointer.cast()))
            }
        }
    }
    _ => {
        compile_error!("select a Q6 engine: `polyasm` or `wasmtime`");
    }
}

impl WorkTemplate {
    /// Runs one fresh Q6 work over `input`.
    async fn invoke(&self, input: &str, depth: u32) -> Result<i64> {
        let (work, address, buffer) = self.instantiate()?;
        let size = copy_input(input, buffer)?;
        let mut work: TypedGuestWork<(u32, u32, u32), i64, _> = work.typed()?;
        work(address, size, depth).await
    }
}

/// Copies `input` into the guest buffer at `buffer` and answers its length.
fn copy_input(input: &str, buffer: *mut u8) -> Result<u32> {
    if input.len() > INPUT_CAPACITY {
        return Err(Error::InvalidInput(format_args!(
            "the Q6 input exceeds the guest buffer"
        )));
    }
    // SAFETY: the engine allocated `INPUT_CAPACITY` writable guest bytes at
    // `buffer`, `input` fits in them, and the two regions stay disjoint.
    unsafe {
        ptr::copy_nonoverlapping(input.as_ptr(), buffer, input.len());
    }
    u32::try_from(input.len())
        .map_err(|_| Error::InvalidInput(format_args!("Q6 input length")))
}

/// Answers the guest input: the table root, then one file name per line.
fn input(root: &str, files: &[String]) -> String {
    let mut input = String::from(root);
    for file in files {
        input.push('\n');
        input.push_str(file);
    }
    input
}

/// Runs `warmup` untimed and `samples` timed invocations, and answers the
/// first result with the timed durations.
async fn run(
    template: &WorkTemplate,
    input: &str,
    depth: u32,
    warmup: u32,
    samples: u32,
) -> Result<(i64, Vec<Duration>)> {
    let mut result = None;
    let mut durations = Vec::new();
    for index in 0..warmup.saturating_add(samples) {
        let start = Instant::now();
        let answer = template.invoke(input, depth).await?;
        let elapsed = start.elapsed();
        result.get_or_insert(answer);
        if index >= warmup {
            durations.push(elapsed);
        }
    }
    result.map(|result| (result, durations)).ok_or_else(|| {
        Error::InvalidData(format_args!("Q6 ran zero invocations"))
    })
}

/// Answers the nearest-rank percentile of an ascending sample vector, and
/// the zero duration for an empty one.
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

/// Reports the Q6 result and the timing summary of the timed samples.
fn report(result: i64, warmup: u32, mut samples: Vec<Duration>) {
    samples.sort_unstable();
    let total = samples.iter().map(Duration::as_nanos).sum::<u128>();
    let count = samples.len();
    let mean = u128::try_from(count)
        .ok()
        .and_then(|count| total.checked_div(count))
        .unwrap_or_default();
    tracing::info!(
        result,
        warmup,
        samples = count,
        min_ns = samples.first().map_or(0, Duration::as_nanos),
        median_ns = percentile(&samples, MEDIAN).as_nanos(),
        mean_ns = mean,
        p95_ns = percentile(&samples, TAIL).as_nanos(),
        max_ns = samples.last().map_or(0, Duration::as_nanos),
        "Q6 revenue {result}",
    );
}

/// Creates a fresh table directory under `root` for the generated inputs.
fn work_dir(root: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(root)?;
    for index in 0..WORK_DIR_ATTEMPTS {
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
    Err(io::Error::other("every input directory name stands taken"))
}

fn main() -> Result<()> {
    let Args {
        module,
        root,
        mut files,
        depth,
        warmup,
        samples,
        verbose,
        cargo,
        target_dir,
        data_root,
        engine,
        mut runtime,
    } = Args::parse();
    if verbose {
        runtime.edma.openark.log_level = Level::TRACE;
    }
    EDMABuilder::observe(runtime.edma.openark.clone());

    let target = wasm_direct_example_base::target(&target_dir);
    let module = match module {
        Some(module) => module,
        None => {
            wasm_direct_example_base::build(
                &cargo,
                &target,
                GUEST_MANIFEST,
                &["--target", GUEST_TARGET],
            )?;
            target.join(GUEST_MODULE)
        }
    };
    let root = match root {
        Some(root) => root,
        None => {
            let parent = data_root.unwrap_or_else(|| target.join(DATA_DIR));
            let root = work_dir(&parent)?.to_string_lossy().into_owned();
            lineitem::write(&Store::open(&root), INPUT_FILE)?;
            files = vec![String::from(INPUT_FILE)];
            root
        }
    };
    if files.is_empty() {
        files = Store::open(&root).names("")?;
    }
    let input = input(&root, &files);
    let (result, durations) = runtime.try_block_on(async move {
        let template = WorkTemplate::load(&engine, &module)?;
        run(&template, &input, depth, warmup, samples).await
    })?;
    report(result, warmup, durations);
    Ok(())
}
