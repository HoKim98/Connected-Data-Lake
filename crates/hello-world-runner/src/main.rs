#[cfg(feature = "polytime")]
use std::mem::size_of;
use std::{fs, path::PathBuf};

use clap::{Parser, ValueEnum};
#[cfg(feature = "polytime")]
use polytime_host::{CorePortableHost, map_result};
#[cfg(feature = "polytime")]
use polytime_runtime::{
    PolytimeWorkModule, WorkDemand, Workload, local_host_bound_environment,
    publish_lane_measurements,
};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::WasmtimeEngineBuilder;
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::bail,
    main,
    primitive::BigPrimitive,
    result::Result,
};

#[cfg(any(
    all(feature = "polytime", feature = "wasmtime"),
    not(any(feature = "polytime", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one hello-world engine: `polytime` or `wasmtime`"
);

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Work {
    BenchEmpty,
    Foo,
}

impl Work {
    #[cfg(feature = "wasmtime")]
    const fn symbol(self) -> &'static str {
        match self {
            Self::BenchEmpty => "bench-empty",
            Self::Foo => "foo",
        }
    }

    #[cfg(feature = "polytime")]
    const fn id(self) -> u32 {
        match self {
            Self::BenchEmpty => 3_072_382_659,
            Self::Foo => 3_010_742_253,
        }
    }
}

#[derive(Debug, Parser)]
struct Args {
    /// Exact `.poly` or `.wasm` artifact loaded by the selected engine.
    #[arg(long)]
    module: PathBuf,

    /// Unchanged hello-world work to execute.
    #[arg(long, value_enum)]
    work: Work,
}

#[cfg(feature = "polytime")]
fn monotonic_ns() -> polytime_runtime::Result<u64> {
    polytime_runtime::linux::monotonic_ns().map_err(|_| {
        polytime_runtime::Error::new(
            polytime_runtime::ErrorKind::MemoryUnavailable,
            u32::MAX,
            u32::MAX,
        )
    })
}

fn read_module(path: &PathBuf) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    // Cargo uplifts a guest artifact by hard-linking it out of `deps/`, so a
    // built module always carries a second link; only a symlink is refused.
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(InvalidInput, "hello-world module is not a regular file")
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        bail!(InvalidData, "hello-world module is empty")
    }
    Ok(bytes)
}

#[cfg(feature = "wasmtime")]
async fn execute(bytes: &[u8], work: Work) -> Result<()> {
    let engine = WasmtimeEngineBuilder::default().build()?;
    let module = engine.load_bytes::<u32>(bytes)?;
    let template = module.get("env".into(), work.symbol().into())?;
    let mut instance: TypedGuestWork<(), u32, _> =
        template.instantiate()?.typed()?;
    instance().await?;
    Ok(())
}

#[cfg(feature = "polytime")]
async fn execute(bytes: &[u8], work: Work) -> Result<()> {
    let module = map_result(PolytimeWorkModule::decode(bytes))?;
    let mut ids = module.ids().collect::<Vec<_>>();
    ids.sort_unstable();
    if ids != [Work::Foo.id(), Work::BenchEmpty.id()] {
        bail!(
            InvalidData,
            "hello-world PolyASM module has the wrong work inventory"
        )
    }
    let workload = Workload {
        queries: 1,
        input_bytes_per_query: 0,
        output_bytes_per_query: u64::from_usize(size_of::<u32>()),
    };
    let demand = WorkDemand::service_budget(
        "hello-world-service-budget",
        1,
        1_000_000,
        1_000_000,
        1_000_000,
    );
    let mut environment = map_result(local_host_bound_environment(workload))?;
    let measured = {
        // The host provider is fail-closed: Polytime carries its own runtime,
        // so the guest reaches the core ABI only through the link stage.
        let host = CorePortableHost::new()?;
        let measurement_module = map_result(
            module
                .clone()
                .with_placement_environment(environment.clone())
                .with_host(host),
        )?;
        let template = map_result(measurement_module.get(work.id()))?;
        let instance = map_result(template.instantiate_for_lane_measurement(
            workload,
            demand,
            monotonic_ns,
        ))?;
        let mut instance: TypedGuestWork<(), u32, _> = instance.typed()?;
        // The common error carries only a category, so the PolyASM function
        // and instruction that trapped are read back from the work, exactly
        // as the ePipe and Q6 runners already report theirs.
        instance().await?;
        map_result(instance.complete_lane_measurement())?
    };
    map_result(publish_lane_measurements(&mut environment, &measured))?;

    // The same fail-closed provider serves the reported work.
    let host = CorePortableHost::new()?;
    let module = map_result(
        module
            .with_placement_environment(environment)
            .with_host(host),
    )?;
    let template = map_result(module.get(work.id()))?;
    let instance = map_result(
        template.instantiate_with_workload_and_demand(workload, demand),
    )?;
    let mut instance: TypedGuestWork<(), u32, _> = instance.typed()?;
    instance().await?;
    map_result(instance.complete_execution())?;
    Ok(())
}

#[main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let bytes = read_module(&args.module)?;
    execute(&bytes, args.work).await?;
    Ok(())
}
