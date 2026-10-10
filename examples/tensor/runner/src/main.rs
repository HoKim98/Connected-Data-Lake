//! Times the tensor works of the guest through `wasm-direct bench`.
//!
//! The runner builds the guest library into a PolyASM container (or a
//! shared object for the host) and offers the machine crates `--available`
//! names to the placement of a composed `polytime::Runtime`, which reads every
//! record through its proving plugin chain and settles each one on the
//! machine it chooses. The records it puts on the RNGD card are warmed up on
//! the stepping lane and lowered whole into device stages. It then hands
//! the artifact, the selected works and the criterion settings to
//! `wasm-direct bench`, which opens the artifact on the lane of its kind and
//! times every selected work. The benchmarker's report goes to `--output`
//! and its criterion records under `--records`.

mod bench;
mod consts;
mod guest;
mod npu;
mod place;
mod works;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, builder::PossibleValuesParser};
use polytime::backend_aot::options::AotBackendOptions;
use polytime::plugin_loops::LoopsPlugin;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_example_tensor_guest::consts::WORKS;

use crate::{
    bench::{Bench, Launcher},
    consts::{
        DEFAULT_ARTIFACTS, DEFAULT_AVAILABLE, DEFAULT_CARGO,
        DEFAULT_GUEST_BUILD, DEFAULT_MEASUREMENT_TIME, DEFAULT_NPU_PES,
        DEFAULT_NPU_STORE, DEFAULT_OUTPUT, DEFAULT_RECORDS,
        DEFAULT_SAMPLE_SIZE, DEFAULT_TARGET_DIR, DEFAULT_TOOLCHAIN,
        DEFAULT_WARM_ENTRIES, DEFAULT_WARMUP_TIME, POLYASM_EXTENSION,
    },
    guest::{Backend, Build, Target},
    npu::Lowering,
    place::Machine,
};

/// Command-line arguments of the tensor runner.
#[derive(Parser)]
#[command(about = "Tensor kernels, SwiGLU and attention timed per work")]
struct Arguments {
    /// Target of the guest build.
    #[arg(
        long,
        env = "TENSOR_TARGET",
        value_enum,
        default_value_t = Target::Polyasm64
    )]
    target: Target,

    /// Rust toolchain that builds the guest for a PolyASM target.
    #[arg(long, env = "POLYASM_TOOLCHAIN", default_value = DEFAULT_TOOLCHAIN)]
    toolchain: String,

    /// Code generator of a PolyASM build.
    #[arg(
        long,
        env = "TENSOR_BACKEND",
        value_enum,
        default_value_t = Backend::Llvm
    )]
    backend: Backend,

    /// A guest artifact in place of the build.
    #[arg(long, env = "TENSOR_GUEST")]
    guest: Option<PathBuf>,

    /// Cargo target directory of the guest build.
    #[arg(
        long,
        env = "TENSOR_GUEST_BUILD",
        default_value = DEFAULT_GUEST_BUILD
    )]
    guest_build: PathBuf,

    /// Directory receiving the guest artifact.
    #[arg(long, env = "TENSOR_ARTIFACTS", default_value = DEFAULT_ARTIFACTS)]
    artifacts: PathBuf,

    /// Works to time, comma-separated.
    #[arg(
        long,
        env = "TENSOR_WORKS",
        value_delimiter = ',',
        value_parser = PossibleValuesParser::new(WORKS),
        default_values = WORKS
    )]
    works: Vec<String>,

    /// Machine crates the deployment makes available, comma-separated and
    /// in the order the placement asks them; the placement chooses one of
    /// them per record of a PolyASM container.
    #[arg(
        long,
        env = "TENSOR_AVAILABLE",
        value_enum,
        value_delimiter = ',',
        default_values_t = DEFAULT_AVAILABLE
    )]
    available: Vec<Machine>,

    /// The loops walk every record is read through before it is placed.
    #[command(flatten)]
    loops: LoopsPlugin,

    /// The ahead-of-time compilation that lowers the records placed on the
    /// RNGD card.
    #[command(flatten)]
    aot: AotBackendOptions,

    /// The wasm-direct-fs root the RNGD stage files go to.
    #[arg(long, env = "TENSOR_NPU_STORE", default_value = DEFAULT_NPU_STORE)]
    npu_store: PathBuf,

    /// The PEs each RNGD device stage spans.
    #[arg(long, env = "TENSOR_NPU_PES", default_value_t = DEFAULT_NPU_PES)]
    npu_pes: u32,

    /// The most entries of one record a stepped work hands the RNGD machine
    /// during the warm-up.
    #[arg(
        long,
        env = "TENSOR_WARM_ENTRIES",
        default_value_t = DEFAULT_WARM_ENTRIES
    )]
    warm_entries: usize,

    /// Samples criterion collects for every work.
    #[arg(
        long,
        env = "TENSOR_SAMPLE_SIZE",
        default_value_t = DEFAULT_SAMPLE_SIZE
    )]
    sample_size: usize,

    /// How long criterion warms one work up for.
    #[arg(
        long,
        env = "TENSOR_WARMUP_TIME",
        default_value = DEFAULT_WARMUP_TIME
    )]
    warmup_time: String,

    /// How long criterion measures one work for.
    #[arg(
        long,
        env = "TENSOR_MEASUREMENT_TIME",
        default_value = DEFAULT_MEASUREMENT_TIME
    )]
    measurement_time: String,

    /// The directory receiving the criterion records.
    #[arg(long, env = "TENSOR_RECORDS", default_value = DEFAULT_RECORDS)]
    records: PathBuf,

    /// The file receiving the benchmarker's report.
    #[arg(long, env = "TENSOR_OUTPUT", default_value = DEFAULT_OUTPUT)]
    output: PathBuf,

    /// Cargo program that builds the guest and `wasm-direct`; a toolchain
    /// proxy, so `+TOOLCHAIN` picks the PolyASM one.
    #[arg(long, default_value = DEFAULT_CARGO)]
    cargo: PathBuf,

    /// Cargo target directory of `wasm-direct`, from the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = DEFAULT_TARGET_DIR)]
    target_dir: PathBuf,

    /// A `wasm-direct` binary that times the guest in place of the build.
    #[arg(long, env = "WASM_DIRECT")]
    wasm_direct: Option<PathBuf>,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// Times the selected works and writes the report.
fn main() -> ExitCode {
    let arguments = Arguments::parse();

    // Print every event to the terminal
    ::wasm_direct_core::edma::EDMABuilder::observe(
        arguments.runtime.edma.openark.clone(),
    );

    match measure(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ::wasm_direct_core::tracing::error!(
                %error,
                "the tensor measurement stops"
            );
            ExitCode::FAILURE
        }
    }
}

/// Builds the guest where `arguments` names no artifact and times it.
fn measure(arguments: &Arguments) -> Result<()> {
    let guest = match &arguments.guest {
        Some(path) => path.clone(),
        None => Build {
            cargo: &arguments.cargo,
            toolchain: &arguments.toolchain,
            target: arguments.target,
            backend: arguments.backend,
            build_dir: &arguments.guest_build,
            artifact_dir: &arguments.artifacts,
        }
        .run()?,
    };
    if guest
        .extension()
        .is_some_and(|extension| extension == POLYASM_EXTENSION)
    {
        let settled =
            place::place(&guest, &arguments.available, &arguments.loops)?;
        npu::lower(&Lowering {
            settled: &settled,
            loops: &arguments.loops,
            options: &arguments.aot,
            store: &arguments.npu_store,
            pes: arguments.npu_pes,
            entries: arguments.warm_entries,
        })?;
    }
    let launcher = Launcher {
        cargo: &arguments.cargo,
        target_dir: &arguments.target_dir,
        wasm_direct: arguments.wasm_direct.as_deref(),
    };
    launcher.run(
        &Bench {
            guest: &guest,
            works: &arguments.works,
            sample_size: arguments.sample_size,
            warmup_time: &arguments.warmup_time,
            measurement_time: &arguments.measurement_time,
            records: &arguments.records,
        },
        &arguments.output,
    )
}
