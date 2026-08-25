#![feature(const_trait_impl)]

use std::{fs, fs::File, os::fd::AsRawFd, path::PathBuf};

use clap::Parser;
#[cfg(feature = "polyasm")]
use polyasm_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(feature = "polyasm")]
use polyasm_runtime::{
    Limits, PolyasmWorkModule, WorkDemand, WorkExecutionEvidence, Workload,
    polyasm_compiler::ExecutionLane,
};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::WasmtimeEngineBuilder;
use wasm_direct_core::{
    RuntimeBuilder,
    default::TryDefault,
    dylib::handle::GuestWorkHandleExt,
    epipe::{
        EPipeInterpreter, EPipeRejection, EPipeSize, builtins::NoopBuilder,
        take_epipe_rejection,
    },
    error::{bail, error},
    result::Result,
};

use demo_cxl_guest_runner::epipe_cxl::{
    EPipeTerminalRole, RegionsrcBuilder, clear_epipe_success_terminal,
    clear_region_capabilities, register_region_capability,
    take_epipe_success_terminal,
};

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one ePipe performance engine: `polyasm` or `wasmtime`"
);

#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]
const ENGINE_LABEL: &str = "polyasm";
#[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]
const ENGINE_LABEL: &str = "wasmtime";
#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
const ENGINE_LABEL: &str = "invalid";
#[cfg(feature = "polyasm")]
const EPIPE_CONSUME_WORK_ID: u32 =
    ::polyasm_runtime::polyasm::polyasm_format::work::compiler_id(
        "epipe", "consume",
    );
/// Per-role-call budget this consumer needs, declared like the gateway's.
///
/// The library default suits an optimised leaf guest. This guest is built on
/// the dev profile, where nothing is inlined, and formats its policy through
/// `core::fmt`, so both the nesting and the instruction count of one `Start`
/// exceed that default by more than an order of magnitude.
#[cfg(feature = "polyasm")]
const EPIPE_LIMITS: Limits = Limits {
    call_depth: 512,
    fuel: 100_000_000,
};
const TIMER_BOUNDARY: &str =
    "prepared-before-consumer-invoke-through-declared-consumer-completion";

#[derive(Debug, Parser)]
#[command(
    name = "polyasm-epipe-perf-runner",
    about = "Run one prepared ePipe consumer under exactly one engine"
)]
struct Args {
    #[arg(long)]
    capability: u64,

    #[arg(long)]
    chunk_bytes: u64,

    #[arg(long)]
    expected_bytes: u64,

    #[arg(long)]
    expected_fold_value: u64,

    #[arg(long)]
    fold: String,

    #[arg(long)]
    module: PathBuf,

    #[arg(long)]
    pool_min_chunks: u64,

    #[arg(long)]
    region: PathBuf,

    #[arg(long)]
    region_bytes: u64,

    #[arg(long)]
    ring_capacity: u64,

    #[arg(long)]
    timeout_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct Outcome {
    backend_regions: usize,
    backend_verified: bool,
    fold_value: u64,
    observed_bytes: u64,
    run_tag: u64,
    timing: ::dynstat::TrialTiming,
}

fn main() {
    if let Err(failure) = try_main() {
        eprintln!(
            "EPIPE_PERF_ERROR v=1 engine={ENGINE_LABEL} error={failure:?}"
        );
        ::std::process::exit(2);
    }
}

fn try_main() -> Result<()> {
    let args = Args::parse();
    validate(&args)?;
    let region = File::options().read(true).write(true).open(&args.region)?;
    if region.metadata()?.len() != args.region_bytes {
        bail!(InvalidInput, "region extent differs from --region-bytes")
    }

    clear_epipe_success_terminal();
    clear_region_capabilities();
    register_region_capability(
        args.capability,
        region.as_raw_fd(),
        0,
        args.region_bytes,
        args.timeout_ms,
    )?;

    let mut interpreter = EPipeInterpreter::<EPipeSize>::try_empty()?;
    interpreter.register(RegionsrcBuilder::default());
    interpreter.register(NoopBuilder::default());
    let runtime =
        RuntimeBuilder::try_default()?.build_local_with_epipe(interpreter)?;
    let outcome = runtime.block_on(run(&args));
    clear_region_capabilities();
    let outcome = outcome?;
    if outcome.observed_bytes != args.expected_bytes
        || outcome.fold_value != args.expected_fold_value
    {
        eprintln!(
            "EPIPE_PERF_ORACLE v=1 engine={ENGINE_LABEL} \
             observed_bytes={} expected_bytes={} fold_value={} \
             expected_fold_value={}",
            outcome.observed_bytes,
            args.expected_bytes,
            outcome.fold_value,
            args.expected_fold_value,
        );
        return Err(reject("payload-oracle"));
    }
    println!(
        "EPIPE_PERF_RESULT v=1 engine={ENGINE_LABEL} boundary={TIMER_BOUNDARY} \
         timing_schema={} clock={} start_ns={} stop_ns={} elapsed_ns={} \
         run_tag={} observed_bytes={} fold={} fold_value={} \
         backend_regions={} backend_verified={} terminal=success",
        ::dynstat::TRIAL_SCHEMA,
        ::dynstat::CLOCK_ID,
        outcome.timing.start_ns,
        outcome.timing.stop_ns,
        outcome.timing.elapsed_ns,
        outcome.run_tag,
        outcome.observed_bytes,
        args.fold,
        outcome.fold_value,
        outcome.backend_regions,
        u8::from(outcome.backend_verified),
    );
    Ok(())
}

fn validate(args: &Args) -> Result<()> {
    if args.capability == 0
        || args.chunk_bytes == 0
        || args.expected_bytes == 0
        || args.pool_min_chunks == 0
        || args.region_bytes == 0
        || args.ring_capacity == 0
        || args.timeout_ms == 0
        || args.region_bytes % args.chunk_bytes != 0
        || !matches!(args.fold.as_str(), "fnv" | "crc32c")
    {
        bail!(InvalidInput, "invalid ePipe performance geometry")
    }
    for (label, path) in [("module", &args.module), ("region", &args.region)] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink()
        {
            bail!(InvalidInput, "{label} is not a regular file")
        }
    }
    Ok(())
}

/// Names the rejected check on stderr before returning its bare category.
///
/// [`wasm_direct_core::error::Error`] carries only an [`ErrorKind`], so a
/// `InvalidData` exit alone cannot say which admission decision produced it.
/// Every fail-closed branch below routes through this one reporter so the
/// rejected check, and any ePipe admission rejection recorded under it, are
/// printed in the same machine-readable schema as the result line.
///
/// [`ErrorKind`]: wasm_direct_core::error::ErrorKind
fn reject(check: &str) -> ::wasm_direct_core::error::Error {
    let rejection = take_epipe_rejection();
    eprintln!(
        "EPIPE_PERF_REJECT v=1 engine={ENGINE_LABEL} check={check} \
         reason={} stage={}",
        rejection.map_or("none", EPipeRejection::reason),
        rejection.map_or("none", EPipeRejection::stage),
    );
    error!(InvalidData, "{check}")
}

fn fold_kind(fold: &str) -> Result<u64> {
    match fold {
        "fnv" => Ok(1),
        "crc32c" => Ok(2),
        _ => bail!(InvalidInput, "unknown fold"),
    }
}

#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]
async fn run(args: &Args) -> Result<Outcome> {
    if EPIPE_CONSUME_WORK_ID != 0xfa6c_ae43 {
        return Err(reject("work-identity"));
    }
    let bytes = fs::read(&args.module)?;
    let module =
        map_result(PolyasmWorkModule::decode(&bytes))?.with_limits(EPIPE_LIMITS);
    if module.ids().collect::<Vec<_>>() != [EPIPE_CONSUME_WORK_ID] {
        return Err(reject("module-work-table"));
    }
    // SAFETY: this provider is created inside the active parent work, remains
    // owned by that fixed-memory work, and is finalized before guest memory is
    // released.
    let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
    let host = CorePortableHost::with_abi(abi)?;
    let module = map_result(module.with_host(host))?;
    let template = map_result(module.get(EPIPE_CONSUME_WORK_ID))?;
    let work = map_result(template.instantiate_with_workload_and_demand(
        Workload {
            queries: 1,
            input_bytes_per_query: args.expected_bytes,
            output_bytes_per_query: ::core::mem::size_of::<u32>() as u64,
        },
        WorkDemand::input_chunks(
            "epipe-perf-chunk-poll-budget",
            1,
            args.chunk_bytes,
            8,
            1024,
            1,
            1,
        ),
    ))?;
    if !work.is_hybrid() {
        return Err(reject("work-is-hybrid"));
    }
    let mut work =
        work.typed::<(u64, u64, u64, u64, u64, u64, u64, u64), ()>()?;
    let timer = ::dynstat::TrialTimer::start()?;
    let executed = work(
        args.capability,
        0,
        args.region_bytes,
        args.chunk_bytes,
        args.ring_capacity,
        args.pool_min_chunks,
        args.timeout_ms,
        fold_kind(&args.fold)?,
    )
    .await;
    if let Err(failure) = executed {
        // The common error carries only a category, so the PolyASM function
        // and instruction that trapped are reported from the work itself.
        if let Some(trap) = work.trap() {
            eprintln!("EPIPE_PERF_TRAP v=1 engine={ENGINE_LABEL} trap={trap}");
        }
        return Err(failure);
    }
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)?
            .ok_or_else(|| reject("consumer-terminal-present"))?;
    if terminal.run_tag == 0 || terminal.fold.as_str() != args.fold {
        return Err(reject("consumer-terminal-identity"));
    }
    let timing = timer.stop()?;
    let summary = map_result(work.verify_execution_integrity())?;
    report_placement(&work.execution_evidence());
    let backend_regions = summary.ebpf_kernel
        + summary.ebpf_user
        + summary.verilog
        + summary.wasm;
    // `verify_execution_integrity` deliberately admits a globally optimal plan
    // that retains a tier-one candidate without selecting it, and every region
    // of this consumer is host-bound, so a completed backend region is
    // reported as evidence instead of demanded. What the plan must still show
    // is the retained candidate set: exactly the lanes the W3 portability step
    // proves this host offers, which is every tier-one lane except the kernel
    // eBPF one no unprivileged host can activate.
    let retained = work
        .execution_evidence()
        .invocations()
        .iter()
        .flat_map(|invocation| invocation.candidate_availability())
        .map(|candidate| candidate.activation.lane)
        .collect::<Vec<_>>();
    if [
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ]
    .into_iter()
    .any(|lane| !retained.contains(&lane))
    {
        eprintln!(
            "EPIPE_PERF_LANES v=1 engine={ENGINE_LABEL} ebpf_kernel={} \
             ebpf_user={} verilog={} wasm={} retained={retained:?}",
            summary.ebpf_kernel,
            summary.ebpf_user,
            summary.verilog,
            summary.wasm,
        );
        return Err(reject("execution-evidence"));
    }
    Ok(Outcome {
        backend_regions,
        backend_verified: true,
        fold_value: terminal.fold_value,
        observed_bytes: terminal.observed_bytes,
        run_tag: terminal.run_tag,
        timing,
    })
}

/// Names every reached region, its route, and every candidate compared for it.
///
/// `backend_regions` counts completions and nothing else, so a zero there is
/// silent about why: a lane can be absent, ineligible, retained but beaten on
/// cost, or selected and failed over. C24 asks this scenario to run on eBPF,
/// Verilog and Wasm devices, so the route each region actually took and the
/// exact cost that selected it are printed on every run, in the same schema as
/// the result line, rather than reconstructed from a failing assertion.
#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]
fn report_placement(evidence: &WorkExecutionEvidence) {
    for invocation in evidence.invocations() {
        for execution in invocation.region_executions() {
            eprintln!(
                "EPIPE_PERF_REGION v=1 engine={ENGINE_LABEL} function={} \
                 block={} route={:?} lane={:?} target={:?} prepared={} \
                 offload_attempted={} offload_completed={} \
                 fallback_completed={} fallback_engine={:?}",
                execution.function,
                execution.block,
                execution.route,
                execution.activation.lane,
                execution.target,
                execution.prepared,
                execution.offload_attempted,
                execution.offload_completed,
                execution.fallback_completed,
                execution.fallback_engine,
            );
        }
        for preparation in invocation.preparations() {
            for candidate in &preparation.candidates {
                eprintln!(
                    "EPIPE_PERF_CANDIDATE v=1 engine={ENGINE_LABEL} \
                     function={} block={} lane={:?} target={:?} \
                     transfer_ns={} execute_ns={} total_ns={} \
                     reference_only={} environment_available={} \
                     region_telemetry_available={} visits={}",
                    preparation.function,
                    preparation.block,
                    candidate.lane,
                    candidate.target,
                    candidate.cost.transfer_ns,
                    candidate.cost.execute_ns,
                    candidate.cost.total_ns,
                    candidate.reference_only,
                    candidate.environment_available,
                    candidate.region_telemetry_available,
                    preparation.visits,
                );
            }
        }
    }
}

#[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]
async fn run(args: &Args) -> Result<Outcome> {
    let engine = WasmtimeEngineBuilder::default().build()?;
    // SAFETY: validation builds this artifact with this exact engine, records
    // both identities, and passes the AOT path explicitly to this runner.
    let module = unsafe { engine.load_precompiled::<u32>(&args.module)? };
    let template = module.get("epipe".into(), "consume".into())?;
    let mut work =
        template
            .instantiate()?
            .typed::<(u64, u64, u64, u64, u64, u64, u64, u64), ()>()?;
    let timer = ::dynstat::TrialTimer::start()?;
    work(
        args.capability,
        0,
        args.region_bytes,
        args.chunk_bytes,
        args.ring_capacity,
        args.pool_min_chunks,
        args.timeout_ms,
        fold_kind(&args.fold)?,
    )
    .await?;
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)?
            .ok_or_else(|| {
                error!(InvalidData, "consumer terminal disappeared")
            })?;
    if terminal.run_tag == 0 || terminal.fold.as_str() != args.fold {
        bail!(InvalidData, "Wasmtime consumer terminal identity changed")
    }
    let timing = timer.stop()?;
    Ok(Outcome {
        backend_regions: 0,
        backend_verified: false,
        fold_value: terminal.fold_value,
        observed_bytes: terminal.observed_bytes,
        run_tag: terminal.run_tag,
        timing,
    })
}

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
async fn run(_args: &Args) -> Result<Outcome> {
    unreachable!("invalid engine feature combination")
}
