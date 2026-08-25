#[cfg(feature = "polyasm")]
use std::mem::size_of;
use std::{fs, path::PathBuf};

use clap::{Parser, ValueEnum};
use dynstat::{CLOCK_ID, TRIAL_SCHEMA, TrialTimer};
#[cfg(feature = "polyasm")]
use polytime_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
#[cfg(feature = "polyasm")]
use polytime_runtime::{
    AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, PolytimeWorkModule,
    WorkDemand, WorkExecutionEvidence, WorkOutputIdentity,
    WorkSelectedExecutionEngine, WorkSelectedOutputReceipt, Workload,
    local_host_bound_environment,
    polytime_compiler::{ExecutionLane, target::Target},
    publish_lane_measurements,
};
#[cfg(feature = "wasmtime")]
use wasm_direct_core::dylib::wasmtime::WasmtimeEngineBuilder;
use wasm_direct_core::{
    dylib::handle::{GuestWorkHandleExt, TypedGuestWork},
    error::bail,
    main,
    result::Result,
};

#[cfg(any(
    all(feature = "polyasm", feature = "wasmtime"),
    not(any(feature = "polyasm", feature = "wasmtime")),
))]
compile_error!(
    "select exactly one hello-world engine: `polyasm` or `wasmtime`"
);

#[cfg(feature = "polyasm")]
const ENGINE: &str = "polyasm";
#[cfg(feature = "wasmtime")]
const ENGINE: &str = "wasmtime";

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Work {
    BenchEmpty,
    Foo,
}

impl Work {
    const fn symbol(self) -> &'static str {
        match self {
            Self::BenchEmpty => "bench-empty",
            Self::Foo => "foo",
        }
    }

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

    /// Independently expected scalar result.
    #[arg(long, default_value_t = 42)]
    expected_output: u32,

    /// Unchanged hello-world work to execute.
    #[arg(long, value_enum)]
    work: Work,
}

struct Execution {
    actual_engines: [usize; 7],
    elapsed_ns: u64,
    output: u32,
    receipts: String,
    selected_lanes: [usize; 5],
    start_ns: u64,
    stop_ns: u64,
}

#[cfg(feature = "polyasm")]
fn selected_receipts(
    receipt: &WorkSelectedOutputReceipt,
) -> Result<(String, [usize; 5], [usize; 7])> {
    if receipt.executions().is_empty() {
        bail!(InvalidData, "hello-world selected receipt is empty")
    }
    let mut lanes = [0_usize; 5];
    let mut engines = [0_usize; 7];
    let mut tokens = Vec::with_capacity(receipt.executions().len());
    for (index, selected) in receipt.executions().iter().enumerate() {
        let Ok(expected_sequence) = u64::try_from(index) else {
            bail!(InvalidData, "hello-world completion order overflowed")
        };
        if selected.completion_sequence() != expected_sequence {
            bail!(InvalidData, "hello-world completion order is not canonical")
        }
        let event = selected.event();
        let (lane_index, lane) = match (
            event.activation.lane,
            &event.activation.target,
            event.activation.device.as_deref(),
        ) {
            (ExecutionLane::EbpfKernel, Target::Ebpf | Target::Xdp, None) => {
                (0, "ebpf-kernel")
            }
            (ExecutionLane::EbpfUser, Target::Ebpf, None) => (1, "ebpf-user"),
            (
                ExecutionLane::VerilogEmulator,
                Target::Verilog(board),
                Some(AUTO_VERILOG_EMULATOR_DEVICE),
            ) if board == AUTO_FPGA_TARGET => (2, "verilog-emulator"),
            (ExecutionLane::Wasm, Target::Wasm, None) => (3, "wasm"),
            (ExecutionLane::OtherDevice, Target::Native(_), None) => {
                (4, "native")
            }
            _ => bail!(InvalidData, "hello-world selected lane is incoherent"),
        };
        let target = match &event.activation.target {
            Target::Ebpf => String::from("ebpf"),
            Target::Xdp => String::from("xdp"),
            Target::Wasm => String::from("wasm"),
            Target::Verilog(board) if board == AUTO_FPGA_TARGET => {
                format!("verilog-{AUTO_FPGA_TARGET}")
            }
            Target::Native(architecture) => {
                format!("native-{}", architecture.cranelift_name())
            }
            _ => {
                bail!(InvalidData, "hello-world selected target is unsupported")
            }
        };
        let (engine_index, engine) = match selected.engine() {
            WorkSelectedExecutionEngine::EbpfKernel => match &event.target {
                Target::Ebpf => (0, "kernel-ebpf"),
                Target::Xdp => (1, "kernel-xdp"),
                _ => bail!(
                    InvalidData,
                    "hello-world kernel engine changed target"
                ),
            },
            WorkSelectedExecutionEngine::EbpfUser => (2, "user-ebpf"),
            WorkSelectedExecutionEngine::VerilogEmulator => {
                (3, "verilog-emulator")
            }
            WorkSelectedExecutionEngine::InternalWasm => (4, "internal-wasm"),
            WorkSelectedExecutionEngine::PolytimeMachine => {
                (5, "polyasm-machine")
            }
            WorkSelectedExecutionEngine::Native => (6, "native"),
        };
        let Some(lane_count) = lanes[lane_index].checked_add(1) else {
            bail!(InvalidData, "hello-world selected lane count overflowed")
        };
        lanes[lane_index] = lane_count;
        let Some(engine_count) = engines[engine_index].checked_add(1) else {
            bail!(InvalidData, "hello-world actual engine count overflowed")
        };
        engines[engine_index] = engine_count;
        let identity = selected.identity();
        tokens.push(format!(
            "{lane}:{target}:{engine}:{}:{}:{}:{}",
            identity.invocation_id,
            identity.plan_epoch,
            identity.region_sequence,
            selected.completion_sequence(),
        ));
    }
    Ok((tokens.join(","), lanes, engines))
}

#[cfg(feature = "polyasm")]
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
async fn execute(bytes: &[u8], work: Work, expected: u32) -> Result<Execution> {
    let engine = WasmtimeEngineBuilder::default().build()?;
    let module = engine.load_bytes::<u32>(bytes)?;
    let template = module.get("env".into(), work.symbol().into())?;
    let mut instance: TypedGuestWork<(), u32, _> =
        template.instantiate()?.typed()?;
    let timer = TrialTimer::start()?;
    let output = instance().await?;
    let timing = timer.stop()?;
    if output != expected {
        bail!(
            InvalidData,
            "hello-world Wasmtime result differs from its oracle"
        )
    }
    Ok(Execution {
        actual_engines: [0; 7],
        elapsed_ns: timing.elapsed_ns,
        output,
        receipts: String::from("-"),
        selected_lanes: [0; 5],
        start_ns: timing.start_ns,
        stop_ns: timing.stop_ns,
    })
}

#[cfg(feature = "polyasm")]
async fn execute(bytes: &[u8], work: Work, expected: u32) -> Result<Execution> {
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
        output_bytes_per_query: size_of::<u32>() as u64,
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
        // SAFETY: the disposable fixed-memory work owns this ABI through
        // finalization and is dropped before the reported work is created.
        let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
        let host = CorePortableHost::with_abi(abi)?;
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
        let output = match instance().await {
            Ok(output) => output,
            Err(failure) => {
                if let Some(trap) = instance.trap() {
                    eprintln!(
                        "HELLO_WORLD_TRAP engine={ENGINE} work={} \
                         stage=lane-measurement trap={trap}",
                        work.symbol(),
                    );
                }
                return Err(failure);
            }
        };
        if output != expected {
            bail!(InvalidData, "hello-world PolyASM measurement differs")
        }
        map_result(instance.complete_lane_measurement())?
    };
    map_result(publish_lane_measurements(&mut environment, &measured))?;

    // SAFETY: this fresh fixed-memory work owns the ABI through finalization.
    let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
    let host = CorePortableHost::with_abi(abi)?;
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
    let timer = TrialTimer::start()?;
    let output = match instance().await {
        Ok(output) => output,
        Err(failure) => {
            if let Some(trap) = instance.trap() {
                eprintln!(
                    "HELLO_WORLD_TRAP engine={ENGINE} work={} \
                     stage=selected-plan trap={trap}",
                    work.symbol(),
                );
            }
            return Err(failure);
        }
    };
    let timing = timer.stop()?;
    map_result(instance.complete_execution())?;
    let evidence: &WorkExecutionEvidence = instance.as_ref();
    let receipt = map_result(evidence.verify_selected_output_oracle(
        WorkOutputIdentity::u64(u64::from(output)),
        WorkOutputIdentity::u64(u64::from(expected)),
    ))?;
    let (receipts, selected_lanes, actual_engines) =
        selected_receipts(&receipt)?;
    Ok(Execution {
        actual_engines,
        elapsed_ns: timing.elapsed_ns,
        output,
        receipts,
        selected_lanes,
        start_ns: timing.start_ns,
        stop_ns: timing.stop_ns,
    })
}

#[main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.expected_output != 42 {
        bail!(InvalidInput, "hello-world independent oracle must be 42")
    }
    let bytes = read_module(&args.module)?;
    let execution = execute(&bytes, args.work, args.expected_output).await?;
    println!(
        "HELLO_WORLD_EXECUTION schema=hello-world-v2 integrity=verified \
         engine={ENGINE} work={} work_id={} output={} oracle={} \
         receipts={} selected_lane_ebpf_kernel_completed={} \
         selected_lane_ebpf_user_completed={} \
         selected_lane_verilog_emulator_completed={} \
         selected_lane_wasm_completed={} selected_lane_native_completed={} \
         actual_engine_kernel_ebpf_completed={} \
         actual_engine_kernel_xdp_completed={} \
         actual_engine_user_ebpf_completed={} \
         actual_engine_verilog_emulator_completed={} \
         actual_engine_internal_wasm_completed={} \
         actual_engine_polyasm_machine_completed={} \
         actual_engine_native_completed={} \
         timing_schema={TRIAL_SCHEMA} clock={CLOCK_ID} \
         start_ns={} stop_ns={} elapsed_ns={}",
        args.work.symbol(),
        args.work.id(),
        execution.output,
        args.expected_output,
        execution.receipts,
        execution.selected_lanes[0],
        execution.selected_lanes[1],
        execution.selected_lanes[2],
        execution.selected_lanes[3],
        execution.selected_lanes[4],
        execution.actual_engines[0],
        execution.actual_engines[1],
        execution.actual_engines[2],
        execution.actual_engines[3],
        execution.actual_engines[4],
        execution.actual_engines[5],
        execution.actual_engines[6],
        execution.start_ns,
        execution.stop_ns,
        execution.elapsed_ns,
    );
    Ok(())
}
