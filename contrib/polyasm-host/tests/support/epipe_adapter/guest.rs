use std::{env, fs, fs::File, mem::size_of, os::fd::AsRawFd};

use polyasm_host::{CorePortableHost, LinkedWorkCoreAbi, map_result};
use polyasm_runtime::{
    AutoPlacement, ExecutionScope, Limits, PolyasmWorkModule, WorkDemand,
    WorkOutputIdentity, Workload,
    polyasm::polyasm_format::work,
    polyasm_compiler::{
        CandidateAvailabilityReason, ExecutionLane,
        environment::PlacementEnvironment, target::Target,
    },
};
use wasm_direct_core::{
    RuntimeBuilder,
    default::TryDefault,
    dylib::handle::GuestWorkHandleExt,
    epipe::{EPipeInterpreter, EPipeSize, builtins::NoopBuilder},
    error::Error,
};

use demo_cxl_guest_runner::epipe_cxl::{
    EPipeTerminalRole, RegionsrcBuilder, clear_epipe_success_terminal,
    clear_region_capabilities, register_region_capability,
    take_epipe_success_terminal,
};

use super::{
    DEFAULT_CAPABILITY, DEFAULT_REGION_BYTES, DEFAULT_TIMEOUT_MS,
    environment_u64, host_identity, invalid_input, optional_environment_u64,
    required_path,
};

const DEFAULT_CHUNK_BYTES: u64 = 512;
const DEFAULT_EXPECTED_BYTES: u64 = 4096;
const DEFAULT_RING_CAPACITY: u64 = 8;

const EPIPE_CONSUME_WORK_ID: u32 = work::compiler_id("epipe", "consume");

/// Per-role-call budget this unchanged guest needs, declared like the
/// reference consumer's.
///
/// The library default suits an optimised leaf guest. This guest is built on
/// the dev profile, where nothing is inlined, and formats its policy through
/// `core::fmt`, so both the nesting and the instruction count of one `Start`
/// exceed that default by more than an order of magnitude.
const EPIPE_LIMITS: Limits = Limits {
    call_depth: 512,
    fuel: 100_000_000,
};

#[derive(Clone, Copy, Debug, Default)]
struct ExecutionCounts {
    ebpf_attempted: usize,
    ebpf_completed: usize,
    ebpf_kernel_completed: usize,
    ebpf_prepared: usize,
    ebpf_user_completed: usize,
    verilog_emulator_attempted: usize,
    verilog_emulator_completed: usize,
    verilog_emulator_prepared: usize,
    wasm_attempted: usize,
    wasm_completed: usize,
    wasm_prepared: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct CandidateCounts {
    ebpf_kernel_prepare_rejected: usize,
    ebpf_kernel_ready: usize,
    ebpf_kernel_retained: usize,
    ebpf_user_ready: usize,
    ebpf_user_retained: usize,
    verilog_emulator_ready: usize,
    verilog_emulator_retained: usize,
    wasm_internal: usize,
    wasm_retained: usize,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct GuestArguments {
    pub(super) capability: u64,
    pub(super) chunk_bytes: u64,
    pub(super) expected_bytes: u64,
    pub(super) expected_fold_value: Option<u64>,
    pub(super) fold: &'static str,
    pub(super) fold_kind: u64,
    pub(super) pool_min_chunks: u64,
    pub(super) region_bytes: u64,
    pub(super) ring_capacity: u64,
    pub(super) timeout_ms: u64,
}

impl GuestArguments {
    pub(super) fn from_environment() -> Self {
        let ring_capacity = environment_u64(
            "POLYASM_EPIPE_RING_CAPACITY",
            DEFAULT_RING_CAPACITY,
        );
        let fold = match env::var("POLYASM_EPIPE_FOLD") {
            Ok(fold) if fold == "fnv" => "fnv",
            Ok(fold) if fold == "crc32c" => "crc32c",
            Ok(fold) => {
                panic!("POLYASM_EPIPE_FOLD must be fnv or crc32c, got {fold:?}")
            }
            Err(env::VarError::NotPresent) => "fnv",
            Err(error) => panic!("POLYASM_EPIPE_FOLD is invalid: {error}"),
        };
        Self {
            capability: environment_u64(
                "POLYASM_EPIPE_CAPABILITY",
                DEFAULT_CAPABILITY,
            ),
            chunk_bytes: environment_u64(
                "POLYASM_EPIPE_CHUNK_BYTES",
                DEFAULT_CHUNK_BYTES,
            ),
            expected_bytes: environment_u64(
                "POLYASM_EPIPE_EXPECTED_BYTES",
                DEFAULT_EXPECTED_BYTES,
            ),
            expected_fold_value: optional_environment_u64(
                "POLYASM_EPIPE_EXPECTED_FOLD_VALUE",
            ),
            fold,
            fold_kind: match fold {
                "fnv" => 1,
                "crc32c" => 2,
                _ => unreachable!(),
            },
            pool_min_chunks: environment_u64(
                "POLYASM_EPIPE_POOL_MIN_CHUNKS",
                ring_capacity,
            ),
            region_bytes: environment_u64(
                "POLYASM_EPIPE_REGION_BYTES",
                DEFAULT_REGION_BYTES,
            ),
            ring_capacity,
            timeout_ms: environment_u64(
                "POLYASM_EPIPE_TIMEOUT_MS",
                DEFAULT_TIMEOUT_MS,
            ),
        }
    }
}

pub(super) fn run() {
    assert_eq!(EPIPE_CONSUME_WORK_ID, 0xfa6c_ae43);
    let arguments = GuestArguments::from_environment();
    assert!(arguments.capability != 0);
    assert!(arguments.chunk_bytes != 0);
    assert!(arguments.expected_bytes != 0);
    assert!(arguments.pool_min_chunks != 0);
    assert!(arguments.region_bytes != 0);
    assert!(arguments.ring_capacity != 0);
    assert!(arguments.timeout_ms != 0);
    assert_eq!(arguments.region_bytes % arguments.chunk_bytes, 0);
    let module_path = required_path("POLYASM_EPIPE_GUEST_MODULE");
    let region_path = required_path("POLYASM_EPIPE_REGION");
    let region = File::options()
        .read(true)
        .write(true)
        .open(region_path)
        .unwrap();
    assert_eq!(region.metadata().unwrap().len(), arguments.region_bytes);

    clear_epipe_success_terminal();
    clear_region_capabilities();
    register_region_capability(
        arguments.capability,
        region.as_raw_fd(),
        0,
        arguments.region_bytes,
        arguments.timeout_ms,
    )
    .unwrap();

    let bytes = fs::read(module_path).unwrap();
    let module_id = ::polyasm_runtime::polyasm_compiler::module_artifact_id(
        &::polyasm_runtime::polyasm::decode(&bytes).unwrap(),
    )
    .unwrap();
    let mut interpreter = EPipeInterpreter::<EPipeSize>::try_empty().unwrap();
    interpreter.register(RegionsrcBuilder::default());
    interpreter.register(NoopBuilder::default());
    let runtime = RuntimeBuilder::try_default()
        .unwrap()
        .build_local_with_epipe(interpreter)
        .unwrap();

    let (terminal, candidates, counts, evidence, preparations, executions) =
        runtime
            .block_on(async move {
                let module = map_result(PolyasmWorkModule::decode(&bytes))?
                    .with_limits(EPIPE_LIMITS);
                let ids = module.ids().collect::<Vec<_>>();
                if ids.as_slice() != [EPIPE_CONSUME_WORK_ID] {
                    return Err(invalid_input());
                }
                // SAFETY: the provider is owned by this fixed-memory work and
                // is finalized inside the same active runtime
                // parent.
                let abi = unsafe { LinkedWorkCoreAbi::new_for_work() };
                let host = CorePortableHost::with_abi(abi)?;
                let module = map_result(module.with_host(host))?;
                let workload = Workload {
                    queries: 1,
                    input_bytes_per_query: arguments.expected_bytes,
                    output_bytes_per_query: size_of::<u32>() as u64,
                };
                // Name the host this guest's regions are costed on. Without it
                // no candidate carries a
                // `RegionTelemetryIdentity`, so no collector
                // can observe this scenario and every region keeps the
                // reference-only internal-Wasm candidate regardless of its
                // proofs.
                let module = module.with_placement_environment(
                    host_placement_environment(workload)?,
                );
                let template = map_result(module.get(EPIPE_CONSUME_WORK_ID))?;
                let work =
                    map_result(template.instantiate_with_workload_and_demand(
                        workload,
                        WorkDemand::input_chunks(
                            "epipe-chunk-poll-budget",
                            1,
                            arguments.chunk_bytes,
                            8,
                            1024,
                            1,
                            1,
                        ),
                    ))?;
                if !work.is_hybrid() {
                    return Err(invalid_input());
                }
                let mut work = work
                    .typed::<(u64, u64, u64, u64, u64, u64, u64, u64), ()>()?;
                work(
                    arguments.capability,
                    0,
                    arguments.region_bytes,
                    arguments.chunk_bytes,
                    arguments.ring_capacity,
                    arguments.pool_min_chunks,
                    arguments.timeout_ms,
                    arguments.fold_kind,
                )
                .await?;

                let summary = map_result(work.verify_execution_integrity())?;

                let evidence = work.execution_evidence();
                let backend = evidence.backend_executions();
                let executions = evidence.region_executions();
                let preparations = evidence
                    .invocations()
                    .iter()
                    .flat_map(|invocation| invocation.preparations())
                    .collect::<Vec<_>>();
                let availability = evidence
                    .invocations()
                    .iter()
                    .flat_map(|invocation| invocation.candidate_availability())
                    .collect::<Vec<_>>();
                if backend.is_empty() || executions.is_empty() {
                    return Err(invalid_input());
                }
                // Every costed lane of this exact guest must now name the
                // region a collector observes, bound to this
                // host and this workload.
                let observed_host = host_identity()?;
                let mut observable = 0_usize;
                for prepared in &preparations {
                    for candidate in &prepared.candidates {
                        if candidate.reference_only {
                            continue;
                        }
                        let Some(region) = candidate.region_telemetry.as_ref()
                        else {
                            return Err(invalid_input());
                        };
                        if region.activation != candidate.activation
                            || region.artifact != module_id
                            || region.block != prepared.block
                            || region.function != prepared.function
                            || region.host != observed_host
                            || region.workload != workload
                        {
                            return Err(invalid_input());
                        }
                        observable = observable
                            .checked_add(1)
                            .ok_or_else(invalid_input)?;
                    }
                }
                if observable == 0 {
                    return Err(invalid_input());
                }

                let candidates = CandidateCounts {
                ebpf_kernel_prepare_rejected: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::EbpfKernel
                            && !candidate.available
                            && candidate.reason
                                == CandidateAvailabilityReason::PrepareRejected
                    })
                    .count(),
                ebpf_kernel_ready: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::EbpfKernel
                            && candidate.available
                            && candidate.reason
                                == CandidateAvailabilityReason::Ready
                    })
                    .count(),
                ebpf_kernel_retained: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::EbpfKernel
                    })
                    .count(),
                ebpf_user_ready: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::EbpfUser
                            && candidate.available
                            && candidate.reason
                                == CandidateAvailabilityReason::Ready
                    })
                    .count(),
                ebpf_user_retained: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::EbpfUser
                    })
                    .count(),
                verilog_emulator_ready: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane
                            == ExecutionLane::VerilogEmulator
                            && candidate.available
                            && candidate.reason
                                == CandidateAvailabilityReason::Ready
                    })
                    .count(),
                verilog_emulator_retained: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane
                            == ExecutionLane::VerilogEmulator
                    })
                    .count(),
                wasm_internal: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::Wasm
                            && candidate.available
                            && candidate.reason
                                == CandidateAvailabilityReason::InternalWasm
                    })
                    .count(),
                wasm_retained: availability
                    .iter()
                    .filter(|candidate| {
                        candidate.activation.lane == ExecutionLane::Wasm
                    })
                    .count(),
            };
                if candidates.ebpf_kernel_retained == 0
                    || candidates.ebpf_user_retained == 0
                    || candidates.verilog_emulator_retained == 0
                    || candidates.wasm_retained == 0
                    || candidates.ebpf_kernel_ready
                        + candidates.ebpf_kernel_prepare_rejected
                        != candidates.ebpf_kernel_retained
                    || candidates.ebpf_user_ready
                        != candidates.ebpf_user_retained
                    || candidates.verilog_emulator_ready
                        != candidates.verilog_emulator_retained
                    || candidates.wasm_internal != candidates.wasm_retained
                {
                    return Err(invalid_input());
                }

                let counts = ExecutionCounts {
                    ebpf_attempted: executions
                        .iter()
                        .filter(|execution| {
                            execution.offload_attempted
                                && matches!(
                                    execution.target,
                                    Target::Ebpf | Target::Xdp
                                )
                        })
                        .count(),
                    ebpf_prepared: preparations
                        .iter()
                        .filter(|prepared| {
                            prepared.ready
                                && matches!(
                                    prepared.target,
                                    Target::Ebpf | Target::Xdp
                                )
                        })
                        .count(),
                    ebpf_completed: backend
                        .iter()
                        .filter(|event| {
                            event.completed
                                && matches!(
                                    event.target,
                                    Target::Ebpf | Target::Xdp
                                )
                        })
                        .count(),
                    ebpf_kernel_completed: backend
                        .iter()
                        .filter(|event| {
                            event.completed
                                && matches!(
                                    event.target,
                                    Target::Ebpf | Target::Xdp
                                )
                                && event.scope == ExecutionScope::LinuxKernel
                        })
                        .count(),
                    ebpf_user_completed: backend
                        .iter()
                        .filter(|event| {
                            event.completed
                                && matches!(
                                    event.target,
                                    Target::Ebpf | Target::Xdp
                                )
                                && event.scope == ExecutionScope::UserSpace
                        })
                        .count(),
                    verilog_emulator_attempted: executions
                        .iter()
                        .filter(|execution| {
                            execution.offload_attempted
                                && execution.activation.lane
                                    == ExecutionLane::VerilogEmulator
                        })
                        .count(),
                    verilog_emulator_completed: backend
                        .iter()
                        .filter(|event| {
                            event.completed
                                && event.activation.lane
                                    == ExecutionLane::VerilogEmulator
                        })
                        .count(),
                    verilog_emulator_prepared: preparations
                        .iter()
                        .filter(|prepared| {
                            prepared.ready
                                && prepared.activation.lane
                                    == ExecutionLane::VerilogEmulator
                        })
                        .count(),
                    wasm_completed: backend
                        .iter()
                        .filter(|event| {
                            event.completed && event.target == Target::Wasm
                        })
                        .count(),
                    wasm_attempted: backend
                        .iter()
                        .filter(|event| event.target == Target::Wasm)
                        .count(),
                    wasm_prepared: preparations
                        .iter()
                        .filter(|prepared| {
                            prepared.ready && prepared.target == Target::Wasm
                        })
                        .count(),
                };
                if counts.ebpf_completed > counts.ebpf_attempted
                    || counts.verilog_emulator_completed
                        > counts.verilog_emulator_attempted
                    || counts.wasm_completed > counts.wasm_attempted
                    || counts.ebpf_kernel_completed != summary.ebpf_kernel
                    || counts.ebpf_user_completed != summary.ebpf_user
                    || counts.verilog_emulator_completed != summary.verilog
                    || counts.wasm_completed != summary.wasm
                {
                    return Err(invalid_input());
                }
                if counts.ebpf_completed
                    != counts.ebpf_kernel_completed + counts.ebpf_user_completed
                {
                    return Err(invalid_input());
                }

                clear_region_capabilities();
                let terminal = take_epipe_success_terminal(
                    EPipeTerminalRole::Consumer,
                    true,
                )?
                .ok_or_else(invalid_input)?;
                let preparations = preparations.len();
                let executions = executions.len();
                Ok((
                    terminal,
                    candidates,
                    counts,
                    evidence,
                    preparations,
                    executions,
                ))
            })
            .unwrap();

    assert_eq!(terminal.role, EPipeTerminalRole::Consumer);
    assert_ne!(terminal.run_tag, 0);
    assert_eq!(terminal.observed_bytes, arguments.expected_bytes);
    assert_eq!(terminal.fold.as_str(), arguments.fold);
    let expected_fold_value = arguments
        .expected_fold_value
        .expect("POLYASM_EPIPE_EXPECTED_FOLD_VALUE is required");
    assert_eq!(terminal.fold_value, expected_fold_value);
    let receipt = evidence
        .verify_output_oracle(
            WorkOutputIdentity::u64(terminal.fold_value),
            WorkOutputIdentity::u64(expected_fold_value),
        )
        .unwrap();
    assert_eq!(receipt.module_id(), module_id);
    println!(
        "POLYASM_EPIPE_TERMINAL v=5 work_id={EPIPE_CONSUME_WORK_ID} artifact={module_id} output_identity={} oracle_identity={} role=consumer origin=guest run_tag={} observed_bytes={} fold={} fold_value={} capability={} region_bytes={} chunk_bytes={} ring_capacity={} pool_min_chunks={} timeout_ms={} hybrid=true plan_optimal=true integrity=verified preparations={preparations} executions={executions} candidate_ebpf_kernel_retained={} candidate_ebpf_kernel_ready={} candidate_ebpf_kernel_prepare_rejected={} candidate_ebpf_user_retained={} candidate_ebpf_user_ready={} candidate_verilog_emulator_retained={} candidate_verilog_emulator_ready={} candidate_wasm_retained={} candidate_wasm_internal={} ebpf_prepared={} ebpf_attempted={} ebpf_completed={} ebpf_kernel_completed={} ebpf_user_completed={} verilog_emulator_prepared={} verilog_emulator_attempted={} verilog_emulator_completed={} wasm_prepared={} wasm_attempted={} wasm_completed={} terminal=success",
        receipt.output(),
        receipt.oracle(),
        terminal.run_tag,
        terminal.observed_bytes,
        terminal.fold.as_str(),
        terminal.fold_value,
        arguments.capability,
        arguments.region_bytes,
        arguments.chunk_bytes,
        arguments.ring_capacity,
        arguments.pool_min_chunks,
        arguments.timeout_ms,
        candidates.ebpf_kernel_retained,
        candidates.ebpf_kernel_ready,
        candidates.ebpf_kernel_prepare_rejected,
        candidates.ebpf_user_retained,
        candidates.ebpf_user_ready,
        candidates.verilog_emulator_retained,
        candidates.verilog_emulator_ready,
        candidates.wasm_retained,
        candidates.wasm_internal,
        counts.ebpf_prepared,
        counts.ebpf_attempted,
        counts.ebpf_completed,
        counts.ebpf_kernel_completed,
        counts.ebpf_user_completed,
        counts.verilog_emulator_prepared,
        counts.verilog_emulator_attempted,
        counts.verilog_emulator_completed,
        counts.wasm_prepared,
        counts.wasm_attempted,
        counts.wasm_completed,
    );
}

fn host_placement_environment(
    workload: Workload,
) -> Result<PlacementEnvironment, Error> {
    let mut placement = map_result(AutoPlacement::local(workload))?;
    placement.environment_mut().host_identity = Some(host_identity()?);
    Ok(placement.environment().clone())
}
