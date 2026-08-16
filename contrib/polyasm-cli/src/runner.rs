use alloc::{format, string::String, string::ToString, vec::Vec};
use core::fmt::Write;
#[cfg(test)]
use core::sync::atomic::{AtomicBool, Ordering};

use polyasm::{Function, Module, ValueType};
use polyasm_compiler::BuiltinCost;
#[cfg(not(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
use polyasm_runtime::LinearMemory;
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
use polyasm_runtime::PinnedMemory;
use polyasm_runtime::{
    AutoPlacement, HybridExecutor, Interpreter, LoopbackHost, PAGE_SIZE,
    Tier1RegionExecutor, Value,
};

use crate::{
    args::Engine,
    error::{Error, Result},
    placement_text,
};

#[cfg(not(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub(crate) type AutoExecutor =
    HybridExecutor<LoopbackHost, LinearMemory, Tier1RegionExecutor>;
#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub(crate) type AutoExecutor =
    HybridExecutor<LoopbackHost, PinnedMemory, Tier1RegionExecutor>;

#[cfg(test)]
static MEMORY_TEST_LOCK: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) struct MemoryTestGuard;

#[cfg(test)]
pub(crate) fn lock_memory() -> MemoryTestGuard {
    while MEMORY_TEST_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    MemoryTestGuard
}

#[cfg(test)]
impl Drop for MemoryTestGuard {
    fn drop(&mut self) {
        MEMORY_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Prepares the exact executable candidate set used by automatic execution.
/// No guest instruction is invoked by this boundary.
pub(crate) fn prepare_with_placement(
    module: &Module,
    cost: BuiltinCost,
    placement: &AutoPlacement,
) -> Result<AutoExecutor> {
    Ok(HybridExecutor::with_parts_and_cost(
        module,
        memory(module)?,
        host()?,
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &cost,
    )?)
}

pub fn run(
    module: &Module,
    args: &[String],
    cost: BuiltinCost,
    engine: Engine,
) -> Result<String> {
    if engine == Engine::Auto {
        let placement =
            AutoPlacement::local(polyasm_compiler::Workload::queries(1))?;
        return run_with_placement(module, args, cost, &placement);
    }
    let function = module
        .functions()
        .get(module.entry() as usize)
        .ok_or_else(|| Error::message("entry function is missing"))?;
    let values = parse_values(function, args)?;
    if engine == Engine::Ebpf {
        let mut executor = HybridExecutor::new_user_ebpf_with_cost(
            module,
            memory(module)?,
            host()?,
            &cost,
        )?;
        let results = executor.invoke_entry(&values)?;
        return execution_text(executor.host_mut().output(), &results);
    }
    if engine == Engine::Wasm {
        let mut executor =
            HybridExecutor::new_wasm(module, memory(module)?, host()?)?;
        let results = executor.invoke_wasm_entry(&values)?;
        return execution_text(executor.host_mut().output(), &results);
    }
    let mut executor =
        Interpreter::with_parts(module, memory(module)?, host()?)?;
    let result = executor.invoke_entry(&values)?;
    let values = result.as_slice();
    execution_text(executor.host_mut().output(), values)
}

/// Runs the automatic engine with the exact environment used by `plan`.
pub fn run_with_placement(
    module: &Module,
    args: &[String],
    cost: BuiltinCost,
    placement: &AutoPlacement,
) -> Result<String> {
    run_with_placement_output(
        module,
        args,
        cost,
        placement,
        Tier1RegionExecutor::new(*placement.board()),
        false,
    )
}

/// Runs one guest after preparing each positive-demand selected target.
///
/// The report retains zero-demand selections as deferred plan identity.
pub fn run_with_placement_report(
    module: &Module,
    args: &[String],
    cost: BuiltinCost,
    placement: &AutoPlacement,
) -> Result<String> {
    run_with_placement_output(
        module,
        args,
        cost,
        placement,
        Tier1RegionExecutor::new(*placement.board()),
        true,
    )
}

fn run_with_placement_output(
    module: &Module,
    args: &[String],
    cost: BuiltinCost,
    placement: &AutoPlacement,
    regions: Tier1RegionExecutor,
    show_placement: bool,
) -> Result<String> {
    let function = module
        .functions()
        .get(module.entry() as usize)
        .ok_or_else(|| Error::message("entry function is missing"))?;
    let values = parse_values(function, args)?;
    let mut executor = if regions.registered_device_runtimes() == 0 {
        prepare_with_placement(module, cost, placement)?
    } else {
        HybridExecutor::with_parts_and_cost(
            module,
            memory(module)?,
            host()?,
            regions,
            placement.model(),
            placement.workload(),
            placement.environment(),
            placement.hints(),
            &cost,
        )?
    };
    let mut text = String::new();
    if show_placement {
        let evidence = executor.placement_evidence();
        writeln!(
            text,
            "placement: equation={} version={} proof={:?} optimal={} objective-scope=supplied-bound-metric-snapshot demand={:?} roots={:?} initial-states={} available-states={} initial-evaluations={} available-evaluations={} activation-setup-ns={} activation-variable-ns={} activation-ns={} region-ns={} objective-ns={} fingerprint={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
            evidence.equation.name,
            evidence.equation.version,
            evidence.proof,
            evidence.optimal,
            evidence.demand,
            evidence.demand_roots,
            evidence.initial_states_examined,
            evidence.states_examined,
            evidence.initial_candidate_evaluations,
            evidence.candidate_evaluations,
            evidence.activation_setup_ns,
            evidence.activation_variable_ns,
            evidence.activation_cost_ns,
            evidence.region_cost_ns,
            evidence.objective_ns,
            evidence.plan_fingerprint,
            evidence.workload.queries,
            evidence.workload.input_bytes_per_query,
            evidence.workload.output_bytes_per_query,
        )
        .map_err(|_| Error::message("placement report allocation failed"))?;
        writeln!(
            text,
            "host-identity: {}",
            placement_text::host_identity(
                placement.environment().host_identity
            ),
        )
        .map_err(|_| Error::message("placement report allocation failed"))?;
        if let Some(paper) = placement
            .model()
            .configured_base_paper_reference(placement.workload())?
        {
            writeln!(
                text,
                "paper-reference: equation={} version={} S={} L={} Eoffload={} sync-total={} offload-total={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
                paper.equation_name,
                paper.equation_version,
                paper.sync_setup_ns,
                paper.sync_latency_ns,
                paper.offload_elapsed_ns,
                paper.sync_total_ns,
                paper.offload_total_ns,
                paper.workload.queries,
                paper.workload.input_bytes_per_query,
                paper.workload.output_bytes_per_query,
            )
            .map_err(|_| {
                Error::message("placement report allocation failed")
            })?;
        }
        if let Some(paper) = evidence.paper {
            writeln!(
                text,
                "paper-cost: equation={} version={} S={} L={} Eoffload={} sync-total={} offload-total={} queries={} input-bytes-per-query={} output-bytes-per-query={}",
                paper.equation_name,
                paper.equation_version,
                paper.sync_setup_ns,
                paper.sync_latency_ns,
                paper.offload_elapsed_ns,
                paper.sync_total_ns,
                paper.offload_total_ns,
                paper.workload.queries,
                paper.workload.input_bytes_per_query,
                paper.workload.output_bytes_per_query,
            )
            .map_err(|_| {
                Error::message("placement report allocation failed")
            })?;
        }
        for candidate in executor.candidate_availability() {
            let retained = executor
                .preparations()
                .iter()
                .find(|prepared| {
                    prepared.function == candidate.function
                        && prepared.block == candidate.block
                })
                .and_then(|prepared| {
                    prepared.candidates.iter().find(|retained| {
                        retained.activation == candidate.activation
                    })
                })
                .ok_or_else(|| {
                    Error::message("candidate cost evidence is missing")
                })?;
            let additive = retained.additive.ok_or_else(|| {
                Error::message("candidate additive evidence is missing")
            })?;
            let region = placement_text::region_telemetry_fields(
                retained.region_telemetry.as_ref(),
            );
            writeln!(
                text,
                "candidate: function={} block={} available={} reason={:?} target={:?} lane={:?} device={:?} runtime-fingerprint={} generation={} transport={} configured-total-ns={} activation-setup-ns={} activation-variable-ns-per-query={} region-setup-ns={} variable-ns-per-visit={} regional-accounting={:?} abi-bytes-per-visit={} activation-execution={} guest-path-boundary={} reference-only={} region-artifact={} region-host={} region-function={} region-block={} region-queries={} region-input-bytes-per-query={} region-output-bytes-per-query={} region-telemetry-available={}",
                candidate.function,
                candidate.block,
                candidate.available,
                candidate.reason,
                candidate.activation.target,
                candidate.activation.lane,
                candidate.activation.device,
                placement_text::host_identity(
                    candidate.activation.runtime_fingerprint,
                ),
                candidate.activation.runtime_generation,
                candidate.activation.transport,
                retained.cost.total_ns,
                additive.activation_setup_ns,
                additive.activation_variable_ns_per_query,
                additive.region_setup_ns,
                additive.variable_ns_per_visit,
                retained.regional_execution_accounting,
                retained.abi_bytes_per_visit,
                retained.activation_execution,
                retained.guest_path_boundary,
                retained.reference_only,
                region.artifact,
                region.host,
                region.function,
                region.block,
                region.queries,
                region.input_bytes_per_query,
                region.output_bytes_per_query,
                retained.region_telemetry_available,
            )
            .map_err(|_| {
                Error::message("placement report allocation failed")
            })?;
        }
        for prepared in executor.preparations() {
            let name = module
                .functions()
                .get(prepared.function as usize)
                .map(Function::name)
                .unwrap_or("<invalid>");
            writeln!(
                text,
                "prepared: invocation={} epoch={} sequence={} function={} name={} block={} visits={} ready={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={}",
                prepared.invocation_id,
                prepared.plan_epoch,
                prepared.region_sequence,
                prepared.function,
                name,
                prepared.block,
                prepared.visits,
                prepared.ready,
                prepared.target,
                prepared.activation.target,
                prepared.activation.lane,
                prepared.scope,
                prepared.device,
                prepared.activation.device,
                placement_text::host_identity(
                    prepared.activation.runtime_fingerprint,
                ),
                prepared.activation.runtime_generation,
                prepared.activation.transport,
            )
            .map_err(|_| Error::message("placement report allocation failed"))?;
        }
    }
    let results = executor.invoke_entry(&values)?;
    if show_placement {
        for event in executor.region_executor().events() {
            writeln!(
                text,
                "executed: invocation={} epoch={} sequence={} function={} name={} block={} completed={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={} cycles={:?}",
                event.invocation_id,
                event.plan_epoch,
                event.region_sequence,
                event.function_index,
                event.function,
                event.block,
                event.completed,
                event.target,
                event.activation.target,
                event.activation.lane,
                event.scope,
                event.device,
                event.activation.device,
                placement_text::host_identity(
                    event.activation.runtime_fingerprint,
                ),
                event.activation.runtime_generation,
                event.activation.transport,
                event.cycles,
            )
            .map_err(|_| Error::message("execution report allocation failed"))?;
        }
        for execution in executor.region_executions() {
            let route = match execution.route {
                polyasm_runtime::RegionRoute::Control => "control",
                polyasm_runtime::RegionRoute::Call => "call",
                polyasm_runtime::RegionRoute::Backend => {
                    if execution.offload_completed {
                        "offload"
                    } else if execution.offload_attempted
                        && execution.fallback_completed
                    {
                        "fallback-after-failure"
                    } else if !execution.prepared
                        && execution.fallback_completed
                    {
                        "fallback-unavailable"
                    } else if execution.fallback_completed {
                        "wasm"
                    } else {
                        "failed"
                    }
                }
            };
            writeln!(
                text,
                "routed: invocation={} epoch={} sequence={} function={} name={} block={} prepared={} offload-attempted={} offload-completed={} fallback-completed={} route={:?} outcome={} target={:?} activation-target={:?} lane={:?} scope={:?} device={:?} activation-device={:?} runtime-fingerprint={} generation={} transport={}",
                execution.invocation_id,
                execution.plan_epoch,
                execution.region_sequence,
                execution.function,
                module
                    .functions()
                    .get(execution.function as usize)
                    .map(Function::name)
                    .unwrap_or("<invalid>"),
                execution.block,
                execution.prepared,
                execution.offload_attempted,
                execution.offload_completed,
                execution.fallback_completed,
                execution.route,
                route,
                execution.target,
                execution.activation.target,
                execution.activation.lane,
                execution.scope,
                execution.device,
                execution.activation.device,
                placement_text::host_identity(
                    execution.activation.runtime_fingerprint,
                ),
                execution.activation.runtime_generation,
                execution.activation.transport,
            )
            .map_err(|_| Error::message("execution report allocation failed"))?;
        }
        let stats = executor.last_stats();
        writeln!(
            text,
            "stats: regions={} control_dispatches={} function_dispatches={} offload_attempts={} offloaded_regions={} fallback_regions={} rollback_snapshots={} rollback_snapshot_bytes={}",
            stats.regions,
            stats.control_dispatches,
            stats.function_dispatches,
            stats.offload_attempts,
            stats.offloaded_regions,
            stats.fallback_regions,
            stats.rollback_snapshots,
            stats.rollback_snapshot_bytes,
        )
        .map_err(|_| Error::message("execution report allocation failed"))?;
    }
    text.push_str(&execution_text(executor.host_mut().output(), &results)?);
    Ok(text)
}

fn execution_text(output: &[u8], values: &[Value]) -> Result<String> {
    let output = core::str::from_utf8(output)
        .map_err(|_| Error::message("ePipe output is not UTF-8"))?;
    let mut text = String::from(output);
    text.push_str(&values_text(values)?);
    Ok(text)
}

fn host() -> Result<LoopbackHost> {
    LoopbackHost::new(1, 1, PAGE_SIZE)
        .ok_or_else(|| Error::message("eDMA endpoint allocation failed"))
}

#[cfg(not(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
fn memory(module: &Module) -> Result<LinearMemory> {
    LinearMemory::new(module.memory_pages())
        .ok_or_else(|| Error::message("guest memory allocation failed"))
}

#[cfg(all(
    feature = "pinned-memory",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn memory(module: &Module) -> Result<PinnedMemory> {
    PinnedMemory::new(module.memory_pages())
        .map_err(|error| Error::message(error.to_string()))
}

fn values_text(values: &[Value]) -> Result<String> {
    match values {
        [] => Ok(String::new()),
        [value] => value_text(*value),
        _ => Err(Error::message("entry returned multiple values")),
    }
}

macro_rules! parse_scalar {
    ($text:expr, $ty:expr; $(
        $variant:ident => $primitive:ty => $constructor:ident
    ),+ $(,)?) => {
        match $ty {
            $(ValueType::$variant => $text
                .parse::<$primitive>()
                .map(Value::$constructor)
                .map_err(|_| Error::message(format!(
                    "invalid {} argument: {}",
                    stringify!($primitive),
                    $text,
                )))?,)+
        }
    };
}

fn parse_values(function: &Function, args: &[String]) -> Result<Vec<Value>> {
    if function.params().len() != args.len() {
        return Err(Error::message(format!(
            "entry expects {} arguments, received {}",
            function.params().len(),
            args.len()
        )));
    }
    function
        .params()
        .iter()
        .zip(args)
        .map(|(&ty, text)| {
            Ok(parse_scalar!(text, ty;
                F32 => f32 => f32,
                F64 => f64 => f64,
                I32 => i32 => i32,
                I64 => i64 => i64,
                U32 => u32 => u32,
                U64 => u64 => u64,
            ))
        })
        .collect()
}

macro_rules! display_scalar {
    ($value:expr; $(
        $variant:ident => $accessor:ident
    ),+ $(,)?) => {
        match $value.ty() {
            $(ValueType::$variant => $value
                .$accessor(u32::MAX, u32::MAX)?
                .to_string(),)+
        }
    };
}

fn value_text(value: Value) -> Result<String> {
    let value = display_scalar!(value;
        F32 => as_f32,
        F64 => as_f64,
        I32 => as_i32,
        I64 => as_i64,
        U32 => as_u32,
        U64 => as_u64,
    );
    Ok(format!("{value}\n"))
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use polyasm::{
        Instruction, Opcode, UNUSED_REGISTER,
        polyasm_format::pulley::{
            self, AbiParam, AbiType, CallConv, Function as PulleyFunction,
            Image, Linkage,
        },
    };

    use crate::{always, example};

    use super::*;

    struct LinkedDevice {
        id: String,
    }

    impl polyasm_runtime::PreparedDeviceRuntime for LinkedDevice {
        fn device_id(&self) -> &str {
            &self.id
        }

        fn runtime_fingerprint(&self) -> polyasm_compiler::ModuleDigest {
            polyasm_compiler::ModuleDigest::from_words([7, 8, 9, 10])
        }

        fn supports(&self, target: &polyasm_compiler::target::Target) -> bool {
            matches!(target, polyasm_compiler::target::Target::Verilog(_))
        }

        fn supports_plan_transactions(&self) -> bool {
            true
        }

        fn begin_plan_update(&mut self) -> polyasm_runtime::Result<()> {
            Ok(())
        }

        fn commit_plan_update(&mut self) {}

        fn rollback_plan_update(&mut self) {}

        fn retain_plan_regions(
            &mut self,
            _regions: &[polyasm_compiler::Region],
        ) -> polyasm_runtime::Result<()> {
            Ok(())
        }

        fn prepare(
            &mut self,
            _target: &polyasm_compiler::target::Target,
            _region: &polyasm_compiler::Region,
        ) -> polyasm_runtime::Result<polyasm_runtime::DevicePreparation>
        {
            Ok(polyasm_runtime::DevicePreparation::Ready)
        }

        fn failure_policy(
            &self,
            _region: &polyasm_compiler::Region,
        ) -> polyasm_runtime::RegionFailurePolicy {
            polyasm_runtime::RegionFailurePolicy::Fallback
        }

        fn invoke(
            &mut self,
            _target: &polyasm_compiler::target::Target,
            _region: &polyasm_compiler::Region,
            _inputs: &[Value],
            _context: polyasm_runtime::RegionContext<'_>,
        ) -> polyasm_runtime::Result<polyasm_runtime::DeviceExecution> {
            Ok(polyasm_runtime::DeviceExecution::new(vec![Value::i64(42)]))
        }
    }

    fn module(source: &str) -> Module {
        let mut module = polyasm_frontend::compile_rust(
            source,
            polyasm_frontend::CompileOptions::release(),
        )
        .unwrap();
        always::derive_and_preserve(&mut module).unwrap();
        module
    }

    fn linked_mixed_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "portable",
            vec![],
            Some(ValueType::U32),
            vec![],
            vec![Instruction::new(
                Opcode::PortableFallback,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            )],
        ));
        module.push_function(Function::new(
            "wasm-region",
            vec![],
            Some(ValueType::U32),
            vec![ValueType::U32],
            vec![
                Instruction::constant(ValueType::U32, 0, 7),
                Instruction::return_(ValueType::U32, 0),
            ],
        ));
        let mut image = Image::new(0);
        image.push_function(PulleyFunction::defined(
            "portable",
            Linkage::Export,
            CallConv::Fast,
            vec![],
            vec![AbiParam::normal(AbiType::I32)],
            1,
            vec![69, 0, 42, 0, 1],
            vec![],
        ));
        image.push_function(PulleyFunction::defined(
            "wasm-region",
            Linkage::Export,
            CallConv::Fast,
            vec![],
            vec![AbiParam::normal(AbiType::I32)],
            1,
            vec![69, 0, 7, 0, 1],
            vec![],
        ));
        module.push_section(pulley::encode(&image).unwrap());
        module
    }

    #[test]
    fn runs_auto_placement_interpreter_and_internal_wasm() {
        let _memory = lock_memory();
        let module =
            module("pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }");
        let args = ["19".into(), "23".into()];
        assert_eq!(
            run(&module, &args, BuiltinCost::SteadyState, Engine::Auto)
                .unwrap(),
            "42\n"
        );
        assert_eq!(
            run(&module, &args, BuiltinCost::default(), Engine::Interpreter,)
                .unwrap(),
            "42\n"
        );
        assert_eq!(
            run(&module, &args, BuiltinCost::default(), Engine::Wasm).unwrap(),
            "42\n"
        );
    }

    #[test]
    fn linked_pulley_fallback_runs_on_every_cli_engine() {
        let _memory = lock_memory();
        let module = linked_mixed_module();
        for engine in [
            Engine::Auto,
            Engine::Ebpf,
            Engine::Interpreter,
            Engine::Wasm,
        ] {
            let cost = if engine == Engine::Auto {
                BuiltinCost::SteadyState
            } else {
                BuiltinCost::default()
            };
            assert_eq!(
                run(&module, &[], cost, engine)
                    .unwrap_or_else(|error| panic!("{engine:?}: {error}")),
                "42\n",
            );
        }
        let placement =
            AutoPlacement::local(polyasm_compiler::Workload::queries(1))
                .unwrap();
        let report = run_with_placement_report(
            &module,
            &[],
            BuiltinCost::SteadyState,
            &placement,
        )
        .unwrap();
        assert!(report.contains("proof=PortableBootstrap"), "{report}");
        assert!(report.contains("optimal=false"), "{report}");
        assert!(
            report.lines().any(|line| line.starts_with("candidate:")
                && line.contains("function=1")
                && line.contains("target=Ebpf")
                && line.contains("lane=EbpfKernel")),
            "{report}",
        );
        assert!(
            report.lines().any(|line| {
                line.starts_with("prepared:")
                    && line.contains("function=0")
                    && line.contains("visits=1")
                    && line.contains("ready=true")
            }),
            "{report}",
        );
        let deferred = report
            .lines()
            .find(|line| {
                line.starts_with("prepared:") && line.contains("function=1")
            })
            .unwrap();
        assert!(
            deferred.contains("visits=0")
                && deferred.contains("ready=false")
                && deferred.contains("scope=None"),
            "{report}",
        );
        assert!(report.lines().any(|line| {
            line.starts_with("executed:")
                && line.contains("function=0")
                && line.contains("completed=true")
        }));
        assert!(!report.lines().any(|line| {
            line.starts_with("executed:")
                && (line.contains("function=1")
                    || line.contains("lane=EbpfKernel"))
        }));
        assert!(report.contains("fallback_regions=1"), "{report}");
        assert!(report.ends_with("42\n"), "{report}");
    }

    #[test]
    fn linked_region_executor_runs_exact_inventory_device() {
        use polyasm_compiler::environment::{
            ActivationTelemetrySample, DeviceClass, DeviceResource, MetricKind,
            MetricOrigin, RegionTelemetrySample,
        };
        use polyasm_compiler::target::Target;

        let _memory = lock_memory();
        let module = module("pub fn answer() -> i64 { 42 }");
        let mut placement =
            AutoPlacement::local(polyasm_compiler::Workload::queries(1))
                .unwrap();
        let target =
            Target::Verilog(String::from(polyasm_runtime::AUTO_FPGA_TARGET));
        placement.environment_mut().devices.insert(
            DeviceResource::new(
                "fpga0",
                DeviceClass::Fpga,
                vec![target.clone()],
            )
            .with_runtime_fingerprint(
                polyasm_compiler::ModuleDigest::from_words([7, 8, 9, 10]),
            )
            .unwrap(),
        );
        let host = polyasm_compiler::ModuleDigest::from_bytes(
            b"cli-linked-device-test-host",
        );
        placement.environment_mut().host_identity = Some(host);
        let artifact = polyasm_compiler::ModuleDigest::from_bytes(
            &polyasm::encode(&module).unwrap(),
        );
        let graph = polyasm_compiler::specialize_closed_calls(
            &polyasm_compiler::lower_module(&module).unwrap(),
        )
        .unwrap();
        let candidates = polyasm_compiler::GuestPlacementPlanner
            .candidate_graphs_with_cost_and_roots_for_artifact(
                &graph,
                placement.hints(),
                placement.model(),
                placement.workload(),
                placement.environment(),
                &BuiltinCost::default(),
                &[polyasm_compiler::DemandRoot::entry(graph.entry.unwrap())],
                artifact,
            )
            .unwrap();
        let (_, graphs, _, _) = candidates.into_parts();
        let samples = graphs
            .iter()
            .flat_map(|graph| graph.regions())
            .filter(|region| region.visits() != 0)
            .flat_map(|region| region.candidates())
            .filter(|candidate| {
                candidate.regional_execution_accounting
                    == polyasm_compiler::RegionalExecutionAccounting::ExactPerVisitInclusive
            })
            .map(|candidate| {
                (
                    candidate.region_telemetry.clone().unwrap(),
                    if candidate.device.as_deref() == Some("fpga0") {
                        1
                    } else {
                        100
                    },
                )
            })
            .collect::<Vec<_>>();
        let mut activations = Vec::new();
        let mut sequence = 1_u64;
        for (region, _) in &samples {
            if activations.contains(&region.activation) {
                continue;
            }
            activations.push(region.activation.clone());
            placement.environment_mut().telemetry.push_activation(
                ActivationTelemetrySample {
                    activation: region.activation.clone(),
                    host: Some(host),
                    kind: MetricKind::ExecutionSetupNs,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value: 1,
                },
            );
            sequence += 1;
        }
        for (region, value) in samples {
            placement.environment_mut().telemetry.push_region(
                RegionTelemetrySample {
                    region: region.clone(),
                    kind: MetricKind::RegionPreparationNs,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value: 1,
                },
            );
            sequence += 1;
            placement.environment_mut().telemetry.push_region(
                RegionTelemetrySample {
                    region,
                    kind: MetricKind::RegionExecutionNsPerVisit,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value,
                },
            );
            sequence += 1;
        }
        let mut regions = Tier1RegionExecutor::new(placement.board().clone());
        regions
            .register_device_runtime(LinkedDevice {
                id: String::from("fpga0"),
            })
            .unwrap();
        let report = run_with_placement_output(
            &module,
            &[],
            BuiltinCost::default(),
            &placement,
            regions,
            true,
        )
        .unwrap();

        assert!(report.lines().any(|line| {
            line.starts_with("executed:")
                && line.contains("completed=true")
                && line.contains("device=Some(\"fpga0\")")
        }));
        assert!(report.ends_with("42\n"), "{report}");
    }

    #[test]
    fn parses_unsigned_and_float_arguments_by_signature() {
        let unsigned = module("pub fn id(value: u32) -> u32 { value }");
        assert_eq!(
            parse_values(&unsigned.functions()[0], &["42".into()]).unwrap(),
            [Value::u32(42)]
        );

        let float = Value::f64(1.5);
        assert_eq!(value_text(float).unwrap(), "1.5\n");
    }

    #[test]
    fn transfers_hello_through_edma_and_epipe_on_every_portable_engine() {
        let _memory = lock_memory();
        let module = example::hello();
        for engine in [
            Engine::Auto,
            Engine::Ebpf,
            Engine::Interpreter,
            Engine::Wasm,
        ] {
            assert_eq!(
                run(&module, &[], BuiltinCost::default(), engine).unwrap(),
                core::str::from_utf8(example::HELLO_MESSAGE).unwrap(),
            );
        }
    }

    #[test]
    fn auto_report_never_bypasses_hybrid_for_static_transfer_guest() {
        let _memory = lock_memory();
        let module = example::hello();
        assert!(
            polyasm_runtime::StaticTransferArtifact::compile(&module).is_ok()
        );
        let placement =
            AutoPlacement::local(polyasm_compiler::Workload::queries(1))
                .unwrap();
        let report = run_with_placement_report(
            &module,
            &[],
            BuiltinCost::default(),
            &placement,
        )
        .unwrap();
        let prepared = report
            .lines()
            .find(|line| line.starts_with("prepared:"))
            .unwrap();
        let routed = report
            .lines()
            .find(|line| line.starts_with("routed:"))
            .unwrap();
        for key in ["invocation", "epoch", "sequence", "function", "block"] {
            let value = prepared
                .split_whitespace()
                .find(|field| field.starts_with(&format!("{key}=")))
                .unwrap();
            assert!(routed.split_whitespace().any(|field| field == value));
        }
        assert!(
            report.lines().any(|line| line.starts_with("executed:"))
                || routed.contains("route=Control")
                || routed.contains("route=Call")
        );
        assert!(report.contains("regions="), "{report}");
        assert!(
            report.ends_with(
                core::str::from_utf8(example::HELLO_MESSAGE).unwrap()
            )
        );
    }

    #[cfg(all(
        feature = "pinned-memory",
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    #[test]
    fn hosted_cli_default_is_fixed_and_pinned() {
        use polyasm_runtime::{
            FixedMemory, LINEAR_MEMORY_BASE, MemoryLayout, PinnedMemory,
        };

        let _memory = lock_memory();
        let module = module("pub fn answer() -> i64 { 42 }");
        let mut memory = memory(&module).unwrap();
        let _: &PinnedMemory = &memory;
        let layout =
            MemoryLayout::capture(&mut memory, module.memory_pages()).unwrap();

        assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
        assert_eq!(layout.bytes(), memory.as_slice().len());
        assert!(layout.is_pinned());
        assert!(layout.matches(&mut memory));
    }
}
