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
    AutoPlacement, HybridExecutor, Interpreter, LaneMeasurements, LoopbackHost,
    PAGE_SIZE, Tier1RegionExecutor, Value,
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
    #[inline]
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

/// Reads the one monotonic clock every measured elapsed time comes from.
fn monotonic_ns() -> polyasm_runtime::Result<u64> {
    polyasm_runtime::linux::monotonic_ns().map_err(|_| {
        polyasm_runtime::Error::new(
            polyasm_runtime::ErrorKind::MemoryUnavailable,
            u32::MAX,
            u32::MAX,
        )
    })
}

/// Executes one throwaway guest that times every lane of every demanded
/// region, then publishes those elapsed times as runtime telemetry.
///
/// The measurement guest owns its own fixed memory, `LoopbackHost` and lane
/// set, and is dropped before the reported placement runs, so no eDMA/ePipe
/// effect and no prepared artifact of the measurement survives into it.
fn measured_placement(
    module: &Module,
    values: &[Value],
    cost: BuiltinCost,
    placement: &AutoPlacement,
) -> Result<AutoPlacement> {
    let measured = {
        let mut executor = HybridExecutor::with_parts_and_cost(
            module,
            memory(module)?,
            host()?,
            Tier1RegionExecutor::new(*placement.board()),
            placement.model(),
            placement.workload(),
            placement.environment(),
            placement.hints(),
            &cost,
        )?;
        executor.measure_entry(module, values, monotonic_ns)?
    };
    let mut placement = placement.clone();
    publish_measurements(placement.environment_mut(), &measured)?;
    Ok(placement)
}

/// Publishes one measured elapsed time per exact telemetry series.
fn publish_measurements(
    environment: &mut polyasm_compiler::environment::PlacementEnvironment,
    measured: &LaneMeasurements,
) -> Result<()> {
    polyasm_runtime::publish_lane_measurements(environment, measured)?;
    Ok(())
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
        true,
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
    measure: bool,
) -> Result<String> {
    let function = module
        .functions()
        .get(module.entry() as usize)
        .ok_or_else(|| Error::message("entry function is missing"))?;
    let values = parse_values(function, args)?;
    let measured = if measure {
        Some(measured_placement(module, &values, cost, placement)?)
    } else {
        None
    };
    let placement = measured.as_ref().unwrap_or(placement);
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
        placement_text::placement_record(
            &mut text,
            executor.placement_evidence(),
        )?;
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
            placement_text::paper_record(&mut text, "paper-reference", &paper)?;
        }
        if let Some(paper) = executor.placement_evidence().paper {
            placement_text::paper_record(&mut text, "paper-cost", &paper)?;
        }
        placement_text::candidate_records(
            &mut text,
            executor.candidate_availability(),
            executor.preparations(),
        )?;
        placement_text::prepared_records(
            &mut text,
            module,
            executor.preparations(),
        )?;
    }
    let results = executor.invoke_entry(&values)?;
    if show_placement {
        placement_text::executed_records(
            &mut text,
            module,
            executor.region_executor().events(),
        )?;
        placement_text::routed_records(
            &mut text,
            module,
            executor.region_executions(),
        )?;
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

/// Renders the ePipe byte stream and the one optional returned scalar.
pub(crate) fn execution_text(
    output: &[u8],
    values: &[Value],
) -> Result<String> {
    let output = core::str::from_utf8(output)
        .map_err(|_| Error::message("ePipe output is not UTF-8"))?;
    let mut text = String::from(output);
    text.push_str(&values_text(values)?);
    Ok(text)
}

/// Creates the one eDMA endpoint and ePipe channel every engine shares.
pub(crate) fn host() -> Result<LoopbackHost> {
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
        AlwaysScope, AlwaysScopeKind, Instruction,
        executable::{
            AbiParam, CallingConvention, Function as ExecutableFunction, Image,
            InstructionRecord, InstructionStream, Linkage, Opcode, ScalarType,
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
        let mut portable = Function::new(
            "portable",
            vec![],
            Some(ValueType::U32),
            vec![],
            vec![Instruction::portable_fallback(0)],
        );
        portable.push_always_scope(AlwaysScope::new(
            AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            0,
        ));
        module.push_function(portable);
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
        image.push_function(ExecutableFunction::defined(
            "portable",
            Linkage::Export,
            CallingConvention::Fast,
            vec![],
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(Opcode::Xconst16, 4, 1, vec![0, 42, 0])
                    .unwrap(),
                InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
            ])
            .unwrap(),
            vec![],
        ));
        image.push_function(ExecutableFunction::defined(
            "wasm-region",
            Linkage::Export,
            CallingConvention::Fast,
            vec![],
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(Opcode::Xconst16, 4, 1, vec![0, 7, 0])
                    .unwrap(),
                InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
            ])
            .unwrap(),
            vec![],
        ));
        module.push_section(polyasm::executable::encode(&image).unwrap());
        module
    }

    #[test]
    fn runtime_measurements_fill_only_missing_exact_series() {
        use polyasm_compiler::{
            ActivationIdentity, ExecutionLane, ModuleDigest, Workload,
            environment::{
                ActivationTelemetrySample, MetricKind, MetricOrigin,
                PlacementEnvironment, RegionTelemetryIdentity,
                RegionTelemetrySample,
            },
            target::Target,
        };

        let activation = ActivationIdentity {
            device: None,
            lane: ExecutionLane::Wasm,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Wasm,
            transport: String::from("wasm-region"),
        };
        let unavailable = ActivationIdentity {
            device: None,
            lane: ExecutionLane::EbpfUser,
            runtime_fingerprint: None,
            runtime_generation: 2,
            target: Target::Ebpf,
            transport: String::from("user-region"),
        };
        let host = ModuleDigest::from_words([1, 2, 3, 4]);
        let region = RegionTelemetryIdentity {
            activation: activation.clone(),
            artifact: ModuleDigest::from_words([5, 6, 7, 8]),
            block: 2,
            function: 1,
            host,
            workload: Workload::queries(1),
        };
        let mut environment = PlacementEnvironment::local();
        environment
            .telemetry
            .push_activation(ActivationTelemetrySample {
                activation: activation.clone(),
                host: Some(host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::External,
                sequence: 1,
                value: 11,
            });
        environment.telemetry.push_region(RegionTelemetrySample {
            region: region.clone(),
            kind: MetricKind::RegionPreparationNs,
            origin: MetricOrigin::External,
            sequence: 2,
            value: 12,
        });

        publish_measurements(
            &mut environment,
            &LaneMeasurements {
                measurements: vec![polyasm_runtime::LaneMeasurement {
                    activation_setup_ns: 101,
                    execution_ns: 103,
                    preparation_ns: 102,
                    region: region.clone(),
                }],
                unavailable: vec![unavailable.clone()],
            },
        )
        .unwrap();

        let activations = environment.telemetry.activation_samples();
        assert_eq!(activations.len(), 2);
        assert!(activations.contains(&ActivationTelemetrySample {
            activation,
            host: Some(host),
            kind: MetricKind::ExecutionSetupNs,
            origin: MetricOrigin::External,
            sequence: 1,
            value: 11,
        }));
        assert!(activations.iter().any(|sample| {
            sample.activation == unavailable
                && sample.host.is_none()
                && sample.kind == MetricKind::Available
                && sample.origin == MetricOrigin::Runtime
                && sample.value == 0
        }));

        let regions = environment.telemetry.region_samples();
        assert_eq!(regions.len(), 2);
        assert!(regions.contains(&RegionTelemetrySample {
            region: region.clone(),
            kind: MetricKind::RegionPreparationNs,
            origin: MetricOrigin::External,
            sequence: 2,
            value: 12,
        }));
        assert!(regions.iter().any(|sample| {
            sample.region == region
                && sample.kind == MetricKind::RegionExecutionNsPerVisit
                && sample.origin == MetricOrigin::Runtime
                && sample.value == 103
        }));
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
    fn linked_portable_fallback_runs_on_every_cli_engine() {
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
            false,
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
