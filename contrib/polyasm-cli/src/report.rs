use alloc::string::String;
use core::fmt::Write;

use polyasm::{Module, ValueType};
use polyasm_compiler::{
    BuiltinCost, CostModel, GraphPartitioner, PlacementPlanner, Target,
    Workload,
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    cost::{ExecutionCost, TargetCost, TransferCost},
    environment::PlacementEnvironment,
    lower_module,
};

use crate::{
    artifact::{default_machine_clock, host_architecture},
    error::{Error, Result},
};

pub fn inspect(module: &Module) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "format: {}", polyasm::FORMAT_VERSION);
    let _ = writeln!(output, "memory-pages: {}", module.memory_pages());
    let _ = writeln!(output, "entry: {}", module.entry());
    let _ = writeln!(output, "functions: {}", module.functions().len());
    for (index, function) in module.functions().iter().enumerate() {
        let _ = write!(output, "  [{index}] {}(", function.name());
        write_types(&mut output, function.params());
        let _ = write!(output, ")");
        if let Some(result) = function.result() {
            let _ = write!(output, " -> {result:?}");
        }
        let _ = writeln!(
            output,
            " registers={} instructions={} hints={} locations={} source={:?}",
            function.registers().len(),
            function.code().len(),
            function.hints().len(),
            function.locations().len(),
            function.source(),
        );
    }
    let _ = writeln!(output, "sources: {}", module.sources().len());
    for (index, source) in module.sources().iter().enumerate() {
        let _ = writeln!(
            output,
            "  [{index}] {:?} path={:?} bytes={}",
            source.language(),
            source.path(),
            source.contents().len(),
        );
    }
    output
}

fn write_types(output: &mut String, types: &[ValueType]) {
    for (index, ty) in types.iter().enumerate() {
        if index != 0 {
            output.push_str(", ");
        }
        let _ = write!(output, "{ty:?}");
    }
}

pub fn plan(module: &Module, cost: BuiltinCost) -> Result<String> {
    let graph = lower_module(module)?;
    let entry = graph
        .entry
        .ok_or_else(|| Error::message("module has no entry function"))?;
    let function = graph
        .functions
        .get(entry as usize)
        .ok_or_else(|| Error::message("entry function is missing"))?;
    let hints = AnalysisHints {
        machine_clock: Some(default_machine_clock()),
    };
    let report = FunctionAnalyzer.analyze(function, hints)?;
    let instructions = function
        .blocks
        .iter()
        .map(|block| block.instructions.len() as u64 + 1)
        .sum::<u64>()
        .max(1);
    let mut model = CostModel::new(target_cost(
        Target::Wasm,
        0,
        instructions.saturating_mul(4),
    ))?;

    macro_rules! insert_costs {
        ($model:expr; $($target:expr => ($setup:expr, $scale:expr)),+ $(,)?) => { $(
            $model.insert(target_cost(
                $target,
                $setup,
                instructions.saturating_mul($scale),
            ));
        )+ };
    }

    insert_costs!(model;
        Target::Rust => (10_000, 2),
        Target::Ebpf => (50_000, 1),
        Target::Xdp => (60_000, 1),
        Target::Verilog("xilinx-zynq-7000-100mhz".into()) => (250_000, 1),
        Target::Cxl => (150_000, 1),
        Target::Cuda => (200_000, 1),
        Target::Dpa => (180_000, 1),
        Target::Ptx => (200_000, 1),
        Target::P4 => (180_000, 1),
        Target::LlvmBridge => (220_000, 1),
        Target::Native(host_architecture()) => (20_000, 1),
    );
    let environment = PlacementEnvironment::local();
    let workload = Workload::queries(1);
    let placement = PlacementPlanner.plan_with_environment_and_cost(
        &report,
        &model,
        workload,
        &environment,
        &cost,
    )?;
    let graph_plan = GraphPartitioner.plan_with_cost(
        function,
        hints,
        &model,
        workload,
        &environment,
        &cost,
    )?;

    const CAPABILITIES: &[(Capability, &str)] = &[
        (Capability::Wasm, "Wasm"),
        (Capability::Rust, "Rust"),
        (Capability::Ebpf, "EBPF"),
        (Capability::Xdp, "XDP"),
        (Capability::Verilog, "Verilog"),
        (Capability::StaticMemory, "StaticMemory"),
        (Capability::StaticMemoryUpper, "StaticMemoryUpper"),
        (Capability::LinuxSafe, "LinuxSafe"),
        (Capability::StaticClock, "StaticClock"),
        (Capability::Accelerator, "Accelerator"),
        (Capability::Native, "Native"),
    ];
    let mut output = String::new();
    let _ = writeln!(output, "cost: {}", cost.name());
    let _ = writeln!(output, "function: {}", function.name);
    output.push_str("proofs:");
    for &(capability, name) in CAPABILITIES {
        if report.proves(capability) {
            let _ = write!(output, " {name}");
        }
    }
    output.push('\n');
    if let Some(cycles) = report.static_cycles() {
        let _ = writeln!(output, "static-cycles: {cycles}");
    }
    let _ = writeln!(output, "placement: {:?}", placement.target);
    let _ = writeln!(output, "device: {:?}", placement.device);
    let _ = writeln!(output, "total-ns: {}", placement.cost.total_ns);
    let _ = writeln!(output, "wasm-fallback: {}", placement.used_wasm_fallback);
    output.push_str("regions:\n");
    for region in graph_plan.regions() {
        let _ = writeln!(
            output,
            "  block={} target={:?} device={:?} inputs={:?} outputs={:?} total-ns={} wasm-fallback={}",
            region.block(),
            region.placement().target,
            region.placement().device,
            region.inputs(),
            region.outputs(),
            region.placement().cost.total_ns,
            region.placement().used_wasm_fallback,
        );
    }
    if !report.rejections().is_empty() {
        output.push_str("rejections:\n");
        for rejection in report.rejections() {
            let _ = writeln!(
                output,
                "  {:?}: {:?} block={:?} instruction={:?}",
                rejection.capability,
                rejection.reason,
                rejection.block,
                rejection.instruction,
            );
        }
    }
    Ok(output)
}

fn target_cost(target: Target, setup_ns: u64, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns,
            ns_per_query,
        },
    }
}

#[cfg(test)]
mod tests {
    use crate::{args::Language, source};

    use super::*;

    fn module() -> Module {
        let source = "pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }";
        polyasm::decode(&source::compile(source, Language::Rust, true).unwrap())
            .unwrap()
    }

    #[test]
    fn inspection_and_plan_are_deterministic() {
        let module = module();
        let inspected = inspect(&module);
        assert!(inspected.contains("functions: 1"));
        assert!(inspected.contains("add(I64, I64) -> I64"));

        let planned = plan(&module, BuiltinCost::default()).unwrap();
        assert!(planned.contains("cost: paper-indis-2026"));
        assert!(planned.contains("proofs: Wasm Rust"));
        assert!(!planned.contains("proofs: Wasm Rust EBPF"));
        assert!(planned.contains("placement:"));
        assert!(planned.contains("total-ns:"));
    }
}
