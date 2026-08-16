use alloc::{string::String, vec};

use polyasm::{
    Function, Instruction, Module as BytecodeModule, Opcode, Syscall,
    UNUSED_REGISTER, ValueType,
};

use super::ExecutionLane;
use crate::{
    capability::AnalysisHints,
    cost::{
        Cost, CostBreakdown, CostModel, ExecutionCost, LaneTargetCost,
        TargetCost, TransferCost, Workload,
    },
    emit::verilog::FpgaBoard,
    environment::{
        DeviceClass, DeviceInventory, DeviceResource, PlacementEnvironment,
        TelemetrySnapshot,
    },
    error::Result,
    lower_module,
    target::Target,
};

pub(super) const FPGA: &str = "xilinx-alveo-u250-250mhz";

pub(super) fn mixed_guest() -> BytecodeModule {
    let mut module = BytecodeModule::new(1);
    module.push_function(Function::new(
        "heterogeneous",
        vec![],
        Some(ValueType::U64),
        vec![
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U32,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::F32,
        ],
        vec![
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::new(
                Opcode::Nop,
                ValueType::I32,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                UNUSED_REGISTER,
                0,
            ),
            Instruction::branch(9),
            Instruction::constant(ValueType::U64, 0, 1),
            Instruction::constant(ValueType::U64, 1, 0),
            Instruction::constant(ValueType::U64, 2, 0),
            Instruction::syscall(3, 0, Syscall::EpipeReceive),
            Instruction::branch(14),
            Instruction::constant(ValueType::U64, 5, 19),
            Instruction::constant(ValueType::U64, 6, 23),
            Instruction::binary(Opcode::Add, ValueType::U64, 7, 5, 6),
            Instruction::branch(18),
            Instruction::constant(ValueType::F32, 8, 0x3f80_0000),
            Instruction::return_(ValueType::U64, 7),
        ],
    ));
    module
}
pub(super) fn target_cost(target: Target, nanoseconds: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: nanoseconds,
        },
    }
}
pub(super) fn model() -> CostModel {
    let verilog = Target::Verilog(String::from(FPGA));
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 20));
    model.insert(target_cost(verilog, 1));
    model
}

pub(super) fn environment(class: DeviceClass) -> PlacementEnvironment {
    let verilog = Target::Verilog(String::from(FPGA));
    let mut devices = DeviceInventory::default();
    let device = if class == DeviceClass::Cpu {
        DeviceResource::internal_verilog_emulator(verilog).unwrap()
    } else {
        DeviceResource::new("verilog0", class, vec![verilog])
    };
    devices.insert(device);
    PlacementEnvironment {
        devices,
        telemetry: TelemetrySnapshot::default(),
        host_identity: None,
        host_available: true,
        kernel_runtime_fingerprint: None,
    }
}

pub(super) fn hints() -> AnalysisHints {
    AnalysisHints {
        machine_clock: Some(FpgaBoard::from_target(FPGA).unwrap().clock()),
    }
}

pub(super) fn two_region_guest() -> crate::graph::Module {
    let mut function = crate::graph::Function::new(
        "two_regions",
        crate::graph::Signature::default(),
    );
    function.blocks.push(crate::graph::BasicBlock::new(
        vec![crate::graph::Instruction::Nop],
        crate::graph::Terminator::Jump(1),
    ));
    function.blocks.push(crate::graph::BasicBlock::new(
        vec![crate::graph::Instruction::Nop],
        crate::graph::Terminator::Return(vec![]),
    ));
    crate::graph::Module {
        debug: None,
        entry: Some(0),
        functions: vec![function],
        memory_pages: 1,
    }
}

pub(super) fn one_region_guest() -> crate::graph::Module {
    let mut function = crate::graph::Function::new(
        "one_region",
        crate::graph::Signature::default(),
    );
    function.blocks.push(crate::graph::BasicBlock::new(
        vec![crate::graph::Instruction::Nop],
        crate::graph::Terminator::Return(vec![]),
    ));
    crate::graph::Module {
        debug: None,
        entry: Some(0),
        functions: vec![function],
        memory_pages: 1,
    }
}

pub(super) fn whole_path_paper_model() -> CostModel {
    let mut wasm = target_cost(Target::Wasm, 6_148_000_000);
    wasm.execute.setup_ns = 81_570_000_000;
    let mut model = CostModel::new(wasm.clone()).unwrap();
    model.insert_lane(
        LaneTargetCost::new(ExecutionLane::Wasm, wasm, 1, "local-fixed-memory")
            .with_activation_execution(),
    );
    let ebpf = target_cost(Target::Ebpf, 18_935_000_000);
    model.insert(ebpf.clone());
    for (lane, transport) in [
        (ExecutionLane::EbpfKernel, "kernel-path"),
        (ExecutionLane::EbpfUser, "user-path"),
    ] {
        model.insert_lane(
            LaneTargetCost::new(lane, ebpf.clone(), 1, transport)
                .with_activation_execution(),
        );
    }
    model
}

pub(super) fn rooted_call_guest() -> crate::graph::Module {
    let mut module = BytecodeModule::new(1);
    module.push_function(Function::new(
        "callee",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 7),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.push_function(Function::new(
        "unused",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 99),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    let entry = module.push_function(Function::new(
        "caller",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32, ValueType::U32, ValueType::U32],
        vec![
            Instruction::call(ValueType::U32, 0, 0, 0, 0),
            Instruction::call(ValueType::U32, 1, 0, 0, 0),
            Instruction::binary(Opcode::Add, ValueType::U32, 2, 0, 1),
            Instruction::return_(ValueType::U32, 2),
        ],
    ));
    module.set_entry(entry);
    let mut graph = lower_module(&module).unwrap();
    graph.functions[1].runtime_hints.push(77);
    graph
}

#[derive(Copy, Clone)]
pub(super) struct Opaque;

impl Cost for Opaque {
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        target.evaluate(workload)
    }
}
