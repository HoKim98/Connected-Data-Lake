extern crate alloc;

use alloc::{string::String, vec};

use crate::{
    capability::{AnalysisHints, CapabilityReport, FunctionAnalyzer},
    emit::verilog::FpgaBoard,
    environment::{DeviceClass, DeviceResource, PlacementEnvironment},
    graph::{BasicBlock, Function, Signature, Terminator},
    target::Target,
};

use super::{ExecutionCost, TargetCost, TransferCost};

pub(super) fn empty_report() -> CapabilityReport {
    let mut function = Function::new("empty", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap()
}

pub(super) fn runtime_report(key: u64) -> CapabilityReport {
    let mut function = Function::new("runtime", Signature::default());
    function.runtime_hints.push(key);
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap()
}

pub(super) fn static_clock_report(target: &str) -> CapabilityReport {
    let board = FpgaBoard::from_target(target).unwrap();
    let mut function = Function::new("static_clock", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(board.clock()),
            },
        )
        .unwrap()
}

pub(super) fn fpga_environment(target: &str) -> PlacementEnvironment {
    let mut environment = PlacementEnvironment::local();
    environment.host_identity =
        Some(crate::ModuleDigest::from_bytes(b"test-host"));
    environment.devices.insert(DeviceResource::new(
        "fpga0",
        DeviceClass::Fpga,
        vec![Target::Verilog(String::from(target))],
    ));
    environment
}

pub(super) fn target_cost(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}
