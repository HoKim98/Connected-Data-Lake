extern crate alloc;

mod atomic;
mod contract;
mod instruction;
mod support;
mod validation;

use alloc::{format, vec::Vec};

use polytime_compiler::{
    capability::InstructionClass,
    emit::{AtomicImplementation, FpgaBoard},
    graph::Function,
};

use self::support::{
    atomic_module_ports, declaration, invalid, local_parameters, parameter,
    port_matches,
};
use crate::{
    Result,
    verilog::{
        model::EmittedDesign,
        parser::parse_design,
        syntax::{Design, Module},
    },
};

pub(super) fn parse(
    source: &str,
    board: &FpgaBoard,
    contract: &Function,
) -> Result<EmittedDesign> {
    let design = parse_design(source)?;
    elaborate(design, board, contract)
}

pub(super) fn verify_contract(
    design: &EmittedDesign,
    function: &Function,
) -> Result<()> {
    contract::verify_design(design, function)
}

fn elaborate(
    design: Design,
    board: &FpgaBoard,
    contract: &Function,
) -> Result<EmittedDesign> {
    let [main, atomic] = design.modules.as_slice() else {
        return Err(invalid());
    };
    validate_modules(main, atomic)?;
    let clock_hz = parameter(main, "POLYASM_CLOCK_HZ", 64)?;
    let static_cycles = parameter(main, "POLYASM_STATIC_CYCLES", 64)?;
    if parameter(atomic, "POLYASM_CLOCK_HZ", 64)? != clock_hz {
        return Err(invalid());
    }
    let atomic_cycles = parameter(atomic, "POLYASM_ATOMIC_CYCLES", 16)?;
    let implementation = atomic::validate_module(atomic)?;
    verify_board(board, clock_hz, atomic_cycles, implementation)?;

    let atomic_main = declaration(main, "atomic_step").is_some();
    contract::validate_main_ports(main, contract, atomic_main)?;
    let params = contract.signature.params.clone();
    let mut registers = contract::registers(main)?;
    if registers.len() < params.len() {
        return Err(invalid());
    }
    for (&ty, register) in params.iter().zip(&mut registers) {
        *register = ty;
    }
    let mut instructions = instruction::assignments(main, &registers)?;
    let atomics = if atomic_main {
        atomic::parse(main, &registers)?
    } else {
        validation::validate_combinational_main(main, params.len())?;
        Vec::new()
    };
    validation::validate_main_items(main, &registers, params.len(), &atomics)?;
    instructions.extend(atomics);
    let returns = contract::returns(main, contract.signature.returns.len())?;
    Ok(EmittedDesign {
        atomic_cycles,
        clock_hz,
        instructions,
        params,
        registers,
        returns,
        static_cycles,
    })
}

/// Verifies the parsed design is the RTL of exactly one board target.
///
/// LANG rule 12 gives every board its own target because its per-class clock
/// table and its atomic implementation both differ, so a design is bound to
/// all three: the clock rate, the `Atomic` entry of the board cycle table that
/// the atomic unit declares, and the implementation its memory array carries.
/// Another board's RTL is rejected here, never re-timed onto this one.
fn verify_board(
    board: &FpgaBoard,
    clock_hz: u64,
    atomic_cycles: u64,
    atomic: AtomicImplementation,
) -> Result<()> {
    let clock = board.clock();
    if clock_hz != clock.clock_hz()
        || atomic != board.atomic()
        || clock.cycles(InstructionClass::Atomic)
            != u16::try_from(atomic_cycles).ok()
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_modules(main: &Module, atomic: &Module) -> Result<()> {
    let expected_atomic_ports = atomic_module_ports();
    if atomic.name != format!("{}_atomic", main.name)
        || !main.parameters.is_empty()
        || local_parameters(main) != 2
        || atomic.ports.len() != expected_atomic_ports.len()
        || atomic
            .ports
            .iter()
            .zip(&expected_atomic_ports)
            .any(|(actual, expected)| !port_matches(actual, expected))
    {
        return Err(invalid());
    }
    Ok(())
}
