extern crate alloc;

mod atomic;
mod contract;
mod instruction;
mod support;
mod validation;

use alloc::{format, vec::Vec};

use polyasm_compiler::graph::Function;

use super::{
    model::EmittedDesign,
    parser::parse_design,
    syntax::{Design, Module},
};
use crate::Result;

use self::support::{
    atomic_module_ports, declaration, invalid, local_parameters, parameter,
    port_matches,
};

pub(super) fn parse(
    source: &str,
    contract: &Function,
) -> Result<EmittedDesign> {
    let design = parse_design(source)?;
    elaborate(design, contract)
}

pub(super) fn verify_contract(
    design: &EmittedDesign,
    function: &Function,
) -> Result<()> {
    contract::verify_design(design, function)
}

fn elaborate(design: Design, contract: &Function) -> Result<EmittedDesign> {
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
    atomic::validate_module(atomic)?;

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
        atomic_cycles: atomic_main.then_some(atomic_cycles),
        clock_hz,
        instructions,
        params,
        registers,
        returns,
        static_cycles,
    })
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
