extern crate alloc;

use alloc::{format, vec::Vec};

use polytime_compiler::graph::{Function, ValueType};

use crate::{
    Result,
    verilog::{
        elaborate::support::{
            identifier, indexed_name, indexed_register, invalid, port,
            port_matches, range_width, register,
        },
        model::EmittedDesign,
        syntax::{Direction, Item, Module, NetKind},
    },
};

pub(super) fn verify_design(
    design: &EmittedDesign,
    function: &Function,
) -> Result<()> {
    if design.params.len() != function.signature.params.len()
        || design
            .params
            .iter()
            .zip(&function.signature.params)
            .any(|(parsed, source)| parsed.width() != source.width())
    {
        return Err(invalid());
    }
    if design.returns.len() != function.signature.returns.len()
        || design.returns.iter().zip(&function.signature.returns).any(
            |(&register, ty)| {
                design
                    .registers
                    .get(register as usize)
                    .is_none_or(|register_ty| register_ty.width() != ty.width())
            },
        )
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn validate_main_ports(
    module: &Module,
    contract: &Function,
    atomic: bool,
) -> Result<()> {
    let mut expected = Vec::new();
    expected.push(port("clk", Direction::Input, NetKind::Wire, None));
    expected.push(port("reset_n", Direction::Input, NetKind::Wire, None));
    if atomic {
        expected.push(port("request", Direction::Input, NetKind::Wire, None));
    }
    for (index, ty) in contract.signature.params.iter().enumerate() {
        expected.push(port(
            &format!("in_{index}"),
            Direction::Input,
            NetKind::Wire,
            Some(ty.width()),
        ));
    }
    for (index, ty) in contract.signature.returns.iter().enumerate() {
        expected.push(port(
            &format!("out_{index}"),
            Direction::Output,
            NetKind::Wire,
            Some(ty.width()),
        ));
    }
    if atomic {
        expected.push(port("ready", Direction::Output, NetKind::Reg, None));
    }
    if module.ports.len() != expected.len()
        || module
            .ports
            .iter()
            .zip(expected)
            .any(|(actual, expected)| !port_matches(actual, &expected))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn registers(module: &Module) -> Result<Vec<ValueType>> {
    let mut output = Vec::new();
    for item in &module.items {
        let Item::Declaration(declaration) = item else {
            continue;
        };
        let Some(index) = indexed_name(&declaration.name, "r") else {
            continue;
        };
        if index != output.len()
            || !declaration.attributes.is_empty()
            || declaration.array.is_some()
        {
            return Err(invalid());
        }
        output.push(match declaration.range.as_ref().and_then(range_width) {
            Some(32) => ValueType::U32,
            Some(64) => ValueType::U64,
            _ => return Err(invalid()),
        });
    }
    if module.items.iter().any(|item| {
        matches!(
            item,
            Item::Declaration(declaration)
                if declaration.name.starts_with('r')
                    && indexed_register(&declaration.name).is_none()
        )
    }) {
        return Err(invalid());
    }
    Ok(output)
}

pub(super) fn returns(module: &Module, count: usize) -> Result<Vec<u16>> {
    let mut output = Vec::new();
    for item in &module.items {
        let Item::Assignment(assignment) = item else {
            continue;
        };
        let Some(name) = identifier(&assignment.target) else {
            continue;
        };
        let Some(index) = indexed_name(name, "out_") else {
            continue;
        };
        if assignment.nonblocking || index != output.len() {
            return Err(invalid());
        }
        output.push(register(&assignment.value)?);
    }
    if output.len() != count {
        return Err(invalid());
    }
    if module.items.iter().any(|item| {
        matches!(
            item,
            Item::Assignment(assignment)
                if identifier(&assignment.target)
                    .is_some_and(|name| name.starts_with("out_")
                        && indexed_name(name, "out_").is_none())
        )
    }) {
        return Err(invalid());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use polytime_compiler::graph::{Signature, ValueType};

    use super::*;
    use crate::verilog::{
        model::EmittedInstruction,
        syntax::{Assignment, Declaration, Expression, Number, Radix, Range},
    };

    #[test]
    fn register_and_return_bindings_form_one_typed_contract() {
        let module = Module {
            items: vec![
                Item::Declaration(Declaration {
                    array: None,
                    attributes: vec![],
                    initial: None,
                    kind: NetKind::Wire,
                    name: String::from("r0"),
                    range: Some(range(31)),
                }),
                Item::Assignment(Assignment {
                    nonblocking: false,
                    target: Expression::Identifier(String::from("out_0")),
                    value: Expression::Identifier(String::from("r0")),
                }),
            ],
            name: String::from("typed"),
            parameters: vec![],
            ports: vec![],
        };

        let registers = registers(&module).unwrap();
        let returns = returns(&module, 1).unwrap();
        assert_eq!(registers, [ValueType::U32]);
        assert_eq!(returns, [0]);

        let function = Function::new(
            "typed",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        let mut design = EmittedDesign {
            atomic_cycles: 1,
            clock_hz: 1,
            instructions: Vec::<EmittedInstruction>::new(),
            params: vec![ValueType::U32],
            registers,
            returns,
            static_cycles: 1,
        };
        assert!(verify_design(&design, &function).is_ok());
        design.params[0] = ValueType::F64;
        assert!(verify_design(&design, &function).is_err());
    }

    fn range(upper: u64) -> Range {
        Range {
            lower: Expression::Number(Number {
                radix: Radix::Decimal,
                value: 0,
                width: None,
            }),
            upper: Expression::Number(Number {
                radix: Radix::Decimal,
                value: upper,
                width: None,
            }),
        }
    }
}
