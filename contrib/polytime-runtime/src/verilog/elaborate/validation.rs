extern crate alloc;

use alloc::{format, vec::Vec};

use polytime_compiler::graph::ValueType;

use crate::{
    Result,
    verilog::{
        elaborate::support::{
            EventKind, assignment_is, block_assignments, declaration,
            declaration_count, expected_if, identifier, indexed_name,
            indexed_register, invalid, plain_declaration,
            statement_assignment_is, unique_always,
        },
        model::EmittedInstruction,
        syntax::{Item, Module, NetKind, Statement},
    },
};

pub(super) fn validate_combinational_main(
    module: &Module,
    params: usize,
) -> Result<()> {
    if module
        .items
        .iter()
        .any(|item| matches!(item, Item::Always(_) | Item::Instance(_)))
    {
        return Err(invalid());
    }
    for item in &module.items {
        let Item::Declaration(declaration) = item else {
            continue;
        };
        let Some(index) = indexed_register(&declaration.name) else {
            continue;
        };
        let binding = format!("in_{index}");
        if declaration.kind != NetKind::Wire
            || if usize::from(index) < params {
                declaration.initial.as_ref().and_then(identifier)
                    != Some(binding.as_str())
            } else {
                declaration.initial.is_some()
            }
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn validate_main_items(
    module: &Module,
    registers: &[ValueType],
    params: usize,
    atomics: &[EmittedInstruction],
) -> Result<()> {
    let atomic = declaration(module, "atomic_step").is_some();
    let controls = [
        "atomic_address",
        "atomic_big_endian",
        "atomic_busy",
        "atomic_expected",
        "atomic_launch_pending",
        "atomic_old_value",
        "atomic_operand",
        "atomic_operation",
        "atomic_ready",
        "atomic_request",
        "atomic_step",
        "atomic_width64",
    ];
    let mut instances = 0;
    let mut always = 0;
    for item in &module.items {
        match item {
            Item::Parameter(_) => {}
            Item::Assignment(assignment) => {
                let Some(name) = identifier(&assignment.target) else {
                    return Err(invalid());
                };
                if indexed_register(name).is_none()
                    && indexed_name(name, "out_").is_none()
                {
                    return Err(invalid());
                }
            }
            Item::Declaration(declaration) => {
                if indexed_register(&declaration.name).is_none()
                    && (!atomic
                        || !controls.contains(&declaration.name.as_str()))
                {
                    return Err(invalid());
                }
            }
            Item::Instance(instance) => {
                instances += 1;
                if !atomic
                    || instance.module != format!("{}_atomic", module.name)
                    || instance.name != "atomic_unit"
                    || !valid_atomic_connections(&instance.connections)
                {
                    return Err(invalid());
                }
            }
            Item::Always(_) => always += 1,
        }
    }
    if instances != usize::from(atomic) || always != usize::from(atomic) {
        return Err(invalid());
    }
    if atomic {
        for (control, kind, width) in [
            ("atomic_address", NetKind::Reg, Some(16)),
            ("atomic_big_endian", NetKind::Reg, None),
            ("atomic_busy", NetKind::Reg, None),
            ("atomic_expected", NetKind::Reg, Some(64)),
            ("atomic_launch_pending", NetKind::Reg, None),
            ("atomic_old_value", NetKind::Wire, Some(64)),
            ("atomic_operand", NetKind::Reg, Some(64)),
            ("atomic_operation", NetKind::Reg, Some(3)),
            ("atomic_ready", NetKind::Wire, None),
            ("atomic_request", NetKind::Reg, None),
            ("atomic_step", NetKind::Reg, Some(32)),
            ("atomic_width64", NetKind::Reg, None),
        ] {
            let Some(declared) = declaration(module, control) else {
                return Err(invalid());
            };
            if declaration_count(module, control) != 1
                || !plain_declaration(declared, kind, width)
            {
                return Err(invalid());
            }
        }
        for index in 0..params {
            if declaration(module, &format!("r{index}")).is_none_or(
                |declaration| {
                    declaration.kind != NetKind::Reg
                        || declaration.initial.is_some()
                },
            ) {
                return Err(invalid());
            }
        }
        for instruction in atomics {
            // An atomic store defines no register, so it contributes none.
            let EmittedInstruction::Atomic { dst: Some(dst), .. } = instruction
            else {
                continue;
            };
            if declaration(module, &format!("r{dst}"))
                .is_none_or(|declaration| declaration.kind != NetKind::Reg)
            {
                return Err(invalid());
            }
        }
        for (index, _) in registers.iter().enumerate() {
            let declaration = declaration(module, &format!("r{index}"))
                .ok_or_else(invalid)?;
            let is_atomic = atomics.iter().any(|instruction| {
                matches!(instruction, EmittedInstruction::Atomic { dst: Some(dst), .. } if usize::from(*dst) == index)
            });
            let expected_kind = if index < params || is_atomic {
                NetKind::Reg
            } else {
                NetKind::Wire
            };
            if declaration.kind != expected_kind
                || declaration.initial.is_some()
            {
                return Err(invalid());
            }
        }
        validate_atomic_main_sequence(module, params, atomics)?;
    }
    if registers.is_empty()
        && !module.ports.iter().all(|port| {
            !port.name.starts_with("in_") && !port.name.starts_with("out_")
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_atomic_main_sequence(
    module: &Module,
    params: usize,
    atomics: &[EmittedInstruction],
) -> Result<()> {
    let always = unique_always(module, EventKind::Posedge)?;
    let Statement::Block(root) = &always.statement else {
        return Err(invalid());
    };
    if root.len() != 1 {
        return Err(invalid());
    }
    let (reset, running) = expected_if(&root[0], "!reset_n")?;
    let reset = block_assignments(reset)?;
    let running = running.ok_or_else(invalid)?;
    let mut atomic_destinations = Vec::new();
    for instruction in atomics {
        let EmittedInstruction::Atomic { dst, .. } = instruction else {
            return Err(invalid());
        };
        if let Some(dst) = dst
            && !atomic_destinations.contains(dst)
        {
            atomic_destinations.push(*dst);
        }
    }
    if reset.len() != 5 + params + atomic_destinations.len()
        || !assignment_is(&reset, "ready", true, "1'b0")?
        || !assignment_is(&reset, "atomic_busy", true, "1'b0")?
        || !assignment_is(&reset, "atomic_launch_pending", true, "1'b0")?
        || !assignment_is(&reset, "atomic_request", true, "1'b0")?
        || !assignment_is(&reset, "atomic_step", true, "32'd0")?
    {
        return Err(invalid());
    }
    for index in 0..params {
        if !assignment_is(&reset, &format!("r{index}"), true, "'d0")? {
            return Err(invalid());
        }
    }
    for destination in atomic_destinations {
        if !assignment_is(&reset, &format!("r{destination}"), true, "'d0")? {
            return Err(invalid());
        }
    }

    let Statement::Block(running) = running else {
        return Err(invalid());
    };
    if running.len() != 3
        || !statement_assignment_is(&running[0], "ready", true, "1'b0")?
        || !statement_assignment_is(
            &running[1],
            "atomic_request",
            true,
            "1'b0",
        )?
    {
        return Err(invalid());
    }
    let (request, launch_if) =
        expected_if(&running[2], "!atomic_busy && request")?;
    let request = block_assignments(request)?;
    if request.len() != 3 + params
        || !assignment_is(&request, "atomic_busy", true, "1'b1")?
        || !assignment_is(&request, "atomic_launch_pending", true, "1'b1")?
        || !assignment_is(&request, "atomic_step", true, "32'd0")?
    {
        return Err(invalid());
    }
    for index in 0..params {
        if !assignment_is(
            &request,
            &format!("r{index}"),
            true,
            &format!("in_{index}"),
        )? {
            return Err(invalid());
        }
    }
    let (launch, completion_if) =
        expected_if(launch_if.ok_or_else(invalid)?, "atomic_launch_pending")?;
    let Statement::Block(launch) = launch else {
        return Err(invalid());
    };
    if launch.len() != 2
        || !statement_assignment_is(
            &launch[0],
            "atomic_launch_pending",
            true,
            "1'b0",
        )?
        || !matches!(&launch[1], Statement::Case { selector, .. } if identifier(selector) == Some("atomic_step"))
    {
        return Err(invalid());
    }
    let (completion, otherwise) =
        expected_if(completion_if.ok_or_else(invalid)?, "atomic_ready")?;
    let Statement::Block(completion) = completion else {
        return Err(invalid());
    };
    if otherwise.is_some()
        || completion.len() != 1
        || !matches!(&completion[0], Statement::Case { selector, .. } if identifier(selector) == Some("atomic_step"))
    {
        return Err(invalid());
    }
    Ok(())
}

fn valid_atomic_connections(
    connections: &[super::super::syntax::Connection],
) -> bool {
    let expected = [
        ("clk", "clk"),
        ("reset_n", "reset_n"),
        ("request", "atomic_request"),
        ("operation", "atomic_operation"),
        ("width64", "atomic_width64"),
        ("big_endian", "atomic_big_endian"),
        ("address", "atomic_address"),
        ("operand", "atomic_operand"),
        ("expected", "atomic_expected"),
        ("old_value", "atomic_old_value"),
        ("ready", "atomic_ready"),
    ];
    connections.len() == expected.len()
        && connections.iter().zip(expected).all(
            |(connection, (name, value))| {
                connection.name == name
                    && identifier(&connection.value) == Some(value)
            },
        )
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::*;
    use crate::verilog::syntax::{Declaration, Expression};

    #[test]
    fn combinational_validation_is_independent_of_instruction_lowering() {
        let mut module = Module {
            items: vec![
                Item::Declaration(Declaration {
                    array: None,
                    attributes: vec![],
                    initial: Some(Expression::Identifier(String::from("in_0"))),
                    kind: NetKind::Wire,
                    name: String::from("r0"),
                    range: None,
                }),
                Item::Declaration(Declaration {
                    array: None,
                    attributes: vec![],
                    initial: None,
                    kind: NetKind::Wire,
                    name: String::from("r1"),
                    range: None,
                }),
            ],
            name: String::from("validation"),
            parameters: vec![],
            ports: vec![],
        };

        assert!(validate_combinational_main(&module, 1).is_ok());
        let Item::Declaration(output) = &mut module.items[1] else {
            unreachable!()
        };
        output.kind = NetKind::Reg;
        assert!(validate_combinational_main(&module, 1).is_err());
    }
}
