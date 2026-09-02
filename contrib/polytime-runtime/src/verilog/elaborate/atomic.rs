extern crate alloc;

use alloc::{format, vec::Vec};

use polytime_compiler::{
    emit::AtomicImplementation,
    graph::{AtomicOperator, MemoryWidth, ValueType},
};

use crate::{
    Result,
    verilog::{
        elaborate::support::{
            EventKind, assignment_is, assignment_number,
            assignment_occurrences, assignment_value, atomic_module_ports,
            block_assignments, declaration, declaration_count, expected_if,
            identifier, if_branch, indexed_arms, indexed_register, invalid,
            local_parameters, number_is, port_matches, range_bounds,
            range_width, register, register_width, statement_assignment_is,
            unique_always, unique_case,
        },
        model::EmittedInstruction,
        parser::parse_expression as parse_expected_expression,
        syntax::{Assignment, Module, NetKind, Statement},
    },
};

pub(super) fn parse(
    module: &Module,
    registers: &[ValueType],
) -> Result<Vec<EmittedInstruction>> {
    let always = unique_always(module, EventKind::Posedge)?;
    let launch = if_branch(&always.statement, "atomic_launch_pending")?;
    let completion = if_branch(&always.statement, "atomic_ready")?;
    let launch = unique_case(launch, "atomic_step")?;
    let completion = unique_case(completion, "atomic_step")?;
    let launches = indexed_arms(launch)?;
    let completions = indexed_arms(completion)?;
    if launches.is_empty() || launches.len() != completions.len() {
        return Err(invalid());
    }
    validate_default_arm(launch)?;
    validate_default_arm(completion)?;
    let mut output = Vec::with_capacity(launches.len());
    for (index, (launch, completion)) in
        launches.iter().zip(&completions).enumerate()
    {
        if launch.0 != index || completion.0 != index {
            return Err(invalid());
        }
        let launch = block_assignments(&launch.1.statement)?;
        let completion = block_assignments(&completion.1.statement)?;
        if launch.len() != 7 {
            return Err(invalid());
        }
        let operation = assignment_number(&launch, "atomic_operation", true)?;
        let width64 = assignment_number(&launch, "atomic_width64", true)?;
        let address = assignment_number(&launch, "atomic_address", true)?;
        let big_endian = assignment_number(&launch, "atomic_big_endian", true)?;
        // An operator that names no register drives the port with a zero
        // literal, exactly as a non-compare-exchange drives `atomic_expected`.
        let source_expression =
            assignment_value(&launch, "atomic_operand", true)?;
        let src = if number_is(source_expression, 64, 0) {
            None
        } else {
            Some(register(source_expression)?)
        };
        let expected_expression =
            assignment_value(&launch, "atomic_expected", true)?;
        let expected = if number_is(expected_expression, 64, 0) {
            None
        } else {
            Some(register(expected_expression)?)
        };
        if !number_is(assignment_value(&launch, "atomic_request", true)?, 1, 1)
            || operation.width != Some(3)
            || width64.width != Some(1)
            || address.width != Some(16)
            || big_endian.width != Some(1)
        {
            return Err(invalid());
        }
        let operator = AtomicOperator::from_wasm_marker(
            u32::try_from(operation.value).map_err(|_| invalid())?,
        )
        .ok_or_else(invalid)?;
        let width = match width64.value {
            0 => MemoryWidth::U32,
            1 => MemoryWidth::U64,
            _ => return Err(invalid()),
        };
        let order = match big_endian.value {
            0 => ::polyasm::ByteOrder::Little,
            1 => ::polyasm::ByteOrder::Big,
            _ => return Err(invalid()),
        };
        let address = u32::try_from(address.value).map_err(|_| invalid())?;
        let bytes = u32::from(width.bytes());
        let memory_bytes =
            u32::try_from(::polyasm::PAGE_SIZE).map_err(|_| invalid())?;
        if !address.is_multiple_of(bytes)
            || address
                .checked_add(bytes)
                .is_none_or(|end| end > memory_bytes)
        {
            return Err(invalid());
        }
        let destination = completion_destination(&completion, width)?;
        // A load names no operand register and a store no result register, so
        // the scalar width is measured against whichever register exists and
        // the completion arm loses its `r{dst}` assignment for a store.
        let ty = destination
            .or(src)
            .and_then(|register| registers.get(register as usize).copied())
            .ok_or_else(invalid)?;
        let operands = [src, expected]
            .into_iter()
            .flatten()
            .map(|register| register_width(register, registers))
            .collect::<Result<Vec<_>>>()?;
        if destination.is_some() != operator.defines_destination()
            || src.is_some() != operator.reads_source()
            || completion.len()
                != 2 + usize::from(operator.defines_destination())
            || ty.width() != width.bytes() * 8
            || expected.is_some()
                != (operator == AtomicOperator::CompareExchange)
            || operands.iter().any(|&width| width != ty.width())
        {
            return Err(invalid());
        }
        validate_completion(&completion, index + 1 == launches.len(), index)?;
        output.push(EmittedInstruction::Atomic {
            address,
            dst: destination,
            expected,
            operator,
            order,
            src,
            width,
        });
    }
    Ok(output)
}

fn completion_destination(
    assignments: &[&Assignment],
    width: MemoryWidth,
) -> Result<Option<u16>> {
    let mut destination = None;
    for assignment in assignments {
        let Some(name) = identifier(&assignment.target) else {
            continue;
        };
        let Some(register) = indexed_register(name) else {
            continue;
        };
        let super::super::syntax::Expression::Slice { base, lower, upper } =
            &assignment.value
        else {
            return Err(invalid());
        };
        if identifier(base) != Some("atomic_old_value")
            || !number_is(lower, 0, 0)
            || !number_is(upper, 0, u64::from(width.bytes() * 8 - 1))
            || !assignment.nonblocking
            || destination.replace(register).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(destination)
}

fn validate_completion(
    assignments: &[&Assignment],
    last: bool,
    index: usize,
) -> Result<()> {
    if last {
        if !assignment_is(assignments, "atomic_busy", true, "1'b0")?
            || !assignment_is(assignments, "ready", true, "1'b1")?
        {
            return Err(invalid());
        }
    } else if !assignment_is(
        assignments,
        "atomic_step",
        true,
        &format!("32'd{}", index + 1),
    )? || !assignment_is(
        assignments,
        "atomic_launch_pending",
        true,
        "1'b1",
    )? {
        return Err(invalid());
    }
    Ok(())
}

fn validate_default_arm(statement: &Statement) -> Result<()> {
    let Statement::Case { arms, .. } = statement else {
        return Err(invalid());
    };
    let defaults = arms
        .iter()
        .filter(|arm| arm.label.is_none())
        .collect::<Vec<_>>();
    if defaults.len() != 1 {
        return Err(invalid());
    }
    let assignments = block_assignments(&defaults[0].statement)?;
    if assignments.len() != 1
        || !assignment_is(&assignments, "atomic_busy", true, "1'b0")?
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn validate_module(module: &Module) -> Result<AtomicImplementation> {
    if module.parameters.len() != 1
        || module.parameters[0].name != "ADDRESS_WIDTH"
        || module.parameters[0].range.is_some()
        || !number_is(&module.parameters[0].value, 0, 16)
        || local_parameters(module) != 2
    {
        return Err(invalid());
    }
    let expected_ports = atomic_module_ports();
    if module.ports.len() != expected_ports.len()
        || module
            .ports
            .iter()
            .zip(&expected_ports)
            .any(|(actual, expected)| !port_matches(actual, expected))
    {
        return Err(invalid());
    }
    let names = [
        "busy",
        "captured_address",
        "captured_big_endian",
        "captured_expected",
        "captured_operand",
        "captured_operation",
        "captured_valid",
        "captured_width64",
        "captured_word",
        "captured_word_address",
        "current_value",
        "memory",
        "next_value",
        "raw_current_value",
        "request_valid",
        "stored_value",
        "wait_cycles",
        "write_enable",
    ];
    let declarations = module
        .items
        .iter()
        .filter_map(|item| match item {
            super::super::syntax::Item::Declaration(declaration) => {
                Some(declaration)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if declarations.len() != names.len()
        || names
            .iter()
            .any(|name| declaration_count(module, name) != 1)
        || module.items.iter().any(|item| {
            matches!(
                item,
                super::super::syntax::Item::Assignment(_)
                    | super::super::syntax::Item::Instance(_)
            )
        })
        || module
            .items
            .iter()
            .filter(|item| {
                matches!(item, super::super::syntax::Item::Always(_))
            })
            .count()
            != 2
    {
        return Err(invalid());
    }
    for (name, kind, width) in [
        ("busy", NetKind::Reg, None),
        ("captured_address", NetKind::Reg, Some(16)),
        ("captured_big_endian", NetKind::Reg, None),
        ("captured_expected", NetKind::Reg, Some(64)),
        ("captured_operand", NetKind::Reg, Some(64)),
        ("captured_operation", NetKind::Reg, Some(3)),
        ("captured_valid", NetKind::Reg, None),
        ("captured_width64", NetKind::Reg, None),
        ("captured_word", NetKind::Wire, Some(64)),
        ("captured_word_address", NetKind::Wire, Some(13)),
        ("current_value", NetKind::Wire, Some(64)),
        ("next_value", NetKind::Reg, Some(64)),
        ("raw_current_value", NetKind::Wire, Some(64)),
        ("request_valid", NetKind::Wire, None),
        ("stored_value", NetKind::Wire, Some(64)),
        ("wait_cycles", NetKind::Reg, Some(16)),
        ("write_enable", NetKind::Reg, None),
    ] {
        let Some(declaration) = declaration(module, name) else {
            return Err(invalid());
        };
        if declaration.kind != kind
            || declaration.range.as_ref().and_then(range_width) != width
            || !declaration.attributes.is_empty()
            || declaration.array.is_some()
            || kind == NetKind::Reg && declaration.initial.is_some()
        {
            return Err(invalid());
        }
    }
    let atomic = validate_memory_declaration(module)?;
    for (name, expected) in [
        (
            "request_valid",
            "width64 ? ((address[2:0] == 3'd0) && (address <= 16'd65528)) : ((address[1:0] == 2'd0) && (address <= 16'd65532))",
        ),
        ("captured_word_address", "captured_address[15:3]"),
        ("captured_word", "memory[captured_word_address]"),
        (
            "raw_current_value",
            "captured_width64 ? captured_word : (captured_address[2] ? {32'd0, captured_word[63:32]} : {32'd0, captured_word[31:0]})",
        ),
        (
            "current_value",
            "!captured_big_endian ? raw_current_value : (captured_width64 ? {raw_current_value[7:0], raw_current_value[15:8], raw_current_value[23:16], raw_current_value[31:24], raw_current_value[39:32], raw_current_value[47:40], raw_current_value[55:48], raw_current_value[63:56]} : {32'd0, raw_current_value[7:0], raw_current_value[15:8], raw_current_value[23:16], raw_current_value[31:24]})",
        ),
        (
            "stored_value",
            "!captured_big_endian ? next_value : (captured_width64 ? {next_value[7:0], next_value[15:8], next_value[23:16], next_value[31:24], next_value[39:32], next_value[47:40], next_value[55:48], next_value[63:56]} : {32'd0, next_value[7:0], next_value[15:8], next_value[23:16], next_value[31:24]})",
        ),
    ] {
        let declaration = declaration(module, name).ok_or_else(invalid)?;
        if declaration.initial.as_ref()
            != Some(&parse_expected_expression(expected)?)
        {
            return Err(invalid());
        }
    }
    validate_combination(module)?;
    validate_sequence(module)?;
    Ok(atomic)
}

/// Reads the board atomic implementation the emitted array itself declares.
///
/// A serialized unit is one plain single-port array; the inferred units are
/// the same array under the RAM directive their own vendor toolchain reads,
/// Vivado's `ram_style = "block"` or Quartus's `ramstyle = "M20K"`. LANG rule
/// 12 makes the implementation part of the board target, so the attribute is
/// parsed here and matched against the board by `super::verify_board` rather
/// than accepted on any other board.
fn validate_memory_declaration(
    module: &Module,
) -> Result<AtomicImplementation> {
    let memory = declaration(module, "memory").ok_or_else(invalid)?;
    if memory.kind != NetKind::Reg
        || memory.range.as_ref().and_then(range_width) != Some(64)
        || memory
            .array
            .as_ref()
            .is_none_or(|range| range_bounds(range) != Some((0, 8191)))
        || memory.initial.is_some()
        || memory.attributes.len() > 1
    {
        return Err(invalid());
    }
    match memory.attributes.first() {
        None => Ok(AtomicImplementation::Serialized),
        Some(attribute)
            if attribute.name == "ram_style" && attribute.value == "block" =>
        {
            Ok(AtomicImplementation::InferredDualPort)
        }
        Some(attribute)
            if attribute.name == "ramstyle" && attribute.value == "M20K" =>
        {
            Ok(AtomicImplementation::InferredM20k)
        }
        Some(_) => Err(invalid()),
    }
}

fn validate_combination(module: &Module) -> Result<()> {
    let always = unique_always(module, EventKind::Any)?;
    let Statement::Block(statements) = &always.statement else {
        return Err(invalid());
    };
    if statements.len() != 3
        || !statement_assignment_is(
            &statements[0],
            "next_value",
            false,
            "current_value",
        )?
        || !statement_assignment_is(
            &statements[1],
            "write_enable",
            false,
            "captured_valid",
        )?
    {
        return Err(invalid());
    }
    let Statement::Case { arms, selector } = &statements[2] else {
        return Err(invalid());
    };
    if identifier(selector) != Some("captured_operation") || arms.len() != 9 {
        return Err(invalid());
    }
    // Every marker but compare-exchange decodes to a single assignment. The
    // read-modify-writes, the exchange at 4 and the store at 7 pick a new
    // value; the load at 6 only holds the write enable low, so the block
    // default `next_value = current_value` leaves the location untouched.
    let expected = [
        (0, "next_value", "current_value + captured_operand"),
        (1, "next_value", "current_value & captured_operand"),
        (2, "next_value", "current_value | captured_operand"),
        (3, "next_value", "current_value ^ captured_operand"),
        (4, "next_value", "captured_operand"),
        (6, "write_enable", "1'b0"),
        (7, "next_value", "captured_operand"),
    ];
    for (index, target, expression) in expected {
        let arm = arms.get(index).ok_or_else(invalid)?;
        if arm.label.as_ref().is_none_or(|label| {
            label.width != Some(3) || label.value != index as u64
        }) || !statement_assignment_is(
            &arm.statement,
            target,
            false,
            expression,
        )? {
            return Err(invalid());
        }
    }
    let compare_exchange = arms.get(5).ok_or_else(invalid)?;
    let compare_assignments = block_assignments(&compare_exchange.statement)?;
    if compare_exchange
        .label
        .as_ref()
        .is_none_or(|label| label.width != Some(3) || label.value != 5)
        || compare_assignments.len() != 2
        || !assignment_is(
            &compare_assignments,
            "next_value",
            false,
            "captured_operand",
        )?
        || !assignment_is(
            &compare_assignments,
            "write_enable",
            false,
            "captured_valid && (current_value == captured_expected)",
        )?
    {
        return Err(invalid());
    }
    let default = arms.get(8).ok_or_else(invalid)?;
    if default.label.is_some()
        || !statement_assignment_is(
            &default.statement,
            "write_enable",
            false,
            "1'b0",
        )?
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_sequence(module: &Module) -> Result<()> {
    let always = unique_always(module, EventKind::Posedge)?;
    let Statement::Block(root) = &always.statement else {
        return Err(invalid());
    };
    if root.len() != 1 {
        return Err(invalid());
    }
    let (reset, running) = expected_if(&root[0], "!reset_n")?;
    let reset = block_assignments(reset)?;
    if reset.len() != 3
        || !assignment_is(&reset, "ready", true, "1'b0")?
        || !assignment_is(&reset, "busy", true, "1'b0")?
        || !assignment_is(&reset, "wait_cycles", true, "16'd0")?
    {
        return Err(invalid());
    }

    let Statement::Block(running) = running.ok_or_else(invalid)? else {
        return Err(invalid());
    };
    if running.len() != 2
        || !statement_assignment_is(&running[0], "ready", true, "1'b0")?
    {
        return Err(invalid());
    }
    let (request, busy) = expected_if(&running[1], "!busy && request")?;
    let request = block_assignments(request)?;
    if request.len() != 9
        || !assignment_is(&request, "busy", true, "1'b1")?
        || !assignment_is(
            &request,
            "wait_cycles",
            true,
            "POLYASM_ATOMIC_CYCLES - 16'd1",
        )?
        || !assignment_is(&request, "captured_operation", true, "operation")?
        || !assignment_is(&request, "captured_width64", true, "width64")?
        || !assignment_is(&request, "captured_big_endian", true, "big_endian")?
        || !assignment_is(&request, "captured_address", true, "address")?
        || !assignment_is(&request, "captured_operand", true, "operand")?
        || !assignment_is(&request, "captured_expected", true, "expected")?
        || !assignment_is(&request, "captured_valid", true, "request_valid")?
    {
        return Err(invalid());
    }

    let (busy, otherwise) = expected_if(busy.ok_or_else(invalid)?, "busy")?;
    if otherwise.is_some() {
        return Err(invalid());
    }
    let Statement::Block(busy) = busy else {
        return Err(invalid());
    };
    if busy.len() != 1 {
        return Err(invalid());
    }
    let (completion, waiting) = expected_if(&busy[0], "wait_cycles == 16'd0")?;
    let Statement::Block(completion) = completion else {
        return Err(invalid());
    };
    if completion.len() != 4
        || !statement_assignment_is(&completion[0], "busy", true, "1'b0")?
        || !statement_assignment_is(&completion[1], "ready", true, "1'b1")?
        || !statement_assignment_is(
            &completion[2],
            "old_value",
            true,
            "captured_valid ? current_value : 64'd0",
        )?
    {
        return Err(invalid());
    }
    validate_write(&completion[3])?;

    let waiting = block_assignments(waiting.ok_or_else(invalid)?)?;
    if waiting.len() != 1
        || !assignment_is(&waiting, "wait_cycles", true, "wait_cycles - 16'd1")?
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_write(statement: &Statement) -> Result<()> {
    let (write, otherwise) = expected_if(statement, "write_enable")?;
    if otherwise.is_some() {
        return Err(invalid());
    }
    let Statement::Block(write) = write else {
        return Err(invalid());
    };
    if write.len() != 1 {
        return Err(invalid());
    }
    let (wide, upper_half) = expected_if(&write[0], "captured_width64")?;
    if !expression_assignment_is(
        wide,
        "memory[captured_word_address]",
        true,
        "stored_value",
    )? {
        return Err(invalid());
    }
    let (upper_half, lower_half) =
        expected_if(upper_half.ok_or_else(invalid)?, "captured_address[2]")?;
    if !expression_assignment_is(
        upper_half,
        "memory[captured_word_address]",
        true,
        "{stored_value[31:0], captured_word[31:0]}",
    )? || !expression_assignment_is(
        lower_half.ok_or_else(invalid)?,
        "memory[captured_word_address]",
        true,
        "{captured_word[63:32], stored_value[31:0]}",
    )? {
        return Err(invalid());
    }
    Ok(())
}

fn expression_assignment_is(
    statement: &Statement,
    target: &str,
    nonblocking: bool,
    value: &str,
) -> Result<bool> {
    let Statement::Assignment(assignment) = statement else {
        return Ok(false);
    };
    let target = parse_expected_expression(target)?;
    let value = parse_expected_expression(value)?;
    Ok(assignment.nonblocking == nonblocking
        && assignment.target == target
        && assignment.value == value
        && assignment_occurrences(statement, &target, &value, nonblocking) == 1)
}
