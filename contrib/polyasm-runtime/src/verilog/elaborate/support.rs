extern crate alloc;

use alloc::vec::Vec;

use polyasm_compiler::graph::ValueType;

use super::super::{
    failure,
    parser::parse_expression as parse_expected_expression,
    syntax::{
        Always, Assignment, CaseArm, Declaration, Direction, Event, Expression,
        Item, Module, NetKind, Number, Port, Radix, Range, Statement,
    },
};
use crate::{ErrorKind, Result};

pub(super) struct ExpectedPort {
    direction: Direction,
    kind: NetKind,
    name: alloc::string::String,
    width: Option<u8>,
}

pub(super) fn port(
    name: &str,
    direction: Direction,
    kind: NetKind,
    width: Option<u8>,
) -> ExpectedPort {
    ExpectedPort {
        direction,
        kind,
        name: alloc::string::String::from(name),
        width,
    }
}

pub(super) fn port_matches(actual: &Port, expected: &ExpectedPort) -> bool {
    actual.direction == expected.direction
        && actual.kind == expected.kind
        && actual.name == expected.name
        && match (&actual.range, expected.width) {
            (None, None) => true,
            (Some(range), Some(width)) => range_width(range) == Some(width),
            _ => false,
        }
}

pub(super) fn atomic_module_ports() -> [ExpectedPort; 11] {
    [
        port("clk", Direction::Input, NetKind::Wire, None),
        port("reset_n", Direction::Input, NetKind::Wire, None),
        port("request", Direction::Input, NetKind::Wire, None),
        port("operation", Direction::Input, NetKind::Wire, Some(3)),
        port("width64", Direction::Input, NetKind::Wire, None),
        port("big_endian", Direction::Input, NetKind::Wire, None),
        port("address", Direction::Input, NetKind::Wire, Some(16)),
        port("operand", Direction::Input, NetKind::Wire, Some(64)),
        port("expected", Direction::Input, NetKind::Wire, Some(64)),
        port("old_value", Direction::Output, NetKind::Reg, Some(64)),
        port("ready", Direction::Output, NetKind::Reg, None),
    ]
}

pub(super) fn plain_declaration(
    declaration: &Declaration,
    kind: NetKind,
    width: Option<u8>,
) -> bool {
    declaration.kind == kind
        && declaration.range.as_ref().and_then(range_width) == width
        && declaration.attributes.is_empty()
        && declaration.array.is_none()
        && declaration.initial.is_none()
}

#[derive(Copy, Clone)]
pub(super) enum EventKind {
    Any,
    Posedge,
}

pub(super) fn unique_always(
    module: &Module,
    kind: EventKind,
) -> Result<&Always> {
    let matches = module
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Always(always) if event_matches(&always.event, kind) => {
                Some(always)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(invalid());
    }
    Ok(matches[0])
}

fn event_matches(event: &Event, kind: EventKind) -> bool {
    match (event, kind) {
        (Event::Any, EventKind::Any) => true,
        (Event::Posedge(expression), EventKind::Posedge) => {
            identifier(expression) == Some("clk")
        }
        _ => false,
    }
}

pub(super) fn expected_if<'a>(
    statement: &'a Statement,
    condition: &str,
) -> Result<(&'a Statement, Option<&'a Statement>)> {
    let Statement::If {
        condition: actual,
        otherwise,
        then,
    } = statement
    else {
        return Err(invalid());
    };
    if *actual != parse_expected_expression(condition)? {
        return Err(invalid());
    }
    Ok((then, otherwise.as_deref()))
}

pub(super) fn if_branch<'a>(
    statement: &'a Statement,
    condition: &str,
) -> Result<&'a Statement> {
    let expected = parse_expected_expression(condition)?;
    let mut found = None;
    find_if_branch(statement, &expected, &mut found)?;
    found.ok_or_else(invalid)
}

fn find_if_branch<'a>(
    statement: &'a Statement,
    expected: &Expression,
    found: &mut Option<&'a Statement>,
) -> Result<()> {
    match statement {
        Statement::Assignment(_) => {}
        Statement::Block(statements) => {
            for statement in statements {
                find_if_branch(statement, expected, found)?;
            }
        }
        Statement::Case { arms, .. } => {
            for arm in arms {
                find_if_branch(&arm.statement, expected, found)?;
            }
        }
        Statement::If {
            condition,
            otherwise,
            then,
        } => {
            if condition == expected && found.replace(then).is_some() {
                return Err(invalid());
            }
            find_if_branch(then, expected, found)?;
            if let Some(otherwise) = otherwise {
                find_if_branch(otherwise, expected, found)?;
            }
        }
    }
    Ok(())
}

pub(super) fn unique_case<'a>(
    statement: &'a Statement,
    selector: &str,
) -> Result<&'a Statement> {
    let mut found = None;
    find_case(statement, selector, &mut found)?;
    found.ok_or_else(invalid)
}

fn find_case<'a>(
    statement: &'a Statement,
    selector: &str,
    found: &mut Option<&'a Statement>,
) -> Result<()> {
    match statement {
        Statement::Assignment(_) => {}
        Statement::Block(statements) => {
            for statement in statements {
                find_case(statement, selector, found)?;
            }
        }
        Statement::Case {
            arms,
            selector: expression,
        } => {
            if identifier(expression) == Some(selector)
                && found.replace(statement).is_some()
            {
                return Err(invalid());
            }
            for arm in arms {
                find_case(&arm.statement, selector, found)?;
            }
        }
        Statement::If {
            otherwise, then, ..
        } => {
            find_case(then, selector, found)?;
            if let Some(otherwise) = otherwise {
                find_case(otherwise, selector, found)?;
            }
        }
    }
    Ok(())
}

pub(super) fn indexed_arms(
    statement: &Statement,
) -> Result<Vec<(usize, &CaseArm)>> {
    let Statement::Case { arms, .. } = statement else {
        return Err(invalid());
    };
    let mut output = Vec::new();
    for arm in arms {
        let Some(label) = arm.label else { continue };
        if label.width != Some(32) || label.radix != Radix::Decimal {
            return Err(invalid());
        }
        let index = usize::try_from(label.value).map_err(|_| invalid())?;
        if output.iter().any(|(existing, _)| *existing == index) {
            return Err(invalid());
        }
        output.push((index, arm));
    }
    Ok(output)
}

pub(super) fn block_assignments(
    statement: &Statement,
) -> Result<Vec<&Assignment>> {
    let Statement::Block(statements) = statement else {
        return Err(invalid());
    };
    statements
        .iter()
        .map(|statement| match statement {
            Statement::Assignment(assignment) => Ok(assignment),
            _ => Err(invalid()),
        })
        .collect()
}

pub(super) fn assignment_value<'a>(
    assignments: &[&'a Assignment],
    target: &str,
    nonblocking: bool,
) -> Result<&'a Expression> {
    let matches = assignments
        .iter()
        .filter(|assignment| {
            assignment.nonblocking == nonblocking
                && identifier(&assignment.target) == Some(target)
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(invalid());
    }
    Ok(&matches[0].value)
}

pub(super) fn assignment_number<'a>(
    assignments: &[&'a Assignment],
    target: &str,
    nonblocking: bool,
) -> Result<&'a Number> {
    number(assignment_value(assignments, target, nonblocking)?)
}

pub(super) fn assignment_register(
    assignments: &[&Assignment],
    target: &str,
    nonblocking: bool,
) -> Result<u16> {
    register(assignment_value(assignments, target, nonblocking)?)
}

pub(super) fn assignment_is(
    assignments: &[&Assignment],
    target: &str,
    nonblocking: bool,
    value: &str,
) -> Result<bool> {
    Ok(assignment_value(assignments, target, nonblocking)?
        == &parse_expected_expression(value)?)
}

pub(super) fn statement_assignment_is(
    statement: &Statement,
    target: &str,
    nonblocking: bool,
    value: &str,
) -> Result<bool> {
    let Statement::Assignment(assignment) = statement else {
        return Ok(false);
    };
    Ok(assignment.nonblocking == nonblocking
        && identifier(&assignment.target) == Some(target)
        && assignment.value == parse_expected_expression(value)?)
}

pub(super) fn assignment_occurrences(
    statement: &Statement,
    target: &Expression,
    value: &Expression,
    nonblocking: bool,
) -> usize {
    match statement {
        Statement::Assignment(assignment) => usize::from(
            assignment.nonblocking == nonblocking
                && assignment.target == *target
                && assignment.value == *value,
        ),
        Statement::Block(statements) => statements
            .iter()
            .map(|statement| {
                assignment_occurrences(statement, target, value, nonblocking)
            })
            .sum(),
        Statement::Case { arms, .. } => arms
            .iter()
            .map(|arm| {
                assignment_occurrences(
                    &arm.statement,
                    target,
                    value,
                    nonblocking,
                )
            })
            .sum(),
        Statement::If {
            otherwise, then, ..
        } => {
            assignment_occurrences(then, target, value, nonblocking)
                + otherwise.as_deref().map_or(0, |otherwise| {
                    assignment_occurrences(
                        otherwise,
                        target,
                        value,
                        nonblocking,
                    )
                })
        }
    }
}

pub(super) fn declaration<'a>(
    module: &'a Module,
    name: &str,
) -> Option<&'a Declaration> {
    module.items.iter().find_map(|item| match item {
        Item::Declaration(declaration) if declaration.name == name => {
            Some(declaration)
        }
        _ => None,
    })
}

pub(super) fn declaration_count(module: &Module, name: &str) -> usize {
    module
        .items
        .iter()
        .filter(|item| {
            matches!(item, Item::Declaration(declaration) if declaration.name == name)
        })
        .count()
}

pub(super) fn local_parameters(module: &Module) -> usize {
    module
        .items
        .iter()
        .filter(|item| matches!(item, Item::Parameter(_)))
        .count()
}

pub(super) fn parameter(
    module: &Module,
    name: &str,
    width: u16,
) -> Result<u64> {
    let matches = module
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Parameter(parameter) if parameter.name == name => {
                Some(parameter)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if matches.len() != 1
        || matches[0].range.as_ref().and_then(range_width)
            != u8::try_from(width).ok()
    {
        return Err(invalid());
    }
    let number = number(&matches[0].value)?;
    if number.radix != Radix::Decimal || number.width != Some(width) {
        return Err(invalid());
    }
    Ok(number.value)
}

pub(super) fn require_register_width(
    register: u16,
    width: u8,
    registers: &[ValueType],
) -> Result<()> {
    if register_width(register, registers)? != width {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn register_width(
    register: u16,
    registers: &[ValueType],
) -> Result<u8> {
    registers
        .get(register as usize)
        .map(|ty| ty.width())
        .ok_or_else(invalid)
}

pub(super) fn register(expression: &Expression) -> Result<u16> {
    identifier(expression)
        .and_then(indexed_register)
        .ok_or_else(invalid)
}

pub(super) fn indexed_register(name: &str) -> Option<u16> {
    name.strip_prefix('r')?.parse().ok()
}

pub(super) fn indexed_name(name: &str, prefix: &str) -> Option<usize> {
    name.strip_prefix(prefix)?.parse().ok()
}

pub(super) fn identifier(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier),
        _ => None,
    }
}

pub(super) fn number(expression: &Expression) -> Result<&Number> {
    match expression {
        Expression::Number(number) => Ok(number),
        _ => Err(invalid()),
    }
}

pub(super) fn number_is(
    expression: &Expression,
    width: u16,
    value: u64,
) -> bool {
    matches!(
        expression,
        Expression::Number(Number {
            radix: _,
            value: actual,
            width: actual_width,
        }) if *actual == value && (width == 0 && actual_width.is_none()
            || *actual_width == Some(width))
    )
}

pub(super) fn range_width(range: &Range) -> Option<u8> {
    let (upper, lower) = range_bounds(range)?;
    if lower != 0 {
        return None;
    }
    upper.checked_add(1)?.try_into().ok()
}

pub(super) fn range_bounds(range: &Range) -> Option<(u64, u64)> {
    let upper = number(&range.upper).ok()?;
    let lower = number(&range.lower).ok()?;
    if upper.width.is_some()
        || lower.width.is_some()
        || upper.radix != Radix::Decimal
        || lower.radix != Radix::Decimal
    {
        return None;
    }
    Some((upper.value, lower.value))
}

#[inline]
pub(super) fn invalid() -> crate::Error {
    failure(ErrorKind::InvalidModule, 0)
}
