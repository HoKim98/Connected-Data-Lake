use wasm_direct_core::{error::bail, result::Result};

use crate::ast::{
    BinaryOperator, Block, Expression, ExpressionKind, ScalarType, Statement,
    StatementKind, UnaryOperator,
};

/// Static facts about a candidate loop counter.
#[derive(Copy, Clone)]
pub(crate) struct Counter {
    pub(crate) initial: Option<u64>,
    pub(crate) mutable: bool,
    pub(crate) ty: ScalarType,
}

/// Proves a finite upper bound for a canonical monotonic while loop.
pub(crate) fn prove(
    condition: &Expression,
    body: &Block,
    counter: impl Fn(&str) -> Option<Counter>,
) -> Result<u64> {
    let ExpressionKind::Binary { lhs, operator, rhs } = &condition.kind else {
        bail!(
            InvalidInput,
            "while condition requires a statically provable finite comparison"
        )
    };
    let (name, limit, operator) = match (&lhs.kind, &rhs.kind) {
        (ExpressionKind::Variable(name), _) => {
            (name.as_str(), non_negative_literal(rhs)?, *operator)
        }
        (_, ExpressionKind::Variable(name)) => (
            name.as_str(),
            non_negative_literal(lhs)?,
            reverse_comparison(*operator)?,
        ),
        _ => bail!(
            InvalidInput,
            "while comparison must contain one counter and one literal"
        ),
    };
    let Some(counter) = counter(name) else {
        bail!(InvalidInput, "unknown while counter {name:?}")
    };
    let Some(maximum) = counter.ty.maximum_integer() else {
        bail!(
            InvalidInput,
            "floating-point while loops have no static bound"
        )
    };
    let Some(initial) = counter.initial else {
        bail!(
            InvalidInput,
            "while counter {name:?} has no statically known initial value"
        )
    };
    if !counter.mutable {
        bail!(InvalidInput, "while counter {name:?} is immutable")
    }
    if initial > maximum || limit > maximum {
        bail!(InvalidInput, "while bound does not fit counter type")
    }

    let (direction, step) = loop_update(body, name)?;
    let iterations =
        loop_iterations(initial, limit, operator, direction, step)?;
    if iterations > u64::MAX as u128 {
        bail!(InvalidInput, "while iteration bound exceeds u64")
    }
    let iterations = iterations as u64;
    let final_value =
        match direction {
            Direction::Increase => (initial as u128)
                .checked_add((iterations as u128) * (step as u128)),
            Direction::Decrease => (initial as u128)
                .checked_sub((iterations as u128) * (step as u128)),
        };
    if final_value.is_none_or(|value| value > maximum as u128) {
        bail!(InvalidInput, "while counter update can overflow")
    }
    Ok(iterations.max(1))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Direction {
    Decrease,
    Increase,
}

fn loop_update(body: &Block, counter: &str) -> Result<(Direction, u64)> {
    if body.tail.is_some() || body.statements.is_empty() {
        bail!(InvalidInput, "while body has no provable counter update")
    }
    if block_declares(body, counter) {
        bail!(InvalidInput, "while body shadows its condition counter")
    }
    for statement in &body.statements[..body.statements.len() - 1] {
        if writes_name(statement, counter) {
            bail!(
                InvalidInput,
                "while counter is modified before its final update"
            )
        }
        if matches!(
            statement.kind,
            StatementKind::If { .. }
                | StatementKind::Return(_)
                | StatementKind::While { .. }
        ) {
            bail!(InvalidInput, "while proof requires a straight-line body")
        }
    }
    let StatementKind::Assign { name, value } =
        &body.statements.last().unwrap().kind
    else {
        bail!(InvalidInput, "while body must end with its counter update")
    };
    if name != counter {
        bail!(
            InvalidInput,
            "while body does not update its condition counter"
        )
    }
    let ExpressionKind::Binary { lhs, operator, rhs } = &value.kind else {
        bail!(InvalidInput, "while counter update is not linear")
    };
    let (direction, step) = match (&lhs.kind, operator, &rhs.kind) {
        (ExpressionKind::Variable(name), BinaryOperator::Add, _)
            if name == counter =>
        {
            (Direction::Increase, non_negative_literal(rhs)?)
        }
        (ExpressionKind::Variable(name), BinaryOperator::Subtract, _)
            if name == counter =>
        {
            (Direction::Decrease, non_negative_literal(rhs)?)
        }
        (_, BinaryOperator::Add, ExpressionKind::Variable(name))
            if name == counter =>
        {
            (Direction::Increase, non_negative_literal(lhs)?)
        }
        _ => bail!(InvalidInput, "while counter update is not monotonic"),
    };
    if step == 0 {
        bail!(InvalidInput, "while counter step must be nonzero")
    }
    Ok((direction, step))
}

fn loop_iterations(
    initial: u64,
    limit: u64,
    operator: BinaryOperator,
    direction: Direction,
    step: u64,
) -> Result<u128> {
    let initial = initial as u128;
    let limit = limit as u128;
    let step = step as u128;
    let iterations = match (operator, direction) {
        (BinaryOperator::Less, Direction::Increase) if initial < limit => {
            (limit - initial).div_ceil(step)
        }
        (BinaryOperator::LessEqual, Direction::Increase)
            if initial <= limit =>
        {
            (limit - initial) / step + 1
        }
        (BinaryOperator::Greater, Direction::Decrease) if initial > limit => {
            (initial - limit).div_ceil(step)
        }
        (BinaryOperator::GreaterEqual, Direction::Decrease)
            if initial >= limit =>
        {
            (initial - limit) / step + 1
        }
        (BinaryOperator::Less, Direction::Increase)
        | (BinaryOperator::LessEqual, Direction::Increase)
        | (BinaryOperator::Greater, Direction::Decrease)
        | (BinaryOperator::GreaterEqual, Direction::Decrease) => 0,
        _ => bail!(
            InvalidInput,
            "while comparison and counter update do not prove termination"
        ),
    };
    Ok(iterations)
}

fn reverse_comparison(operator: BinaryOperator) -> Result<BinaryOperator> {
    Ok(match operator {
        BinaryOperator::Greater => BinaryOperator::Less,
        BinaryOperator::GreaterEqual => BinaryOperator::LessEqual,
        BinaryOperator::Less => BinaryOperator::Greater,
        BinaryOperator::LessEqual => BinaryOperator::GreaterEqual,
        _ => bail!(InvalidInput, "while bound requires an ordered comparison"),
    })
}

fn non_negative_literal(expression: &Expression) -> Result<u64> {
    match expression.kind {
        ExpressionKind::Integer(literal) => Ok(literal.value),
        ExpressionKind::Unary {
            operator: UnaryOperator::Plus,
            ref expression,
        } => non_negative_literal(expression),
        _ => bail!(InvalidInput, "while proof requires a non-negative literal"),
    }
}

fn writes_name(statement: &Statement, name: &str) -> bool {
    match &statement.kind {
        StatementKind::Assign { name: assigned, .. } => assigned == name,
        StatementKind::If {
            else_block,
            then_block,
            ..
        } => {
            block_writes(then_block, name)
                || else_block
                    .as_ref()
                    .is_some_and(|block| block_writes(block, name))
        }
        StatementKind::While { body, .. } => block_writes(body, name),
        StatementKind::Expression(_)
        | StatementKind::Let { .. }
        | StatementKind::Return(_) => false,
    }
}

fn block_writes(block: &Block, name: &str) -> bool {
    block
        .statements
        .iter()
        .any(|statement| writes_name(statement, name))
}

fn block_declares(block: &Block, name: &str) -> bool {
    block
        .statements
        .iter()
        .any(|statement| match &statement.kind {
            StatementKind::Let { name: declared, .. } => declared == name,
            StatementKind::If {
                else_block,
                then_block,
                ..
            } => {
                block_declares(then_block, name)
                    || else_block
                        .as_ref()
                        .is_some_and(|block| block_declares(block, name))
            }
            StatementKind::While { body, .. } => block_declares(body, name),
            StatementKind::Assign { .. }
            | StatementKind::Expression(_)
            | StatementKind::Return(_) => false,
        })
}

#[cfg(test)]
mod tests {
    use alloc::{boxed::Box, string::String, vec};

    use crate::ast::{
        BinaryOperator, Block, Expression, ExpressionKind, IntegerLiteral,
        ScalarType, Statement, StatementKind,
    };

    use super::{Counter, prove};

    fn variable(name: &str) -> Expression {
        Expression {
            kind: ExpressionKind::Variable(String::from(name)),
            offset: 0,
        }
    }

    fn integer(value: u64) -> Expression {
        Expression {
            kind: ExpressionKind::Integer(IntegerLiteral { ty: None, value }),
            offset: 0,
        }
    }

    fn binary(
        lhs: Expression,
        operator: BinaryOperator,
        rhs: Expression,
    ) -> Expression {
        Expression {
            kind: ExpressionKind::Binary {
                lhs: Box::new(lhs),
                operator,
                rhs: Box::new(rhs),
            },
            offset: 0,
        }
    }

    #[test]
    fn monotonic_counter_has_an_exact_bound() {
        let condition = binary(variable("x"), BinaryOperator::Less, integer(7));
        let body = Block {
            statements: vec![Statement {
                kind: StatementKind::Assign {
                    name: String::from("x"),
                    value: binary(
                        variable("x"),
                        BinaryOperator::Add,
                        integer(2),
                    ),
                },
                offset: 0,
            }],
            tail: None,
        };
        assert_eq!(
            prove(&condition, &body, |name| (name == "x").then_some(Counter {
                initial: Some(1),
                mutable: true,
                ty: ScalarType::I32,
            }))
            .unwrap(),
            3
        );
    }
}
