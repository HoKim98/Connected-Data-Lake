use alloc::borrow::Cow;

use wasm_direct_core::primitive::SignedPrimitive;

use super::*;

pub(super) trait Input {
    fn cell(&self, column: usize) -> Option<&Value>;
    fn original(
        &self,
        expression: &Expr,
        executor: &Executor<'_>,
    ) -> SqlResult<Value>;
}

impl Input for RowScope<'_> {
    fn cell(&self, column: usize) -> Option<&Value> {
        self.row.get(column)
    }

    fn original(
        &self,
        expression: &Expr,
        executor: &Executor<'_>,
    ) -> SqlResult<Value> {
        eval(expression, executor, self)
    }
}

pub(super) struct PairScope<'a> {
    pub fields: &'a [Field],
    pub left: &'a [Value],
    pub right: &'a [Value],
}

impl Input for PairScope<'_> {
    fn cell(&self, column: usize) -> Option<&Value> {
        if column < self.left.len() {
            self.left.get(column)
        } else {
            self.right.get(column - self.left.len())
        }
    }

    fn original(
        &self,
        expression: &Expr,
        executor: &Executor<'_>,
    ) -> SqlResult<Value> {
        let row = self
            .left
            .iter()
            .chain(self.right)
            .cloned()
            .collect::<Vec<_>>();
        eval(
            expression,
            executor,
            &RowScope {
                fields: self.fields,
                row: &row,
                group: None,
                grouped_by: &[],
            },
        )
    }
}

pub(super) enum Program<'a> {
    Column(usize),
    Constant(Value),
    Unary(UnaryOp, Box<Self>),
    Binary(Box<Self>, BinaryOp, Box<Self>),
    Null(Box<Self>, bool),
    Truth(Box<Self>, Option<bool>, bool),
    Between(Box<Self>, Box<Self>, Box<Self>, bool),
    InList(Box<Self>, Vec<Self>, bool),
    Cast(Box<Self>, &'a DataType),
    Original(&'a Expr),
}

pub(super) fn compile<'a>(
    expression: &'a Expr,
    fields: &[Field],
    executor: &Executor<'_>,
) -> SqlResult<Program<'a>> {
    let bound =
        |expression| compile(expression, fields, executor).map(Box::new);
    if constant_expression(expression) {
        return eval(
            expression,
            executor,
            &RowScope {
                fields: &[],
                row: &[],
                group: None,
                grouped_by: &[],
            },
        )
        .map(Program::Constant);
    }
    Ok(match expression {
        Expr::Identifier(names) => match resolve(fields, names)? {
            Some(column) => Program::Column(column),
            None => Program::Original(expression),
        },
        Expr::Unary { op, expr } => Program::Unary(*op, bound(expr)?),
        Expr::Binary { left, op, right }
            if !matches!(left.as_ref(), Expr::Tuple(_) | Expr::Subquery(_))
                && !matches!(
                    right.as_ref(),
                    Expr::Tuple(_) | Expr::Subquery(_)
                )
                && matches!(
                    op,
                    BinaryOp::Add
                        | BinaryOp::Subtract
                        | BinaryOp::Multiply
                        | BinaryOp::Divide
                        | BinaryOp::Modulo
                        | BinaryOp::And
                        | BinaryOp::Or
                        | BinaryOp::Eq
                        | BinaryOp::NotEq
                        | BinaryOp::Lt
                        | BinaryOp::LtEq
                        | BinaryOp::Gt
                        | BinaryOp::GtEq
                ) =>
        {
            Program::Binary(bound(left)?, *op, bound(right)?)
        }
        Expr::IsNull { expr, negated }
            if !matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_)) =>
        {
            Program::Null(bound(expr)?, *negated)
        }
        Expr::IsTruth {
            expr,
            truth,
            negated,
        } => Program::Truth(bound(expr)?, *truth, *negated),
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } if ![expr, low, high].iter().any(|expr| {
            matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_))
        }) =>
        {
            Program::Between(bound(expr)?, bound(low)?, bound(high)?, *negated)
        }
        Expr::InList {
            expr,
            list,
            negated,
        } if !matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_))
            && !list.iter().any(|expr| {
                matches!(expr, Expr::Tuple(_) | Expr::Subquery(_))
            }) =>
        {
            Program::InList(
                bound(expr)?,
                list.iter()
                    .map(|expr| compile(expr, fields, executor))
                    .collect::<SqlResult<Vec<_>>>()?,
                *negated,
            )
        }
        Expr::Cast { expr, data_type } => {
            Program::Cast(bound(expr)?, data_type)
        }
        _ => Program::Original(expression),
    })
}

pub(super) fn compare(
    left: &Value,
    right: &Value,
    operation: BinaryOp,
    executor: &Executor<'_>,
) -> SqlResult<Option<bool>> {
    if matches!(operation, BinaryOp::Eq | BinaryOp::NotEq)
        && let (Value::Int(left), Value::Int(right), Some(device)) = (
            left,
            right,
            executor
                .rings
                .and_then(|rings| rings.comparison)
                .filter(|device| device.native_predicates()),
        )
    {
        return device
            .equal(left.to_unsigned(), right.to_unsigned())
            .map(|equal| Some(equal == matches!(operation, BinaryOp::Eq)));
    }
    Ok(
        compare_values(left, right)?.map(|ordering| match operation {
            BinaryOp::Eq => ordering.is_eq(),
            BinaryOp::NotEq => !ordering.is_eq(),
            BinaryOp::Lt => ordering.is_lt(),
            BinaryOp::LtEq => !ordering.is_gt(),
            BinaryOp::Gt => ordering.is_gt(),
            BinaryOp::GtEq => !ordering.is_lt(),
            _ => false,
        }),
    )
}

impl Program<'_> {
    fn integer_operand(&self, integer: &impl Fn(usize) -> bool) -> bool {
        match self {
            Self::Column(column) => integer(*column),
            Self::Constant(Value::Int(_) | Value::Null) => true,
            _ => false,
        }
    }

    pub(super) fn total_predicate(
        &self,
        integer: &impl Fn(usize) -> bool,
    ) -> bool {
        match self {
            Self::Constant(Value::Bool(_) | Value::Null) => true,
            Self::Unary(UnaryOp::Not, expression) => {
                expression.total_predicate(integer)
            }
            Self::Binary(left, BinaryOp::And | BinaryOp::Or, right) => {
                left.total_predicate(integer) && right.total_predicate(integer)
            }
            Self::Binary(
                left,
                BinaryOp::Eq
                | BinaryOp::NotEq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq,
                right,
            ) => {
                left.integer_operand(integer) && right.integer_operand(integer)
            }
            Self::Between(value, low, high, _) => {
                value.integer_operand(integer)
                    && low.integer_operand(integer)
                    && high.integer_operand(integer)
            }
            Self::Null(value, _) => value.integer_operand(integer),
            _ => false,
        }
    }

    pub(super) fn native_boolean(
        &self,
        integer: &impl Fn(usize) -> bool,
    ) -> Option<usize> {
        match self {
            Self::Constant(Value::Bool(_) | Value::Null) => Some(0),
            Self::Unary(UnaryOp::Not, expression) => {
                expression.native_boolean(integer)
            }
            Self::Binary(left, BinaryOp::And | BinaryOp::Or, right) => Some(
                left.native_boolean(integer)?
                    + right.native_boolean(integer)?,
            ),
            Self::Binary(left, BinaryOp::Eq | BinaryOp::NotEq, right)
                if left.integer_operand(integer)
                    && right.integer_operand(integer) =>
            {
                Some(1)
            }
            _ => None,
        }
    }

    pub(super) fn native_values(
        &self,
        rows: &[Vec<Value>],
        positions: &[usize],
        device: &crate::subring_device::ComparisonDevice,
    ) -> Vec<SqlResult<Option<bool>>> {
        let mut values = vec![Ok(None); positions.len()];
        let active = (0..positions.len()).collect::<Vec<_>>();
        self.native_region(rows, positions, device, &active, &mut values);
        values
    }

    fn native_region(
        &self,
        rows: &[Vec<Value>],
        positions: &[usize],
        device: &crate::subring_device::ComparisonDevice,
        active: &[usize],
        values: &mut [SqlResult<Option<bool>>],
    ) {
        match self {
            Self::Constant(value) => {
                let value = match value {
                    Value::Bool(value) => Some(*value),
                    _ => None,
                };
                for &position in active {
                    values[position] = Ok(value);
                }
            }
            Self::Unary(UnaryOp::Not, expression) => {
                expression
                    .native_region(rows, positions, device, active, values);
                for &position in active {
                    if let Ok(value) = &mut values[position] {
                        *value = value.map(|value| !value);
                    }
                }
            }
            Self::Binary(
                left,
                operation @ (BinaryOp::And | BinaryOp::Or),
                right,
            ) => {
                left.native_region(rows, positions, device, active, values);
                let stop = matches!(operation, BinaryOp::Or);
                let selected = active
                    .iter()
                    .filter_map(|&position| match values[position] {
                        Ok(value) if value != Some(stop) => {
                            Some((position, value))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let right_active = selected
                    .iter()
                    .map(|&(position, _)| position)
                    .collect::<Vec<_>>();
                right.native_region(
                    rows,
                    positions,
                    device,
                    &right_active,
                    values,
                );
                for (position, left) in selected {
                    if let Ok(right) = &mut values[position] {
                        *right = if *right == Some(stop) {
                            Some(stop)
                        } else if left == Some(!stop) && *right == Some(!stop) {
                            Some(!stop)
                        } else {
                            None
                        };
                    }
                }
            }
            Self::Binary(
                left,
                operation @ (BinaryOp::Eq | BinaryOp::NotEq),
                right,
            ) => {
                let mut pending =
                    Vec::<(
                        usize,
                        usize,
                        u64,
                        u64,
                        crate::subring_device::PendingComparison<'_>,
                    )>::with_capacity(active.len());
                let mut reused = 0;
                for (ordinal, &position) in active.iter().enumerate() {
                    let operand = |program: &Self| {
                        match program {
                            Self::Column(column) => {
                                rows[positions[position]].get(*column)
                            }
                            Self::Constant(value) => Some(value),
                            _ => None,
                        }
                        .and_then(
                            |value| match value {
                                Value::Int(value) => Some(value.to_unsigned()),
                                _ => None,
                            },
                        )
                    };
                    match (operand(left), operand(right)) {
                        (Some(left), Some(right)) => {
                            if device.consumer_fusion()
                                && let Some((
                                    _,
                                    end,
                                    stored_left,
                                    stored_right,
                                    _,
                                )) = pending.last_mut()
                                && *end == ordinal
                                && *stored_left == left
                                && *stored_right == right
                            {
                                *end += 1;
                                reused += 1;
                                continue;
                            }
                            match device.submit(left, right) {
                                Ok(request) => pending.push((
                                    ordinal,
                                    ordinal + 1,
                                    left,
                                    right,
                                    request,
                                )),
                                Err(error) => values[position] = Err(error),
                            }
                        }
                        _ => values[position] = Ok(None),
                    }
                }
                for (start, end, _, _, request) in pending {
                    let value = request
                        .finish()
                        .and_then(|result| result.value())
                        .map(|equal| {
                            Some(equal == matches!(operation, BinaryOp::Eq))
                        });
                    for &position in &active[start..end] {
                        values[position] = value.clone();
                    }
                }
                device.native_filter_reuse(reused);
            }
            _ => unreachable!("admitted native Boolean region"),
        }
    }

    pub(super) fn indexed(self, equal: &[(usize, usize)]) -> (Self, usize) {
        match self {
            Self::Binary(left, BinaryOp::Eq, right) => {
                let admitted = match (left.as_ref(), right.as_ref()) {
                    (Self::Column(a), Self::Column(b)) => {
                        equal.iter().any(|&(x, y)| {
                            (x == *a && y == *b) || (x == *b && y == *a)
                        })
                    }
                    _ => false,
                };
                if admitted {
                    (Self::Constant(Value::Bool(true)), 1)
                } else {
                    (Self::Binary(left, BinaryOp::Eq, right), 0)
                }
            }
            Self::Binary(left, BinaryOp::And, right) => {
                let (left, a) = (*left).indexed(equal);
                let (right, b) = (*right).indexed(equal);
                let expression = match (left, right) {
                    (Self::Constant(Value::Bool(true)), right) => right,
                    (left, Self::Constant(Value::Bool(true))) => left,
                    (left, right) => Self::Binary(
                        Box::new(left),
                        BinaryOp::And,
                        Box::new(right),
                    ),
                };
                (expression, a + b)
            }
            expression => (expression, 0),
        }
    }

    pub(super) fn native_equality(
        &self,
        scope: &impl Input,
    ) -> Option<(u64, u64)> {
        let Self::Binary(left, BinaryOp::Eq, right) = self else {
            return None;
        };
        let operand = |program: &Self| {
            match program {
                Self::Column(column) => scope.cell(*column),
                Self::Constant(value) => Some(value),
                _ => None,
            }
            .and_then(|value| match value {
                Value::Int(value) => Some(value.to_unsigned()),
                _ => None,
            })
        };
        Some((operand(left)?, operand(right)?))
    }

    pub(super) fn borrowed<'a>(
        &'a self,
        executor: &Executor<'_>,
        scope: &'a impl Input,
    ) -> SqlResult<Cow<'a, Value>> {
        match self {
            Self::Column(column) => Ok(scope
                .cell(*column)
                .map(Cow::Borrowed)
                .unwrap_or(Cow::Owned(Value::Null))),
            Self::Constant(value) => Ok(Cow::Borrowed(value)),
            _ => self.value(executor, scope).map(Cow::Owned),
        }
    }

    pub(super) fn value(
        &self,
        executor: &Executor<'_>,
        scope: &impl Input,
    ) -> SqlResult<Value> {
        Ok(match self {
            Self::Column(column) => {
                scope.cell(*column).cloned().unwrap_or(Value::Null)
            }
            Self::Constant(value) => value.clone(),
            Self::Original(expression) => {
                return scope.original(expression, executor);
            }
            Self::Unary(operation, expression) => {
                let value = expression.value(executor, scope)?;
                if value.is_null() {
                    return Ok(Value::Null);
                }
                match operation {
                    UnaryOp::Not => {
                        truth_value(truth(&value)?.map(|value| !value))
                    }
                    UnaryOp::Plus if numeric(&value) => value,
                    UnaryOp::Minus => match value {
                        Value::Int(value) => Value::Int(
                            value.checked_neg().ok_or_else(overflow)?,
                        ),
                        Value::Decimal { coefficient, scale } => {
                            Value::Decimal {
                                coefficient: coefficient
                                    .checked_neg()
                                    .ok_or_else(overflow)?,
                                scale,
                            }
                        }
                        Value::Real(value) if value.is_finite() => {
                            Value::Real(-value)
                        }
                        _ => {
                            return Err(err(
                                "42804",
                                "Unary minus requires a numeric value",
                            ));
                        }
                    },
                    UnaryOp::BitNot => {
                        if let Value::Int(value) = value {
                            Value::Int(!value)
                        } else {
                            return Err(err(
                                "42804",
                                "Bitwise complement requires an integer",
                            ));
                        }
                    }
                    _ => {
                        return Err(err(
                            "42804",
                            "Unary plus requires a numeric value",
                        ));
                    }
                }
            }
            Self::Binary(left, BinaryOp::And, right) => {
                let a = truth(&left.value(executor, scope)?)?;
                if a == Some(false) {
                    return Ok(Value::Bool(false));
                }
                let b = truth(&right.value(executor, scope)?)?;
                truth_value(if b == Some(false) {
                    Some(false)
                } else if a == Some(true) && b == Some(true) {
                    Some(true)
                } else {
                    None
                })
            }
            Self::Binary(left, BinaryOp::Or, right) => {
                let a = truth(&left.value(executor, scope)?)?;
                if a == Some(true) {
                    return Ok(Value::Bool(true));
                }
                let b = truth(&right.value(executor, scope)?)?;
                truth_value(if b == Some(true) {
                    Some(true)
                } else if a == Some(false) && b == Some(false) {
                    Some(false)
                } else {
                    None
                })
            }
            Self::Binary(left, operation, right) => {
                let a = left.borrowed(executor, scope)?;
                let b = right.borrowed(executor, scope)?;
                if matches!(
                    operation,
                    BinaryOp::Eq
                        | BinaryOp::NotEq
                        | BinaryOp::Lt
                        | BinaryOp::LtEq
                        | BinaryOp::Gt
                        | BinaryOp::GtEq
                ) {
                    truth_value(compare(&a, &b, *operation, executor)?)
                } else if a.is_null() || b.is_null() {
                    Value::Null
                } else {
                    arithmetic(
                        &a,
                        &b,
                        match operation {
                            BinaryOp::Add => '+',
                            BinaryOp::Subtract => '-',
                            BinaryOp::Multiply => '*',
                            BinaryOp::Divide => '/',
                            _ => '%',
                        },
                    )?
                }
            }
            Self::Null(expression, negated) => Value::Bool(
                expression.borrowed(executor, scope)?.is_null() != *negated,
            ),
            Self::Truth(expression, expected, negated) => Value::Bool(
                (truth(&expression.value(executor, scope)?)? == *expected)
                    != *negated,
            ),
            Self::Between(expression, low, high, negated) => {
                let value = expression.borrowed(executor, scope)?;
                let low = low.borrowed(executor, scope)?;
                let high = high.borrowed(executor, scope)?;
                let a = compare(&value, &low, BinaryOp::GtEq, executor)?;
                let b = compare(&value, &high, BinaryOp::LtEq, executor)?;
                truth_value(
                    (if a == Some(false) || b == Some(false) {
                        Some(false)
                    } else if a == Some(true) && b == Some(true) {
                        Some(true)
                    } else {
                        None
                    })
                    .map(|value| value != *negated),
                )
            }
            Self::InList(expression, candidates, negated) => {
                let value = expression.borrowed(executor, scope)?;
                let mut unknown = false;
                for candidate in candidates {
                    match compare(
                        &value,
                        candidate.borrowed(executor, scope)?.as_ref(),
                        BinaryOp::Eq,
                        executor,
                    )? {
                        Some(true) => return Ok(Value::Bool(!negated)),
                        None => unknown = true,
                        Some(false) => {}
                    }
                }
                if unknown {
                    Value::Null
                } else {
                    Value::Bool(*negated)
                }
            }
            Self::Cast(expression, data_type) => {
                coerce(&expression.value(executor, scope)?, data_type)?
            }
        })
    }
}

pub(super) enum Predicate<'a> {
    Columns(usize, BinaryOp, usize),
    ColumnLiteral(usize, BinaryOp, Value),
    LiteralColumn(Value, BinaryOp, usize),
    ColumnBetween(usize, Box<[Value; 2]>, bool),
    ColumnInList(usize, Vec<Value>, bool),
    Not(Box<Self>),
    Boolean(Box<Self>, BinaryOp, Box<Self>),
    Original(Program<'a>),
}

impl<'a> Program<'a> {
    pub(super) fn capture(self) -> Predicate<'a> {
        match self {
            Self::Unary(UnaryOp::Not, value) => {
                Predicate::Not(Box::new((*value).capture()))
            }
            Self::Binary(
                left,
                operation @ (BinaryOp::And | BinaryOp::Or),
                right,
            ) => Predicate::Boolean(
                Box::new((*left).capture()),
                operation,
                Box::new((*right).capture()),
            ),
            Self::Binary(left, operation, right)
                if matches!(
                    operation,
                    BinaryOp::Eq
                        | BinaryOp::NotEq
                        | BinaryOp::Lt
                        | BinaryOp::LtEq
                        | BinaryOp::Gt
                        | BinaryOp::GtEq
                ) =>
            {
                match (*left, *right) {
                    (Self::Column(a), Self::Column(b)) => {
                        Predicate::Columns(a, operation, b)
                    }
                    (Self::Column(a), Self::Constant(b)) => {
                        Predicate::ColumnLiteral(a, operation, b)
                    }
                    (Self::Constant(a), Self::Column(b)) => {
                        Predicate::LiteralColumn(a, operation, b)
                    }
                    (a, b) => Predicate::Original(Self::Binary(
                        Box::new(a),
                        operation,
                        Box::new(b),
                    )),
                }
            }
            Self::Between(value, low, high, negated) => {
                match (*value, *low, *high) {
                    (
                        Self::Column(column),
                        Self::Constant(low),
                        Self::Constant(high),
                    ) => Predicate::ColumnBetween(
                        column,
                        Box::new([low, high]),
                        negated,
                    ),
                    (value, low, high) => Predicate::Original(Self::Between(
                        Box::new(value),
                        Box::new(low),
                        Box::new(high),
                        negated,
                    )),
                }
            }
            Self::InList(value, candidates, negated) => match *value {
                Self::Column(column)
                    if candidates
                        .iter()
                        .all(|value| matches!(value, Self::Constant(_))) =>
                {
                    Predicate::ColumnInList(
                        column,
                        candidates
                            .into_iter()
                            .map(|value| match value {
                                Self::Constant(value) => value,
                                _ => unreachable!("captured literal input"),
                            })
                            .collect(),
                        negated,
                    )
                }
                value => Predicate::Original(Self::InList(
                    Box::new(value),
                    candidates,
                    negated,
                )),
            },
            value => Predicate::Original(value),
        }
    }
}

impl Predicate<'_> {
    pub(super) fn truth(
        &self,
        executor: &Executor<'_>,
        scope: &impl Input,
    ) -> SqlResult<Option<bool>> {
        match self {
            Self::Columns(a, operation, b) => compare(
                scope.cell(*a).unwrap_or(&Value::Null),
                scope.cell(*b).unwrap_or(&Value::Null),
                *operation,
                executor,
            ),
            Self::ColumnLiteral(column, operation, value) => compare(
                scope.cell(*column).unwrap_or(&Value::Null),
                value,
                *operation,
                executor,
            ),
            Self::LiteralColumn(value, operation, column) => compare(
                value,
                scope.cell(*column).unwrap_or(&Value::Null),
                *operation,
                executor,
            ),
            Self::ColumnBetween(column, bounds, negated) => {
                let value = scope.cell(*column).unwrap_or(&Value::Null);
                let a = compare(value, &bounds[0], BinaryOp::GtEq, executor)?;
                let b = compare(value, &bounds[1], BinaryOp::LtEq, executor)?;
                Ok((if a == Some(false) || b == Some(false) {
                    Some(false)
                } else if a == Some(true) && b == Some(true) {
                    Some(true)
                } else {
                    None
                })
                .map(|value| value != *negated))
            }
            Self::ColumnInList(column, candidates, negated) => {
                let value = scope.cell(*column).unwrap_or(&Value::Null);
                let mut unknown = false;
                for candidate in candidates {
                    match compare(value, candidate, BinaryOp::Eq, executor)? {
                        Some(true) => return Ok(Some(!negated)),
                        None => unknown = true,
                        Some(false) => {}
                    }
                }
                Ok(if unknown { None } else { Some(*negated) })
            }
            Self::Not(value) => {
                Ok(value.truth(executor, scope)?.map(|value| !value))
            }
            Self::Boolean(left, operation, right) => {
                let a = left.truth(executor, scope)?;
                let stop = matches!(operation, BinaryOp::Or);
                if a == Some(stop) {
                    return Ok(Some(stop));
                }
                let b = right.truth(executor, scope)?;
                Ok(if b == Some(stop) {
                    Some(stop)
                } else if a == Some(!stop) && b == Some(!stop) {
                    Some(!stop)
                } else {
                    None
                })
            }
            Self::Original(program) => truth(&program.value(executor, scope)?),
        }
    }
}
