use super::*;
use alloc::borrow::Cow;

pub(super) enum Program<'a> {
    Column(usize), Constant(Value),
    Unary(UnaryOp, Box<Self>), Binary(Box<Self>, BinaryOp, Box<Self>),
    Null(Box<Self>, bool), Truth(Box<Self>, Option<bool>, bool),
    Between(Box<Self>, Box<Self>, Box<Self>, bool),
    InList(Box<Self>, Vec<Self>, bool), Cast(Box<Self>, &'a DataType),
    Original(&'a Expr),
}

pub(super) fn compile<'a>(expression: &'a Expr, fields: &[Field], executor: &Executor<'_>) -> SqlResult<Program<'a>> {
    let bound = |expression| compile(expression, fields, executor).map(Box::new);
    if constant_expression(expression) {
        return eval(expression, executor, &RowScope { fields: &[], row: &[], group: None, grouped_by: &[] }).map(Program::Constant);
    }
    Ok(match expression {
        Expr::Identifier(names) => match resolve(fields, names)? { Some(column) => Program::Column(column), None => Program::Original(expression) },
        Expr::Unary { op, expr } => Program::Unary(*op, bound(expr)?),
        Expr::Binary { left, op, right } if !matches!(left.as_ref(), Expr::Tuple(_) | Expr::Subquery(_)) && !matches!(right.as_ref(), Expr::Tuple(_) | Expr::Subquery(_))
            && matches!(op, BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Multiply | BinaryOp::Divide | BinaryOp::Modulo | BinaryOp::And | BinaryOp::Or | BinaryOp::Eq | BinaryOp::NotEq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq) => Program::Binary(bound(left)?, *op, bound(right)?),
        Expr::IsNull { expr, negated } if !matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_)) => Program::Null(bound(expr)?, *negated),
        Expr::IsTruth { expr, truth, negated } => Program::Truth(bound(expr)?, *truth, *negated),
        Expr::Between { expr, low, high, negated } if ![expr, low, high].iter().any(|expr| matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_))) => Program::Between(bound(expr)?, bound(low)?, bound(high)?, *negated),
        Expr::InList { expr, list, negated } if !matches!(expr.as_ref(), Expr::Tuple(_) | Expr::Subquery(_)) && !list.iter().any(|expr| matches!(expr, Expr::Tuple(_) | Expr::Subquery(_))) => {
            Program::InList(bound(expr)?, list.iter().map(|expr| compile(expr, fields, executor)).collect::<SqlResult<Vec<_>>>()?, *negated)
        }
        Expr::Cast { expr, data_type } => Program::Cast(bound(expr)?, data_type),
        _ => Program::Original(expression),
    })
}

fn compare(left: &Value, right: &Value, operation: BinaryOp) -> SqlResult<Option<bool>> {
    Ok(compare_values(left, right)?.map(|ordering| match operation {
        BinaryOp::Eq => ordering.is_eq(), BinaryOp::NotEq => !ordering.is_eq(),
        BinaryOp::Lt => ordering.is_lt(), BinaryOp::LtEq => !ordering.is_gt(),
        BinaryOp::Gt => ordering.is_gt(), BinaryOp::GtEq => !ordering.is_lt(),
        _ => false,
    }))
}

impl Program<'_> {
    fn borrowed<'a>(&'a self, executor: &Executor<'_>, scope: &RowScope<'a>) -> SqlResult<Cow<'a, Value>> {
        match self {
            Self::Column(column) => Ok(scope.row.get(*column).map(Cow::Borrowed).unwrap_or(Cow::Owned(Value::Null))),
            Self::Constant(value) => Ok(Cow::Borrowed(value)),
            _ => self.value(executor, scope).map(Cow::Owned),
        }
    }

    pub(super) fn value(&self, executor: &Executor<'_>, scope: &RowScope<'_>) -> SqlResult<Value> {
        Ok(match self {
            Self::Column(column) => scope.row.get(*column).cloned().unwrap_or(Value::Null),
            Self::Constant(value) => value.clone(),
            Self::Original(expression) => return eval(expression, executor, scope),
            Self::Unary(operation, expression) => {
                let value = expression.value(executor, scope)?;
                if value.is_null() { return Ok(Value::Null); }
                match operation {
                    UnaryOp::Not => truth_value(truth(&value)?.map(|value| !value)),
                    UnaryOp::Plus if numeric(&value) => value,
                    UnaryOp::Minus => match value {
                        Value::Int(value) => Value::Int(value.checked_neg().ok_or_else(overflow)?),
                        Value::Decimal { coefficient, scale } => Value::Decimal { coefficient: coefficient.checked_neg().ok_or_else(overflow)?, scale },
                        Value::Real(value) if value.is_finite() => Value::Real(-value),
                        _ => return Err(err("42804", "Unary minus requires a numeric value")),
                    },
                    UnaryOp::BitNot => if let Value::Int(value) = value { Value::Int(!value) } else { return Err(err("42804", "Bitwise complement requires an integer")); },
                    _ => return Err(err("42804", "Unary plus requires a numeric value")),
                }
            }
            Self::Binary(left, BinaryOp::And, right) => {
                let a = truth(&left.value(executor, scope)?)?;
                if a == Some(false) { return Ok(Value::Bool(false)); }
                let b = truth(&right.value(executor, scope)?)?;
                truth_value(if b == Some(false) { Some(false) } else if a == Some(true) && b == Some(true) { Some(true) } else { None })
            }
            Self::Binary(left, BinaryOp::Or, right) => {
                let a = truth(&left.value(executor, scope)?)?;
                if a == Some(true) { return Ok(Value::Bool(true)); }
                let b = truth(&right.value(executor, scope)?)?;
                truth_value(if b == Some(true) { Some(true) } else if a == Some(false) && b == Some(false) { Some(false) } else { None })
            }
            Self::Binary(left, operation, right) => {
                let a = left.borrowed(executor, scope)?;
                let b = right.borrowed(executor, scope)?;
                if matches!(operation, BinaryOp::Eq | BinaryOp::NotEq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq) {
                    truth_value(compare(&a, &b, *operation)?)
                } else if a.is_null() || b.is_null() { Value::Null }
                else { arithmetic(&a, &b, match operation { BinaryOp::Add => '+', BinaryOp::Subtract => '-', BinaryOp::Multiply => '*', BinaryOp::Divide => '/', _ => '%' })? }
            }
            Self::Null(expression, negated) => Value::Bool(expression.borrowed(executor, scope)?.is_null() != *negated),
            Self::Truth(expression, expected, negated) => Value::Bool((truth(&expression.value(executor, scope)?)? == *expected) != *negated),
            Self::Between(expression, low, high, negated) => {
                let value = expression.borrowed(executor, scope)?;
                let low = low.borrowed(executor, scope)?;
                let high = high.borrowed(executor, scope)?;
                let a = compare(&value, &low, BinaryOp::GtEq)?;
                let b = compare(&value, &high, BinaryOp::LtEq)?;
                truth_value((if a == Some(false) || b == Some(false) { Some(false) } else if a == Some(true) && b == Some(true) { Some(true) } else { None }).map(|value| value != *negated))
            }
            Self::InList(expression, candidates, negated) => {
                let value = expression.borrowed(executor, scope)?;
                let mut unknown = false;
                for candidate in candidates {
                    match compare(&value, candidate.borrowed(executor, scope)?.as_ref(), BinaryOp::Eq)? {
                        Some(true) => return Ok(Value::Bool(!negated)), None => unknown = true, Some(false) => {},
                    }
                }
                if unknown { Value::Null } else { Value::Bool(*negated) }
            }
            Self::Cast(expression, data_type) => coerce(&expression.value(executor, scope)?, data_type)?,
        })
    }
}
