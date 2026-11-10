use wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use super::*;

pub(super) fn contains(expr: &Expr) -> bool {
    let mut found = false;
    crate::engine::visit_expr(&mut expr.clone(), &mut |expr| {
        found |= matches!(expr, Expr::Window { .. });
    });
    found
}

pub(super) fn bind(
    function: &Expr,
    specification: &WindowSpec,
    executor: &Executor<'_>,
    fields: &[Field],
) -> SqlResult<()> {
    let Expr::Function {
        name,
        args,
        distinct,
        filter,
    } = function
    else {
        return Err(err("42P20", "OVER requires a function"));
    };
    let name = name.to_ascii_uppercase();
    let count = args.len();
    let arity = match Function::of(&name) {
        Some(
            Function::RowNumber
            | Function::Rank
            | Function::DenseRank
            | Function::PercentRank
            | Function::CumeDist,
        ) => count == 0,
        Some(Function::Ntile | Function::FirstValue | Function::LastValue) => {
            count == 1
        }
        Some(Function::NthValue) => count == 2,
        Some(Function::Lag | Function::Lead) => (1..=3).contains(&count),
        _ if aggregate_name(&name) => {
            function_arity(&name, count)?;
            true
        }
        _ => {
            return Err(err(
                "42809",
                format!(
                    "Function {name} requires an aggregate or window implementation"
                ),
            ));
        }
    };
    if !arity {
        return Err(err(
            "42883",
            format!(
                "Window function {name} requires its declared argument count"
            ),
        ));
    }
    if *distinct {
        return Err(err("0A000", "Window aggregates use ALL arguments"));
    }
    if filter.is_some() && !aggregate_name(&name) {
        return Err(err("42809", "FILTER requires an aggregate"));
    }
    for expr in args
        .iter()
        .chain(filter.iter().map(|expr| expr.as_ref()))
        .chain(&specification.partition_by)
        .chain(specification.order_by.iter().map(|item| &item.expr))
    {
        if contains(expr) {
            return Err(err(
                "42P20",
                "Window inputs require a separate query scope for another window",
            ));
        }
        if matches!(expr, Expr::Wildcard) && name == Function::Count.name() {
            continue;
        }
        super::bind(expr, executor, fields, true, false)?;
    }
    if let Some(frame) = &specification.frame {
        let category = |bound: &FrameBound| match bound {
            FrameBound::UnboundedPreceding => 0,
            FrameBound::Preceding(_) => 1,
            FrameBound::CurrentRow => 2,
            FrameBound::Following(_) => 3,
            FrameBound::UnboundedFollowing => 4,
        };
        if matches!(frame.start, FrameBound::UnboundedFollowing)
            || matches!(frame.end, FrameBound::UnboundedPreceding)
            || category(&frame.start) > category(&frame.end)
        {
            return Err(err(
                "42P20",
                "Window frame requires ordered start and end bounds",
            ));
        }
        if !frame.rows
            && [&frame.start, &frame.end].iter().any(|bound| {
                matches!(
                    bound,
                    FrameBound::Preceding(_) | FrameBound::Following(_)
                )
            })
        {
            return Err(err(
                "0A000",
                "RANGE uses CURRENT ROW and UNBOUNDED bounds; numeric offsets use ROWS",
            ));
        }
    }
    Ok(())
}

pub(super) fn expand(
    projection: &mut [Projection],
    order: &mut [SortExpression],
    fields: &mut Vec<Field>,
    groups: &[Vec<Vec<Value>>],
    grouped: bool,
    grouped_by: &[Expr],
    executor: &Executor<'_>,
) -> SqlResult<Option<Vec<Vec<Value>>>> {
    let mut windows = Vec::new();
    let mut replace = |expr: &mut Expr| {
        if matches!(expr, Expr::Window { .. }) {
            let position = windows
                .iter()
                .position(|window| window == expr)
                .unwrap_or_else(|| {
                    windows.push(expr.clone());
                    windows.len() - 1
                });
            *expr =
                Expr::Identifier(vec!["$window".into(), position.to_string()]);
        }
    };
    for item in projection {
        if let Projection::Expression(expr) = item {
            crate::engine::visit_expr(expr, &mut replace);
        }
    }
    for item in order {
        if let SortExpression::Input(expr) = item {
            crate::engine::visit_expr(expr, &mut replace);
        }
    }
    if windows.is_empty() {
        return Ok(None);
    }
    let empty = vec![Value::Null; fields.len()];
    let mut rows = groups
        .iter()
        .map(|group| group.first().cloned().unwrap_or_else(|| empty.clone()))
        .collect::<Vec<_>>();
    for (position, window) in windows.iter().enumerate() {
        let values = compute(
            window, fields, &rows, groups, grouped, grouped_by, executor,
        )?;
        for (row, value) in rows.iter_mut().zip(values) {
            row.push(value);
        }
        fields.push(Field {
            qualifier: Some(encode_name(&["$window".into()])),
            name: position.to_string(),
            hidden: true,
        });
    }
    Ok(Some(rows))
}

fn compute(
    window: &Expr,
    fields: &[Field],
    rows: &[Vec<Value>],
    groups: &[Vec<Vec<Value>>],
    grouped: bool,
    grouped_by: &[Expr],
    executor: &Executor<'_>,
) -> SqlResult<Vec<Value>> {
    let Expr::Window {
        function,
        specification,
    } = window
    else {
        return Err(err("42P20", "Window execution requires OVER"));
    };
    let Expr::Function {
        name, args, filter, ..
    } = function.as_ref()
    else {
        return Err(err("42P20", "OVER requires a function"));
    };
    let name = name.to_ascii_uppercase();
    let scope = |position: usize| RowScope {
        fields,
        row: rows[position].as_slice(),
        group: if grouped {
            Some(groups[position].as_slice())
        } else {
            None
        },
        grouped_by,
    };
    let mut partitions: Vec<(Vec<Value>, Vec<usize>)> = Vec::new();
    let mut buckets: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
    let mut keys = Vec::with_capacity(rows.len());
    for position in 0..rows.len() {
        let current = scope(position);
        let values = specification
            .partition_by
            .iter()
            .map(|expr| eval(expr, executor, &current))
            .collect::<SqlResult<Vec<_>>>()?;
        let candidates = buckets.entry(row_key(&values)?).or_default();
        let mut found = None;
        for index in candidates.iter() {
            if same_row(&partitions[*index].0, &values)? {
                found = Some(*index);
                break;
            }
        }
        if let Some(index) = found {
            partitions[index].1.push(position);
        } else {
            candidates.push(partitions.len());
            partitions.push((values, vec![position]));
        }
        keys.push(
            specification
                .order_by
                .iter()
                .map(|item| eval(&item.expr, executor, &current))
                .collect::<SqlResult<Vec<_>>>()?,
        );
    }
    let mut output = vec![Value::Null; rows.len()];
    for (_, partition) in partitions {
        let mut sorted = partition
            .into_iter()
            .map(|position| {
                (vec![Value::Int(position.to_i64())], keys[position].clone())
            })
            .collect::<Vec<_>>();
        sort_records(&mut sorted, &specification.order_by)?;
        let positions = sorted
            .iter()
            .map(|record| match record.0[0] {
                Value::Int(position) => position.to_usize_or_max(),
                _ => 0,
            })
            .collect::<Vec<_>>();
        let count = positions.len();
        let mut peer_start = vec![0; count];
        let mut peer_end = vec![count; count];
        let mut dense = vec![0; count];
        let mut first = 0;
        let mut number = 0;
        while first < count {
            let mut end = first + 1;
            while end < count
                && same_row(&keys[positions[first]], &keys[positions[end]])?
            {
                end += 1;
            }
            number += 1;
            for position in first..end {
                peer_start[position] = first;
                peer_end[position] = end;
                dense[position] = number;
            }
            first = end;
        }
        let star = args.as_slice() == [Expr::Wildcard];
        let mut values = Vec::with_capacity(count);
        for position in &positions {
            let current = scope(*position);
            let accepted = match filter {
                Some(filter) => {
                    truth(&eval(filter, executor, &current)?)? == Some(true)
                }
                None => true,
            };
            values.push(if accepted {
                if star {
                    vec![Value::Int(1)]
                } else {
                    args.iter()
                        .map(|expr| eval(expr, executor, &current))
                        .collect::<SqlResult<Vec<_>>>()?
                }
            } else {
                vec![Value::Null; args.len().max(1)]
            });
        }
        let prefix = aggregate_name(&name)
            && matches!(name.as_str(), "COUNT" | "SUM" | "AVG" | "MIN" | "MAX")
            && specification.frame.as_ref().is_none_or(|frame| {
                matches!(frame.start, FrameBound::UnboundedPreceding)
            });
        let mut running = Running::default();
        let mut consumed = 0;
        for position in 0..count {
            let (start, end) = bounds(
                specification,
                position,
                count,
                peer_start[position],
                peer_end[position],
            );
            let integer = |value: usize| -> SqlResult<Value> {
                i64::try_from(value).map(Value::Int).map_err(|_| overflow())
            };
            let value = match Function::of(&name) {
                Some(Function::RowNumber) => integer(position + 1)?,
                Some(Function::Rank) => integer(peer_start[position] + 1)?,
                Some(Function::DenseRank) => integer(dense[position])?,
                Some(Function::PercentRank) => Value::Real(if count <= 1 {
                    0.0
                } else {
                    peer_start[position].to_f64_rounded()
                        / (count - 1).to_f64_rounded()
                }),
                Some(Function::CumeDist) => Value::Real(
                    peer_end[position].to_f64_rounded()
                        / count.to_f64_rounded(),
                ),
                Some(Function::Ntile) => {
                    if values[position][0].is_null() {
                        output[positions[position]] = Value::Null;
                        continue;
                    }
                    let tiles = super::integer(&values[position][0])?;
                    if tiles <= 0 {
                        return Err(err(
                            "22014",
                            "NTILE requires a positive bucket count",
                        ));
                    }
                    let tiles = usize::try_from(tiles).unwrap_or(usize::MAX);
                    let base = count / tiles;
                    let remainder = count % tiles;
                    let larger = (base + 1) * remainder;
                    integer(if position < larger {
                        position / (base + 1) + 1
                    } else {
                        remainder + (position - larger) / base + 1
                    })?
                }
                Some(Function::Lag | Function::Lead) => {
                    let offset = match values[position].get(1) {
                        Some(Value::Null) => {
                            output[positions[position]] = Value::Null;
                            continue;
                        }
                        Some(value) => super::integer(value)?,
                        None => 1,
                    };
                    let target = i128::from(position.to_u64())
                        + if name == Function::Lead.name() {
                            i128::from(offset)
                        } else {
                            -i128::from(offset)
                        };
                    if target >= 0 && target < i128::from(count.to_u64()) {
                        values[target.to_usize_or_max()][0].clone()
                    } else {
                        values[position].get(2).cloned().unwrap_or(Value::Null)
                    }
                }
                Some(Function::FirstValue) => {
                    if start < end {
                        values[start][0].clone()
                    } else {
                        Value::Null
                    }
                }
                Some(Function::LastValue) => {
                    if start < end {
                        values[end - 1][0].clone()
                    } else {
                        Value::Null
                    }
                }
                Some(Function::NthValue) => {
                    if values[position][1].is_null() {
                        output[positions[position]] = Value::Null;
                        continue;
                    }
                    let nth = super::integer(&values[position][1])?;
                    if nth <= 0 {
                        return Err(err(
                            "22016",
                            "NTH_VALUE requires a positive position",
                        ));
                    }
                    let index = start.saturating_add(
                        usize::try_from(nth - 1).unwrap_or(usize::MAX),
                    );
                    if index < end {
                        values[index][0].clone()
                    } else {
                        Value::Null
                    }
                }
                _ if prefix => {
                    while consumed < end {
                        running.push(&values[consumed][0], &name)?;
                        consumed += 1;
                    }
                    running.answer(&name)?
                }
                _ => {
                    let selected = if start < end {
                        &values[start..end]
                    } else {
                        &[]
                    };
                    let fields = (0..args.len().max(1))
                        .map(|index| Field {
                            qualifier: None,
                            name: index.to_string(),
                            hidden: false,
                        })
                        .collect::<Vec<_>>();
                    let arguments = fields
                        .iter()
                        .map(|field| Expr::Identifier(vec![field.name.clone()]))
                        .collect::<Vec<_>>();
                    let current = RowScope {
                        fields: &fields,
                        row: &[],
                        group: Some(selected),
                        grouped_by: &[],
                    };
                    aggregate(
                        &name, &arguments, false, None, executor, &current,
                    )?
                }
            };
            output[positions[position]] = value;
        }
    }
    Ok(output)
}

fn bounds(
    specification: &WindowSpec,
    position: usize,
    count: usize,
    peer_start: usize,
    peer_end: usize,
) -> (usize, usize) {
    let Some(frame) = &specification.frame else {
        return (
            0,
            if specification.order_by.is_empty() {
                count
            } else {
                peer_end
            },
        );
    };
    let start = match frame.start {
        FrameBound::UnboundedPreceding => 0,
        FrameBound::UnboundedFollowing => count,
        FrameBound::Preceding(offset) => {
            position.saturating_sub(offset.to_usize())
        }
        FrameBound::Following(offset) => {
            position.saturating_add(offset.to_usize()).min(count)
        }
        FrameBound::CurrentRow => {
            if frame.rows {
                position
            } else {
                peer_start
            }
        }
    };
    let end = match frame.end {
        FrameBound::UnboundedPreceding => 0,
        FrameBound::UnboundedFollowing => count,
        FrameBound::Preceding(offset) => {
            (position + 1).saturating_sub(offset.to_usize())
        }
        FrameBound::Following(offset) => {
            (position + 1).saturating_add(offset.to_usize()).min(count)
        }
        FrameBound::CurrentRow => {
            if frame.rows {
                position + 1
            } else {
                peer_end
            }
        }
    };
    (start, end)
}

#[derive(Default)]
pub(super) struct Running {
    count: usize,
    value: Option<Value>,
}

impl Running {
    pub(super) fn push(&mut self, value: &Value, name: &str) -> SqlResult<()> {
        if value.is_null() {
            return Ok(());
        }
        self.count += 1;
        if name == Function::Count.name() {
            return Ok(());
        }
        self.value = Some(match &self.value {
            None if name == Function::Avg.name()
                && matches!(value, Value::Int(_)) =>
            {
                Value::Decimal {
                    coefficient: i128::from(super::integer(value)?),
                    scale: 0,
                }
            }
            None => value.clone(),
            Some(total)
                if name == Function::Sum.name()
                    || name == Function::Avg.name() =>
            {
                arithmetic(total, value, '+')?
            }
            Some(chosen) => {
                let compared =
                    compare_values(value, chosen)?.unwrap_or(Ordering::Equal);
                if (name == Function::Min.name() && compared.is_lt())
                    || (name == Function::Max.name() && compared.is_gt())
                {
                    value.clone()
                } else {
                    chosen.clone()
                }
            }
        });
        if (name == Function::Sum.name() || name == Function::Avg.name())
            && !numeric(self.value.as_ref().expect("running value"))
        {
            return Err(err(
                "42804",
                "Numeric aggregate requires numeric input",
            ));
        }
        Ok(())
    }

    pub(super) fn answer(&self, name: &str) -> SqlResult<Value> {
        if name == Function::Count.name() {
            return i64::try_from(self.count)
                .map(Value::Int)
                .map_err(|_| overflow());
        }
        let Some(value) = &self.value else {
            return Ok(Value::Null);
        };
        if name != Function::Avg.name() {
            return Ok(value.clone());
        }
        match value {
            Value::Real(value) => {
                Ok(Value::Real(value / self.count.to_f64_rounded()))
            }
            _ => {
                let (coefficient, scale) = exact(value)?;
                decimal_divide(
                    coefficient,
                    scale,
                    i128::from(self.count.to_u64()),
                    0,
                    scale.max(6),
                )
            }
        }
    }
}
