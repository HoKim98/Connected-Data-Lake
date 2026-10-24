use super::*;

pub(super) fn terms<'a>(expression: &'a Expr, output: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        left,
        op: BinaryOp::And,
        right,
    } = expression
    {
        terms(left, output);
        terms(right, output);
    } else {
        output.push(expression);
    }
}

pub(super) fn available(
    expression: &Expr,
    fields: &[Field],
) -> SqlResult<bool> {
    let mut expression = expression.clone();
    let mut local = true;
    let mut failure = None;
    crate::engine::visit_expr(&mut expression, &mut |expression| {
        match expression {
            Expr::Identifier(names) => match resolve(fields, names) {
                Ok(Some(_)) => {}
                Ok(None) => local = false,
                Err(error) => failure = Some(error),
            },
            Expr::Subquery(_)
            | Expr::InSubquery { .. }
            | Expr::Exists { .. }
            | Expr::Window { .. } => local = false,
            _ => {}
        }
    });
    if let Some(error) = failure {
        Err(error)
    } else {
        Ok(local)
    }
}

fn filter(
    relation: &mut Relation,
    expression: &Expr,
    executor: &Executor<'_>,
) -> SqlResult<()> {
    let program = scalar::compile(expression, &relation.fields, executor)?;
    let mut rows = Vec::new();
    for row in core::mem::take(&mut relation.rows) {
        let scope = RowScope {
            fields: &relation.fields,
            row: &row,
            group: None,
            grouped_by: &[],
        };
        if truth(&program.value(executor, &scope)?)? == Some(true) {
            rows.push(row);
        }
    }
    relation.rows = rows;
    Ok(())
}

pub(super) fn input(
    select: &Select,
    executor: &Executor<'_>,
) -> SqlResult<Relation> {
    let mut sources = Vec::new();
    let mut original = Vec::new();
    for table in &select.from {
        let relation = joined_source(table, executor)?;
        let order = (original.len()..original.len() + relation.fields.len())
            .collect::<Vec<_>>();
        original.extend(relation.fields.clone());
        sources.push((relation, order));
    }
    if sources.is_empty() {
        return Ok(Relation::singleton());
    }
    let mut predicates = Vec::new();
    if let Some(selection) = &select.selection {
        bind(selection, executor, &original, false, false)?;
        terms(selection, &mut predicates);
    }
    let mut applied = vec![false; predicates.len()];
    for (relation, _) in &mut sources {
        for (index, expression) in predicates.iter().enumerate() {
            if !applied[index] && available(expression, &relation.fields)? {
                filter(relation, expression, executor)?;
                applied[index] = true;
            }
        }
    }
    let first = sources
        .iter()
        .enumerate()
        .min_by_key(|(_, (relation, _))| relation.rows.len())
        .map(|(index, _)| index)
        .expect("nonempty sources");
    let (mut relation, mut order) = sources.swap_remove(first);
    while !sources.is_empty() {
        let mut selected = 0;
        let mut best = (true, usize::MAX);
        for (position, (candidate, _)) in sources.iter().enumerate() {
            let fields = relation
                .fields
                .iter()
                .chain(&candidate.fields)
                .cloned()
                .collect::<Vec<_>>();
            let mut connected = false;
            for (index, expression) in predicates.iter().enumerate() {
                if !applied[index] && available(expression, &fields)? {
                    connected = true;
                    break;
                }
            }
            let score = (!connected, candidate.rows.len());
            if score < best {
                best = score;
                selected = position;
            }
        }
        let (next, next_order) = sources.swap_remove(selected);
        let fields = relation
            .fields
            .iter()
            .chain(&next.fields)
            .cloned()
            .collect::<Vec<_>>();
        let mut condition = None;
        for (index, expression) in predicates.iter().enumerate() {
            if !applied[index] && available(expression, &fields)? {
                condition = Some(match condition {
                    Some(left) => Expr::Binary {
                        left: Box::new(left),
                        op: BinaryOp::And,
                        right: Box::new((*expression).clone()),
                    },
                    None => (*expression).clone(),
                });
                applied[index] = true;
            }
        }
        let constraint = condition
            .map(JoinConstraint::On)
            .unwrap_or(JoinConstraint::None);
        let kind = if matches!(constraint, JoinConstraint::On(_)) {
            JoinKind::Inner
        } else {
            JoinKind::Cross
        };
        relation = join_rows(relation, next, kind, &constraint, executor)?;
        order.extend(next_order);
    }
    if order
        .iter()
        .enumerate()
        .any(|(position, original)| position != *original)
    {
        for row in &mut relation.rows {
            let mut restored = vec![Value::Null; row.len()];
            for (value, position) in
                core::mem::take(row).into_iter().zip(&order)
            {
                restored[*position] = value;
            }
            *row = restored;
        }
        relation.fields = original;
    }
    Ok(relation)
}
