use super::*;

struct Node<'a> {
    table: &'a crate::model::Table,
    name: String,
    fields: Vec<Field>,
    offset: usize,
    selection: Vec<usize>,
}

struct Edge {
    left: usize,
    right: usize,
    keys: Vec<(usize, usize)>,
    approximate: Vec<bool>,
    variables: Vec<usize>,
}

enum Counts {
    Dense { first: i64, values: Vec<u128> },
    Integer(BTreeMap<i64, u128>),
    Pair(BTreeMap<(i64, i64), u128>),
    Values(BTreeMap<Vec<CellKey>, u128>),
}

fn root(parents: &[usize], mut node: usize) -> usize {
    while parents[node] != node {
        node = parents[node];
    }
    node
}

impl Counts {
    fn add(
        &mut self,
        row: &[Value],
        edge: &Edge,
        left: bool,
        count: u128,
    ) -> SqlResult<()> {
        if count == 0 {
            return Ok(());
        }
        match self {
            Self::Dense { first, values } => {
                let key = if left { edge.keys[0].0 } else { edge.keys[0].1 };
                if let Value::Int(value) = row[key]
                    && let Some(total) = value
                        .checked_sub(*first)
                        .and_then(|index| usize::try_from(index).ok())
                        .and_then(|index| values.get_mut(index))
                {
                    *total = total.checked_add(count).ok_or_else(overflow)?;
                }
            }
            Self::Pair(values) => {
                let (a, b) = if left {
                    (edge.keys[0].0, edge.keys[1].0)
                } else {
                    (edge.keys[0].1, edge.keys[1].1)
                };
                if let (Value::Int(a), Value::Int(b)) = (&row[a], &row[b]) {
                    let total = values.entry((*a, *b)).or_default();
                    *total = total.checked_add(count).ok_or_else(overflow)?;
                }
            }
            Self::Integer(values) => {
                let key = if left { edge.keys[0].0 } else { edge.keys[0].1 };
                if let Value::Int(value) = &row[key] {
                    let total = values.entry(*value).or_default();
                    *total = total.checked_add(count).ok_or_else(overflow)?;
                }
            }
            Self::Values(values) => {
                if let Some(key) =
                    join_key(row, &edge.keys, left, &edge.approximate)?
                {
                    let total = values.entry(key).or_default();
                    *total = total.checked_add(count).ok_or_else(overflow)?;
                }
            }
        }
        Ok(())
    }

    fn get(&self, row: &[Value], edge: &Edge, left: bool) -> SqlResult<u128> {
        Ok(match self {
            Self::Dense { first, values } => {
                let key = if left { edge.keys[0].0 } else { edge.keys[0].1 };
                if let Value::Int(value) = row[key] {
                    value
                        .checked_sub(*first)
                        .and_then(|index| usize::try_from(index).ok())
                        .and_then(|index| values.get(index))
                        .copied()
                        .unwrap_or(0)
                } else {
                    0
                }
            }
            Self::Pair(values) => {
                let (a, b) = if left {
                    (edge.keys[0].0, edge.keys[1].0)
                } else {
                    (edge.keys[0].1, edge.keys[1].1)
                };
                if let (Value::Int(a), Value::Int(b)) = (&row[a], &row[b]) {
                    values.get(&(*a, *b)).copied().unwrap_or(0)
                } else {
                    0
                }
            }
            Self::Integer(values) => {
                let key = if left { edge.keys[0].0 } else { edge.keys[0].1 };
                if let Value::Int(value) = &row[key] {
                    values.get(value).copied().unwrap_or(0)
                } else {
                    0
                }
            }
            Self::Values(values) => {
                match join_key(row, &edge.keys, left, &edge.approximate)? {
                    Some(key) => values.get(&key).copied().unwrap_or(0),
                    None => 0,
                }
            }
        })
    }
}

fn message(
    node: usize,
    parent: Option<usize>,
    nodes: &[Node<'_>],
    edges: &[Edge],
    visited: &mut [bool],
) -> SqlResult<(u128, Option<Counts>)> {
    visited[node] = true;
    let mut children = Vec::new();
    for (index, edge) in edges.iter().enumerate() {
        if Some(index) == parent {
            continue;
        }
        let neighbor = if edge.left == node {
            edge.right
        } else if edge.right == node {
            edge.left
        } else {
            continue;
        };
        let (_, counts) =
            message(neighbor, Some(index), nodes, edges, visited)?;
        children.push((index, counts.expect("child counts")));
    }
    let mut counts = parent.map(|index| {
        let edge = &edges[index];
        let integer = edge.keys.iter().all(|(a, b)| {
            matches!(
                nodes[edge.left].table.columns[*a].data_type,
                DataType::Integer
            ) && matches!(
                nodes[edge.right].table.columns[*b].data_type,
                DataType::Integer
            )
        });
        if integer && edge.keys.len() == 1 {
            let key = if edge.left == node {
                edge.keys[0].0
            } else {
                edge.keys[0].1
            };
            let mut minimum = i64::MAX;
            let mut maximum = i64::MIN;
            for position in &nodes[node].selection {
                if let Value::Int(value) =
                    nodes[node].table.rows[*position][key]
                {
                    minimum = minimum.min(value);
                    maximum = maximum.max(value);
                }
            }
            if let Some(length) = maximum
                .checked_sub(minimum)
                .and_then(|length| length.checked_add(1))
                .and_then(|length| usize::try_from(length).ok())
                && length
                    <= nodes[node]
                        .selection
                        .len()
                        .saturating_mul(16)
                        .clamp(4096, 2_000_000)
            {
                return Counts::Dense {
                    first: minimum,
                    values: vec![0; length],
                };
            }
            Counts::Integer(BTreeMap::new())
        } else if integer && edge.keys.len() == 2 {
            Counts::Pair(BTreeMap::new())
        } else {
            Counts::Values(BTreeMap::new())
        }
    });
    let mut total = 0_u128;
    for position in &nodes[node].selection {
        let row = &nodes[node].table.rows[*position];
        let mut weight = 1_u128;
        for (index, counts) in &children {
            let edge = &edges[*index];
            weight = weight
                .checked_mul(counts.get(row, edge, edge.left == node)?)
                .ok_or_else(overflow)?;
            if weight == 0 {
                break;
            }
        }
        total = total.checked_add(weight).ok_or_else(overflow)?;
        if let (Some(index), Some(counts)) = (parent, &mut counts) {
            counts.add(
                row,
                &edges[index],
                edges[index].left == node,
                weight,
            )?;
        }
    }
    Ok((total, counts))
}

pub(super) fn run(
    select: &Select,
    order: &[OrderBy],
    executor: &Executor<'_>,
) -> SqlResult<Option<Relation>> {
    if select.distinct || !order.is_empty() || !select.group_by.is_empty() || select.having.is_some() || select.from.len() < 2
        || select.projection.is_empty() || !select.projection.iter().all(|item| matches!(&item.expr, Expr::Function { name, args, distinct: false, filter: None } if name.eq_ignore_ascii_case("count") && args.as_slice() == [Expr::Wildcard])) { return Ok(None); }
    let mut nodes = Vec::new();
    let mut fields = Vec::new();
    for source in &select.from {
        if !source.joins.is_empty() {
            return Ok(None);
        }
        let TableFactor::Table { name, alias } = &source.relation else {
            return Ok(None);
        };
        let parts = name_parts(name)?;
        if parts.len() == 1 && executor.ctes.contains_key(&parts[0]) {
            return Ok(None);
        }
        let name = relation_key(name)?;
        let Some(table) = executor.catalog.tables.get(&name) else {
            return Ok(None);
        };
        if alias
            .as_ref()
            .is_some_and(|alias| !alias.columns.is_empty())
        {
            return Ok(None);
        }
        let qualifier = alias
            .as_ref()
            .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
            .unwrap_or_else(|| name.clone());
        let local = table
            .columns
            .iter()
            .map(|column| Field {
                qualifier: Some(qualifier.clone()),
                name: column.name.clone(),
                hidden: false,
            })
            .collect::<Vec<_>>();
        nodes.push(Node {
            table,
            name,
            offset: fields.len(),
            fields: local.clone(),
            selection: Vec::new(),
        });
        fields.extend(local);
    }
    let mut predicates = Vec::new();
    if let Some(selection) = &select.selection {
        bind(selection, executor, &fields, false, false)?;
        plan::terms(selection, &mut predicates);
    }
    let owner = |column| {
        nodes
            .iter()
            .rposition(|node| node.offset <= column)
            .expect("column node")
    };
    let mut equalities = Vec::new();
    let mut filters = vec![Vec::new(); nodes.len()];
    for expression in predicates {
        let mut owners = BTreeSet::new();
        let mut unsupported = false;
        let mut failure = None;
        let mut copy = expression.clone();
        crate::engine::visit_expr(
            &mut copy,
            &mut |expression| match expression {
                Expr::Identifier(names) => match resolve(&fields, names) {
                    Ok(Some(column)) => {
                        owners.insert(owner(column));
                    }
                    Ok(None) => unsupported = true,
                    Err(error) => failure = Some(error),
                },
                Expr::Exists { .. }
                | Expr::Subquery(_)
                | Expr::InSubquery { .. }
                | Expr::Window { .. } => unsupported = true,
                _ => {}
            },
        );
        if let Some(error) = failure {
            return Err(error);
        }
        if unsupported {
            return Ok(None);
        }
        if owners.len() <= 1 {
            filters[owners.first().copied().unwrap_or(0)].push(expression);
            continue;
        }
        let Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } = expression
        else {
            return Ok(None);
        };
        let (Expr::Identifier(left), Expr::Identifier(right)) =
            (left.as_ref(), right.as_ref())
        else {
            return Ok(None);
        };
        let a = resolve(&fields, left)?.expect("bound left column");
        let b = resolve(&fields, right)?.expect("bound right column");
        equalities.push((a, b));
    }
    let mut columns = (0..fields.len()).collect::<Vec<_>>();
    for (a, b) in &equalities {
        let a = root(&columns, *a);
        let b = root(&columns, *b);
        columns[a] = b;
    }
    let mut variables = vec![BTreeMap::new(); nodes.len()];
    let mut duplicates = vec![Vec::new(); nodes.len()];
    for column in equalities
        .iter()
        .flat_map(|(a, b)| [*a, *b])
        .collect::<BTreeSet<_>>()
    {
        let node = owner(column);
        let variable = root(&columns, column);
        let local = column - nodes[node].offset;
        if let Some(previous) = variables[node].get(&variable) {
            duplicates[node].push((*previous, local));
        } else {
            variables[node].insert(variable, local);
        }
    }
    for variable in equalities
        .iter()
        .map(|(column, _)| root(&columns, *column))
        .collect::<BTreeSet<_>>()
    {
        let mut approximate = false;
        let mut exact = false;
        for (node, variables) in nodes.iter().zip(&variables) {
            if let Some(column) = variables.get(&variable) {
                if matches!(
                    node.table.columns[*column].data_type,
                    DataType::Real
                ) {
                    approximate = true;
                } else {
                    exact = true;
                }
            }
        }
        if approximate && exact {
            return Ok(None);
        }
    }
    let mut candidates = Vec::new();
    for left in 0..nodes.len() {
        for right in left + 1..nodes.len() {
            let mut edge = Edge {
                left,
                right,
                keys: Vec::new(),
                approximate: Vec::new(),
                variables: Vec::new(),
            };
            for (&variable, &a) in &variables[left] {
                if let Some(&b) = variables[right].get(&variable) {
                    edge.keys.push((a, b));
                    edge.approximate.push(
                        matches!(
                            nodes[left].table.columns[a].data_type,
                            DataType::Real
                        ) || matches!(
                            nodes[right].table.columns[b].data_type,
                            DataType::Real
                        ),
                    );
                    edge.variables.push(variable);
                }
            }
            if !edge.keys.is_empty() {
                candidates.push(edge);
            }
        }
    }
    candidates.sort_by_key(|edge| core::cmp::Reverse(edge.keys.len()));
    let mut edges = Vec::new();
    let mut parents = (0..nodes.len()).collect::<Vec<_>>();
    for edge in candidates {
        let left = root(&parents, edge.left);
        let right = root(&parents, edge.right);
        if left == right {
            continue;
        }
        parents[left] = right;
        edges.push(edge);
    }
    for variable in equalities
        .iter()
        .map(|(column, _)| root(&columns, *column))
        .collect::<BTreeSet<_>>()
    {
        let participants = variables
            .iter()
            .filter(|variables| variables.contains_key(&variable))
            .count();
        if edges
            .iter()
            .filter(|edge| edge.variables.contains(&variable))
            .count()
            + 1
            != participants
        {
            return Ok(None);
        }
    }
    for (node_index, node) in nodes.iter_mut().enumerate() {
        let predicate = filters[node_index]
            .iter()
            .map(|expression| {
                scalar::compile(expression, &node.fields, executor)
            })
            .collect::<SqlResult<Vec<_>>>()?;
        let mut indexed: Option<CandidateRows> = None;
        for expression in &filters[node_index] {
            if let Some(candidate) = index_candidates(
                expression,
                &node.name,
                &node.fields,
                executor,
            )? && indexed.as_ref().is_none_or(|prior| {
                candidate.end - candidate.start < prior.end - prior.start
            }) {
                indexed = Some(candidate);
            }
        }
        let candidates: Box<dyn Iterator<Item = usize>> = match &indexed {
            Some(indexed) => Box::new(
                indexed.rows[indexed.start..indexed.end].iter().copied(),
            ),
            None => Box::new(0..node.table.rows.len()),
        };
        for position in candidates {
            let scope = RowScope {
                fields: &node.fields,
                row: &node.table.rows[position],
                group: None,
                grouped_by: &[],
            };
            let mut selected = true;
            for (a, b) in &duplicates[node_index] {
                if compare_values(&scope.row[*a], &scope.row[*b])?
                    != Some(Ordering::Equal)
                {
                    selected = false;
                    break;
                }
            }
            for expression in &predicate {
                if truth(&expression.value(executor, &scope)?)? != Some(true) {
                    selected = false;
                    break;
                }
            }
            if selected {
                node.selection.push(position);
            }
        }
    }
    let mut visited = vec![false; nodes.len()];
    let mut total = 1_u128;
    while let Some(root) = (0..nodes.len())
        .filter(|node| !visited[*node])
        .max_by_key(|node| nodes[*node].selection.len())
    {
        let (count, _) = message(root, None, &nodes, &edges, &mut visited)?;
        total = total.checked_mul(count).ok_or_else(overflow)?;
    }
    let count = i64::try_from(total).map_err(|_| overflow())?;
    let (fields, _) = projection(select, &fields)?;
    Ok(Some(Relation {
        fields,
        rows: vec![vec![Value::Int(count); select.projection.len()]],
    }))
}
