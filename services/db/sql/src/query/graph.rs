use wasm_direct_core::primitive::{Primitive, U64Primitive};

use crate::subring::{Arena, Entry, SubRing};

use super::*;

struct Prefix<'a> {
    fields: Vec<Field>,
    tables: Vec<&'a [Vec<Value>]>,
    domains: Vec<Vec<bool>>,
    columns: Vec<(usize, usize)>,
    order: Vec<usize>,
    rows: Vec<Vec<usize>>,
}

impl<'a> Prefix<'a> {
    fn new(source: stream::Source<'a>, order: Vec<usize>) -> Self {
        let columns =
            (0..source.fields.len()).map(|column| (0, column)).collect();
        Self {
            fields: source.fields,
            tables: vec![source.rows],
            domains: vec![source.integer_columns],
            columns,
            order,
            rows: source
                .positions
                .into_iter()
                .map(|position| vec![position])
                .collect(),
        }
    }

    fn cell(&self, row: usize, column: usize) -> &Value {
        let (table, column) = self.columns[column];
        &self.tables[table][self.rows[row][table]][column]
    }

    fn integer(&self, column: usize) -> bool {
        let (table, column) = self.columns[column];
        self.domains[table].get(column).copied().unwrap_or_else(|| {
            self.tables[table].iter().all(|row| {
                matches!(row.get(column), Some(Value::Int(_) | Value::Null))
            })
        })
    }

    fn extend(
        &mut self,
        source: stream::Source<'a>,
        order: Vec<usize>,
        condition: Option<&Expr>,
        executor: &Executor<'_>,
    ) -> SqlResult<()> {
        let mut rows = Vec::new();
        join(self, &source, condition, executor, true, |left, right| {
            let mut row = Vec::with_capacity(left.len() + 1);
            row.extend_from_slice(left);
            row.push(right);
            rows.push(row);
            Ok(())
        })?;
        let table = self.tables.len();
        self.columns
            .extend((0..source.fields.len()).map(|column| (table, column)));
        self.fields.extend(source.fields);
        self.tables.push(source.rows);
        self.domains.push(source.integer_columns);
        self.order.extend(order);
        self.rows = rows;
        Ok(())
    }
}

pub(super) struct Scope<'a> {
    fields: &'a [Field],
    tables: &'a [&'a [Vec<Value>]],
    columns: &'a [(usize, usize)],
    positions: &'a [usize],
    tail: usize,
}

impl scalar::Input for Scope<'_> {
    fn cell(&self, column: usize) -> Option<&Value> {
        let &(table, column) = self.columns.get(column)?;
        let row = self.positions.get(table).copied().unwrap_or(self.tail);
        self.tables.get(table)?.get(row)?.get(column)
    }

    fn original(
        &self,
        expression: &Expr,
        executor: &Executor<'_>,
    ) -> SqlResult<Value> {
        let row = (0..self.columns.len())
            .map(|column| self.cell(column).cloned().unwrap_or(Value::Null))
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

pub(super) struct Input<'a> {
    pub fields: Vec<Field>,
    pub selection_applied: bool,
    mode: Mode<'a>,
}

enum Mode<'a> {
    Chain(Chain<'a>),
    Prefix(Box<PrefixJoin<'a>>),
}

/// A prefix of joined tables and the right source it joins last.
struct PrefixJoin<'a> {
    prefix: Prefix<'a>,
    right: stream::Source<'a>,
    condition: Option<Expr>,
    columns: Vec<(usize, usize)>,
    private_consumer: bool,
}

struct ChainStep<'a> {
    source: usize,
    key: (usize, usize),
    index: stream::RetainedIndex<'a>,
    predicates: usize,
}

struct Chain<'a> {
    tables: Vec<&'a [Vec<Value>]>,
    columns: Vec<(usize, usize)>,
    first: usize,
    positions: Vec<usize>,
    steps: Vec<ChainStep<'a>>,
}

impl<'a> Chain<'a> {
    fn prepare(
        sources: &[(stream::Source<'a>, Vec<usize>)],
        predicates: &[&Expr],
        applied: &[bool],
        executor: &'a Executor<'_>,
    ) -> SqlResult<Option<Self>> {
        if executor
            .rings
            .and_then(|rings| rings.comparison)
            .is_some_and(|device| {
                !device.index_specialization() || !device.consumer_fusion()
            })
        {
            return Ok(None);
        }
        let first = sources
            .iter()
            .enumerate()
            .min_by_key(|(_, (source, _))| source.positions.len())
            .map(|(index, _)| index)
            .expect("graph source");
        let mut remaining = (0..sources.len()).collect::<Vec<_>>();
        remaining.swap_remove(first);
        let mut fields = sources[first].0.fields.clone();
        let mut columns = (0..fields.len())
            .map(|column| (first, column))
            .collect::<Vec<_>>();
        let mut applied = applied.to_vec();
        let mut steps = Vec::new();
        while !remaining.is_empty() {
            let mut selected = 0;
            let mut best = (true, usize::MAX);
            for (position, &source) in remaining.iter().enumerate() {
                let candidate = &sources[source].0;
                let joined = fields
                    .iter()
                    .chain(&candidate.fields)
                    .cloned()
                    .collect::<Vec<_>>();
                let mut connected = false;
                for (index, expression) in predicates.iter().enumerate() {
                    if !applied[index] && plan::available(expression, &joined)?
                    {
                        connected = true;
                        break;
                    }
                }
                let score = (!connected, candidate.positions.len());
                if score < best {
                    best = score;
                    selected = position;
                }
            }
            let source = remaining.swap_remove(selected);
            let right = &sources[source].0;
            let joined = fields
                .iter()
                .chain(&right.fields)
                .cloned()
                .collect::<Vec<_>>();
            let mut condition = None;
            for (index, expression) in predicates.iter().enumerate() {
                if !applied[index] && plan::available(expression, &joined)? {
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
            let Some(condition) = condition else {
                return Ok(None);
            };
            let mut keys = Vec::new();
            equality_keys(&condition, &joined, fields.len(), &mut keys)?;
            let [(left, right_column)] = keys.as_slice() else {
                return Ok(None);
            };
            let key = columns[*left];
            if !sources[key.0].0.integer(key.1) || !right.integer(*right_column)
            {
                return Ok(None);
            }
            let (condition, nodes) =
                scalar::compile(&condition, &joined, executor)?
                    .indexed(&[(*left, fields.len() + *right_column)]);
            if !matches!(
                condition,
                scalar::Program::Constant(Value::Bool(true))
            ) {
                return Ok(None);
            }
            let Some(index) =
                stream::RetainedIndex::new(right, *right_column, executor)
            else {
                return Ok(None);
            };
            steps.push(ChainStep {
                source,
                key,
                index,
                predicates: nodes,
            });
            columns
                .extend((0..right.fields.len()).map(|column| (source, column)));
            fields = joined;
        }
        if applied.iter().any(|applied| !applied) {
            return Ok(None);
        }
        let columns = sources
            .iter()
            .enumerate()
            .flat_map(|(source, (table, _))| {
                (0..table.fields.len()).map(move |column| (source, column))
            })
            .collect();
        Ok(Some(Self {
            tables: sources.iter().map(|(source, _)| source.rows).collect(),
            columns,
            first,
            positions: sources[first].0.positions.clone(),
            steps,
        }))
    }

    fn for_each(
        &self,
        fields: &[Field],
        executor: &Executor<'_>,
        mut consume: impl FnMut(&Scope<'_>) -> SqlResult<()>,
    ) -> SqlResult<()> {
        let mut path = vec![0; self.tables.len()];
        let mut buffers = (0..self.steps.len())
            .map(|_| Vec::new())
            .collect::<Vec<Vec<usize>>>();
        let mut cursors = vec![0; self.steps.len()];
        let mut counts = vec![0u64; self.steps.len()];
        let mut consumer_error = None;
        for &first in &self.positions {
            path[self.first] = first;
            let mut level = 0;
            let step = &self.steps[0];
            step.index.candidates(
                &self.tables[step.key.0][path[step.key.0]][step.key.1],
                &mut buffers[0],
            )?;
            cursors[0] = 0;
            loop {
                if cursors[level] == buffers[level].len() {
                    if level == 0 {
                        break;
                    }
                    level -= 1;
                    continue;
                }
                path[self.steps[level].source] = buffers[level][cursors[level]];
                cursors[level] += 1;
                counts[level] += 1;
                if level + 1 == self.steps.len() {
                    if consumer_error.is_none() {
                        consumer_error = consume(&Scope {
                            fields,
                            tables: &self.tables,
                            columns: &self.columns,
                            positions: &path,
                            tail: 0,
                        })
                        .err();
                    }
                } else {
                    level += 1;
                    let step = &self.steps[level];
                    step.index.candidates(
                        &self.tables[step.key.0][path[step.key.0]][step.key.1],
                        &mut buffers[level],
                    )?;
                    cursors[level] = 0;
                }
            }
        }
        if let Some(rings) = executor.rings
            && let Some(device) = rings.comparison
        {
            for (level, (&rows, step)) in
                counts.iter().zip(&self.steps).enumerate()
            {
                device.retained_join_index();
                device.identity_join(rows, level + 2);
                device.indexed_predicates(step.predicates, rows);
                device.operator_storage(true, rings.arena.reservation_bytes());
                device.fused_consumers(rows);
            }
            let workspace = (path.capacity()
                + buffers.iter().map(Vec::capacity).sum::<usize>())
                * core::mem::size_of::<usize>()
                + cursors.capacity() * core::mem::size_of::<usize>()
                + counts.capacity() * core::mem::size_of::<u64>()
                + buffers.capacity() * core::mem::size_of::<Vec<usize>>();
            device.identity_chain(
                self.steps.len(),
                counts.iter().sum(),
                workspace,
            );
        }
        consumer_error.map_or(Ok(()), Err)
    }
}

impl<'a> Input<'a> {
    pub(super) fn prepare(
        select: &Select,
        executor: &'a Executor<'_>,
    ) -> SqlResult<Option<Self>> {
        if select.from.len() < 3
            || select.from.iter().any(|table| !table.joins.is_empty())
        {
            return Ok(None);
        }
        let mut sources = Vec::new();
        let mut fields = Vec::new();
        for table in &select.from {
            let Some(source) = stream::source(&table.relation, executor)?
            else {
                return Ok(None);
            };
            let order = (fields.len()..fields.len() + source.fields.len())
                .collect::<Vec<_>>();
            fields.extend(source.fields.clone());
            sources.push((source, order));
        }
        let mut predicates = Vec::new();
        if let Some(selection) = &select.selection {
            bind(selection, executor, &fields, false, false)?;
            plan::terms(selection, &mut predicates);
        }
        let mut applied = vec![false; predicates.len()];
        for (source, _) in &mut sources {
            for (index, expression) in predicates.iter().enumerate() {
                if !applied[index]
                    && plan::available(expression, &source.fields)?
                {
                    stream::filter(source, expression, executor)?;
                    applied[index] = true;
                }
            }
        }
        if select
            .projection
            .iter()
            .all(|item| stream::private_expression(&item.expr))
            && let Some(chain) =
                Chain::prepare(&sources, &predicates, &applied, executor)?
        {
            return Ok(Some(Self {
                fields,
                selection_applied: true,
                mode: Mode::Chain(chain),
            }));
        }
        let first = sources
            .iter()
            .enumerate()
            .min_by_key(|(_, (source, _))| source.positions.len())
            .map(|(index, _)| index)
            .expect("graph source");
        let (first, order) = sources.swap_remove(first);
        let mut prefix = Prefix::new(first, order);
        loop {
            let mut selected = 0;
            let mut best = (true, usize::MAX);
            for (position, (candidate, _)) in sources.iter().enumerate() {
                let joined = prefix
                    .fields
                    .iter()
                    .chain(&candidate.fields)
                    .cloned()
                    .collect::<Vec<_>>();
                let mut connected = false;
                for (index, expression) in predicates.iter().enumerate() {
                    if !applied[index] && plan::available(expression, &joined)?
                    {
                        connected = true;
                        break;
                    }
                }
                let score = (!connected, candidate.positions.len());
                if score < best {
                    best = score;
                    selected = position;
                }
            }
            let (right, order) = sources.swap_remove(selected);
            let joined = prefix
                .fields
                .iter()
                .chain(&right.fields)
                .cloned()
                .collect::<Vec<_>>();
            let mut condition = None;
            for (index, expression) in predicates.iter().enumerate() {
                if !applied[index] && plan::available(expression, &joined)? {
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
            if sources.is_empty() {
                let mut columns = vec![(0, 0); fields.len()];
                for (&column, &position) in
                    prefix.columns.iter().zip(&prefix.order)
                {
                    columns[position] = column;
                }
                for (column, position) in order.into_iter().enumerate() {
                    columns[position] = (prefix.tables.len(), column);
                }
                let selection_applied = applied.iter().all(|applied| *applied);
                let private_consumer = select
                    .projection
                    .iter()
                    .all(|item| stream::private_expression(&item.expr))
                    && (selection_applied
                        || select
                            .selection
                            .as_ref()
                            .is_none_or(stream::private_expression));
                return Ok(Some(Self {
                    fields,
                    selection_applied,
                    mode: Mode::Prefix(Box::new(PrefixJoin {
                        prefix,
                        right,
                        condition,
                        columns,
                        private_consumer,
                    })),
                }));
            }
            prefix.extend(right, order, condition.as_ref(), executor)?;
        }
    }

    pub(super) fn for_each(
        &self,
        executor: &Executor<'_>,
        mut consume: impl FnMut(&Scope<'_>) -> SqlResult<()>,
    ) -> SqlResult<()> {
        let (prefix, right, condition, columns, private_consumer) =
            match &self.mode {
                Mode::Chain(chain) => {
                    return chain.for_each(&self.fields, executor, consume);
                }
                Mode::Prefix(held) => (
                    &held.prefix,
                    &held.right,
                    &held.condition,
                    &held.columns,
                    held.private_consumer,
                ),
            };
        let mut tables = prefix.tables.clone();
        tables.push(right.rows);
        let mut consumer_error = None;
        join(
            prefix,
            right,
            condition.as_ref(),
            executor,
            private_consumer,
            |positions, tail| {
                if consumer_error.is_none() {
                    consumer_error = consume(&Scope {
                        fields: &self.fields,
                        tables: &tables,
                        columns,
                        positions,
                        tail,
                    })
                    .err();
                }
                Ok(())
            },
        )?;
        consumer_error.map_or(Ok(()), Err)
    }
}

fn join(
    prefix: &Prefix<'_>,
    right: &stream::Source<'_>,
    expression: Option<&Expr>,
    executor: &Executor<'_>,
    private_consumer: bool,
    mut consume: impl FnMut(&[usize], usize) -> SqlResult<()>,
) -> SqlResult<()> {
    let fields = prefix
        .fields
        .iter()
        .chain(&right.fields)
        .cloned()
        .collect::<Vec<_>>();
    let mut tables = prefix.tables.clone();
    tables.push(right.rows);
    let mut columns = prefix.columns.clone();
    columns.extend(
        (0..right.fields.len()).map(|column| (prefix.tables.len(), column)),
    );
    let mut keys = Vec::new();
    if let Some(expression) = expression {
        equality_keys(expression, &fields, prefix.fields.len(), &mut keys)?;
    }
    let condition = expression
        .map(|expression| scalar::compile(expression, &fields, executor))
        .transpose()?;
    let approximate = keys
        .iter()
        .map(|&(a, b)| {
            !(prefix.integer(a) && right.integer(b))
                && ((0..prefix.rows.len())
                    .any(|row| matches!(prefix.cell(row, a), Value::Real(_)))
                    || right.positions.iter().any(|&row| {
                        matches!(right.rows[row][b], Value::Real(_))
                    }))
        })
        .collect::<Vec<_>>();
    let device = executor.rings.and_then(|rings| rings.comparison);
    let native_device = device.filter(|device| device.native_predicates());
    let (condition, indexed_nodes) = if device
        .is_none_or(|device| device.index_specialization())
    {
        let mut equal = Vec::new();
        for (index, &(a, b)) in keys.iter().enumerate() {
            if !approximate[index] && prefix.integer(a) && right.integer(b) {
                equal.push((a, prefix.fields.len() + b));
            }
        }
        match condition {
            Some(condition) if !equal.is_empty() => {
                let (condition, nodes) = condition.indexed(&equal);
                let condition = if nodes > 0
                    && matches!(
                        condition,
                        scalar::Program::Constant(Value::Bool(true))
                    ) {
                    None
                } else {
                    Some(condition)
                };
                (condition, nodes)
            }
            condition => (condition, 0),
        }
    } else {
        (condition, 0)
    };
    let retained = match keys.as_slice() {
        [(a, b)] if !approximate[0] => {
            stream::RetainedIndex::new(right, *b, executor)
                .filter(|_| prefix.integer(*a))
        }
        _ => None,
    };
    if retained.is_some()
        && let Some(device) = device
    {
        device.retained_join_index();
    }
    let mut indexed: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
    if !keys.is_empty() && retained.is_none() {
        for &row in &right.positions {
            if let Some(key) =
                join_key(&right.rows[row], &keys, false, &approximate)?
            {
                indexed.entry(key).or_default().push(row);
            }
        }
    }
    let local;
    let (arena, capacity, id) = if let Some(rings) = executor.rings {
        (rings.arena, rings.capacity, rings.ring)
    } else {
        local = Arena::new(0, 256, 1)
            .map_err(|error| err("53200", error.to_string()))?;
        (&local, 256, 0)
    };
    let fused = private_consumer
        && device.is_none_or(|device| device.consumer_fusion());
    let queued = if fused {
        if let Some(device) = device {
            device.operator_storage(true, arena.reservation_bytes());
        }
        None
    } else {
        let ring = arena
            .reserve(id, capacity)
            .map_err(|error| err("53200", error.to_string()))?;
        let endpoint = ring
            .endpoint()
            .map_err(|error| err("XX000", error.to_string()))?;
        if let Some(device) = device {
            device.operator_storage(false, ring.reserved_bytes());
        }
        Some((ring, endpoint))
    };
    let mut delivered = 0u64;
    let mut deliver = |left: usize, right: usize| {
        delivered += 1;
        consume(&prefix.rows[left], right)
    };
    let mut request = 0u64;
    let mut emit = |left: usize, right: usize| -> SqlResult<()> {
        if fused {
            if let Some(device) = device {
                device.fused_consumer();
            }
            return deliver(left, right);
        }
        let (ring, endpoint) = queued.as_ref().expect("graph consumer ring");
        let entry = Entry {
            request,
            device: 0,
            command: 1,
            arguments: [left.to_u64(), right.to_u64(), 0, 0],
        };
        if let Err(entry) = ring.submit(entry) {
            drain(endpoint, ring, &mut deliver)?;
            ring.submit(entry).map_err(|_| {
                err("XX000", "SQL graph requires an available submission slot")
            })?;
        }
        request = request.checked_add(1).ok_or_else(overflow)?;
        Ok(())
    };
    let mut pending = Vec::new();
    let mut indexed_pairs = 0u64;
    let mut retained_candidates = Vec::new();
    let outcome = (|| -> SqlResult<()> {
        for left in 0..prefix.rows.len() {
            let key = if keys.is_empty() || retained.is_some() {
                None
            } else {
                join_key_with(&keys, true, &approximate, |column| {
                    prefix.cell(left, column)
                })?
            };
            let candidates = if let Some(retained) = &retained {
                retained.candidates(
                    prefix.cell(left, keys[0].0),
                    &mut retained_candidates,
                )?;
                retained_candidates.as_slice()
            } else if keys.is_empty() {
                right.positions.as_slice()
            } else {
                key.as_ref()
                    .and_then(|key| indexed.get(key))
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            };
            if indexed_nodes > 0 {
                indexed_pairs =
                    indexed_pairs.saturating_add(candidates.len().to_u64());
            }
            for &right in candidates {
                if let Some(condition) = &condition {
                    let scope = Scope {
                        fields: &fields,
                        tables: &tables,
                        columns: &columns,
                        positions: &prefix.rows[left],
                        tail: right,
                    };
                    if let (Some(device), Some((a, b))) =
                        (native_device, condition.native_equality(&scope))
                    {
                        pending.push((left, right, device.submit(a, b)?));
                        if pending.len() == device.capacity().min(capacity) {
                            stream::Input::resolve(&mut pending, &mut emit)?;
                        }
                        continue;
                    }
                    stream::Input::resolve(&mut pending, &mut emit)?;
                    if truth(&condition.value(executor, &scope)?)? != Some(true)
                    {
                        continue;
                    }
                }
                emit(left, right)?;
            }
        }
        stream::Input::resolve(&mut pending, &mut emit)
    })();
    if let Some(device) = device {
        device.indexed_predicates(indexed_nodes, indexed_pairs);
    }
    if outcome.is_err() {
        for (_, _, request) in pending.drain(..) {
            if let Err(error) = request.finish() {
                ::wasm_direct_core::tracing::warn!(
                    "failed to finish a pending comparison: {error}"
                );
            }
        }
    }
    drop(emit);
    outcome?;
    if let Some((ring, endpoint)) = &queued {
        drain(endpoint, ring, &mut deliver)?;
    }
    drop(deliver);
    if let Some(device) = device {
        device.identity_join(delivered, tables.len());
    }
    Ok(())
}

fn drain(
    endpoint: &SubRing,
    producer: &SubRing,
    consume: &mut impl FnMut(usize, usize) -> SqlResult<()>,
) -> SqlResult<()> {
    while let Some(entry) = endpoint.take_submission() {
        consume(
            entry.arguments[0].to_usize_or_max(),
            entry.arguments[1].to_usize_or_max(),
        )?;
        endpoint.complete(entry).map_err(|_| {
            err("XX000", "SQL graph requires an available completion slot")
        })?;
        let completed = producer
            .take_completion()
            .ok_or_else(|| err("XX000", "SQL graph requires a completion"))?;
        if completed.request != entry.request
            || completed.device != entry.device
        {
            return Err(err(
                "XX000",
                "SQL graph completion requires its submitted request and device",
            ));
        }
    }
    Ok(())
}
