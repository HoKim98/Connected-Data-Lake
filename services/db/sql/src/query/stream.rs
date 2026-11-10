use wasm_direct_core::primitive::{Primitive, U64Primitive};

use crate::{
    subring::{Arena, Entry, SubRing},
    subring_device::PendingComparison,
};

use super::*;

pub(super) struct Source<'a> {
    pub key: String,
    pub fields: Vec<Field>,
    pub rows: &'a [Vec<Value>],
    pub positions: Vec<usize>,
    pub integer_columns: Vec<bool>,
}

impl Source<'_> {
    pub(super) fn integer(&self, column: usize) -> bool {
        self.integer_columns
            .get(column)
            .copied()
            .unwrap_or_else(|| {
                self.rows.iter().all(|row| {
                    matches!(row.get(column), Some(Value::Int(_) | Value::Null))
                })
            })
    }
}

pub(super) fn source<'a>(
    factor: &TableFactor,
    executor: &'a Executor<'_>,
) -> SqlResult<Option<Source<'a>>> {
    let TableFactor::Table { name, alias } = factor else {
        return Ok(None);
    };
    let parts = name_parts(name)?;
    if parts.len() == 1 && executor.ctes.contains_key(&parts[0]) {
        return Ok(None);
    }
    let key = relation_key(name)?;
    let Some(table) = executor.catalog.tables.get(&key) else {
        return Ok(None);
    };
    let qualifier = alias
        .as_ref()
        .map(|alias| encode_name(core::slice::from_ref(&alias.name)))
        .unwrap_or_else(|| key.clone());
    let mut relation = Relation {
        fields: table
            .columns
            .iter()
            .map(|column| Field {
                qualifier: Some(qualifier.clone()),
                name: column.name.clone(),
                hidden: false,
            })
            .collect(),
        rows: Vec::new(),
    };
    if let Some(alias) = alias {
        rename_columns(&mut relation, &alias.columns)?;
    }
    let integer_columns = executor
        .catalog
        .indexes
        .values()
        .find(|index| {
            index.table == key
                && index.integer_columns.len() == table.columns.len()
        })
        .map(|index| index.integer_columns.as_ref().clone())
        .unwrap_or_default();
    Ok(Some(Source {
        key,
        fields: relation.fields,
        rows: &table.rows,
        positions: (0..table.rows.len()).collect(),
        integer_columns,
    }))
}

pub(super) fn filter(
    source: &mut Source<'_>,
    expression: &Expr,
    executor: &Executor<'_>,
) -> SqlResult<()> {
    let program = scalar::compile(expression, &source.fields, executor)?;
    let mut count = 0;
    if let Some(device) = executor
        .rings
        .and_then(|rings| rings.comparison)
        .filter(|device| device.native_predicates())
        && program
            .native_boolean(&|column| source.integer(column))
            .is_some_and(|leaves| leaves > 0)
    {
        let mut start = 0;
        while start < source.positions.len() {
            let end = (start + device.capacity()).min(source.positions.len());
            let values = program.native_values(
                source.rows,
                &source.positions[start..end],
                device,
            );
            device.native_filter(end - start);
            for (index, value) in values.into_iter().enumerate() {
                if value? == Some(true) {
                    source.positions[count] = source.positions[start + index];
                    count += 1;
                }
            }
            start = end;
        }
        source.positions.truncate(count);
        return Ok(());
    }
    if source.positions.is_empty() {
        return Ok(());
    }
    let program = program.capture();
    for position in 0..source.positions.len() {
        let row = source.positions[position];
        let scope = RowScope {
            fields: &source.fields,
            row: &source.rows[row],
            group: None,
            grouped_by: &[],
        };
        if program.truth(executor, &scope)? == Some(true) {
            source.positions[count] = row;
            count += 1;
        }
    }
    source.positions.truncate(count);
    Ok(())
}

fn select_sources(
    left: &mut Source<'_>,
    right: &mut Source<'_>,
    predicates: &[&Expr],
    executor: &Executor<'_>,
) -> SqlResult<Vec<bool>> {
    let mut applied = vec![false; predicates.len()];
    let mut local = [Vec::new(), Vec::new()];
    for (side, source) in [&*left, &*right].into_iter().enumerate() {
        for (index, expression) in predicates.iter().enumerate() {
            if !applied[index] && plan::available(expression, &source.fields)? {
                local[side].push(*expression);
                applied[index] = true;
            }
        }
    }
    let fields = left
        .fields
        .iter()
        .chain(&right.fields)
        .cloned()
        .collect::<Vec<_>>();
    let mut keys = Vec::new();
    for expression in predicates {
        equality_keys(expression, &fields, left.fields.len(), &mut keys)?;
    }
    let deferred = [(0, &*left, &*right), (1, &*right, &*left)]
        .into_iter()
        .find_map(|(side, source, other)| {
            if source.rows.len() <= other.rows.len() || local[side].is_empty() {
                return None;
            }
            if !local[side].iter().all(|expression| {
                scalar::compile(expression, &source.fields, executor)
                    .ok()
                    .is_some_and(|program| {
                        program
                            .total_predicate(&|column| source.integer(column))
                    })
            }) {
                return None;
            }
            keys.iter().find_map(|&(left, right)| {
                let (column, other_column) = if side == 0 {
                    (left, right)
                } else {
                    (right, left)
                };
                (other.integer(other_column)
                    && RetainedIndex::new(source, column, executor).is_some())
                .then_some((side, column, other_column))
            })
        });
    match deferred {
        Some((0, column, other_column)) => {
            for expression in &local[1] {
                filter(right, expression, executor)?;
            }
            if !select_indexed(
                left,
                right,
                column,
                other_column,
                &local[0],
                true,
                executor,
            )? {
                for expression in &local[0] {
                    filter(left, expression, executor)?;
                }
            }
        }
        Some((_, column, other_column)) => {
            for expression in &local[0] {
                filter(left, expression, executor)?;
            }
            if !select_indexed(
                right,
                left,
                column,
                other_column,
                &local[1],
                false,
                executor,
            )? {
                for expression in &local[1] {
                    filter(right, expression, executor)?;
                }
            }
        }
        None => {
            for expression in &local[0] {
                filter(left, expression, executor)?;
            }
            for expression in &local[1] {
                filter(right, expression, executor)?;
            }
        }
    }
    Ok(applied)
}

fn select_indexed(
    source: &mut Source<'_>,
    outer: &Source<'_>,
    column: usize,
    outer_column: usize,
    predicates: &[&Expr],
    strict: bool,
    executor: &Executor<'_>,
) -> SqlResult<bool> {
    let Some(index) = RetainedIndex::new(source, column, executor) else {
        return Ok(false);
    };
    let mut positions = Vec::new();
    let mut found = Vec::new();
    for &row in &outer.positions {
        index.candidates(&outer.rows[row][outer_column], &mut found)?;
        positions.extend_from_slice(&found);
    }
    drop(index);
    positions.sort_unstable();
    positions.dedup();
    let admitted = |count: usize| {
        count > outer.positions.len()
            || (!strict && count == outer.positions.len())
    };
    if !admitted(positions.len()) {
        return Ok(false);
    }
    let removed = source.rows.len() - positions.len();
    source.positions = positions;
    for expression in predicates {
        filter(source, expression, executor)?;
    }
    if !admitted(source.positions.len()) {
        source.positions = (0..source.rows.len()).collect();
        return Ok(false);
    }
    if let Some(device) = executor.rings.and_then(|rings| rings.comparison) {
        device.index_pruned_source(removed);
    }
    Ok(true)
}

pub(super) struct RetainedIndex<'a> {
    entries: CandidateIndex<'a>,
    source: &'a [Vec<Value>],
    column: usize,
}

enum CandidateIndex<'a> {
    Retained {
        rows: &'a [usize],
        ranges: &'a [(i64, usize, usize)],
    },
    Selected {
        rows: Vec<usize>,
        ranges: Vec<(i64, usize, usize)>,
    },
}

impl<'a> RetainedIndex<'a> {
    pub(super) fn new(
        source: &Source<'a>,
        column: usize,
        executor: &'a Executor<'_>,
    ) -> Option<Self> {
        let table = executor.catalog.tables.get(&source.key)?;
        let name = &table.columns.get(column)?.name;
        let index = executor.catalog.indexes.values().find(|index| {
            index.table == source.key && index.columns.first() == Some(name)
        })?;
        if !source.integer(column) {
            return None;
        }
        let entries = if source.positions.len() == source.rows.len() {
            CandidateIndex::Retained {
                rows: &index.rows,
                ranges: &index.integer_ranges,
            }
        } else {
            let mut selected = Vec::with_capacity(source.positions.len());
            for &position in &source.positions {
                if let Value::Int(value) = source.rows[position][column] {
                    selected.push((value, position));
                }
            }
            selected.sort_unstable();
            let mut rows = Vec::with_capacity(selected.len());
            let mut ranges: Vec<(i64, usize, usize)> = Vec::new();
            for (value, row) in selected {
                let position = rows.len();
                rows.push(row);
                match ranges.last_mut() {
                    Some((key, _, end)) if *key == value => *end = position + 1,
                    _ => ranges.push((value, position, position + 1)),
                }
            }
            CandidateIndex::Selected { rows, ranges }
        };
        Some(Self {
            entries,
            source: source.rows,
            column,
        })
    }

    pub(super) fn candidates(
        &self,
        value: &Value,
        output: &mut Vec<usize>,
    ) -> SqlResult<()> {
        output.clear();
        let value = match value {
            Value::Int(value) => value,
            Value::Null => return Ok(()),
            _ => {
                return Err(err(
                    "42804",
                    "Retained integer join index requires an integer operand",
                ));
            }
        };
        let (rows, ranges) = match &self.entries {
            CandidateIndex::Selected { rows, ranges } => {
                if let Ok(position) =
                    ranges.binary_search_by_key(value, |range| range.0)
                {
                    let (_, start, end) = ranges[position];
                    output.extend_from_slice(&rows[start..end]);
                }
                return Ok(());
            }
            CandidateIndex::Retained { rows, ranges } => (*rows, *ranges),
        };
        let bound = |upper: bool| {
            let mut low = 0;
            let mut high = rows.len();
            while low < high {
                let middle = low + (high - low) / 2;
                let compared = match &self.source[rows[middle]][self.column] {
                    Value::Int(stored) => stored.cmp(value),
                    _ => Ordering::Greater,
                };
                if compared.is_lt() || (upper && compared.is_eq()) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            low
        };
        let (start, end) = if ranges.is_empty() {
            (bound(false), bound(true))
        } else {
            let Ok(position) =
                ranges.binary_search_by_key(value, |range| range.0)
            else {
                return Ok(());
            };
            let (_, start, end) = ranges[position];
            (start, end)
        };
        output.extend_from_slice(&rows[start..end]);
        output.sort_unstable();
        Ok(())
    }
}

pub(super) fn private_expression(expression: &Expr) -> bool {
    match expression {
        Expr::Identifier(_)
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Bool(_)
        | Expr::Null
        | Expr::Bytes(_)
        | Expr::Parameter(_)
        | Expr::Wildcard => true,
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::IsTruth { expr, .. }
        | Expr::Cast { expr, .. } => private_expression(expr),
        Expr::Binary { left, op, right } => {
            !matches!(op, BinaryOp::Eq | BinaryOp::NotEq)
                && private_expression(left)
                && private_expression(right)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            private_expression(expr)
                && private_expression(low)
                && private_expression(high)
        }
        Expr::Function {
            name,
            args,
            distinct: false,
            filter: None,
        } if matches!(
            name.to_ascii_uppercase().as_str(),
            "COUNT" | "SUM" | "AVG" | "MIN" | "MAX"
        ) =>
        {
            args.iter().all(private_expression)
        }
        _ => false,
    }
}

pub(super) struct Input<'a> {
    pub fields: Vec<Field>,
    pub selection_applied: bool,
    left: Source<'a>,
    right: Source<'a>,
    condition: Option<Expr>,
    flipped: bool,
    private_consumer: bool,
}

impl<'a> Input<'a> {
    pub(super) fn prepare(
        select: &Select,
        executor: &'a Executor<'_>,
    ) -> SqlResult<Option<Self>> {
        let (left, right, condition, reorder) = if select.from.len() == 2
            && select.from.iter().all(|table| table.joins.is_empty())
        {
            (
                &select.from[0].relation,
                &select.from[1].relation,
                None,
                true,
            )
        } else if select.from.len() == 1 && select.from[0].joins.len() == 1 {
            let join = &select.from[0].joins[0];
            if !matches!(join.kind, JoinKind::Inner | JoinKind::Cross) {
                return Ok(None);
            }
            let condition = match &join.constraint {
                JoinConstraint::None => None,
                JoinConstraint::On(expression) => Some(expression.clone()),
                _ => return Ok(None),
            };
            (&select.from[0].relation, &join.relation, condition, false)
        } else {
            return Ok(None);
        };
        let Some(mut left) = source(left, executor)? else {
            return Ok(None);
        };
        let Some(mut right) = source(right, executor)? else {
            return Ok(None);
        };
        let fields = left
            .fields
            .iter()
            .chain(&right.fields)
            .cloned()
            .collect::<Vec<_>>();
        if let Some(expression) = &select.selection {
            bind(expression, executor, &fields, false, false)?;
        }
        if let Some(expression) = &condition {
            bind(expression, executor, &fields, false, false)?;
        }
        let mut condition = condition;
        if reorder {
            let mut predicates = Vec::new();
            if let Some(expression) = &select.selection {
                plan::terms(expression, &mut predicates);
            }
            let applied =
                select_sources(&mut left, &mut right, &predicates, executor)?;
            for (expression, applied) in predicates.into_iter().zip(applied) {
                if !applied {
                    condition = Some(match condition {
                        Some(left) => Expr::Binary {
                            left: Box::new(left),
                            op: BinaryOp::And,
                            right: Box::new(expression.clone()),
                        },
                        None => expression.clone(),
                    });
                }
            }
        }
        let flipped = reorder && right.positions.len() < left.positions.len();
        if flipped {
            core::mem::swap(&mut left, &mut right);
        }
        let private_consumer = select
            .projection
            .iter()
            .all(|item| private_expression(&item.expr))
            && (reorder
                || select.selection.as_ref().is_none_or(private_expression));
        Ok(Some(Self {
            fields,
            selection_applied: reorder,
            left,
            right,
            condition,
            flipped,
            private_consumer,
        }))
    }

    pub(super) fn for_each(
        &self,
        executor: &Executor<'_>,
        mut consume: impl FnMut(&[Value], &[Value]) -> SqlResult<()>,
    ) -> SqlResult<()> {
        let fields = self
            .left
            .fields
            .iter()
            .chain(&self.right.fields)
            .cloned()
            .collect::<Vec<_>>();
        let mut keys = Vec::new();
        if let Some(expression) = &self.condition {
            equality_keys(
                expression,
                &fields,
                self.left.fields.len(),
                &mut keys,
            )?;
        }
        let condition = self
            .condition
            .as_ref()
            .map(|expression| scalar::compile(expression, &fields, executor))
            .transpose()?;
        let approximate = keys
            .iter()
            .map(|(a, b)| {
                !(self.left.integer(*a) && self.right.integer(*b))
                    && (self.left.positions.iter().any(|position| {
                        matches!(self.left.rows[*position][*a], Value::Real(_))
                    }) || self.right.positions.iter().any(|position| {
                        matches!(self.right.rows[*position][*b], Value::Real(_))
                    }))
            })
            .collect::<Vec<_>>();
        let device = executor.rings.and_then(|rings| rings.comparison);
        let native_device = device.filter(|device| device.native_predicates());
        let (condition, indexed_nodes) =
            if device.is_none_or(|device| device.index_specialization()) {
                let mut equal = Vec::new();
                for (index, &(left, right)) in keys.iter().enumerate() {
                    if !approximate[index]
                        && self.left.integer(left)
                        && self.right.integer(right)
                    {
                        equal.push((left, self.left.fields.len() + right));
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
            [(left, right)] if !approximate[0] => {
                RetainedIndex::new(&self.right, *right, executor)
                    .filter(|_| self.left.integer(*left))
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
            for &position in &self.right.positions {
                if let Some(key) = join_key(
                    &self.right.rows[position],
                    &keys,
                    false,
                    &approximate,
                )? {
                    indexed.entry(key).or_default().push(position);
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
        let fused = self.private_consumer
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
            let consumer = ring
                .endpoint()
                .map_err(|error| err("XX000", error.to_string()))?;
            if let Some(device) = device {
                device.operator_storage(false, ring.reserved_bytes());
            }
            Some((ring, consumer))
        };
        let mut request = 0u64;
        let mut buffered = 0;
        let mut deferred = None;
        let mut emit = |left: usize, right: usize| -> SqlResult<()> {
            if fused {
                // Keep the original queue-drain positions for error selection.
                if buffered == capacity {
                    if let Some(error) = deferred.take() {
                        return Err(error);
                    }
                    buffered = 0;
                }
                if deferred.is_none() {
                    let a = &self.left.rows[left];
                    let b = &self.right.rows[right];
                    if let Some(device) = device {
                        device.fused_consumer();
                    }
                    deferred = if self.flipped {
                        consume(b, a).err()
                    } else {
                        consume(a, b).err()
                    };
                }
                buffered += 1;
                request = request.checked_add(1).ok_or_else(overflow)?;
                return Ok(());
            }
            let (ring, consumer) =
                queued.as_ref().expect("queued SQL consumer");
            let entry = Entry {
                request,
                device: 0,
                command: 1,
                arguments: [left.to_u64(), right.to_u64(), 0, 0],
            };
            if let Err(entry) = ring.submit(entry) {
                self.drain(consumer, ring, &mut consume)?;
                ring.submit(entry).map_err(|_| {
                    err(
                        "XX000",
                        "SQL sub-ring requires an available submission slot",
                    )
                })?;
            }
            request = request.checked_add(1).ok_or_else(overflow)?;
            Ok(())
        };
        let mut pending = Vec::new();
        let mut indexed_pairs = 0u64;
        let mut retained_candidates = Vec::new();
        let outcome = (|| -> SqlResult<()> {
            for &left in &self.left.positions {
                let key = if keys.is_empty() || retained.is_some() {
                    None
                } else {
                    join_key(&self.left.rows[left], &keys, true, &approximate)?
                };
                let candidates = if let Some(retained) = &retained {
                    retained.candidates(
                        &self.left.rows[left][keys[0].0],
                        &mut retained_candidates,
                    )?;
                    retained_candidates.as_slice()
                } else if keys.is_empty() {
                    self.right.positions.as_slice()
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
                        let scope = scalar::PairScope {
                            fields: &fields,
                            left: &self.left.rows[left],
                            right: &self.right.rows[right],
                        };
                        if let (Some(device), Some((a, b))) =
                            (native_device, condition.native_equality(&scope))
                        {
                            pending.push((left, right, device.submit(a, b)?));
                            if pending.len() == device.capacity().min(capacity)
                            {
                                Self::resolve(&mut pending, &mut emit)?;
                            }
                            continue;
                        }
                        Self::resolve(&mut pending, &mut emit)?;
                        if truth(&condition.value(executor, &scope)?)?
                            != Some(true)
                        {
                            continue;
                        }
                    }
                    emit(left, right)?;
                }
            }
            Self::resolve(&mut pending, &mut emit)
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
        if fused {
            return deferred.map_or(Ok(()), Err);
        }
        let (ring, consumer) = queued.as_ref().expect("queued SQL consumer");
        self.drain(consumer, ring, &mut consume)
    }

    pub(super) fn resolve(
        pending: &mut Vec<(usize, usize, PendingComparison<'_>)>,
        emit: &mut impl FnMut(usize, usize) -> SqlResult<()>,
    ) -> SqlResult<()> {
        let mut failure = None;
        for (left, right, request) in pending.drain(..) {
            // Release this consumer before downstream operators acquire cells.
            let result = request.finish().and_then(|result| result.value());
            match result {
                Ok(true) if failure.is_none() => {
                    if let Err(error) = emit(left, right) {
                        failure = Some(error);
                    }
                }
                Err(error) if failure.is_none() => {
                    failure = Some(error);
                }
                _ => {}
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn drain(
        &self,
        consumer: &SubRing,
        producer: &SubRing,
        consume: &mut impl FnMut(&[Value], &[Value]) -> SqlResult<()>,
    ) -> SqlResult<()> {
        while let Some(entry) = consumer.take_submission() {
            let left = &self.left.rows[entry.arguments[0].to_usize_or_max()];
            let right = &self.right.rows[entry.arguments[1].to_usize_or_max()];
            if self.flipped {
                consume(right, left)?;
            } else {
                consume(left, right)?;
            }
            consumer.complete(entry).map_err(|_| {
                err(
                    "XX000",
                    "SQL sub-ring requires an available completion slot",
                )
            })?;
            let completed = producer.take_completion().ok_or_else(|| {
                err("XX000", "SQL sub-ring requires a completion")
            })?;
            if completed.request != entry.request
                || completed.device != entry.device
            {
                return Err(err(
                    "XX000",
                    "SQL sub-ring completion requires its submitted request and device",
                ));
            }
        }
        Ok(())
    }
}
