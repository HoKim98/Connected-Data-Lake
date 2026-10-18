use super::*;
use crate::subring::{Arena, Entry, SubRing};
use crate::subring_device::PendingComparison;

struct Source<'a> {
    fields: Vec<Field>,
    rows: &'a [Vec<Value>],
    positions: Vec<usize>,
}

fn source<'a>(factor: &TableFactor, executor: &'a Executor<'_>) -> SqlResult<Option<Source<'a>>> {
    let TableFactor::Table { name, alias } = factor else { return Ok(None); };
    let parts = name_parts(name)?;
    if parts.len() == 1 && executor.ctes.contains_key(&parts[0]) { return Ok(None); }
    let key = relation_key(name)?;
    let Some(table) = executor.catalog.tables.get(&key) else { return Ok(None); };
    let qualifier = alias.as_ref().map(|alias| encode_name(&[alias.name.clone()])).unwrap_or(key);
    let mut relation = Relation { fields: table.columns.iter().map(|column| Field {
        qualifier: Some(qualifier.clone()), name: column.name.clone(), hidden: false,
    }).collect(), rows: Vec::new() };
    if let Some(alias) = alias { rename_columns(&mut relation, &alias.columns)?; }
    Ok(Some(Source { fields: relation.fields, rows: &table.rows, positions: (0..table.rows.len()).collect() }))
}

fn filter(source: &mut Source<'_>, expression: &Expr, executor: &Executor<'_>) -> SqlResult<()> {
    let program = scalar::compile(expression, &source.fields, executor)?;
    let mut count = 0;
    for position in 0..source.positions.len() {
        let row = source.positions[position];
        let scope = RowScope { fields: &source.fields, row: &source.rows[row], group: None, grouped_by: &[] };
        if truth(&program.value(executor, &scope)?)? == Some(true) {
            source.positions[count] = row;
            count += 1;
        }
    }
    source.positions.truncate(count);
    Ok(())
}

pub(super) struct Input<'a> {
    pub fields: Vec<Field>,
    left: Source<'a>,
    right: Source<'a>,
    condition: Option<Expr>,
    flipped: bool,
}

impl<'a> Input<'a> {
    pub(super) fn prepare(select: &Select, executor: &'a Executor<'_>) -> SqlResult<Option<Self>> {
        let (left, right, condition, reorder) = if select.from.len() == 2
            && select.from.iter().all(|table| table.joins.is_empty()) {
            (&select.from[0].relation, &select.from[1].relation, None, true)
        } else if select.from.len() == 1 && select.from[0].joins.len() == 1 {
            let join = &select.from[0].joins[0];
            if !matches!(join.kind, JoinKind::Inner | JoinKind::Cross) { return Ok(None); }
            let condition = match &join.constraint {
                JoinConstraint::None => None, JoinConstraint::On(expression) => Some(expression.clone()),
                _ => return Ok(None),
            };
            (&select.from[0].relation, &join.relation, condition, false)
        } else { return Ok(None); };
        let Some(mut left) = source(left, executor)? else { return Ok(None); };
        let Some(mut right) = source(right, executor)? else { return Ok(None); };
        let fields = left.fields.iter().chain(&right.fields).cloned().collect::<Vec<_>>();
        if let Some(expression) = &select.selection { bind(expression, executor, &fields, false, false)?; }
        if let Some(expression) = &condition { bind(expression, executor, &fields, false, false)?; }
        let mut condition = condition;
        if reorder {
            let mut predicates = Vec::new();
            if let Some(expression) = &select.selection { plan::terms(expression, &mut predicates); }
            let mut applied = vec![false; predicates.len()];
            for source in [&mut left, &mut right] {
                for (index, expression) in predicates.iter().enumerate() {
                    if !applied[index] && plan::available(expression, &source.fields)? {
                        filter(source, expression, executor)?;
                        applied[index] = true;
                    }
                }
            }
            for (expression, applied) in predicates.into_iter().zip(applied) {
                if !applied {
                    condition = Some(match condition {
                        Some(left) => Expr::Binary { left: Box::new(left), op: BinaryOp::And, right: Box::new(expression.clone()) },
                        None => expression.clone(),
                    });
                }
            }
        }
        let flipped = reorder && right.positions.len() < left.positions.len();
        if flipped { core::mem::swap(&mut left, &mut right); }
        Ok(Some(Self { fields, left, right, condition, flipped }))
    }

    pub(super) fn for_each(&self, executor: &Executor<'_>, mut consume: impl FnMut(&[Value], &[Value]) -> SqlResult<()>) -> SqlResult<()> {
        let fields = self.left.fields.iter().chain(&self.right.fields).cloned().collect::<Vec<_>>();
        let mut keys = Vec::new();
        if let Some(expression) = &self.condition { equality_keys(expression, &fields, self.left.fields.len(), &mut keys)?; }
        let condition = self.condition.as_ref().map(|expression| scalar::compile(expression, &fields, executor)).transpose()?;
        let approximate = keys.iter().map(|(a, b)| {
            self.left.positions.iter().any(|position| matches!(self.left.rows[*position][*a], Value::Real(_)))
                || self.right.positions.iter().any(|position| matches!(self.right.rows[*position][*b], Value::Real(_)))
        }).collect::<Vec<_>>();
        let mut indexed: BTreeMap<Vec<CellKey>, Vec<usize>> = BTreeMap::new();
        if !keys.is_empty() {
            for &position in &self.right.positions {
                if let Some(key) = join_key(&self.right.rows[position], &keys, false, &approximate)? {
                    indexed.entry(key).or_default().push(position);
                }
            }
        }
        let local;
        let (arena, capacity, id) = if let Some(rings) = executor.rings {
            (rings.arena, rings.capacity, rings.ring)
        } else {
            local = Arena::new(0, 256, 1).map_err(|error| err("53200", error.to_string()))?;
            (&local, 256, 0)
        };
        let ring = arena.reserve(id, capacity).map_err(|error| err("53200", error.to_string()))?;
        let consumer = ring.endpoint().map_err(|error| err("XX000", error.to_string()))?;
        let mut request = 0u64;
        let mut emit = |left: usize, right: usize| -> SqlResult<()> {
            let entry = Entry { request, device: 0, command: 1, arguments: [left as u64, right as u64, 0, 0] };
            if let Err(entry) = ring.submit(entry) {
                self.drain(&consumer, &ring, &mut consume)?;
                ring.submit(entry).map_err(|_| err("XX000", "SQL sub-ring requires an available submission slot"))?;
            }
            request = request.checked_add(1).ok_or_else(overflow)?;
            Ok(())
        };
        let device = executor.rings.and_then(|rings| rings.comparison);
        let mut pending = Vec::new();
        let outcome = (|| -> SqlResult<()> {
          for &left in &self.left.positions {
            let key = if keys.is_empty() { None } else { join_key(&self.left.rows[left], &keys, true, &approximate)? };
            let candidates = if keys.is_empty() { self.right.positions.as_slice() }
                else { key.as_ref().and_then(|key| indexed.get(key)).map(Vec::as_slice).unwrap_or(&[]) };
            for &right in candidates {
                if let Some(condition) = &condition {
                    let scope = scalar::PairScope { fields: &fields, left: &self.left.rows[left], right: &self.right.rows[right] };
                    if let (Some(device), Some((a, b))) = (device, condition.native_equality(&scope)) {
                        pending.push((left, right, device.submit(a, b)?));
                        if pending.len() == device.capacity().min(capacity) { Self::resolve(&mut pending, &mut emit)?; }
                        continue;
                    }
                    Self::resolve(&mut pending, &mut emit)?;
                    if truth(&condition.value(executor, &scope)?)? != Some(true) { continue; }
                }
                emit(left, right)?;
            }
          }
          Self::resolve(&mut pending, &mut emit)
        })();
        if outcome.is_err() {
            for (_, _, request) in pending.drain(..) { let _ = request.finish(); }
        }
        drop(emit);
        outcome?;
        self.drain(&consumer, &ring, &mut consume)
    }

    fn resolve(pending: &mut Vec<(usize, usize, PendingComparison<'_>)>, emit: &mut impl FnMut(usize, usize) -> SqlResult<()>) -> SqlResult<()> {
        let mut failure = None;
        for (left, right, request) in pending.drain(..) {
            // Release this consumer before downstream operators acquire cells.
            let result = request.finish().and_then(|result| result.value());
            match result {
                Ok(true) if failure.is_none() => {
                    if let Err(error) = emit(left, right) { failure = Some(error); }
                }
                Err(error) if failure.is_none() => { failure = Some(error); }
                _ => {}
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn drain(&self, consumer: &SubRing, producer: &SubRing, consume: &mut impl FnMut(&[Value], &[Value]) -> SqlResult<()>) -> SqlResult<()> {
        while let Some(entry) = consumer.take_submission() {
            let left = &self.left.rows[entry.arguments[0] as usize];
            let right = &self.right.rows[entry.arguments[1] as usize];
            if self.flipped { consume(right, left)?; } else { consume(left, right)?; }
            consumer.complete(entry).map_err(|_| err("XX000", "SQL sub-ring requires an available completion slot"))?;
            let completed = producer.take_completion().ok_or_else(|| err("XX000", "SQL sub-ring requires a completion"))?;
            if completed.request != entry.request || completed.device != entry.device {
                return Err(err("XX000", "SQL sub-ring completion requires its submitted request and device"));
            }
        }
        Ok(())
    }
}
