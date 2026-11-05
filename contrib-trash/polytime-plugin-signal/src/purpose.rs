// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    SignalPlugin, engine,
    types::{Options, Rule},
};
use alloc::{collections::BTreeMap, vec::Vec};
use polyasm_format::ir::Program;

pub(super) struct Task {
    pub(super) rules: Vec<Rule>,
    pub(super) frame: Option<super::program::Frame>,
    pub(super) relation: Option<Vec<u8>>,
    pub(super) order: Vec<u16>,
}

pub(super) fn select<Ir: Program + ?Sized>(
    plugin: &SignalPlugin,
    ir: &Ir,
    options: Options,
) -> Option<BTreeMap<u32, Task>> {
    let mut selected = BTreeMap::new();
    let mut frames = BTreeMap::new();
    for declaration in &plugin.frame_records {
        let mut parts = declaration.split(':');
        let record = parts.next()?.parse::<u32>().ok()?;
        let inputs = parts.next()?.parse::<usize>().ok()?;
        let outputs = parts.next()?.parse::<usize>().ok()?;
        if parts.next().is_some() || record >= ir.records()
            || !(1..=1024).contains(&inputs) || outputs > 1024
            || plugin.memory_input || plugin.memory_records.contains(&record)
            || frames.insert(record, super::program::Frame { inputs, outputs, owned: true }).is_some()
        { return None; }
    }
    let frame_for = |record| frames.get(&record).copied().or_else(|| {
        (plugin.memory_input || plugin.memory_records.contains(&record))
            .then_some(super::program::Frame { inputs: 5, outputs: 0, owned: false })
    });
    let mut related = plugin.related.clone();
    for declaration in &plugin.relations {
        let (record, path) = declaration.split_once('=')?;
        let record = record.parse::<u32>().ok()?;
        let bytes = std::fs::read(path).ok()?;
        if related.insert(record, bytes).is_some() { return None; }
    }
    if related.keys().any(|record| *record >= ir.records()) { return None; }
    if plugin.purposes.is_empty() && related.is_empty() {
        let rules = plugin
            .rules
            .iter()
            .map(|rule| SignalPlugin::declaration(rule))
            .collect::<Option<Vec<_>>>()?;
        let records = if plugin.records.is_empty() {
            ir.entry().into_iter().collect::<Vec<_>>()
        } else {
            plugin.records.clone()
        };
        for record in records {
            let frame = frame_for(record);
            let (inputs, outputs) = frame.map_or((5, 1), |frame| (frame.inputs, frame.outputs.max(1)));
            if !engine::frame_parameters(&rules, options, inputs, outputs) { return None; }
            selected.insert(record, Task { rules: rules.clone(), frame, relation: None, order: Vec::new() });
        }
    } else {
        for declaration in &plugin.purposes {
            let (record, rule) = declaration.split_once('=')?;
            let record = record.parse::<u32>().ok()?;
            let rule = SignalPlugin::declaration(rule)?;
            if record >= ir.records() {
                return None;
            }
            selected.entry(record).or_insert_with(|| Task {
                rules: Vec::new(), frame: frame_for(record), relation: None, order: Vec::new(),
            }).rules.push(rule);
        }
        for (record, relation) in related {
            if selected.insert(record, Task {
                rules: Vec::new(), frame: frame_for(record), relation: Some(relation), order: Vec::new(),
            }).is_some() { return None; }
        }
        if usize::try_from(ir.records()).ok()? != selected.len() {
            return None;
        }
        if plugin
            .memory_records
            .iter()
            .any(|record| !selected.contains_key(record))
        {
            return None;
        }
        for record in 0..ir.records() {
            let body = ir.record(record)?;
            let task = selected.get(&record)?;
            let (inputs, outputs) = task.frame.map_or((5, 1), |frame| (frame.inputs, frame.outputs.max(1)));
            if body.ordinal != record
                || body.steps == 0
                || task.relation.is_none() && (!engine::frame_parameters(&task.rules, options, inputs, outputs)
                || (inputs..inputs + outputs).any(|output| {
                    task.rules.iter().fold(0_u64, |mask, rule| mask | result_bits(rule, output)) != u64::MAX
                }))
            {
                return None;
            }
        }
    }
    if frames.keys().any(|record| !selected.contains_key(record)) { return None; }
    let mut ordered = alloc::collections::BTreeSet::new();
    for hint in &plugin.input_order {
        let mut fields = hint.split(':');
        let record = fields.next()?.parse::<u32>().ok()?;
        let argument = fields.next()?.parse::<usize>().ok()?;
        let offset = fields.next()?.parse::<u16>().ok()?;
        if fields.next().is_some() || !ordered.insert((record, argument)) { return None; }
        let task = selected.get_mut(&record)?;
        let inputs = task.frame.map_or(5, |frame| frame.inputs);
        if argument >= inputs { return None; }
        if task.order.is_empty() { task.order.resize(inputs, 0); }
        task.order[argument] = offset;
    }
    (!selected.is_empty()).then_some(selected)
}

fn result_bits(rule: &Rule, result: usize) -> u64 {
    let Some(projections) =
        rule.projections.get(..rule.projection_count as usize)
    else {
        return 0;
    };
    let mut output = [0_u64; 64];
    for projection in projections {
        if projection.value as usize == result && projection.shift < 64 {
            output[projection.shift as usize] ^=
                projection.mask & (u64::MAX >> projection.shift);
        }
    }
    output.into_iter().enumerate().fold(0, |bits, (shift, mask)| bits | (mask << shift))
}
