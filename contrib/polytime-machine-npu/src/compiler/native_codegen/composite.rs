//! Composite leaves selected from their structure.
//!
//! A composite leaf is a record whose device body moves rows, transposes a
//! matrix, or chains other selected kernels. Each rule reads what the record
//! does: the byte runs it copies or fills and the addresses those runs name
//! as polynomials of its parameters and loop values, the elements it stores,
//! and the kernels its kept calls reach with the arguments they pass.
//! Selection reads structure alone, so model functions keep plain Rust names
//! and linkage.

use std::{collections::BTreeMap, sync::Mutex};

use polyasm_format::{
    access::Direction,
    executable::{Opcode, ScalarType},
    ir::{Program as _, Site},
};
use polytime::RuntimeImage;

use super::{
    kernel::{Kernel, kernels},
    structure::{
        Bank, CallFact, Graph, Id, Mem, Node, Op, RunFact, Summary,
        summarize_runs,
    },
};
use crate::compiler::{
    device_reduce::ReduceOperation,
    device_vector::{BinaryFormat, BinaryOperation, UnaryOperation},
    native_matrix::MatrixOutput,
};
use crate::consts::compiler::native_codegen::composite::MAX_TERMS;

/// The device body family one record's structure selects. Each family
/// fixes the parameter order its body reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Composite {
    /// `(table, slots, rows, count, row_bytes)`: row `i` takes table row
    /// `slots[i]`, a negative slot a zero row.
    Gather,
    /// `(rows, slots, table, count, row_bytes)`: table row `slots[i]` takes
    /// row `i` in row order.
    Scatter,
    /// `(row, rows, row_bytes, count)`: `count` copies of one row.
    Fill,
    /// `(source, source_stride, rows, row_stride, row_bytes, count)`.
    Copy,
    /// `(source, target, rows, columns, source_stride, target_stride)` over
    /// BF16 elements.
    Transpose,
    /// `(input, coefficients, output, pairs, groups, rows)`: one pair
    /// transform per row with that row's coefficients.
    PairRows,
    /// `(input, gamma, output, rows, width, epsilon)`: per row, a reciprocal
    /// RMS, a BF16 scale by it and a BF16 product with gamma.
    NormRows,
    /// `(input, gamma, output, rows, width, epsilon, partials, mirrored)`:
    /// per row, a reciprocal RMS over `partials` column ranges and one BF16
    /// rounding of the FP32 products with it and with gamma.
    NormRanges,
    /// `(scores, mask, probabilities, rows, heads, kv_heads, positions,
    /// scale)`: masked exponentials over each row maximum, divided by their
    /// sum.
    Softmax,
    /// Score products, masked softmax and value products over gathered
    /// cache rows, in eighteen scalars.
    Attention,
    /// `(key, value, k_slots, v_slots, k_table, v_table, tokens, kv_width,
    /// block_size)`: two table scatters of BF16 rows.
    KeyValueScatter,
}

type Cached = (usize, usize, BTreeMap<u32, Option<Composite>>);

static SELECTED: Mutex<Option<Cached>> = Mutex::new(None);

/// The composite family of one record, read once per image and record.
pub fn composite(image: &RuntimeImage, record: u32) -> Option<Composite> {
    let program = image.program();
    let key = (
        std::ptr::from_ref(program) as usize,
        program
            .records()
            .map(|record| {
                program.function_by_record(record).map_or(0, |function| {
                    function.first as usize + function.count as usize
                })
            })
            .sum::<usize>(),
    );
    if let Ok(cache) = SELECTED.lock()
        && let Some((address, extent, selected)) = cache.as_ref()
        && (*address, *extent) == key
        && let Some(found) = selected.get(&record)
    {
        return *found;
    }
    let found = select(image, record);
    if let Ok(mut cache) = SELECTED.lock() {
        if cache
            .as_ref()
            .is_none_or(|(address, extent, _)| (*address, *extent) != key)
        {
            *cache = Some((key.0, key.1, BTreeMap::new()));
        }
        if let Some((_, _, selected)) = cache.as_mut() {
            selected.insert(record, found);
        }
    }
    found
}

fn select(image: &RuntimeImage, record: u32) -> Option<Composite> {
    let function = image.program().function_by_record(record)?;
    if !function.returns.is_empty() {
        return None;
    }
    let types = function
        .params
        .iter()
        .map(|parameter| parameter.ty)
        .collect::<Vec<_>>();
    let integers = types
        .iter()
        .take_while(|&&ty| ty == ScalarType::I64)
        .count();
    let floats = &types[integers..];
    match (integers, floats) {
        (4..=6 | 9, []) => {
            let mut summary = summarize_runs(image, record)?;
            row_moves(&mut summary)
                .or_else(|| transpose(&mut summary))
                .or_else(|| pair_rows(image, &mut summary))
                .or_else(|| key_value_scatter(image, &mut summary))
        }
        (5, [ScalarType::F32]) => {
            norm_rows(image, &mut summarize_runs(image, record)?)
        }
        (5, [ScalarType::F32, ScalarType::I64, ScalarType::I64]) => {
            norm_ranges(image, &mut summarize_runs(image, record)?)
        }
        (7, [ScalarType::F32]) => softmax(image, record),
        (15, []) => attention(image, record),
        _ => None,
    }
}

/// An integer value as a sum of monomials over atoms.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Poly(BTreeMap<Vec<Id>, i64>);

impl Poly {
    fn constant(value: i64) -> Self {
        Self(if value == 0 {
            BTreeMap::new()
        } else {
            BTreeMap::from([(Vec::new(), value)])
        })
    }

    fn atom(id: Id) -> Self {
        Self(BTreeMap::from([(vec![id], 1)]))
    }

    fn plus(mut self, other: &Self, sign: i64) -> Self {
        for (monomial, coefficient) in &other.0 {
            let entry = self.0.entry(monomial.clone()).or_insert(0);
            *entry = entry.wrapping_add(coefficient.wrapping_mul(sign));
        }
        self.0.retain(|_, coefficient| *coefficient != 0);
        self
    }

    fn minus(self, other: &Self) -> Self {
        self.plus(other, -1)
    }

    fn times(&self, other: &Self) -> Option<Self> {
        let mut product = Self::default();
        for (left, a) in &self.0 {
            for (right, b) in &other.0 {
                let mut monomial =
                    left.iter().chain(right).copied().collect::<Vec<_>>();
                monomial.sort();
                product = product.plus(
                    &Self(BTreeMap::from([(monomial, a.wrapping_mul(*b))])),
                    1,
                );
            }
        }
        (product.0.len() <= MAX_TERMS).then_some(product)
    }

    /// `q` with `self = factor · atoms · q`, when every monomial holds
    /// `atoms` and a multiple of `factor`.
    fn over(&self, (atoms, factor): (&[Id], i64)) -> Option<Self> {
        let mut quotient = Self::default();
        for (monomial, coefficient) in &self.0 {
            if factor == 0 || coefficient % factor != 0 {
                return None;
            }
            let mut rest = monomial.clone();
            for atom in atoms {
                let at = rest.iter().position(|held| held == atom)?;
                rest.remove(at);
            }
            quotient.0.insert(rest, coefficient / factor);
        }
        Some(quotient)
    }

    /// The one monomial of a product value: its atoms and its constant.
    fn monomial(&self) -> Option<(Vec<Id>, i64)> {
        let [(atoms, factor)] = self.0.iter().collect::<Vec<_>>()[..] else {
            return None;
        };
        Some((atoms.clone(), *factor))
    }

    /// The monomials holding `atom` and the others.
    fn split(&self, atom: Id) -> (Self, Self) {
        let (with, without): (BTreeMap<_, _>, BTreeMap<_, _>) = self
            .0
            .iter()
            .map(|(monomial, coefficient)| (monomial.clone(), *coefficient))
            .partition(|(monomial, _)| monomial.contains(&atom));
        (Self(with), Self(without))
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    /// Some monomial holds an atom outside `parameters`: a loop value or a
    /// loaded index.
    fn varies(&self, graph: &Graph) -> bool {
        self.0
            .keys()
            .flatten()
            .any(|&atom| !matches!(graph.node(atom), Node::Entry(..)))
    }
}

fn poly(graph: &Graph, id: Id, budget: &mut usize) -> Option<Poly> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    Some(match graph.node(id) {
        Node::Int(value) => Poly::constant(*value),
        Node::Binary(Op::Add, 64, a, b) => {
            poly(graph, *a, budget)?.plus(&poly(graph, *b, budget)?, 1)
        }
        Node::Binary(Op::Sub, 64, a, b) => {
            poly(graph, *a, budget)?.minus(&poly(graph, *b, budget)?)
        }
        Node::Binary(Op::Mul, 64, a, b) => {
            poly(graph, *a, budget)?.times(&poly(graph, *b, budget)?)?
        }
        _ => Poly::atom(id),
    })
}

fn polynomial(summary: &Summary, id: Id) -> Option<Poly> {
    poly(&summary.graph, id, &mut 4096)
}

fn parameter(summary: &mut Summary, register: u8) -> Id {
    summary.graph.intern(Node::Entry(Bank::Int, register))
}

fn parameters(summary: &mut Summary, count: u8) -> Vec<Id> {
    (0..count)
        .map(|register| parameter(summary, register))
        .collect()
}

/// `value - base` over `scale`, when `value` is `base` plus a multiple of
/// the product value `scale`.
fn offset(summary: &Summary, value: Id, base: Id, scale: Id) -> Option<Poly> {
    let (atoms, factor) = polynomial(summary, scale)?.monomial()?;
    polynomial(summary, value)?
        .minus(&Poly::atom(base))
        .over((&atoms, factor))
}

/// The value `factor · atom`.
fn scaled(summary: &mut Summary, atom: Id, factor: i64) -> Id {
    let factor = summary.graph.int(factor);
    summary.graph.binary(Op::Mul, 64, atom, factor)
}

/// Some loop exit reads `atom`: the atom bounds a loop.
fn bounds_loop(summary: &Summary, atom: Id) -> bool {
    summary
        .loops
        .iter()
        .flat_map(|facts| &facts.exits)
        .any(|&exit| {
            exit == atom || summary.graph.reads(exit, atom, &mut (1 << 16))
        })
}

/// The address a 32-bit integer load reads, through its extension.
fn word_load(graph: &Graph, id: Id) -> Option<Id> {
    let mut id = id;
    while let Node::Unary(Op::Zext | Op::Sext, 4, inner) = graph.node(id) {
        id = *inner;
    }
    match graph.node(id) {
        Node::Load(
            Mem {
                bytes: 4,
                float: false,
                ..
            },
            address,
        ) => Some(*address),
        _ => None,
    }
}

/// `value` over the product value `scale`.
fn multiple(summary: &Summary, value: Id, scale: Id) -> Option<Poly> {
    let (atoms, factor) = polynomial(summary, scale)?.monomial()?;
    polynomial(summary, value)?.over((&atoms, factor))
}

/// One table row move: `rows + i·row_bytes` and `table + slots[i]·row_bytes`.
#[derive(Copy, Clone, PartialEq, Eq)]
struct TableUse {
    rows: Id,
    slots: Id,
    table: Id,
    row_bytes: Id,
}

/// The table side of a copy address: `table + slot·row_bytes` with `slot`
/// the word at `slots + 4·index`. Answers `(slots, index)`.
fn slot_address(
    summary: &Summary,
    address: Id,
    table: Id,
    row_bytes: Id,
    slots: Id,
) -> Option<Poly> {
    let (atoms, 1) = offset(summary, address, table, row_bytes)?.monomial()?
    else {
        return None;
    };
    let [atom] = atoms[..] else { return None };
    let index = polynomial(summary, word_load(&summary.graph, atom)?)?
        .minus(&Poly::atom(slots))
        .over((&[], 4))?;
    index.varies(&summary.graph).then_some(index)
}

/// The table rows one copy moves out of (`gather`) or into a table.
fn table_copy(
    summary: &Summary,
    run: &RunFact,
    use_: TableUse,
    gather: bool,
) -> bool {
    let Some(source) = run.source else {
        return false;
    };
    let (dense, table) = if gather {
        (run.destination, source)
    } else {
        (source, run.destination)
    };
    let Some(index) =
        slot_address(summary, table, use_.table, use_.row_bytes, use_.slots)
    else {
        return false;
    };
    offset(summary, dense, use_.rows, use_.row_bytes) == Some(index)
        && multiple(summary, run.bytes, use_.row_bytes)
            .is_some_and(|rows| !rows.is_zero())
}

fn row_moves(summary: &mut Summary) -> Option<Composite> {
    if !summary.stores.is_empty()
        || !summary.calls.is_empty()
        || summary.runs.is_empty()
    {
        return None;
    }
    let runs = summary.runs.clone();
    let count = summary.integer_parameters;
    let p = parameters(summary, count);
    let looped = runs.iter().any(|run| run.nest.is_some());
    match p.len() {
        5 => {
            let (first, slots, second, count, row_bytes) =
                (p[0], p[1], p[2], p[3], p[4]);
            let gather = TableUse {
                rows: second,
                slots,
                table: first,
                row_bytes,
            };
            let scatter = TableUse {
                rows: first,
                slots,
                table: second,
                row_bytes,
            };
            let zero_row = |run: &RunFact| {
                run.byte
                    .is_some_and(|byte| summary.graph.constant(byte) == Some(0))
                    && polynomial(summary, run.bytes)
                        == Some(Poly::atom(row_bytes))
                    && offset(summary, run.destination, second, row_bytes)
                        .is_some_and(|index| index.varies(&summary.graph))
            };
            let copies = |kind: TableUse, gathering: bool| {
                runs.iter()
                    .any(|run| table_copy(summary, run, kind, gathering))
                    && runs.iter().all(|run| {
                        table_copy(summary, run, kind, gathering)
                            || (gathering && zero_row(run))
                    })
            };
            if !looped || !bounds_loop(summary, count) {
                return None;
            }
            if copies(gather, true) {
                return Some(Composite::Gather);
            }
            if copies(scatter, false) {
                return Some(Composite::Scatter);
            }
            None
        }
        4 => {
            let (row, rows, row_bytes, count) = (p[0], p[1], p[2], p[3]);
            let seed = |run: &RunFact| {
                run.source == Some(row)
                    && run.destination == rows
                    && polynomial(summary, run.bytes)
                        == Some(Poly::atom(row_bytes))
            };
            let doubling = |run: &RunFact| {
                run.source == Some(rows)
                    && run.nest.is_some()
                    && offset(summary, run.destination, rows, row_bytes)
                        .is_some_and(|filled| filled.varies(&summary.graph))
                    && multiple(summary, run.bytes, row_bytes).is_some()
            };
            (runs.iter().any(seed)
                && runs.iter().any(doubling)
                && runs.iter().all(|run| seed(run) || doubling(run))
                && bounds_loop(summary, count))
            .then_some(Composite::Fill)
        }
        6 => {
            let (source, source_stride, rows, row_stride, row_bytes, count) =
                (p[0], p[1], p[2], p[3], p[4], p[5]);
            let strided = |run: &RunFact| {
                let Some(from) = run.source else { return false };
                let read = offset(summary, from, source, source_stride);
                let written =
                    offset(summary, run.destination, rows, row_stride);
                read.is_some()
                    && read == written
                    && read
                        .as_ref()
                        .is_some_and(|index| index.varies(&summary.graph))
                    && polynomial(summary, run.bytes)
                        == Some(Poly::atom(row_bytes))
            };
            (looped && runs.iter().all(strided) && bounds_loop(summary, count))
                .then_some(Composite::Copy)
        }
        _ => None,
    }
}

/// `target[c·target_stride + r] = source[r·source_stride + c]` over BF16
/// elements, for rows `r` and columns `c`.
fn transpose(summary: &mut Summary) -> Option<Composite> {
    if summary.integer_parameters != 6
        || !summary.runs.is_empty()
        || !summary.calls.is_empty()
        || summary.stores.is_empty()
    {
        return None;
    }
    let p = parameters(summary, 6);
    let (source, target, rows, columns, source_stride, target_stride) =
        (p[0], p[1], p[2], p[3], p[4], p[5]);
    for store in summary.stores.clone() {
        let Node::Load(Mem::HALF, read) = *summary.graph.node(store.value)
        else {
            return None;
        };
        if store.mem != Mem::HALF || store.nest.is_none() {
            return None;
        }
        let (strided, row) = polynomial(summary, read)?
            .minus(&Poly::atom(source))
            .split(source_stride);
        let (row_index, column_index) =
            (strided.over((&[source_stride], 2))?, row.over((&[], 2))?);
        let (strided, column) = polynomial(summary, store.address)?
            .minus(&Poly::atom(target))
            .split(target_stride);
        if strided.over((&[target_stride], 2))? != column_index
            || column.over((&[], 2))? != row_index
            || !row_index.varies(&summary.graph)
            || !column_index.varies(&summary.graph)
            || row_index == column_index
        {
            return None;
        }
    }
    (bounds_loop(summary, rows) && bounds_loop(summary, columns))
        .then_some(Composite::Transpose)
}

fn kernel_of(image: &RuntimeImage, record: u32) -> Option<Kernel> {
    kernels(image)
        .into_iter()
        .find_map(|(found, kernel)| (found == record).then_some(kernel))
}

fn argument(call: &CallFact, register: u8) -> Option<Id> {
    call.integers.get(usize::from(register)).copied()
}

/// One pair transform per row: the kept calls are pair-transform kernels
/// over `input + r·4·pairs·groups`, `coefficients + r·8·pairs` and
/// `output + r·4·pairs·groups`.
fn pair_rows(image: &RuntimeImage, summary: &mut Summary) -> Option<Composite> {
    if summary.integer_parameters != 6
        || !summary.stores.is_empty()
        || !summary.runs.is_empty()
        || summary.call_facts.is_empty()
    {
        return None;
    }
    let p = parameters(summary, 6);
    let (input, coefficients, output, pairs, groups, rows) =
        (p[0], p[1], p[2], p[3], p[4], p[5]);
    for call in summary.call_facts.clone() {
        let Some(Kernel::Pairwise {
            input: i,
            coefficients: c,
            output: o,
            pairs: n,
            groups: g,
        }) = kernel_of(image, call.callee)
        else {
            return None;
        };
        if call.nest.is_none()
            || argument(&call, n)? != pairs
            || argument(&call, g)? != groups
        {
            return None;
        }
        let row = polynomial(summary, argument(&call, c)?)?
            .minus(&Poly::atom(coefficients))
            .over((&[pairs], 8))?;
        let row_input = polynomial(summary, argument(&call, i)?)?
            .minus(&Poly::atom(input))
            .over((&[pairs, groups], 4))?;
        let row_output = polynomial(summary, argument(&call, o)?)?
            .minus(&Poly::atom(output))
            .over((&[pairs, groups], 4))?;
        if row != row_input || row != row_output || !row.varies(&summary.graph)
        {
            return None;
        }
    }
    bounds_loop(summary, rows).then_some(Composite::PairRows)
}

/// Opcodes of a record and of every record it reaches through direct calls.
fn reached_opcodes(image: &RuntimeImage, record: u32) -> Vec<Opcode> {
    let program = image.program();
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = vec![record];
    let mut opcodes = Vec::new();
    while let Some(record) = pending.pop() {
        if !seen.insert(record) || seen.len() > 64 {
            continue;
        }
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        for index in 0..function.count {
            let Some(step) = program.at(function.first + index) else {
                continue;
            };
            opcodes.push(step.opcode);
            if let Some(callee) = program.callee(Site { record, index }) {
                pending.push(callee);
            }
        }
    }
    opcodes
}

/// Per row: a reciprocal RMS of the input row, a BF16 scale of that row by
/// it into the output row, and a BF16 product of the output row with gamma.
fn norm_rows(image: &RuntimeImage, summary: &mut Summary) -> Option<Composite> {
    if !summary.stores.is_empty() || !summary.runs.is_empty() {
        return None;
    }
    let p = parameters(summary, 5);
    let (input, gamma, output, rows, width) = (p[0], p[1], p[2], p[3], p[4]);
    let [inverse, scale, product] =
        summary.call_facts.clone().try_into().ok()?;
    let row_bytes = scaled(summary, width, 2);
    let row = offset(summary, argument(&inverse, 0)?, input, row_bytes)?;
    let callee = image.program().function_by_record(inverse.callee)?;
    let reached = reached_opcodes(image, inverse.callee);
    if callee
        .returns
        .iter()
        .map(|parameter| parameter.ty)
        .ne([ScalarType::F32])
        || argument(&inverse, 1)? != width
        || !row.varies(&summary.graph)
        || !reached.contains(&Opcode::Fsqrt32)
        || !reached.contains(&Opcode::Fdiv32)
    {
        return None;
    }
    let Some(Kernel::Scalar {
        operation: BinaryOperation::Mul,
        format: BinaryFormat::Bf16,
        input: scaled,
        output: into,
        length,
        scalar,
    }) = kernel_of(image, scale.callee)
    else {
        return None;
    };
    let result = summary.graph.intern(Node::Result(0, Bank::Float));
    if argument(&scale, scaled)? != argument(&inverse, 0)?
        || argument(&scale, length)? != width
        || scale.floats.get(usize::from(scalar)) != Some(&result)
        || offset(summary, argument(&scale, into)?, output, row_bytes)? != row
    {
        return None;
    }
    let Some(Kernel::Binary {
        operation: BinaryOperation::Mul,
        format: BinaryFormat::Bf16,
        lhs,
        rhs,
        output: written,
        length,
    }) = kernel_of(image, product.callee)
    else {
        return None;
    };
    let normalized = argument(&scale, into)?;
    let (lhs, rhs) = (argument(&product, lhs)?, argument(&product, rhs)?);
    let operands = (lhs == normalized && rhs == gamma)
        || (rhs == normalized && lhs == gamma);
    (operands
        && argument(&product, written)? == normalized
        && argument(&product, length)? == width
        && [&inverse, &scale, &product]
            .iter()
            .all(|call| call.nest.is_some())
        && bounds_loop(summary, rows))
    .then_some(Composite::NormRows)
}

/// Per row: a reciprocal RMS of the input row over the range arguments,
/// then one scaled product of that row with the inverse and gamma into the
/// output row.
fn norm_ranges(
    image: &RuntimeImage,
    summary: &mut Summary,
) -> Option<Composite> {
    if !summary.stores.is_empty() || !summary.runs.is_empty() {
        return None;
    }
    let p = parameters(summary, 7);
    let (input, gamma, output, rows, width, partials, mirrored) =
        (p[0], p[1], p[2], p[3], p[4], p[5], p[6]);
    let [inverse, scale] = summary.call_facts.clone().try_into().ok()?;
    let row_bytes = scaled(summary, width, 2);
    let row = offset(summary, argument(&inverse, 0)?, input, row_bytes)?;
    let callee = image.program().function_by_record(inverse.callee)?;
    let reached = reached_opcodes(image, inverse.callee);
    if callee
        .returns
        .iter()
        .map(|parameter| parameter.ty)
        .ne([ScalarType::F32])
        || argument(&inverse, 1)? != width
        || argument(&inverse, 2)? != partials
        || argument(&inverse, 3)? != mirrored
        || inverse.floats.len() != 1
        || !row.varies(&summary.graph)
        || !reached.contains(&Opcode::Fsqrt32)
        || !reached.contains(&Opcode::Fdiv32)
    {
        return None;
    }
    let Some(Kernel::ScaledProduct {
        input: scaled_input,
        gamma: scaled_gamma,
        output: into,
        length,
        scalar,
    }) = kernel_of(image, scale.callee)
    else {
        return None;
    };
    let result = summary.graph.intern(Node::Result(0, Bank::Float));
    (argument(&scale, scaled_input)? == argument(&inverse, 0)?
        && argument(&scale, scaled_gamma)? == gamma
        && argument(&scale, length)? == width
        && scale.floats.get(usize::from(scalar)) == Some(&result)
        && offset(summary, argument(&scale, into)?, output, row_bytes)? == row
        && [&inverse, &scale].iter().all(|call| call.nest.is_some())
        && bounds_loop(summary, rows))
    .then_some(Composite::NormRanges)
}

/// Two table scatters of BF16 rows of `kv_width` elements: keys by the key
/// slots into the key table and values by the value slots into the value
/// table.
fn key_value_scatter(
    image: &RuntimeImage,
    summary: &mut Summary,
) -> Option<Composite> {
    if summary.integer_parameters != 9 || !summary.stores.is_empty() {
        return None;
    }
    let p = parameters(summary, 9);
    let row_bytes = scaled(summary, p[7], 2);
    let expected = [
        TableUse {
            rows: p[0],
            slots: p[2],
            table: p[4],
            row_bytes,
        },
        TableUse {
            rows: p[1],
            slots: p[3],
            table: p[5],
            row_bytes,
        },
    ];
    let mut found = Vec::new();
    for call in summary.call_facts.clone() {
        if composite(image, call.callee) != Some(Composite::Scatter) {
            return None;
        }
        let [rows, slots, table, count, bytes] = call.integers[..] else {
            return None;
        };
        if count != p[6] {
            return None;
        }
        found.push(TableUse {
            rows,
            slots,
            table,
            row_bytes: bytes,
        });
    }
    for run in summary.runs.clone() {
        let use_ = expected
            .into_iter()
            .find(|&use_| table_copy(summary, &run, use_, false))?;
        if !found.contains(&use_) {
            found.push(use_);
        }
    }
    let same = |a: TableUse, b: TableUse| {
        a.rows == b.rows
            && a.slots == b.slots
            && a.table == b.table
            && polynomial(summary, a.row_bytes)
                == polynomial(summary, b.row_bytes)
    };
    (found.len() == 2
        && expected
            .iter()
            .all(|&want| found.iter().any(|&have| same(want, have))))
    .then_some(Composite::KeyValueScatter)
}

/// Whether one opcode moves `bytes` bytes in `direction`.
fn moves(opcode: Opcode, direction: Direction, bytes: u8, float: bool) -> bool {
    opcode.access().is_some_and(|access| {
        access.direction == direction
            && access.width.bytes() == bytes
            && matches!(access.value, polyasm_format::access::Value::Float)
                == float
    })
}

/// A masked row softmax: mask bytes read, row maxima compared, the
/// exponentials written back as FP32 scores, divided by their sum and
/// stored as BF16.
fn softmax(image: &RuntimeImage, record: u32) -> Option<Composite> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    let mut own = Vec::new();
    let mut exponential = false;
    for index in 0..function.count {
        let step = program.at(function.first + index)?;
        own.push(step.opcode);
        if let Some(callee) = program.callee(Site { record, index })
            && let Some(called) = program.function_by_record(callee)
        {
            exponential |= (0..called.count)
                .filter_map(|at| program.at(called.first + at))
                .any(|step| step.opcode == Opcode::Fexp32)
                && called
                    .params
                    .iter()
                    .map(|parameter| parameter.ty)
                    .eq([ScalarType::F32]);
        }
    }
    exponential |= own.contains(&Opcode::Fexp32);
    let any =
        |rule: &dyn Fn(Opcode) -> bool| own.iter().any(|&opcode| rule(opcode));
    (exponential
        && own.contains(&Opcode::Fdiv32)
        && any(&|opcode| {
            matches!(
                opcode,
                Opcode::Flt32 | Opcode::Flteq32 | Opcode::Fmaximum32
            )
        })
        && any(&|opcode| moves(opcode, Direction::Read, 1, false))
        && any(&|opcode| moves(opcode, Direction::Write, 2, false))
        && any(&|opcode| moves(opcode, Direction::Write, 4, true))
        && !any(&|opcode| {
            matches!(opcode, Opcode::MemoryCopy | Opcode::MemoryMove)
        }))
    .then_some(Composite::Softmax)
}

/// Score products into FP32, an exponential, a maximum and a sum over the
/// scores, and value products into BF16: the kernels the record calls.
fn attention(image: &RuntimeImage, record: u32) -> Option<Composite> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    let callees = (0..function.count)
        .filter_map(|index| program.callee(Site { record, index }))
        .collect::<std::collections::BTreeSet<_>>();
    let matrices = crate::compiler::native_matmul::find_leaves(image)
        .into_iter()
        .filter(|leaf| callees.contains(&leaf.record))
        .map(|leaf| leaf.output)
        .collect::<Vec<_>>();
    let selected = callees
        .iter()
        .filter_map(|&callee| kernel_of(image, callee))
        .collect::<Vec<_>>();
    let has = |rule: &dyn Fn(&Kernel) -> bool| selected.iter().any(rule);
    (matrices.contains(&MatrixOutput::F32)
        && matrices.contains(&MatrixOutput::Bf16)
        && has(&|kernel| {
            matches!(
                kernel,
                Kernel::Unary {
                    operation: UnaryOperation::Exp,
                    ..
                }
            )
        })
        && has(&|kernel| {
            matches!(
                kernel,
                Kernel::Reduce {
                    operation: ReduceOperation::Max,
                    ..
                }
            )
        })
        && has(&|kernel| {
            matches!(
                kernel,
                Kernel::Reduce {
                    operation: ReduceOperation::Sum,
                    ..
                }
            )
        }))
    .then_some(Composite::Attention)
}
