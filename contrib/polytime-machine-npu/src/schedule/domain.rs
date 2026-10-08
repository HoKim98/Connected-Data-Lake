//! Adversarial calls of one tensor operation, from its IR domain alone.
//!
//! The operation's addresses say what memory a call needs: every affine
//! access has an invariant base, and every base is a sum of one pointer term
//! (a symbol, or a pointer loaded from memory the call also holds) and index
//! terms (scaled symbols or loaded scalars). A call places one object per
//! pointer, large enough for every access through it over the whole domain,
//! writes each loaded pointer into the cell its load reads, and gives every
//! other symbol and loaded scalar an extent: run-time trip counts take the
//! class value the call names, loaded index scalars the value one. Object
//! bytes the operation reads take values by the element type its loads read
//! them as: BF16 and FP32 normal values near one with zeros and
//! exponent-zero values, and at the edge also infinities, NaNs and the
//! extreme finite values; integers small values; bytes zero or one.

use std::collections::{BTreeMap, BTreeSet};

use crate::lift::ir::{Bin, Element, Mem, Un};

use crate::consts::schedule::domain::{ALIGN, BLOCK_BASE, CELLS, MAX_BLOCK};
use crate::schedule::{
    eval::{Block, Evaluation, Symbol},
    normal::operands,
    read::{Ex, Read, X},
    tensor::{Affine, Op, affine},
};

/// The values a call's operands take.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Values {
    Normal,
    Edge,
}

/// One object a call places.
#[derive(Clone, Debug)]
pub struct Object {
    /// The pointer expression it answers.
    pub pointer: X,
    pub guest: u64,
    pub bytes: u64,
    /// How the operation reads it: element bytes and type of its loads.
    pub read_as: BTreeSet<(u8, ElementKind)>,
    pub written: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ElementKind {
    Bf16,
    F32,
    F64,
    Integer,
}

/// One call: memory, bound symbols and its objects.
#[derive(Clone, Debug)]
pub struct Call {
    pub block: Block,
    pub bound: BTreeMap<Symbol, u128>,
    pub objects: Vec<Object>,
    /// The run-time extent the call gave the operation's symbols.
    pub extent: u64,
}

/// `value` as additive terms with their factors.
fn terms(read: &Read, value: X, factor: i64, found: &mut Vec<(X, i64)>) {
    match read.node(value).clone() {
        Ex::Un(Un::Zext32, inner) => terms(read, inner, factor, found),
        Ex::Bin(Bin::Add64 | Bin::Add32, a, b) => {
            terms(read, a, factor, found);
            terms(read, b, factor, found);
        }
        Ex::Bin(Bin::Sub64 | Bin::Sub32, a, b) => {
            terms(read, a, factor, found);
            terms(read, b, -factor, found);
        }
        Ex::Bin(Bin::Mul64 | Bin::Mul32, a, b) => {
            match (read.node(a).clone(), read.node(b).clone()) {
                (_, Ex::Const(c)) => terms(read, a, factor * c as i64, found),
                (Ex::Const(c), _) => terms(read, b, factor * c as i64, found),
                _ => found.push((value, factor)),
            }
        }
        Ex::Bin(Bin::Shl64 | Bin::Shl32, a, b) => match read.node(b).clone() {
            Ex::Const(c) if c < 32 => terms(read, a, factor << c, found),
            _ => found.push((value, factor)),
        },
        // A pointer or a constant stand-in (the dangling pointer of an
        // empty allocation): the pointer arm.
        Ex::Select { taken, other, .. } => {
            match (read.node(taken).clone(), read.node(other).clone()) {
                (Ex::Const(_), _) => terms(read, other, factor, found),
                (_, Ex::Const(_)) => terms(read, taken, factor, found),
                _ => found.push((value, factor)),
            }
        }
        _ => found.push((value, factor)),
    }
}

/// Every access of `op`: the target, its loads, and loads inside
/// addresses, with whether it writes.
fn accesses(read: &Read, op: &Op) -> Vec<(Mem, X, bool)> {
    let mut found = vec![(op.target.mem, op.target.address, true)];
    let mut stack = vec![op.value, op.target.address, op.when];
    stack.extend(op.domain.iter().filter_map(|dim| dim.trip));
    let mut seen = BTreeSet::new();
    while let Some(at) = stack.pop() {
        if !seen.insert(at) {
            continue;
        }
        let node = read.node(at).clone();
        if let Ex::Load(mem, address) = node {
            found.push((mem, address, false));
        }
        if let Ex::Reduce { looped, .. } = node
            && let Some(trip) =
                read.looped(looped).and_then(|looped| looped.trip)
        {
            stack.push(trip);
        }
        stack.extend(operands(&node));
    }
    found
}

/// How a load's value is read: BF16 when a user shifts it into the high
/// half, else by its width and element.
fn kind_of(read: &Read, mem: Mem, address: X) -> ElementKind {
    let load = read
        .nodes
        .iter()
        .position(|node| *node == Ex::Load(mem, address))
        .map(|index| index as X);
    if mem.bytes == 2
        && let Some(load) = load
    {
        let widened = read.nodes.iter().any(|node| matches!(node, Ex::Un(Un::Zext16, inner) if *inner == load))
            && read.nodes.iter().any(|node| matches!(node, Ex::Bin(Bin::Shl32 | Bin::Shl64, _, shift) if matches!(read.node(*shift), Ex::Const(16))));
        if widened {
            return ElementKind::Bf16;
        }
    }
    match (mem.bytes, mem.element) {
        (4, Element::Float) => ElementKind::F32,
        (8, Element::Float) => ElementKind::F64,
        (4, _) if load.is_some_and(|load| float_use(read, load)) => {
            ElementKind::F32
        }
        (8, _) if load.is_some_and(|load| float_use(read, load)) => {
            ElementKind::F64
        }
        _ => ElementKind::Integer,
    }
}

/// Whether a float operation reads `value` (through zero extensions).
fn float_use(read: &Read, value: X) -> bool {
    read.nodes.iter().any(|node| match node {
        Ex::Bin(op, a, b) if format!("{op:?}").starts_with('F') => {
            let through = |x: X| x == value || matches!(read.node(x), Ex::Un(Un::Zext32, inner) if *inner == value);
            through(*a) || through(*b)
        }
        _ => false,
    })
}

/// xorshift64* stream.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bf16(&mut self, values: Values) -> u16 {
        let bits = self.next();
        let sign = ((bits & 1) as u16) << 15;
        let mantissa = ((bits >> 8) & 0x7f) as u16;
        match ((bits >> 20) % 64, values) {
            (0 | 1, _) => sign,
            (2 | 3, _) => sign | mantissa.max(1),
            (4, Values::Edge) => sign | 0x7f80,
            (5, Values::Edge) => 0x7fc0 | mantissa,
            (6, Values::Edge) => sign | 0x7f7f,
            (7, Values::Edge) => sign | 0x0080,
            _ => sign | (((119 + (bits >> 1) % 16) as u16) << 7) | mantissa,
        }
    }

    fn f32(&mut self, values: Values) -> u32 {
        let bits = self.next();
        let sign = ((bits & 1) as u32) << 31;
        let mantissa = ((bits >> 8) & 0x7f_ffff) as u32;
        match ((bits >> 40) % 64, values) {
            (0 | 1, _) => sign,
            (2 | 3, _) => sign | mantissa.max(1),
            (4, Values::Edge) => sign | 0x7f80_0000,
            (5, Values::Edge) => 0x7fc0_0000 | (mantissa & 0x3f_ffff),
            (6, Values::Edge) => sign | 0x7f7f_ffff,
            (7, Values::Edge) => sign | 0x0080_0000,
            _ => sign | (((119 + (bits >> 1) % 16) as u32) << 23) | mantissa,
        }
    }
}

/// Base terms a call pins to the buffers it places: every unscaled term of
/// an access base that is neither a symbol nor a loaded pointer (a choice
/// between allocation answers, a sum the record forms).
pub fn pins(read: &mut Read, op: &Op) -> BTreeSet<X> {
    let mut pinned = BTreeSet::new();
    for (_, address, _) in accesses(read, op) {
        let Some(affine) = affine(read, address) else {
            continue;
        };
        let Some(base) = affine.base else { continue };
        let mut found = Vec::new();
        terms(read, base, 1, &mut found);
        let pointers: Vec<X> = found
            .iter()
            .filter(|(term, factor)| {
                *factor == 1
                    && matches!(
                        read.node(*term),
                        Ex::Load(..)
                            | Ex::Entry(..)
                            | Ex::Opaque(_)
                            | Ex::Fresh(_)
                    )
            })
            .map(|(term, _)| *term)
            .collect();
        if pointers.is_empty() {
            let others: Vec<X> = found
                .iter()
                .filter(|(term, factor)| {
                    *factor == 1 && !matches!(read.node(*term), Ex::Const(_))
                })
                .map(|(term, _)| *term)
                .collect();
            if let [one] = others.as_slice() {
                pinned.insert(*one);
            }
        }
    }
    pinned
}

/// One adversarial call of `op` with run-time extents `extent`.
pub fn call(
    read: &mut Read,
    op: &Op,
    extent: u64,
    values: Values,
    seed: u64,
) -> Result<Call, String> {
    let pinned = pins(read, op);
    let accesses = accesses(read, op);
    // Pointer terms: the one unscaled term of each access base that is a
    // symbol or a load.
    let mut pointers: BTreeMap<
        X,
        (i64, i64, BTreeSet<(u8, ElementKind)>, bool),
    > = BTreeMap::new();
    let mut pointer_loads: BTreeSet<X> = BTreeSet::new();
    let mut affines: Vec<(Mem, X, bool, Affine)> = Vec::new();
    for &(mem, address, write) in &accesses {
        let affine =
            affine(read, address).ok_or("an access of no affine form")?;
        affines.push((mem, address, write, affine));
    }
    // Symbols every base term reads; trips and other leaves take extents.
    let mut bound: BTreeMap<Symbol, u128> = BTreeMap::new();
    let mut base_pointer: BTreeMap<X, X> = BTreeMap::new();
    for (_, _, _, affine) in &affines {
        let Some(base) = affine.base else { continue };
        let mut found = Vec::new();
        terms(read, base, 1, &mut found);
        let unscaled: Vec<X> = found
            .iter()
            .filter(|(term, factor)| {
                *factor == 1
                    && (pinned.contains(term)
                        || matches!(
                            read.node(*term),
                            Ex::Load(..)
                                | Ex::Entry(..)
                                | Ex::Opaque(_)
                                | Ex::Fresh(_)
                        ))
            })
            .map(|(term, _)| *term)
            .collect();
        let pointer = match unscaled.as_slice() {
            [one] => *one,
            _ => {
                return Err(format!(
                    "a base of {} pointer terms",
                    unscaled.len()
                ));
            }
        };
        base_pointer.insert(base, pointer);
        if let Ex::Load(..) = read.node(pointer) {
            pointer_loads.insert(pointer);
        }
        pointers.entry(pointer).or_insert((
            i64::MAX,
            i64::MIN,
            BTreeSet::new(),
            false,
        ));
    }
    // Extents: every symbol no pointer term is.
    let pointer_symbols: BTreeSet<Symbol> = pointers
        .keys()
        .filter_map(|&pointer| match read.node(pointer) {
            _ if pinned.contains(&pointer) => Some(Symbol::Value(pointer)),
            Ex::Entry(bank, register) => Some(Symbol::Entry(*bank, *register)),
            Ex::Opaque(at) | Ex::Fresh(at) => Some(Symbol::Answered(*at)),
            _ => None,
        })
        .collect();
    for symbol in crate::schedule::eval::op_symbols(read, op, &pinned)? {
        if !pointer_symbols.contains(&symbol) {
            bound.insert(symbol, u128::from(extent));
        }
    }
    // Objects in order: symbol pointers first (their cells hold the loaded
    // pointers), then loaded pointers by depth.
    let mut order: Vec<X> = pointers
        .keys()
        .copied()
        .filter(|pointer| !pointer_loads.contains(pointer))
        .collect();
    let mut rest: Vec<X> = pointer_loads.iter().copied().collect();
    let mut guard = 0;
    while !rest.is_empty() {
        guard += 1;
        if guard > 64 {
            return Err(String::from("pointer chains past 64 links"));
        }
        let ready: Vec<X> = rest
            .iter()
            .copied()
            .filter(|&pointer| {
                let Ex::Load(_, address) = read.node(pointer).clone() else {
                    return false;
                };
                let mut found = Vec::new();
                terms(read, address, 1, &mut found);
                found.iter().all(|(term, _)| {
                    !matches!(read.node(*term), Ex::Load(..))
                        || order.contains(term)
                        || !pointers.contains_key(term)
                })
            })
            .collect();
        if ready.is_empty() {
            return Err(String::from(
                "a pointer load reads a pointer no access names",
            ));
        }
        rest.retain(|pointer| !ready.contains(pointer));
        order.extend(ready);
    }
    // Every domain trip at the call's extents stays within an evaluation.
    {
        let mut evaluation = Evaluation::new(read, &bound, None);
        let mut points = 1_u64;
        for dim in &op.domain {
            let Some(trip) = dim.trip else {
                return Err(String::from("a loop of no trip"));
            };
            // Trips that read memory settle once the objects stand.
            if crate::schedule::normal::mentions(read, trip, &|node| {
                matches!(node, Ex::Load(..))
            }) {
                continue;
            }
            let value = evaluation
                .value(trip, &Block::default())
                .map_err(|error| format!("trip: {error}"))?
                as u64;
            points = points.saturating_mul(value);
        }
        if points > crate::schedule::eval::MAX_POINTS {
            return Err(format!("a domain of {points} points"));
        }
    }
    // Trips at the call's extents, for spans.
    let mut block = Block {
        base: BLOCK_BASE,
        bytes: Vec::new(),
    };
    let mut objects: Vec<Object> = Vec::new();
    let mut cursor = BLOCK_BASE;
    let mut stream = Stream(seed | 1);
    let mut trips: BTreeMap<u32, u64> = BTreeMap::new();
    let mut scalar_cells: BTreeSet<X> = BTreeSet::new();
    for &(_, address, _) in &accesses {
        let mut found = Vec::new();
        if let Some(affine) = affine(read, address)
            && let Some(base) = affine.base
        {
            terms(read, base, 1, &mut found);
        }
        for (term, factor) in found {
            if let Ex::Load(..) = read.node(term)
                && (factor != 1 || !pointers.contains_key(&term))
            {
                scalar_cells.insert(term);
            }
        }
    }
    // Loads every trip count reads.
    let mut trip_loads: BTreeSet<X> = BTreeSet::new();
    {
        let mut stack: Vec<X> =
            op.domain.iter().filter_map(|dim| dim.trip).collect();
        let mut inner = vec![op.value];
        let mut seen = BTreeSet::new();
        while let Some(at) = inner.pop() {
            if !seen.insert(at) {
                continue;
            }
            if let Ex::Reduce { looped, .. } = read.node(at)
                && let Some(trip) =
                    read.looped(*looped).and_then(|looped| looped.trip)
            {
                stack.push(trip);
            }
            inner.extend(operands(read.node(at)));
        }
        let mut seen = BTreeSet::new();
        while let Some(at) = stack.pop() {
            if !seen.insert(at) {
                continue;
            }
            if let Ex::Load(..) = read.node(at) {
                trip_loads.insert(at);
            }
            stack.extend(operands(read.node(at)));
        }
    }
    for pointer in order {
        // A loaded pointer's cell gets the object's address.
        let guest = cursor;
        // Spans of every access through this pointer.
        let mut low = 0_i64;
        let mut high = 0_i64;
        let mut read_as = BTreeSet::new();
        let mut written = false;
        for (mem, address, write, affine) in &affines {
            let Some(base) = affine.base else { continue };
            if base_pointer.get(&base) != Some(&pointer) {
                continue;
            }
            // Index terms of the base at their bound values: loaded
            // scalars read one, symbols their extent.
            let mut found = Vec::new();
            terms(read, base, 1, &mut found);
            let mut index = 0_i64;
            for (term, factor) in found {
                if term == pointer {
                    continue;
                }
                let value = match read.node(term) {
                    Ex::Load(..) => 1,
                    Ex::Const(value) => *value as i64,
                    _ => extent as i64,
                };
                index += factor * value;
            }
            let mut lo = affine.offset + index;
            let mut hi = lo;
            for (&looped, &stride) in &affine.strides {
                let trip =
                    trip_count(read, op, looped, &bound, &mut trips, &block)?;
                let reach = stride * (trip.max(1) as i64 - 1);
                if reach < 0 { lo += reach } else { hi += reach }
            }
            low = low.min(lo);
            high = high.max(hi + i64::from(mem.bytes));
            if *write {
                written = true
            } else {
                read_as.insert((mem.bytes, kind_of(read, *mem, *address)));
            }
        }
        let bytes = ((high - low) as u64).max(CELLS).next_multiple_of(ALIGN);
        let start = guest + (-low) as u64;
        cursor = guest + bytes + ALIGN;
        block.bytes.resize((cursor - BLOCK_BASE) as usize, 0);
        objects.push(Object {
            pointer,
            guest: start,
            bytes,
            read_as: read_as.clone(),
            written,
        });
        // Fill the object by how it is read.
        let range = (guest - BLOCK_BASE) as usize
            ..(guest - BLOCK_BASE + bytes) as usize;
        let kind = read_as.iter().next().copied();
        match kind {
            Some((2, ElementKind::Bf16)) => {
                for chunk in block.bytes[range.clone()].chunks_exact_mut(2) {
                    chunk.copy_from_slice(&stream.bf16(values).to_le_bytes());
                }
            }
            Some((4, ElementKind::F32)) => {
                for chunk in block.bytes[range.clone()].chunks_exact_mut(4) {
                    chunk.copy_from_slice(&stream.f32(values).to_le_bytes());
                }
            }
            Some((8, ElementKind::F64)) => {
                for chunk in block.bytes[range.clone()].chunks_exact_mut(8) {
                    let value = f64::from(f32::from_bits(stream.f32(values)));
                    chunk.copy_from_slice(&value.to_bits().to_le_bytes());
                }
            }
            Some((1, _)) => {
                for byte in &mut block.bytes[range.clone()] {
                    *byte = (stream.next() & 1) as u8;
                }
            }
            Some(_) => {
                for byte in &mut block.bytes[range.clone()] {
                    *byte = 0;
                }
            }
            None => {
                for byte in &mut block.bytes[range.clone()] {
                    *byte = 0xa5;
                }
            }
        }
        if block.bytes.len() as u64 > MAX_BLOCK {
            return Err(format!("a block past {MAX_BLOCK} bytes"));
        }
        match read.node(pointer).clone() {
            _ if pinned.contains(&pointer) => {
                bound.insert(Symbol::Value(pointer), u128::from(start));
            }
            Ex::Entry(bank, register) => {
                bound.insert(Symbol::Entry(bank, register), u128::from(start));
            }
            Ex::Opaque(at) | Ex::Fresh(at) => {
                bound.insert(Symbol::Answered(at), u128::from(start));
            }
            Ex::Load(mem, address) => {
                let mut evaluation = Evaluation::new(read, &bound, None);
                let cell = evaluation.value(address, &block)? as u64;
                let bytes = start.to_le_bytes();
                block.write(cell, &bytes[..usize::from(mem.bytes)])?;
            }
            _ => return Err(String::from("a pointer of another form")),
        }
        // Cells trip counts read take the extent once their object holds them.
        for &load in &trip_loads {
            let Ex::Load(mem, address) = read.node(load).clone() else {
                continue;
            };
            let mut evaluation = Evaluation::new(read, &bound, None);
            if let Ok(cell) = evaluation.value(address, &block) {
                let cell = cell as u64;
                if cell >= guest && cell < guest + bytes {
                    let value = extent.to_le_bytes();
                    block
                        .write(cell, &value[..usize::from(mem.bytes).min(8)])?;
                    trips.clear();
                }
            }
        }
    }
    // Loaded scalars: the value one, in cells their objects hold.
    for scalar in scalar_cells {
        let Ex::Load(mem, address) = read.node(scalar).clone() else {
            continue;
        };
        let mut evaluation = Evaluation::new(read, &bound, None);
        if let Ok(cell) = evaluation.value(address, &block) {
            let one = 1_u64.to_le_bytes();
            let _ = block.write(cell as u64, &one[..usize::from(mem.bytes)]);
        }
    }
    Ok(Call {
        block,
        bound,
        objects,
        extent,
    })
}

/// The trip of loop `looped` at the call's bindings.
fn trip_count(
    read: &Read,
    op: &Op,
    looped: u32,
    bound: &BTreeMap<Symbol, u128>,
    trips: &mut BTreeMap<u32, u64>,
    block: &Block,
) -> Result<u64, String> {
    if let Some(&known) = trips.get(&looped) {
        return Ok(known);
    }
    let trip = op
        .domain
        .iter()
        .find(|dim| dim.looped == looped)
        .and_then(|dim| dim.trip)
        .or_else(|| read.looped(looped).and_then(|looped| looped.trip))
        .ok_or("a loop of no trip")?;
    let mut evaluation = Evaluation::new(read, bound, None);
    let value = evaluation
        .value(trip, block)
        .map_err(|error| format!("trip of loop {looped}: {error}"))?
        as u64;
    if value > 1 << 26 {
        return Err(format!("loop {looped} trips {value} times"));
    }
    trips.insert(looped, value);
    Ok(value)
}
