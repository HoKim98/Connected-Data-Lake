//! Device kernels selected from record dataflow summaries.
//!
//! A summary states what a record computes; this module names the device
//! operation that computes the same thing. Elementwise maps, ordered
//! reductions, first-maximum searches and grouped pair transforms are read
//! from store values, loop-carried chains and element indices, so one rule
//! covers every unroll factor, remainder loop and pointer or index induction.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use polyasm_format::executable::ScalarType;
use polytime_core::ir::Image;

use super::float_offset;
use super::structure::{
    Affine, Bank, Id, Location, Mem, Node, Op, Summary, summarize,
};
use crate::compiler::{
    device_reduce::ReduceOperation,
    device_vector::{BinaryFormat, BinaryOperation, UnaryOperation},
    native_scalar::{ScalarInstruction, ScalarOperation, ScalarValue},
};
use crate::consts::compiler::native_codegen::kernel::{
    CONVERTED_REGISTER, MAX_KERNEL_STEPS, MOVED_REGISTERS, NEGATIVE_INFINITY,
    ONE, REDUCED_REGISTER,
};

/// One record's device operation, with guest register numbers for its
/// pointer, length and scalar arguments.
#[derive(Clone, Debug)]
pub(crate) enum Kernel {
    Binary {
        operation: BinaryOperation,
        format: BinaryFormat,
        lhs: u8,
        rhs: u8,
        output: u8,
        length: u8,
    },
    Scalar {
        operation: BinaryOperation,
        format: BinaryFormat,
        input: u8,
        output: u8,
        length: u8,
        scalar: u8,
    },
    Unary {
        operation: UnaryOperation,
        input: u8,
        output: u8,
        length: u8,
    },
    /// `bf16((f32(input[i]) · scalar) · f32(gamma[i]))` of BF16 `input` and
    /// `gamma`, both products in FP32.
    ScaledProduct {
        input: u8,
        gamma: u8,
        output: u8,
        length: u8,
        scalar: u8,
    },
    Compare {
        input: u8,
        output: u8,
        threshold: u8,
        length: u8,
    },
    Reduce {
        operation: ReduceOperation,
        square_bf16: bool,
        input: u8,
        length: u8,
    },
    Argmax {
        input: u8,
        length: u8,
    },
    Pairwise {
        input: u8,
        coefficients: u8,
        output: u8,
        pairs: u8,
        groups: u8,
    },
    /// A reduction followed by a scalar expression of its result; the
    /// expression reads the result in floating register 0, the converted
    /// integer argument in register 1 and floating argument `k` in `8 + k`.
    ReducedExpression {
        operation: ReduceOperation,
        square_bf16: bool,
        input: u8,
        length: u8,
        converted: Option<(u8, bool)>,
        instructions: Vec<ScalarInstruction>,
        result: ScalarValue,
        floats: u8,
    },
}

/// Element type of an array term; `RoundedF32` reads an FP32 element and
/// rounds it to the nearest-even BF16 value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Elem {
    Bf16,
    F32,
    RoundedF32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Term {
    Array(u8, Elem),
    Scalar(u8),
    Constant(u32),
    Apply(Op, Vec<Term>),
}

struct Element {
    base: u8,
    index: Affine,
}

type Cached = (usize, usize, Vec<(u32, Kernel)>);

static SELECTED: Mutex<Option<Cached>> = Mutex::new(None);

/// Every record of one image with a device kernel, read once per image.
pub(crate) fn kernels(image: &Image) -> Vec<(u32, Kernel)> {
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
    {
        return selected.clone();
    }
    let selected = program
        .records()
        .filter_map(|record| {
            let function = program.function_by_record(record)?;
            if function.count > MAX_KERNEL_STEPS
                || function.returns.len() > 1
                || !function.params.iter().all(|parameter| {
                    matches!(parameter.ty, ScalarType::I64 | ScalarType::F32)
                })
            {
                return None;
            }
            let integers = function
                .params
                .iter()
                .filter(|p| p.ty == ScalarType::I64)
                .count();
            if !(2..=6).contains(&integers) {
                return None;
            }
            let mut summary = summarize(image, record)?;
            classify(&mut summary).map(|kernel| (record, kernel))
        })
        .collect::<Vec<_>>();
    if let Ok(mut cache) = SELECTED.lock() {
        *cache = Some((key.0, key.1, selected.clone()));
    }
    selected
}

fn classify(summary: &mut Summary) -> Option<Kernel> {
    if !summary.calls.is_empty() {
        return None;
    }
    match (summary.returns.as_slice(), summary.stores.is_empty()) {
        ([], false) => elementwise(summary).or_else(|| pairwise(summary)),
        ([ScalarType::F32], true) => {
            reduction(summary).or_else(|| reduced_expression(summary))
        }
        ([ScalarType::I64], true) => argmax(summary),
        _ => None,
    }
}

/// The pointer argument an address value derives from.
fn origin(summary: &Summary, id: Id, budget: &mut usize) -> Option<u8> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let graph = &summary.graph;
    match graph.node(id) {
        Node::Entry(Bank::Int, register)
            if *register < summary.integer_parameters =>
        {
            Some(*register)
        }
        Node::Merge(index) => {
            let values = graph.merged(*index).to_vec();
            let mut found = None;
            for value in values {
                let register = origin(summary, value, budget)?;
                if found.is_some_and(|previous| previous != register) {
                    return None;
                }
                found = Some(register);
            }
            found
        }
        Node::Header(..) | Node::Exit(..) => {
            origin(summary, graph.standing(id)?, budget)
        }
        Node::Binary(Op::Add, 64, a, b) => {
            let (a, b) = (*a, *b);
            match (origin(summary, a, budget), origin(summary, b, budget)) {
                (Some(register), None) | (None, Some(register)) => {
                    Some(register)
                }
                _ => None,
            }
        }
        Node::Select(_, a, b) => {
            let (a, b) = (*a, *b);
            let left = origin(summary, a, budget)?;
            (origin(summary, b, budget)? == left).then_some(left)
        }
        _ => None,
    }
}

fn element(summary: &Summary, address: Id, bytes: u8) -> Option<Element> {
    let affine = summary.graph.affine(address);
    let bytes = i64::from(bytes);
    let mut base = None;
    let mut index = Affine::default();
    for (&atom, &coefficient) in &affine.terms {
        if coefficient == 1
            && let Some(register) = origin(summary, atom, &mut 64)
        {
            if base.is_some() {
                return None;
            }
            base = Some(register);
        } else {
            if coefficient % bytes != 0 {
                return None;
            }
            index.terms.insert(atom, coefficient / bytes);
        }
    }
    if affine.constant % bytes != 0 {
        return None;
    }
    index.constant = affine.constant / bytes;
    Some(Element { base: base?, index })
}

/// Rebuilds a value with every memory read replaced by its argument element,
/// accepting only reads at one element index.
fn canonical(summary: &mut Summary, id: Id, index: &Affine) -> Option<Id> {
    let node = summary.graph.node(id).clone();
    Some(match node {
        Node::Load(mem, address) => {
            let element = element(summary, address, mem.bytes)?;
            if element.index != *index {
                return None;
            }
            summary.graph.intern(Node::Input(element.base, mem))
        }
        Node::Entry(Bank::Float, register)
            if register < summary.float_parameters =>
        {
            id
        }
        Node::Entry(Bank::Int, register)
            if register < summary.integer_parameters =>
        {
            id
        }
        Node::Int(_) | Node::Float(_) => id,
        Node::Unary(op, width, value) => {
            let value = canonical(summary, value, index)?;
            summary.graph.unary(op, width, value)
        }
        Node::Binary(op, width, lhs, rhs) => {
            let lhs = canonical(summary, lhs, index)?;
            let rhs = canonical(summary, rhs, index)?;
            summary.graph.binary(op, width, lhs, rhs)
        }
        Node::Select(condition, taken, other) => {
            let condition = canonical(summary, condition, index)?;
            let taken = canonical(summary, taken, index)?;
            let other = canonical(summary, other, index)?;
            summary.graph.select(condition, taken, other)
        }
        _ => return None,
    })
}

fn first_read(summary: &Summary, id: Id) -> Option<(Mem, Id)> {
    match summary.graph.node(id) {
        Node::Load(mem, address) => Some((*mem, *address)),
        Node::Unary(_, _, value) => first_read(summary, *value),
        Node::Binary(_, _, lhs, rhs) => {
            first_read(summary, *lhs).or_else(|| first_read(summary, *rhs))
        }
        Node::Select(condition, taken, other) => {
            first_read(summary, *condition)
                .or_else(|| first_read(summary, *taken))
                .or_else(|| first_read(summary, *other))
        }
        _ => None,
    }
}

/// Canonical form of a value whose reads share the index of its first read.
fn canonical_read(summary: &mut Summary, id: Id) -> Option<Id> {
    let (mem, address) = first_read(summary, id)?;
    let index = element(summary, address, mem.bytes)?.index;
    canonical(summary, id, &index)
}

/// A BF16 element widened to FP32: `from_bits(u32(load16) << 16)`.
fn bf16_input(summary: &Summary, id: Id) -> Option<Id> {
    let graph = &summary.graph;
    let Node::Unary(Op::FromBits, 32, bits) = graph.node(id) else {
        return None;
    };
    let Node::Binary(Op::Shl, 32, value, shift) = graph.node(*bits) else {
        return None;
    };
    if graph.constant(*shift) != Some(16) {
        return None;
    }
    match graph.node(*value) {
        Node::Load(Mem::HALF, _) | Node::Input(_, Mem::HALF) => Some(*value),
        _ => None,
    }
}

fn term(summary: &Summary, id: Id) -> Option<Term> {
    let graph = &summary.graph;
    if let Some(value) = bf16_input(summary, id)
        && let Node::Input(register, _) = graph.node(value)
    {
        return Some(Term::Array(*register, Elem::Bf16));
    }
    if let Some(bits) = rounded_input(summary, id) {
        let register = match graph.node(bits) {
            Node::Input(register, Mem::WORD) => Some(*register),
            Node::Unary(Op::ToBits, 32, value) => match term(summary, *value) {
                Some(Term::Array(register, Elem::F32)) => Some(register),
                _ => None,
            },
            _ => None,
        };
        if let Some(register) = register {
            return Some(Term::Array(register, Elem::RoundedF32));
        }
        // A rounded expression: `FromBits` marks its BF16 rounding.
        if let Node::Unary(Op::ToBits, 32, value) = graph.node(bits) {
            return Some(Term::Apply(
                Op::FromBits,
                vec![term(summary, *value)?],
            ));
        }
    }
    Some(match graph.node(id) {
        Node::Input(register, Mem::FLOAT) => Term::Array(*register, Elem::F32),
        Node::Unary(Op::FromBits, 32, value) => match graph.node(*value) {
            Node::Input(register, Mem::WORD) => {
                Term::Array(*register, Elem::F32)
            }
            _ => return None,
        },
        Node::Entry(Bank::Float, register) => Term::Scalar(*register),
        Node::Float(bits) => Term::Constant(*bits),
        Node::Binary(
            op @ (Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FMax
            | Op::FMin),
            _,
            lhs,
            rhs,
        ) => Term::Apply(*op, vec![term(summary, *lhs)?, term(summary, *rhs)?]),
        Node::Unary(
            op @ (Op::FNeg | Op::FAbs | Op::FSqrt | Op::FExp),
            _,
            value,
        ) => Term::Apply(*op, vec![term(summary, *value)?]),
        _ => return None,
    })
}

/// The FP32 value whose round-to-nearest-even BF16 bits a 16-bit store keeps.
fn rounded_bf16(summary: &Summary, id: Id) -> Option<Id> {
    let graph = &summary.graph;
    let Node::Binary(Op::ShrU, 32, sum, shift) = graph.node(id) else {
        return None;
    };
    if graph.constant(*shift) != Some(16) {
        return None;
    }
    match graph.node(rounded_sum(summary, *sum)?) {
        Node::Unary(Op::ToBits, 32, value) => Some(*value),
        _ => None,
    }
}

/// The bit pattern of the FP32 value `x` of `from_bits(rne_bf16_bits(x) <<
/// 16)`: its BF16 rounding as an FP32 value, the high half kept by a shift pair
/// or a mask.
fn rounded_input(summary: &Summary, id: Id) -> Option<Id> {
    let graph = &summary.graph;
    let Node::Unary(Op::FromBits, 32, bits) = graph.node(id) else {
        return None;
    };
    match graph.node(*bits) {
        Node::Binary(Op::Shl, 32, value, shift)
            if graph.constant(*shift) == Some(16) =>
        {
            let value = match graph.node(*value) {
                Node::Unary(Op::Zext, 2, inner) => *inner,
                Node::Binary(Op::And, 32, inner, mask)
                    if graph.constant(*mask) == Some(0xffff) =>
                {
                    *inner
                }
                _ => *value,
            };
            match graph.node(value) {
                Node::Binary(Op::ShrU, 32, sum, shift)
                    if graph.constant(*shift) == Some(16) =>
                {
                    rounded_sum(summary, *sum)
                }
                _ => None,
            }
        }
        Node::Binary(Op::And, 32, sum, mask)
            if matches!(
                graph.constant(*mask),
                Some(0xffff_0000 | -0x1_0000)
            ) =>
        {
            rounded_sum(summary, *sum)
        }
        _ => None,
    }
}

/// The bit pattern `x` of `x + 0x7fff + ((x >> 16) & 1)`.
fn rounded_sum(summary: &Summary, sum: Id) -> Option<Id> {
    let graph = &summary.graph;
    let Node::Binary(Op::Add, 32, a, b) = graph.node(sum) else {
        return None;
    };
    let biased = |id: Id| match graph.node(id) {
        Node::Binary(Op::Add, 32, bits, bias)
            if graph.constant(*bias) == Some(0x7fff) =>
        {
            Some(*bits)
        }
        _ => None,
    };
    let parity = |id: Id| match graph.node(id) {
        Node::Binary(Op::And, 32, shifted, one)
            if graph.constant(*one) == Some(1) =>
        {
            match graph.node(*shifted) {
                Node::Binary(Op::ShrU, 32, bits, sixteen)
                    if graph.constant(*sixteen) == Some(16) =>
                {
                    Some(*bits)
                }
                _ => None,
            }
        }
        _ => None,
    };
    match (biased(*a), parity(*b), biased(*b), parity(*a)) {
        (Some(x), Some(y), _, _) | (_, _, Some(x), Some(y)) if x == y => {
            Some(x)
        }
        _ => None,
    }
}

/// The element type and FP32 value one store writes.
fn stored(summary: &Summary, mem: Mem, value: Id) -> Option<(Elem, Id)> {
    match mem {
        Mem {
            bytes: 2,
            float: false,
            ..
        } => Some((Elem::Bf16, rounded_bf16(summary, value)?)),
        Mem::FLOAT => Some((Elem::F32, value)),
        Mem {
            bytes: 4,
            float: false,
            ..
        } => match summary.graph.node(value) {
            Node::Unary(Op::ToBits, 32, value) => Some((Elem::F32, *value)),
            _ => None,
        },
        _ => None,
    }
}

/// The parameter bounding every loop: the one integer argument read by the
/// loop exits apart from the array arguments.
fn bound(
    summary: &Summary,
    loops: &[usize],
    arrays: &BTreeSet<u8>,
) -> Option<u8> {
    let mut found = BTreeSet::new();
    for &ordinal in loops {
        let facts = &summary.loops[ordinal];
        if facts.exits.is_empty() {
            return None;
        }
        let mut work = facts.exits.clone();
        let mut seen = BTreeSet::new();
        while let Some(id) = work.pop() {
            if !seen.insert(id) || seen.len() > 4096 {
                continue;
            }
            match summary.graph.node(id) {
                Node::Entry(Bank::Int, register)
                    if *register < summary.integer_parameters
                        && !arrays.contains(register) =>
                {
                    found.insert(*register);
                }
                Node::Unary(_, _, value) | Node::Load(_, value) => {
                    work.push(*value)
                }
                Node::Binary(_, _, lhs, rhs) => work.extend([*lhs, *rhs]),
                Node::Select(condition, taken, other) => {
                    work.extend([*condition, *taken, *other])
                }
                Node::Merge(index) => {
                    work.extend(summary.graph.merged(*index).iter().copied())
                }
                Node::Header(..) | Node::Exit(..) => {
                    work.extend(summary.graph.standing(id))
                }
                _ => {}
            }
        }
    }
    let mut found = found.into_iter();
    let length = found.next()?;
    found.next().is_none().then_some(length)
}

fn sigmoid_argument(term: &Term) -> Option<&Term> {
    let Term::Apply(Op::FDiv, operands) = term else {
        return None;
    };
    let [Term::Constant(ONE), Term::Apply(Op::FAdd, sum)] = operands.as_slice()
    else {
        return None;
    };
    let exponential = match sum.as_slice() {
        [Term::Constant(ONE), other] | [other, Term::Constant(ONE)] => other,
        _ => return None,
    };
    let Term::Apply(Op::FExp, negated) = exponential else {
        return None;
    };
    let [Term::Apply(Op::FNeg, argument)] = negated.as_slice() else {
        return None;
    };
    let [argument] = argument.as_slice() else {
        return None;
    };
    Some(argument)
}

fn binary_format(
    lhs: Elem,
    rhs: Elem,
    output: Elem,
) -> Option<(BinaryFormat, bool)> {
    Some(match (lhs, rhs, output) {
        (Elem::Bf16, Elem::Bf16, Elem::Bf16) => (BinaryFormat::Bf16, false),
        (Elem::F32, Elem::F32, Elem::F32) => (BinaryFormat::F32, false),
        (Elem::F32, Elem::F32, Elem::Bf16) => (BinaryFormat::F32ToBf16, false),
        (Elem::F32, Elem::Bf16, Elem::Bf16) => {
            (BinaryFormat::F32Bf16ToBf16, false)
        }
        (Elem::Bf16, Elem::F32, Elem::Bf16) => {
            (BinaryFormat::F32Bf16ToBf16, true)
        }
        _ => return None,
    })
}

fn scalar_format(input: Elem, output: Elem) -> Option<BinaryFormat> {
    Some(match (input, output) {
        (Elem::Bf16, Elem::Bf16) => BinaryFormat::Bf16,
        (Elem::F32, Elem::F32) => BinaryFormat::F32,
        (Elem::F32, Elem::Bf16) => BinaryFormat::F32ToBf16,
        _ => return None,
    })
}

fn device_binary(op: Op) -> Option<BinaryOperation> {
    Some(match op {
        Op::FAdd => BinaryOperation::Add,
        Op::FSub => BinaryOperation::Sub,
        Op::FMul => BinaryOperation::Mul,
        Op::FDiv => BinaryOperation::Div,
        _ => return None,
    })
}

/// Answers whether the element indices one loop touches per iteration are
/// `s*K + 0 .. s*K + s` of its counter `K`, the dense run from element zero.
fn dense_from_zero(indices: &[Affine], counter: Id) -> bool {
    let Some(step) = indices
        .first()
        .and_then(|index| index.terms.get(&counter).copied())
    else {
        return false;
    };
    let mut offsets = BTreeSet::new();
    for index in indices {
        if index.terms.len() != 1 || index.terms.get(&counter) != Some(&step) {
            return false;
        }
        offsets.insert(index.constant);
    }
    step > 0 && offsets == (0..step).collect()
}

/// `out[i] = f(a[i], b[i], s)` over one length argument, in every loop and
/// remainder of the record.
fn elementwise(summary: &mut Summary) -> Option<Kernel> {
    if summary.loops.iter().any(|facts| facts.parent.is_some()) {
        return None;
    }
    let mut selected: Option<(u8, Mem, Id)> = None;
    let mut looped = BTreeSet::new();
    let mut indices: Vec<Vec<Affine>> = vec![Vec::new(); summary.loops.len()];
    for store in summary.stores.clone() {
        let element = element(summary, store.address, store.mem.bytes)?;
        if let Some(ordinal) = store.nest {
            if !store.every {
                return None;
            }
            looped.insert(usize::from(ordinal));
            indices[usize::from(ordinal)].push(element.index.clone());
        }
        let value = canonical(summary, store.value, &element.index)?;
        let key = (element.base, store.mem, value);
        if selected.is_some_and(|previous| previous != key) {
            return None;
        }
        selected = Some(key);
    }
    if !looped.iter().any(|&ordinal| {
        dense_from_zero(&indices[ordinal], summary.loops[ordinal].counter)
    }) {
        return None;
    }
    let (output, mem, value) = selected?;
    let loops = looped.into_iter().collect::<Vec<_>>();
    if mem == Mem::BYTE {
        let Node::Binary(Op::FLt, 32, lhs, rhs) =
            summary.graph.node(value).clone()
        else {
            return None;
        };
        let (Term::Scalar(threshold), Term::Array(input, Elem::F32)) =
            (term(summary, lhs)?, term(summary, rhs)?)
        else {
            return None;
        };
        let length = bound(summary, &loops, &BTreeSet::from([input, output]))?;
        return Some(Kernel::Compare {
            input,
            output,
            threshold,
            length,
        });
    }
    let (out, value) = stored(summary, mem, value)?;
    let value = term(summary, value)?;
    let Term::Apply(op, operands) = &value else {
        return None;
    };
    let kernel = |length| -> Option<Kernel> {
        // `bf16(bf16(silu(g)) · u)` of an FP32 array g and a BF16 array u or
        // the BF16 rounding of an FP32 array u.
        if *op == Op::FMul
            && out == Elem::Bf16
            && let [a, b] = operands.as_slice()
        {
            let silu = |term: &Term| -> Option<u8> {
                let Term::Apply(Op::FromBits, rounded) = term else {
                    return None;
                };
                let [Term::Apply(Op::FMul, product)] = rounded.as_slice()
                else {
                    return None;
                };
                let [x, y] = product.as_slice() else {
                    return None;
                };
                let (argument, other) =
                    sigmoid_argument(x).map(|argument| (argument, y)).or_else(
                        || sigmoid_argument(y).map(|argument| (argument, x)),
                    )?;
                match (argument, other) {
                    (Term::Array(g, Elem::F32), Term::Array(h, Elem::F32))
                        if g == h =>
                    {
                        Some(*g)
                    }
                    _ => None,
                }
            };
            let found = match (a, b) {
                (
                    other,
                    Term::Array(up, element @ (Elem::RoundedF32 | Elem::Bf16)),
                )
                | (
                    Term::Array(up, element @ (Elem::RoundedF32 | Elem::Bf16)),
                    other,
                ) => silu(other).map(|gate| (gate, *up, *element)),
                _ => None,
            };
            if let Some((lhs, rhs, element)) = found {
                let format = if element == Elem::Bf16 {
                    BinaryFormat::SiluBf16ToBf16
                } else {
                    BinaryFormat::SiluRoundedF32ToBf16
                };
                return Some(Kernel::Binary {
                    operation: BinaryOperation::SigmoidMul,
                    format,
                    lhs,
                    rhs,
                    output,
                    length,
                });
            }
        }
        if *op == Op::FMul
            && let [a, b] = operands.as_slice()
        {
            let pair = sigmoid_argument(a)
                .map(|argument| (argument, b))
                .or_else(|| sigmoid_argument(b).map(|argument| (argument, a)));
            if let Some((Term::Array(lhs, left), Term::Array(rhs, right))) =
                pair
            {
                let (format, swapped) = binary_format(*left, *right, out)?;
                if swapped || left != right {
                    return None;
                }
                return Some(Kernel::Binary {
                    operation: BinaryOperation::SigmoidMul,
                    format,
                    lhs: *lhs,
                    rhs: *rhs,
                    output,
                    length,
                });
            }
        }
        if *op == Op::FMul
            && out == Elem::Bf16
            && let [a, b] = operands.as_slice()
        {
            let scaled = |term: &Term| match term {
                Term::Apply(Op::FMul, inner) => match inner.as_slice() {
                    [Term::Array(input, Elem::Bf16), Term::Scalar(scalar)]
                    | [Term::Scalar(scalar), Term::Array(input, Elem::Bf16)] => {
                        Some((*input, *scalar))
                    }
                    _ => None,
                },
                _ => None,
            };
            let found = match (a, b) {
                (Term::Array(gamma, Elem::Bf16), other)
                | (other, Term::Array(gamma, Elem::Bf16)) => {
                    scaled(other).map(|(input, scalar)| (input, *gamma, scalar))
                }
                _ => None,
            };
            if let Some((input, gamma, scalar)) = found {
                return Some(Kernel::ScaledProduct {
                    input,
                    gamma,
                    output,
                    length,
                    scalar,
                });
            }
        }
        match (op, operands.as_slice()) {
            (Op::FExp | Op::FSqrt, [Term::Array(input, Elem::F32)])
                if out == Elem::F32 =>
            {
                Some(Kernel::Unary {
                    operation: if *op == Op::FExp {
                        UnaryOperation::Exp
                    } else {
                        UnaryOperation::Sqrt
                    },
                    input: *input,
                    output,
                    length,
                })
            }
            (_, [Term::Array(lhs, left), Term::Array(rhs, right)]) => {
                let operation = device_binary(*op)?;
                let (format, swapped) = binary_format(*left, *right, out)?;
                let commutative = matches!(
                    operation,
                    BinaryOperation::Add | BinaryOperation::Mul
                );
                if swapped && !commutative {
                    return None;
                }
                let (lhs, rhs) =
                    if swapped { (*rhs, *lhs) } else { (*lhs, *rhs) };
                Some(Kernel::Binary {
                    operation,
                    format,
                    lhs,
                    rhs,
                    output,
                    length,
                })
            }
            (_, [Term::Array(input, elem), Term::Scalar(scalar)]) => {
                Some(Kernel::Scalar {
                    operation: device_binary(*op)?,
                    format: scalar_format(*elem, out)?,
                    input: *input,
                    output,
                    length,
                    scalar: *scalar,
                })
            }
            (
                Op::FAdd | Op::FMul,
                [Term::Scalar(scalar), Term::Array(input, elem)],
            ) => Some(Kernel::Scalar {
                operation: device_binary(*op)?,
                format: scalar_format(*elem, out)?,
                input: *input,
                output,
                length,
                scalar: *scalar,
            }),
            _ => None,
        }
    };
    let mut arrays = BTreeSet::from([output]);
    collect_arrays(&value, &mut arrays);
    let length = bound(summary, &loops, &arrays)?;
    kernel(length)
}

fn collect_arrays(term: &Term, arrays: &mut BTreeSet<u8>) {
    match term {
        Term::Array(register, _) => {
            arrays.insert(*register);
        }
        Term::Apply(_, operands) => {
            for operand in operands {
                collect_arrays(operand, arrays);
            }
        }
        _ => {}
    }
}

/// Splits a loop-carried chain into its per-element terms.
fn chain(
    summary: &Summary,
    header: Id,
    latch: Id,
    operation: ReduceOperation,
) -> Option<Vec<Id>> {
    let graph = &summary.graph;
    let mut terms = Vec::new();
    let mut value = latch;
    while value != header {
        if terms.len() > 64 {
            return None;
        }
        let reads = |id: Id| graph.reads(id, header, &mut 4096);
        match (operation, graph.node(value)) {
            (ReduceOperation::Sum, Node::Binary(Op::FAdd, _, a, b))
            | (ReduceOperation::Max, Node::Binary(Op::FMax, _, a, b)) => {
                if reads(*a) && !reads(*b) {
                    terms.push(*b);
                    value = *a;
                } else if reads(*b) && !reads(*a) {
                    terms.push(*a);
                    value = *b;
                } else {
                    return None;
                }
            }
            (ReduceOperation::Max, Node::Select(condition, taken, other)) => {
                let Node::Binary(Op::FLt, 32, current, candidate) =
                    graph.node(*condition)
                else {
                    return None;
                };
                if current != other || candidate != taken || reads(*taken) {
                    return None;
                }
                terms.push(*taken);
                value = *other;
            }
            _ => return None,
        }
    }
    Some(terms)
}

/// Answers whether a loop exit value holds an accumulator of that loop.
fn exits_with(
    summary: &Summary,
    id: Id,
    accumulators: &BTreeSet<(u16, Id)>,
) -> bool {
    let Node::Exit(ordinal, _) = summary.graph.node(id) else {
        return false;
    };
    summary
        .graph
        .standing(id)
        .is_some_and(|value| accumulators.contains(&(*ordinal, value)))
}

/// The loop-carried reductions of one record: every accumulator chain adds
/// or maximizes the same per-element term over one input array.
struct Accumulation {
    operation: ReduceOperation,
    square_bf16: bool,
    input: u8,
    loops: Vec<usize>,
    accepted: BTreeSet<(u16, Id)>,
    initials: Vec<Id>,
}

impl Accumulation {
    fn neutral(&self) -> &'static [u32] {
        match self.operation {
            ReduceOperation::Sum => &[0, 0x8000_0000],
            ReduceOperation::Max => &[NEGATIVE_INFINITY],
        }
    }
}

/// The reduction term one element contributes: `(square_bf16, input)`.
fn reduced_term(
    summary: &mut Summary,
    operation: ReduceOperation,
    id: Id,
) -> Option<(bool, u8)> {
    let value = canonical_read(summary, id)?;
    match (operation, term(summary, value)?) {
        (_, Term::Array(input, Elem::F32)) => Some((false, input)),
        (ReduceOperation::Sum, Term::Apply(Op::FMul, operands)) => {
            match operands.as_slice() {
                [Term::Array(a, Elem::Bf16), Term::Array(b, Elem::Bf16)]
                    if a == b =>
                {
                    Some((true, *a))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn accumulation(summary: &mut Summary) -> Option<Accumulation> {
    let mut selected: Option<(ReduceOperation, bool, u8)> = None;
    let mut accepted = BTreeSet::new();
    let mut initials = Vec::new();
    let mut loops = Vec::new();
    let mut dense = false;
    for ordinal in 0..summary.loops.len() {
        let floats = summary.loops[ordinal]
            .carried
            .iter()
            .filter(|carried| {
                matches!(carried.location, Location::Register(Bank::Float, _))
            })
            .copied()
            .collect::<Vec<_>>();
        let [carried] = floats.as_slice() else {
            if floats.is_empty() {
                continue;
            } else {
                return None;
            }
        };
        let (operation, terms) = [ReduceOperation::Sum, ReduceOperation::Max]
            .into_iter()
            .find_map(|operation| {
                chain(summary, carried.header, carried.latch, operation)
                    .map(|terms| (operation, terms))
            })?;
        let mut indices = Vec::new();
        for id in terms {
            let (mem, address) = first_read(summary, id)?;
            indices.push(element(summary, address, mem.bytes)?.index);
            let (square, input) = reduced_term(summary, operation, id)?;
            if selected
                .is_some_and(|previous| previous != (operation, square, input))
            {
                return None;
            }
            selected = Some((operation, square, input));
        }
        accepted.insert((ordinal as u16, carried.latch));
        accepted.insert((ordinal as u16, carried.header));
        initials.push(carried.initial);
        loops.push(ordinal);
        dense |= dense_from_zero(&indices, summary.loops[ordinal].counter);
    }
    if !dense {
        return None;
    }
    let (operation, square_bf16, input) = selected?;
    let accumulation = Accumulation {
        operation,
        square_bf16,
        input,
        loops,
        accepted,
        initials,
    };
    for initial in accumulation.initials.clone() {
        if !accumulated(summary, initial, &accumulation, &mut 4096) {
            return None;
        }
    }
    Some(accumulation)
}

/// Answers whether a value is the running reduction: a neutral constant, an
/// accumulator exit, a merge of such values, or one of them combined with
/// further elements of the same term. Adding `+0.0` keeps the value. A
/// floating register outside the arguments and the steps stands for a path
/// the record's own guards leave unreached.
fn accumulated(
    summary: &mut Summary,
    id: Id,
    accumulation: &Accumulation,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    match summary.graph.node(id).clone() {
        Node::Exit(..) => exits_with(summary, id, &accumulation.accepted),
        Node::Unary(Op::FromBits, width, exit) => {
            let Node::Exit(ordinal, _) = *summary.graph.node(exit) else {
                return false;
            };
            summary.graph.standing(exit).is_some_and(|value| {
                match *summary.graph.node(value) {
                    Node::Unary(Op::ToBits, inner, value) => {
                        inner == width
                            && accumulation.accepted.contains(&(ordinal, value))
                    }
                    _ => false,
                }
            })
        }
        Node::Float(bits) => accumulation.neutral().contains(&bits),
        Node::Entry(Bank::Float, register) => {
            register >= summary.float_parameters
        }
        Node::Merge(index) => summary
            .graph
            .merged(index)
            .to_vec()
            .into_iter()
            .all(|value| accumulated(summary, value, accumulation, budget)),
        Node::Binary(Op::FAdd, _, a, b)
            if accumulation.operation == ReduceOperation::Sum =>
        {
            for (value, other) in [(a, b), (b, a)] {
                if summary.graph.node(other) == &Node::Float(0) {
                    return accumulated(summary, value, accumulation, budget);
                }
            }
            [(a, b), (b, a)].into_iter().any(|(value, other)| {
                reduced_term(summary, accumulation.operation, other)
                    == Some((accumulation.square_bf16, accumulation.input))
                    && accumulated(summary, value, accumulation, budget)
            })
        }
        Node::Select(condition, taken, other)
            if accumulation.operation == ReduceOperation::Max =>
        {
            let Node::Binary(Op::FLt, 32, current, candidate) =
                *summary.graph.node(condition)
            else {
                return false;
            };
            current == other
                && candidate == taken
                && reduced_term(summary, accumulation.operation, taken)
                    == Some((accumulation.square_bf16, accumulation.input))
                && accumulated(summary, other, accumulation, budget)
        }
        _ => false,
    }
}

/// `sum(x[i])`, `sum(bf16(x[i])^2)` or `max(x[i])` in source order.
fn reduction(summary: &mut Summary) -> Option<Kernel> {
    let accumulation = accumulation(summary)?;
    let result = summary.result?;
    if !accumulated(summary, result, &accumulation, &mut 4096) {
        return None;
    }
    let length = bound(
        summary,
        &accumulation.loops,
        &BTreeSet::from([accumulation.input]),
    )?;
    Some(Kernel::Reduce {
        operation: accumulation.operation,
        square_bf16: accumulation.square_bf16,
        input: accumulation.input,
        length,
    })
}

/// A scalar expression over one reduction, floating arguments, constants and
/// one integer argument read as FP32, as in `1 / sqrt(sum(x*x) / n + e)`.
fn reduced_expression(summary: &mut Summary) -> Option<Kernel> {
    if summary.float_parameters > MOVED_REGISTERS {
        return None;
    }
    let accumulation = accumulation(summary)?;
    let result = summary.result?;
    let mut expression = Expression::default();
    let value = expression_value(
        summary,
        result,
        &accumulation,
        &mut expression,
        &mut 256,
    )?;
    if !expression.reduced {
        return None;
    }
    let length = bound(
        summary,
        &accumulation.loops,
        &BTreeSet::from([accumulation.input]),
    )?;
    Some(Kernel::ReducedExpression {
        operation: accumulation.operation,
        square_bf16: accumulation.square_bf16,
        input: accumulation.input,
        length,
        converted: expression.converted,
        instructions: expression.instructions,
        result: value,
        floats: summary.float_parameters,
    })
}

#[derive(Default)]
struct Expression {
    instructions: Vec<ScalarInstruction>,
    values: BTreeMap<Id, ScalarValue>,
    reduced: bool,
    converted: Option<(u8, bool)>,
}

fn expression_value(
    summary: &mut Summary,
    id: Id,
    accumulation: &Accumulation,
    expression: &mut Expression,
    budget: &mut usize,
) -> Option<ScalarValue> {
    if let Some(&value) = expression.values.get(&id) {
        return Some(value);
    }
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let node = summary.graph.node(id).clone();
    let value = match node {
        Node::Float(bits) => ScalarValue::Constant(bits),
        Node::Entry(Bank::Float, register)
            if register < summary.float_parameters =>
        {
            ScalarValue::Register(float_offset(MOVED_REGISTERS + register))
        }
        Node::Unary(op @ (Op::FromUnsigned | Op::FromSigned), 64, integer) => {
            let Node::Entry(Bank::Int, register) = *summary.graph.node(integer)
            else {
                return None;
            };
            if register >= summary.integer_parameters {
                return None;
            }
            let converted = (register, op == Op::FromSigned);
            if expression
                .converted
                .is_some_and(|previous| previous != converted)
            {
                return None;
            }
            expression.converted = Some(converted);
            ScalarValue::Register(float_offset(CONVERTED_REGISTER))
        }
        Node::Unary(op @ (Op::FSqrt | Op::FExp), _, operand) => {
            let lhs = expression_value(
                summary,
                operand,
                accumulation,
                expression,
                budget,
            )?;
            let operation = if op == Op::FSqrt {
                ScalarOperation::Sqrt
            } else {
                ScalarOperation::Exp
            };
            expression.instructions.push(ScalarInstruction {
                operation,
                lhs,
                rhs: None,
            });
            ScalarValue::Temporary(expression.instructions.len() - 1)
        }
        Node::Binary(
            op @ (Op::FAdd | Op::FSub | Op::FMul | Op::FDiv),
            _,
            a,
            b,
        ) if !accumulated(summary, id, accumulation, &mut 4096) => {
            let lhs =
                expression_value(summary, a, accumulation, expression, budget)?;
            let rhs =
                expression_value(summary, b, accumulation, expression, budget)?;
            let operation = match op {
                Op::FAdd => ScalarOperation::Add,
                Op::FSub => ScalarOperation::Sub,
                Op::FMul => ScalarOperation::Mul,
                _ => ScalarOperation::Div,
            };
            expression.instructions.push(ScalarInstruction {
                operation,
                lhs,
                rhs: Some(rhs),
            });
            ScalarValue::Temporary(expression.instructions.len() - 1)
        }
        _ if accumulated(summary, id, accumulation, &mut 4096) => {
            if expression.reduced {
                return None;
            }
            expression.reduced = true;
            ScalarValue::Register(float_offset(REDUCED_REGISTER))
        }
        _ => return None,
    };
    expression.values.insert(id, value);
    Some(value)
}

/// One strict comparison of a BF16 element against the running maximum.
fn candidate(summary: &mut Summary, condition: Id) -> Option<(u8, Affine)> {
    let Node::Binary(Op::FLt, 32, current, value) =
        summary.graph.node(condition).clone()
    else {
        return None;
    };
    let load = bf16_input(summary, value)?;
    if matches!(summary.graph.node(current), Node::Float(_)) {
        return None;
    }
    let Node::Load(_, address) = summary.graph.node(load).clone() else {
        return None;
    };
    let element = element(summary, address, 2)?;
    Some((element.base, element.index))
}

/// The earliest index of the strict maximum of a BF16 array.
fn argmax(summary: &mut Summary) -> Option<Kernel> {
    let mut input = None;
    let mut exits = BTreeSet::new();
    let mut loops = Vec::new();
    for ordinal in 0..summary.loops.len() {
        let carried = summary.loops[ordinal].carried.clone();
        let mut chosen = None;
        for accumulator in carried.iter().filter(|carried| {
            matches!(carried.location, Location::Register(Bank::Int, _))
        }) {
            let mut value = accumulator.latch;
            let mut selections = Vec::new();
            while value != accumulator.header {
                let Node::Select(condition, taken, other) =
                    summary.graph.node(value).clone()
                else {
                    selections.clear();
                    break;
                };
                selections.push((condition, taken));
                value = other;
                if selections.len() > 64 {
                    return None;
                }
            }
            if selections.is_empty() {
                continue;
            }
            let mut indices = true;
            for (condition, taken) in selections {
                let Some((base, index)) = candidate(summary, condition) else {
                    indices = false;
                    break;
                };
                if summary.graph.affine(taken) != index
                    || input.is_some_and(|previous| previous != base)
                {
                    indices = false;
                    break;
                }
                input = Some(base);
            }
            if indices {
                if chosen.is_some() {
                    return None;
                }
                chosen = Some(*accumulator);
            }
        }
        if let Some(accumulator) = chosen {
            exits.insert((ordinal as u16, accumulator.latch));
            exits.insert((ordinal as u16, accumulator.header));
            loops.push(ordinal);
        }
    }
    let input = input?;
    let result = summary.result?;
    if !seeded_index(summary, result, &exits, input, &mut 4096) {
        return None;
    }
    let length = bound(summary, &loops, &BTreeSet::from([input]))?;
    Some(Kernel::Argmax { input, length })
}

fn seeded_index(
    summary: &mut Summary,
    id: Id,
    exits: &BTreeSet<(u16, Id)>,
    input: u8,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    match summary.graph.node(id).clone() {
        Node::Exit(..) => exits_with(summary, id, exits),
        Node::Int(0) => true,
        Node::Merge(index) => summary
            .graph
            .merged(index)
            .to_vec()
            .into_iter()
            .all(|value| seeded_index(summary, value, exits, input, budget)),
        Node::Select(condition, taken, other) => {
            let Some((base, index)) = candidate(summary, condition) else {
                return false;
            };
            let taken = summary.graph.affine(taken);
            base == input
                && (taken == index || taken.terms.is_empty())
                && seeded_index(summary, other, exits, input, budget)
        }
        _ => false,
    }
}

/// Factors of a product, flattened.
fn factors(summary: &Summary, id: Id, out: &mut Vec<Id>) {
    match summary.graph.node(id) {
        Node::Binary(Op::Mul, 64, a, b) => {
            factors(summary, *a, out);
            factors(summary, *b, out);
        }
        _ => out.push(id),
    }
}

/// `out[g*2P + p] = x_l*c[4p] + x_r*c[4p+1]` and `out[g*2P + P + p] =
/// x_l*c[4p+2] + x_r*c[4p+3]` for groups `g` and pairs `p`.
fn pairwise(summary: &mut Summary) -> Option<Kernel> {
    let stores = summary.stores.clone();
    let [first, second] = stores.as_slice() else {
        return None;
    };
    let inner = first.nest?;
    if second.nest != Some(inner)
        || !first.every
        || !second.every
        || first.mem != Mem::HALF
        || second.mem != Mem::HALF
    {
        return None;
    }
    let outer = summary.loops[usize::from(inner)].parent?;
    let counter = summary.loops[usize::from(inner)].counter;
    let outer_counter = summary.loops[usize::from(outer)].counter;
    let (a, b) = (
        element(summary, first.address, 2)?,
        element(summary, second.address, 2)?,
    );
    if a.base != b.base {
        return None;
    }
    let output = a.base;
    let difference = b.index.clone().minus(a.index.clone());
    let pairs_of = |difference: &Affine| -> Option<u8> {
        let terms = difference
            .terms
            .iter()
            .map(|(&atom, &coefficient)| (atom, coefficient))
            .collect::<Vec<_>>();
        let [(atom, 1)] = terms.as_slice() else {
            return None;
        };
        let atom = *atom;
        if difference.constant != 0 {
            return None;
        }
        match summary.graph.node(atom) {
            Node::Entry(Bank::Int, register) => Some(*register),
            _ => None,
        }
    };
    let (left, right, pairs, left_value, right_value) =
        match pairs_of(&difference) {
            Some(pairs) => (a, b, pairs, first.value, second.value),
            None => (
                b,
                a,
                pairs_of(&Affine::default().minus(difference.clone()))?,
                second.value,
                first.value,
            ),
        };
    let mut row = left.index.clone();
    if row.terms.remove(&counter) != Some(1) || row.constant != 0 {
        return None;
    }
    let terms = row
        .terms
        .iter()
        .map(|(&atom, &coefficient)| (atom, coefficient))
        .collect::<Vec<_>>();
    let [(offset, 1)] = terms.as_slice() else {
        return None;
    };
    let offset = *offset;
    let mut product = Vec::new();
    factors(summary, offset, &mut product);
    let mut expected = vec![
        outer_counter,
        summary.graph.int(2),
        summary.graph.intern(Node::Entry(Bank::Int, pairs)),
    ];
    product.sort();
    expected.sort();
    if product != expected {
        return None;
    }
    let mut input = None;
    let mut coefficients = None;
    for (value, first_coefficient) in [(left_value, 0_i64), (right_value, 2)] {
        let rounded = rounded_bf16(summary, value)?;
        let Node::Binary(Op::FAdd, 32, x, y) =
            summary.graph.node(rounded).clone()
        else {
            return None;
        };
        let mut products = Vec::new();
        for addend in [x, y] {
            let Node::Binary(Op::FMul, 32, u, v) =
                summary.graph.node(addend).clone()
            else {
                return None;
            };
            let mut operands = Vec::new();
            for factor in [u, v] {
                let load = bf16_input(summary, factor)?;
                let Node::Load(_, address) = summary.graph.node(load).clone()
                else {
                    return None;
                };
                operands.push(element(summary, address, 2)?);
            }
            products.push(operands);
        }
        let mut seen = [false; 2];
        for operands in products {
            let [p, q] = operands.as_slice() else {
                return None;
            };
            let (value, coefficient) =
                if p.index == left.index || p.index == right.index {
                    (p, q)
                } else {
                    (q, p)
                };
            let side = if value.index == left.index {
                0
            } else if value.index == right.index {
                1
            } else {
                return None;
            };
            let expected = Affine {
                terms: [(counter, 4)].into_iter().collect(),
                constant: first_coefficient + side as i64,
            };
            if coefficient.index != expected || seen[side] {
                return None;
            }
            seen[side] = true;
            if input.is_some_and(|previous| previous != value.base)
                || coefficients
                    .is_some_and(|previous| previous != coefficient.base)
            {
                return None;
            }
            input = Some(value.base);
            coefficients = Some(coefficient.base);
        }
    }
    let (input, coefficients) = (input?, coefficients?);
    let arrays = BTreeSet::from([input, coefficients, output]);
    let inner_bound = bound(summary, &[usize::from(inner)], &arrays)?;
    let mut outer_arrays = arrays.clone();
    outer_arrays.insert(pairs);
    let groups = bound(summary, &[usize::from(outer)], &outer_arrays)?;
    (inner_bound == pairs).then_some(Kernel::Pairwise {
        input,
        coefficients,
        output,
        pairs,
        groups,
    })
}
