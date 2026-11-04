//! The paths a body takes over every value of its inputs, read the way Yosys
//! reads a design under `sat -prove`, `equiv_simple` and `equiv_status
//! -assert`: each bit of each input is one variable of a binary decision
//! diagram, each integer a vector of diagrams, one per bit, and a walk
//! follows every path of the body, each path under the diagram of the inputs
//! that take it (its guard). A branch on a diagram that both outcomes satisfy
//! splits the path in two, each under its own guard, and the two join again
//! at the block both reach, each value the value of the path whose guard
//! holds, so a block stands reached exactly where some input takes it, and an
//! assertion holds exactly where no input of its path fails it.
//!
//! The walk reads a body of integers, booleans and the tuples, arrays,
//! structs and enums of them, the references between its frames, and the
//! calls of other such bodies. Every other construct on a path some input
//! takes (a foreign function, a pointer cast, a float, a closure environment)
//! leaves the reading open, and so does a reading past its bounds: then the
//! walk answers nothing, and the analysis keeps the paths its own walk reads.

use crate::prelude::*;
use std::rc::Rc;

use rustc_abi::VariantIdx;
use rustc_data_structures::fx::{FxHashMap, FxHashSet};
use rustc_middle::mir::visit::{PlaceContext, Visitor as MirVisitor};
use rustc_middle::mir::{
    AggregateKind, BasicBlock, BinOp, Body, CastKind, ConstOperand, ConstValue, Local, Location,
    NonDivergingIntrinsic, Operand, Place, ProjectionElem, RETURN_PLACE, Rvalue, START_BLOCK,
    StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::{self, Instance, Ty, TyCtxt};
use rustc_span::sym;

use super::monomorphize;

/// The nodes the diagrams of one reading hold at most.
const NODES: usize = 1 << 20;
/// The diagram operations one reading takes at most.
const OPERATIONS: u64 = 1 << 22;
/// The statements and terminators one reading runs at most, over every path.
const STEPS: u64 = 1 << 20;
/// The paths one reading keeps waiting at most.
const PATHS: usize = 1 << 12;
/// The elements of an array the reading holds at most.
const ELEMENTS: u64 = 1 << 12;
/// The input bits of one body the reading takes at most.
const VARIABLES: usize = 1 << 11;
/// The frames of one call chain the reading follows at most.
const FRAMES: usize = 64;
/// The levels of a constant aggregate the reading takes apart at most.
const CONSTANT_DEPTH: u32 = 8;

type Node = u32;
const FALSE: Node = 0;
const TRUE: Node = 1;
/// The variable of the two terminal nodes, below every other variable.
const TERMINAL: u32 = u32::MAX;

/// Reduced ordered binary decision diagrams over the input bits of one body.
struct Diagrams {
    /// The variable, the low child and the high child of each node, the two
    /// terminals first.
    nodes: Vec<(u32, Node, Node)>,
    unique: FxHashMap<(u32, Node, Node), Node>,
    computed: FxHashMap<(Node, Node, Node), Node>,
    operations: u64,
    /// Whether a reading passed `NODES` or `OPERATIONS`: every answer after
    /// that stands void.
    full: bool,
}

impl Diagrams {
    fn new() -> Self {
        Self {
            nodes: vec![(TERMINAL, FALSE, FALSE), (TERMINAL, TRUE, TRUE)],
            unique: FxHashMap::default(),
            computed: FxHashMap::default(),
            operations: 0,
            full: false,
        }
    }

    fn node(&mut self, variable: u32, low: Node, high: Node) -> Node {
        if low == high {
            return low;
        }
        if let Some(&node) = self.unique.get(&(variable, low, high)) {
            return node;
        }
        if self.nodes.len() >= NODES {
            self.full = true;
            return FALSE;
        }
        let node = self.nodes.len() as Node;
        self.nodes.push((variable, low, high));
        self.unique.insert((variable, low, high), node);
        node
    }

    fn variable(&mut self, variable: u32) -> Node {
        self.node(variable, FALSE, TRUE)
    }

    fn top(&self, node: Node) -> u32 {
        self.nodes[node as usize].0
    }

    fn cofactors(&self, node: Node, variable: u32) -> (Node, Node) {
        let (top, low, high) = self.nodes[node as usize];
        if top == variable { (low, high) } else { (node, node) }
    }

    /// `if f { g } else { h }`.
    fn ite(&mut self, f: Node, g: Node, h: Node) -> Node {
        if f == TRUE {
            return g;
        }
        if f == FALSE {
            return h;
        }
        if g == h {
            return g;
        }
        if g == TRUE && h == FALSE {
            return f;
        }
        if self.full {
            return FALSE;
        }
        if let Some(&node) = self.computed.get(&(f, g, h)) {
            return node;
        }
        self.operations += 1;
        if self.operations > OPERATIONS {
            self.full = true;
            return FALSE;
        }
        let variable = self.top(f).min(self.top(g)).min(self.top(h));
        let (f0, f1) = self.cofactors(f, variable);
        let (g0, g1) = self.cofactors(g, variable);
        let (h0, h1) = self.cofactors(h, variable);
        let low = self.ite(f0, g0, h0);
        let high = self.ite(f1, g1, h1);
        let node = self.node(variable, low, high);
        if self.computed.len() >= NODES {
            self.computed.clear();
        }
        self.computed.insert((f, g, h), node);
        node
    }

    fn not(&mut self, f: Node) -> Node {
        self.ite(f, FALSE, TRUE)
    }

    fn and(&mut self, f: Node, g: Node) -> Node {
        self.ite(f, g, FALSE)
    }

    fn or(&mut self, f: Node, g: Node) -> Node {
        self.ite(f, TRUE, g)
    }

    fn xor(&mut self, f: Node, g: Node) -> Node {
        let not_g = self.not(g);
        self.ite(f, not_g, g)
    }

    fn select(&mut self, condition: Node, then: &[Node], otherwise: &[Node]) -> Vec<Node> {
        then.iter().zip(otherwise).map(|(&g, &h)| self.ite(condition, g, h)).collect()
    }

    fn bitwise(
        &mut self,
        a: &[Node],
        b: &[Node],
        op: fn(&mut Self, Node, Node) -> Node,
    ) -> Vec<Node> {
        a.iter().zip(b).map(|(&a, &b)| op(self, a, b)).collect()
    }

    /// `a + b + carry`, wrapped to the width of `a`, and the carry out of
    /// its top bit.
    fn add(&mut self, a: &[Node], b: &[Node], mut carry: Node) -> (Vec<Node>, Node) {
        let mut sum = Vec::with_capacity(a.len());
        for (&a, &b) in a.iter().zip(b) {
            let half = self.xor(a, b);
            sum.push(self.xor(half, carry));
            let either = self.or(b, carry);
            let both = self.and(b, carry);
            carry = self.ite(a, either, both);
        }
        (sum, carry)
    }

    /// `a - b`, wrapped, and the borrow out of its top bit.
    fn sub(&mut self, a: &[Node], b: &[Node]) -> (Vec<Node>, Node) {
        let not_b: Vec<Node> = b.iter().map(|&b| self.not(b)).collect();
        let (difference, carry) = self.add(a, &not_b, TRUE);
        let borrow = self.not(carry);
        (difference, borrow)
    }

    fn neg(&mut self, a: &[Node]) -> Vec<Node> {
        let zero = vec![FALSE; a.len()];
        self.sub(&zero, a).0
    }

    /// `a * b`, wrapped to the width of `a`.
    fn mul(&mut self, a: &[Node], b: &[Node]) -> Vec<Node> {
        let width = a.len();
        let mut product = vec![FALSE; width];
        for (shift, &bit) in b.iter().enumerate().take(width) {
            if bit == FALSE {
                continue;
            }
            let partial: Vec<Node> = (0..width)
                .map(|index| if index < shift { FALSE } else { self.and(a[index - shift], bit) })
                .collect();
            product = self.add(&product, &partial, FALSE).0;
        }
        product
    }

    /// The quotient and the remainder of `a / b` read unsigned, the divisor
    /// above zero (the assertion before each division holds it there).
    fn divide(&mut self, a: &[Node], b: &[Node]) -> (Vec<Node>, Vec<Node>) {
        let width = a.len();
        let mut divisor = b.to_vec();
        divisor.push(FALSE);
        let mut remainder = vec![FALSE; width + 1];
        let mut quotient = vec![FALSE; width];
        for index in (0..width).rev() {
            remainder.pop();
            remainder.insert(0, a[index]);
            let (difference, borrow) = self.sub(&remainder, &divisor);
            let fits = self.not(borrow);
            quotient[index] = fits;
            remainder = self.select(fits, &difference, &remainder);
        }
        remainder.pop();
        (quotient, remainder)
    }

    /// The quotient and the remainder of `a / b` read signed: the quotient
    /// rounds toward zero and the remainder takes the sign of `a`.
    fn divide_signed(&mut self, a: &[Node], b: &[Node]) -> (Vec<Node>, Vec<Node>) {
        let a_negative = *a.last().unwrap_or(&FALSE);
        let b_negative = *b.last().unwrap_or(&FALSE);
        let negated_a = self.neg(a);
        let negated_b = self.neg(b);
        let magnitude_a = self.select(a_negative, &negated_a, a);
        let magnitude_b = self.select(b_negative, &negated_b, b);
        let (quotient, remainder) = self.divide(&magnitude_a, &magnitude_b);
        let differ = self.xor(a_negative, b_negative);
        let negated_quotient = self.neg(&quotient);
        let negated_remainder = self.neg(&remainder);
        (
            self.select(differ, &negated_quotient, &quotient),
            self.select(a_negative, &negated_remainder, &remainder),
        )
    }

    /// `a < b`, or `a <= b` where `or_equal` holds, read unsigned or signed.
    fn less(&mut self, a: &[Node], b: &[Node], signed: bool, or_equal: bool) -> Node {
        let mut below = if or_equal { TRUE } else { FALSE };
        let top = a.len().saturating_sub(1);
        for (index, (&a, &b)) in a.iter().zip(b).enumerate() {
            let differ = self.xor(a, b);
            // The sign bit of a signed value weighs negative.
            let decides = if signed && index == top { a } else { b };
            below = self.ite(differ, decides, below);
        }
        below
    }

    fn equal(&mut self, a: &[Node], b: &[Node]) -> Node {
        let mut equal = TRUE;
        for (&a, &b) in a.iter().zip(b) {
            let differ = self.xor(a, b);
            let same = self.not(differ);
            equal = self.and(equal, same);
        }
        equal
    }

    /// `a` shifted by the low bits of `amount` that address its width, left,
    /// or right with `fill` above.
    fn shift(&mut self, a: &[Node], amount: &[Node], left: bool, fill: Node) -> Vec<Node> {
        let width = a.len();
        let mut value = a.to_vec();
        let mut stage = 0;
        while (1_usize << stage) < width {
            let bit = *amount.get(stage).unwrap_or(&FALSE);
            let distance = 1_usize << stage;
            let moved: Vec<Node> = (0..width)
                .map(|index| {
                    if left {
                        if index >= distance { value[index - distance] } else { FALSE }
                    } else if index + distance < width {
                        value[index + distance]
                    } else {
                        fill
                    }
                })
                .collect();
            value = self.select(bit, &moved, &value);
            stage += 1;
        }
        value
    }

    /// `a` rotated by `amount` modulo its width.
    fn rotate(&mut self, a: &[Node], amount: &[Node], left: bool) -> Vec<Node> {
        let width = a.len();
        let mut value = a.to_vec();
        let mut stage = 0;
        while (1_usize << stage) < width {
            let bit = *amount.get(stage).unwrap_or(&FALSE);
            let distance = 1_usize << stage;
            let moved: Vec<Node> = (0..width)
                .map(|index| {
                    if left {
                        value[(index + width - distance) % width]
                    } else {
                        value[(index + distance) % width]
                    }
                })
                .collect();
            value = self.select(bit, &moved, &value);
            stage += 1;
        }
        value
    }

    /// The ones of `a`, in a value of `width` bits.
    fn count_ones(&mut self, a: &[Node], width: usize) -> Vec<Node> {
        let mut count = vec![FALSE; width];
        for &bit in a {
            let mut one = vec![FALSE; width];
            one[0] = bit;
            count = self.add(&count, &one, FALSE).0;
        }
        count
    }

    /// The zeros of `a` past its highest one (`leading`) or below its lowest
    /// one, in a value of `width` bits.
    fn count_zeros(&mut self, a: &[Node], width: usize, leading: bool) -> Vec<Node> {
        let bits = a.len();
        let mut count = constant(width, bits as u128);
        let order: Vec<usize> =
            if leading { (0..bits).collect() } else { (0..bits).rev().collect() };
        for index in order {
            let zeros = if leading { bits - 1 - index } else { index };
            let at = constant(width, zeros as u128);
            count = self.select(a[index], &at, &count);
        }
        count
    }
}

/// The `width` low bits of `value`.
fn constant(width: usize, value: u128) -> Vec<Node> {
    (0..width)
        .map(|index| if index < 128 && (value >> index) & 1 == 1 { TRUE } else { FALSE })
        .collect()
}

/// Whether `a` and `b` hold settled integers at one place that differ.
fn settled_apart(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Bits(x), Value::Bits(y)) => {
            matches!((known(x), known(y)), (Some(x), Some(y)) if x != y)
        }
        (Value::Fields(x), Value::Fields(y)) | (Value::Variant(_, x), Value::Variant(_, y)) => {
            x.iter().zip(y.iter()).any(|(x, y)| settled_apart(x, y))
        }
        _ => false,
    }
}

/// The integer `bits` holds where every bit stands settled.
fn known(bits: &[Node]) -> Option<u128> {
    if bits.len() > 128 {
        return None;
    }
    bits.iter().rev().try_fold(0_u128, |value, &bit| match bit {
        TRUE => Some(value << 1 | 1),
        FALSE => Some(value << 1),
        _ => None,
    })
}

/// One place inside the value of a local.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Step {
    /// A field of a tuple or a struct, an element of an array, or a field of
    /// the variant the step before names.
    Field(usize),
    /// The fields of one variant of an enum.
    Variant(VariantIdx),
}

/// A place of one frame: the local and the steps into its value.
#[derive(Clone, Eq, PartialEq)]
struct Address {
    frame: usize,
    local: Local,
    steps: Vec<Step>,
}

#[derive(Clone)]
enum Value {
    /// An integer or a boolean, its low bit first; an enum of fieldless
    /// variants whose variant some input decides holds its discriminant.
    Bits(Rc<[Node]>),
    /// The fields of a tuple, a struct or a closure, or the elements of an
    /// array.
    Fields(Rc<[Value]>),
    /// One variant of an enum and its fields.
    Variant(VariantIdx, Rc<[Value]>),
    /// A reference or a raw pointer to a place of a frame.
    Pointer(Rc<Address>),
    Uninit,
}

impl Value {
    fn bits(&self) -> Option<&[Node]> {
        match self {
            Value::Bits(bits) => Some(&bits[..]),
            _ => None,
        }
    }
}

fn bits(nodes: Vec<Node>) -> Value {
    Value::Bits(nodes.into())
}

/// The value of a type of zero bytes.
fn empty() -> Value {
    Value::Fields(Vec::new().into())
}

#[derive(Clone)]
struct Frame<'tcx> {
    instance: Instance<'tcx>,
    body: &'tcx Body<'tcx>,
    locals: Vec<Value>,
    block: BasicBlock,
    statement: usize,
    /// The place of the caller the answer goes to, and the block the caller
    /// resumes at.
    answer: Option<(Address, BasicBlock)>,
}

/// One path of the body: its frames and the inputs that take it.
#[derive(Clone)]
struct Path<'tcx> {
    frames: Vec<Frame<'tcx>>,
    guard: Node,
}

/// The order of the blocks of one body: the place of each block in reverse
/// postorder, and whether a back edge enters it (a loop header).
struct Order {
    places: Vec<u32>,
    headers: Vec<bool>,
}

/// Where a path stands: the place in reverse postorder of the block and the
/// statement of each frame, the root first. The walk runs the path that
/// stands first, so both paths of a branch reach the block they join at
/// before either runs past it.
type Position = Vec<(u32, u32)>;

/// The blocks some input reaches and the assertions every input holds, of
/// each body a reading enters.
pub(super) struct Reached<'tcx> {
    entered: FxHashSet<Instance<'tcx>>,
    blocks: FxHashSet<(Instance<'tcx>, BasicBlock)>,
    /// The assertions some input reaches and every such input holds, and
    /// the assertions some input fails.
    held: FxHashSet<(Instance<'tcx>, BasicBlock)>,
    failed: FxHashSet<(Instance<'tcx>, BasicBlock)>,
}

impl<'tcx> Reached<'tcx> {
    /// Whether some input reaches `block` of `instance`; a body outside the
    /// bodies the reading entered keeps every block.
    pub(super) fn reaches(&self, instance: Instance<'tcx>, block: BasicBlock) -> bool {
        !self.entered.contains(&instance) || self.blocks.contains(&(instance, block))
    }

    /// Whether the assertion that ends `block` of `instance` holds on every
    /// input that reaches it.
    pub(super) fn holds(&self, instance: Instance<'tcx>, block: BasicBlock) -> bool {
        self.held.contains(&(instance, block)) && !self.failed.contains(&(instance, block))
    }
}

/// The locals the places of one statement or terminator index with.
struct IndexLocals(Vec<Local>);

impl<'tcx> MirVisitor<'tcx> for IndexLocals {
    fn visit_place(&mut self, place: &Place<'tcx>, _: PlaceContext, _: Location) {
        for element in place.projection {
            if let ProjectionElem::Index(local) = element {
                self.0.push(local);
            }
        }
    }
}

struct Walk<'tcx> {
    tcx: TyCtxt<'tcx>,
    diagrams: Diagrams,
    steps: u64,
    /// The paths waiting, each with the place it stands at.
    pending: Vec<(Position, Path<'tcx>)>,
    /// Whether the path running entered a block since the walk last read it.
    moved: bool,
    orders: FxHashMap<Instance<'tcx>, Rc<Order>>,
    entered: FxHashSet<Instance<'tcx>>,
    blocks: FxHashSet<(Instance<'tcx>, BasicBlock)>,
    held: FxHashSet<(Instance<'tcx>, BasicBlock)>,
    failed: FxHashSet<(Instance<'tcx>, BasicBlock)>,
}

/// What one step of a path leaves.
enum Next {
    /// The path goes on.
    Continue,
    /// The path ends: it returned from the body, an assertion ends it on every
    /// input that takes it, or it split into the paths now waiting.
    End,
}

/// The paths of `instance` over every value of its arguments, where the
/// reading settles each of them.
pub(super) fn evaluate<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> Option<Reached<'tcx>> {
    if !matches!(instance.def, ty::InstanceKind::Item(_)) || tcx.is_foreign_item(instance.def_id())
    {
        return None;
    }
    if !tcx.is_mir_available(instance.def_id()) {
        return None;
    }
    let body = tcx.instance_mir(instance.def);
    if body.spread_arg.is_some() {
        return None;
    }
    let mut walk = Walk {
        tcx,
        diagrams: Diagrams::new(),
        steps: 0,
        pending: Vec::new(),
        moved: false,
        orders: FxHashMap::default(),
        entered: FxHashSet::default(),
        blocks: FxHashSet::default(),
        held: FxHashSet::default(),
        failed: FxHashSet::default(),
    };
    // Each input bit takes one variable, the bits of every input interleaved
    // by their place (the low bit of each input first), the order that keeps
    // the diagram of a sum, a comparison and an equality of two inputs as
    // wide as the inputs.
    let types: Vec<Ty<'tcx>> = body
        .args_iter()
        .map(|argument| monomorphize(tcx, instance, body.local_decls[argument].ty))
        .collect();
    let mut widths = Vec::new();
    for ty in &types {
        walk.leaves(*ty, &mut widths)?;
    }
    if widths.iter().sum::<usize>() > VARIABLES {
        return None;
    }
    let mut variables: Vec<Vec<Node>> =
        widths.iter().map(|width| Vec::with_capacity(*width)).collect();
    let widest = widths.iter().copied().max().unwrap_or(0);
    let mut next = 0;
    for place in 0..widest {
        for (leaf, width) in widths.iter().enumerate() {
            if place < *width {
                let node = walk.diagrams.variable(next);
                variables[leaf].push(node);
                next += 1;
            }
        }
    }
    let mut leaves = variables.into_iter();
    let mut locals = vec![Value::Uninit; body.local_decls.len()];
    for (argument, ty) in body.args_iter().zip(types) {
        locals[argument.as_usize()] = walk.build(ty, &mut leaves)?;
    }
    walk.entered.insert(instance);
    walk.blocks.insert((instance, START_BLOCK));
    let root = Path {
        frames: vec![Frame {
            instance,
            body,
            locals,
            block: START_BLOCK,
            statement: 0,
            answer: None,
        }],
        guard: TRUE,
    };
    walk.queue(root);
    // The path that stands first runs up to the next block it enters, and
    // every path waiting at the same place joins it there: one path under
    // the union of their guards, each value the value of the path whose
    // guard holds.
    while let Some(index) = walk.first() {
        let (position, mut path) = walk.pending.swap_remove(index);
        walk.join(&position, &mut path)?;
        walk.moved = false;
        loop {
            walk.steps += 1;
            if walk.steps > STEPS || walk.diagrams.full || walk.pending.len() > PATHS {
                return None;
            }
            match walk.step(&mut path)? {
                Next::Continue if std::mem::take(&mut walk.moved) => {
                    walk.queue(path);
                    break;
                }
                Next::Continue => {}
                Next::End => break,
            }
        }
    }
    if walk.diagrams.full {
        return None;
    }
    Some(Reached {
        entered: walk.entered,
        blocks: walk.blocks,
        held: walk.held,
        failed: walk.failed,
    })
}

impl<'tcx> Walk<'tcx> {
    fn env(&self) -> ty::TypingEnv<'tcx> {
        ty::TypingEnv::fully_monomorphized()
    }

    /// The bits of an integer or a boolean of `ty`, and whether it reads
    /// signed.
    fn width(&self, ty: Ty<'tcx>) -> Option<(usize, bool)> {
        let pointer = self.tcx.data_layout.pointer_size().bits() as usize;
        match ty.kind() {
            ty::Bool => Some((1, false)),
            ty::Int(int) => Some((int.bit_width().map_or(pointer, |bits| bits as usize), true)),
            ty::Uint(uint) => Some((uint.bit_width().map_or(pointer, |bits| bits as usize), false)),
            _ => None,
        }
    }

    /// The types of the fields of `ty`, of its variant `variant` for an enum.
    fn field_types(&self, ty: Ty<'tcx>, variant: Option<VariantIdx>) -> Option<Vec<Ty<'tcx>>> {
        match *ty.kind() {
            ty::Tuple(types) => Some(types.to_vec()),
            ty::Array(element, length) => {
                let length = length.try_to_target_usize(self.tcx)?;
                (length <= ELEMENTS).then(|| vec![element; length as usize])
            }
            ty::Adt(definition, args) if !definition.is_union() => {
                let variant = match variant {
                    Some(variant) => variant,
                    None if definition.is_struct() => VariantIdx::ZERO,
                    None => return None,
                };
                let fields = &definition.variants().get(variant)?.fields;
                Some(
                    fields
                        .iter()
                        .map(|field| {
                            self.tcx.normalize_erasing_regions(self.env(), field.ty(self.tcx, args))
                        })
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// The widths of the integers and booleans `ty` holds, in field order.
    fn leaves(&self, ty: Ty<'tcx>, widths: &mut Vec<usize>) -> Option<()> {
        if let Some((width, _)) = self.width(ty) {
            widths.push(width);
            return Some(());
        }
        if matches!(ty.kind(), ty::Adt(definition, _) if !definition.is_struct()) {
            return None;
        }
        for field in self.field_types(ty, None)? {
            self.leaves(field, widths)?;
            if widths.len() > VARIABLES {
                return None;
            }
        }
        Some(())
    }

    /// The value of `ty` whose integers and booleans take the variables
    /// `leaves` hands out, in field order.
    fn build(&self, ty: Ty<'tcx>, leaves: &mut impl Iterator<Item = Vec<Node>>) -> Option<Value> {
        if self.width(ty).is_some() {
            return Some(bits(leaves.next()?));
        }
        let fields = self
            .field_types(ty, None)?
            .into_iter()
            .map(|field| self.build(field, leaves))
            .collect::<Option<Vec<_>>>()?;
        Some(Value::Fields(fields.into()))
    }

    fn enter(&mut self, path: &mut Path<'tcx>, block: BasicBlock) {
        let frame = path.frames.last_mut().unwrap();
        frame.block = block;
        frame.statement = 0;
        self.blocks.insert((frame.instance, block));
        self.moved = true;
    }

    fn order(&mut self, frame: &Frame<'tcx>) -> Rc<Order> {
        self.orders
            .entry(frame.instance)
            .or_insert_with(|| {
                let blocks = &frame.body.basic_blocks;
                let mut places = vec![u32::MAX; blocks.len()];
                for (place, block) in blocks.reverse_postorder().iter().enumerate() {
                    places[block.as_usize()] = place as u32;
                }
                let mut headers = vec![false; blocks.len()];
                for (block, data) in blocks.iter_enumerated() {
                    for successor in data.terminator().successors() {
                        if places[successor.as_usize()] <= places[block.as_usize()] {
                            headers[successor.as_usize()] = true;
                        }
                    }
                }
                Rc::new(Order { places, headers })
            })
            .clone()
    }

    /// Puts `path` among the paths waiting, with the place it stands at.
    fn queue(&mut self, path: Path<'tcx>) {
        let position = path
            .frames
            .iter()
            .map(|frame| {
                let order = self.order(frame);
                (order.places[frame.block.as_usize()], frame.statement as u32)
            })
            .collect();
        self.pending.push((position, path));
    }

    /// The waiting path that stands first.
    fn first(&self) -> Option<usize> {
        self.pending
            .iter()
            .enumerate()
            .min_by(|(_, (a, _)), (_, (b, _))| a.cmp(b))
            .map(|(index, _)| index)
    }

    /// Joins into `path` every waiting path that stands at `position` in the
    /// same frames. At a loop header two paths join where every value one
    /// settles the other settles the same way, so the paths of one iteration
    /// join and the counter of a loop stays settled.
    fn join(&mut self, position: &Position, path: &mut Path<'tcx>) -> Option<()> {
        let header = {
            let frame = path.frames.last().unwrap();
            self.order(frame).headers[frame.block.as_usize()]
        };
        let alike: Vec<usize> = (0..self.pending.len())
            .filter(|index| {
                let (other_position, other) = &self.pending[*index];
                other_position == position
                    && other.frames.len() == path.frames.len()
                    && other.frames.iter().zip(&path.frames).all(|(a, b)| {
                        a.instance == b.instance && a.block == b.block && a.answer == b.answer
                    })
            })
            .collect();
        let others: Vec<(Position, Path<'tcx>)> =
            alike.into_iter().rev().map(|index| self.pending.swap_remove(index)).collect();
        for (other_position, other) in others {
            let apart =
                header
                    && other.frames.iter().zip(&path.frames).any(|(a, b)| {
                        a.locals.iter().zip(&b.locals).any(|(a, b)| settled_apart(a, b))
                    });
            let guard = path.guard;
            let mut frames = Vec::with_capacity(path.frames.len());
            for (mine, theirs) in path.frames.iter().zip(&other.frames) {
                if apart {
                    break;
                }
                let locals = mine
                    .locals
                    .iter()
                    .zip(&theirs.locals)
                    .map(|(a, b)| self.select(guard, a, b))
                    .collect::<Option<Vec<_>>>();
                match locals {
                    Some(locals) => frames.push(locals),
                    None => break,
                }
            }
            if self.diagrams.full {
                return None;
            }
            if frames.len() != path.frames.len() {
                self.pending.push((other_position, other));
                continue;
            }
            path.guard = self.diagrams.or(guard, other.guard);
            for (frame, locals) in path.frames.iter_mut().zip(frames) {
                frame.locals = locals;
            }
        }
        Some(())
    }

    /// The value that reads `a` on the inputs of `guard` and `b` on the
    /// others, where both have one shape. A local one path leaves
    /// uninitialized takes the value of the other, since a body reads a
    /// local only where it initialized it.
    fn select(&mut self, guard: Node, a: &Value, b: &Value) -> Option<Value> {
        Some(match (a, b) {
            (Value::Uninit, other) | (other, Value::Uninit) => other.clone(),
            (Value::Bits(x), Value::Bits(y)) if x.len() == y.len() => {
                if Rc::ptr_eq(x, y) || x == y {
                    a.clone()
                } else {
                    bits(self.diagrams.select(guard, x, y))
                }
            }
            (Value::Fields(x), Value::Fields(y)) if x.len() == y.len() => {
                if Rc::ptr_eq(x, y) {
                    a.clone()
                } else {
                    let fields = x
                        .iter()
                        .zip(y.iter())
                        .map(|(x, y)| self.select(guard, x, y))
                        .collect::<Option<Vec<_>>>()?;
                    Value::Fields(fields.into())
                }
            }
            (Value::Variant(i, x), Value::Variant(j, y)) if i == j && x.len() == y.len() => {
                let fields = x
                    .iter()
                    .zip(y.iter())
                    .map(|(x, y)| self.select(guard, x, y))
                    .collect::<Option<Vec<_>>>()?;
                Value::Variant(*i, fields.into())
            }
            (Value::Pointer(x), Value::Pointer(y)) if x == y => a.clone(),
            _ => return None,
        })
    }

    /// Runs one statement or the terminator of the block a path stands at.
    fn step(&mut self, path: &mut Path<'tcx>) -> Option<Next> {
        let frame = path.frames.last().unwrap();
        let body = frame.body;
        let data = &body.basic_blocks[frame.block];
        let location = Location { block: frame.block, statement_index: frame.statement };
        // An index some input decides splits the path once for each element
        // it names, each path holding the index as a constant.
        let mut indexes = IndexLocals(Vec::new());
        match data.statements.get(frame.statement) {
            Some(statement) => indexes.visit_statement(statement, location),
            None => indexes.visit_terminator(data.terminator(), location),
        }
        for local in indexes.0 {
            let value = frame.locals[local.as_usize()].bits()?;
            if known(value).is_none() {
                let value: Vec<Node> = value.to_vec();
                self.split(path, local, &value)?;
                return Some(Next::End);
            }
        }
        let Some(statement) = data.statements.get(frame.statement) else {
            return self.terminator(path);
        };
        match &statement.kind {
            StatementKind::Assign(assignment) => {
                let (place, rvalue) = &**assignment;
                let value = self.rvalue(path, rvalue)?;
                let address = self.address(path, *place)?;
                self.store(path, &address, value)?;
            }
            StatementKind::SetDiscriminant { place, variant_index } => {
                let address = self.address(path, **place)?;
                let fields = match self.load(path, &address)? {
                    Value::Variant(_, fields) => fields,
                    Value::Uninit => {
                        let ty = self.place_type(path, **place);
                        let count = self.field_types(ty, Some(*variant_index))?.len();
                        vec![Value::Uninit; count].into()
                    }
                    _ => return None,
                };
                self.store(path, &address, Value::Variant(*variant_index, fields))?;
            }
            StatementKind::StorageLive(local) | StatementKind::StorageDead(local) => {
                path.frames.last_mut().unwrap().locals[local.as_usize()] = Value::Uninit;
            }
            StatementKind::Intrinsic(intrinsic) => match &**intrinsic {
                // The walk reads `assume` as an assertion of the body: every
                // input of the path holds it.
                NonDivergingIntrinsic::Assume(operand) => {
                    let condition = self.operand(path, operand)?.bits()?.first().copied()?;
                    let not_condition = self.diagrams.not(condition);
                    if self.diagrams.and(path.guard, not_condition) != FALSE {
                        return None;
                    }
                }
                NonDivergingIntrinsic::CopyNonOverlapping(_) => return None,
            },
            StatementKind::FakeRead(..)
            | StatementKind::PlaceMention(..)
            | StatementKind::AscribeUserType(..)
            | StatementKind::Coverage(..)
            | StatementKind::ConstEvalCounter
            | StatementKind::Nop
            | StatementKind::BackwardIncompatibleDropHint { .. } => {}
            #[allow(unreachable_patterns)]
            _ => return None,
        }
        path.frames.last_mut().unwrap().statement += 1;
        Some(Next::Continue)
    }

    /// Splits `path` over each value `local` holds on some input of it.
    fn split(&mut self, path: &Path<'tcx>, local: Local, value: &[Node]) -> Option<()> {
        let mut remaining = path.guard;
        let mut index = 0_u64;
        while remaining != FALSE {
            if index >= ELEMENTS {
                return None;
            }
            let at = constant(value.len(), index.into());
            let equal = self.diagrams.equal(value, &at);
            let guard = self.diagrams.and(remaining, equal);
            if guard != FALSE {
                let mut taken = path.clone();
                taken.guard = guard;
                taken.frames.last_mut().unwrap().locals[local.as_usize()] = bits(at);
                self.queue(taken);
            }
            let unequal = self.diagrams.not(equal);
            remaining = self.diagrams.and(remaining, unequal);
            index += 1;
            if self.diagrams.full {
                return None;
            }
        }
        Some(())
    }

    fn place_type(&self, path: &Path<'tcx>, place: Place<'tcx>) -> Ty<'tcx> {
        let frame = path.frames.last().unwrap();
        monomorphize(self.tcx, frame.instance, place.ty(&frame.body.local_decls, self.tcx).ty)
    }

    /// The address of `place` in the frame on top of `path`.
    fn address(&self, path: &Path<'tcx>, place: Place<'tcx>) -> Option<Address> {
        let frame = path.frames.last().unwrap();
        let mut address =
            Address { frame: path.frames.len() - 1, local: place.local, steps: Vec::new() };
        for (base, element) in place.iter_projections() {
            match element {
                ProjectionElem::Deref => {
                    let Value::Pointer(target) = self.load(path, &address)? else {
                        return None;
                    };
                    address = (*target).clone();
                }
                ProjectionElem::Field(field, _) => address.steps.push(Step::Field(field.index())),
                ProjectionElem::Index(local) => {
                    let index = known(frame.locals[local.as_usize()].bits()?)?;
                    address.steps.push(Step::Field(usize::try_from(index).ok()?));
                }
                ProjectionElem::ConstantIndex { offset, from_end, .. } => {
                    let ty = monomorphize(
                        self.tcx,
                        frame.instance,
                        base.ty(&frame.body.local_decls, self.tcx).ty,
                    );
                    let ty::Array(_, length) = ty.kind() else {
                        return None;
                    };
                    let length = length.try_to_target_usize(self.tcx)?;
                    let index = if from_end { length.checked_sub(offset)? } else { offset };
                    address.steps.push(Step::Field(usize::try_from(index).ok()?));
                }
                ProjectionElem::Downcast(_, variant) => address.steps.push(Step::Variant(variant)),
                ProjectionElem::OpaqueCast(_) | ProjectionElem::UnwrapUnsafeBinder(_) => {}
                _ => return None,
            }
        }
        Some(address)
    }

    fn load(&self, path: &Path<'tcx>, address: &Address) -> Option<Value> {
        let mut value =
            path.frames.get(address.frame)?.locals.get(address.local.as_usize())?.clone();
        for step in &address.steps {
            value = match (step, value) {
                (Step::Field(index), Value::Fields(fields)) => fields.get(*index)?.clone(),
                (Step::Variant(variant), Value::Variant(held, fields)) if held == *variant => {
                    Value::Fields(fields)
                }
                // A fieldless variant some input decides.
                (Step::Variant(_), Value::Bits(_)) => empty(),
                _ => return None,
            };
        }
        Some(value)
    }

    fn store(&self, path: &mut Path<'tcx>, address: &Address, value: Value) -> Option<()> {
        let frame = path.frames.get(address.frame)?;
        let ty = monomorphize(self.tcx, frame.instance, frame.body.local_decls[address.local].ty);
        let held = frame.locals.get(address.local.as_usize())?;
        let stored = self.put(held, ty, None, &address.steps, value)?;
        path.frames[address.frame].locals[address.local.as_usize()] = stored;
        Some(())
    }

    /// `held` of `ty` (inside the variant `variant`) with the place `steps`
    /// names replaced by `value`.
    fn put(
        &self,
        held: &Value,
        ty: Ty<'tcx>,
        variant: Option<VariantIdx>,
        steps: &[Step],
        value: Value,
    ) -> Option<Value> {
        let Some((step, rest)) = steps.split_first() else {
            return Some(value);
        };
        match *step {
            Step::Variant(target) => {
                let fields = match held {
                    Value::Variant(index, fields) if *index == target => fields.clone(),
                    _ => vec![Value::Uninit; self.field_types(ty, Some(target))?.len()].into(),
                };
                let Value::Fields(fields) =
                    self.put(&Value::Fields(fields), ty, Some(target), rest, value)?
                else {
                    return None;
                };
                Some(Value::Variant(target, fields))
            }
            Step::Field(index) => {
                let types = self.field_types(ty, variant)?;
                let mut fields: Vec<Value> = match held {
                    Value::Fields(fields) => fields.to_vec(),
                    Value::Uninit => vec![Value::Uninit; types.len()],
                    _ => return None,
                };
                let field = fields.get(index)?;
                fields[index] = self.put(field, *types.get(index)?, None, rest, value)?;
                Some(Value::Fields(fields.into()))
            }
        }
    }

    fn operand(&mut self, path: &Path<'tcx>, operand: &Operand<'tcx>) -> Option<Value> {
        match operand {
            Operand::Copy(place) | Operand::Move(place) => {
                let address = self.address(path, *place)?;
                self.load(path, &address)
            }
            Operand::Constant(constant) => self.constant_value(path, constant),
            Operand::RuntimeChecks(checks) => {
                Some(bits(vec![if super::runtime_checks(self.tcx, *checks) {
                    TRUE
                } else {
                    FALSE
                }]))
            }
        }
    }

    fn operand_type(&self, path: &Path<'tcx>, operand: &Operand<'tcx>) -> Ty<'tcx> {
        let frame = path.frames.last().unwrap();
        monomorphize(self.tcx, frame.instance, operand.ty(&frame.body.local_decls, self.tcx))
    }

    fn constant_value(&mut self, path: &Path<'tcx>, operand: &ConstOperand<'tcx>) -> Option<Value> {
        let instance = path.frames.last().unwrap().instance;
        let ty = monomorphize(self.tcx, instance, operand.ty());
        let value = monomorphize(self.tcx, instance, operand.const_);
        if let Some((width, _)) = self.width(ty) {
            return Some(bits(constant(width, value.try_eval_bits(self.tcx, self.env())?)));
        }
        match ty.kind() {
            ty::FnDef(..) => Some(empty()),
            ty::Tuple(..) | ty::Adt(..) | ty::Array(..) => {
                let value = value.eval(self.tcx, self.env(), operand.span).ok()?;
                self.aggregate(value, ty, CONSTANT_DEPTH)
            }
            _ => None,
        }
    }

    /// The value of a constant of `ty`, `depth` levels deep.
    fn aggregate(&self, value: ConstValue, ty: Ty<'tcx>, depth: u32) -> Option<Value> {
        if let Some((width, _)) = self.width(ty) {
            return Some(bits(constant(
                width,
                value.try_to_bits_for_ty(self.tcx, self.env(), ty)?,
            )));
        }
        if depth == 0 {
            return None;
        }
        match ty.kind() {
            ty::Array(_, length) if length.try_to_target_usize(self.tcx)? <= ELEMENTS => {}
            ty::Adt(definition, _)
                if !definition.is_union() && !definition.variants().is_empty() => {}
            ty::Tuple(..) => {}
            _ => return None,
        }
        let contents = self.tcx.try_destructure_mir_constant_for_user_output(value, ty)?;
        let fields = contents
            .fields
            .iter()
            .map(|(field, field_ty)| self.aggregate(*field, *field_ty, depth - 1))
            .collect::<Option<Vec<_>>>()?;
        Some(match (ty.kind(), contents.variant) {
            (ty::Adt(definition, _), Some(variant)) if definition.is_enum() => {
                Value::Variant(variant, fields.into())
            }
            _ => Value::Fields(fields.into()),
        })
    }

    fn rvalue(&mut self, path: &Path<'tcx>, rvalue: &Rvalue<'tcx>) -> Option<Value> {
        match rvalue {
            Rvalue::Use(operand, _) => self.operand(path, operand),
            Rvalue::CopyForDeref(place) => {
                let address = self.address(path, *place)?;
                self.load(path, &address)
            }
            Rvalue::Repeat(operand, count) => {
                let instance = path.frames.last().unwrap().instance;
                let count =
                    monomorphize(self.tcx, instance, *count).try_to_target_usize(self.tcx)?;
                if count > ELEMENTS {
                    return None;
                }
                let value = self.operand(path, operand)?;
                Some(Value::Fields(vec![value; count as usize].into()))
            }
            Rvalue::Ref(_, _, place) | Rvalue::RawPtr(_, place) => {
                Some(Value::Pointer(Rc::new(self.address(path, *place)?)))
            }
            Rvalue::Cast(kind, operand, target) => {
                let instance = path.frames.last().unwrap().instance;
                let target = monomorphize(self.tcx, instance, *target);
                let source = self.operand_type(path, operand);
                let value = self.operand(path, operand)?;
                self.cast(*kind, value, source, target)
            }
            Rvalue::BinaryOp(op, operands) => {
                let (lhs, rhs) = &**operands;
                let ty = self.operand_type(path, lhs);
                let (width, signed) = self.width(ty)?;
                let rhs_ty = self.operand_type(path, rhs);
                self.width(rhs_ty)?;
                let lhs = self.operand(path, lhs)?;
                let rhs = self.operand(path, rhs)?;
                self.binary(*op, lhs.bits()?, rhs.bits()?, width, signed)
            }
            Rvalue::UnaryOp(op, operand) => {
                let value = self.operand(path, operand)?;
                let value = value.bits()?;
                match op {
                    UnOp::Not => {
                        Some(bits(value.iter().map(|&bit| self.diagrams.not(bit)).collect()))
                    }
                    UnOp::Neg => Some(bits(self.diagrams.neg(value))),
                    UnOp::PtrMetadata => None,
                }
            }
            Rvalue::Discriminant(place) => {
                let ty = self.place_type(path, *place);
                let address = self.address(path, *place)?;
                let value = self.load(path, &address)?;
                let discriminant_ty = ty.discriminant_ty(self.tcx);
                let (width, _) = self.width(discriminant_ty)?;
                match value {
                    Value::Variant(variant, _) => {
                        let discriminant = ty.discriminant_for_variant(self.tcx, variant)?;
                        Some(bits(constant(width, discriminant.val)))
                    }
                    Value::Bits(held) if ty.is_enum() && held.len() == width => {
                        Some(Value::Bits(held))
                    }
                    Value::Fields(_) if !ty.is_enum() => Some(bits(constant(width, 0))),
                    _ => None,
                }
            }
            Rvalue::Aggregate(kind, operands) => {
                let fields = operands
                    .iter()
                    .map(|operand| self.operand(path, operand))
                    .collect::<Option<Vec<_>>>()?;
                match **kind {
                    AggregateKind::Array(_) | AggregateKind::Tuple | AggregateKind::Closure(..) => {
                        Some(Value::Fields(fields.into()))
                    }
                    AggregateKind::Adt(def_id, variant, _, _, None) => {
                        let definition = self.tcx.adt_def(def_id);
                        if definition.is_union() {
                            None
                        } else if definition.is_enum() {
                            Some(Value::Variant(variant, fields.into()))
                        } else {
                            Some(Value::Fields(fields.into()))
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn cast(
        &mut self,
        kind: CastKind,
        value: Value,
        source: Ty<'tcx>,
        target: Ty<'tcx>,
    ) -> Option<Value> {
        match kind {
            CastKind::IntToInt => {
                let (from, signed) = self.width(source)?;
                let (to, _) = self.width(target)?;
                let held = value.bits()?;
                if held.len() != from {
                    return None;
                }
                let fill = if signed { *held.last()? } else { FALSE };
                Some(bits((0..to).map(|index| *held.get(index).unwrap_or(&fill)).collect()))
            }
            CastKind::Transmute => {
                let mut memory = Vec::new();
                self.flatten(&value, source, &mut memory)?;
                let mut memory = memory.into_iter();
                let value = self.unflatten(target, &mut memory)?;
                memory.next().is_none().then_some(value)
            }
            CastKind::PtrToPtr => {
                let (ty::Ref(_, from, _) | ty::RawPtr(from, _)) = *source.kind() else {
                    return None;
                };
                let (ty::Ref(_, to, _) | ty::RawPtr(to, _)) = *target.kind() else {
                    return None;
                };
                (from == to && matches!(value, Value::Pointer(_))).then_some(value)
            }
            CastKind::Subtype => Some(value),
            _ => None,
        }
    }

    /// The bits of `value` as memory holds them, the lowest address first: a
    /// little-endian integer, a boolean as one byte and an array element by
    /// element.
    fn flatten(&self, value: &Value, ty: Ty<'tcx>, memory: &mut Vec<Node>) -> Option<()> {
        if self.tcx.data_layout.endian != rustc_abi::Endian::Little {
            return None;
        }
        if let Some((width, _)) = self.width(ty) {
            let held = value.bits()?;
            memory.extend_from_slice(held);
            if width == 1 {
                memory.extend_from_slice(&[FALSE; 7]);
            }
            return Some(());
        }
        let ty::Array(element, _) = *ty.kind() else {
            return None;
        };
        let Value::Fields(fields) = value else {
            return None;
        };
        for field in fields.iter() {
            self.flatten(field, element, memory)?;
        }
        Some(())
    }

    fn unflatten(&self, ty: Ty<'tcx>, memory: &mut impl Iterator<Item = Node>) -> Option<Value> {
        if let Some((width, _)) = self.width(ty) {
            let held: Vec<Node> = memory.take(width.max(8)).collect();
            if held.len() != width.max(8) {
                return None;
            }
            // A boolean reads the low bit of its byte.
            return Some(bits(held[..width].to_vec()));
        }
        let ty::Array(element, length) = *ty.kind() else {
            return None;
        };
        let length = length.try_to_target_usize(self.tcx)?;
        if length > ELEMENTS {
            return None;
        }
        let fields =
            (0..length).map(|_| self.unflatten(element, memory)).collect::<Option<Vec<_>>>()?;
        Some(Value::Fields(fields.into()))
    }

    fn binary(
        &mut self,
        op: BinOp,
        lhs: &[Node],
        rhs: &[Node],
        width: usize,
        signed: bool,
    ) -> Option<Value> {
        let diagrams = &mut self.diagrams;
        if lhs.len() != width {
            return None;
        }
        let same = rhs.len() == width;
        let answer = match op {
            BinOp::Add | BinOp::AddUnchecked if same => bits(diagrams.add(lhs, rhs, FALSE).0),
            BinOp::Sub | BinOp::SubUnchecked if same => bits(diagrams.sub(lhs, rhs).0),
            BinOp::Mul | BinOp::MulUnchecked if same => bits(diagrams.mul(lhs, rhs)),
            BinOp::Div if same => {
                if signed {
                    bits(diagrams.divide_signed(lhs, rhs).0)
                } else {
                    bits(diagrams.divide(lhs, rhs).0)
                }
            }
            BinOp::Rem if same => {
                if signed {
                    bits(diagrams.divide_signed(lhs, rhs).1)
                } else {
                    bits(diagrams.divide(lhs, rhs).1)
                }
            }
            BinOp::BitAnd if same => bits(diagrams.bitwise(lhs, rhs, Diagrams::and)),
            BinOp::BitOr if same => bits(diagrams.bitwise(lhs, rhs, Diagrams::or)),
            BinOp::BitXor if same => bits(diagrams.bitwise(lhs, rhs, Diagrams::xor)),
            // A shift reads the low bits of its amount that address the
            // width, the masked amount of `Shl` and `Shr`.
            BinOp::Shl | BinOp::ShlUnchecked => bits(diagrams.shift(lhs, rhs, true, FALSE)),
            BinOp::Shr | BinOp::ShrUnchecked => {
                let fill = if signed { *lhs.last()? } else { FALSE };
                bits(diagrams.shift(lhs, rhs, false, fill))
            }
            BinOp::Eq if same => bits(vec![diagrams.equal(lhs, rhs)]),
            BinOp::Ne if same => {
                let equal = diagrams.equal(lhs, rhs);
                bits(vec![diagrams.not(equal)])
            }
            BinOp::Lt if same => bits(vec![diagrams.less(lhs, rhs, signed, false)]),
            BinOp::Le if same => bits(vec![diagrams.less(lhs, rhs, signed, true)]),
            BinOp::Gt if same => bits(vec![diagrams.less(rhs, lhs, signed, false)]),
            BinOp::Ge if same => bits(vec![diagrams.less(rhs, lhs, signed, true)]),
            // `Ordering` holds -1, 0 and 1 in an `i8`.
            BinOp::Cmp if same => {
                let less = diagrams.less(lhs, rhs, signed, false);
                let greater = diagrams.less(rhs, lhs, signed, false);
                let ordering = diagrams.select(greater, &constant(8, 1), &constant(8, 0));
                bits(diagrams.select(less, &constant(8, 0xff), &ordering))
            }
            BinOp::AddWithOverflow if same => {
                let (sum, carry) = diagrams.add(lhs, rhs, FALSE);
                let overflow = if signed {
                    let (a, b, s) = (lhs[width - 1], rhs[width - 1], sum[width - 1]);
                    let differ = diagrams.xor(a, b);
                    let agree = diagrams.not(differ);
                    let flipped = diagrams.xor(s, a);
                    diagrams.and(agree, flipped)
                } else {
                    carry
                };
                Value::Fields(vec![bits(sum), bits(vec![overflow])].into())
            }
            BinOp::SubWithOverflow if same => {
                let (difference, borrow) = diagrams.sub(lhs, rhs);
                let overflow = if signed {
                    let (a, b, d) = (lhs[width - 1], rhs[width - 1], difference[width - 1]);
                    let differ = diagrams.xor(a, b);
                    let flipped = diagrams.xor(d, a);
                    diagrams.and(differ, flipped)
                } else {
                    borrow
                };
                Value::Fields(vec![bits(difference), bits(vec![overflow])].into())
            }
            BinOp::MulWithOverflow if same => {
                let extend = |value: &[Node]| -> Vec<Node> {
                    let fill = if signed { value[width - 1] } else { FALSE };
                    (0..2 * width).map(|index| *value.get(index).unwrap_or(&fill)).collect()
                };
                let product = diagrams.mul(&extend(lhs), &extend(rhs));
                let low = product[..width].to_vec();
                let fill = if signed { low[width - 1] } else { FALSE };
                let mut overflow = FALSE;
                for &bit in &product[width..] {
                    let differ = diagrams.xor(bit, fill);
                    overflow = diagrams.or(overflow, differ);
                }
                Value::Fields(vec![bits(low), bits(vec![overflow])].into())
            }
            _ => return None,
        };
        Some(answer)
    }

    /// Runs the terminator of the block a path stands at.
    fn terminator(&mut self, path: &mut Path<'tcx>) -> Option<Next> {
        let frame = path.frames.last().unwrap();
        let instance = frame.instance;
        let block = frame.block;
        let body = frame.body;
        let terminator = body.basic_blocks[block].terminator();
        match &terminator.kind {
            TerminatorKind::Goto { target, .. } => {
                self.enter(path, *target);
                Some(Next::Continue)
            }
            TerminatorKind::SwitchInt { discr, targets } => {
                let value = self.operand(path, discr)?;
                let value = value.bits()?.to_vec();
                if let Some(known) = known(&value) {
                    self.enter(path, targets.target_for_value(known));
                    return Some(Next::Continue);
                }
                let mut remaining = path.guard;
                for (case, target) in targets.iter() {
                    let at = constant(value.len(), case);
                    let equal = self.diagrams.equal(&value, &at);
                    let guard = self.diagrams.and(remaining, equal);
                    if guard != FALSE {
                        let mut taken = path.clone();
                        taken.guard = guard;
                        self.enter(&mut taken, target);
                        self.queue(taken);
                    }
                    let unequal = self.diagrams.not(equal);
                    remaining = self.diagrams.and(remaining, unequal);
                }
                if remaining != FALSE {
                    let mut taken = path.clone();
                    taken.guard = remaining;
                    self.enter(&mut taken, targets.otherwise());
                    self.queue(taken);
                }
                Some(Next::End)
            }
            TerminatorKind::Return => {
                let frame = path.frames.pop().unwrap();
                let Some((address, target)) = frame.answer else {
                    return Some(Next::End);
                };
                let answer = frame.locals[RETURN_PLACE.as_usize()].clone();
                self.store(path, &address, answer)?;
                self.enter(path, target);
                Some(Next::Continue)
            }
            TerminatorKind::Assert { cond, expected, target, .. } => {
                let condition = self.operand(path, cond)?.bits()?.first().copied()?;
                let passes = if *expected { condition } else { self.diagrams.not(condition) };
                let fails = self.diagrams.not(passes);
                if self.diagrams.and(path.guard, fails) != FALSE {
                    self.failed.insert((instance, block));
                } else {
                    self.held.insert((instance, block));
                }
                path.guard = self.diagrams.and(path.guard, passes);
                if path.guard == FALSE {
                    return Some(Next::End);
                }
                self.enter(path, *target);
                Some(Next::Continue)
            }
            TerminatorKind::Drop { place, target, .. } => {
                let ty = self.place_type(path, *place);
                if ty.needs_drop(self.tcx, self.env()) {
                    return None;
                }
                self.enter(path, *target);
                Some(Next::Continue)
            }
            TerminatorKind::Call { func, args, destination, target, .. } => {
                let (def_id, generic_args) = func.const_fn_def()?;
                let generic_args = monomorphize(self.tcx, instance, generic_args);
                let target = (*target)?;
                if self.tcx.is_foreign_item(def_id) {
                    return None;
                }
                let values = args
                    .iter()
                    .map(|argument| self.operand(path, &argument.node))
                    .collect::<Option<Vec<_>>>()?;
                let destination = self.address(path, *destination)?;
                let callee = match self.tcx.intrinsic(def_id) {
                    Some(intrinsic) => {
                        if let Some(answer) =
                            self.intrinsic(path, intrinsic.name, generic_args, &values)
                        {
                            self.store(path, &destination, answer?)?;
                            self.enter(path, target);
                            return Some(Next::Continue);
                        }
                        if intrinsic.must_be_overridden || !self.tcx.is_mir_available(def_id) {
                            return None;
                        }
                        Instance::new_raw(def_id, generic_args)
                    }
                    None => {
                        let callee =
                            Instance::try_resolve(self.tcx, self.env(), def_id, generic_args)
                                .ok()??;
                        if !matches!(
                            callee.def,
                            ty::InstanceKind::Item(_)
                                | ty::InstanceKind::Shim(ty::ShimKind::Clone(..))
                        ) {
                            return None;
                        }
                        callee
                    }
                };
                if path.frames.len() >= FRAMES
                    || self.tcx.is_foreign_item(callee.def_id())
                    || (matches!(callee.def, ty::InstanceKind::Item(_))
                        && !self.tcx.is_mir_available(callee.def_id()))
                {
                    return None;
                }
                let body = self.tcx.instance_mir(callee.def);
                if body.spread_arg.is_some() || values.len() != body.arg_count {
                    return None;
                }
                let mut locals = vec![Value::Uninit; body.local_decls.len()];
                for (argument, value) in body.args_iter().zip(values) {
                    locals[argument.as_usize()] = value;
                }
                self.entered.insert(callee);
                path.frames.push(Frame {
                    instance: callee,
                    body,
                    locals,
                    block: START_BLOCK,
                    statement: 0,
                    answer: Some((destination, target)),
                });
                self.enter(path, START_BLOCK);
                Some(Next::Continue)
            }
            _ => None,
        }
    }

    /// The answer of an intrinsic the walk reads itself: `Some(None)` where
    /// the intrinsic stands outside the walk, and `None` for an intrinsic the
    /// walk reads through its fallback body.
    fn intrinsic(
        &mut self,
        path: &Path<'tcx>,
        name: rustc_span::Symbol,
        args: ty::GenericArgsRef<'tcx>,
        values: &[Value],
    ) -> Option<Option<Value>> {
        let integer = |walk: &Self| args.types().next().and_then(|ty| walk.width(ty));
        let operand = |index: usize| values.get(index).and_then(Value::bits);
        let answer = match name {
            sym::cold_path
            | sym::assert_inhabited
            | sym::assert_zero_valid
            | sym::assert_mem_uninitialized_valid => Some(empty()),
            // Backend constant discovery can answer either boolean. The
            // interval walk retains both branches; this exact walk stays open.
            sym::is_val_statically_known => None,
            sym::saturating_add | sym::saturating_sub => (|| {
                let (width, signed) = integer(self)?;
                let (lhs, rhs) = (operand(0)?, operand(1)?);
                if width == 0 || lhs.len() != width || rhs.len() != width { return None; }
                let add = name == sym::saturating_add;
                let (value, carry) = if add {
                    self.diagrams.add(lhs, rhs, FALSE)
                } else { self.diagrams.sub(lhs, rhs) };
                let (overflow, saturated) = if signed {
                    let sign = lhs[width - 1];
                    let different = self.diagrams.xor(sign, rhs[width - 1]);
                    let possible = if add { self.diagrams.not(different) } else { different };
                    let changed = self.diagrams.xor(sign, value[width - 1]);
                    let overflow = self.diagrams.and(possible, changed);
                    let mut minimum = vec![FALSE; width]; minimum[width - 1] = TRUE;
                    let mut maximum = vec![TRUE; width]; maximum[width - 1] = FALSE;
                    (overflow, self.diagrams.select(sign, &minimum, &maximum))
                } else { (carry, vec![if add { TRUE } else { FALSE }; width]) };
                Some(bits(self.diagrams.select(overflow, &saturated, &value)))
            })(),
            sym::rotate_left | sym::rotate_right => (|| {
                let (width, _) = integer(self)?;
                let value = operand(0)?;
                let amount = operand(1)?;
                (value.len() == width)
                    .then(|| bits(self.diagrams.rotate(value, amount, name == sym::rotate_left)))
            })(),
            sym::ctpop => (|| {
                let value = operand(0)?;
                Some(bits(self.diagrams.count_ones(value, 32)))
            })(),
            sym::ctlz | sym::ctlz_nonzero | sym::cttz | sym::cttz_nonzero => (|| {
                let value = operand(0)?;
                let leading = matches!(name, sym::ctlz | sym::ctlz_nonzero);
                Some(bits(self.diagrams.count_zeros(value, 32, leading)))
            })(),
            sym::bswap => (|| {
                let value = operand(0)?;
                if value.len() % 8 != 0 {
                    return None;
                }
                let swapped: Vec<Node> =
                    value.chunks(8).rev().flat_map(|byte| byte.iter().copied()).collect();
                Some(bits(swapped))
            })(),
            sym::bitreverse => (|| {
                let value = operand(0)?;
                Some(bits(value.iter().rev().copied().collect()))
            })(),
            sym::exact_div | sym::unchecked_div | sym::unchecked_rem => (|| {
                let (width, signed) = integer(self)?;
                let op = if name == sym::unchecked_rem { BinOp::Rem } else { BinOp::Div };
                self.binary(op, operand(0)?, operand(1)?, width, signed)
            })(),
            sym::raw_eq => (|| {
                let ty = args.types().next()?;
                let mut memory = [Vec::new(), Vec::new()];
                for (index, memory) in memory.iter_mut().enumerate() {
                    let Value::Pointer(address) = values.get(index)? else {
                        return None;
                    };
                    let value = self.load(path, address)?;
                    self.flatten(&value, ty, memory)?;
                }
                let [lhs, rhs] = memory;
                (lhs.len() == rhs.len()).then(|| bits(vec![self.diagrams.equal(&lhs, &rhs)]))
            })(),
            _ => return None,
        };
        Some(answer)
    }
}
