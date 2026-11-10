//! Framework operators: one function per reference operator, each one
//! operator row.
//!
//! A model written against PyTorch or ONNX maps onto this module node for
//! node: every reference operator (`mm`, `addmm`, `softmax`, `rsqrt`,
//! `embedding`, `index_put`, `topk`, `where`, `cat`, ...) is one function of
//! the same name, taking its tensors as [`View`]s and its scalars as values,
//! and writing its result into the view it receives. Each function builds
//! one descriptor and executes it ([`Execute`]): on PolyASM that is the
//! operator row's instruction, which the devices answer with their own
//! engines, and on every other target its portable body. The view operations of
//! the reference (`view`, `permute`, `expand`, `slice`, `select`, `unsqueeze`,
//! `squeeze`, `transpose`) are metadata on [`View`], as they are in PyTorch,
//! and stay outside the rows.
//!
//! Arithmetic follows the reference dtypes: a float operator computes in
//! binary32 (binary64 where an operand is binary64) and narrows once into
//! the output encoding with ties to even; integer operators compute exactly;
//! float-to-integer copies truncate toward zero. Sums and means of float
//! tensors accumulate in binary64, in ascending index order.

use super::{
    instruction::Execute,
    kernel::{
        self, AttendDescriptor, CompactDescriptor, ConvertDescriptor,
        FillDescriptor, GatherDescriptor, GemmDescriptor, MapBinaryDescriptor,
        MapTernaryDescriptor, MapUnaryDescriptor, Operand, QuantizeDescriptor,
        RANK, ReduceDescriptor, ScanDescriptor, ScatterDescriptor,
        SelectDescriptor, SoftmaxDescriptor, TopKDescriptor, binary, code,
        fold, form, indexing, outside, role, scalar, scaling, selecting,
        status, ternary, unary,
    },
};

#[cfg(feature = "alloc")]
extern crate alloc as heap;

/// The answer of one operator: the row's status word where it names a
/// fault.
pub type Answer = Result<(), u64>;

fn answered(word: u64) -> Answer {
    if word == status::DONE {
        Ok(())
    } else {
        Err(word)
    }
}

/// The bytes one element of an encoding spans, as a fraction
/// `bytes / elements` (block encodings span whole blocks).
#[must_use]
pub const fn element(encoding: u64) -> (usize, usize) {
    match encoding {
        code::F64 | code::I64 => (8, 1),
        code::F32 | code::I32 => (4, 1),
        code::BF16 | code::F16 | code::I16 => (2, 1),
        code::E2M1 | code::I4 | code::U4 => (1, 2),
        code::Q4_0 => (18, 32),
        code::Q8_0 => (34, 32),
        _ => (1, 1),
    }
}

/// Whether an encoding holds integers or truth values.
#[must_use]
pub const fn integral(encoding: u64) -> bool {
    matches!(
        encoding,
        code::I8
            | code::U8
            | code::I16
            | code::I32
            | code::I64
            | code::BOOL8
            | code::I4
            | code::U4
    )
}

/// One tensor: an address, an encoding and a strided layout over at most
/// [`RANK`] axes, outermost first. Strides count elements and may be zero
/// (a broadcast axis) or negative.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The guest byte address of element `(0, .., 0)`.
    pub address: u64,
    /// The encoding code ([`code`]).
    pub encoding: u64,
    /// How many axes the view names.
    pub rank: usize,
    /// The extent of every axis; axes past the rank hold 1.
    pub extents: [usize; RANK],
    /// The stride of every axis, in elements; axes past the rank hold 0.
    pub strides: [isize; RANK],
}

impl View {
    /// A view of `extents` with `strides` at `address`.
    #[must_use]
    pub fn new(
        address: u64,
        encoding: u64,
        extents: &[usize],
        strides: &[isize],
    ) -> Self {
        let rank = extents.len().min(RANK);
        let mut view = Self {
            address,
            encoding,
            rank,
            extents: [1; RANK],
            strides: [0; RANK],
        };
        view.extents[..rank].copy_from_slice(&extents[..rank]);
        for axis in 0..rank {
            view.strides[axis] = strides.get(axis).copied().unwrap_or(0);
        }
        view
    }

    /// A row-major view of `extents` at `address`.
    #[must_use]
    pub fn dense(address: u64, encoding: u64, extents: &[usize]) -> Self {
        let mut view = Self::new(address, encoding, extents, &[]);
        view.strides = contiguous(&view.extents, view.rank);
        view
    }

    /// The elements of one slice as a rank-one view in `encoding`.
    #[must_use]
    pub fn of<T>(values: &[T], encoding: u64) -> Self {
        let (bytes, elements) = element(encoding);
        let count = core::mem::size_of_val(values) * elements / bytes;
        Self::dense(values.as_ptr() as usize as u64, encoding, &[count])
    }

    /// The elements of one slice the operator writes, as a rank-one view.
    #[must_use]
    pub fn of_mut<T>(values: &mut [T], encoding: u64) -> Self {
        let (bytes, elements) = element(encoding);
        let count = core::mem::size_of_val(values) * elements / bytes;
        Self::dense(values.as_mut_ptr() as usize as u64, encoding, &[count])
    }

    /// The binary32 elements of one slice.
    #[must_use]
    pub fn f32(values: &[f32]) -> Self {
        Self::of(values, code::F32)
    }

    /// The binary32 elements of one slice the operator writes.
    #[must_use]
    pub fn f32_mut(values: &mut [f32]) -> Self {
        Self::of_mut(values, code::F32)
    }

    /// This storage at element `offset` with `extents` and `strides`: the
    /// storage, offset and stride triple of a reference tensor.
    #[must_use]
    pub fn strided(
        self,
        offset: usize,
        extents: &[usize],
        strides: &[isize],
    ) -> Self {
        let (bytes, elements) = element(self.encoding);
        Self::new(
            self.address + (offset * bytes / elements) as u64,
            self.encoding,
            extents,
            strides,
        )
    }

    /// The first elements of this storage, row-major over `extents`.
    #[must_use]
    pub fn shape(self, extents: &[usize]) -> Self {
        let mut view = Self::new(self.address, self.encoding, extents, &[]);
        view.strides = contiguous(&view.extents, view.rank);
        view
    }

    /// The extents as a slice.
    #[must_use]
    pub fn sizes(&self) -> &[usize] {
        &self.extents[..self.rank]
    }

    /// How many elements the view names.
    #[must_use]
    pub fn count(&self) -> usize {
        self.sizes().iter().product()
    }

    /// Whether the view walks its elements in dense row-major order.
    #[must_use]
    pub fn is_contiguous(&self) -> bool {
        let expected = contiguous(&self.extents, self.rank);
        (0..self.rank).all(|axis| {
            self.extents[axis] == 1 || self.strides[axis] == expected[axis]
        })
    }

    /// `view`/`reshape` of a row-major view.
    #[must_use]
    pub fn view(self, extents: &[usize]) -> Self {
        self.shape(extents)
    }

    /// The axes in the order `order` names.
    #[must_use]
    pub fn permute(self, order: &[usize]) -> Self {
        let mut view = self;
        for (axis, &from) in order.iter().enumerate().take(self.rank) {
            view.extents[axis] = self.extents[from];
            view.strides[axis] = self.strides[from];
        }
        view
    }

    /// Axes `a` and `b` exchanged.
    #[must_use]
    pub fn transpose(self, a: usize, b: usize) -> Self {
        let mut view = self;
        view.extents.swap(a, b);
        view.strides.swap(a, b);
        view
    }

    /// Broadcast to `extents`, aligned at the innermost axis: new outer axes
    /// and axes of extent one repeat with stride zero.
    #[must_use]
    pub fn expand(self, extents: &[usize]) -> Self {
        let rank = extents.len().min(RANK);
        let lead = rank.saturating_sub(self.rank);
        let mut view = Self {
            rank,
            extents: [1; RANK],
            strides: [0; RANK],
            ..self
        };
        for axis in 0..rank {
            view.extents[axis] = extents[axis];
            if axis >= lead {
                let from = axis - lead;
                view.strides[axis] =
                    if self.extents[from] == 1 && extents[axis] != 1 {
                        0
                    } else {
                        self.strides[from]
                    };
            }
        }
        view
    }

    /// Elements `start, start + step, ..` below `end` of axis `axis`.
    #[must_use]
    pub fn slice(
        self,
        axis: usize,
        start: usize,
        end: usize,
        step: usize,
    ) -> Self {
        let mut view = self.offset_by(self.strides[axis] * start as isize);
        let step = step.max(1);
        view.extents[axis] = end
            .min(self.extents[axis])
            .saturating_sub(start)
            .div_ceil(step);
        view.strides[axis] = self.strides[axis] * step as isize;
        view
    }

    /// Element `index` of axis `axis`, the axis removed.
    #[must_use]
    pub fn select(self, axis: usize, index: usize) -> Self {
        let mut view = self.offset_by(self.strides[axis] * index as isize);
        for at in axis..self.rank.saturating_sub(1) {
            view.extents[at] = view.extents[at + 1];
            view.strides[at] = view.strides[at + 1];
        }
        view.rank -= 1;
        view.extents[view.rank] = 1;
        view.strides[view.rank] = 0;
        view
    }

    /// A new axis of extent one before axis `axis`.
    #[must_use]
    pub fn unsqueeze(self, axis: usize) -> Self {
        let mut view = self;
        for at in (axis..self.rank).rev() {
            view.extents[at + 1] = view.extents[at];
            view.strides[at + 1] = view.strides[at];
        }
        view.extents[axis] = 1;
        view.strides[axis] = 0;
        view.rank += 1;
        view
    }

    /// Axis `axis` removed where its extent is one.
    #[must_use]
    pub fn squeeze(self, axis: usize) -> Self {
        if self.extents[axis] == 1 {
            self.select(axis, 0)
        } else {
            self
        }
    }

    /// The view with outer axes of extent one up to `rank` axes.
    #[must_use]
    pub fn lifted(self, rank: usize) -> Self {
        let mut view = self;
        while view.rank < rank {
            view = view.unsqueeze(0);
        }
        view
    }

    fn offset_by(self, elements: isize) -> Self {
        let (bytes, per) = element(self.encoding);
        Self {
            address: (self.address as i64
                + (elements * bytes as isize / per as isize) as i64)
                as u64,
            ..self
        }
    }

    /// Axis `axis` moved to the innermost place.
    fn innermost(self, axis: usize) -> Self {
        let mut order = [0_usize; RANK];
        let mut at = 0;
        for from in 0..self.rank {
            if from != axis {
                order[at] = from;
                at += 1;
            }
        }
        order[at] = axis;
        self.permute(&order[..self.rank])
    }

    /// The operand record of this view.
    fn operand(&self, role: u64) -> Operand {
        let mut extents = [0_u64; RANK];
        let mut strides = [0_i64; RANK];
        for axis in 0..self.rank {
            extents[axis] = self.extents[axis] as u64;
            strides[axis] = self.strides[axis] as i64;
        }
        Operand::strided(
            self.address,
            self.encoding,
            &extents[..self.rank],
            &strides[..self.rank],
            role,
        )
    }

    fn read(&self) -> Operand {
        self.operand(role::READ)
    }

    fn write(&self) -> Operand {
        self.operand(role::WRITE)
    }
}

fn contiguous(extents: &[usize; RANK], rank: usize) -> [isize; RANK] {
    let mut strides = [0_isize; RANK];
    let mut step = 1_isize;
    for axis in (0..rank).rev() {
        strides[axis] = step;
        step *= extents[axis] as isize;
    }
    strides
}

/// One scalar held in memory for an operand slot, as binary64.
struct Held([f64; 1]);

impl Held {
    fn view(&self, out: &View) -> View {
        View::new(self.0.as_ptr() as usize as u64, code::F64, &[], &[])
            .expand(out.sizes())
    }
}

// ---------------------------------------------------------------------------
// Elementwise.
// ---------------------------------------------------------------------------

/// `out = op(x)` for one [`unary`] op code and its two scalar attributes.
#[inline(always)]
pub fn map(out: View, x: View, op: u64, first: f64, second: f64) -> Answer {
    let x = x.lifted(out.rank);
    let mut operands = [Operand::ABSENT; 3];
    operands[0] = x.read();
    operands[1] = out.write();
    answered(Execute::execute(&MapUnaryDescriptor::new(
        operands,
        [op, scalar(first), scalar(second)],
    )))
}

macro_rules! unaries {
    ($($(#[$doc:meta])* $name:ident => $op:expr;)+) => {
        $(
            $(#[$doc])*
            #[inline(always)]
            pub fn $name(out: View, x: View) -> Answer {
                map(out, x, $op, 0.0, 0.0)
            }
        )+
    };
}

unaries! {
    /// `neg`.
    neg => unary::NEG;
    /// `abs`.
    abs => unary::ABS;
    /// `exp`.
    exp => unary::EXP;
    /// `log`.
    log => unary::LOG;
    /// `sqrt`.
    sqrt => unary::SQRT;
    /// `rsqrt`: `1 / sqrt(x)`.
    rsqrt => unary::RSQRT;
    /// `reciprocal`.
    reciprocal => unary::RECIPROCAL;
    /// `sigmoid`: `1 / (1 + exp(-x))`.
    sigmoid => unary::SIGMOID;
    /// `silu`: `x / (1 + exp(-x))`.
    silu => unary::SILU;
    /// `tanh`.
    tanh => unary::TANH;
    /// `erf`.
    erf => unary::ERF;
    /// `sin`.
    sin => unary::SIN;
    /// `cos`.
    cos => unary::COS;
    /// `relu`.
    relu => unary::RELU;
    /// `floor`.
    floor => unary::FLOOR;
    /// `ceil`.
    ceil => unary::CEIL;
    /// `round`, ties to even.
    round => unary::ROUND_EVEN;
    /// `trunc`.
    trunc => unary::TRUNC;
    /// `sign`.
    sign => unary::SIGN;
    /// `square`.
    square => unary::SQUARE;
    /// `logical_not`.
    logical_not => unary::NOT;
    /// `bitwise_not` (`logical_not` over truth values).
    bitwise_not => unary::NOT;
}

/// `gelu`, through the error function or its tanh approximation.
#[inline(always)]
pub fn gelu(out: View, x: View, tanh: bool) -> Answer {
    map(
        out,
        x,
        if tanh {
            unary::GELU_TANH
        } else {
            unary::GELU_ERF
        },
        0.0,
        0.0,
    )
}

/// `pow(x, exponent)` with a scalar exponent.
#[inline(always)]
pub fn pow_scalar(out: View, x: View, exponent: f64) -> Answer {
    map(out, x, unary::POW_SCALAR, exponent, 0.0)
}

/// `clamp(x, low, high)`; each bound given limits its side.
#[inline(always)]
pub fn clamp(
    out: View,
    x: View,
    low: Option<f64>,
    high: Option<f64>,
) -> Answer {
    map(
        out,
        x,
        unary::CLAMP,
        low.unwrap_or(f64::NAN),
        high.unwrap_or(f64::NAN),
    )
}

/// `other - alpha · x` for a scalar `other` (`rsub`).
#[inline(always)]
pub fn rsub_scalar(out: View, x: View, other: f64, alpha: f64) -> Answer {
    map(out, x, unary::AFFINE, -alpha, other)
}

/// `out = a op b` for one [`binary`] op code; `b` absent takes `constant`.
#[inline(always)]
pub fn zip(
    out: View,
    a: View,
    b: Option<View>,
    op: u64,
    constant: f64,
    alpha: f64,
) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = a.lifted(out.rank).read();
    if let Some(b) = b {
        operands[1] = b.lifted(out.rank).read();
    }
    operands[2] = out.write();
    let alpha = if alpha == 1.0 { 0 } else { scalar(alpha) };
    answered(Execute::execute(&MapBinaryDescriptor::new(
        operands,
        [op, scalar(constant), alpha],
    )))
}

macro_rules! binaries {
    ($($(#[$doc:meta])* $name:ident, $scalar:ident => $op:expr;)+) => {
        $(
            $(#[$doc])*
            #[inline(always)]
            pub fn $name(out: View, a: View, b: View) -> Answer {
                zip(out, a, Some(b), $op, 0.0, 1.0)
            }

            $(#[$doc])*
            /// The second operand is a scalar.
            #[inline(always)]
            pub fn $scalar(out: View, a: View, b: f64) -> Answer {
                zip(out, a, None, $op, b, 1.0)
            }
        )+
    };
}

binaries! {
    /// `mul`.
    mul, mul_scalar => binary::MUL;
    /// `div`.
    div, div_scalar => binary::DIV;
    /// `maximum`.
    maximum, maximum_scalar => binary::MAX;
    /// `minimum`.
    minimum, minimum_scalar => binary::MIN;
    /// `pow`.
    pow, pow_tensor_scalar => binary::POW;
    /// `remainder`.
    remainder, remainder_scalar => binary::REMAINDER;
    /// `floor_divide`.
    floor_divide, floor_divide_scalar => binary::FLOOR_DIVIDE;
    /// `eq`.
    eq, eq_scalar => binary::EQ;
    /// `ne`.
    ne, ne_scalar => binary::NE;
    /// `lt`.
    lt, lt_scalar => binary::LT;
    /// `le`.
    le, le_scalar => binary::LE;
    /// `gt`.
    gt, gt_scalar => binary::GT;
    /// `ge`.
    ge, ge_scalar => binary::GE;
    /// `bitwise_and` (`logical_and` over truth values).
    bitwise_and, bitwise_and_scalar => binary::AND;
    /// `bitwise_or` (`logical_or` over truth values).
    bitwise_or, bitwise_or_scalar => binary::OR;
    /// `bitwise_xor`.
    bitwise_xor, bitwise_xor_scalar => binary::XOR;
}

/// `a + alpha · b`.
#[inline(always)]
pub fn add(out: View, a: View, b: View, alpha: f64) -> Answer {
    zip(out, a, Some(b), binary::ADD, 0.0, alpha)
}

/// `a + alpha · b` for a scalar `b`.
#[inline(always)]
pub fn add_scalar(out: View, a: View, b: f64, alpha: f64) -> Answer {
    zip(out, a, None, binary::ADD, b, alpha)
}

/// `a - alpha · b`.
#[inline(always)]
pub fn sub(out: View, a: View, b: View, alpha: f64) -> Answer {
    zip(out, a, Some(b), binary::SUB, 0.0, alpha)
}

/// `a - alpha · b` for a scalar `b`.
#[inline(always)]
pub fn sub_scalar(out: View, a: View, b: f64, alpha: f64) -> Answer {
    zip(out, a, None, binary::SUB, b, alpha)
}

/// `where(condition, a, b)`.
#[inline(always)]
pub fn where_(out: View, condition: View, a: View, b: View) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = condition.lifted(out.rank).read();
    operands[1] = a.lifted(out.rank).read();
    operands[2] = b.lifted(out.rank).read();
    operands[3] = out.write();
    answered(Execute::execute(&SelectDescriptor::new(operands, [])))
}

/// `where(condition, a, b)` for a scalar `b`.
#[inline(always)]
pub fn where_scalar_other(
    out: View,
    condition: View,
    a: View,
    b: f64,
) -> Answer {
    let held = Held([b]);
    where_(out, condition, a, held.view(&out))
}

/// `where(condition, a, b)` for a scalar `a`.
#[inline(always)]
pub fn where_scalar_self(
    out: View,
    condition: View,
    a: f64,
    b: View,
) -> Answer {
    let held = Held([a]);
    where_(out, condition, held.view(&out), b)
}

/// `where(condition, a, b)` for scalars `a` and `b`.
#[inline(always)]
pub fn where_scalars(out: View, condition: View, a: f64, b: f64) -> Answer {
    let (first, second) = (Held([a]), Held([b]));
    where_(out, condition, first.view(&out), second.view(&out))
}

// ---------------------------------------------------------------------------
// Ternary elementwise.
// ---------------------------------------------------------------------------

/// One binary32 scalar held in memory for an operand slot.
struct HeldSingle([f32; 1]);

impl HeldSingle {
    fn view(&self, out: &View) -> View {
        View::new(self.0.as_ptr() as usize as u64, code::F32, &[], &[])
            .expand(out.sizes())
    }
}

/// `out = op(a, b, c)` for one [`ternary`] op code and its scalar `value`.
#[inline(always)]
pub fn map_ternary(
    out: View,
    a: View,
    b: View,
    c: View,
    op: u64,
    value: f64,
) -> Answer {
    let mut operands = [Operand::ABSENT; 5];
    operands[0] = a.lifted(out.rank).read();
    operands[1] = b.lifted(out.rank).read();
    operands[2] = c.lifted(out.rank).read();
    operands[3] = out.write();
    let value = if value == 1.0 { 0 } else { scalar(value) };
    answered(Execute::execute(&MapTernaryDescriptor::new(
        operands,
        [op, value, 0],
    )))
}

/// `fma(a, b, c)`: `a·b + c` rounded once.
#[inline(always)]
pub fn fma(out: View, a: View, b: View, c: View) -> Answer {
    map_ternary(out, a, b, c, ternary::FMA, 1.0)
}

/// `addcmul(input, tensor1, tensor2, value)`: `input + value·tensor1·tensor2`.
#[inline(always)]
pub fn addcmul(
    out: View,
    input: View,
    tensor1: View,
    tensor2: View,
    value: f64,
) -> Answer {
    map_ternary(out, tensor1, tensor2, input, ternary::MUL_ADD, value)
}

/// `addcdiv(input, tensor1, tensor2, value)`: `input + value·tensor1/tensor2`.
#[inline(always)]
pub fn addcdiv(
    out: View,
    input: View,
    tensor1: View,
    tensor2: View,
    value: f64,
) -> Answer {
    map_ternary(out, tensor1, tensor2, input, ternary::MUL_DIV, value)
}

/// `lerp(start, end, weight)` with a tensor weight.
#[inline(always)]
pub fn lerp(out: View, start: View, end: View, weight: View) -> Answer {
    map_ternary(out, start, end, weight, ternary::LERP, 1.0)
}

/// `lerp(start, end, weight)` with a scalar weight.
#[inline(always)]
pub fn lerp_scalar(out: View, start: View, end: View, weight: f64) -> Answer {
    let held = HeldSingle([weight as f32]);
    map_ternary(out, start, end, held.view(&out), ternary::LERP, 1.0)
}

/// `clamp(x, min, max)` with tensor bounds (`clamp.Tensor`).
#[inline(always)]
pub fn clamp_tensor(out: View, x: View, min: View, max: View) -> Answer {
    map_ternary(out, x, min, max, ternary::CLAMP, 1.0)
}

/// `clamp_min(x, min)` with a tensor bound (`clamp.Tensor` with `max`
/// absent).
#[inline(always)]
pub fn clamp_min_tensor(out: View, x: View, min: View) -> Answer {
    let held = HeldSingle([f32::INFINITY]);
    map_ternary(out, x, min, held.view(&out), ternary::CLAMP, 1.0)
}

/// `clamp_max(x, max)` with a tensor bound (`clamp.Tensor` with `min`
/// absent).
#[inline(always)]
pub fn clamp_max_tensor(out: View, x: View, max: View) -> Answer {
    let held = HeldSingle([f32::NEG_INFINITY]);
    map_ternary(out, x, held.view(&out), max, ternary::CLAMP, 1.0)
}

/// `copy`: every element of `x`, broadcast to `out`, in `out`'s encoding;
/// a float written into an integer truncates toward zero (`_to_copy`,
/// `clone`, `contiguous`, `copy_`, a materialised `reshape`).
#[inline(always)]
pub fn copy(out: View, x: View) -> Answer {
    let x = x.lifted(out.rank);
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = x.read();
    operands[1] = if integral(out.encoding) && !integral(x.encoding) {
        out.write().truncating()
    } else {
        out.write()
    };
    answered(Execute::execute(&ConvertDescriptor::new(operands, [0])))
}

/// `full`: every element `value`.
#[inline(always)]
pub fn full(out: View, value: f64) -> Answer {
    fill(out, form::CONSTANT, value, 0.0)
}

/// `arange`: `start + i · step` in row-major order.
#[inline(always)]
pub fn arange(out: View, start: f64, step: f64) -> Answer {
    fill(out, form::SEQUENCE, start, step)
}

#[inline(always)]
fn fill(out: View, shape: u64, start: f64, step: f64) -> Answer {
    let operands = [out.write()];
    answered(Execute::execute(&FillDescriptor::new(
        operands,
        [shape, scalar(start), scalar(step)],
    )))
}

/// `cat(parts, axis)`: each part copied into its run of `out` along `axis`.
#[inline(always)]
pub fn cat(out: View, parts: &[View], axis: usize) -> Answer {
    let mut start = 0;
    for part in parts {
        let extent = part.extents[axis];
        if extent == 0 || part.count() == 0 {
            continue;
        }
        copy(out.slice(axis, start, start + extent, 1), *part)?;
        start += extent;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Matrix products.
// ---------------------------------------------------------------------------

/// `out = alpha · (a @ b) + bias` over the innermost two axes, every outer
/// axis a batch (extent one broadcasts); binary32 sums in ascending depth.
#[inline(always)]
pub fn gemm(
    out: View,
    a: View,
    b: View,
    bias: Option<View>,
    alpha: f64,
) -> Answer {
    let rank = out.rank.max(a.rank).max(b.rank).max(2);
    let mut operands = [Operand::ABSENT; 8];
    operands[0] = a.lifted(rank).read();
    operands[1] = b.lifted(rank).read();
    operands[2] = out.lifted(rank).write();
    if let Some(bias) = bias {
        operands[3] = bias.lifted(rank).read();
    }
    let alpha = if alpha == 1.0 { 0 } else { scalar(alpha) };
    answered(Execute::execute(&GemmDescriptor::new(operands, [alpha, 0])))
}

/// `a @ b` where `b` holds block-scaled elements (an E2M1, FP8 or integer
/// encoding) whose scales `scale` holds over the same axes, one scale per
/// block of `b.extents / scale.extents` elements: the matrix a reference
/// dequantises before its product.
#[inline(always)]
pub fn mm_scaled(out: View, a: View, b: View, scale: View) -> Answer {
    let rank = out.rank.max(a.rank).max(b.rank).max(2);
    let mut operands = [Operand::ABSENT; 8];
    operands[0] = a.lifted(rank).read();
    operands[1] = b.lifted(rank).read().scaled(4);
    operands[2] = out.lifted(rank).write();
    operands[4] = scale.lifted(rank).read();
    answered(Execute::execute(&GemmDescriptor::new(operands, [0, 0])))
}

/// `mm`: `[M, K] @ [K, N]`.
#[inline(always)]
pub fn mm(out: View, a: View, b: View) -> Answer {
    gemm(out, a, b, None, 1.0)
}

/// `_int_mm`: integer factors into an integer `out`, every sum exact (the
/// INT8 matrix product of a tensor unit).
#[inline(always)]
pub fn int_mm(out: View, a: View, b: View) -> Answer {
    gemm(out, a, b, None, 1.0)
}

/// `a @ b` where `b` holds asymmetric block-quantised elements (AWQ, GPTQ,
/// ONNX `MatMulNBits`): each element reads `(code − zero) · scale`, `scale`
/// and `zero` blocked over the same axes as `b`.
#[inline(always)]
pub fn mm_quantized(
    out: View,
    a: View,
    b: View,
    scale: View,
    zero: View,
) -> Answer {
    let rank = out.rank.max(a.rank).max(b.rank).max(2);
    let mut operands = [Operand::ABSENT; 8];
    operands[0] = a.lifted(rank).read();
    operands[1] = b.lifted(rank).read().scaled(4).zeroed(5);
    operands[2] = out.lifted(rank).write();
    operands[4] = scale.lifted(rank).read();
    operands[5] = zero.lifted(rank).read();
    answered(Execute::execute(&GemmDescriptor::new(operands, [0, 0])))
}

/// `bmm`: `[B, M, K] @ [B, K, N]`.
#[inline(always)]
pub fn bmm(out: View, a: View, b: View) -> Answer {
    gemm(out, a, b, None, 1.0)
}

/// `matmul` of operands of rank two or more, outer axes broadcast.
#[inline(always)]
pub fn matmul(out: View, a: View, b: View) -> Answer {
    gemm(out, a, b, None, 1.0)
}

/// `addmm`: `beta · bias + alpha · (a @ b)`.
#[inline(always)]
pub fn addmm(
    out: View,
    bias: View,
    a: View,
    b: View,
    beta: f64,
    alpha: f64,
) -> Answer {
    if beta == 0.0 {
        return gemm(out, a, b, None, alpha);
    }
    if beta == 1.0 {
        return gemm(out, a, b, Some(bias), alpha);
    }
    gemm(out, a, b, None, alpha)?;
    zip(out, out, Some(bias), binary::ADD, 0.0, beta)
}

/// `linear`: `x @ weightᵀ + bias` with `weight` stored `[out, in]`.
#[inline(always)]
pub fn linear(out: View, x: View, weight: View, bias: Option<View>) -> Answer {
    gemm(out, x, weight.transpose(0, 1), bias, 1.0)
}

// ---------------------------------------------------------------------------
// Reductions.
// ---------------------------------------------------------------------------

/// The axes bitmask and the output view at the input's rank: reduced axes
/// of extent one, for either `keepdim`.
#[inline(always)]
fn reduced(out: View, x: View, axes: &[usize], keep: bool) -> (u64, View) {
    let mut mask = 0_u64;
    for &axis in axes {
        mask |= 1 << axis;
    }
    if axes.is_empty() {
        mask = (1 << x.rank) - 1;
    }
    let mut y = View {
        rank: x.rank,
        extents: [1; RANK],
        strides: [0; RANK],
        ..out
    };
    let mut from = 0;
    for axis in 0..x.rank {
        if mask >> axis & 1 == 1 {
            if keep {
                from += 1;
            }
            continue;
        }
        y.extents[axis] = x.extents[axis];
        y.strides[axis] = out.strides[from];
        from += 1;
    }
    (mask, y)
}

#[inline(always)]
fn reduce_into(y: View, x: View, mask: u64, op: u64) -> Answer {
    let mut operands = [Operand::ABSENT; 2];
    operands[0] = x.read();
    operands[1] = y.write();
    answered(Execute::execute(&ReduceDescriptor::new(
        operands,
        [op, mask],
    )))
}

/// One fold over `axes` (every axis where empty) into `out`.
#[inline(always)]
pub fn fold(out: View, x: View, axes: &[usize], keep: bool, op: u64) -> Answer {
    let (mask, y) = reduced(out, x, axes, keep);
    reduce_into(y, x, mask, op)
}

/// A sum or mean of a float tensor: binary64 sums, narrowed once.
#[inline(always)]
fn accumulated(
    out: View,
    x: View,
    axes: &[usize],
    keep: bool,
    op: u64,
) -> Answer {
    let (mask, y) = reduced(out, x, axes, keep);
    #[cfg(feature = "alloc")]
    if !integral(x.encoding) && out.encoding != code::F64 {
        let count = y.count();
        let mut sums = heap::vec![0.0_f64; count];
        let wide = View::dense(
            sums.as_mut_ptr() as usize as u64,
            code::F64,
            y.sizes(),
        );
        reduce_into(wide, x, mask, op)?;
        return copy(y, wide);
    }
    reduce_into(y, x, mask, op)
}

/// `sum` over `axes`.
#[inline(always)]
pub fn sum(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    accumulated(out, x, axes, keep, fold::SUM)
}

/// `mean` over `axes`.
#[inline(always)]
pub fn mean(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    accumulated(out, x, axes, keep, fold::MEAN)
}

/// `prod` over `axes`.
#[inline(always)]
pub fn prod(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::PROD)
}

/// `amax` over `axes`.
#[inline(always)]
pub fn amax(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::MAX)
}

/// `amin` over `axes`.
#[inline(always)]
pub fn amin(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::MIN)
}

/// `any` over `axes`.
#[inline(always)]
pub fn any(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::ANY)
}

/// `all` over `axes`.
#[inline(always)]
pub fn all(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::ALL)
}

/// `argmax` over `axes` (the first index of the largest).
#[inline(always)]
pub fn argmax(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::ARG_MAX)
}

/// `argmin` over `axes` (the first index of the smallest).
#[inline(always)]
pub fn argmin(out: View, x: View, axes: &[usize], keep: bool) -> Answer {
    fold(out, x, axes, keep, fold::ARG_MIN)
}

/// `max.dim`: the largest value of axis `axis` and its first index.
#[inline(always)]
pub fn max_dim(
    values: View,
    indices: View,
    x: View,
    axis: usize,
    keep: bool,
) -> Answer {
    fold(values, x, &[axis], keep, fold::MAX)?;
    fold(indices, x, &[axis], keep, fold::ARG_MAX)
}

/// `min.dim`: the smallest value of axis `axis` and its first index.
#[inline(always)]
pub fn min_dim(
    values: View,
    indices: View,
    x: View,
    axis: usize,
    keep: bool,
) -> Answer {
    fold(values, x, &[axis], keep, fold::MIN)?;
    fold(indices, x, &[axis], keep, fold::ARG_MIN)
}

/// `softmax` over axis `axis`, or `log_softmax` where `log`.
#[inline(always)]
pub fn softmax(out: View, x: View, axis: usize, log: bool) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = x.innermost(axis).read();
    operands[3] = out.innermost(axis).write();
    answered(Execute::execute(&SoftmaxDescriptor::new(
        operands,
        [0, 0, u64::from(log)],
    )))
}

/// `topk`: the `k` largest (or smallest) of axis `axis`, ties to the lower
/// index, in order where `sorted` and in any order elsewhere.
#[inline(always)]
pub fn topk(
    values: View,
    indices: View,
    x: View,
    k: usize,
    axis: usize,
    largest: bool,
    sorted: bool,
) -> Answer {
    let mut operands = [Operand::ABSENT; 3];
    operands[0] = x.innermost(axis).read();
    operands[1] = values.innermost(axis).write();
    operands[2] = indices.innermost(axis).write();
    answered(Execute::execute(&TopKDescriptor::new(
        operands,
        [k as u64, u64::from(largest), u64::from(sorted)],
    )))
}

/// `sort(x, axis, descending)`, stable: every element of axis `axis` in
/// order, ties to the lower index, and the index each came from.
#[inline(always)]
pub fn sort(
    values: View,
    indices: View,
    x: View,
    axis: usize,
    descending: bool,
) -> Answer {
    topk(values, indices, x, x.extents[axis], axis, descending, true)
}

/// `cumsum(x, axis)`: the running sum along axis `axis` in ascending index
/// order, each partial sum rounded into `out`'s encoding (binary32, or
/// binary64 where `out` is binary64) before the next element joins it.
#[inline(always)]
pub fn cumsum(out: View, x: View, axis: usize) -> Answer {
    let mut operands = [Operand::ABSENT; 6];
    operands[0] = x.read();
    operands[5] = out.write();
    answered(Execute::execute(&ScanDescriptor::new(
        operands,
        [kernel::running::SUM, axis as u64, 0],
    )))
}

/// `masked_select(x, mask)`: the elements `mask` selects in row-major order
/// into `out` (as many as its extent holds), and how many it selects into
/// `count` (a rank-0 integer view).
#[inline(always)]
pub fn masked_select(out: View, count: View, x: View, mask: View) -> Answer {
    let walk = x.rank.max(mask.rank);
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = x.lifted(walk).read();
    operands[1] = mask.lifted(walk).read();
    operands[2] = out.write();
    operands[3] = count.write();
    answered(Execute::execute(&CompactDescriptor::new(
        operands,
        [selecting::VALUES, 0],
    )))
}

/// `nonzero(x)` (`argwhere`): the coordinates of every nonzero element of
/// `x` in row-major order, one row of `out` (`[capacity, rank]`) each, and
/// how many there are into `count`.
#[inline(always)]
pub fn nonzero(out: View, count: View, x: View) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[1] = x.read();
    operands[2] = out.write();
    operands[3] = count.write();
    answered(Execute::execute(&CompactDescriptor::new(
        operands,
        [selecting::COORDINATES, 0],
    )))
}

/// The row-major positions of every nonzero element of `x` (`nonzero` of
/// the flattened tensor), and how many there are into `count`.
#[inline(always)]
pub fn flatnonzero(out: View, count: View, x: View) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[1] = x.read();
    operands[2] = out.write();
    operands[3] = count.write();
    answered(Execute::execute(&CompactDescriptor::new(
        operands,
        [selecting::POSITIONS, 0],
    )))
}

// ---------------------------------------------------------------------------
// Quantisation.
// ---------------------------------------------------------------------------

/// `quantize_per_tensor`, `quantize_per_channel`, ONNX `QuantizeLinear`:
/// `out = saturate(round(x / scale) + zero_point)` with `scale` and
/// `zero_point` blocked over `x`: their axes align with `x`'s leading axes,
/// each block spanning `x`'s extent over theirs, and every axis past their
/// rank falls in one block (rank 0: one per tensor; `[T]` over `[T, H]`: one
/// per token; `[1, C]` over `[N, C]`: one per channel; `[T, H / 128]`: one
/// per group of 128).
#[inline(always)]
pub fn quantize(
    out: View,
    x: View,
    scale: View,
    zero_point: Option<View>,
) -> Answer {
    let mut operands = [Operand::ABSENT; 5];
    operands[0] = x.read();
    operands[1] = out.write();
    operands[2] = scale.read();
    if let Some(zero_point) = zero_point {
        operands[3] = zero_point.read();
    }
    answered(Execute::execute(&QuantizeDescriptor::new(
        operands,
        [scaling::ABSMAX, 0, 0, 0],
    )))
}

/// Dynamic quantisation: each block's scale (and zero point for
/// [`scaling::RANGE`]) computed from `x`, written into `scale` and
/// `zero_point`, then `out` as [`quantize`] writes it. `scaling` names the
/// rule: absolute maximum over `qmax` (FP8 per-tensor, per-token and
/// per-group, INT8 symmetric), the range of ONNX `DynamicQuantizeLinear`, or
/// the OCP MX shared exponent (MXFP4, MXFP8). `qmax` absent takes the
/// encoding's largest value; `floor` above zero is the least scale.
#[inline(always)]
pub fn dynamic_quantize(
    out: View,
    scale: View,
    zero_point: Option<View>,
    x: View,
    scaling: u64,
    qmax: Option<f64>,
    floor: f64,
) -> Answer {
    let mut operands = [Operand::ABSENT; 5];
    operands[0] = x.read();
    operands[1] = out.write();
    operands[2] = scale.write();
    if let Some(zero_point) = zero_point {
        operands[3] = zero_point.write();
    }
    let qmax = qmax.map_or(0, scalar);
    let floor = if floor > 0.0 { scalar(floor) } else { 0 };
    answered(Execute::execute(&QuantizeDescriptor::new(
        operands,
        [scaling, qmax, floor, 0],
    )))
}

/// One bound of [`quantize_clamped`] as its attribute word: binary64 bits,
/// `−0.0` for zero.
fn bound(value: f64) -> u64 {
    scalar(if value == 0.0 { -0.0 } else { value })
}

/// `quantized_decomposed.quantize_per_channel` and every static quantiser
/// with its own range: `out = clamp(round(x / scale) + zero_point,
/// quant_min, quant_max)`, `scale` and `zero_point` blocked over `x` as
/// [`quantize`] blocks them.
#[inline(always)]
pub fn quantize_clamped(
    out: View,
    x: View,
    scale: View,
    zero_point: Option<View>,
    quant_min: f64,
    quant_max: f64,
) -> Answer {
    let mut operands = [Operand::ABSENT; 5];
    operands[0] = x.read();
    operands[1] = out.write();
    operands[2] = scale.read();
    if let Some(zero_point) = zero_point {
        operands[3] = zero_point.read();
    }
    answered(Execute::execute(&QuantizeDescriptor::new(
        operands,
        [scaling::ABSMAX, bound(quant_max), 0, bound(quant_min)],
    )))
}

/// `quantized_decomposed.quantize_per_tensor(x, scale, zero_point,
/// quant_min, quant_max, dtype)`: one binary32 scale and one zero point for
/// the whole tensor.
#[inline(always)]
pub fn quantize_per_tensor(
    out: View,
    x: View,
    scale: f64,
    zero_point: i64,
    quant_min: f64,
    quant_max: f64,
) -> Answer {
    let held = HeldSingle([scale as f32]);
    let zero = [zero_point];
    let scale = View::new(held.0.as_ptr() as usize as u64, code::F32, &[], &[]);
    let zero = View::new(zero.as_ptr() as usize as u64, code::I64, &[], &[]);
    quantize_clamped(out, x, scale, Some(zero), quant_min, quant_max)
}

/// `quantized_decomposed.dequantize_per_tensor(q, scale, zero_point, ..)`:
/// `out = (q − zero_point) · scale` with one binary32 scale.
#[inline(always)]
pub fn dequantize_per_tensor(
    out: View,
    q: View,
    scale: f64,
    zero_point: i64,
) -> Answer {
    let held = HeldSingle([scale as f32]);
    let zero = [zero_point];
    let scale = View::new(held.0.as_ptr() as usize as u64, code::F32, &[], &[]);
    let zero = View::new(zero.as_ptr() as usize as u64, code::I64, &[], &[]);
    dequantize(out, q, scale, Some(zero))
}

/// ONNX `DequantizeLinear`, `dequantize_per_tensor`: `out = (q − zero_point)
/// · scale`, blocked over `q` as [`quantize`] blocks it.
#[inline(always)]
pub fn dequantize(
    out: View,
    q: View,
    scale: View,
    zero_point: Option<View>,
) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = q.read().scaled(2);
    operands[1] = out.write();
    operands[2] = scale.read();
    if let Some(zero_point) = zero_point {
        operands[0] = operands[0].zeroed(3);
        operands[3] = zero_point.read();
    }
    answered(Execute::execute(&ConvertDescriptor::new(operands, [0])))
}

// ---------------------------------------------------------------------------
// Indexing.
// ---------------------------------------------------------------------------

/// `index_select(table, axis, index)` (`embedding` at axis zero, `index`
/// with one index tensor): the result's axes are the table's before
/// `axis`, the index's, then the table's after `axis`.
#[inline(always)]
pub fn index_select(
    out: View,
    table: View,
    axis: usize,
    index: View,
) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = table.read();
    operands[1] = index.read();
    operands[2] = out.write();
    let descriptor = GatherDescriptor::new(
        operands,
        [axis as u64, outside::FAULT, indexing::TAKE],
    );
    answered(Execute::execute(&descriptor))
}

/// `embedding(weight, indices)`.
#[inline(always)]
pub fn embedding(out: View, weight: View, indices: View) -> Answer {
    index_select(out, weight, 0, indices)
}

/// `gather(x, axis, index)`: `out[i] = x[i with axis i_axis = index[i]]`.
#[inline(always)]
pub fn gather(out: View, x: View, axis: usize, index: View) -> Answer {
    let mut operands = [Operand::ABSENT; 4];
    operands[0] = x.read();
    operands[1] = index.read();
    operands[2] = out.write();
    let descriptor = GatherDescriptor::new(
        operands,
        [axis as u64, outside::FAULT, indexing::ELEMENTWISE],
    );
    answered(Execute::execute(&descriptor))
}

#[inline(always)]
fn scatter_into(
    table: View,
    index: View,
    source: View,
    axis: usize,
    mode: u64,
    form: u64,
) -> Answer {
    let mut operands = [Operand::ABSENT; 3];
    operands[0] = table.operand(role::READ_WRITE);
    operands[1] = index.read();
    operands[2] = source.read();
    answered(Execute::execute(&ScatterDescriptor::new(
        operands,
        [axis as u64, mode, form],
    )))
}

/// `scatter(x, axis, index, source)` (`scatter_add` where `add`): `out`
/// takes `x`, then `out[i with axis i_axis = index[i]] = source[i]`.
#[inline(always)]
pub fn scatter(
    out: View,
    x: View,
    axis: usize,
    index: View,
    source: View,
    add: bool,
) -> Answer {
    copy(out, x)?;
    let mode = if add {
        kernel::combine::ADD
    } else {
        kernel::combine::ASSIGN
    };
    scatter_into(
        out,
        index,
        source.lifted(index.rank),
        axis,
        mode,
        indexing::ELEMENTWISE,
    )
}

/// `scatter(x, axis, index, value)` for a scalar `value`.
#[inline(always)]
pub fn scatter_value(
    out: View,
    x: View,
    axis: usize,
    index: View,
    value: f64,
) -> Answer {
    let held = Held([value]);
    copy(out, x)?;
    scatter_into(
        out,
        index,
        held.view(&index),
        axis,
        kernel::combine::ASSIGN,
        indexing::ELEMENTWISE,
    )
}

/// `one_hot(x, num_classes)`: `out` (`[..x, num_classes]`) zeroed, then
/// one at class `x[i]` of every row (`zeros` and `scatter_(-1,
/// x.unsqueeze(-1), 1)`).
#[inline(always)]
pub fn one_hot(out: View, x: View) -> Answer {
    let held = Held([1.0]);
    let index = x.unsqueeze(x.rank);
    full(out, 0.0)?;
    scatter_into(
        out,
        index,
        held.view(&index),
        x.rank,
        kernel::combine::ASSIGN,
        indexing::ELEMENTWISE,
    )
}

/// `index_put(x, indices, values, accumulate)` with one index tensor, at
/// axis `axis`: `out` takes `x`, then the rows `index` names take `values`
/// (broadcast to the table's axes before `axis`, the index's, then the
/// table's after `axis`), added where `accumulate`.
#[inline(always)]
pub fn index_put(
    out: View,
    x: View,
    axis: usize,
    index: View,
    values: View,
    accumulate: bool,
) -> Answer {
    copy(out, x)?;
    let mut layout = [1_usize; RANK];
    let mut rank = 0;
    for extent in out.sizes()[..axis]
        .iter()
        .chain(index.sizes())
        .chain(&out.sizes()[axis + 1..])
    {
        layout[rank] = *extent;
        rank += 1;
    }
    let source = values.expand(&layout[..rank]);
    let mode = if accumulate {
        kernel::combine::ADD
    } else {
        kernel::combine::ASSIGN
    };
    scatter_into(out, index, source, axis, mode, indexing::TAKE)
}

/// `index_put` with a scalar value.
#[inline(always)]
pub fn index_put_scalar(
    out: View,
    x: View,
    axis: usize,
    index: View,
    value: f64,
    accumulate: bool,
) -> Answer {
    let held = Held([value]);
    index_put(
        out,
        x,
        axis,
        index,
        View::new(held.0.as_ptr() as usize as u64, code::F64, &[], &[]),
        accumulate,
    )
}

/// `index_copy_(table, axis, index, source)`: the rows `index` names along
/// `axis` take `source`, in place (a static key and value cache's update).
#[inline(always)]
pub fn index_copy(
    table: View,
    axis: usize,
    index: View,
    source: View,
) -> Answer {
    scatter_into(
        table,
        index,
        source,
        axis,
        kernel::combine::ASSIGN,
        indexing::TAKE,
    )
}

/// `index_add_(table, axis, index, source)`: the rows `index` names along
/// `axis` add `source`, in place, in the table's encoding.
#[inline(always)]
pub fn index_add(
    table: View,
    axis: usize,
    index: View,
    source: View,
) -> Answer {
    scatter_into(
        table,
        index,
        source,
        axis,
        kernel::combine::ADD,
        indexing::TAKE,
    )
}

// ---------------------------------------------------------------------------
// Attention.
// ---------------------------------------------------------------------------

/// `scaled_dot_product_attention(query, key, value, mask, scale, causal)`
/// over PyTorch's `[batch, heads, positions, width]` layout: `key` and
/// `value` carry their own head count (grouped queries share a key head),
/// `mask` is additive or truth values over `[batch, queries, keys]`,
/// `sinks` holds one logit per query head that joins every softmax, and a
/// nonzero `window` keeps the last `window` positions. Scores, softmax and
/// sums run in binary32; the output narrows once.
#[inline(always)]
pub fn scaled_dot_product_attention(
    out: View,
    query: View,
    key: View,
    value: View,
    mask: Option<View>,
    scale: f64,
    causal: bool,
    sinks: Option<View>,
    window: usize,
) -> Answer {
    let order = [0, 2, 1, 3];
    let mut operands = [Operand::ABSENT; 8];
    operands[0] = query.permute(&order).read();
    operands[1] = key.permute(&order).read();
    operands[2] = value.permute(&order).read();
    operands[3] = out.permute(&order).write();
    if let Some(mask) = mask {
        operands[4] = mask.read();
    }
    if let Some(sinks) = sinks {
        operands[5] = sinks.read();
    }
    let descriptor = AttendDescriptor::new(
        operands,
        [scalar(scale), 0, window as u64, u64::from(causal)],
    );
    answered(Execute::execute(&descriptor))
}

// ---------------------------------------------------------------------------
// Owned tensors.
// ---------------------------------------------------------------------------

/// Storage of `count` elements for an operator's output (`torch.empty`):
/// the allocator's block as it stands, and the operator row that names it as
/// its written operand stores every element a later read reaches.
#[cfg(feature = "alloc")]
#[must_use]
#[allow(
    clippy::uninit_vec,
    reason = "the operator row writes every element before any read, as \
              the reference's freshly allocated output"
)]
pub fn empty<T: Copy>(count: usize) -> heap::vec::Vec<T> {
    let mut storage = heap::vec::Vec::with_capacity(count);
    // SAFETY: the capacity holds `count` elements of a plain `Copy` type;
    // the operator row writes each element before any read of it, as the
    // reference's freshly allocated output.
    unsafe { storage.set_len(count) };
    storage
}

/// One row-major tensor that owns its storage, eight-byte aligned: the
/// result of an operator a model holds on to.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct Tensor {
    words: heap::vec::Vec<u64>,
    encoding: u64,
    rank: usize,
    extents: [usize; RANK],
}

#[cfg(feature = "alloc")]
impl Tensor {
    /// A tensor of zero elements (zero bits) over `extents`.
    #[must_use]
    pub fn new(encoding: u64, extents: &[usize]) -> Self {
        let rank = extents.len().min(RANK);
        let mut held = [1_usize; RANK];
        held[..rank].copy_from_slice(&extents[..rank]);
        let count: usize = held[..rank].iter().product();
        let (bytes, elements) = element(encoding);
        let words = (count * bytes).div_ceil(elements).div_ceil(8);
        Self {
            words: heap::vec![0_u64; words],
            encoding,
            rank,
            extents: held,
        }
    }

    /// A tensor over `extents` whose storage the operator it is handed to
    /// writes whole (`torch.empty`, the output an operator allocates): the
    /// operator row is the first and the one writer of every element.
    #[must_use]
    pub fn empty(encoding: u64, extents: &[usize]) -> Self {
        let rank = extents.len().min(RANK);
        let mut held = [1_usize; RANK];
        held[..rank].copy_from_slice(&extents[..rank]);
        let count: usize = held[..rank].iter().product();
        let (bytes, elements) = element(encoding);
        let words = (count * bytes).div_ceil(elements).div_ceil(8);
        Self {
            words: empty(words),
            encoding,
            rank,
            extents: held,
        }
    }

    /// A tensor holding `values` in `encoding`'s storage bytes.
    #[must_use]
    pub fn from_bytes(encoding: u64, extents: &[usize], values: &[u8]) -> Self {
        let mut tensor = Self::new(encoding, extents);
        let bytes = tensor.bytes_mut();
        let count = bytes.len().min(values.len());
        bytes[..count].copy_from_slice(&values[..count]);
        tensor
    }

    /// A tensor of 64-bit integers.
    #[must_use]
    pub fn from_i64(extents: &[usize], values: &[i64]) -> Self {
        let mut tensor = Self::new(code::I64, extents);
        for (word, value) in tensor.words.iter_mut().zip(values) {
            *word = *value as u64;
        }
        tensor
    }

    /// The same storage over other extents of the same element count
    /// (`reshape` of a row-major tensor).
    #[must_use]
    pub fn reshaped(mut self, extents: &[usize]) -> Self {
        let rank = extents.len().min(RANK);
        self.extents = [1; RANK];
        self.extents[..rank].copy_from_slice(&extents[..rank]);
        self.rank = rank;
        self
    }

    /// The tensor as an operand the operator reads.
    #[must_use]
    pub fn view(&self) -> View {
        View::dense(
            self.words.as_ptr() as usize as u64,
            self.encoding,
            self.sizes(),
        )
    }

    /// The tensor as the operand the operator writes.
    #[must_use]
    pub fn out(&mut self) -> View {
        View::dense(
            self.words.as_mut_ptr() as usize as u64,
            self.encoding,
            &self.extents[..self.rank],
        )
    }

    /// The extents.
    #[must_use]
    pub fn sizes(&self) -> &[usize] {
        &self.extents[..self.rank]
    }

    /// The encoding code.
    #[must_use]
    pub fn encoding(&self) -> u64 {
        self.encoding
    }

    /// The storage bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        let count: usize = self.sizes().iter().product();
        let (bytes, elements) = element(self.encoding);
        // SAFETY: the words hold at least `count · bytes / elements` bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.words.as_ptr().cast::<u8>(),
                (count * bytes).div_ceil(elements),
            )
        }
    }

    /// The storage bytes, writable.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let count: usize = self.sizes().iter().product();
        let (bytes, elements) = element(self.encoding);
        // SAFETY: as above.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.words.as_mut_ptr().cast::<u8>(),
                (count * bytes).div_ceil(elements),
            )
        }
    }

    /// The elements of a 64-bit integer tensor (`tolist`, `item`).
    #[must_use]
    pub fn integers(&self) -> &[i64] {
        let count: usize = self.sizes().iter().product();
        // SAFETY: the storage is eight-byte aligned and holds `count` words.
        unsafe {
            core::slice::from_raw_parts(
                self.words.as_ptr().cast::<i64>(),
                count.min(self.words.len()),
            )
        }
    }

    /// The elements as 16-bit words (bfloat16 or binary16 bits).
    #[must_use]
    pub fn halves(&self) -> &[u16] {
        let bytes = self.bytes();
        // SAFETY: the storage is eight-byte aligned and holds `len / 2` words.
        unsafe {
            core::slice::from_raw_parts(
                bytes.as_ptr().cast::<u16>(),
                bytes.len() / 2,
            )
        }
    }
}
