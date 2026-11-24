//! Framework operators: one function per reference operator.
//!
//! A model written against PyTorch or ONNX maps onto this module node for
//! node: every reference operator (`mm`, `addmm`, `softmax`, `rsqrt`,
//! `embedding`, `index_put`, `topk`, `where`, `cat`, ...) is one function of
//! the same name, taking its tensors as [`View`]s and its scalars as values,
//! and writing its result into the view it receives. Each function computes
//! its operator over the elements of its views; a ternary operator over
//! binary32 or binary64 views of one axis takes [`Ternary`], whose impl on
//! PolyASM is the operator instruction of `polyasm_plugin_operator`. The view
//! operations of the reference (`view`, `permute`, `expand`, `slice`,
//! `select`, `unsqueeze`, `squeeze`, `transpose`) are metadata on [`View`],
//! as they are in PyTorch, and stay outside the operators.
//!
//! Arithmetic follows the reference dtypes: a float operator computes in
//! binary32 (binary64 where an operand is binary64) and narrows once into
//! the output encoding with ties to even; integer operators compute exactly;
//! float-to-integer copies truncate toward zero. Sums and means of float
//! tensors accumulate in binary64, in ascending index order.

use crate::consts::math::op::{
    COLUMNS, E2M1, TILE, combine, indexing, selecting,
};
pub use crate::consts::math::op::{
    RANK, binary, code, fold, scaling, status, ternary, unary,
};

use super::{
    elementary::{Elementary, exponential, ln},
    instruction::Ternary,
};

#[cfg(feature = "alloc")]
extern crate alloc as heap;

/// The answer of one operator: the [`status`] of its fault.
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
    #[inline(always)]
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
    #[inline(always)]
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

    /// The element `(0, .., 0)` as a pointer.
    fn base(&self) -> *mut u8 {
        self.address as usize as *mut u8
    }

    /// The element offset of one index, outermost axis first.
    #[inline(always)]
    fn offset(&self, index: &[usize]) -> isize {
        let mut offset = 0_isize;
        for (&at, &stride) in index.iter().zip(&self.strides).take(self.rank) {
            offset += at as isize * stride;
        }
        offset
    }

    /// Whether the encoding holds an integer and no float.
    fn integral(&self) -> bool {
        integral(self.encoding)
    }

    /// Whether the encoding is binary64, which an operator computes in.
    fn wide(&self) -> bool {
        self.encoding == code::F64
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
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { map_unary_body(x, out, op, first, second) })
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
    let (a, b) = (a.lifted(out.rank), b.map(|b| b.lifted(out.rank)));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { map_binary_body(a, b, out, op, constant, alpha) })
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
    let [c, a, b] = [condition, a, b].map(|view| view.lifted(out.rank));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { select_body([c, a, b, out]) })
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
    let views = [&a, &b, &c, &out];
    // SAFETY: every view names memory its caller holds for its role, and
    // the output a strided form takes overlaps none of the operands.
    unsafe {
        if let Some((count, strides)) = self::strided(views, code::F32) {
            return self::typed(op, value as f32, count, strides, views);
        }
        if let Some((count, strides)) = self::strided(views, code::F64) {
            return self::typed(op, value, count, strides, views);
        }
        let [a, b, c] = [a, b, c].map(|view| view.lifted(out.rank));
        answered(map_ternary_body([a, b, c, out], op, value))
    }
}

/// The count of `y` and the element strides of `a`, `b`, `c` and `y` where
/// each holds `encoding` over at most one axis at a stride of zero or more,
/// one element or the count of `y`, and `y` overlaps none of `a`, `b` and
/// `c`.
#[inline(always)]
fn strided(
    [a, b, c, y]: [&View; 4],
    encoding: u64,
) -> Option<(usize, [usize; 4])> {
    let count = y.count();
    let mut strides = [0_usize; 4];
    for (stride, view) in strides.iter_mut().zip([a, b, c, y]) {
        let extent = view.extents[0];
        if view.encoding != encoding
            || view.rank > 1
            || (extent != count && extent != 1)
        {
            return None;
        }
        *stride = match extent {
            1 => 0,
            _ => usize::try_from(view.strides[0]).ok()?,
        };
    }
    if count == 0 {
        return Some((count, strides));
    }
    let (size, _) = element(encoding);
    let span = |view: &View, stride: usize| {
        let first = view.address;
        (first, first + (((count - 1) * stride + 1) * size) as u64)
    };
    let (low, high) = span(y, strides[3]);
    let apart = [a, b, c].iter().zip(strides).all(|(view, stride)| {
        let (first, past) = span(view, stride);
        past <= low || first >= high
    });
    apart.then_some((count, strides))
}

/// Writes the ternary operator `op` with its scalar `value` over the `count`
/// elements of `a`, `b`, `c` and `y` at `strides` through [`Ternary`].
///
/// # Safety
///
/// Each view holds `count` elements of `T` at its stride, `y` for writing,
/// and `y` overlaps none of `a`, `b` and `c`.
#[inline(always)]
unsafe fn typed<T: Ternary>(
    op: u64,
    value: T,
    count: usize,
    strides: [usize; 4],
    [a, b, c, y]: [&View; 4],
) -> Answer {
    if count == 0 {
        return Ok(());
    }
    let reach = |stride: usize| (count - 1) * stride + 1;
    // SAFETY: forwarded from the caller.
    let (a, b, c, y) = unsafe {
        (
            ::core::slice::from_raw_parts(a.base().cast(), reach(strides[0])),
            ::core::slice::from_raw_parts(b.base().cast(), reach(strides[1])),
            ::core::slice::from_raw_parts(c.base().cast(), reach(strides[2])),
            ::core::slice::from_raw_parts_mut(
                y.base().cast(),
                reach(strides[3]),
            ),
        )
    };
    match op {
        ternary::FMA => T::fma(count, strides, a, b, c, y),
        ternary::MUL_ADD => T::addcmul(value, count, strides, a, b, c, y),
        ternary::MUL_DIV => T::addcdiv(value, count, strides, a, b, c, y),
        ternary::LERP => T::lerp(count, strides, a, b, c, y),
        ternary::CLAMP => T::clamp(count, strides, a, b, c, y),
        _ => return Err(status::UNANSWERED),
    }
    Ok(())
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
    let toward_zero = integral(out.encoding) && !integral(x.encoding);
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { convert_body(&x, &out, None, None, toward_zero) })
}

/// `full`: every element `value`.
#[inline(always)]
pub fn full(out: View, value: f64) -> Answer {
    // SAFETY: the view names memory its caller holds for writing.
    answered(unsafe { fill_body(&out, value, None) })
}

/// `arange`: `start + i · step` in row-major order.
#[inline(always)]
pub fn arange(out: View, start: f64, step: f64) -> Answer {
    // SAFETY: the view names memory its caller holds for writing.
    answered(unsafe { fill_body(&out, start, Some(step)) })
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
    let [a, b, y] = [a, b, out].map(|view| view.lifted(rank));
    let bias = bias.map(|bias| bias.lifted(rank));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe {
        gemm_body([&a, &b, &y], bias.as_ref(), alpha, None, None)
    })
}

/// `a @ b` where `b` holds block-scaled elements (an E2M1, FP8 or integer
/// encoding) whose scales `scale` holds over the same axes, one scale per
/// block of `b.extents / scale.extents` elements: the matrix a reference
/// dequantises before its product.
#[inline(always)]
pub fn mm_scaled(out: View, a: View, b: View, scale: View) -> Answer {
    let rank = out.rank.max(a.rank).max(b.rank).max(2);
    let [a, b, y, scale] = [a, b, out, scale].map(|view| view.lifted(rank));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { gemm_body([&a, &b, &y], None, 1.0, Some(&scale), None) })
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
    let [a, b, y, scale, zero] =
        [a, b, out, scale, zero].map(|view| view.lifted(rank));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe {
        gemm_body([&a, &b, &y], None, 1.0, Some(&scale), Some(&zero))
    })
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
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { reduce_body(x, y, op, mask) })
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
    let (x, y) = (x.innermost(axis), out.innermost(axis));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { softmax_body(&x, &y, log) })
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
    _sorted: bool,
) -> Answer {
    let [x, values, indices] =
        [x, values, indices].map(|view| view.innermost(axis));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { top_k_body(&x, &values, &indices, k, largest) })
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
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { scan_body(&x, &out, axis) })
}

/// `masked_select(x, mask)`: the elements `mask` selects in row-major order
/// into `out` (as many as its extent holds), and how many it selects into
/// `count` (a rank-0 integer view).
#[inline(always)]
pub fn masked_select(out: View, count: View, x: View, mask: View) -> Answer {
    let walk = x.rank.max(mask.rank);
    let (x, mask) = (x.lifted(walk), mask.lifted(walk));
    let views = [mask, out, count];
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { compact_body(Some(x), views, selecting::VALUES) })
}

/// `nonzero(x)` (`argwhere`): the coordinates of every nonzero element of
/// `x` in row-major order, one row of `out` (`[capacity, rank]`) each, and
/// how many there are into `count`.
#[inline(always)]
pub fn nonzero(out: View, count: View, x: View) -> Answer {
    let views = [x, out, count];
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { compact_body(None, views, selecting::COORDINATES) })
}

/// The row-major positions of every nonzero element of `x` (`nonzero` of
/// the flattened tensor), and how many there are into `count`.
#[inline(always)]
pub fn flatnonzero(out: View, count: View, x: View) -> Answer {
    let views = [x, out, count];
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { compact_body(None, views, selecting::POSITIONS) })
}

// ---------------------------------------------------------------------------
// Quantisation.
// ---------------------------------------------------------------------------

/// `quantize_per_tensor`, `quantize_per_channel`, ONNX `QuantizeLinear`:
/// `out = saturate(rounded(x / scale) + zero_point)` with `scale` and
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
    let (views, zero) = ([x, out, scale], zero_point);
    let form = scaling::ABSMAX;
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe {
        quantize_body(views, zero, form, [None, None], 0.0, false)
    })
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
    let (views, zero) = ([x, out, scale], zero_point);
    let floor = floor.max(0.0);
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe {
        quantize_body(views, zero, scaling, [None, qmax], floor, true)
    })
}

/// `quantized_decomposed.quantize_per_channel` and every static quantiser
/// with its own range: `out = clamp(rounded(x / scale) + zero_point,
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
    let (views, zero) = ([x, out, scale], zero_point);
    let (form, bounds) = (scaling::ABSMAX, [Some(quant_min), Some(quant_max)]);
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { quantize_body(views, zero, form, bounds, 0.0, false) })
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
    let zero = zero_point.as_ref();
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { convert_body(&q, &out, Some(&scale), zero, false) })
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
    let form = indexing::TAKE;
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { gather_body(&table, &index, &out, axis, form) })
}

/// `embedding(weight, indices)`.
#[inline(always)]
pub fn embedding(out: View, weight: View, indices: View) -> Answer {
    index_select(out, weight, 0, indices)
}

/// `gather(x, axis, index)`: `out[i] = x[i with axis i_axis = index[i]]`.
#[inline(always)]
pub fn gather(out: View, x: View, axis: usize, index: View) -> Answer {
    let form = indexing::ELEMENTWISE;
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { gather_body(&x, &index, &out, axis, form) })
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
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe { scatter_body(&table, &index, &source, axis, mode, form) })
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
    let mode = if add { combine::ADD } else { combine::ASSIGN };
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
        combine::ASSIGN,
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
        combine::ASSIGN,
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
        combine::ADD
    } else {
        combine::ASSIGN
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
    scatter_into(table, index, source, axis, combine::ASSIGN, indexing::TAKE)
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
    scatter_into(table, index, source, axis, combine::ADD, indexing::TAKE)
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
    let [q, k, v, y] =
        [query, key, value, out].map(|view| view.permute(&order));
    // SAFETY: every view names memory its caller holds for its role.
    answered(unsafe {
        attend_body([q, k, v, y], mask, sinks, scale, window, causal)
    })
}

// ---------------------------------------------------------------------------
// Owned tensors.
// ---------------------------------------------------------------------------

/// Storage of `count` elements for an operator's output (`torch.empty`):
/// the allocator's block as it stands, and the operator that writes it
/// stores every element a later read reaches.
#[cfg(feature = "alloc")]
#[must_use]
#[allow(
    clippy::uninit_vec,
    reason = "the operator writes every element before any read, as \
              the reference's freshly allocated output"
)]
pub fn empty<T: Copy>(count: usize) -> heap::vec::Vec<T> {
    let mut storage = heap::vec::Vec::with_capacity(count);
    // SAFETY: the capacity holds `count` elements of a plain `Copy` type;
    // the operator writes each element before any read of it, as the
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
    /// operator is the first and the one writer of every element.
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

// ---------------------------------------------------------------------------
// Bodies.
// ---------------------------------------------------------------------------

/// Widens IEEE binary16 bits exactly.
#[must_use]
fn half_to_single(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exponent = u32::from((bits >> 10) & 0x1f);
    let mantissa = u32::from(bits & 0x03ff);
    let magnitude = match (exponent, mantissa) {
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 21;
            let normal = (mantissa << shift) & 0x03ff;
            ((113 - shift) << 23) | (normal << 13)
        }
        (0x1f, 0) => 0x7f80_0000,
        (0x1f, _) => 0x7f80_0000 | (mantissa << 13),
        _ => ((exponent + 112) << 23) | (mantissa << 13),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to IEEE binary16 bits, to nearest with ties to even.
#[must_use]
fn single_to_half(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let magnitude = bits & 0x7fff_ffff;
    if magnitude > 0x7f80_0000 {
        return sign | 0x7e00;
    }
    if magnitude >= 0x4780_0000 {
        return sign | 0x7c00;
    }
    if magnitude < 0x3880_0000 {
        let rounded = f32::from_bits(magnitude) + 0.5;
        return sign | (rounded.to_bits() - 0x3f00_0000) as u16;
    }
    let odd = (magnitude >> 13) & 1;
    let biased = magnitude
        .wrapping_add(((15_u32.wrapping_sub(127)) << 23).wrapping_add(0xfff))
        .wrapping_add(odd);
    sign | (biased >> 13) as u16
}

/// Narrows to bfloat16 bits, to nearest with ties to even; every NaN answers
/// the one quiet NaN `0x7fc0`.
#[must_use]
fn single_to_brain(value: f32) -> u16 {
    if value.is_nan() {
        return 0x7fc0;
    }
    let bits = value.to_bits();
    let bias = ((bits >> 16) & 1) + 0x7fff;
    (bits.wrapping_add(bias) >> 16) as u16
}

/// Widens float8 E4M3FN bits exactly: no infinity, and `S.1111.111` is NaN.
#[must_use]
fn e4m3_to_single(bits: u8) -> f32 {
    let sign = u32::from(bits & 0x80) << 24;
    let exponent = u32::from((bits >> 3) & 0x0f);
    let mantissa = u32::from(bits & 0x07);
    let magnitude = match (exponent, mantissa) {
        (0x0f, 0x07) => 0x7ff0_0000,
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 28;
            let normal = (mantissa << shift) & 0x07;
            ((121 - shift) << 23) | (normal << 20)
        }
        _ => ((exponent + 120) << 23) | (mantissa << 20),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to float8 E4M3FN bits, to nearest with ties to even; a magnitude
/// at or above 480 and every NaN answer NaN.
#[must_use]
fn single_to_e4m3(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 1087 << 20 {
        0x7f
    } else if magnitude < 121 << 23 {
        let denormal = f32::from_bits(141 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(141 << 23) as u8
    } else {
        let odd = (magnitude >> 20) & 1;
        let biased = magnitude
            .wrapping_add(
                (7_u32.wrapping_sub(127) << 23).wrapping_add(0x7_ffff),
            )
            .wrapping_add(odd);
        (biased >> 20) as u8
    };
    answer | sign
}

/// Narrows to float8 E5M2 bits, to nearest with ties to even; overflow
/// answers infinity and NaN answers NaN.
#[must_use]
fn single_to_e5m2(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 143 << 23 {
        if magnitude > 0x7f80_0000 { 0x7f } else { 0x7c }
    } else if magnitude < 113 << 23 {
        let denormal = f32::from_bits(134 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(134 << 23) as u8
    } else {
        let odd = (magnitude >> 21) & 1;
        let biased = magnitude
            .wrapping_add(
                (15_u32.wrapping_sub(127) << 23).wrapping_add(0xf_ffff),
            )
            .wrapping_add(odd);
        (biased >> 21) as u8
    };
    answer | sign
}

/// Narrows to the nearest E2M1 code with ties to the even code, saturating
/// at six.
#[must_use]
fn single_to_e2m1(value: f32) -> u8 {
    let sign = if value.is_sign_negative() { 8 } else { 0 };
    let magnitude = value.abs();
    if magnitude.is_nan() {
        return 0;
    }
    let mut best = 0_u8;
    for code in 1..8_u8 {
        let level = E2M1[usize::from(code)];
        let held = E2M1[usize::from(best)];
        let distance = (magnitude - level).abs();
        let kept = (magnitude - held).abs();
        if distance < kept || (distance == kept && code & 1 == 0) {
            best = code;
        }
    }
    best | sign
}

/// Reads `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn bytes<const N: usize>(base: *const u8, offset: isize) -> [u8; N] {
    // SAFETY: the caller holds the operand's run in readable memory.
    unsafe {
        ::core::ptr::read_unaligned(base.offset(offset).cast::<[u8; N]>())
    }
}

/// Writes `N` bytes at a byte offset from a base.
#[inline(always)]
unsafe fn put<const N: usize>(base: *mut u8, offset: isize, value: [u8; N]) {
    // SAFETY: the caller holds the operand's run in writable memory.
    unsafe {
        ::core::ptr::write_unaligned(
            base.offset(offset).cast::<[u8; N]>(),
            value,
        )
    }
}

/// Decodes the element at `offset` of one encoding, before any block scale.
#[inline(always)]
unsafe fn decode(code: u64, base: *const u8, offset: isize) -> f64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            code::F32 => {
                f64::from(f32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::F64 => f64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code::BF16 => f64::from(f32::from_bits(
                u32::from(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
                    << 16,
            )),
            code::F16 => f64::from(half_to_single(u16::from_le_bytes(
                bytes::<2>(base, offset * 2),
            ))),
            code::F8E4M3 => {
                f64::from(e4m3_to_single(bytes::<1>(base, offset)[0]))
            }
            code::F8E5M2 => f64::from(half_to_single(
                u16::from(bytes::<1>(base, offset)[0]) << 8,
            )),
            code::I8 => f64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 => f64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                f64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                f64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => {
                i64::from_le_bytes(bytes::<8>(base, offset * 8)) as f64
            }
            code::BOOL8 => {
                f64::from(u8::from(bytes::<1>(base, offset)[0] != 0))
            }
            code::E2M1 => f64::from(E2M1[usize::from(nibble(base, offset))]),
            code::E8M0 => e8m0_to_double(bytes::<1>(base, offset)[0]),
            code::I4 => f64::from(((nibble(base, offset) << 4) as i8) >> 4),
            code::U4 => f64::from(nibble(base, offset)),
            code::Q4_0 => {
                let block = offset.div_euclid(32) * 18;
                let within = offset.rem_euclid(32);
                let scale =
                    half_to_single(u16::from_le_bytes(bytes::<2>(base, block)));
                let packed = bytes::<1>(base, block + 2 + within % 16)[0];
                let code = if within < 16 {
                    packed & 0x0f
                } else {
                    packed >> 4
                };
                f64::from(f32::from(i16::from(code) - 8) * scale)
            }
            code::Q8_0 => {
                let block = offset.div_euclid(32) * 34;
                let within = offset.rem_euclid(32);
                let scale =
                    half_to_single(u16::from_le_bytes(bytes::<2>(base, block)));
                let value =
                    i8::from_le_bytes(bytes::<1>(base, block + 2 + within));
                f64::from(f32::from(value) * scale)
            }
            _ => f64::NAN,
        }
    }
}

/// Widens OCP E8M0 bits (a power of two, `0xff` NaN) exactly.
#[must_use]
fn e8m0_to_double(bits: u8) -> f64 {
    if bits == 0xff {
        f64::NAN
    } else {
        f64::from_bits((u64::from(bits) + 1023 - 127) << 52)
    }
}

/// Narrows a binary64 value to OCP E8M0 bits: its binary exponent, held in
/// `−127..=127`; NaN, zero and negative values take `0xff`.
#[must_use]
fn double_to_e8m0(value: f64) -> u8 {
    if value.is_nan() || value <= 0.0 {
        0xff
    } else {
        let field = ((value.to_bits() >> 52) & 0x7ff) as i64 - 1023 + 127;
        field.clamp(0, 254) as u8
    }
}

/// The four-bit code at `offset`, the low nibble carrying the even element.
#[inline(always)]
unsafe fn nibble(base: *const u8, offset: isize) -> u8 {
    // SAFETY: the caller holds the element's byte in readable memory.
    let packed = unsafe { bytes::<1>(base, offset.div_euclid(2))[0] };
    if offset.rem_euclid(2) == 0 {
        packed & 0x0f
    } else {
        packed >> 4
    }
}

/// Decodes one integer element exactly.
#[inline(always)]
unsafe fn decode_integer(code: u64, base: *const u8, offset: isize) -> i64 {
    // SAFETY: the caller holds the element in readable memory.
    unsafe {
        match code {
            code::I8 => i64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 | code::BOOL8 => i64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                i64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                i64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => i64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code::I4 => i64::from(((nibble(base, offset) << 4) as i8) >> 4),
            code::U4 => i64::from(nibble(base, offset)),
            code => decode(code, base, offset) as i64,
        }
    }
}

/// Encodes one value into the element at `offset`, rounding as the operand
/// states. Answers `false` for an encoding written by blocks alone.
#[inline(always)]
unsafe fn encode(view: &View, offset: isize, value: f64) -> bool {
    let base = view.base();
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.encoding {
            code::F32 => put(base, offset * 4, (value as f32).to_le_bytes()),
            code::F64 => put(base, offset * 8, value.to_le_bytes()),
            code::BF16 => put(
                base,
                offset * 2,
                single_to_brain(value as f32).to_le_bytes(),
            ),
            code::F16 => put(
                base,
                offset * 2,
                single_to_half(value as f32).to_le_bytes(),
            ),
            code::F8E4M3 => put(base, offset, [single_to_e4m3(value as f32)]),
            code::F8E5M2 => put(base, offset, [single_to_e5m2(value as f32)]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0.0)]),
            code::I8
            | code::U8
            | code::I16
            | code::I32
            | code::I64
            | code::I4
            | code::U4 => {
                let whole = core::f64::math::round_ties_even(value);
                encode_integer(view, offset, whole as i64);
            }
            code::E2M1 => {
                put_nibble(base, offset, single_to_e2m1(value as f32))
            }
            code::E8M0 => put(base, offset, [double_to_e8m0(value)]),
            _ => return false,
        }
    }
    true
}

/// Encodes one integer into the element at `offset`, wrapping to the width.
#[inline(always)]
unsafe fn encode_integer(view: &View, offset: isize, value: i64) {
    let base = view.base();
    // SAFETY: the caller holds the element in writable memory.
    unsafe {
        match view.encoding {
            code::I8 | code::U8 => put(base, offset, [value as u8]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0)]),
            code::I16 => put(base, offset * 2, (value as i16).to_le_bytes()),
            code::I32 => put(base, offset * 4, (value as i32).to_le_bytes()),
            code::I64 => put(base, offset * 8, value.to_le_bytes()),
            code::I4 | code::U4 => {
                put_nibble(base, offset, (value as u8) & 0x0f)
            }
            _ => {
                if !encode(view, offset, value as f64) {
                    crate::tracing::warn!(
                        "failed to encode an element of code {}",
                        view.encoding
                    );
                }
            }
        }
    }
}

/// Writes one four-bit code, keeping the other nibble of its byte.
#[inline(always)]
unsafe fn put_nibble(base: *mut u8, offset: isize, value: u8) {
    let at = offset.div_euclid(2);
    // SAFETY: the caller holds the element's byte in writable memory.
    unsafe {
        let held = bytes::<1>(base, at)[0];
        let next = if offset.rem_euclid(2) == 0 {
            (held & 0xf0) | (value & 0x0f)
        } else {
            (held & 0x0f) | (value << 4)
        };
        put(base, at, [next]);
    }
}

/// The index of the block element that covers one data index: each axis the
/// block operand names divides by the data extent over the block extent,
/// rounded up; the axes past its rank all fall in one block.
#[inline(always)]
fn blocked(data: &View, block: &View, index: &[usize]) -> [usize; RANK] {
    let mut at = [0_usize; RANK];
    for axis in 0..block.rank {
        let extent = block.extents[axis].max(1);
        let data_extent = data.extents.get(axis).copied().unwrap_or(1);
        let size = data_extent.div_ceil(extent).max(1);
        at[axis] = index.get(axis).copied().unwrap_or(0) / size;
    }
    at
}

/// Reads one element at a full index.
#[inline(always)]
unsafe fn load(view: &View, index: &[usize]) -> f64 {
    // SAFETY: forwarded from the caller.
    unsafe { decode(view.encoding, view.base(), view.offset(index)) }
}

/// Reads one element at a full index with the zero point of `zero` and the
/// block scale of `scale` at the block that covers the index: `(code − zero)
/// · scale`.
#[inline(always)]
unsafe fn dequantized(
    view: &View,
    scale: Option<&View>,
    zero: Option<&View>,
    index: &[usize],
) -> f64 {
    let held = |block: &View| {
        let at = blocked(view, block, index);
        // SAFETY: forwarded from the caller.
        unsafe { load(block, &at[..block.rank]) }
    };
    // SAFETY: forwarded from the caller.
    let value = unsafe { load(view, index) } - zero.map_or(0.0, held);
    scale.map_or(value, |scale| value * held(scale))
}

/// Rounds one value to the precision a row computes in.
#[inline(always)]
fn rounded(value: f64, wide: bool) -> f64 {
    if wide { value } else { f64::from(value as f32) }
}

/// Steps a row-major index over `extents`, answering `false` past the end.
#[inline(always)]
fn advance(index: &mut [usize], extents: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < extents[axis] {
            return true;
        }
        index[axis] = 0;
    }
    false
}

/// The index of a broadcasting operand: its own extent of one pins the axis.
#[inline(always)]
fn broadcast(index: &[usize], view: &View, out: &mut [usize; RANK]) {
    for axis in 0..view.rank {
        let source = index
            .get(axis + index.len().saturating_sub(view.rank))
            .copied()
            .unwrap_or(0);
        out[axis] = if view.extents[axis] == 1 { 0 } else { source };
    }
}

/// The exponential of a binary64 value, in binary64, by the range
/// reduction the binary32 exponential uses with a longer series.
fn exp64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    if value > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if value < -745.133_219_101_941_1 {
        return 0.0;
    }
    let scaled = value * core::f64::consts::LOG2_E;
    let exponent = (scaled + if scaled < 0.0 { -0.5 } else { 0.5 }) as i32;
    let high = 6.931_471_803_691_238e-1;
    let low = 1.908_214_929_270_587_7e-10;
    let reduced =
        (value - f64::from(exponent) * high) - f64::from(exponent) * low;
    let mut term = 1.0;
    let mut sum = 1.0;
    for index in 1..=20 {
        term *= reduced / f64::from(index);
        sum += term;
    }
    let half = exponent / 2;
    let rest = exponent - half;
    sum * f64::from_bits(((half + 1023) as u64) << 52)
        * f64::from_bits(((rest + 1023) as u64) << 52)
}

/// The binary32 exponential every lane answers `Fexp32` with.
#[inline(always)]
fn exp32(value: f32) -> f32 {
    exponential(f64::from(value))
}

/// The hyperbolic tangent, rounded once from binary64.
fn tanh64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    if magnitude > 22.0 {
        return value.signum();
    }
    if magnitude < 1.0e-9 {
        return value;
    }
    let twice = exp64(-2.0 * magnitude);
    let answer = (1.0 - twice) / (1.0 + twice);
    if value < 0.0 { -answer } else { answer }
}

/// The error function, rounded once from binary64: its Maclaurin series
/// below two and the continued fraction of its complement above.
fn erf64(value: f64) -> f64 {
    if value.is_nan() {
        return value;
    }
    let magnitude = value.abs();
    let answer = if magnitude < 2.0 {
        let square = magnitude * magnitude;
        let mut term = magnitude;
        let mut sum = magnitude;
        let mut index = 0.0;
        while term.abs() > 1.0e-17 * sum.abs() {
            index += 1.0;
            term *= -square / index;
            sum += term / (2.0 * index + 1.0);
        }
        sum * core::f64::consts::FRAC_2_SQRT_PI
    } else if magnitude > 6.0 {
        1.0
    } else {
        let mut fraction = 0.0;
        for index in (1..=60).rev() {
            fraction = f64::from(index) / 2.0 / (magnitude + fraction);
        }
        1.0 - exp64(-magnitude * magnitude)
            / (magnitude + fraction)
            / core::f64::math::sqrt(core::f64::consts::PI)
    };
    if value < 0.0 { -answer } else { answer }
}

/// The natural logarithm in binary64 through the binary32 logarithm's
/// reduction.
pub fn ln64(value: f64) -> f64 {
    if value.is_nan() || value < 0.0 {
        return f64::NAN;
    }
    if value == 0.0 {
        return f64::NEG_INFINITY;
    }
    if value.is_infinite() {
        return value;
    }
    let bits = value.to_bits();
    let mut exponent = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mut mantissa =
        f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    if exponent == -1023 {
        let normal = value * f64::from_bits((1023 + 64) << 52);
        let bits = normal.to_bits();
        exponent = ((bits >> 52) & 0x7ff) as i64 - 1023 - 64;
        mantissa =
            f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023 << 52));
    }
    if mantissa > core::f64::consts::SQRT_2 {
        mantissa *= 0.5;
        exponent += 1;
    }
    let ratio = (mantissa - 1.0) / (mantissa + 1.0);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in 1..30 {
        power *= square;
        sum += power / f64::from(2 * index + 1);
    }
    2.0 * sum + exponent as f64 * core::f64::consts::LN_2
}

/// Applies one unary operation at a row's precision.
fn unary_value(
    op: u64,
    value: f64,
    first: f64,
    second: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| rounded(x, wide);
    let narrow = value as f32;
    let exp = |x: f64| {
        if wide {
            exp64(x)
        } else {
            f64::from(exp32(x as f32))
        }
    };
    let sigmoid = |x: f64| r(1.0 / r(1.0 + exp(-x)));
    Some(match op {
        unary::IDENTITY => value,
        unary::NEG => -value,
        unary::ABS => value.abs(),
        unary::EXP => exp(value),
        unary::EXP2 => r(exp64(value * core::f64::consts::LN_2)),
        unary::EXPM1 => r(if value.abs() < 1.0e-5 {
            value + value * value / 2.0
        } else {
            exp64(value) - 1.0
        }),
        unary::LOG => {
            if wide {
                ln64(value)
            } else {
                f64::from(ln(narrow))
            }
        }
        unary::LOG2 => r(ln64(value) / core::f64::consts::LN_2),
        unary::LOG1P => r(if value.abs() < 1.0e-5 {
            value - value * value / 2.0
        } else {
            ln64(1.0 + value)
        }),
        unary::SQRT => r(core::f64::math::sqrt(value)),
        unary::RSQRT => r(1.0 / r(core::f64::math::sqrt(value))),
        unary::RECIPROCAL => r(1.0 / value),
        unary::SIGMOID => sigmoid(value),
        unary::SILU => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let scaled = if beta == 1.0 { value } else { r(beta * value) };
            r(value / r(1.0 + exp(-scaled)))
        }
        unary::TANH => r(tanh64(value)),
        unary::ERF => r(erf64(value)),
        unary::GELU_ERF => {
            let inner = r(erf64(r(value * core::f64::consts::FRAC_1_SQRT_2)));
            r(r(0.5 * value) * r(1.0 + inner))
        }
        unary::GELU_TANH => {
            let cube = r(r(value * value) * value);
            let inner =
                r(0.797_884_560_802_865_4 * r(value + r(0.044_715 * cube)));
            r(r(0.5 * value) * r(1.0 + r(tanh64(inner))))
        }
        unary::RELU => {
            if value > 0.0 {
                value
            } else if value.is_nan() {
                value
            } else {
                0.0
            }
        }
        unary::LEAKY_RELU => {
            if value >= 0.0 {
                value
            } else {
                r(first * value)
            }
        }
        unary::ELU => {
            if value > 0.0 {
                value
            } else {
                r(first * r(exp(value) - 1.0))
            }
        }
        unary::SOFTPLUS => {
            let beta = if first == 0.0 { 1.0 } else { first };
            let threshold = if second == 0.0 { 20.0 } else { second };
            let scaled = r(beta * value);
            if scaled > threshold {
                value
            } else {
                r(r(ln64(1.0 + exp64(scaled))) / beta)
            }
        }
        unary::HARD_SIGMOID => (r(value / 6.0) + 0.5).clamp(0.0, 1.0),
        unary::HARD_SWISH => {
            r(value * r((r(value + 3.0)).clamp(0.0, 6.0) / 6.0))
        }
        unary::MISH => r(value * r(tanh64(ln64(1.0 + exp64(value))))),
        unary::SIN => {
            if wide {
                value.sin_approx()
            } else {
                f64::from(Elementary::sin(narrow))
            }
        }
        unary::COS => {
            if wide {
                value.cos_approx()
            } else {
                f64::from(Elementary::cos(narrow))
            }
        }
        unary::FLOOR => core::f64::math::floor(value),
        unary::CEIL => core::f64::math::ceil(value),
        unary::ROUND => core::f64::math::round(value),
        unary::ROUND_EVEN => core::f64::math::round_ties_even(value),
        unary::TRUNC => core::f64::math::trunc(value),
        unary::POW_SCALAR => {
            // The exponents PyTorch answers by products and roots, in its
            // order of operations; every other exponent through `pow`.
            if first == 2.0 {
                r(value * value)
            } else if first == 1.0 {
                value
            } else if first == 0.0 {
                1.0
            } else if first == 3.0 {
                r(r(value * value) * value)
            } else if first == 0.5 {
                r(core::f64::math::sqrt(value))
            } else if first == -0.5 {
                r(1.0 / r(core::f64::math::sqrt(value)))
            } else if first == -1.0 {
                r(1.0 / value)
            } else if first == -2.0 {
                r(1.0 / r(value * value))
            } else if wide {
                exp64(first * ln64(value))
            } else {
                f64::from(Elementary::pow(narrow, first as f32))
            }
        }
        unary::CLAMP => {
            let low = if first.is_nan() {
                value
            } else {
                value.max(first)
            };
            if second.is_nan() {
                low
            } else {
                low.min(second)
            }
        }
        unary::AFFINE => r(r(first * value) + second),
        unary::NOT => f64::from(u8::from(value == 0.0)),
        unary::SIGN => {
            if value > 0.0 {
                1.0
            } else if value < 0.0 {
                -1.0
            } else {
                value
            }
        }
        unary::SQUARE => r(value * value),
        _ => return None,
    })
}

/// Sine and cosine in binary64 by the binary32 reduction's series, for the
/// rows that compute in binary64.
trait Trigonometric {
    fn sin_approx(self) -> f64;
    fn cos_approx(self) -> f64;
}

impl Trigonometric for f64 {
    fn sin_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => sine,
            1 => cosine,
            2 => -sine,
            _ => -cosine,
        }
    }

    fn cos_approx(self) -> f64 {
        let (quadrant, reduced) = quarter(self);
        let (sine, cosine) = series(reduced);
        match quadrant {
            0 => cosine,
            1 => -sine,
            2 => -cosine,
            _ => sine,
        }
    }
}

/// Reduces an angle by quarter turns.
fn quarter(angle: f64) -> (i64, f64) {
    let turns = core::f64::math::round(angle * core::f64::consts::FRAC_2_PI);
    let reduced = angle - turns * core::f64::consts::FRAC_PI_2;
    ((turns as i64).rem_euclid(4), reduced)
}

/// The Taylor series of sine and cosine near zero.
fn series(value: f64) -> (f64, f64) {
    let square = -value * value;
    let mut sine = value;
    let mut cosine = 1.0;
    let mut sin_term = value;
    let mut cos_term = 1.0;
    for index in 1..14 {
        let twice = f64::from(2 * index);
        sin_term *= square / (twice * (twice + 1.0));
        cos_term *= square / (twice * (twice - 1.0));
        sine += sin_term;
        cosine += cos_term;
    }
    (sine, cosine)
}

/// Applies one binary operation at a row's precision.
fn binary_value(
    op: u64,
    left: f64,
    right: f64,
    alpha: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| rounded(x, wide);
    let scaled = if alpha == 1.0 {
        right
    } else {
        r(alpha * right)
    };
    Some(match op {
        binary::ADD => r(left + scaled),
        binary::SUB => r(left - scaled),
        binary::MUL => r(left * right),
        binary::DIV => r(left / right),
        binary::MAX => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.max(right)
            }
        }
        binary::MIN => {
            if left.is_nan() || right.is_nan() {
                f64::NAN
            } else {
                left.min(right)
            }
        }
        binary::POW => {
            if right == 2.0 {
                r(left * left)
            } else if wide {
                exp64(right * ln64(left))
            } else {
                f64::from(Elementary::pow(left as f32, right as f32))
            }
        }
        binary::REMAINDER => {
            let rest = r(left % right);
            if rest != 0.0 && (rest < 0.0) != (right < 0.0) {
                r(rest + right)
            } else {
                rest
            }
        }
        binary::FLOOR_DIVIDE => core::f64::math::floor(r(left / right)),
        binary::ATAN2 => r(left.atan2_approx(right)),
        binary::EQ => f64::from(u8::from(left == right)),
        binary::NE => f64::from(u8::from(left != right)),
        binary::LT => f64::from(u8::from(left < right)),
        binary::LE => f64::from(u8::from(left <= right)),
        binary::GT => f64::from(u8::from(left > right)),
        binary::GE => f64::from(u8::from(left >= right)),
        binary::AND => f64::from(u8::from(left != 0.0 && right != 0.0)),
        binary::OR => f64::from(u8::from(left != 0.0 || right != 0.0)),
        binary::XOR => f64::from(u8::from((left != 0.0) != (right != 0.0))),
        _ => return None,
    })
}

/// Applies one binary operation to two integers exactly.
fn binary_integer(op: u64, left: i64, right: i64) -> Option<i64> {
    Some(match op {
        binary::ADD => left.wrapping_add(right),
        binary::SUB => left.wrapping_sub(right),
        binary::MUL => left.wrapping_mul(right),
        binary::DIV | binary::FLOOR_DIVIDE => {
            if right == 0 {
                return None;
            }
            left.div_euclid(right)
                - i64::from(right < 0 && left.rem_euclid(right) != 0)
        }
        binary::REMAINDER => {
            if right == 0 {
                return None;
            }
            let rest = left % right;
            if rest != 0 && (rest < 0) != (right < 0) {
                rest + right
            } else {
                rest
            }
        }
        binary::MAX => left.max(right),
        binary::MIN => left.min(right),
        binary::EQ => i64::from(left == right),
        binary::NE => i64::from(left != right),
        binary::LT => i64::from(left < right),
        binary::LE => i64::from(left <= right),
        binary::GT => i64::from(left > right),
        binary::GE => i64::from(left >= right),
        binary::AND => left & right,
        binary::OR => left | right,
        binary::XOR => left ^ right,
        binary::SHIFT_LEFT => left.wrapping_shl(right as u32),
        binary::SHIFT_RIGHT => left.wrapping_shr(right as u32),
        _ => return None,
    })
}

/// The four-quadrant arctangent in binary64.
trait Arctangent {
    fn atan2_approx(self, x: f64) -> f64;
}

impl Arctangent for f64 {
    fn atan2_approx(self, x: f64) -> f64 {
        let y = self;
        if y.is_nan() || x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 && y == 0.0 {
            return if x.is_sign_negative() {
                core::f64::consts::PI.copysign(y)
            } else {
                y
            };
        }
        let (ratio, offset) = if x.abs() >= y.abs() {
            (
                y / x,
                if x < 0.0 {
                    core::f64::consts::PI.copysign(y)
                } else {
                    0.0
                },
            )
        } else {
            (-x / y, core::f64::consts::FRAC_PI_2.copysign(y))
        };
        // atan by argument halving and its series.
        let mut value = ratio;
        let mut doubled = 0;
        while value.abs() > 0.125 {
            value /= 1.0 + core::f64::math::sqrt(1.0 + value * value);
            doubled += 1;
        }
        let square = value * value;
        let mut term = value;
        let mut sum = value;
        for index in 1..20 {
            term *= -square;
            sum += term / f64::from(2 * index + 1);
        }
        sum * f64::from(1_u32 << doubled) + offset
    }
}

/// One byte-aligned float encoding the plain matrix road reads.
trait Element {
    /// Reads the element at `offset` as binary32.
    unsafe fn read(base: *const u8, offset: isize) -> f32;
}

/// Binary32 elements.
struct Single;
/// Bfloat16 elements.
struct Brain;
/// Binary16 elements.
struct Half;

impl Element for Single {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_le_bytes(unsafe { bytes::<4>(base, offset * 4) })
    }
}

impl Element for Brain {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        f32::from_bits(
            u32::from(u16::from_le_bytes(unsafe {
                bytes::<2>(base, offset * 2)
            })) << 16,
        )
    }
}

impl Element for Half {
    #[inline(always)]
    unsafe fn read(base: *const u8, offset: isize) -> f32 {
        // SAFETY: the caller holds the element.
        half_to_single(u16::from_le_bytes(unsafe {
            bytes::<2>(base, offset * 2)
        }))
    }
}

/// Where one row of the plain matrix road reads and how far it reaches.
#[derive(Copy, Clone)]
struct Plain {
    a: *const u8,
    a_row: isize,
    a_step: isize,
    b: *const u8,
    b_first: isize,
    b_depth: isize,
    b_column: isize,
    depth: usize,
    lanes: usize,
}

/// Sums one row of A against `lanes` columns of B: one binary32 sum per
/// column in ascending depth, each product `weight · input` rounded once
/// and added once.
///
/// The depth runs in tiles of B held column-innermost, so every column's
/// sum stays an independent chain and the order of each one is the order
/// of the definition.
unsafe fn plain<A: Element, B: Element>(road: Plain, sums: &mut [f32; TILE]) {
    let mut left = [0.0_f32; TILE];
    let mut tile = [[0.0_f32; TILE]; TILE];
    *sums = [0.0; TILE];
    let mut start = 0;
    while start < road.depth {
        let count = TILE.min(road.depth - start);
        for (offset, held) in left[..count].iter_mut().enumerate() {
            // SAFETY: the caller holds every element of A.
            *held = unsafe {
                A::read(
                    road.a,
                    road.a_row + (start + offset) as isize * road.a_step,
                )
            };
        }
        for lane in 0..road.lanes {
            let column = road.b_first
                + lane as isize * road.b_column
                + start as isize * road.b_depth;
            for (offset, row) in tile[..count].iter_mut().enumerate() {
                // SAFETY: the caller holds every element of B.
                row[lane] = unsafe {
                    B::read(road.b, column + offset as isize * road.b_depth)
                };
            }
        }
        for (row, input) in tile[..count].iter().zip(&left[..count]) {
            for (sum, weight) in sums.iter_mut().zip(row) {
                *sum += *weight * *input;
            }
        }
        start += count;
    }
}

/// The plain road over one pair of encodings, and nothing for a pair it
/// reads no binary32 from.
fn road(a: u64, b: u64) -> Option<unsafe fn(Plain, &mut [f32; TILE])> {
    Some(match (a, b) {
        (code::F32, code::F32) => plain::<Single, Single>,
        (code::F32, code::BF16) => plain::<Single, Brain>,
        (code::F32, code::F16) => plain::<Single, Half>,
        (code::BF16, code::F32) => plain::<Brain, Single>,
        (code::BF16, code::BF16) => plain::<Brain, Brain>,
        (code::BF16, code::F16) => plain::<Brain, Half>,
        (code::F16, code::F32) => plain::<Half, Single>,
        (code::F16, code::BF16) => plain::<Half, Brain>,
        (code::F16, code::F16) => plain::<Half, Half>,
        _ => return None,
    })
}

/// The body of [`gemm`]: `y = alpha · (a @ b) + bias`, each element of `b`
/// read with the block scale of `scale` and the zero point of `zero`.
unsafe fn gemm_body(
    [a, b, y]: [&View; 3],
    bias: Option<&View>,
    alpha: f64,
    scale: Option<&View>,
    zero: Option<&View>,
) -> u64 {
    let rank = y.rank;
    if rank < 2
        || a.rank != rank
        || b.rank != rank
        || bias.is_some_and(|bias| bias.rank != rank)
    {
        return status::SHAPE;
    }
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return status::SHAPE;
    }
    for axis in 0..rank - 2 {
        for view in [a, b] {
            if view.extents[axis] != y.extents[axis] && view.extents[axis] != 1
            {
                return status::SHAPE;
            }
        }
    }
    let bare = scale.is_none() && zero.is_none();
    if a.integral()
        && b.integral()
        && y.integral()
        && bare
        && alpha == 1.0
        && bias.is_none_or(|bias| bias.integral())
    {
        // SAFETY: forwarded from the caller.
        return unsafe { gemm_exact(a, b, y, bias, k) };
    }
    let wide = y.wide();
    let plain = if wide || !bare {
        None
    } else {
        road(a.encoding, b.encoding)
    };
    let mut batch = [0_usize; RANK];
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    let mut sums = [0.0_f64; TILE];
    let mut sums32 = [0.0_f32; TILE];
    loop {
        for row in 0..m {
            let mut first = 0;
            while first < n {
                let lanes = TILE.min(n - first);
                if let Some(plain) = plain {
                    index[..rank - 2].copy_from_slice(&batch[..rank - 2]);
                    index[rank - 2] = row;
                    index[rank - 1] = 0;
                    broadcast(&index[..rank], a, &mut at);
                    let a_row = a.offset(&at[..rank]);
                    index[rank - 2] = 0;
                    index[rank - 1] = first;
                    broadcast(&index[..rank], b, &mut at);
                    let road = Plain {
                        a: a.base(),
                        a_row,
                        a_step: a.strides[rank - 1],
                        b: b.base(),
                        b_first: b.offset(&at[..rank]),
                        b_depth: b.strides[rank - 2],
                        b_column: b.strides[rank - 1],
                        depth: k,
                        lanes,
                    };
                    // SAFETY: the caller holds every element of A and B.
                    unsafe { plain(road, &mut sums32) };
                    for (sum, held) in sums[..lanes].iter_mut().zip(&sums32) {
                        *sum = f64::from(*held);
                    }
                } else {
                    for (lane, sum) in sums[..lanes].iter_mut().enumerate() {
                        let mut sum32 = 0.0_f32;
                        let mut sum64 = 0.0_f64;
                        for depth in 0..k {
                            index[..rank - 2]
                                .copy_from_slice(&batch[..rank - 2]);
                            index[rank - 2] = row;
                            index[rank - 1] = depth;
                            broadcast(&index[..rank], a, &mut at);
                            // SAFETY: the caller holds every element of A.
                            let held = unsafe { load(a, &at[..rank]) };
                            index[rank - 2] = depth;
                            index[rank - 1] = first + lane;
                            broadcast(&index[..rank], b, &mut at);
                            // SAFETY: the caller holds every element of B.
                            let weight = unsafe {
                                dequantized(b, scale, zero, &at[..rank])
                            };
                            if wide {
                                sum64 += weight * held;
                            } else {
                                sum32 += (weight as f32) * (held as f32);
                            }
                        }
                        *sum = if wide { sum64 } else { f64::from(sum32) };
                    }
                }
                for (lane, sum) in sums[..lanes].iter().enumerate() {
                    let mut value = *sum;
                    index[..rank - 2].copy_from_slice(&batch[..rank - 2]);
                    index[rank - 2] = row;
                    index[rank - 1] = first + lane;
                    let out = y.offset(&index[..rank]);
                    if alpha != 1.0 {
                        value = rounded(rounded(alpha, wide) * value, wide);
                    }
                    if let Some(bias) = bias {
                        broadcast(&index[..rank], bias, &mut at);
                        // SAFETY: the caller holds every element of the bias.
                        let added = unsafe { load(bias, &at[..rank]) };
                        value = rounded(value + added, wide);
                    }
                    // SAFETY: the caller holds every element of Y for writing.
                    if !unsafe { encode(y, out, value) } {
                        return status::UNANSWERED;
                    }
                }
                first += lanes;
            }
        }
        if !advance(&mut batch[..rank - 2], &y.extents[..rank - 2]) {
            break;
        }
    }
    status::DONE
}

/// `Gemm` over integer factors into an integer output (`torch._int_mm`, the
/// INT8 matrix product of a tensor unit): every sum exact in 64 bits in
/// ascending depth, the bias added exactly, wrapped to the output's width.
unsafe fn gemm_exact(
    a: &View,
    b: &View,
    y: &View,
    bias: Option<&View>,
    k: usize,
) -> u64 {
    let rank = y.rank;
    every(y, |position| {
        let mut index = [0_usize; RANK];
        let mut at = [0_usize; RANK];
        index[..rank].copy_from_slice(position);
        let column = position[rank - 1];
        let mut sum = 0_i64;
        for depth in 0..k {
            index[rank - 1] = depth;
            broadcast(&index[..rank], a, &mut at);
            // SAFETY: the caller holds every element of A.
            let left = unsafe {
                decode_integer(a.encoding, a.base(), a.offset(&at[..rank]))
            };
            index[rank - 2] = depth;
            index[rank - 1] = column;
            broadcast(&index[..rank], b, &mut at);
            // SAFETY: the caller holds every element of B.
            let right = unsafe {
                decode_integer(b.encoding, b.base(), b.offset(&at[..rank]))
            };
            index[rank - 2] = position[rank - 2];
            sum = sum.wrapping_add(left.wrapping_mul(right));
        }
        if let Some(bias) = bias {
            broadcast(position, bias, &mut at);
            // SAFETY: the caller holds every element of the bias.
            sum = sum.wrapping_add(unsafe {
                decode_integer(
                    bias.encoding,
                    bias.base(),
                    bias.offset(&at[..rank]),
                )
            });
        }
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode_integer(y, y.offset(position), sum) };
        status::DONE
    })
}

/// Walks every element of `y`, handing the index to `each`.
fn every(y: &View, mut each: impl FnMut(&[usize]) -> u64) -> u64 {
    if y.count() == 0 {
        return status::DONE;
    }
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&index[..y.rank]);
        if answer != status::DONE {
            return answer;
        }
        if !advance(&mut index[..y.rank], &y.extents[..y.rank]) {
            return status::DONE;
        }
    }
}

/// Answers whether `view` broadcasts onto `y`: each extent equal or one.
fn fits(view: &View, y: &View) -> bool {
    view.rank <= y.rank
        && (0..view.rank).all(|axis| {
            let extent = view.extents[axis];
            extent == 1 || extent == y.extents[axis + y.rank - view.rank]
        })
}

/// The body of [`map`]: `y = op(x)` with its two scalar attributes.
unsafe fn map_unary_body(
    x: View,
    y: View,
    op: u64,
    first: f64,
    second: f64,
) -> u64 {
    if !fits(&x, &y) {
        return status::SHAPE;
    }
    let wide = y.wide() || x.wide();
    let integral = x.integral()
        && y.integral()
        && matches!(
            op,
            unary::IDENTITY
                | unary::NEG
                | unary::ABS
                | unary::NOT
                | unary::SIGN
        );
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &x, &mut at);
        let out = y.offset(index);
        if integral {
            // SAFETY: the caller holds X and Y.
            unsafe {
                let value = decode_integer(
                    x.encoding,
                    x.base(),
                    x.offset(&at[..x.rank]),
                );
                let answer = match op {
                    unary::NEG => value.wrapping_neg(),
                    unary::ABS => value.wrapping_abs(),
                    unary::NOT => {
                        if x.encoding == code::BOOL8 {
                            i64::from(value == 0)
                        } else {
                            !value
                        }
                    }
                    unary::SIGN => value.signum(),
                    _ => value,
                };
                encode_integer(&y, out, answer);
            }
            return status::DONE;
        }
        // SAFETY: the caller holds X.
        let value = rounded(unsafe { load(&x, &at[..x.rank]) }, wide);
        let Some(answer) = unary_value(op, value, first, second, wide) else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The body of [`zip`]: `y = a op alpha · b`, `b` absent taking `constant`.
unsafe fn map_binary_body(
    a: View,
    b: Option<View>,
    y: View,
    op: u64,
    constant: f64,
    alpha: f64,
) -> u64 {
    if !fits(&a, &y) || b.is_some_and(|b| !fits(&b, &y)) {
        return status::SHAPE;
    }
    let wide = y.wide() || a.wide() || b.is_some_and(|b| b.wide());
    let integral = a.integral()
        && b.is_none_or(|b| b.integral())
        && alpha == 1.0
        && (y.integral()
            || matches!(
                op,
                binary::EQ
                    | binary::NE
                    | binary::LT
                    | binary::LE
                    | binary::GT
                    | binary::GE
            ));
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        let out = y.offset(index);
        broadcast(index, &a, &mut at);
        if integral {
            // SAFETY: the caller holds A, B and Y.
            unsafe {
                let left = decode_integer(
                    a.encoding,
                    a.base(),
                    a.offset(&at[..a.rank]),
                );
                let right = match b {
                    Some(b) => {
                        broadcast(index, &b, &mut at);
                        decode_integer(
                            b.encoding,
                            b.base(),
                            b.offset(&at[..b.rank]),
                        )
                    }
                    None => constant as i64,
                };
                let Some(answer) = binary_integer(op, left, right) else {
                    return status::UNANSWERED;
                };
                encode_integer(&y, out, answer);
            }
            return status::DONE;
        }
        // SAFETY: the caller holds A and B.
        let left = rounded(unsafe { load(&a, &at[..a.rank]) }, wide);
        let right = match b {
            Some(b) => {
                broadcast(index, &b, &mut at);
                // SAFETY: as above.
                rounded(unsafe { load(&b, &at[..b.rank]) }, wide)
            }
            None => rounded(constant, wide),
        };
        let Some(answer) =
            binary_value(op, left, right, rounded(alpha, wide), wide)
        else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, out, answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The body of [`where_`]: `y = c ? a : b`.
unsafe fn select_body([c, a, b, y]: [View; 4]) -> u64 {
    if !fits(&c, &y) || !fits(&a, &y) || !fits(&b, &y) {
        return status::SHAPE;
    }
    let integral = a.integral() && b.integral() && y.integral();
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &c, &mut at);
        // SAFETY: the caller holds every operand.
        unsafe {
            let chosen =
                if decode(c.encoding, c.base(), c.offset(&at[..c.rank])) != 0.0
                {
                    a
                } else {
                    b
                };
            broadcast(index, &chosen, &mut at);
            let out = y.offset(index);
            if integral {
                encode_integer(
                    &y,
                    out,
                    decode_integer(
                        chosen.encoding,
                        chosen.base(),
                        chosen.offset(&at[..chosen.rank]),
                    ),
                );
                status::DONE
            } else if encode(&y, out, load(&chosen, &at[..chosen.rank])) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

/// Walks every row of the innermost axis of `view`, handing the outer index.
fn rows(view: &View, mut each: impl FnMut(&mut [usize; RANK]) -> u64) -> u64 {
    if view.rank == 0 {
        return status::SHAPE;
    }
    if view.count() == 0 {
        return status::DONE;
    }
    let outer = view.rank - 1;
    let mut index = [0_usize; RANK];
    loop {
        let answer = each(&mut index);
        if answer != status::DONE {
            return answer;
        }
        index[outer] = 0;
        if !advance(&mut index[..outer], &view.extents[..outer]) {
            return status::DONE;
        }
    }
}

/// One logit after its scale.
fn logit(value: f64, scale: f64, wide: bool) -> f64 {
    if scale == 1.0 {
        value
    } else {
        rounded(value * rounded(scale, wide), wide)
    }
}

/// The body of [`softmax`] over the innermost axis, `log_softmax` where
/// `log`.
unsafe fn softmax_body(x: &View, y: &View, log: bool) -> u64 {
    if y.rank != x.rank || y.extents != x.extents {
        return status::SHAPE;
    }
    let wide = y.wide();
    let width = x.extents[x.rank.max(1) - 1];
    let exp = |value: f64| {
        if wide {
            exp64(value)
        } else {
            f64::from(exp32(value as f32))
        }
    };
    // SAFETY: the caller holds X.
    let value = |index: &[usize]| rounded(unsafe { load(x, index) }, wide);
    rows(x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        let mut maximum = f64::NEG_INFINITY;
        for column in 0..width {
            index[last] = column;
            let held = value(&index[..x.rank]);
            if held > maximum || held.is_nan() {
                maximum = held;
            }
        }
        let mut total = 0.0;
        for column in 0..width {
            index[last] = column;
            let held = rounded(value(&index[..x.rank]) - maximum, wide);
            total = rounded(total + exp(held), wide);
        }
        let log_total = if log {
            if wide {
                ln64(total)
            } else {
                f64::from(ln(total as f32))
            }
        } else {
            0.0
        };
        for column in 0..width {
            index[last] = column;
            let held = rounded(value(&index[..x.rank]) - maximum, wide);
            let answer = if log {
                rounded(held - log_total, wide)
            } else {
                rounded(exp(held) / total, wide)
            };
            // SAFETY: the caller holds Y for writing.
            if !unsafe { encode(y, y.offset(&index[..y.rank]), answer) } {
                return status::UNANSWERED;
            }
        }
        status::DONE
    })
}

/// The body of [`fold`]: one fold `op` over the axes the bitmask `axes`
/// names.
unsafe fn reduce_body(x: View, y: View, op: u64, axes: u64) -> u64 {
    if y.rank != x.rank {
        return status::SHAPE;
    }
    let mut reduced = [1_usize; RANK];
    let mut count = 1_usize;
    for axis in 0..x.rank {
        if axes >> axis & 1 == 1 {
            if y.extents[axis] != 1 {
                return status::SHAPE;
            }
            reduced[axis] = x.extents[axis];
            count *= x.extents[axis];
        } else if y.extents[axis] != x.extents[axis] {
            return status::SHAPE;
        }
    }
    let wide = y.wide() || x.wide();
    if count == 0 {
        // An empty fold answers its identity.
        let identity = match op {
            fold::SUM | fold::SUM_SQUARES | fold::ANY => 0.0,
            fold::PROD | fold::ALL => 1.0,
            fold::LOG_SUM_EXP => f64::NEG_INFINITY,
            _ => f64::NAN,
        };
        // SAFETY: the caller holds Y for writing.
        return every(&y, |index| {
            if unsafe { encode(&y, y.offset(index), identity) } {
                status::DONE
            } else {
                status::UNANSWERED
            }
        });
    }
    every(&y, |index| {
        let mut inner = [0_usize; RANK];
        let mut source = [0_usize; RANK];
        let mut sum = 0.0_f64;
        let mut product = 1.0_f64;
        let mut best: Option<(f64, usize)> = None;
        let mut any = false;
        let mut all = true;
        let mut position = 0_usize;
        let mut maximum = f64::NEG_INFINITY;
        if op == fold::LOG_SUM_EXP {
            loop {
                for axis in 0..x.rank {
                    source[axis] = if axes >> axis & 1 == 1 {
                        inner[axis]
                    } else {
                        index[axis]
                    };
                }
                // SAFETY: the caller holds X.
                let value =
                    rounded(unsafe { load(&x, &source[..x.rank]) }, wide);
                if value > maximum || value.is_nan() {
                    maximum = value;
                }
                if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                    break;
                }
            }
            inner = [0; RANK];
        }
        loop {
            for axis in 0..x.rank {
                source[axis] = if axes >> axis & 1 == 1 {
                    inner[axis]
                } else {
                    index[axis]
                };
            }
            // SAFETY: the caller holds X.
            let value = rounded(unsafe { load(&x, &source[..x.rank]) }, wide);
            match op {
                fold::SUM | fold::MEAN => sum = rounded(sum + value, wide),
                fold::SUM_SQUARES => {
                    sum = rounded(sum + rounded(value * value, wide), wide)
                }
                fold::PROD => product = rounded(product * value, wide),
                fold::ANY => any |= value != 0.0,
                fold::ALL => all &= value != 0.0,
                fold::MAX | fold::ARG_MAX => {
                    if best.is_none_or(|(held, _)| {
                        value > held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                fold::MIN | fold::ARG_MIN => {
                    if best.is_none_or(|(held, _)| {
                        value < held || (value.is_nan() && !held.is_nan())
                    }) {
                        best = Some((value, position));
                    }
                }
                fold::LOG_SUM_EXP => {
                    let exp = if wide {
                        exp64(rounded(value - maximum, wide))
                    } else {
                        f64::from(exp32((value - maximum) as f32))
                    };
                    sum = rounded(sum + exp, wide);
                }
                _ => return status::UNANSWERED,
            }
            position += 1;
            if !advance(&mut inner[..x.rank], &reduced[..x.rank]) {
                break;
            }
        }
        let answer = match op {
            fold::SUM | fold::SUM_SQUARES => sum,
            fold::MEAN => rounded(sum / rounded(count as f64, wide), wide),
            fold::PROD => product,
            fold::ANY => f64::from(u8::from(any)),
            fold::ALL => f64::from(u8::from(all)),
            fold::MAX | fold::MIN => best.map_or(f64::NAN, |(value, _)| value),
            fold::ARG_MAX | fold::ARG_MIN => {
                let at = best.map_or(0, |(_, at)| at);
                // SAFETY: the caller holds Y for writing.
                unsafe { encode_integer(&y, y.offset(index), at as i64) };
                return status::DONE;
            }
            fold::LOG_SUM_EXP => {
                let log = if wide {
                    ln64(sum)
                } else {
                    f64::from(ln(sum as f32))
                };
                rounded(maximum + log, wide)
            }
            _ => return status::UNANSWERED,
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, y.offset(index), answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The body of [`topk`]: the `k` largest (or smallest) elements of the
/// innermost axis of `x` into `values` and their indices into `indices`.
unsafe fn top_k_body(
    x: &View,
    values: &View,
    indices: &View,
    k: usize,
    largest: bool,
) -> u64 {
    let width = x.extents[x.rank.max(1) - 1];
    if k > width {
        return status::SHAPE;
    }
    // The order: NaN ranks first among the largest, and ties keep the lower
    // index first.
    let before = |a: f64, b: f64| -> bool {
        if largest {
            (a.is_nan() && !b.is_nan()) || a > b
        } else {
            (b.is_nan() && !a.is_nan()) || a < b
        }
    };
    rows(x, |index: &mut [usize; RANK]| {
        let last = x.rank - 1;
        let mut taken_until: Option<(f64, usize)> = None;
        for rank in 0..k {
            let mut best: Option<(f64, usize)> = None;
            for column in 0..width {
                index[last] = column;
                // SAFETY: the caller holds X.
                let value = unsafe { load(x, &index[..x.rank]) };
                let after_taken = match taken_until {
                    None => true,
                    Some((held, at)) => {
                        before(held, value)
                            || (!before(value, held) && column > at)
                    }
                };
                if after_taken
                    && best.is_none_or(|(held, _)| before(value, held))
                {
                    best = Some((value, column));
                }
            }
            let Some((value, column)) = best else {
                return status::SHAPE;
            };
            taken_until = Some((value, column));
            index[last] = rank;
            // SAFETY: the caller holds the outputs for writing.
            unsafe {
                let at = values.offset(&index[..values.rank]);
                if !encode(values, at, value) {
                    return status::UNANSWERED;
                }
                let at = indices.offset(&index[..indices.rank]);
                encode_integer(indices, at, column as i64);
            }
        }
        status::DONE
    })
}

/// The body of [`cumsum`]: the running sum of `x` along `axis` in ascending
/// index order, each partial sum rounded to the precision of `y`.
unsafe fn scan_body(x: &View, y: &View, axis: usize) -> u64 {
    if axis >= x.rank || y.extents != x.extents {
        return status::SHAPE;
    }
    if x.count() == 0 {
        return status::DONE;
    }
    let wide = y.wide();
    let length = x.extents[axis];
    let mut outer_extents = x.extents;
    outer_extents[axis] = 1;
    let mut index = [0_usize; RANK];
    loop {
        let mut held = 0.0;
        for step in 0..length {
            index[axis] = step;
            // SAFETY: the caller holds X.
            let value = rounded(unsafe { load(x, &index[..x.rank]) }, wide);
            held = rounded(held + value, wide);
            // SAFETY: the caller holds Y for writing.
            if !unsafe { encode(y, y.offset(&index[..y.rank]), held) } {
                return status::UNANSWERED;
            }
        }
        index[axis] = 0;
        if !advance(&mut index[..x.rank], &outer_extents[..x.rank]) {
            return status::DONE;
        }
    }
}

/// Maps one index of the indexed operand to the table index it reaches, and
/// nothing for an index outside the table.
///
/// The take form reads `index` at the middle axes of `position`: the
/// table's axes before `axis`, then the index operand's axes, then the
/// table's axes after `axis`. The elementwise form reads `index` at the
/// whole position and replaces axis `axis` with it.
unsafe fn reach(
    table: &View,
    index: &View,
    position: &[usize],
    axis: usize,
    form: u64,
) -> Option<[usize; RANK]> {
    let mut target = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    if form == indexing::ELEMENTWISE {
        at[..index.rank].copy_from_slice(&position[..index.rank]);
        target[..table.rank].copy_from_slice(&position[..table.rank]);
    } else {
        at[..index.rank].copy_from_slice(&position[axis..axis + index.rank]);
        target[..axis].copy_from_slice(&position[..axis]);
        target[axis + 1..table.rank].copy_from_slice(
            &position
                [axis + index.rank..axis + index.rank + table.rank - axis - 1],
        );
    }
    // SAFETY: the caller holds the index operand.
    let held = unsafe {
        decode_integer(
            index.encoding,
            index.base(),
            index.offset(&at[..index.rank]),
        )
    };
    let extent = table.extents[axis] as i64;
    let held = if held < 0 { held + extent } else { held };
    target[axis] = usize::try_from(held).ok().filter(|_| held < extent)?;
    Some(target)
}

/// The body of [`index_select`] and [`gather`]: each element of `y` the
/// table element its index reaches.
unsafe fn gather_body(
    table: &View,
    index: &View,
    y: &View,
    axis: usize,
    form: u64,
) -> u64 {
    let expected = if form == indexing::ELEMENTWISE {
        index.rank
    } else {
        table.rank + index.rank - 1
    };
    if axis >= table.rank || y.rank != expected {
        return status::SHAPE;
    }
    let integral = table.integral() && y.integral();
    let plain = table.encoding == y.encoding
        && !matches!(
            table.encoding,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    every(y, |position| {
        // SAFETY: the caller holds the table, the index operand and Y.
        unsafe {
            let out = y.offset(position);
            let Some(target) = reach(table, index, position, axis, form) else {
                return status::INDEX;
            };
            let from = table.offset(&target[..table.rank]);
            if plain {
                let (size, _) = element(table.encoding);
                ::core::ptr::copy_nonoverlapping(
                    table.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    size,
                );
            } else if integral {
                let value = decode_integer(table.encoding, table.base(), from);
                encode_integer(y, out, value);
            } else if !encode(y, out, load(table, &target[..table.rank])) {
                return status::UNANSWERED;
            }
        }
        status::DONE
    })
}

/// The body of the scatters: each element of `source` into the table element
/// its index reaches, assigned or added as `mode` names.
unsafe fn scatter_body(
    table: &View,
    index: &View,
    source: &View,
    axis: usize,
    mode: u64,
    form: u64,
) -> u64 {
    let expected = if form == indexing::ELEMENTWISE {
        index.rank
    } else {
        table.rank + index.rank - 1
    };
    if axis >= table.rank || source.rank != expected {
        return status::SHAPE;
    }
    let wide = table.wide();
    let plain = table.encoding == source.encoding
        && mode == combine::ASSIGN
        && !matches!(
            table.encoding,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    every(source, |position| {
        // SAFETY: the caller holds the table, the index operand and the source.
        unsafe {
            let Some(target) = reach(table, index, position, axis, form) else {
                return status::INDEX;
            };
            let into = table.offset(&target[..table.rank]);
            if plain {
                let (size, _) = element(table.encoding);
                ::core::ptr::copy(
                    source
                        .base()
                        .offset(source.offset(position) * size as isize),
                    table.base().offset(into * size as isize),
                    size,
                );
                return status::DONE;
            }
            let value = rounded(load(source, position), wide);
            let answer = match mode {
                combine::ASSIGN => value,
                _ => rounded(load(table, &target[..table.rank]) + value, wide),
            };
            if !encode(table, into, answer) {
                return status::UNANSWERED;
            }
            status::DONE
        }
    })
}

/// The body of [`copy`] and [`dequantize`]: each element of `x`, read with
/// the block scale of `scale` and the zero point of `zero`, broadcast to `y`
/// in `y`'s encoding; a float written into an integer truncates toward zero
/// where `toward_zero`.
unsafe fn convert_body(
    x: &View,
    y: &View,
    scale: Option<&View>,
    zero: Option<&View>,
    toward_zero: bool,
) -> u64 {
    if !fits(x, y) {
        return status::SHAPE;
    }
    let bare = scale.is_none() && zero.is_none();
    let integral = x.integral() && y.integral() && bare;
    let plain = x.encoding == y.encoding
        && bare
        && !matches!(
            x.encoding,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    every(y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, x, &mut at);
        let (from, out) = (x.offset(&at[..x.rank]), y.offset(index));
        // SAFETY: the caller holds X and Y.
        unsafe {
            if plain {
                let (size, _) = element(x.encoding);
                ::core::ptr::copy(
                    x.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    size,
                );
            } else if integral {
                let value = decode_integer(x.encoding, x.base(), from);
                encode_integer(y, out, value);
            } else {
                let value = dequantized(x, scale, zero, &at[..x.rank]);
                let value = match toward_zero {
                    true => core::f64::math::trunc(value),
                    false => value,
                };
                if !encode(y, out, value) {
                    return status::UNANSWERED;
                }
            }
        }
        status::DONE
    })
}

/// The body of [`full`] and [`arange`]: `start`, or `start + i · step` at
/// element `i` in row-major order where `step` holds.
unsafe fn fill_body(y: &View, start: f64, step: Option<f64>) -> u64 {
    let mut position = 0_u64;
    every(y, |index| {
        let value = step.map_or(start, |step| start + position as f64 * step);
        position += 1;
        // SAFETY: the caller holds Y for writing.
        unsafe {
            if y.integral() {
                encode_integer(y, y.offset(index), value as i64);
                status::DONE
            } else if encode(y, y.offset(index), value) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

/// The exact product of two binary64 values as a rounded product and its
/// error (Veltkamp's split, Dekker's product).
#[inline(always)]
fn exact_product(a: f64, b: f64) -> (f64, f64) {
    let split = |x: f64| {
        let held = 134_217_729.0 * x;
        let high = held - (held - x);
        (high, x - high)
    };
    let product = a * b;
    let (a_high, a_low) = split(a);
    let (b_high, b_low) = split(b);
    (
        product,
        ((a_high * b_high - product) + a_high * b_low + a_low * b_high)
            + a_low * b_low,
    )
}

/// `a·b + c` rounded once into the precision a row computes in.
///
/// Binary32 operands: the product is exact in binary64, the sum rounds to
/// odd in binary64 and then to nearest binary32, which is the correctly
/// rounded fused result. Binary64 operands: the exact product split into a
/// rounded product and its error, the sum's own error added back once.
#[inline(always)]
fn fused(a: f64, b: f64, c: f64, wide: bool) -> f64 {
    if wide {
        let (product, error) = exact_product(a, b);
        let sum = product + c;
        if !sum.is_finite() {
            return sum;
        }
        let back = sum - product;
        let lost = (product - (sum - back)) + (c - back);
        return sum + (lost + error);
    }
    let product = a * b;
    let sum = product + c;
    let back = sum - product;
    let lost = (product - (sum - back)) + (c - back);
    if lost == 0.0 || !sum.is_finite() {
        return f64::from(sum as f32);
    }
    let bits = sum.to_bits();
    let odd = if bits & 1 == 1 {
        sum
    } else if (lost > 0.0) == (sum > 0.0) {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    };
    f64::from(odd as f32)
}

/// Applies one `MapTernary` operation at a row's precision.
fn ternary_value(
    op: u64,
    a: f64,
    b: f64,
    c: f64,
    value: f64,
    wide: bool,
) -> Option<f64> {
    let r = |x: f64| rounded(x, wide);
    Some(match op {
        ternary::FMA => fused(a, b, c, wide),
        ternary::MUL_ADD => {
            let scaled = if value == 1.0 { a } else { r(value * a) };
            r(c + r(scaled * b))
        }
        ternary::MUL_DIV => {
            let scaled = if value == 1.0 { a } else { r(value * a) };
            r(c + r(scaled / b))
        }
        ternary::LERP => {
            let span = r(b - a);
            if c.abs() < 0.5 {
                r(a + r(c * span))
            } else {
                r(b - r(span * r(1.0 - c)))
            }
        }
        ternary::CLAMP => {
            // `min(max(a, b), c)` in the order of `std::max` and `std::min`.
            if a.is_nan() || b.is_nan() || c.is_nan() {
                f64::NAN
            } else {
                let low = if a < b { b } else { a };
                if c < low { c } else { low }
            }
        }
        _ => return None,
    })
}

/// The body of [`map_ternary`]: `y = op(a, b, c)` with its scalar `value`.
unsafe fn map_ternary_body(
    [a, b, c, y]: [View; 4],
    op: u64,
    value: f64,
) -> u64 {
    if !fits(&a, &y) || !fits(&b, &y) || !fits(&c, &y) {
        return status::SHAPE;
    }
    let wide = y.wide() || a.wide() || b.wide() || c.wide();
    let value = rounded(value, wide);
    every(&y, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &a, &mut at);
        // SAFETY: the caller holds A, B and C.
        let first = rounded(unsafe { load(&a, &at[..a.rank]) }, wide);
        broadcast(index, &b, &mut at);
        // SAFETY: as above.
        let second = rounded(unsafe { load(&b, &at[..b.rank]) }, wide);
        broadcast(index, &c, &mut at);
        // SAFETY: as above.
        let third = rounded(unsafe { load(&c, &at[..c.rank]) }, wide);
        let Some(answer) = ternary_value(op, first, second, third, value, wide)
        else {
            return status::UNANSWERED;
        };
        // SAFETY: the caller holds Y for writing.
        if unsafe { encode(&y, y.offset(index), answer) } {
            status::DONE
        } else {
            status::UNANSWERED
        }
    })
}

/// The largest and the smallest value an encoding holds: the saturation
/// bounds of a quantised write.
#[must_use]
const fn bounds(code: u64) -> (f64, f64) {
    match code {
        code::F8E4M3 => (448.0, -448.0),
        code::F8E5M2 => (57344.0, -57344.0),
        code::E2M1 => (6.0, -6.0),
        code::I8 => (127.0, -128.0),
        code::U8 | code::BOOL8 => (255.0, 0.0),
        code::I4 => (7.0, -8.0),
        code::U4 => (15.0, 0.0),
        code::I16 => (32767.0, -32768.0),
        code::I32 => (2_147_483_647.0, -2_147_483_648.0),
        code::I64 => (9.223_372_036_854_776e18, -9.223_372_036_854_776e18),
        code::F16 => (65504.0, -65504.0),
        code::BF16 => (3.389_531_389_251_535_5e38, -3.389_531_389_251_535_5e38),
        code::F32 => (f32::MAX as f64, -(f32::MAX as f64)),
        _ => (f64::MAX, -f64::MAX),
    }
}

/// Steps a row-major index over the box `[low, high)`, answering `false`
/// past its end.
#[inline(always)]
fn advance_within(index: &mut [usize], low: &[usize], high: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < high[axis] {
            return true;
        }
        index[axis] = low[axis];
    }
    false
}

/// `⌊log2 value⌋` of one positive finite binary64 value.
#[inline(always)]
fn exponent_of(value: f64) -> i64 {
    let bits = value.to_bits();
    let field = ((bits >> 52) & 0x7ff) as i64;
    if field == 0 {
        // A subnormal: the position of its leading bit.
        let mantissa = bits & ((1 << 52) - 1);
        -1074 + 63 - i64::from(mantissa.leading_zeros())
    } else {
        field - 1023
    }
}

/// The scale and the zero point of one block of `Quantize` from its
/// statistics `[max|x|, min(0, x), max(0, x)]` and the bounds
/// `[qmin, qmax, floor]`, at a row's precision: the one rule every lane
/// answers a computed block with.
#[must_use]
fn block_scale(
    form: u64,
    statistics: [f64; 3],
    bounds: [f64; 3],
    wide: bool,
) -> (f64, f64) {
    let [largest, minimum, maximum] = statistics;
    let [qmin, qmax, floor] = bounds;
    let floored = |scale: f64| {
        if floor > 0.0 && scale < floor {
            floor
        } else {
            scale
        }
    };
    match form {
        scaling::ABSMAX => {
            (floored(rounded(largest / rounded(qmax, wide), wide)), 0.0)
        }
        scaling::RANGE => {
            let scale = floored(rounded(
                rounded(maximum - minimum, wide) / rounded(qmax - qmin, wide),
                wide,
            ));
            let zero = if scale == 0.0 {
                qmin
            } else {
                let shifted =
                    rounded(qmin - rounded(minimum / scale, wide), wide);
                core::f64::math::round_ties_even(shifted.clamp(qmin, qmax))
            };
            (scale, zero)
        }
        _ => {
            let exponent = if largest == 0.0 {
                -127
            } else {
                (exponent_of(largest) - exponent_of(qmax)).clamp(-127, 127)
            };
            (
                floored(f64::from_bits(((exponent + 1023) as u64) << 52)),
                0.0,
            )
        }
    }
}

/// One quantised value from `x / scale` and the zero point, before its
/// write: whole and saturated for an integer encoding (ties to even, or
/// toward zero), saturated for a float encoding, which rounds it once as it
/// encodes it.
#[must_use]
fn quantized(
    ratio: f64,
    zero: f64,
    bounds: [f64; 2],
    integer: bool,
    toward_zero: bool,
    wide: bool,
) -> f64 {
    let [qmin, qmax] = bounds;
    if integer {
        let whole = if toward_zero {
            core::f64::math::trunc(ratio)
        } else {
            core::f64::math::round_ties_even(ratio)
        };
        let whole = if whole.is_nan() { zero } else { whole + zero };
        whole.clamp(qmin, qmax)
    } else {
        let shifted = rounded(ratio + zero, wide);
        if shifted.is_nan() {
            shifted
        } else {
            shifted.clamp(qmin, qmax)
        }
    }
}

/// The body of the quantisers: `x` into `q` under the block scales `s` and
/// the block zero points `z` (absent for a symmetric encoding), each block
/// scale and zero point computed from `x` by the rule `form` where
/// `computes` and read from `s` and `z` otherwise; `qmax` and `qmin` absent
/// take the encoding's own bounds, and `floor` above zero is the least
/// scale.
///
/// A computed block scale is encoded into S first and read back, so Q and the
/// stored S always dequantise together; Q is `saturate(rounded(x / s) + z)`
/// for an integer encoding and `saturate(x / s + z)` rounded once for a
/// float encoding.
unsafe fn quantize_body(
    [x, q, s]: [View; 3],
    z: Option<View>,
    form: u64,
    [qmin, qmax]: [Option<f64>; 2],
    floor: f64,
    computes: bool,
) -> u64 {
    let (top, bottom) = bounds(q.encoding);
    let (qmax, qmin) = (qmax.unwrap_or(top), qmin.unwrap_or(bottom));
    if q.rank != x.rank
        || q.extents[..q.rank] != x.extents[..x.rank]
        || s.rank > x.rank
        || z.is_some_and(|z| {
            z.rank != s.rank || z.extents[..z.rank] != s.extents[..s.rank]
        })
    {
        return status::SHAPE;
    }
    if !matches!(form, scaling::ABSMAX | scaling::RANGE | scaling::EXPONENT) {
        return status::UNANSWERED;
    }
    let wide = x.wide() || q.wide() || s.wide();
    if computes {
        let answer = every(&s, |block| {
            let mut low = [0_usize; RANK];
            let mut high = [1_usize; RANK];
            for axis in 0..x.rank {
                if axis < s.rank {
                    let size =
                        x.extents[axis].div_ceil(s.extents[axis].max(1)).max(1);
                    low[axis] = block[axis] * size;
                    high[axis] = (low[axis] + size).min(x.extents[axis]);
                } else {
                    high[axis] = x.extents[axis];
                }
            }
            let mut largest = 0.0_f64;
            let mut minimum = 0.0_f64;
            let mut maximum = 0.0_f64;
            let mut index = low;
            if (0..x.rank).all(|axis| low[axis] < high[axis]) {
                loop {
                    // SAFETY: the caller holds X.
                    let value =
                        rounded(unsafe { load(&x, &index[..x.rank]) }, wide);
                    if !value.is_nan() {
                        largest = largest.max(value.abs());
                        minimum = minimum.min(value);
                        maximum = maximum.max(value);
                    }
                    if !advance_within(
                        &mut index[..x.rank],
                        &low[..x.rank],
                        &high[..x.rank],
                    ) {
                        break;
                    }
                }
            }
            let (scale, zero) = block_scale(
                form,
                [largest, minimum, maximum],
                [qmin, qmax, floor],
                wide,
            );
            let mut at = [0_usize; RANK];
            at[..s.rank].copy_from_slice(&block[..s.rank]);
            // SAFETY: the caller holds S and Z for writing.
            unsafe {
                if !encode(&s, s.offset(&at[..s.rank]), scale) {
                    return status::UNANSWERED;
                }
                if let Some(z) = z {
                    if z.integral() {
                        encode_integer(
                            &z,
                            z.offset(&at[..z.rank]),
                            zero as i64,
                        );
                    } else if !encode(&z, z.offset(&at[..z.rank]), zero) {
                        return status::UNANSWERED;
                    }
                }
            }
            status::DONE
        });
        if answer != status::DONE {
            return answer;
        }
    }
    let integral = q.integral();
    every(&q, |index| {
        let at = blocked(&x, &s, index);
        // SAFETY: the caller holds X, S and Z, and Q for writing.
        unsafe {
            let value = rounded(load(&x, index), wide);
            let scale = rounded(load(&s, &at[..s.rank]), wide);
            let zero = match z {
                Some(z) => {
                    decode(z.encoding, z.base(), z.offset(&at[..z.rank]))
                }
                None => 0.0,
            };
            let ratio = if scale == 0.0 || scale.is_nan() {
                0.0
            } else {
                rounded(value / scale, wide)
            };
            let out = q.offset(index);
            let held =
                quantized(ratio, zero, [qmin, qmax], integral, false, wide);
            if integral {
                encode_integer(&q, out, held as i64);
                status::DONE
            } else if encode(&q, out, held) {
                status::DONE
            } else {
                status::UNANSWERED
            }
        }
    })
}

/// The body of [`masked_select`], [`nonzero`] and [`flatnonzero`]: the
/// values of `x` (absent for the coordinate and position forms) the mask `m`
/// selects where it reads nonzero, written from the first element of `y` in
/// row-major order of the walk, up to its outermost extent, and into `n` how
/// many elements the mask selects, every one counted. The walk spans X's
/// extents where M broadcasts onto X, and M's extents otherwise.
unsafe fn compact_body(
    x: Option<View>,
    [m, y, n]: [View; 3],
    form: u64,
) -> u64 {
    let walk = match (form, x) {
        (selecting::VALUES, Some(x)) if fits(&m, &x) => x,
        (selecting::VALUES, Some(x)) if fits(&x, &m) => m,
        (selecting::VALUES, _) => return status::SHAPE,
        _ => m,
    };
    let capacity = if y.rank == 0 { 1 } else { y.extents[0] };
    match form {
        selecting::VALUES | selecting::POSITIONS if y.rank != 1 => {
            return status::SHAPE;
        }
        selecting::COORDINATES if y.rank != 2 || y.extents[1] != walk.rank => {
            return status::SHAPE;
        }
        selecting::VALUES | selecting::POSITIONS | selecting::COORDINATES => {}
        _ => return status::UNANSWERED,
    }
    let copies = x.is_some_and(|x| {
        x.encoding == y.encoding
            && !matches!(
                x.encoding,
                code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
            )
    });
    let integral = x.is_some_and(|x| x.integral()) && y.integral();
    let mut count = 0_usize;
    let mut position = 0_i64;
    let answer = every(&walk, |index| {
        let mut at = [0_usize; RANK];
        broadcast(index, &m, &mut at);
        // SAFETY: the caller holds M.
        let chosen =
            unsafe { decode(m.encoding, m.base(), m.offset(&at[..m.rank])) }
                != 0.0;
        let here = position;
        position += 1;
        if !chosen {
            return status::DONE;
        }
        let slot = count;
        count += 1;
        if slot >= capacity {
            return status::DONE;
        }
        // SAFETY: the caller holds X, and Y for writing.
        unsafe {
            match form {
                selecting::VALUES => {
                    let Some(x) = x else { return status::MALFORMED };
                    broadcast(index, &x, &mut at);
                    let out = y.offset(&[slot]);
                    if copies {
                        let (size, _) = element(x.encoding);
                        ::core::ptr::copy(
                            x.base().offset(
                                x.offset(&at[..x.rank]) * size as isize,
                            ),
                            y.base().offset(out * size as isize),
                            size,
                        );
                    } else if integral {
                        encode_integer(
                            &y,
                            out,
                            decode_integer(
                                x.encoding,
                                x.base(),
                                x.offset(&at[..x.rank]),
                            ),
                        );
                    } else if !encode(&y, out, load(&x, &at[..x.rank])) {
                        return status::UNANSWERED;
                    }
                }
                selecting::POSITIONS => {
                    encode_integer(&y, y.offset(&[slot]), here)
                }
                _ => {
                    for (axis, coordinate) in index.iter().enumerate() {
                        encode_integer(
                            &y,
                            y.offset(&[slot, axis]),
                            *coordinate as i64,
                        );
                    }
                }
            }
        }
        status::DONE
    });
    if answer != status::DONE {
        return answer;
    }
    // SAFETY: the caller holds N for writing.
    unsafe { encode_integer(&n, n.offset(&[0; RANK][..n.rank]), count as i64) };
    status::DONE
}

/// The body of [`scaled_dot_product_attention`] over `[batch, positions,
/// heads, width]` operands: the additive or truth-value `mask` over
/// `[batch, queries, keys]`, one logit of `sinks` per query head joining
/// every softmax, a nonzero `window` keeping the last `window` positions.
unsafe fn attend_body(
    [q, k, v, y]: [View; 4],
    mask: Option<View>,
    sinks: Option<View>,
    scale: f64,
    window: usize,
    causal: bool,
) -> u64 {
    if q.rank != 4 || k.rank != 4 || v.rank != 4 || y.rank != 4 {
        return status::SHAPE;
    }
    let [batch, queries, heads, depth] =
        [q.extents[0], q.extents[1], q.extents[2], q.extents[3]];
    let [keys, kv_heads, value_depth] =
        [k.extents[1], k.extents[2], v.extents[3]];
    if kv_heads == 0
        || heads % kv_heads != 0
        || k.extents[3] != depth
        || v.extents[1] != keys
        || v.extents[2] != kv_heads
        || y.extents[..4] != [batch, queries, heads, value_depth]
    {
        return status::SHAPE;
    }
    let group = heads / kv_heads;
    let wide = y.wide();
    let exp = |value: f64| {
        if wide {
            exp64(value)
        } else {
            f64::from(exp32(value as f32))
        }
    };
    let valid = keys;
    for image in 0..batch {
        for query in 0..queries {
            let at = (valid + query).saturating_sub(queries);
            for head in 0..heads {
                let kv = head / group;
                let score = |slot: usize| -> Option<f64> {
                    if causal && slot > at || window != 0 && slot + window <= at
                    {
                        return None;
                    }
                    let mut sum = 0.0_f64;
                    for lane in 0..depth {
                        // SAFETY: the caller holds Q and K.
                        let (left, right) = unsafe {
                            (
                                load(&q, &[image, query, head, lane]),
                                load(&k, &[image, slot, kv, lane]),
                            )
                        };
                        sum = rounded(sum + rounded(left * right, wide), wide);
                    }
                    let mut held = logit(sum, scale, wide);
                    if let Some(mask) = mask {
                        let mut index = [0_usize; RANK];
                        broadcast(&[image, query, slot], &mask, &mut index);
                        // SAFETY: the caller holds the mask.
                        let masked =
                            unsafe { load(&mask, &index[..mask.rank]) };
                        if mask.encoding == code::BOOL8 {
                            if masked == 0.0 {
                                return None;
                            }
                        } else {
                            held = rounded(held + masked, wide);
                        }
                    }
                    Some(held)
                };
                let sunk = sinks.map(|sinks| {
                    // SAFETY: the caller holds the sinks.
                    rounded(unsafe { load(&sinks, &[head]) }, wide)
                });
                let mut maximum = sunk.unwrap_or(f64::NEG_INFINITY);
                for slot in 0..valid {
                    if let Some(held) = score(slot) {
                        if held > maximum || held.is_nan() {
                            maximum = held;
                        }
                    }
                }
                let mut start = 0;
                while start < value_depth.max(1) {
                    let count = COLUMNS.min(value_depth - start);
                    let mut output = [0.0_f64; COLUMNS];
                    let mut total = 0.0_f64;
                    for slot in 0..valid {
                        let Some(held) = score(slot) else { continue };
                        let weight = exp(rounded(held - maximum, wide));
                        total = rounded(total + weight, wide);
                        for (lane, sum) in
                            output[..count].iter_mut().enumerate()
                        {
                            // SAFETY: the caller holds V.
                            let value = unsafe {
                                load(&v, &[image, slot, kv, start + lane])
                            };
                            *sum = rounded(
                                *sum + rounded(weight * value, wide),
                                wide,
                            );
                        }
                    }
                    if let Some(sunk) = sunk {
                        total = rounded(
                            total + exp(rounded(sunk - maximum, wide)),
                            wide,
                        );
                    }
                    for (lane, sum) in output[..count].iter().enumerate() {
                        let answer = if total == 0.0 {
                            0.0
                        } else {
                            rounded(*sum / total, wide)
                        };
                        // SAFETY: the caller holds Y for writing.
                        if !unsafe {
                            encode(
                                &y,
                                y.offset(&[image, query, head, start + lane]),
                                answer,
                            )
                        } {
                            return status::UNANSWERED;
                        }
                    }
                    start += count;
                    if value_depth == 0 {
                        break;
                    }
                }
            }
        }
    }
    status::DONE
}
