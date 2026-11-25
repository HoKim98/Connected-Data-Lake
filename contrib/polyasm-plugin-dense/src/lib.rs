//! The dense extension instruction set of PolyASM: the operators of the
//! framework operator module of wasm-direct-core over strided tensors of
//! every encoding it reads, the product of two matrices first.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions and the vector
//! set, is its fallback: a machine spells each function it accelerates with an
//! engine of its own and every other one through that body. A machine that
//! accelerates this set spells an engine for every [`Name`].

#![expect(
    clippy::as_conversions,
    reason = "the encodings convert as the framework operator module of \
              wasm-direct-core converts them, with `as`"
)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(core_float_math)]
#![no_std]

pub mod consts;

use ::core::{array, mem::transmute, slice, str::FromStr};
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_vector::{self as vector, F32x16, I32x16, U32x16};

use self::consts::{
    AHEAD, BAND, BANDED, BLOCK, CHUNK, E2M1, GROUP, RANK, SPAN, STEP, TILE,
    VECTOR, VECTORS, binary, code, status,
};

/// One function of this set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// The copy of a strided tensor into another encoding, [`__copy`].
    Copy,
    /// The product of two strided tensors, [`__gemm`].
    Gemm,
    /// The softmax of a strided tensor over one axis, [`__softmax`].
    Softmax,
    /// The binary element-wise function of two strided tensors, [`__zip`].
    Zip,
}

/// Answers the function of each name.
impl FromStr for Name {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, ()> {
        match name {
            "copy" => Ok(Self::Copy),
            "gemm" => Ok(Self::Gemm),
            "softmax" => Ok(Self::Softmax),
            "zip" => Ok(Self::Zip),
            _ => Err(()),
        }
    }
}

/// One tensor: an address, an encoding and a strided layout over at most
/// [`RANK`] axes, outermost first. Strides count elements and may be zero
/// (a broadcast axis) or negative.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operand {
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

impl Operand {
    /// A new axis of extent one before axis `axis`.
    #[must_use]
    fn unsqueeze(self, axis: usize) -> Self {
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

    /// The axes in the order `order` names.
    #[must_use]
    fn permute(self, order: &[usize]) -> Self {
        let mut view = self;
        for (axis, &from) in order.iter().enumerate().take(self.rank) {
            view.extents[axis] = self.extents[from];
            view.strides[axis] = self.strides[from];
        }
        view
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

    /// The view with outer axes of extent one up to `rank` axes.
    #[must_use]
    fn lifted(self, rank: usize) -> Self {
        let mut view = self;
        while view.rank < rank {
            view = view.unsqueeze(0);
        }
        view
    }

    /// How many elements the view names.
    #[must_use]
    fn count(&self) -> usize {
        self.extents[..self.rank].iter().product()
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

/// Whether an encoding holds integers or truth values.
#[must_use]
const fn integral(encoding: u64) -> bool {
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

/// Writes the softmax of `x` over its axis `axis` into `y`, `log_softmax`
/// where `log`, and answers its [`status`] word: each row less its largest
/// element (a NaN the largest), the exponential of each difference through
/// the exponential of the math set (binary64 where `y` is binary64), their
/// sum in ascending order, each exponential over the sum (the logarithm of
/// the sum subtracted from each difference where `log`), every step rounded
/// to the precision of the row.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(dense, softmax)]
pub extern "polyasm" fn __softmax(
    y: Operand,
    x: Operand,
    axis: usize,
    log: bool,
) -> u64 {
    let (x, y) = (x.innermost(axis), y.innermost(axis));
    let along = |view: &Operand| view.strides[view.rank.max(1) - 1] == 1;
    let served = !log && x.rank > 0 && along(&x) && along(&y);
    let road = match (!served, x.encoding, y.encoding) {
        (true, ..) => None,
        (_, code::F32, code::F32) => Some(softened::<Single, Single> as Soft),
        (_, code::F32, code::BF16) => Some(softened::<Single, Brain> as Soft),
        (_, code::BF16, code::F32) => Some(softened::<Brain, Single> as Soft),
        (_, code::BF16, code::BF16) => Some(softened::<Brain, Brain> as Soft),
        _ => None,
    };
    if y.rank != x.rank || y.extents != x.extents {
        return status::SHAPE;
    }
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road(&x, &y),
            None => softmax_body(&x, &y, log),
        }
    }
}

/// One row road of [`__softmax`].
type Soft = unsafe fn(&Operand, &Operand) -> u64;

/// The binary32 exponential of the softmax: the exponential of the math set.
#[inline(always)]
fn exp32(value: f32) -> f32 {
    ::polyasm_plugin_math::__exp_f32(value)
}

/// The row road of [`__softmax`] over rows whose elements lie one after the
/// other: each row read as binary32 three times, as [`softmax_body`] reads
/// each element of these encodings, every answer narrowed once into the
/// encoding of `y`.
unsafe fn softened<X: Element, Y: Element>(x: &Operand, y: &Operand) -> u64 {
    let width = x.extents[x.rank - 1] as isize;
    rows(x, |index| {
        let (from, to) =
            (x.offset(&index[..x.rank]), y.offset(&index[..y.rank]));
        // SAFETY: the caller holds the rows of X and Y.
        let value = |i: isize| unsafe { X::read(x.base(), from + i) };
        let mut maximum = f32::NEG_INFINITY;
        for i in 0..width {
            let held = value(i);
            if held > maximum || held.is_nan() {
                maximum = held;
            }
        }
        let mut total = 0.0_f32;
        for i in 0..width {
            total += exp32(value(i) - maximum);
        }
        for i in 0..width {
            let answer = exp32(value(i) - maximum) / total;
            // SAFETY: the caller holds the row of Y for writing.
            unsafe { Y::write(y.base(), to + i, answer) };
        }
        status::DONE
    })
}

/// The body of [`__softmax`] over the innermost axis, `log_softmax` where
/// `log`.
unsafe fn softmax_body(x: &Operand, y: &Operand, log: bool) -> u64 {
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
        let log_total = if log { rounded(ln64(total), wide) } else { 0.0 };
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

/// Walks every row of the innermost axis of `view`, handing the outer index.
fn rows(
    view: &Operand,
    mut each: impl FnMut(&mut [usize; RANK]) -> u64,
) -> u64 {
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

/// Writes `y = a op alpha · b` for one [`binary`] op code over every element
/// of `y`, `a` and `b` broadcast to it and `b` absent taking `constant`, and
/// answers its [`status`] word: a float op computes in binary32 (binary64
/// where an operand is binary64) and narrows once into the encoding of `y`,
/// an integer op computes exactly.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(dense, zip)]
pub extern "polyasm" fn __zip(
    y: Operand,
    a: Operand,
    b: Option<Operand>,
    op: u64,
    constant: f64,
    alpha: f64,
) -> u64 {
    let (a, b) = (a.lifted(y.rank), b.map(|b| b.lifted(y.rank)));
    let road = self::lined(&a, b.as_ref(), &y, op);
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe {
        match road {
            Some(road) => road([&a, &y], b.as_ref(), op, [constant, alpha]),
            None => map_binary_body(a, b, y, op, constant, alpha),
        }
    }
}

/// One road of the rows of an element-wise function.
type Lined = unsafe fn([&Operand; 2], Option<&Operand>, u64, [f64; 2]) -> u64;

/// The row road of [`__zip`] where it serves: the sum, the difference, the
/// product and the quotient over binary32 and BF16 operands that fit `y`,
/// the elements of each row of `y` one after the other and those of each
/// row of `a` and `b` one after the other or one element over the row.
fn lined(
    a: &Operand,
    b: Option<&Operand>,
    y: &Operand,
    op: u64,
) -> Option<Lined> {
    let last = y.rank.checked_sub(1)?;
    let along = |view: &Operand| {
        fits(view, y) && (view.strides[last] == 1 || view.extents[last] == 1)
    };
    let served =
        matches!(op, binary::ADD | binary::SUB | binary::MUL | binary::DIV)
            && y.strides[last] == 1
            && y.count() > 0
            && along(a)
            && b.is_none_or(along);
    let b = b.map_or(a.encoding, |b| b.encoding);
    let road: Lined = match (served, a.encoding, b, y.encoding) {
        (false, ..) => return None,
        (_, code::F32, code::F32, code::F32) => {
            zipped::<Single, Single, Single>
        }
        (_, code::F32, code::F32, code::BF16) => {
            zipped::<Single, Single, Brain>
        }
        (_, code::F32, code::BF16, code::F32) => {
            zipped::<Single, Brain, Single>
        }
        (_, code::F32, code::BF16, code::BF16) => {
            zipped::<Single, Brain, Brain>
        }
        (_, code::BF16, code::F32, code::F32) => {
            zipped::<Brain, Single, Single>
        }
        (_, code::BF16, code::F32, code::BF16) => {
            zipped::<Brain, Single, Brain>
        }
        (_, code::BF16, code::BF16, code::F32) => {
            zipped::<Brain, Brain, Single>
        }
        (_, code::BF16, code::BF16, code::BF16) => {
            zipped::<Brain, Brain, Brain>
        }
        _ => return None,
    };
    Some(road)
}

/// The row road of [`__zip`]: each row of `y` one loop over its elements,
/// each element of `a` and `b` read as binary32, the op in binary32 (the
/// product `alpha · b` rounded once first where `alpha` is not one), the
/// answer narrowed once into the encoding of `y`, as [`map_binary_body`]
/// answers each element of these encodings.
unsafe fn zipped<A: Element, B: Element, Y: Element>(
    [a, y]: [&Operand; 2],
    b: Option<&Operand>,
    op: u64,
    [constant, alpha]: [f64; 2],
) -> u64 {
    let last = y.rank - 1;
    let width = y.extents[last];
    let step = |view: &Operand| isize::from(view.extents[last] != 1);
    let alpha = rounded(alpha, false) as f32;
    let scaled = |right: f32| if alpha == 1.0 { right } else { alpha * right };
    let constant = rounded(constant, false) as f32;
    let mut index = [0_usize; RANK];
    let mut at = [0_usize; RANK];
    loop {
        broadcast(&index[..y.rank], a, &mut at);
        let (a_first, a_step) = (a.offset(&at[..a.rank]), step(a));
        let (b_first, b_step) = b.map_or((0, 0), |b| {
            broadcast(&index[..y.rank], b, &mut at);
            (b.offset(&at[..b.rank]), step(b))
        });
        let y_first = y.offset(&index);
        for i in 0..width as isize {
            // SAFETY: the caller holds every element of A, B and Y.
            unsafe {
                let left = A::read(a.base(), a_first + i * a_step);
                let right = match b {
                    Some(b) => B::read(b.base(), b_first + i * b_step),
                    None => constant,
                };
                let value = match op {
                    binary::ADD => left + scaled(right),
                    binary::SUB => left - scaled(right),
                    binary::MUL => left * right,
                    _ => left / right,
                };
                Y::write(y.base(), y_first + i, value);
            }
        }
        if !advance(&mut index[..last], &y.extents[..last]) {
            return status::DONE;
        }
    }
}

/// Writes every element of `x`, broadcast to `y`, into `y` in the encoding
/// of `y`, and answers its [`status`] word: a float written into an integer
/// truncates toward zero, an element of one encoding moves as its bytes.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(dense, copy)]
pub extern "polyasm" fn __copy(y: Operand, x: Operand) -> u64 {
    let x = x.lifted(y.rank);
    let toward_zero = integral(y.encoding) && !integral(x.encoding);
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe { copy_body(&x, &y, toward_zero) }
}

/// The body of [`__copy`]: each row of `y` whose elements and those of `x`
/// lie one after the other in one encoding of whole bytes moves as one run
/// of bytes, every other element through its encoding.
unsafe fn copy_body(x: &Operand, y: &Operand, toward_zero: bool) -> u64 {
    if !fits(x, y) {
        return status::SHAPE;
    }
    let integral = x.integral() && y.integral();
    let plain = x.encoding == y.encoding
        && !matches!(
            x.encoding,
            code::E2M1 | code::I4 | code::U4 | code::Q4_0 | code::Q8_0
        );
    let last = y.rank.max(1) - 1;
    let along = y.strides[last] == 1 && x.strides[last] == 1;
    if plain && along && y.count() > 0 {
        let (size, _) = element(x.encoding);
        let width = y.extents[last];
        let mut index = [0_usize; RANK];
        let mut at = [0_usize; RANK];
        loop {
            broadcast(&index[..y.rank], x, &mut at);
            let (from, out) = (x.offset(&at[..x.rank]), y.offset(&index));
            // SAFETY: the caller holds the run of X and of Y.
            unsafe {
                ::core::ptr::copy(
                    x.base().offset(from * size as isize),
                    y.base().offset(out * size as isize),
                    width * size,
                );
            }
            if !advance(&mut index[..last], &y.extents[..last]) {
                return status::DONE;
            }
        }
    }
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
                let value = load(x, &at[..x.rank]);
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

/// Answers whether `view` broadcasts onto `y`: each extent equal or one.
fn fits(view: &Operand, y: &Operand) -> bool {
    view.rank <= y.rank
        && (0..view.rank).all(|axis| {
            let extent = view.extents[axis];
            extent == 1 || extent == y.extents[axis + y.rank - view.rank]
        })
}

/// The bytes one element of an encoding spans, as a fraction
/// `bytes / elements` (block encodings span whole blocks).
#[must_use]
const fn element(encoding: u64) -> (usize, usize) {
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

/// Writes `y = alpha · (a @ b) + bias` over the innermost two axes, every
/// outer axis a batch (extent one broadcasts), and answers its [`status`]
/// word: binary32 sums, each product rounded once and added once, in
/// ascending depth on the panel road and in sixteen chains summed in one
/// fixed tree on the dot road ([`dot`]), binary64 in ascending depth where
/// `y` is binary64, the bias added once and the sum narrowed once into the
/// encoding of `y`; every sum exact over integer factors into an integer
/// `y`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(dense, gemm)]
pub extern "polyasm" fn __gemm(
    y: Operand,
    a: Operand,
    b: Operand,
    bias: Option<Operand>,
    alpha: f64,
) -> u64 {
    let rank = y.rank.max(a.rank).max(b.rank).max(2);
    let [a, b, y] = [a, b, y].map(|view| view.lifted(rank));
    let bias = bias.map(|bias| bias.lifted(rank));
    // SAFETY: every operand names memory its caller holds for its role.
    unsafe { gemm_body([&a, &b, &y], bias.as_ref(), alpha) }
}

/// The body of [`__gemm`]: `y = alpha · (a @ b) + bias`, each matrix of the
/// batch on the panel road where it reads two float encodings into a
/// binary32 sum, else on the general road.
unsafe fn gemm_body(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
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
    if a.integral()
        && b.integral()
        && y.integral()
        && alpha == 1.0
        && bias.is_none_or(|bias| bias.integral())
    {
        // SAFETY: forwarded from the caller.
        return unsafe { gemm_exact(a, b, y, bias, k) };
    }
    let road = if y.wide() {
        None
    } else {
        road(a.encoding, b.encoding)
    };
    let mut batch = [0_usize; RANK];
    loop {
        let done = match road {
            // SAFETY: forwarded from the caller.
            Some(road) => unsafe { road([a, b, y], bias, alpha, &batch) },
            // SAFETY: forwarded from the caller.
            None => unsafe { general([a, b, y], bias, alpha, &batch) },
        };
        if done != status::DONE {
            return done;
        }
        if !advance(&mut batch[..rank - 2], &y.extents[..rank - 2]) {
            break;
        }
    }
    status::DONE
}

/// Writes the sum `value` of the cell `index` of `y`: times `alpha`, the
/// bias at its place added, each step rounded to the precision of the row,
/// narrowed into the encoding of `y`. Answers `false` for an encoding
/// written by blocks alone.
#[inline(always)]
unsafe fn cell(
    y: &Operand,
    bias: Option<&Operand>,
    alpha: f64,
    index: &[usize],
    value: f64,
) -> bool {
    let wide = y.wide();
    let mut value = value;
    if alpha != 1.0 {
        value = rounded(rounded(alpha, wide) * value, wide);
    }
    if let Some(bias) = bias {
        let mut at = [0_usize; RANK];
        broadcast(index, bias, &mut at);
        // SAFETY: the caller holds every element of the bias.
        let added = unsafe { load(bias, &at[..index.len()]) };
        value = rounded(value + added, wide);
    }
    // SAFETY: the caller holds every element of Y for writing.
    unsafe { encode(y, y.offset(index), value) }
}

/// The general road over the matrix of the batch index `batch`: each element
/// of `a` and `b` read through its encoding, one sum per cell in ascending
/// depth, binary64 where `y` is binary64, else binary32.
unsafe fn general(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> u64 {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let wide = y.wide();
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    let mut sums = [0.0_f64; TILE];
    for row in 0..m {
        let mut first = 0;
        while first < n {
            let lanes = TILE.min(n - first);
            for (lane, sum) in sums[..lanes].iter_mut().enumerate() {
                let mut sum32 = 0.0_f32;
                let mut sum64 = 0.0_f64;
                for depth in 0..k {
                    index[rank - 2] = row;
                    index[rank - 1] = depth;
                    broadcast(&index[..rank], a, &mut at);
                    // SAFETY: the caller holds every element of A.
                    let held = unsafe { load(a, &at[..rank]) };
                    index[rank - 2] = depth;
                    index[rank - 1] = first + lane;
                    broadcast(&index[..rank], b, &mut at);
                    // SAFETY: the caller holds every element of B.
                    let weight = unsafe { load(b, &at[..rank]) };
                    if wide {
                        sum64 += weight * held;
                    } else {
                        sum32 += (weight as f32) * (held as f32);
                    }
                }
                *sum = if wide { sum64 } else { f64::from(sum32) };
            }
            for (lane, &sum) in sums[..lanes].iter().enumerate() {
                index[rank - 2] = row;
                index[rank - 1] = first + lane;
                // SAFETY: forwarded from the caller.
                if !unsafe { cell(y, bias, alpha, &index[..rank], sum) } {
                    return status::UNANSWERED;
                }
            }
            first += lanes;
        }
    }
    status::DONE
}

/// One road of a matrix of the batch.
type Road =
    unsafe fn([&Operand; 3], Option<&Operand>, f64, &[usize; RANK]) -> u64;

/// The panel road over one pair of float encodings, and nothing for a pair
/// it reads no binary32 from.
fn road(a: u64, b: u64) -> Option<Road> {
    Some(match (a, b) {
        (code::F32, code::F32) => panel::<Single, Single>,
        (code::F32, code::BF16) => panel::<Single, Brain>,
        (code::F32, code::F16) => panel::<Single, Half>,
        (code::BF16, code::F32) => panel::<Brain, Single>,
        (code::BF16, code::BF16) => dot,
        (code::BF16, code::F16) => panel::<Brain, Half>,
        (code::F16, code::F32) => panel::<Half, Single>,
        (code::F16, code::BF16) => panel::<Half, Brain>,
        (code::F16, code::F16) => panel::<Half, Half>,
        _ => return None,
    })
}

/// The dot road over the matrix of the batch index `batch`, for BF16 rows of
/// `a` and BF16 columns of `b` both held along the depth on four-byte
/// bounds, else the panel road: the depth of each cell in blocks of
/// [`VECTOR`] pairs of depths, one vector of sixteen chains a cell, lane `j`
/// summing the products of the depths `2j` and `2j + 1` of each block in
/// ascending depth, each product `weight · input` rounded once and added
/// once, a lane past the depth adding a zero, then the sixteen chains summed
/// in one fixed tree ([`total`]).
///
/// The rows of `y` go in groups of four, each group over three columns at a
/// time, and a row past the last group alone over four columns at a time,
/// every word of `a` and `b` read once a tile.
unsafe fn dot(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> u64 {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    index[rank - 2] = 0;
    index[rank - 1] = 0;
    broadcast(&index[..rank], a, &mut at);
    let a_first = a.offset(&at[..rank]);
    broadcast(&index[..rank], b, &mut at);
    let b_first = b.offset(&at[..rank]);
    let [down, across] = [a.strides[rank - 2], b.strides[rank - 1]];
    let lower = b.strides[rank - 2];
    let [even, level] = [across, lower].map(|stride| {
        [a_first, b_first, down, stride]
            .iter()
            .all(|&at| at >= 0 && at.rem_euclid(2) == 0)
    });
    let bound = [a.base(), b.base()]
        .iter()
        .all(|&base| (base as usize).is_multiple_of(4));
    let rows = a.strides[rank - 1] == 1;
    let along = even && rows && lower == 1;
    let lined = level && rows && across == 1;
    let words = |base: *mut u8, first: isize| {
        // SAFETY: the caller holds the `k` BF16 elements from `first`, the
        // words of the row on four-byte bounds.
        unsafe {
            let at = base.offset(first * 2).cast::<i32>();
            slice::from_raw_parts(at, k / 2)
        }
    };
    let x = |r: usize| words(a.base(), a_first + r as isize * down);
    let w = |c: usize| words(b.base(), b_first + c as isize * across);
    let y_first = y.offset(&index[..rank]);
    let [y_down, y_across] = [y.strides[rank - 2], y.strides[rank - 1]];
    let biased = bias.map(|bias| {
        broadcast(&index[..rank], bias, &mut at);
        let stride = |axis: usize| match bias.extents[axis] {
            1 => 0,
            _ => bias.strides[axis],
        };
        let first = bias.offset(&at[..rank]);
        (bias, first, [stride(rank - 2), stride(rank - 1)])
    });
    // The cell `(r, c)` as [`cell`] writes it, its places counted from the
    // first cell of the matrix.
    let write = |r: usize, c: usize, value: f32| {
        let (r, c) = (r as isize, c as isize);
        let mut value = f64::from(value);
        if alpha != 1.0 {
            value = rounded(rounded(alpha, false) * value, false);
        }
        if let Some((bias, first, [down, across])) = biased {
            let at = first + r * down + c * across;
            // SAFETY: the caller holds every element of the bias.
            let added = unsafe { decode(bias.encoding, bias.base(), at) };
            value = rounded(value + added, false);
        }
        let out = y_first + r * y_down + c * y_across;
        // SAFETY: the caller holds every element of Y for writing.
        unsafe { encode(y, out, value) }
    };
    // The cells `(r, c..)` of `values` as `write` writes each of them, a row
    // of BF16 or binary32 cells one after the other with `alpha` one in one
    // loop.
    let line = |r: usize, c: usize, values: &[f32]| {
        let brain = y.encoding == code::BF16;
        let row = (brain || y.encoding == code::F32) && y_across == 1;
        if !row || alpha != 1.0 {
            let each = |(j, &value): (usize, &f32)| write(r, c + j, value);
            return values.iter().enumerate().all(each);
        }
        let out = y_first + r as isize * y_down + c as isize;
        for (j, &value) in values.iter().enumerate() {
            let mut value = value;
            if let Some((bias, first, [down, across])) = biased {
                let at = first + r as isize * down + (c + j) as isize * across;
                // SAFETY: the caller holds every element of the bias.
                let added = unsafe { decode(bias.encoding, bias.base(), at) };
                value = (f64::from(value) + added) as f32;
            }
            let at = out + j as isize;
            // SAFETY: the caller holds every element of Y for writing.
            unsafe {
                match brain {
                    true => put(
                        y.base(),
                        at * 2,
                        single_to_brain(value).to_le_bytes(),
                    ),
                    false => put(y.base(), at * 4, value.to_le_bytes()),
                }
            }
        }
        true
    };
    #[cfg(not(bootstrap))]
    if (along || lined) && bound && m >= BANDED && k.is_multiple_of(2 * VECTOR)
    {
        let stride = [across, lower].map(|stride| stride.unsigned_abs() / 2);
        // The block of `lanes` columns from `left` over the depths
        // `deep..deep + depth` of `extents` widened into the panel.
        let pack = |extents: [usize; 3], left: usize, panel: &mut Panel| {
            // SAFETY: the caller holds every element of B, its words on
            // four-byte bounds.
            unsafe {
                match lined {
                    true => {
                        let first = b.base().offset(b_first * 2).cast();
                        rowed(first, stride[1], extents, left, panel);
                    }
                    false => {
                        spread(w(left).as_ptr(), stride[0], extents, panel)
                    }
                }
            }
        };
        return match banded(&x, &pack, [m, n, k], &line) {
            true => status::DONE,
            false => status::UNANSWERED,
        };
    }
    if !(along && bound && k.is_multiple_of(2)) {
        // SAFETY: forwarded from the caller.
        return unsafe { panel::<Brain, Brain>([a, b, y], bias, alpha, batch) };
    }
    let ahead = match 4 * across.unsigned_abs() * 2 <= AHEAD {
        true => 4 * across.unsigned_abs() / 2,
        false => 0,
    };
    let mut r = 0;
    while r < m {
        let tall = m - r >= 4;
        let mut c = 0;
        while c < n {
            let done = match (tall, n - c) {
                (true, 3..) => {
                    let sums = tile::<4, 3>(
                        array::from_fn(|g| x(r + g)),
                        array::from_fn(|j| w(c + j)),
                        0,
                    );
                    (0..4).all(|g| {
                        (0..3).all(|j| write(r + g, c + j, total(sums[g][j])))
                    })
                }
                (true, _) => {
                    let xs = array::from_fn(|g| x(r + g));
                    let sums = tile::<4, 1>(xs, [w(c)], 0);
                    (0..4).all(|g| write(r + g, c, total(sums[g][0])))
                }
                (false, 4..) => {
                    let ws = array::from_fn(|j| w(c + j));
                    let sums = tile::<1, 4>([x(r)], ws, ahead);
                    line(r, c, &sums[0].map(total))
                }
                (false, _) => {
                    let sums = tile::<1, 1>([x(r)], [w(c)], 0);
                    write(r, c, total(sums[0][0]))
                }
            };
            if !done {
                return status::UNANSWERED;
            }
            c += match (tall, n - c) {
                (true, 3..) => 3,
                (false, 4..) => 4,
                _ => 1,
            };
        }
        r += if tall { 4 } else { 1 };
    }
    status::DONE
}

/// Answers the sixteen chains of each cell of `R` rows of `a` against `C`
/// columns of `b`, each a slice of the words of its BF16 elements along the
/// depth: each block of [`VECTOR`] words one load of the vector set a row and
/// a column, its low halves the even depths and its high halves the odd
/// depths, each product of the column with the row added into the sixteen
/// chains of the cell, the even depth first. The sums stay in a frame of
/// their own, every vector of it read and written whole, so each loop
/// unrolls whole and every vector of the tile stays a value of the machine.
/// A tile of one row past a fetch distance `ahead` of zero fetches, with
/// each block of words of a column, the line `ahead` words past it.
#[inline(always)]
fn tile<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
) -> [[F32x16; C]; R] {
    let mut out = [[[0.0; VECTOR]; C]; R];
    self::chains::<R, C>(xs, ws, ahead, &mut out);
    out
}

/// Writes into `out` the chains [`tile`] answers, its own sums held in a
/// frame of their own and written out whole through the vector set, so no
/// store of a sum reaches memory inside the loops.
#[inline(never)]
fn chains<const R: usize, const C: usize>(
    xs: [&[i32]; R],
    ws: [&[i32]; C],
    ahead: usize,
    out: &mut [[F32x16; C]; R],
) {
    let words = xs.first().map_or(0, |x| x.len());
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let split = |held: I32x16| {
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        let [low, held] = [vector::__i32x16_mul(held, shift), held]
            .map(|lanes| unsafe { transmute::<I32x16, F32x16>(lanes) });
        [low, vector::__f32x16_bitselect(held, [0.0; VECTOR], mask)]
    };
    let (xs, ws) = (xs.map(<[i32]>::as_ptr), ws.map(<[i32]>::as_ptr));
    let load = |row: *const i32, start: usize, end: usize| {
        // SAFETY: `start..end` lies inside the `words` words of every row
        // and column the tile reads.
        let run = unsafe { slice::from_raw_parts(row.add(start), end - start) };
        split(vector::__i32x16_load_partial(run))
    };
    let row = |sum: &mut [F32x16; C],
               weights: &[[F32x16; 2]; C],
               [even, odd]: [F32x16; 2]| {
        for (acc, [low, high]) in sum.iter_mut().zip(weights) {
            *acc = vector::__f32x16_add(*acc, vector::__f32x16_mul(*low, even));
            *acc = vector::__f32x16_add(*acc, vector::__f32x16_mul(*high, odd));
        }
    };
    let mut sums = [[[-0.0_f32; VECTOR]; C]; R];
    let half = R.div_ceil(2);
    for start in (0..words).step_by(VECTOR) {
        let end = words.min(start + VECTOR);
        let weights: [[F32x16; 2]; C] =
            array::from_fn(|j| load(ws[j], start, end));
        if R == 1 && ahead > 0 {
            for &column in &ws {
                let line = column.wrapping_add(start + ahead).cast::<u8>();
                memory::__fetch(line);
            }
        }
        if R == 1 {
            let (top, bottom) = sums.split_at_mut(half);
            let (high, low) = xs.split_at(half);
            for (sum, &x) in top.iter_mut().zip(high) {
                row(sum, &weights, load(x, start, end));
            }
            for (sum, &x) in bottom.iter_mut().zip(low) {
                row(sum, &weights, load(x, start, end));
            }
            continue;
        }
        for (sum, &x) in sums.iter_mut().zip(&xs) {
            let [even, odd] = load(x, start, end);
            for (acc, [low, high]) in sum.iter_mut().zip(&weights) {
                *acc = vector::__f32x16_add(
                    *acc,
                    vector::__f32x16_mul(*low, even),
                );
                *acc = vector::__f32x16_add(
                    *acc,
                    vector::__f32x16_mul(*high, odd),
                );
            }
        }
    }
    for (to, sum) in out.iter_mut().zip(&sums) {
        for (to, &sum) in to.iter_mut().zip(sum) {
            vector::__f32x16_store_partial(to, sum);
        }
    }
}

/// Answers the sum of the sixteen chains of a cell in one fixed tree: each
/// lane with the lane eight past it, then four, two and one past it.
fn total(lanes: F32x16) -> f32 {
    let eights: [f32; 8] = array::from_fn(|lane| lanes[lane] + lanes[lane + 8]);
    let fours: [f32; 4] =
        array::from_fn(|lane| eights[lane] + eights[lane + 4]);
    let twos: [f32; 2] = array::from_fn(|lane| fours[lane] + fours[lane + 2]);
    twos[0] + twos[1]
}

/// The band road of [`dot`] over [`BANDED`] rows of `y` or more and a depth
/// of whole blocks of [`VECTOR`] pairs: the rows of `y` in chunks of [`BAND`]
/// rows, its columns in blocks of [`SPAN`] columns and the depth in steps of
/// [`STEP`] depths. Each step widens its depths of the columns of the block
/// into one panel of binary32 lanes through `pack` ([`spread`] or [`rowed`])
/// and those of each [`BLOCK`] rows of the chunk into one block of binary32
/// lanes through [`widened`], both in one order of the depths, and the
/// product of the
/// matrix set sums the block against the panel; the first step writes the
/// sums of the chunk and every later step adds its sums into them, so each
/// cell sums its steps in ascending depth; `line` then writes each row of
/// the chunk over the block.
#[cfg(not(bootstrap))]
#[inline(never)]
fn banded<'a>(
    x: &impl Fn(usize) -> &'a [i32],
    pack: &impl Fn([usize; 3], usize, &mut Panel),
    [m, n, k]: [usize; 3],
    line: &impl Fn(usize, usize, &[f32]) -> bool,
) -> bool {
    let mut panel = [[0.0_f32; SPAN]; STEP];
    let mut block = [[0.0_f32; STEP]; BLOCK];
    let mut cells = [[0.0_f32; SPAN]; BLOCK];
    let mut sums = [[0.0_f32; SPAN]; BAND];
    for top in (0..m).step_by(BAND) {
        let chunk = BAND.min(m - top);
        for left in (0..n).step_by(SPAN) {
            let lanes = SPAN.min(n - left);
            for deep in (0..k).step_by(STEP) {
                let depth = STEP.min(k - deep);
                pack([deep, depth, lanes], left, &mut panel);
                for row in (0..chunk).step_by(BLOCK) {
                    let count = BLOCK.min(chunk - row);
                    for (r, to) in block[..count].iter_mut().enumerate() {
                        let words = &x(top + row + r)[deep / 2..];
                        widened(&words[..depth / 2], to);
                    }
                    let shape = matrix::Shape {
                        rows: count,
                        columns: lanes,
                        depth,
                        strides: [STEP, SPAN, SPAN],
                    };
                    let (a, b) = (block.as_flattened(), panel.as_flattened());
                    let to = match deep {
                        0 => &mut sums[row..row + count],
                        _ => &mut cells[..count],
                    };
                    matrix::__gemm_f32(shape, a, b, to.as_flattened_mut());
                    if deep == 0 {
                        continue;
                    }
                    for (sum, cell) in
                        sums[row..].iter_mut().zip(&cells[..count])
                    {
                        let (sum, cell) =
                            (sum.as_chunks_mut().0, cell.as_chunks().0);
                        for (sum, &cell) in sum.iter_mut().zip(cell) {
                            *sum = vector::__f32x16_add(*sum, cell);
                        }
                    }
                }
            }
            for (r, sum) in sums[..chunk].iter().enumerate() {
                if !line(top + r, left, &sum[..lanes]) {
                    return false;
                }
            }
        }
    }
    true
}

/// Widens the depths `deep..deep + depth` of `lanes` columns of BF16 words
/// along the depth into the panel, the column `j` from `first` plus `j` times
/// `stride` words, a column past `lanes` reading the last one: one gather of
/// the vector set reads the pair of depths `2i` and `2i + 1` of sixteen
/// columns, the even depth into the row `i` of its block of [`VECTOR`] pairs
/// and the odd depth into the row [`VECTOR`] past it, the order of the depths
/// [`widened`] writes.
#[inline(never)]
unsafe fn spread(
    first: *const i32,
    stride: usize,
    [deep, depth, lanes]: [usize; 3],
    panel: &mut [[f32; SPAN]; STEP],
) {
    let word = |j: usize| {
        let at = j.min(lanes - 1) * stride + deep / 2;
        u32::try_from(at).unwrap_or(u32::MAX)
    };
    let mut indices: [U32x16; SPAN / VECTOR] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let reach = (lanes - 1) * stride + (deep + depth) / 2;
    // SAFETY: the caller holds every word of the reach.
    let words = unsafe { slice::from_raw_parts(first.cast::<u32>(), reach) };
    let [shift, mask, next] = [1 << 16, -1 << 16, 1].map(|lane| [lane; VECTOR]);
    let blocks = panel[..depth].as_chunks_mut::<{ 2 * VECTOR }>().0;
    for rows in blocks {
        let (evens, odds) = rows.split_at_mut(VECTOR);
        for (even, odd) in evens.iter_mut().zip(odds) {
            let (even, odd) = (even.as_chunks_mut().0, odd.as_chunks_mut().0);
            for ((low, high), at) in even.iter_mut().zip(odd).zip(&mut indices)
            {
                // SAFETY: sixteen lanes of 32 bits each hold the bits of
                // sixteen lanes of any other 32-bit type.
                unsafe {
                    let held = transmute::<U32x16, I32x16>(
                        vector::__u32x16_gather(words, at),
                    );
                    let shifted = vector::__i32x16_mul(held, shift);
                    *low = transmute::<I32x16, F32x16>(shifted);
                    let held = transmute::<I32x16, F32x16>(held);
                    *high =
                        vector::__f32x16_bitselect(held, [0.0; VECTOR], mask);
                    let at32 = transmute::<U32x16, I32x16>(*at);
                    *at = transmute::<I32x16, U32x16>(vector::__i32x16_add(
                        at32, next,
                    ));
                }
            }
        }
    }
}

/// The panel of the band road: [`STEP`] depths of [`SPAN`] columns.
type Panel = [[f32; SPAN]; STEP];

/// Widens the depths `deep..deep + depth` of `lanes` columns from `left` of
/// BF16 rows of `b` held along its columns into the panel, the row of the
/// depth `d` from `first` plus `d` times `down` words, a column past `lanes`
/// reading the last one: one gather of the vector set reads the words of
/// sixteen columns of one row, each even column the low half of its word and
/// each odd column the high half, the rows of the panel in the order of the
/// depths [`widened`] writes.
#[inline(never)]
unsafe fn rowed(
    first: *const i32,
    down: usize,
    [deep, depth, lanes]: [usize; 3],
    left: usize,
    panel: &mut Panel,
) {
    let column = |c: usize| left + c.min(lanes - 1);
    let word = |c: usize| u32::try_from(column(c) / 2).unwrap_or(u32::MAX);
    let columns: [U32x16; SPAN / VECTOR] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let reach = (deep + depth - 1) * down + column(SPAN) / 2 + 1;
    // SAFETY: the caller holds every word of the reach.
    let words = unsafe { slice::from_raw_parts(first.cast::<u32>(), reach) };
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let parity: I32x16 = array::from_fn(|j| [-1, 0][j % 2]);
    let pairs = 2 * VECTOR;
    for (p, row) in panel[..depth].iter_mut().enumerate() {
        let within = p % pairs;
        let place = match within < VECTOR {
            true => 2 * within,
            false => 2 * (within - VECTOR) + 1,
        };
        let line = (deep + p - within + place) * down;
        let line = [i32::try_from(line).unwrap_or(i32::MAX); VECTOR];
        let runs = row.as_chunks_mut::<VECTOR>().0;
        for (to, columns) in runs.iter_mut().zip(&columns) {
            // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
            // lanes of any other 32-bit type.
            unsafe {
                let columns = transmute::<U32x16, I32x16>(*columns);
                let at = vector::__i32x16_add(columns, line);
                let at = transmute::<I32x16, U32x16>(at);
                let held = transmute::<U32x16, I32x16>(
                    vector::__u32x16_gather(words, &at),
                );
                let low = vector::__i32x16_mul(held, shift);
                let low = transmute::<I32x16, F32x16>(low);
                let held = transmute::<I32x16, F32x16>(held);
                let high =
                    vector::__f32x16_bitselect(held, [0.0; VECTOR], mask);
                *to = vector::__f32x16_bitselect(low, high, parity);
            }
        }
    }
}

/// Widens one row of BF16 words along the depth into binary32 lanes: each
/// block of [`VECTOR`] words one load of the vector set, its even depths
/// into the first [`VECTOR`] lanes of its block of the row and its odd
/// depths into the next [`VECTOR`] lanes.
#[inline(always)]
fn widened(words: &[i32], to: &mut [f32; STEP]) {
    let [shift, mask] = [1 << 16, -1 << 16].map(|lane| [lane; VECTOR]);
    let blocks = to.as_chunks_mut::<{ 2 * VECTOR }>().0;
    for (run, block) in words.chunks(VECTOR).zip(blocks) {
        let held = vector::__i32x16_load_partial(run);
        let (even, odd) = block.split_at_mut(VECTOR);
        // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
        // lanes of any other 32-bit type.
        let [low, held] = [vector::__i32x16_mul(held, shift), held]
            .map(|lanes| unsafe { transmute::<I32x16, F32x16>(lanes) });
        let high = vector::__f32x16_bitselect(held, [0.0; VECTOR], mask);
        vector::__f32x16_store_partial(even, low);
        vector::__f32x16_store_partial(odd, high);
    }
}

/// The columns of one block of the panel road, a vector of the vector set
/// each [`VECTOR`] of them.
type Block = [F32x16; VECTORS];

/// The panel road over the matrix of the batch index `batch`: one binary32
/// sum per cell in ascending depth, each product `weight · input` rounded
/// once and added once.
///
/// The rows of `y` go in chunks of [`CHUNK`] rows, its columns in blocks of
/// [`VECTORS`] vectors and the depth in steps of [`STEP`] rows of `b`: each
/// step copies its rows of the block of `b` into one panel of binary32
/// lanes, and each group of [`GROUP`] rows of the chunk sums the panel into
/// the sums of its rows, one chain per cell, so the order of each sum stays
/// the order of the definition whatever the steps.
unsafe fn panel<A: Element, B: Element>(
    [a, b, y]: [&Operand; 3],
    bias: Option<&Operand>,
    alpha: f64,
    batch: &[usize; RANK],
) -> u64 {
    let rank = y.rank;
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let k = a.extents[rank - 1];
    let mut index = *batch;
    let mut at = [0_usize; RANK];
    index[rank - 2] = 0;
    index[rank - 1] = 0;
    broadcast(&index[..rank], a, &mut at);
    let a_first = a.offset(&at[..rank]);
    broadcast(&index[..rank], b, &mut at);
    let b_first = b.offset(&at[..rank]);
    let [down, step] = [a.strides[rank - 2], a.strides[rank - 1]];
    let strides = [b.strides[rank - 2], b.strides[rank - 1]];
    let width = VECTORS * VECTOR;
    let mut panel = [[[0.0_f32; VECTOR]; VECTORS]; STEP];
    let mut sums = [[[0.0_f32; VECTOR]; VECTORS]; CHUNK];
    for top in (0..m).step_by(CHUNK) {
        let chunk = CHUNK.min(m - top);
        for left in (0..n).step_by(width) {
            let lanes = width.min(n - left);
            sums[..chunk].fill([[0.0; VECTOR]; VECTORS]);
            for deep in (0..k).step_by(STEP) {
                let depth = STEP.min(k - deep);
                let first = b_first + left as isize * strides[1];
                // SAFETY: the caller holds every element of B.
                unsafe {
                    B::pack(
                        b.base(),
                        first,
                        strides,
                        [deep, depth, n - left],
                        &mut panel,
                    );
                }
                let first =
                    a_first + top as isize * down + deep as isize * step;
                for row in (0..chunk).step_by(GROUP) {
                    let group = match chunk - row {
                        1 => self::group::<A, 1>,
                        2 => self::group::<A, 2>,
                        3 => self::group::<A, 3>,
                        4 => self::group::<A, 4>,
                        5 => self::group::<A, 5>,
                        _ => self::group::<A, GROUP>,
                    };
                    // SAFETY: the caller holds every element of A.
                    unsafe {
                        group(
                            a.base(),
                            [first, down, step],
                            [row, depth],
                            &panel,
                            &mut sums,
                        );
                    }
                }
            }
            for (row, sum) in sums[..chunk].iter().enumerate() {
                for (lane, &held) in
                    sum.as_flattened()[..lanes].iter().enumerate()
                {
                    index[rank - 2] = top + row;
                    index[rank - 1] = left + lane;
                    let value = f64::from(held);
                    // SAFETY: forwarded from the caller.
                    if !unsafe { cell(y, bias, alpha, &index[..rank], value) } {
                        return status::UNANSWERED;
                    }
                }
            }
        }
    }
    status::DONE
}

/// Sums the `depth` rows of the panel into the sums of the `G` rows of the
/// chunk from row `row`, the element of row `r` at depth `d` at offset
/// `first + r · down + d · step` of `a`: each row of the panel one product
/// of each of its vectors with the splat of the element of each row of the
/// group at its depth, added once into the vector of the row. The sums of
/// the group stay in a frame of their own, so each loop unrolls whole and
/// every vector of the group stays a value of the machine.
#[inline(never)]
unsafe fn group<A: Element, const G: usize>(
    a: *const u8,
    [first, down, step]: [isize; 3],
    [row, depth]: [usize; 2],
    panel: &[Block; STEP],
    sums: &mut [Block; CHUNK],
) {
    let xs: [isize; G] = array::from_fn(|g| first + (row + g) as isize * down);
    let mut held: [Block; G] = array::from_fn(|g| sums[row + g]);
    for (d, ys) in panel[..depth].iter().enumerate() {
        let d = d as isize * step;
        for (sum, &x) in held.iter_mut().zip(&xs) {
            // SAFETY: the caller holds the element of A.
            let x = [unsafe { A::read(a, x + d) }; VECTOR];
            for (acc, &y) in sum.iter_mut().zip(ys) {
                *acc = vector::__f32x16_add(*acc, vector::__f32x16_mul(y, x));
            }
        }
    }
    sums[row..row + G].copy_from_slice(&held);
}

/// Copies the rows `deep..deep + depth` of the first columns of `b` from
/// offset `first`, `width` of them, into the panel, a column past them
/// reading the last one, each element read through `B`.
unsafe fn packed<B: Element>(
    base: *const u8,
    first: isize,
    [down, across]: [isize; 2],
    [deep, depth, width]: [usize; 3],
    panel: &mut [Block; STEP],
) {
    let columns: [isize; VECTORS * VECTOR] =
        array::from_fn(|j| first + j.min(width - 1) as isize * across);
    for (d, line) in panel[..depth].iter_mut().enumerate() {
        let row = (deep + d) as isize * down;
        for (lane, &column) in line.as_flattened_mut().iter_mut().zip(&columns)
        {
            // SAFETY: the caller holds every element of B.
            *lane = unsafe { B::read(base, column + row) };
        }
    }
}

/// Copies as [`packed`] does, for BF16 columns of `b` held along the depth on
/// four-byte bounds: one gather of the vector set reads the pair of rows
/// `2i` and `2i + 1` of sixteen columns, the low half of each word the even
/// row and the high half the odd row.
unsafe fn pairs(
    base: *const u8,
    first: isize,
    across: isize,
    [deep, depth, width]: [usize; 3],
    panel: &mut [Block; STEP],
) {
    let word = |j: usize| {
        let at = first + j.min(width - 1) as isize * across + deep as isize;
        u32::try_from(at / 2).unwrap_or(u32::MAX)
    };
    let mut indices: [U32x16; VECTORS] =
        array::from_fn(|v| array::from_fn(|j| word(v * VECTOR + j)));
    let last = indices.as_flattened().iter().max().copied().unwrap_or(0);
    let reach = last as usize + depth / 2 + 1;
    // SAFETY: the caller holds every element of B, which every word of the
    // reach holds.
    let words = unsafe { slice::from_raw_parts(base.cast::<u32>(), reach) };
    let [shift, mask, next] = [1 << 16, -1 << 16, 1].map(|lane| [lane; VECTOR]);
    for [even, odd] in panel[..depth].as_chunks_mut::<2>().0 {
        for ((low, high), at) in even.iter_mut().zip(odd).zip(&mut indices) {
            // SAFETY: sixteen lanes of 32 bits each hold the bits of sixteen
            // lanes of any other 32-bit type.
            unsafe {
                let held = transmute::<U32x16, I32x16>(
                    vector::__u32x16_gather(words, at),
                );
                let shifted = vector::__i32x16_mul(held, shift);
                *low = transmute::<I32x16, F32x16>(shifted);
                let held = transmute::<I32x16, F32x16>(held);
                *high = vector::__f32x16_bitselect(held, [0.0; VECTOR], mask);
                let at32 = transmute::<U32x16, I32x16>(*at);
                *at = transmute::<I32x16, U32x16>(vector::__i32x16_add(
                    at32, next,
                ));
            }
        }
    }
}

/// One byte-aligned float encoding the panel road reads.
trait Element: Sized {
    /// Reads the element at `offset` as binary32.
    unsafe fn read(base: *const u8, offset: isize) -> f32;

    /// Writes `value` into the element at `offset`, narrowed as [`encode`]
    /// narrows a binary32 value.
    unsafe fn write(base: *mut u8, offset: isize, value: f32);

    /// Copies the rows `deep..deep + depth` of the first `width` columns of
    /// `b` from offset `first` into the panel.
    #[inline(always)]
    unsafe fn pack(
        base: *const u8,
        first: isize,
        strides: [isize; 2],
        extents: [usize; 3],
        panel: &mut [Block; STEP],
    ) {
        // SAFETY: forwarded from the caller.
        unsafe { packed::<Self>(base, first, strides, extents, panel) }
    }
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

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 4, value.to_le_bytes()) }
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

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        let bits = single_to_brain(value).to_le_bytes();
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, bits) }
    }

    /// Copies through [`pairs`] where the columns run along the depth on
    /// four-byte bounds, else through [`packed`].
    #[inline(always)]
    unsafe fn pack(
        base: *const u8,
        first: isize,
        [down, across]: [isize; 2],
        [deep, depth, width]: [usize; 3],
        panel: &mut [Block; STEP],
    ) {
        let extents = [deep, depth, width];
        let bound = (base as usize).is_multiple_of(4)
            && first.rem_euclid(2) == 0
            && across.rem_euclid(2) == 0
            && depth.is_multiple_of(2)
            && first >= 0
            && across >= 0;
        // SAFETY: forwarded from the caller.
        unsafe {
            match down == 1 && bound {
                true => self::pairs(base, first, across, extents, panel),
                false => {
                    packed::<Self>(base, first, [down, across], extents, panel)
                }
            }
        }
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

    #[inline(always)]
    unsafe fn write(base: *mut u8, offset: isize, value: f32) {
        let bits = single_to_half(value).to_le_bytes();
        // SAFETY: the caller holds the element for writing.
        unsafe { put(base, offset * 2, bits) }
    }
}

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
unsafe fn encode(view: &Operand, offset: isize, value: f64) -> bool {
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
unsafe fn encode_integer(view: &Operand, offset: isize, value: i64) {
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
                encode(view, offset, value as f64);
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

/// Reads one element at a full index.
#[inline(always)]
unsafe fn load(view: &Operand, index: &[usize]) -> f64 {
    // SAFETY: forwarded from the caller.
    unsafe { decode(view.encoding, view.base(), view.offset(index)) }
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
fn broadcast(index: &[usize], view: &Operand, out: &mut [usize; RANK]) {
    for axis in 0..view.rank {
        let source = index
            .get(axis + index.len().saturating_sub(view.rank))
            .copied()
            .unwrap_or(0);
        out[axis] = if view.extents[axis] == 1 { 0 } else { source };
    }
}

/// `Gemm` over integer factors into an integer output (`torch._int_mm`, the
/// INT8 matrix product of a tensor unit): every sum exact in 64 bits in
/// ascending depth, the bias added exactly, wrapped to the output's width.
unsafe fn gemm_exact(
    a: &Operand,
    b: &Operand,
    y: &Operand,
    bias: Option<&Operand>,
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
fn every(y: &Operand, mut each: impl FnMut(&[usize]) -> u64) -> u64 {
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

/// The body of [`zip`]: `y = a op alpha · b`, `b` absent taking `constant`.
unsafe fn map_binary_body(
    a: Operand,
    b: Option<Operand>,
    y: Operand,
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
                f64::from(::polyasm_plugin_math::__pow_f32(
                    left as f32,
                    right as f32,
                ))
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
