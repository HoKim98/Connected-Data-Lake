//! The grid works: each ternary operator over its element types and the
//! layouts of its operands (dense from a 64-byte boundary, dense one element
//! past it, the second and third operands one element broadcast, and the
//! first operand every other element), at counts from zero elements to past
//! the last-level cache, once and a thousand times in a row.
//!
//! Each count and seed arrives at run time through [`arrive`], the operands
//! of one element type and count live in the state the first work over them
//! builds from the seed, and each work answers the bits of the last element
//! it writes, so every engine computes the whole work over the same values.

use alloc::{boxed::Box, vec, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use wasm_direct_core::{export, math::operator::Ternary, result::Result};

use crate::consts::{
    ALIGN, GRID_SCALE, GRID_SEED, GRID_SIZES, LEVELS, Operator, REPEAT, SKEW,
    STRIDE,
};

/// The word every arriving value joins.
static ZERO: usize = 0;

/// The operands of every binary32 work, one per count.
static SINGLE: [Row; GRID_SIZES] = [const { Row::new() }; GRID_SIZES];

/// The operands of every binary64 work, one per count.
static DOUBLE: [Row; GRID_SIZES] = [const { Row::new() }; GRID_SIZES];

/// An element type of the grid.
trait Element: Copy + Default + Ternary {
    /// Answers `step` times `scale`, less `offset`.
    fn level(step: u8, scale: f32, offset: f32) -> Self;

    /// Answers `value` rounded once into this type.
    fn scale(value: f64) -> Self;

    /// Answers the bits of this value as an answer word.
    fn bits(self) -> u64;
}

impl Element for f32 {
    fn level(step: u8, scale: f32, offset: f32) -> Self {
        f32::from(step) * scale - offset
    }

    #[expect(
        clippy::as_conversions,
        reason = "`as` rounds to the nearest binary32 with ties to even"
    )]
    fn scale(value: f64) -> Self {
        value as f32
    }

    fn bits(self) -> u64 {
        self.to_bits().into()
    }
}

impl Element for f64 {
    fn level(step: u8, scale: f32, offset: f32) -> Self {
        f64::from(step) * f64::from(scale) - f64::from(offset)
    }

    fn scale(value: f64) -> Self {
        value
    }

    fn bits(self) -> u64 {
        self.to_bits()
    }
}

/// One layout of the operands of a grid work.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Layout {
    /// Every operand dense from a 64-byte boundary.
    Aligned,
    /// Every operand dense one element past the boundary.
    Unaligned,
    /// The second and third operands one element each, broadcast.
    Scalar,
    /// The first operand every other element of its block.
    Strided,
}

/// Elements from a 64-byte boundary of a vector, and `ALIGN` more.
pub(crate) struct Block<T> {
    values: Vec<T>,
    skip: usize,
}

impl<T: Copy + Default> Block<T> {
    /// A block of `count` elements whose element `i` from the boundary is
    /// `value(i)`.
    pub(crate) fn new(count: usize, value: impl Fn(usize) -> T) -> Self {
        let mut values = vec![T::default(); count + 2 * ALIGN];
        let skip = values.as_ptr().align_offset(ALIGN);
        for (index, slot) in values[skip..].iter_mut().enumerate() {
            *slot = value(index);
        }
        Self { values, skip }
    }

    /// Answers `count` elements `skew` elements past the boundary.
    pub(crate) fn view(&mut self, skew: usize, count: usize) -> &mut [T] {
        &mut self.values[self.skip + skew..][..count]
    }
}

/// The state of the works over one element type and count, built at the
/// first run of one of them.
pub(crate) struct Row(AtomicPtr<u8>);

impl Row {
    /// A row whose state the first run builds.
    pub(crate) const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    /// Answers the state of this row, `build` making it at the first run.
    pub(crate) fn state<T>(&self, build: impl FnOnce() -> T) -> *mut T {
        let mut state = self.0.load(Ordering::Relaxed).cast::<T>();
        if state.is_null() {
            state = Box::into_raw(Box::new(build()));
            self.0.store(state.cast(), Ordering::Relaxed);
        }
        state
    }
}

/// Answers `value` joined with a volatile read of a zero word, so no compile
/// step knows it.
#[inline(always)]
pub(crate) fn arrive(value: usize) -> usize {
    // SAFETY: `ZERO` is an initialized, aligned word for the whole run.
    value ^ unsafe { ptr::read_volatile(&raw const ZERO) }
}

/// Answers the block of `count` levels of operand `operand`.
fn block<T: Element>(count: usize, operand: usize) -> Block<T> {
    let (period, scale, offset) = LEVELS[operand];
    Block::new(count, |index| {
        let step = index.wrapping_add(arrive(GRID_SEED)) % usize::from(period);
        T::level(u8::try_from(step).unwrap_or_default(), scale, offset)
    })
}

/// Writes the operator `OP` over `count` elements in `layout` `times` times,
/// and answers the bits of the last element written.
fn apply<T: Element, const OP: Operator>(
    layout: Layout,
    count: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || {
        let first = block::<T>(STRIDE * count, 0);
        [first, block(count, 1), block(count, 2), block(count, 0)]
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [a, b, c, output] = unsafe { &mut *row.state(build) };
    let skew = if layout == Layout::Unaligned { SKEW } else { 0 };
    let scale = GRID_SCALE * f64::from(u32::try_from(arrive(1)).ok()?);
    let value = T::scale(scale);
    let a: &[T] = match layout {
        Layout::Strided => a.view(0, STRIDE * count),
        _ => a.view(skew, count),
    };
    let [b, c]: [&[T]; 2] = match layout {
        Layout::Scalar => [b.view(0, 1), c.view(0, 1)],
        _ => [b.view(skew, count), c.view(skew, count)],
    };
    let strides = match layout {
        Layout::Strided => [STRIDE, 1, 1, 1],
        Layout::Scalar => [1, 0, 0, 1],
        _ => [1; 4],
    };
    let y = output.view(skew, count);
    for _ in 0..times {
        match OP {
            Operator::Fma => {
                <T as Ternary>::fma(count, strides, a, b, c, y);
            }
            Operator::Addcmul => {
                <T as Ternary>::addcmul(value, count, strides, a, b, c, y);
            }
            Operator::Addcdiv => {
                <T as Ternary>::addcdiv(value, count, strides, a, b, c, y);
            }
            Operator::Lerp => {
                <T as Ternary>::lerp(count, strides, a, b, c, y);
            }
            Operator::Clamp => {
                <T as Ternary>::clamp(count, strides, a, b, c, y);
            }
        }
    }
    Some(y.last().map_or(0, |&last| last.bits()))
}

/// Publishes the works of every operator, element type and layout at each
/// count and its operand index, once and, before the semicolon, a thousand
/// times.
macro_rules! operators {
    ($($size:literal $index:literal),+; $($last:literal $most:literal),+) => {
        $(
            operators!(@ $size $index, 1, "");
            operators!(@ $size $index, REPEAT, "_1000_x");
        )+
        $(operators!(@ $last $most, 1, "");)+
    };
    (@ $size:literal $index:literal, $times:expr, $suffix:literal) => {
        operators!(@@ $size $index, $times, $suffix:
            Fma "fma", Addcmul "addcmul", Addcdiv "addcdiv", Lerp "lerp",
            Clamp "clamp");
    };
    (@@ $size:literal $index:literal, $times:expr, $suffix:literal: $($operator:ident $name:literal),+) => {$(
        operators!(@@@ $operator $name $size $index, $times, $suffix:
            f32 "f_32" SINGLE, f64 "f_64" DOUBLE);
    )+};
    (@@@ $operator:ident $name:literal $size:literal $index:literal, $times:expr, $suffix:literal: $($ty:ident $type:literal $states:ident),+) => {$(
        operators!(@@@@ $operator $name $ty $type $states $size $index, $times, $suffix:
            Aligned "aligned", Unaligned "unaligned", Scalar "scalar",
            Strided "strided");
    )+};
    (@@@@ $operator:ident $name:literal $ty:ident $type:literal $states:ident $size:literal $index:literal, $times:expr, $suffix:literal: $($layout:ident $form:literal),+) => {$(
        #[export(namespace = "operators")]
        pub async fn ${concat($name, "_", $type, "_", $form, "_", $size, $suffix)}() -> Result<u64> {
            let (count, times) = (arrive($size), arrive($times));
            let row = &$states[$index];
            let answer = apply::<$ty, { Operator::$operator }>(Layout::$layout, count, times, row);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

operators! {
    0 0, 1 1, 8 2, 13 3, 64 4, 100 5, 1000 6, 4096 7;
    16384 8, 262144 9, 4194304 10
}
