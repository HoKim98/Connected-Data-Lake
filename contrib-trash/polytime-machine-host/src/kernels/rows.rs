//! The row-wise and elementwise families: `Softmax`, `Normalize`, `Gated`,
//! `MapUnary`, `MapBinary`, `MapTernary` and `Select`.
//!
//! Every road walks the innermost axis in runs of sixteen lanes and spreads
//! the rows over the worker threads. A row-wise sum (the softmax total, the
//! RMS square sum) stays one binary32 chain in ascending column order, so it
//! is added lane after lane; everything elementwise is one lane per element.
//! Each element meets the reference's operations in the reference's order,
//! and an operation no vector road holds runs the reference's own scalar
//! meaning (`math::kernel::unary_scalar`, `binary_scalar`).

use ::wasm_direct_core::math::elementary::exponential;
#[cfg(target_arch = "x86_64")]
use ::wasm_direct_core::math::kernel::ternary;
use ::wasm_direct_core::math::kernel::{
    RANK, activation, binary, code, norm, status, unary,
};
use ::wasm_direct_core::math::kernel::{
    binary_scalar, ternary_scalar, unary_scalar,
};
use std::prelude::rust_2024::*;

use crate::kernels::element::{
    get, get_integer, get32, put32, set, set_integer,
};
use crate::kernels::pool;
use crate::kernels::view::{
    Operands, View, broadcast_offset, broadcast_stride, fits,
};

/// The binary32 exponential every lane answers with.
#[inline(always)]
pub(crate) fn exp32(value: f32) -> f32 {
    exponential(f64::from(value))
}

/// Whether two views share no byte, or are the same elements in the same
/// layout, which an elementwise road reads before it writes.
pub(crate) fn apart(a: &View, b: &View) -> bool {
    !a.overlaps(b)
        || (a.base == b.base
            && a.size() == b.size()
            && a.rank == b.rank
            && a.extents[..a.rank] == b.extents[..b.rank]
            && a.strides[..a.rank] == b.strides[..b.rank])
}

/// Runs `each(index)` over every row of the innermost axis of `extents`,
/// `index` naming the row with its innermost coordinate zero, spread over
/// the workers once the rows hold enough elements.
pub(crate) fn walk(
    extents: &[usize; RANK],
    rank: usize,
    each: &(dyn Fn(&[usize]) + Sync),
) {
    if rank == 0 {
        each(&[]);
        return;
    }
    let outer = rank - 1;
    let rows: usize = extents[..outer].iter().product();
    let width = extents[outer];
    if rows == 0 || width == 0 {
        return;
    }
    let (tasks, per) = pool::split(rows, (1 << 13) / width.max(1), 1);
    let spread = rows.saturating_mul(width) >= 1 << 15;
    pool::run(tasks, spread, &|task| {
        let mut index = [0_usize; RANK];
        for row in task * per..((task + 1) * per).min(rows) {
            let mut flat = row;
            for axis in (0..outer).rev() {
                index[axis] = flat % extents[axis];
                flat /= extents[axis];
            }
            each(&index[..rank]);
        }
    });
}

// ---------------------------------------------------------------------------
// Softmax
// ---------------------------------------------------------------------------

/// `Softmax` with no mask, no soft-cap and no logarithm.
pub(crate) unsafe fn softmax(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(3)?);
    let sink = o.get(2);
    if o.get(1).is_some()
        || o.real(1) != 0.0
        || o.word(2) == 1
        || o.scaled()
        || !x.direct()
        || !y.direct()
    {
        return None;
    }
    if sink.is_some_and(|sink| !sink.direct())
        || x.rank == 0
        || x.rank != y.rank
        || x.extents != y.extents
        || !apart(&x, &y)
    {
        return None;
    }
    let scale = if o.word(0) == 0 { 1.0 } else { o.real(0) };
    let scale = (scale != 1.0).then_some(scale as f32);
    let width = x.extents[x.rank - 1];
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    walk(&x.extents, x.rank, &|index| {
        let sunk = sink.map(|sink| unsafe {
            get32(
                sink.code,
                sink.base,
                broadcast_offset(&index[..x.rank - 1], &sink),
            )
        });
        crate::kernels::gemm::SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            let held = &mut scratch.0;
            if held.len() < width.div_ceil(16) * 16 {
                held.resize(width.div_ceil(16) * 16, 0.0);
            }
            unsafe {
                softmax_row(
                    &x,
                    &y,
                    x.offset(index),
                    y.offset(index),
                    x_step,
                    y_step,
                    width,
                    scale,
                    sunk,
                    held.as_mut_ptr(),
                );
            }
        });
    });
    Some(status::DONE)
}

unsafe fn softmax_row(
    x: &View,
    y: &View,
    x_row: isize,
    y_row: isize,
    x_step: isize,
    y_step: isize,
    width: usize,
    scale: Option<f32>,
    sunk: Option<f32>,
    held: *mut f32,
) {
    unsafe {
        crate::kernels::gemm::decode_run(
            x.code, x.base, x_row, x_step, width, held,
        )
    };
    let values = unsafe { ::core::slice::from_raw_parts_mut(held, width) };
    if let Some(scale) = scale {
        for value in values.iter_mut() {
            *value *= scale;
        }
    }
    let mut maximum = sunk.unwrap_or(f32::NEG_INFINITY);
    for value in values.iter() {
        if *value > maximum || value.is_nan() {
            maximum = *value;
        }
    }
    unsafe { exp_shifted(values, maximum) };
    let mut total = 0.0_f32;
    for value in values.iter() {
        total += *value;
    }
    if let Some(sunk) = sunk {
        total += exp32(sunk - maximum);
    }
    unsafe { divide_store(values, total, y, y_row, y_step) };
}

/// `values[i] = exp32(values[i] - shift)`.
pub(crate) unsafe fn exp_shifted(values: &mut [f32], shift: f32) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe { exp_shifted_lanes(values, shift) };
        return;
    }
    for value in values.iter_mut() {
        *value = exp32(*value - shift);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn exp_shifted_lanes(values: &mut [f32], shift: f32) {
    use ::core::arch::x86_64::*;
    let shift = _mm512_set1_ps(shift);
    let mut at = 0;
    while at < values.len() {
        let width = 16.min(values.len() - at);
        let mask = crate::kernels::x86::lanes(width);
        let held = _mm512_maskz_loadu_ps(mask, values.as_ptr().add(at));
        _mm512_mask_storeu_ps(
            values.as_mut_ptr().add(at),
            mask,
            crate::kernels::x86::exp16(_mm512_sub_ps(held, shift)),
        );
        at += width;
    }
}

/// Writes `values[i] / total` into a row of `y`.
unsafe fn divide_store(
    values: &[f32],
    total: f32,
    y: &View,
    y_row: isize,
    y_step: isize,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe { divide_store_lanes(values, total, y, y_row, y_step) };
        return;
    }
    for (column, value) in values.iter().enumerate() {
        unsafe {
            put32(
                y.code,
                y.base,
                y_row + column as isize * y_step,
                *value / total,
            )
        };
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn divide_store_lanes(
    values: &[f32],
    total: f32,
    y: &View,
    y_row: isize,
    y_step: isize,
) {
    use ::core::arch::x86_64::*;
    let total = _mm512_set1_ps(total);
    let mut at = 0;
    while at < values.len() {
        let width = 16.min(values.len() - at);
        let held = _mm512_maskz_loadu_ps(
            crate::kernels::x86::lanes(width),
            values.as_ptr().add(at),
        );
        crate::kernels::x86::scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            width,
            _mm512_div_ps(held, total),
        );
        at += width;
    }
}

// ---------------------------------------------------------------------------
// Normalize
// ---------------------------------------------------------------------------

/// `Normalize` RMS with an optional gain, no shift and no residual.
pub(crate) unsafe fn normalize(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(4)?);
    if o.get(2).is_some()
        || o.get(3).is_some()
        || o.word(0) != norm::RMS
        || o.scaled()
        || !x.direct()
        || !y.direct()
    {
        return None;
    }
    if x.rank == 0
        || x.rank != y.rank
        || x.extents != y.extents
        || !apart(&x, &y)
    {
        return None;
    }
    let width = x.extents[x.rank - 1];
    let gamma = o.get(1);
    if let Some(gamma) = gamma
        && (!gamma.direct()
            || gamma.rank == 0
            || gamma.extents[gamma.rank - 1] != width
            || gamma.extents[..gamma.rank - 1]
                .iter()
                .any(|extent| *extent != 1))
    {
        return None;
    }
    let offset = o.word(2) == 1;
    let epsilon = o.real(1) as f32;
    let count = width as f32;
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    walk(&x.extents, x.rank, &|index| {
        let gain = gamma.map(|gamma| {
            (gamma.code, gamma.base, gamma.strides[gamma.rank - 1])
        });
        let (x_row, y_row) = (x.offset(index), y.offset(index));
        let mut squares = 0.0_f32;
        for column in 0..width {
            let held = unsafe {
                get32(x.code, x.base, x_row + column as isize * x_step)
            };
            squares += held * held;
        }
        let mean = squares / count;
        let inverse = 1.0 / (mean + epsilon).sqrt();
        unsafe {
            scale_row(
                &x, &y, x_row, y_row, x_step, y_step, width, inverse, gain,
                offset,
            )
        };
    });
    Some(status::DONE)
}

/// `y = x · inverse · (gain or 1 + gain)` over one row.
unsafe fn scale_row(
    x: &View,
    y: &View,
    x_row: isize,
    y_row: isize,
    x_step: isize,
    y_step: isize,
    width: usize,
    inverse: f32,
    gain: Option<(u64, *mut u8, isize)>,
    offset: bool,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe {
            scale_row_lanes(
                x, y, x_row, y_row, x_step, y_step, width, inverse, gain,
                offset,
            )
        };
        return;
    }
    for column in 0..width {
        unsafe {
            let mut answer =
                get32(x.code, x.base, x_row + column as isize * x_step)
                    * inverse;
            if let Some((code, base, step)) = gain {
                let mut scale = get32(code, base, column as isize * step);
                if offset {
                    scale += 1.0;
                }
                answer *= scale;
            }
            put32(y.code, y.base, y_row + column as isize * y_step, answer);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn scale_row_lanes(
    x: &View,
    y: &View,
    x_row: isize,
    y_row: isize,
    x_step: isize,
    y_step: isize,
    width: usize,
    inverse: f32,
    gain: Option<(u64, *mut u8, isize)>,
    offset: bool,
) {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{gather, scatter};
    let inverse = _mm512_set1_ps(inverse);
    let one = _mm512_set1_ps(1.0);
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let mut answer = _mm512_mul_ps(
            gather(x.code, x.base, x_row + at as isize * x_step, x_step, held),
            inverse,
        );
        if let Some((code, base, step)) = gain {
            let mut scale = gather(code, base, at as isize * step, step, held);
            if offset {
                scale = _mm512_add_ps(one, scale);
            }
            answer = _mm512_mul_ps(answer, scale);
        }
        scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            held,
            answer,
        );
        at += held;
    }
}

// ---------------------------------------------------------------------------
// Gated
// ---------------------------------------------------------------------------

/// `Gated` SiLU over operands of equal extents.
pub(crate) unsafe fn gated(o: &Operands) -> Option<u64> {
    let (g, u, y) = (o.get(0)?, o.get(1)?, o.get(2)?);
    if o.word(0) != activation::SILU
        || o.scaled()
        || !g.direct()
        || !u.direct()
        || !y.direct()
        || g.rank == 0
    {
        return None;
    }
    let alike = |a: &View| {
        a.rank == y.rank && a.extents[..a.rank] == y.extents[..y.rank]
    };
    if !alike(&g) || !alike(&u) || !apart(&g, &y) || !apart(&u, &y) {
        return None;
    }
    let beta = if o.word(1) == 0 { 1.0 } else { o.real(1) };
    let (g_max, u_min, u_max) = (o.real(2), o.real(3), o.real(4));
    let offset = o.real(5);
    let terms = Gate {
        beta: (beta != 1.0).then_some(beta as f32),
        g_max: (!g_max.is_nan()).then_some(g_max as f32),
        u_min: (!u_min.is_nan()).then_some(u_min as f32),
        u_max: (!u_max.is_nan()).then_some(u_max as f32),
        offset: (offset != 0.0).then_some(offset as f32),
    };
    let width = g.extents[g.rank - 1];
    walk(&g.extents, g.rank, &|index| unsafe {
        gate_row(&g, &u, &y, index, width, &terms)
    });
    Some(status::DONE)
}

/// The constants of one `Gated` SiLU row, rounded to binary32 as the
/// reference's direct road rounds them.
struct Gate {
    beta: Option<f32>,
    g_max: Option<f32>,
    u_min: Option<f32>,
    u_max: Option<f32>,
    offset: Option<f32>,
}

unsafe fn gate_row(
    g: &View,
    u: &View,
    y: &View,
    index: &[usize],
    width: usize,
    terms: &Gate,
) {
    let (g_row, u_row, y_row) =
        (g.offset(index), u.offset(index), y.offset(index));
    let (g_step, u_step, y_step) = (
        g.strides[g.rank - 1],
        u.strides[u.rank - 1],
        y.strides[y.rank - 1],
    );
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe {
            gate_row_lanes(
                g, u, y, g_row, u_row, y_row, g_step, u_step, y_step, width,
                terms,
            )
        };
        return;
    }
    for column in 0..width {
        unsafe {
            let mut gate =
                get32(g.code, g.base, g_row + column as isize * g_step);
            let mut up =
                get32(u.code, u.base, u_row + column as isize * u_step);
            if let Some(limit) = terms.g_max {
                gate = gate.min(limit);
            }
            if let Some(limit) = terms.u_min {
                up = up.max(limit);
            }
            if let Some(limit) = terms.u_max {
                up = up.min(limit);
            }
            let scaled = terms.beta.map_or(gate, |beta| beta * gate);
            let activated = gate / (1.0 + exp32(-scaled));
            let value = terms.offset.map_or(up, |offset| up + offset);
            put32(
                y.code,
                y.base,
                y_row + column as isize * y_step,
                activated * value,
            );
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn gate_row_lanes(
    g: &View,
    u: &View,
    y: &View,
    g_row: isize,
    u_row: isize,
    y_row: isize,
    g_step: isize,
    u_step: isize,
    y_step: isize,
    width: usize,
    terms: &Gate,
) {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{exp16, gather, scatter};
    // `f32::min` and `f32::max` answer the other operand where one is NaN.
    let minimum = |value: __m512, limit: f32| {
        let limit = _mm512_set1_ps(limit);
        let nan = _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(value, value);
        _mm512_mask_blend_ps(nan, _mm512_min_ps(value, limit), limit)
    };
    let maximum = |value: __m512, limit: f32| {
        let limit = _mm512_set1_ps(limit);
        let nan = _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(value, value);
        _mm512_mask_blend_ps(nan, _mm512_max_ps(value, limit), limit)
    };
    let one = _mm512_set1_ps(1.0);
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let mut gate =
            gather(g.code, g.base, g_row + at as isize * g_step, g_step, held);
        let mut up =
            gather(u.code, u.base, u_row + at as isize * u_step, u_step, held);
        if let Some(limit) = terms.g_max {
            gate = minimum(gate, limit);
        }
        if let Some(limit) = terms.u_min {
            up = maximum(up, limit);
        }
        if let Some(limit) = terms.u_max {
            up = minimum(up, limit);
        }
        let scaled = terms
            .beta
            .map_or(gate, |beta| _mm512_mul_ps(_mm512_set1_ps(beta), gate));
        let negated = _mm512_castsi512_ps(_mm512_xor_si512(
            _mm512_castps_si512(scaled),
            _mm512_set1_epi32(i32::MIN),
        ));
        let activated = _mm512_div_ps(gate, _mm512_add_ps(one, exp16(negated)));
        let value = terms
            .offset
            .map_or(up, |offset| _mm512_add_ps(up, _mm512_set1_ps(offset)));
        scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            held,
            _mm512_mul_ps(activated, value),
        );
        at += held;
    }
}

// ---------------------------------------------------------------------------
// MapUnary
// ---------------------------------------------------------------------------

/// `MapUnary` over operands of equal extents in direct encodings, or in
/// integer encodings for the operations the reference answers exactly on
/// integers.
pub(crate) unsafe fn map_unary(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(1)?);
    if o.scaled()
        || x.rank != y.rank
        || x.extents[..x.rank] != y.extents[..y.rank]
        || !apart(&x, &y)
    {
        return None;
    }
    let op = o.word(0);
    if x.integral()
        && y.integral()
        && x.bytewise()
        && y.bytewise()
        && matches!(
            op,
            unary::IDENTITY
                | unary::NEG
                | unary::ABS
                | unary::NOT
                | unary::SIGN
        )
    {
        return unsafe { map_integer(&x, &y, op) };
    }
    if !x.direct() || !y.direct() {
        return None;
    }
    let (first, second) = (o.real(1), o.real(2));
    unary_scalar(op, 0.0, first, second, false)?;
    if x.rank == 0 {
        unsafe {
            let value = f64::from(get32(x.code, x.base, 0));
            put32(
                y.code,
                y.base,
                0,
                unary_scalar(op, value, first, second, false)? as f32,
            );
        }
        return Some(status::DONE);
    }
    let width = x.extents[x.rank - 1];
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    walk(&x.extents, x.rank, &|index| unsafe {
        unary_row(
            &x,
            &y,
            x.offset(index),
            y.offset(index),
            x_step,
            y_step,
            width,
            op,
            first,
            second,
        );
    });
    Some(status::DONE)
}

/// The integer arm of `MapUnary`: each element read exactly, the operation
/// on the integer, the answer wrapped to the output's width.
unsafe fn map_integer(x: &View, y: &View, op: u64) -> Option<u64> {
    let answer = |value: i64| match op {
        unary::NEG => value.wrapping_neg(),
        unary::ABS => value.wrapping_abs(),
        unary::NOT => {
            if x.code == code::BOOL8 {
                i64::from(value == 0)
            } else {
                !value
            }
        }
        unary::SIGN => value.signum(),
        _ => value,
    };
    if x.rank == 0 {
        unsafe { set_integer(y, 0, answer(get_integer(x.code, x.base, 0))) };
        return Some(status::DONE);
    }
    let width = x.extents[x.rank - 1];
    let (x_step, y_step) = (x.strides[x.rank - 1], y.strides[y.rank - 1]);
    walk(&x.extents, x.rank, &|index| {
        let (x_row, y_row) = (x.offset(index), y.offset(index));
        for column in 0..width as isize {
            unsafe {
                set_integer(
                    y,
                    y_row + column * y_step,
                    answer(get_integer(
                        x.code,
                        x.base,
                        x_row + column * x_step,
                    )),
                )
            };
        }
    });
    Some(status::DONE)
}

unsafe fn unary_row(
    x: &View,
    y: &View,
    x_row: isize,
    y_row: isize,
    x_step: isize,
    y_step: isize,
    width: usize,
    op: u64,
    first: f64,
    second: f64,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected()
        && unsafe {
            unary_row_lanes(
                x, y, x_row, y_row, x_step, y_step, width, op, first, second,
            )
        }
    {
        return;
    }
    for column in 0..width {
        unsafe {
            let value = f64::from(get32(
                x.code,
                x.base,
                x_row + column as isize * x_step,
            ));
            let answer = unary_scalar(op, value, first, second, false)
                .unwrap_or(f64::NAN);
            put32(
                y.code,
                y.base,
                y_row + column as isize * y_step,
                answer as f32,
            );
        }
    }
}

/// The vector road of the unary operations whose meaning is a short chain
/// of correctly rounded operations; answers `false` for every other one.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn unary_row_lanes(
    x: &View,
    y: &View,
    x_row: isize,
    y_row: isize,
    x_step: isize,
    y_step: isize,
    width: usize,
    op: u64,
    first: f64,
    second: f64,
) -> bool {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{exp16, gather, scatter};
    let one = _mm512_set1_ps(1.0);
    let zero = _mm512_setzero_ps();
    let sign = _mm512_set1_epi32(i32::MIN);
    let negate = |value: __m512| {
        _mm512_castsi512_ps(_mm512_xor_si512(_mm512_castps_si512(value), sign))
    };
    // A binary64 attribute times a binary32 value, rounded once to binary32.
    let wide_product = |factor: f64, value: __m512| {
        let factor = _mm512_set1_pd(factor);
        let low = _mm512_cvtpd_ps(_mm512_mul_pd(
            factor,
            _mm512_cvtps_pd(_mm512_castps512_ps256(value)),
        ));
        let high = _mm512_cvtpd_ps(_mm512_mul_pd(
            factor,
            _mm512_cvtps_pd(_mm512_extractf32x8_ps::<1>(value)),
        ));
        _mm512_insertf32x8::<1>(_mm512_castps256_ps512(low), high)
    };
    let wide_sum = |value: __m512, term: f64| {
        let term = _mm512_set1_pd(term);
        let low = _mm512_cvtpd_ps(_mm512_add_pd(
            _mm512_cvtps_pd(_mm512_castps512_ps256(value)),
            term,
        ));
        let high = _mm512_cvtpd_ps(_mm512_add_pd(
            _mm512_cvtps_pd(_mm512_extractf32x8_ps::<1>(value)),
            term,
        ));
        _mm512_insertf32x8::<1>(_mm512_castps256_ps512(low), high)
    };
    let beta = if first == 0.0 { 1.0 } else { first };
    let kind = match op {
        unary::IDENTITY
        | unary::NEG
        | unary::ABS
        | unary::EXP
        | unary::SQRT
        | unary::RSQRT
        | unary::RECIPROCAL
        | unary::SIGMOID
        | unary::SILU
        | unary::RELU
        | unary::SQUARE
        | unary::AFFINE
        | unary::FLOOR
        | unary::CEIL
        | unary::TRUNC
        | unary::ROUND_EVEN
        | unary::SIGN => op,
        unary::POW_SCALAR if first == 2.0 => unary::SQUARE,
        unary::POW_SCALAR if first == 1.0 => unary::IDENTITY,
        unary::POW_SCALAR if first == 0.5 => unary::SQRT,
        unary::POW_SCALAR if first == -1.0 => unary::RECIPROCAL,
        _ => return false,
    };
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let value =
            gather(x.code, x.base, x_row + at as isize * x_step, x_step, held);
        let answer = match kind {
            unary::IDENTITY => value,
            unary::NEG => negate(value),
            unary::ABS => _mm512_castsi512_ps(_mm512_and_si512(
                _mm512_castps_si512(value),
                _mm512_set1_epi32(i32::MAX),
            )),
            unary::EXP => exp16(value),
            unary::SQRT => _mm512_sqrt_ps(value),
            unary::RSQRT => _mm512_div_ps(one, _mm512_sqrt_ps(value)),
            unary::RECIPROCAL => _mm512_div_ps(one, value),
            unary::SIGMOID => {
                _mm512_div_ps(one, _mm512_add_ps(one, exp16(negate(value))))
            }
            unary::SILU => {
                let scaled = if beta == 1.0 {
                    value
                } else {
                    wide_product(beta, value)
                };
                _mm512_div_ps(value, _mm512_add_ps(one, exp16(negate(scaled))))
            }
            unary::RELU => {
                let keep = _mm512_cmp_ps_mask::<_CMP_GT_OQ>(value, zero)
                    | _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(value, value);
                _mm512_mask_blend_ps(keep, zero, value)
            }
            unary::SQUARE => _mm512_mul_ps(value, value),
            unary::AFFINE => wide_sum(wide_product(first, value), second),
            unary::FLOOR => _mm512_roundscale_ps::<
                { _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC },
            >(value),
            unary::CEIL => _mm512_roundscale_ps::<
                { _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC },
            >(value),
            unary::TRUNC => _mm512_roundscale_ps::<
                { _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC },
            >(value),
            unary::ROUND_EVEN => _mm512_roundscale_ps::<
                { _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC },
            >(value),
            _ => {
                let positive = _mm512_cmp_ps_mask::<_CMP_GT_OQ>(value, zero);
                let negative = _mm512_cmp_ps_mask::<_CMP_LT_OQ>(value, zero);
                _mm512_mask_blend_ps(
                    negative,
                    _mm512_mask_blend_ps(positive, value, one),
                    _mm512_set1_ps(-1.0),
                )
            }
        };
        scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            held,
            answer,
        );
        at += held;
    }
    true
}

// ---------------------------------------------------------------------------
// MapBinary and Select
// ---------------------------------------------------------------------------

/// Whether a binary operation answers a truth value.
fn compares(op: u64) -> bool {
    matches!(
        op,
        binary::EQ
            | binary::NE
            | binary::LT
            | binary::LE
            | binary::GT
            | binary::GE
    )
}

/// `MapBinary` over float operands broadcasting by strides.
pub(crate) unsafe fn map_binary(o: &Operands) -> Option<u64> {
    let (a, y) = (o.get(0)?, o.get(2)?);
    let b = o.get(1);
    let op = o.word(0);
    let constant = o.real(1);
    let alpha = if o.word(2) == 0 { 1.0 } else { o.real(2) };
    if o.scaled()
        || !a.direct()
        || b.is_some_and(|b| !b.direct())
        || y.rank == 0
    {
        return None;
    }
    if !(y.direct() || y.code == code::BOOL8 && compares(op)) {
        return None;
    }
    if !fits(&a, &y)
        || b.is_some_and(|b| !fits(&b, &y))
        || !apart(&a, &y)
        || b.is_some_and(|b| !apart(&b, &y))
    {
        return None;
    }
    binary_scalar(op, 0.0, 0.0, 1.0, false)?;
    let alpha = alpha as f32;
    let constant = constant as f32;
    let rank = y.rank;
    let width = y.extents[rank - 1];
    let a_step = broadcast_stride(&a, rank - 1, rank);
    let b_step = b.map_or(0, |b| broadcast_stride(&b, rank - 1, rank));
    let y_step = y.strides[rank - 1];
    walk(&y.extents, rank, &|index| {
        let a_row = broadcast_offset(index, &a);
        let b_row = b.map(|b| broadcast_offset(index, &b));
        let y_row = y.offset(index);
        unsafe {
            binary_row(
                &a,
                b.as_ref(),
                &y,
                a_row,
                b_row,
                y_row,
                a_step,
                b_step,
                y_step,
                width,
                op,
                constant,
                alpha,
            )
        };
    });
    Some(status::DONE)
}

unsafe fn binary_row(
    a: &View,
    b: Option<&View>,
    y: &View,
    a_row: isize,
    b_row: Option<isize>,
    y_row: isize,
    a_step: isize,
    b_step: isize,
    y_step: isize,
    width: usize,
    op: u64,
    constant: f32,
    alpha: f32,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected()
        && unsafe {
            binary_row_lanes(
                a, b, y, a_row, b_row, y_row, a_step, b_step, y_step, width,
                op, constant, alpha,
            )
        }
    {
        return;
    }
    for column in 0..width {
        unsafe {
            let left = f64::from(get32(
                a.code,
                a.base,
                a_row + column as isize * a_step,
            ));
            let right = match (b, b_row) {
                (Some(b), Some(row)) => f64::from(get32(
                    b.code,
                    b.base,
                    row + column as isize * b_step,
                )),
                _ => f64::from(constant),
            };
            let answer =
                binary_scalar(op, left, right, f64::from(alpha), false)
                    .unwrap_or(f64::NAN);
            set(y, y_row + column as isize * y_step, answer);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn binary_row_lanes(
    a: &View,
    b: Option<&View>,
    y: &View,
    a_row: isize,
    b_row: Option<isize>,
    y_row: isize,
    a_step: isize,
    b_step: isize,
    y_step: isize,
    width: usize,
    op: u64,
    constant: f32,
    alpha: f32,
) -> bool {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{gather, lanes, scatter};
    if !matches!(op, binary::ADD | binary::SUB | binary::MUL | binary::DIV)
        && !compares(op)
    {
        return false;
    }
    if y.code == code::BOOL8 && y_step != 1 {
        return false;
    }
    let one = _mm512_set1_ps(1.0);
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let left =
            gather(a.code, a.base, a_row + at as isize * a_step, a_step, held);
        let right = match (b, b_row) {
            (Some(b), Some(row)) => {
                gather(b.code, b.base, row + at as isize * b_step, b_step, held)
            }
            _ => _mm512_set1_ps(constant),
        };
        let scaled = if alpha == 1.0 {
            right
        } else {
            _mm512_mul_ps(_mm512_set1_ps(alpha), right)
        };
        let truth = match op {
            binary::EQ => Some(_mm512_cmp_ps_mask::<_CMP_EQ_OQ>(left, right)),
            binary::NE => Some(_mm512_cmp_ps_mask::<_CMP_NEQ_UQ>(left, right)),
            binary::LT => Some(_mm512_cmp_ps_mask::<_CMP_LT_OQ>(left, right)),
            binary::LE => Some(_mm512_cmp_ps_mask::<_CMP_LE_OQ>(left, right)),
            binary::GT => Some(_mm512_cmp_ps_mask::<_CMP_GT_OQ>(left, right)),
            binary::GE => Some(_mm512_cmp_ps_mask::<_CMP_GE_OQ>(left, right)),
            _ => None,
        };
        match truth {
            Some(truth) if y.code == code::BOOL8 => {
                let bytes = _mm_maskz_mov_epi8(truth, _mm_set1_epi8(1));
                _mm_mask_storeu_epi8(
                    y.base.offset(y_row + at as isize).cast(),
                    lanes(held),
                    bytes,
                );
            }
            Some(truth) => {
                let answer = _mm512_maskz_mov_ps(truth, one);
                scatter(
                    y.code,
                    y.base,
                    y_row + at as isize * y_step,
                    y_step,
                    held,
                    answer,
                );
            }
            None => {
                let answer = match op {
                    binary::ADD => _mm512_add_ps(left, scaled),
                    binary::SUB => _mm512_sub_ps(left, scaled),
                    binary::MUL => _mm512_mul_ps(left, right),
                    _ => _mm512_div_ps(left, right),
                };
                scatter(
                    y.code,
                    y.base,
                    y_row + at as isize * y_step,
                    y_step,
                    held,
                    answer,
                );
            }
        }
        at += held;
    }
    true
}

/// `Select` with float choices broadcasting by strides.
pub(crate) unsafe fn select(o: &Operands) -> Option<u64> {
    let (c, a, b, y) = (o.get(0)?, o.get(1)?, o.get(2)?, o.get(3)?);
    if o.scaled()
        || !c.bytewise()
        || !a.direct()
        || !b.direct()
        || !y.direct()
        || y.rank == 0
    {
        return None;
    }
    if !fits(&c, &y)
        || !fits(&a, &y)
        || !fits(&b, &y)
        || !apart(&c, &y)
        || !apart(&a, &y)
        || !apart(&b, &y)
    {
        return None;
    }
    let rank = y.rank;
    let width = y.extents[rank - 1];
    let steps = [
        broadcast_stride(&c, rank - 1, rank),
        broadcast_stride(&a, rank - 1, rank),
        broadcast_stride(&b, rank - 1, rank),
    ];
    let y_step = y.strides[rank - 1];
    walk(&y.extents, rank, &|index| {
        let rows = [
            broadcast_offset(index, &c),
            broadcast_offset(index, &a),
            broadcast_offset(index, &b),
        ];
        let y_row = y.offset(index);
        #[cfg(target_arch = "x86_64")]
        if crate::kernels::x86::detected()
            && c.code == code::BOOL8
            && steps[0] == 1
        {
            unsafe {
                select_row_lanes(
                    &c, &a, &b, &y, rows, steps, y_row, y_step, width,
                )
            };
            return;
        }
        for column in 0..width {
            unsafe {
                let chosen =
                    get(c.code, c.base, rows[0] + column as isize * steps[0])
                        != 0.0;
                let value = if chosen {
                    get32(a.code, a.base, rows[1] + column as isize * steps[1])
                } else {
                    get32(b.code, b.base, rows[2] + column as isize * steps[2])
                };
                put32(y.code, y.base, y_row + column as isize * y_step, value);
            }
        }
    });
    Some(status::DONE)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn select_row_lanes(
    c: &View,
    a: &View,
    b: &View,
    y: &View,
    rows: [isize; 3],
    steps: [isize; 3],
    y_row: isize,
    y_step: isize,
    width: usize,
) {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{gather, lanes, scatter};
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let bytes = _mm_maskz_loadu_epi8(
            lanes(held),
            c.base.offset(rows[0] + at as isize).cast(),
        );
        let chosen = _mm_cmpneq_epi8_mask(bytes, _mm_setzero_si128());
        let left = gather(
            a.code,
            a.base,
            rows[1] + at as isize * steps[1],
            steps[1],
            held,
        );
        let right = gather(
            b.code,
            b.base,
            rows[2] + at as isize * steps[2],
            steps[2],
            held,
        );
        scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            held,
            _mm512_mask_blend_ps(chosen, right, left),
        );
        at += held;
    }
}

// ---------------------------------------------------------------------------
// MapTernary
// ---------------------------------------------------------------------------

/// `MapTernary` over float operands broadcasting by strides.
pub(crate) unsafe fn map_ternary(o: &Operands) -> Option<u64> {
    let (a, b, c, y) = (o.get(0)?, o.get(1)?, o.get(2)?, o.get(3)?);
    let op = o.word(0);
    let value = if o.word(1) == 0 { 1.0 } else { o.real(1) };
    if o.scaled()
        || !a.direct()
        || !b.direct()
        || !c.direct()
        || !y.direct()
        || y.rank == 0
    {
        return None;
    }
    if !fits(&a, &y)
        || !fits(&b, &y)
        || !fits(&c, &y)
        || !apart(&a, &y)
        || !apart(&b, &y)
        || !apart(&c, &y)
    {
        return None;
    }
    ternary_scalar(op, 0.0, 0.0, 0.0, 1.0, false)?;
    let value = value as f32;
    let rank = y.rank;
    let width = y.extents[rank - 1];
    let steps = [
        broadcast_stride(&a, rank - 1, rank),
        broadcast_stride(&b, rank - 1, rank),
        broadcast_stride(&c, rank - 1, rank),
    ];
    let y_step = y.strides[rank - 1];
    walk(&y.extents, rank, &|index| {
        let rows = [
            broadcast_offset(index, &a),
            broadcast_offset(index, &b),
            broadcast_offset(index, &c),
        ];
        unsafe {
            ternary_row(
                [&a, &b, &c],
                &y,
                rows,
                steps,
                y.offset(index),
                y_step,
                width,
                op,
                value,
            )
        };
    });
    Some(status::DONE)
}

unsafe fn ternary_row(
    operands: [&View; 3],
    y: &View,
    rows: [isize; 3],
    steps: [isize; 3],
    y_row: isize,
    y_step: isize,
    width: usize,
    op: u64,
    value: f32,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe {
            ternary_row_lanes(
                operands, y, rows, steps, y_row, y_step, width, op, value,
            )
        };
        return;
    }
    for column in 0..width as isize {
        unsafe {
            let [a, b, c] = [0, 1, 2].map(|slot| {
                let view = operands[slot];
                f64::from(get32(
                    view.code,
                    view.base,
                    rows[slot] + column * steps[slot],
                ))
            });
            let answer = ternary_scalar(op, a, b, c, f64::from(value), false)
                .unwrap_or(f64::NAN);
            set(y, y_row + column * y_step, answer);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn ternary_row_lanes(
    operands: [&View; 3],
    y: &View,
    rows: [isize; 3],
    steps: [isize; 3],
    y_row: isize,
    y_step: isize,
    width: usize,
    op: u64,
    value: f32,
) {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{gather, scatter};
    let scalar = _mm512_set1_ps(value);
    let half = _mm512_set1_ps(0.5);
    let one = _mm512_set1_ps(1.0);
    let nan = _mm512_set1_ps(f32::NAN);
    let mut at = 0;
    while at < width {
        let held = 16.min(width - at);
        let [a, b, c] = [0, 1, 2].map(|slot| {
            let view = operands[slot];
            gather(
                view.code,
                view.base,
                rows[slot] + at as isize * steps[slot],
                steps[slot],
                held,
            )
        });
        let answer = match op {
            ternary::FMA => _mm512_fmadd_ps(a, b, c),
            ternary::MUL_ADD | ternary::MUL_DIV => {
                let scaled = if value == 1.0 {
                    a
                } else {
                    _mm512_mul_ps(scalar, a)
                };
                let term = if op == ternary::MUL_ADD {
                    _mm512_mul_ps(scaled, b)
                } else {
                    _mm512_div_ps(scaled, b)
                };
                _mm512_add_ps(c, term)
            }
            ternary::LERP => {
                let span = _mm512_sub_ps(b, a);
                let small =
                    _mm512_cmp_ps_mask::<_CMP_LT_OQ>(_mm512_abs_ps(c), half);
                let near = _mm512_add_ps(a, _mm512_mul_ps(c, span));
                let far = _mm512_sub_ps(
                    b,
                    _mm512_mul_ps(span, _mm512_sub_ps(one, c)),
                );
                _mm512_mask_blend_ps(small, far, near)
            }
            _ => {
                let low = _mm512_mask_blend_ps(
                    _mm512_cmp_ps_mask::<_CMP_LT_OQ>(a, b),
                    a,
                    b,
                );
                let bounded = _mm512_mask_blend_ps(
                    _mm512_cmp_ps_mask::<_CMP_LT_OQ>(c, low),
                    low,
                    c,
                );
                let unordered = _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(a, a)
                    | _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(b, b)
                    | _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(c, c);
                _mm512_mask_blend_ps(unordered, bounded, nan)
            }
        };
        scatter(
            y.code,
            y.base,
            y_row + at as isize * y_step,
            y_step,
            held,
            answer,
        );
        at += held;
    }
}
