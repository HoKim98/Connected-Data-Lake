//! `Reduce`, `TopK` and `Rotate`.
//!
//! `Reduce` answers every output element on the worker threads, each one
//! fold in the reference's order over the reduced axes. `TopK` keeps the
//! `k` leading columns of a row in one pass, ordered as the reference's
//! repeated selection orders them: by value, NaN first among the largest,
//! ties to the lower column. `Rotate` turns sixteen pairs per step.

use ::wasm_direct_core::math::elementary::ln;
use ::wasm_direct_core::math::kernel::{
    RANK, fold, pairs, pooling, running, status,
};
use std::{prelude::rust_2024::*, vec};

use crate::consts::kernels::fold::CHUNK;
use crate::kernels::element::{get32, put32, set, set_integer};
use crate::kernels::rows::{apart, exp32, walk};
use crate::kernels::view::{
    Operands, View, broadcast_offset, broadcast_stride,
};

/// `Reduce` over binary32-computed operands.
pub(crate) unsafe fn reduce(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(1)?);
    let op = o.word(0);
    let axes = o.word(1);
    let truth = matches!(op, fold::ANY | fold::ALL)
        && x.bytewise()
        && x.code != ::wasm_direct_core::math::kernel::code::F64;
    if o.scaled()
        || !(x.direct() || truth)
        || !y.bytewise()
        || y.code == ::wasm_direct_core::math::kernel::code::F64
        || y.rank != x.rank
    {
        return None;
    }
    if !matches!(
        op,
        fold::SUM
            | fold::MEAN
            | fold::MAX
            | fold::MIN
            | fold::PROD
            | fold::SUM_SQUARES
            | fold::ANY
            | fold::ALL
            | fold::ARG_MAX
            | fold::ARG_MIN
            | fold::LOG_SUM_EXP
    ) {
        return None;
    }
    let mut reduced = [1_usize; RANK];
    let mut count = 1_usize;
    for (axis, slot) in reduced.iter_mut().enumerate().take(x.rank) {
        if axes >> axis & 1 == 1 {
            if y.extents[axis] != 1 {
                return None;
            }
            *slot = x.extents[axis];
            count *= x.extents[axis];
        } else if y.extents[axis] != x.extents[axis] {
            return None;
        }
    }
    if count == 0 || x.overlaps(&y) {
        return None;
    }
    let total = y.count();
    if total == 0 {
        return Some(status::DONE);
    }
    let rank = x.rank;
    let mut kept = [1_usize; RANK];
    kept[..rank].copy_from_slice(&y.extents[..rank]);
    // The reduced axes in order, and the innermost one walked as a run.
    let inner_axis = (0..rank)
        .rev()
        .find(|axis| axes >> axis & 1 == 1 && x.extents[*axis] > 1);
    let ordered = matches!(
        op,
        fold::MAX
            | fold::MIN
            | fold::ARG_MAX
            | fold::ARG_MIN
            | fold::ANY
            | fold::ALL
    );
    let one_run = (0..rank).all(|axis| {
        axes >> axis & 1 == 0
            || Some(axis) == inner_axis
            || x.extents[axis] == 1
    });
    if total == 1 && ordered && one_run && count >= 1 << 16 {
        let step = inner_axis.map_or(0, |axis| x.strides[axis]);
        unsafe { split_fold(&x, &y, 0, step, count, op) };
        return Some(status::DONE);
    }
    let (tasks, per) =
        crate::kernels::pool::split(total, (1 << 14) / count.max(1), 1);
    let spread = total.saturating_mul(count) >= 1 << 15;
    crate::kernels::pool::run(tasks, spread, &|task| {
        let mut index = [0_usize; RANK];
        for flat in task * per..((task + 1) * per).min(total) {
            let mut rest = flat;
            for axis in (0..rank).rev() {
                index[axis] = rest % kept[axis];
                rest /= kept[axis];
            }
            unsafe {
                reduce_one(
                    &x,
                    &y,
                    &index[..rank],
                    &reduced,
                    inner_axis,
                    axes,
                    op,
                    count,
                )
            };
        }
    });
    Some(status::DONE)
}

/// Hands `count` elements `step` apart to `each` in order, in runs of at
/// most [`CHUNK`]: binary32 elements in place, every other encoding decoded.
unsafe fn runs(
    x: &View,
    offset: isize,
    step: isize,
    count: usize,
    held: &mut [f32; CHUNK],
    each: &mut dyn FnMut(&[f32]),
) {
    let mut at = 0;
    while at < count {
        let length = CHUNK.min(count - at);
        let start = offset + at as isize * step;
        if x.code == ::wasm_direct_core::math::kernel::code::F32 && step == 1 {
            each(unsafe {
                ::core::slice::from_raw_parts(
                    x.base.offset(start * 4).cast::<f32>(),
                    length,
                )
            });
        } else if !x.direct() {
            // A truth fold reads whether each element is nonzero, which its
            // binary32 rounding keeps.
            for (at, slot) in held.iter_mut().enumerate().take(length) {
                *slot = f32::from(u8::from(
                    unsafe {
                        crate::kernels::element::get(
                            x.code,
                            x.base,
                            start + at as isize * step,
                        )
                    } != 0.0,
                ));
            }
            each(&held[..length]);
        } else {
            unsafe {
                crate::kernels::gemm::decode_run(
                    x.code,
                    x.base,
                    start,
                    step,
                    length,
                    held.as_mut_ptr(),
                )
            };
            each(&held[..length]);
        }
        at += length;
    }
}

/// One output of a comparison or truth fold over one run, split into chunks
/// on the worker threads: each chunk keeps its first best element and the
/// chunks merge in order by the same rule, so the answer is the one the
/// ordered fold reaches.
unsafe fn split_fold(
    x: &View,
    y: &View,
    offset: isize,
    step: isize,
    count: usize,
    op: u64,
) {
    let chunks = count.div_ceil(1 << 14);
    let mut bests: Vec<Option<(f32, usize)>> = vec![None; chunks];
    let mut truths = vec![(false, true); chunks];
    let (bests_at, truths_at) =
        (bests.as_mut_ptr() as usize, truths.as_mut_ptr() as usize);
    let later = |value: f32, held: f32| match op {
        fold::MAX | fold::ARG_MAX => {
            value > held || (value.is_nan() && !held.is_nan())
        }
        _ => value < held || (value.is_nan() && !held.is_nan()),
    };
    crate::kernels::pool::run(chunks, true, &|chunk| {
        let first = chunk << 14;
        let length = (1 << 14).min(count - first);
        let mut held = [0.0_f32; CHUNK];
        let mut best: Option<(f32, usize)> = None;
        let (mut any, mut all) = (false, true);
        let mut position = first;
        unsafe {
            runs(
                x,
                offset + first as isize * step,
                step,
                length,
                &mut held,
                &mut |values: &[f32]| {
                    for value in values.iter().copied() {
                        match op {
                            fold::ANY => any |= value != 0.0,
                            fold::ALL => all &= value != 0.0,
                            _ => {
                                if best
                                    .is_none_or(|(held, _)| later(value, held))
                                {
                                    best = Some((value, position));
                                }
                            }
                        }
                        position += 1;
                    }
                },
            );
            *(bests_at as *mut Option<(f32, usize)>).add(chunk) = best;
            *(truths_at as *mut (bool, bool)).add(chunk) = (any, all);
        }
    });
    let out = y.offset(&[0; RANK][..y.rank]);
    match op {
        fold::ANY | fold::ALL => {
            let any = truths.iter().any(|(any, _)| *any);
            let all = truths.iter().all(|(_, all)| *all);
            let answer = if op == fold::ANY { any } else { all };
            unsafe { set(y, out, f64::from(u8::from(answer))) };
        }
        _ => {
            let mut best: Option<(f32, usize)> = None;
            for candidate in bests.iter().flatten() {
                if best.is_none_or(|(held, _)| later(candidate.0, held)) {
                    best = Some(*candidate);
                }
            }
            match op {
                fold::ARG_MAX | fold::ARG_MIN => unsafe {
                    set_integer(y, out, best.map_or(0, |(_, at)| at) as i64)
                },
                _ => unsafe {
                    set(
                        y,
                        out,
                        f64::from(best.map_or(f32::NAN, |(value, _)| value)),
                    )
                },
            }
        }
    }
}

unsafe fn reduce_one(
    x: &View,
    y: &View,
    index: &[usize],
    reduced: &[usize; RANK],
    inner_axis: Option<usize>,
    axes: u64,
    op: u64,
    count: usize,
) {
    let rank = x.rank;
    let base = x.offset(index);
    // Every element of the fold in the reference's order: the reduced axes
    // row-major, the innermost of them a run.
    let (run, step) = match inner_axis {
        Some(axis) => (x.extents[axis], x.strides[axis]),
        None => (1, 0),
    };
    let mut outer_extents = *reduced;
    if let Some(axis) = inner_axis {
        outer_extents[axis] = 1;
    }
    let walk_all = |each: &mut dyn FnMut(&[f32])| {
        let mut inner = [0_usize; RANK];
        let mut held = [0.0_f32; CHUNK];
        loop {
            let mut offset = base;
            for (axis, (position, stride)) in
                inner.iter().zip(&x.strides).enumerate().take(rank)
            {
                if axes >> axis & 1 == 1 {
                    offset += *position as isize * stride;
                }
            }
            unsafe { runs(x, offset, step, run, &mut held, each) };
            if !crate::kernels::view::advance(
                &mut inner[..rank],
                &outer_extents[..rank],
            ) {
                break;
            }
        }
    };
    let out = y.offset(index);
    let mut maximum = f32::NEG_INFINITY;
    if op == fold::LOG_SUM_EXP {
        walk_all(&mut |values: &[f32]| {
            for value in values.iter().copied() {
                if value > maximum || value.is_nan() {
                    maximum = value;
                }
            }
        });
    }
    let mut sum = 0.0_f32;
    let mut product = 1.0_f32;
    let mut best: Option<(f32, usize)> = None;
    let (mut any, mut all) = (false, true);
    let mut position = 0_usize;
    walk_all(&mut |values: &[f32]| match op {
        fold::SUM | fold::MEAN => values.iter().for_each(|value| sum += *value),
        fold::SUM_SQUARES => {
            values.iter().for_each(|value| sum += *value * *value)
        }
        fold::PROD => values.iter().for_each(|value| product *= *value),
        fold::ANY => values.iter().for_each(|value| any |= *value != 0.0),
        fold::ALL => values.iter().for_each(|value| all &= *value != 0.0),
        fold::MAX | fold::ARG_MAX => {
            for value in values.iter().copied() {
                if best.is_none_or(|(held, _)| {
                    value > held || (value.is_nan() && !held.is_nan())
                }) {
                    best = Some((value, position));
                }
                position += 1;
            }
        }
        fold::MIN | fold::ARG_MIN => {
            for value in values.iter().copied() {
                if best.is_none_or(|(held, _)| {
                    value < held || (value.is_nan() && !held.is_nan())
                }) {
                    best = Some((value, position));
                }
                position += 1;
            }
        }
        _ => values
            .iter()
            .for_each(|value| sum += exp32(*value - maximum)),
    });
    let answer = match op {
        fold::SUM | fold::SUM_SQUARES => sum,
        fold::MEAN => sum / count as f32,
        fold::PROD => product,
        fold::ANY => f32::from(u8::from(any)),
        fold::ALL => f32::from(u8::from(all)),
        fold::MAX | fold::MIN => best.map_or(f32::NAN, |(value, _)| value),
        fold::ARG_MAX | fold::ARG_MIN => {
            unsafe { set_integer(y, out, best.map_or(0, |(_, at)| at) as i64) };
            return;
        }
        _ => maximum + ln(sum),
    };
    unsafe { set(y, out, f64::from(answer)) };
}

/// `TopK` over rows of a direct encoding.
pub(crate) unsafe fn top_k(o: &Operands) -> Option<u64> {
    let x = o.get(0)?;
    let (values, indices) = (o.get(1), o.get(2));
    if o.scaled()
        || !x.direct()
        || x.rank == 0
        || values.is_none() && indices.is_none()
    {
        return None;
    }
    if values.is_some_and(|values| !values.direct())
        || indices.is_some_and(|indices| !indices.bytewise())
    {
        return None;
    }
    if values.is_some_and(|values| values.overlaps(&x))
        || indices.is_some_and(|indices| indices.overlaps(&x))
    {
        return None;
    }
    let k = usize::try_from(o.word(0)).ok()?;
    let largest = o.word(1) != 0;
    let width = x.extents[x.rank - 1];
    if k > width {
        return None;
    }
    let step = x.strides[x.rank - 1];
    walk(&x.extents, x.rank, &|index| {
        let row = x.offset(index);
        // `before(a, b)`: whether `a` ranks ahead of `b` by value alone.
        let before = |a: f32, b: f32| -> bool {
            if largest {
                (a.is_nan() && !b.is_nan()) || a > b
            } else {
                (b.is_nan() && !a.is_nan()) || a < b
            }
        };
        let mut kept: Vec<(f32, usize)> = Vec::with_capacity(k + 1);
        for column in 0..width {
            let value =
                unsafe { get32(x.code, x.base, row + column as isize * step) };
            if kept.len() == k && k > 0 {
                let (last, _) = kept[k - 1];
                if !before(value, last) {
                    continue;
                }
            } else if k == 0 {
                break;
            }
            let mut place = kept.len();
            while place > 0 && before(value, kept[place - 1].0) {
                place -= 1;
            }
            kept.insert(place, (value, column));
            kept.truncate(k);
        }
        let mut full = [0_usize; RANK];
        full[..x.rank].copy_from_slice(index);
        for (rank, (value, column)) in kept.iter().enumerate() {
            full[x.rank - 1] = rank;
            unsafe {
                if let Some(values) = &values {
                    put32(
                        values.code,
                        values.base,
                        values.offset(&full[..values.rank]),
                        *value,
                    );
                }
                if let Some(indices) = &indices {
                    set_integer(
                        indices,
                        indices.offset(&full[..indices.rank]),
                        *column as i64,
                    );
                }
            }
        }
    });
    Some(status::DONE)
}

/// `Rotate` over operands of equal extents, pairs from cosine and sine
/// tables.
pub(crate) unsafe fn rotate(o: &Operands) -> Option<u64> {
    let (x, cos, sin, y) = (o.get(0)?, o.get(1)?, o.get(2)?, o.get(3)?);
    if o.scaled()
        || !x.direct()
        || !cos.direct()
        || !sin.direct()
        || !y.direct()
        || x.rank == 0
    {
        return None;
    }
    if x.rank != y.rank
        || x.extents[..x.rank] != y.extents[..y.rank]
        || !apart(&x, &y)
        || cos.rank > x.rank
        || sin.rank > x.rank
    {
        return None;
    }
    let layout = o.word(0);
    let width = x.extents[x.rank - 1];
    let rotary = match o.word(1) {
        0 => width,
        held => usize::try_from(held).unwrap_or(width).min(width),
    };
    if rotary % 2 != 0
        || !matches!(layout, pairs::SPLIT_HALF | pairs::INTERLEAVED)
    {
        return None;
    }
    let half = rotary / 2;
    let rank = x.rank;
    let (x_step, y_step) = (x.strides[rank - 1], y.strides[rank - 1]);
    let (c_step, s_step) = (
        broadcast_stride(&cos, rank - 1, rank),
        broadcast_stride(&sin, rank - 1, rank),
    );
    let (left_first, right_first, pair_step) = if layout == pairs::SPLIT_HALF {
        (0, half, 1)
    } else {
        (0, 1, 2)
    };
    walk(&x.extents, rank, &|index| {
        let (x_row, y_row) = (x.offset(index), y.offset(index));
        let (c_row, s_row) =
            (broadcast_offset(index, &cos), broadcast_offset(index, &sin));
        let run = Pairs {
            x_left: x_row + left_first as isize * x_step,
            x_right: x_row + right_first as isize * x_step,
            y_left: y_row + left_first as isize * y_step,
            y_right: y_row + right_first as isize * y_step,
            x_pair: pair_step * x_step,
            y_pair: pair_step * y_step,
            c_row,
            s_row,
            c_step,
            s_step,
        };
        unsafe { rotate_row(&x, &cos, &sin, &y, &run, half) };
        for column in rotary..width {
            unsafe {
                let held =
                    get32(x.code, x.base, x_row + column as isize * x_step);
                put32(y.code, y.base, y_row + column as isize * y_step, held);
            }
        }
    });
    Some(status::DONE)
}

/// Where one row's pairs stand.
struct Pairs {
    x_left: isize,
    x_right: isize,
    y_left: isize,
    y_right: isize,
    x_pair: isize,
    y_pair: isize,
    c_row: isize,
    s_row: isize,
    c_step: isize,
    s_step: isize,
}

unsafe fn rotate_row(
    x: &View,
    cos: &View,
    sin: &View,
    y: &View,
    run: &Pairs,
    half: usize,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe { rotate_lanes(x, cos, sin, y, run, half) };
        return;
    }
    for pair in 0..half as isize {
        unsafe {
            let c = get32(cos.code, cos.base, run.c_row + pair * run.c_step);
            let s = get32(sin.code, sin.base, run.s_row + pair * run.s_step);
            let l = get32(x.code, x.base, run.x_left + pair * run.x_pair);
            let r = get32(x.code, x.base, run.x_right + pair * run.x_pair);
            put32(
                y.code,
                y.base,
                run.y_left + pair * run.y_pair,
                l * c - r * s,
            );
            put32(
                y.code,
                y.base,
                run.y_right + pair * run.y_pair,
                r * c + l * s,
            );
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn rotate_lanes(
    x: &View,
    cos: &View,
    sin: &View,
    y: &View,
    run: &Pairs,
    half: usize,
) {
    use ::core::arch::x86_64::*;

    use crate::kernels::x86::{gather, scatter};
    let mut pair = 0;
    while pair < half {
        let held = 16.min(half - pair);
        let at = pair as isize;
        let c = gather(
            cos.code,
            cos.base,
            run.c_row + at * run.c_step,
            run.c_step,
            held,
        );
        let s = gather(
            sin.code,
            sin.base,
            run.s_row + at * run.s_step,
            run.s_step,
            held,
        );
        let l = gather(
            x.code,
            x.base,
            run.x_left + at * run.x_pair,
            run.x_pair,
            held,
        );
        let r = gather(
            x.code,
            x.base,
            run.x_right + at * run.x_pair,
            run.x_pair,
            held,
        );
        let first = _mm512_sub_ps(_mm512_mul_ps(l, c), _mm512_mul_ps(r, s));
        let second = _mm512_add_ps(_mm512_mul_ps(r, c), _mm512_mul_ps(l, s));
        scatter(
            y.code,
            y.base,
            run.y_left + at * run.y_pair,
            run.y_pair,
            held,
            first,
        );
        scatter(
            y.code,
            y.base,
            run.y_right + at * run.y_pair,
            run.y_pair,
            held,
            second,
        );
        pair += held;
    }
}

/// Rounds one value to binary32 and back, the precision these rows compute
/// in.
#[inline(always)]
fn round(value: f64) -> f64 {
    f64::from(value as f32)
}

/// `Pool` over direct encodings, every output on the worker threads, each
/// window in the reference's order.
pub(crate) unsafe fn pool(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(1)?);
    if o.scaled() || !x.direct() || !y.direct() || x.overlaps(&y) {
        return None;
    }
    let op = o.word(0);
    if !matches!(
        op,
        pooling::MAX | pooling::AVERAGE | pooling::AVERAGE_COUNT_PAD
    ) {
        return None;
    }
    let axes = usize::try_from(o.word(1)).ok()?;
    if !(1..=3).contains(&axes) || x.rank != axes + 2 || y.rank != x.rank {
        return None;
    }
    let mut kernel = [1_usize; 3];
    let mut stride = [1_usize; 3];
    let mut pad = [0_usize; 3];
    let mut dilation = [1_usize; 3];
    for axis in 0..axes {
        kernel[axis] = usize::try_from(o.word(2 + axis)).ok()?.max(1);
        stride[axis] = usize::try_from(o.word(5 + axis)).ok()?.max(1);
        pad[axis] = usize::try_from(o.word(8 + axis)).ok()?;
        dilation[axis] = usize::try_from(o.word(11 + axis)).ok()?.max(1);
    }
    let volume: usize = kernel[..axes].iter().product();
    let total = y.count();
    let (tasks, per) =
        crate::kernels::pool::split(total, (1 << 12) / volume.max(1), 1);
    let rank = y.rank;
    crate::kernels::pool::run(
        tasks,
        total.saturating_mul(volume) >= 1 << 15,
        &|task| {
            let mut index = [0_usize; RANK];
            for flat in task * per..((task + 1) * per).min(total) {
                let mut rest = flat;
                for axis in (0..rank).rev() {
                    index[axis] = rest % y.extents[axis];
                    rest /= y.extents[axis];
                }
                let mut at = [0_usize; 3];
                let mut sum = 0.0_f64;
                let mut best = f64::NEG_INFINITY;
                let mut counted = 0_usize;
                loop {
                    let mut source = [0_usize; RANK];
                    source[0] = index[0];
                    source[1] = index[1];
                    let mut inside = true;
                    for axis in 0..axes {
                        let position = (index[2 + axis] * stride[axis]
                            + at[axis] * dilation[axis])
                            .checked_sub(pad[axis]);
                        match position {
                            Some(position)
                                if position < x.extents[2 + axis] =>
                            {
                                source[2 + axis] = position
                            }
                            _ => inside = false,
                        }
                    }
                    if inside {
                        let value = f64::from(unsafe {
                            get32(x.code, x.base, x.offset(&source[..x.rank]))
                        });
                        sum = round(sum + value);
                        if value > best || value.is_nan() {
                            best = value;
                        }
                        counted += 1;
                    }
                    if !crate::kernels::view::advance(
                        &mut at[..axes],
                        &kernel[..axes],
                    ) {
                        break;
                    }
                }
                let value = match op {
                    pooling::MAX => best,
                    pooling::AVERAGE => round(sum / counted.max(1) as f64),
                    _ => round(sum / volume as f64),
                };
                unsafe {
                    put32(
                        y.code,
                        y.base,
                        y.offset(&index[..rank]),
                        value as f32,
                    )
                };
            }
        },
    );
    Some(status::DONE)
}

/// `Scan` over direct encodings, every line on the worker threads, each
/// line in the reference's order.
pub(crate) unsafe fn scan(o: &Operands) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(5)?);
    let (a, c, state) = (o.get(1), o.get(3), o.get(4));
    if o.scaled()
        || !x.direct()
        || !y.direct()
        || [a, c, state].iter().flatten().any(|view| !view.direct())
    {
        return None;
    }
    let op = o.word(0);
    let axis = usize::try_from(o.word(1)).ok()?;
    let reverse = o.word(2) == 1;
    if !matches!(
        op,
        running::SUM
            | running::PROD
            | running::MAX
            | running::MIN
            | running::RECURRENCE
    ) || axis >= x.rank
        || y.extents != x.extents
    {
        return None;
    }
    if [Some(x), a, c]
        .iter()
        .flatten()
        .any(|view| view.overlaps(&y))
        || state.is_some_and(|state| state.overlaps(&y))
    {
        return None;
    }
    let length = x.extents[axis];
    let mut outer = x.extents;
    outer[axis] = 1;
    let lines: usize = outer[..x.rank].iter().product();
    let rank = x.rank;
    let (tasks, per) =
        crate::kernels::pool::split(lines, (1 << 12) / length.max(1), 1);
    crate::kernels::pool::run(
        tasks,
        lines.saturating_mul(length) >= 1 << 15,
        &|task| {
            let mut index = [0_usize; RANK];
            for line in task * per..((task + 1) * per).min(lines) {
                let mut rest = line;
                for at in (0..rank).rev() {
                    index[at] = rest % outer[at];
                    rest /= outer[at];
                }
                let mut held = match op {
                    running::PROD => 1.0,
                    running::MAX => f64::NEG_INFINITY,
                    running::MIN => f64::INFINITY,
                    _ => 0.0,
                };
                if op == running::RECURRENCE
                    && let Some(state) = &state
                {
                    held = f64::from(unsafe {
                        get32(
                            state.code,
                            state.base,
                            broadcast_offset(&index[..rank], state),
                        )
                    });
                }
                for step in 0..length {
                    index[axis] =
                        if reverse { length - 1 - step } else { step };
                    let value = f64::from(unsafe {
                        get32(x.code, x.base, x.offset(&index[..rank]))
                    });
                    held = match op {
                        running::SUM => round(held + value),
                        running::PROD => round(held * value),
                        running::MAX => {
                            if value > held || value.is_nan() {
                                value
                            } else {
                                held
                            }
                        }
                        running::MIN => {
                            if value < held || value.is_nan() {
                                value
                            } else {
                                held
                            }
                        }
                        _ => {
                            let decay = a.map_or(1.0, |a| {
                                f64::from(unsafe {
                                    get32(
                                        a.code,
                                        a.base,
                                        broadcast_offset(&index[..rank], &a),
                                    )
                                })
                            });
                            round(round(decay * held) + value)
                        }
                    };
                    let answer = match (op, &c) {
                        (running::RECURRENCE, Some(c)) => round(
                            f64::from(unsafe {
                                get32(
                                    c.code,
                                    c.base,
                                    broadcast_offset(&index[..rank], c),
                                )
                            }) * held,
                        ),
                        _ => held,
                    };
                    unsafe {
                        put32(
                            y.code,
                            y.base,
                            y.offset(&index[..rank]),
                            answer as f32,
                        )
                    };
                }
                if op == running::RECURRENCE
                    && let Some(state) = &state
                {
                    index[axis] = 0;
                    unsafe {
                        put32(
                            state.code,
                            state.base,
                            broadcast_offset(&index[..rank], state),
                            held as f32,
                        )
                    };
                }
                index[axis] = 0;
            }
        },
    );
    Some(status::DONE)
}
