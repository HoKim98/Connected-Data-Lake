//! `GemmGrouped` and `Convolve`, both as blocks of the `Gemm` roads.
//!
//! `GemmGrouped` gathers the rows routed to each group and multiplies them
//! with the group's weights in one product per group and chunk of columns,
//! then adds the bias, applies the route weight and folds the slots of each
//! token in slot order. `Convolve` lays the window of every output position
//! out as one column (channel outer, kernel position inner, the reference's
//! order) and multiplies the output channels of each group with those
//! columns; a padding position is a zero product, which leaves a sum that
//! starts at zero unchanged, so the road takes weights with no infinity and
//! no NaN.

use ::wasm_direct_core::math::kernel::{RANK, status};
use std::{prelude::rust_2024::*, vec};

use crate::kernels::element::{get_integer, get32, put32, size};
use crate::kernels::gemm::{SCRATCH, decode_run};
use crate::kernels::pool;
use crate::kernels::product::{BLOCK_ROWS, Side, packed, product};
use crate::kernels::view::Operands;

/// Answers the raw sums of `rows` against columns `first..last` of `b`.
unsafe fn sums(
    rows: &[*const f32],
    b: &Side,
    depth: usize,
    first: usize,
    last: usize,
    out: *mut f32,
    stride: usize,
    panel: &mut Vec<f32>,
) {
    unsafe {
        if rows.len() <= 8 {
            product(rows, b, depth, first, last, out, stride);
        } else {
            packed(rows, b, depth, first, last, out, stride, panel);
        }
    }
}

/// `GemmGrouped` over direct encodings.
pub(crate) unsafe fn gemm_grouped(o: &Operands) -> Option<u64> {
    let (x, w, route, y) = (o.get(0)?, o.get(1)?, o.get(2)?, o.get(4)?);
    let (weight, bias) = (o.get(3), o.get(5));
    if o.scaled()
        || !x.direct()
        || !w.direct()
        || !y.direct()
        || !route.bytewise()
    {
        return None;
    }
    if weight.is_some_and(|view| !view.direct() || view.rank != 2)
        || bias.is_some_and(|view| !view.direct() || view.rank != 2)
    {
        return None;
    }
    let per_slot = o.word(0) == 1;
    if x.rank != 2 || w.rank != 3 || route.rank != 2 {
        return None;
    }
    let (tokens, k) = (x.extents[0], x.extents[1]);
    let (groups, n) = (w.extents[0], w.extents[2]);
    let slots = route.extents[1];
    if w.extents[1] != k || route.extents[0] != tokens {
        return None;
    }
    let shaped = if per_slot {
        y.rank == 3 && y.extents[..3] == [tokens, slots, n]
    } else {
        y.rank == 2 && y.extents[..2] == [tokens, n]
    };
    if !shaped
        || [Some(x), Some(w), Some(route), weight, bias]
            .iter()
            .flatten()
            .any(|view| view.overlaps(&y))
    {
        return None;
    }
    let mut members: Vec<Vec<(usize, usize)>> = vec![Vec::new(); groups];
    for token in 0..tokens {
        for slot in 0..slots {
            let group = unsafe {
                get_integer(
                    route.code,
                    route.base,
                    route.offset(&[token, slot]),
                )
            };
            if let Ok(group) = usize::try_from(group)
                && group < groups
            {
                members[group].push((token, slot));
            }
        }
    }
    let mut inputs = vec![0.0_f32; tokens * k];
    for token in 0..tokens {
        unsafe {
            decode_run(
                x.code,
                x.base,
                x.offset(&[token, 0]),
                x.strides[1],
                k,
                inputs.as_mut_ptr().add(token * k),
            )
        };
    }
    let mut answers = vec![0.0_f32; tokens * slots * n];
    let into = answers.as_mut_ptr() as usize;
    // Every task: one group, one block of its rows, one chunk of columns.
    let mut tasks = Vec::new();
    let (_, each) = pool::split(n, 32, 16);
    for (group, rows) in members.iter().enumerate() {
        for first_row in (0..rows.len()).step_by(BLOCK_ROWS) {
            for first in (0..n).step_by(each.max(16)) {
                tasks.push((group, first_row, first));
            }
        }
    }
    let each = each.max(16);
    let run = |task: usize| {
        let (group, first_row, first) = tasks[task];
        let rows = &members[group]
            [first_row..(first_row + BLOCK_ROWS).min(members[group].len())];
        let last = (first + each).min(n);
        let starts: Vec<*const f32> = rows
            .iter()
            .map(|(token, _)| unsafe { inputs.as_ptr().add(token * k) })
            .collect();
        let b = Side {
            base: unsafe {
                w.base
                    .offset(w.offset(&[group, 0, 0]) * size(w.code) as isize)
            },
            code: w.code,
            depth_stride: w.strides[1],
            column_stride: w.strides[2],
        };
        let stride = (last - first).div_ceil(16) * 16;
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            let (held, panel) = &mut *scratch;
            if held.len() < rows.len() * stride {
                held.resize(rows.len() * stride, 0.0);
            }
            unsafe {
                sums(
                    &starts,
                    &b,
                    k,
                    first,
                    last,
                    held.as_mut_ptr(),
                    stride,
                    panel,
                )
            };
            let into = into as *mut f32;
            for (row, (token, slot)) in rows.iter().enumerate() {
                for column in first..last {
                    let mut value = held[row * stride + column - first];
                    if let Some(bias) = &bias {
                        value += unsafe {
                            get32(
                                bias.code,
                                bias.base,
                                bias.offset(&[group, column]),
                            )
                        };
                    }
                    if let Some(weight) = &weight {
                        value *= unsafe {
                            get32(
                                weight.code,
                                weight.base,
                                weight.offset(&[*token, *slot]),
                            )
                        };
                    }
                    unsafe {
                        *into.add((token * slots + slot) * n + column) = value
                    };
                }
            }
        });
    };
    let work = tokens
        .saturating_mul(slots)
        .saturating_mul(n)
        .saturating_mul(k);
    pool::run(tasks.len(), work >= 1 << 18, &run);
    let mut valid = vec![false; tokens * slots];
    for (token, slot) in members.iter().flatten() {
        valid[token * slots + slot] = true;
    }
    for token in 0..tokens {
        for column in 0..n {
            if per_slot {
                for slot in 0..slots {
                    if valid[token * slots + slot] {
                        let at = y.offset(&[token, slot, column]);
                        unsafe {
                            put32(
                                y.code,
                                y.base,
                                at,
                                answers[(token * slots + slot) * n + column],
                            )
                        };
                    }
                }
            } else {
                let mut total = 0.0_f32;
                for slot in 0..slots {
                    if valid[token * slots + slot] {
                        total += answers[(token * slots + slot) * n + column];
                    }
                }
                unsafe {
                    put32(y.code, y.base, y.offset(&[token, column]), total)
                };
            }
        }
    }
    Some(status::DONE)
}

/// The spatial attributes of `Convolve`.
struct Window {
    kernel: [usize; 3],
    stride: [usize; 3],
    pad: [usize; 3],
    dilation: [usize; 3],
}

impl Window {
    /// The input position one output position and one kernel position
    /// reach, and nothing in the padding.
    fn source(
        &self,
        axis: usize,
        out: usize,
        at: usize,
        extent: usize,
    ) -> Option<usize> {
        let position = (out * self.stride[axis] + at * self.dilation[axis])
            .checked_sub(self.pad[axis])?;
        (position < extent).then_some(position)
    }
}

/// `Convolve` over direct encodings with finite weights.
pub(crate) unsafe fn convolve(o: &Operands) -> Option<u64> {
    let (x, w, y) = (o.get(0)?, o.get(1)?, o.get(3)?);
    let bias = o.get(2);
    if o.scaled()
        || !x.direct()
        || !w.direct()
        || !y.direct()
        || bias.is_some_and(|bias| !bias.direct())
    {
        return None;
    }
    let axes = x.rank.checked_sub(2)?;
    if !(1..=3).contains(&axes)
        || w.rank != x.rank
        || y.rank != x.rank
        || usize::try_from(o.word(0)).ok()? != axes
    {
        return None;
    }
    let mut window = Window {
        kernel: [1; 3],
        stride: [1; 3],
        pad: [0; 3],
        dilation: [1; 3],
    };
    for axis in 0..axes {
        window.kernel[axis] = w.extents[2 + axis];
        window.stride[axis] = usize::try_from(o.word(1 + axis)).ok()?.max(1);
        window.pad[axis] = usize::try_from(o.word(4 + axis)).ok()?;
        window.dilation[axis] = usize::try_from(o.word(7 + axis)).ok()?.max(1);
    }
    let groups = usize::try_from(o.word(10)).unwrap_or(1).max(1);
    let (images, channels, outputs) =
        (x.extents[0], x.extents[1], y.extents[1]);
    let per_group = channels / groups;
    if y.extents[0] != images
        || w.extents[0] != outputs
        || w.extents[1] != per_group
        || outputs % groups != 0
        || channels % groups != 0
    {
        return None;
    }
    if [x, w].iter().any(|view| view.overlaps(&y))
        || bias.is_some_and(|bias| bias.overlaps(&y))
    {
        return None;
    }
    let volume: usize = window.kernel[..axes].iter().product();
    let depth = per_group * volume;
    let per_output = outputs / groups;
    // The weights of every output channel as binary32, (channel, kernel
    // position) order.
    let mut weights = vec![0.0_f32; outputs * depth];
    for output in 0..outputs {
        let mut index = [0_usize; RANK];
        index[0] = output;
        for (at, value) in weights[output * depth..(output + 1) * depth]
            .iter_mut()
            .enumerate()
        {
            index[1] = at / volume;
            let mut rest = at % volume;
            for axis in (0..axes).rev() {
                index[2 + axis] = rest % window.kernel[axis];
                rest /= window.kernel[axis];
            }
            *value =
                unsafe { get32(w.code, w.base, w.offset(&index[..w.rank])) };
            if !value.is_finite() {
                return None;
            }
        }
    }
    let mut spatial = [1_usize; 3];
    spatial[..axes].copy_from_slice(&y.extents[2..2 + axes]);
    let positions: usize = spatial[..axes].iter().product();
    let (_, each) = pool::split(positions, 64, 16);
    let each = each.max(16);
    let chunks = positions.div_ceil(each);
    let tasks = images * groups * chunks;
    let run = |task: usize| {
        let chunk = task % chunks;
        let group = (task / chunks) % groups;
        let image = task / (chunks * groups);
        let first = chunk * each;
        let last = (first + each).min(positions);
        let width = last - first;
        // The window columns of positions `first..last`: depth rows of `width`
        // values.
        let mut columns = vec![0.0_f32; depth * width];
        let mut source = [0_usize; RANK];
        source[0] = image;
        for (lane, position) in (first..last).enumerate() {
            let mut out = [0_usize; 3];
            let mut rest = position;
            for axis in (0..axes).rev() {
                out[axis] = rest % spatial[axis];
                rest /= spatial[axis];
            }
            for at in 0..depth {
                let channel = at / volume;
                let mut tap = at % volume;
                let mut inside = true;
                for axis in (0..axes).rev() {
                    let along = tap % window.kernel[axis];
                    tap /= window.kernel[axis];
                    match window.source(
                        axis,
                        out[axis],
                        along,
                        x.extents[2 + axis],
                    ) {
                        Some(held) => source[2 + axis] = held,
                        None => inside = false,
                    }
                }
                if inside {
                    source[1] = group * per_group + channel;
                    columns[at * width + lane] = unsafe {
                        get32(x.code, x.base, x.offset(&source[..x.rank]))
                    };
                }
            }
        }
        let rows: Vec<*const f32> = (0..per_output)
            .map(|row| unsafe {
                weights.as_ptr().add((group * per_output + row) * depth)
            })
            .collect();
        let b = Side {
            base: columns.as_ptr().cast(),
            code: ::wasm_direct_core::math::kernel::code::F32,
            depth_stride: width as isize,
            column_stride: 1,
        };
        let stride = width.div_ceil(16) * 16;
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            let (held, panel) = &mut *scratch;
            if held.len() < per_output.max(1) * stride {
                held.resize(per_output.max(1) * stride, 0.0);
            }
            for block in (0..per_output).step_by(BLOCK_ROWS) {
                let end = (block + BLOCK_ROWS).min(per_output);
                unsafe {
                    sums(
                        &rows[block..end],
                        &b,
                        depth,
                        0,
                        width,
                        held.as_mut_ptr().add(block * stride),
                        stride,
                        panel,
                    )
                };
            }
            let mut index = [0_usize; RANK];
            index[0] = image;
            for row in 0..per_output {
                let output = group * per_output + row;
                index[1] = output;
                let added = bias.map(|bias| unsafe {
                    get32(bias.code, bias.base, bias.offset(&[output]))
                });
                for (lane, position) in (first..last).enumerate() {
                    let mut rest = position;
                    for axis in (0..axes).rev() {
                        index[2 + axis] = rest % spatial[axis];
                        rest /= spatial[axis];
                    }
                    let mut value = held[row * stride + lane];
                    if let Some(added) = added {
                        value += added;
                    }
                    unsafe {
                        put32(y.code, y.base, y.offset(&index[..y.rank]), value)
                    };
                }
            }
        });
    };
    let work = images
        .saturating_mul(outputs)
        .saturating_mul(positions)
        .saturating_mul(depth);
    pool::run(tasks, work >= 1 << 18, &run);
    Some(status::DONE)
}
