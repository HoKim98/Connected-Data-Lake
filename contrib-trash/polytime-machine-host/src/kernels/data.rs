//! The data-movement family: `Convert`, `Fill`, `Gather` and `Scatter`.
//!
//! A run of elements in one encoding moves as one block copy; a run that
//! changes encoding converts sixteen lanes at a time; anything else moves
//! one element at a time with the reference's codecs. `Gather` and
//! `Scatter` look one index up per row of the innermost axis and move the
//! whole row, in the reference's order.

use ::wasm_direct_core::math::kernel::{
    OPERANDS, RANK, combine, form, indexing, outside, status,
};
use std::prelude::rust_2024::*;

use crate::kernels::element::{
    copy, get, get_integer, put32, set, set_integer,
};
use crate::kernels::rows::{apart, walk};
use crate::kernels::view::{
    Operands, View, broadcast_offset, broadcast_stride, fits,
};

/// Moves one run of `count` elements from `x` into `y`, each with its own
/// stride, as the reference's `Convert` moves them one by one.
unsafe fn move_run(
    x: &View,
    y: &View,
    x_at: isize,
    y_at: isize,
    x_step: isize,
    y_step: isize,
    count: usize,
) {
    let plain = x.code == y.code;
    if plain {
        let size = x.size();
        if x_step == 1 && y_step == 1 {
            unsafe {
                ::core::ptr::copy(
                    x.base.offset(x_at * size as isize),
                    y.base.offset(y_at * size as isize),
                    count * size,
                )
            };
        } else {
            for at in 0..count as isize {
                unsafe {
                    copy(
                        x.base.offset((x_at + at * x_step) * size as isize),
                        y.base.offset((y_at + at * y_step) * size as isize),
                        size,
                    )
                };
            }
        }
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if x.direct() && y.direct() && crate::kernels::x86::detected() {
        unsafe { move_lanes(x, y, x_at, y_at, x_step, y_step, count) };
        return;
    }
    if x.integral() && y.integral() {
        for at in 0..count as isize {
            unsafe {
                set_integer(
                    y,
                    y_at + at * y_step,
                    get_integer(x.code, x.base, x_at + at * x_step),
                )
            };
        }
    } else {
        for at in 0..count as isize {
            unsafe {
                set(
                    y,
                    y_at + at * y_step,
                    get(x.code, x.base, x_at + at * x_step),
                )
            };
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn move_lanes(
    x: &View,
    y: &View,
    x_at: isize,
    y_at: isize,
    x_step: isize,
    y_step: isize,
    count: usize,
) {
    use crate::kernels::x86::{gather, scatter};
    let mut at = 0;
    while at < count {
        let held = 16.min(count - at);
        let value =
            gather(x.code, x.base, x_at + at as isize * x_step, x_step, held);
        scatter(
            y.code,
            y.base,
            y_at + at as isize * y_step,
            y_step,
            held,
            value,
        );
        at += held;
    }
}

/// `Convert` between byte-aligned encodings with no block scale.
pub(crate) unsafe fn convert(
    o: &Operands,
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
) -> Option<u64> {
    let (x, y) = (o.get(0)?, o.get(1)?);
    if !x.bare()
        && y.direct()
        && x.rank == y.rank
        && x.extents[..x.rank] == y.extents[..y.rank]
        && apart(&x, &y)
    {
        return unsafe { dequantize(&x, &y, words, bases) };
    }
    if !x.bytewise() || !y.bytewise() || !fits(&x, &y) || !apart(&x, &y) {
        return None;
    }
    if y.rank == 0 {
        unsafe { move_run(&x, &y, 0, 0, 0, 0, 1) };
        return Some(status::DONE);
    }
    let rank = y.rank;
    let width = y.extents[rank - 1];
    let x_step = broadcast_stride(&x, rank - 1, rank);
    let y_step = y.strides[rank - 1];
    walk(&y.extents, rank, &|index| unsafe {
        move_run(
            &x,
            &y,
            broadcast_offset(index, &x),
            y.offset(index),
            x_step,
            y_step,
            width,
        );
    });
    Some(status::DONE)
}

/// A dequantising `Convert`: the source decoded with its zero points and
/// block scales into binary32 in chunks on the worker threads, as the
/// reference reads each element, then narrowed into Y.
unsafe fn dequantize(
    x: &View,
    y: &View,
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
) -> Option<u64> {
    let count = x.count();
    if count == 0 {
        return Some(status::DONE);
    }
    let decoded = crate::kernels::gemm::decoded(words, bases, 0, count)?;
    let rank = y.rank;
    if rank == 0 {
        unsafe { put32(y.code, y.base, 0, decoded[0]) };
        return Some(status::DONE);
    }
    let width = y.extents[rank - 1];
    let y_step = y.strides[rank - 1];
    let held = &decoded;
    walk(&y.extents, rank, &|index| {
        let flat = y.extents[..rank]
            .iter()
            .zip(index)
            .fold(0_usize, |flat, (extent, position)| flat * extent + position);
        let row = y.offset(index);
        for column in 0..width {
            unsafe {
                put32(
                    y.code,
                    y.base,
                    row + column as isize * y_step,
                    held[flat + column],
                )
            };
        }
    });
    Some(status::DONE)
}

/// `Fill` of a constant or an arithmetic sequence.
pub(crate) unsafe fn fill(o: &Operands) -> Option<u64> {
    let y = o.get(0)?;
    if !y.bytewise() {
        return None;
    }
    let shape = o.word(0);
    let (start, step) = (o.real(1), o.real(2));
    if y.count() == 0 {
        return Some(status::DONE);
    }
    let integral = y.integral();
    let write = |at: isize, value: f64| unsafe {
        if integral {
            set_integer(&y, at, value as i64)
        } else {
            set(&y, at, value)
        }
    };
    if y.rank == 0 {
        match shape {
            form::CONSTANT | form::SEQUENCE => write(0, start),
            _ => return None,
        }
        return Some(status::DONE);
    }
    let rank = y.rank;
    let size = y.size() as isize;
    // A dense row-major operand is one run, split into chunks on the worker
    // threads; any other layout is walked row by row.
    let dense = {
        let mut step = 1_isize;
        let mut held = true;
        for axis in (0..rank).rev() {
            held &= y.extents[axis] == 1 || y.strides[axis] == step;
            step *= y.extents[axis] as isize;
        }
        held
    };
    let (width, y_step, extents) = if dense {
        (y.count(), 1, {
            let mut one = [1; RANK];
            one[0] = y.count();
            one
        })
    } else {
        (y.extents[rank - 1], y.strides[rank - 1], y.extents)
    };
    let rank = if dense { 1 } else { rank };
    let chunk = 1 << 14;
    let view = &y;
    match shape {
        form::CONSTANT => {
            write(0, start);
            let tasks = if dense { width.div_ceil(chunk) } else { 0 };
            if dense {
                crate::kernels::pool::run(tasks, width >= 1 << 16, &|task| {
                    for column in
                        (task * chunk).max(1)..((task + 1) * chunk).min(width)
                    {
                        unsafe {
                            copy(
                                view.base,
                                view.base.offset(column as isize * size),
                                size as usize,
                            )
                        };
                    }
                });
            } else {
                walk(&extents, rank, &|index| {
                    let row = view.offset(index);
                    for column in 0..width as isize {
                        unsafe {
                            copy(
                                view.base,
                                view.base
                                    .offset((row + column * y_step) * size),
                                size as usize,
                            )
                        };
                    }
                });
            }
        }
        form::SEQUENCE if dense => {
            let tasks = width.div_ceil(chunk);
            crate::kernels::pool::run(tasks, width >= 1 << 16, &|task| {
                let (first, last) =
                    (task * chunk, ((task + 1) * chunk).min(width));
                match view.code {
                    ::wasm_direct_core::math::kernel::code::I64 => {
                        let into = view.base.cast::<i64>();
                        for position in first..last {
                            unsafe {
                                into.add(position).write_unaligned(
                                    (start + (position as u64) as f64 * step)
                                        as i64,
                                )
                            };
                        }
                    }
                    ::wasm_direct_core::math::kernel::code::F32 => {
                        let into = view.base.cast::<f32>();
                        for position in first..last {
                            unsafe {
                                into.add(position).write_unaligned(
                                    (start + (position as u64) as f64 * step)
                                        as f32,
                                )
                            };
                        }
                    }
                    _ => {
                        for position in first..last {
                            write(
                                position as isize,
                                start + (position as u64) as f64 * step,
                            );
                        }
                    }
                }
            });
        }
        form::SEQUENCE => {
            walk(&extents, rank, &|index| {
                let mut position = 0_usize;
                for axis in 0..rank - 1 {
                    position = position * extents[axis] + index[axis];
                }
                let row = view.offset(index);
                for column in 0..width {
                    write(
                        row + column as isize * y_step,
                        start
                            + ((position * width + column) as u64) as f64
                                * step,
                    );
                }
            });
        }
        _ => return None,
    }
    Some(status::DONE)
}

/// The table offset of the row a `Gather` or `Scatter` row reaches: the
/// take form reads the index operand at the middle axes of `position`.
enum Reached {
    At(isize),
    Zero,
    Fault,
}

/// Looks one index up for the take form along `axis`, `position` naming
/// every axis of the indexed operand but the innermost.
unsafe fn reach(
    table: &View,
    index: &View,
    position: &[usize],
    axis: usize,
    policy: u64,
) -> Reached {
    let q = index.rank;
    let mut at = 0_isize;
    for (local, held) in position[axis..axis + q].iter().enumerate() {
        at += *held as isize * index.strides[local];
    }
    let held = unsafe { get_integer(index.code, index.base, at) };
    let extent = table.extents[axis] as i64;
    let held = if held < 0 { held + extent } else { held };
    let row = if (0..extent).contains(&held) {
        held
    } else {
        match policy {
            outside::ZERO => return Reached::Zero,
            outside::CLAMP => held.clamp(0, extent - 1),
            _ => return Reached::Fault,
        }
    };
    let mut offset = row as isize * table.strides[axis];
    for table_axis in 0..table.rank {
        if table_axis == axis {
            continue;
        }
        let from = if table_axis < axis {
            table_axis
        } else {
            table_axis + q - 1
        };
        if table_axis + 1 == table.rank {
            continue;
        }
        offset += position[from] as isize * table.strides[table_axis];
    }
    Reached::At(offset)
}

/// Whether a take form moves whole rows: the innermost axis of the table
/// differs from the indexed one, so it is the innermost axis of the indexed
/// operand.
fn rowwise(
    table: &View,
    index: &View,
    axis: usize,
    form: u64,
    rank: usize,
) -> bool {
    form == indexing::TAKE
        && axis + 1 < table.rank
        && rank == table.rank + index.rank - 1
        && index.rank >= 1
}

/// `Gather` in its take form, rows moved whole, in the reference's order.
pub(crate) unsafe fn gather(o: &Operands) -> Option<u64> {
    let (table, index, y) = (o.get(0)?, o.get(1)?, o.get(2)?);
    let axis = usize::try_from(o.word(0)).ok()?;
    let policy = o.word(1);
    if !table.bytewise()
        || !index.bytewise()
        || !y.bytewise()
        || !rowwise(&table, &index, axis, o.word(2), y.rank)
    {
        return None;
    }
    if !apart(&table, &y)
        || !apart(&index, &y)
        || table.extents[table.rank - 1] != y.extents[y.rank - 1]
    {
        return None;
    }
    let width = y.extents[y.rank - 1];
    let (t_step, y_step) =
        (table.strides[table.rank - 1], y.strides[y.rank - 1]);
    let mut position = [0_usize; RANK];
    let outer = y.rank - 1;
    if y.count() == 0 {
        return Some(status::DONE);
    }
    loop {
        let y_row = y.offset(&position[..y.rank]);
        match unsafe {
            reach(&table, &index, &position[..y.rank], axis, policy)
        } {
            Reached::At(row) => unsafe {
                move_run(&table, &y, row, y_row, t_step, y_step, width)
            },
            Reached::Zero => {
                for column in 0..width as isize {
                    unsafe { set(&y, y_row + column * y_step, 0.0) };
                }
            }
            Reached::Fault => return Some(status::INDEX),
        }
        if !crate::kernels::view::advance(
            &mut position[..outer],
            &y.extents[..outer],
        ) {
            break;
        }
    }
    Some(status::DONE)
}

/// `Scatter` assigning in its take form, rows moved whole, in the
/// reference's order.
pub(crate) unsafe fn scatter(o: &Operands) -> Option<u64> {
    let (table, index, source) = (o.get(0)?, o.get(1)?, o.get(2)?);
    let axis = usize::try_from(o.word(0)).ok()?;
    if o.word(1) != combine::ASSIGN
        || !table.bytewise()
        || !index.bytewise()
        || !source.bytewise()
    {
        return None;
    }
    if !rowwise(&table, &index, axis, o.word(2), source.rank)
        || table.overlaps(&source)
        || table.overlaps(&index)
    {
        return None;
    }
    if table.extents[table.rank - 1] != source.extents[source.rank - 1]
        || (table.code != source.code
            && table.code == ::wasm_direct_core::math::kernel::code::F64)
    {
        return None;
    }
    let width = source.extents[source.rank - 1];
    let (t_step, s_step) = (
        table.strides[table.rank - 1],
        source.strides[source.rank - 1],
    );
    let mut position = [0_usize; RANK];
    let outer = source.rank - 1;
    if source.count() == 0 {
        return Some(status::DONE);
    }
    loop {
        let s_row = source.offset(&position[..source.rank]);
        match unsafe {
            reach(
                &table,
                &index,
                &position[..source.rank],
                axis,
                outside::FAULT,
            )
        } {
            Reached::At(row) => {
                if table.code == source.code {
                    unsafe {
                        move_run(
                            &source, &table, s_row, row, s_step, t_step, width,
                        )
                    };
                } else {
                    for column in 0..width as isize {
                        // `round(load(source), wide)` with a binary32 table.
                        let value = unsafe {
                            get(
                                source.code,
                                source.base,
                                s_row + column * s_step,
                            )
                        };
                        unsafe {
                            set(
                                &table,
                                row + column * t_step,
                                f64::from(value as f32),
                            )
                        };
                    }
                }
            }
            Reached::Zero | Reached::Fault => return Some(status::INDEX),
        }
        if !crate::kernels::view::advance(
            &mut position[..outer],
            &source.extents[..outer],
        ) {
            break;
        }
    }
    Some(status::DONE)
}
