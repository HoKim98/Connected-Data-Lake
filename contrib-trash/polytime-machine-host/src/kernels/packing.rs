//! The packing family: `Quantize` narrows elements under block scales and
//! zero points, `Compact` packs the elements a mask selects.
//!
//! `Quantize` spreads its blocks over the worker threads: each block's
//! statistics, its scale and zero point (`math::kernel::block_scale`) and
//! its quantised values (`math::kernel::quantized`) are the reference's own
//! rules over the same binary32 values, so every output bit equals the
//! reference body. `Compact` counts the selected elements of each chunk of
//! the mask on the worker threads, and each chunk then writes its run at the
//! offset the counts before it name: the row-major order of the reference,
//! eight mask bytes per step.

use ::wasm_direct_core::math::kernel::{
    RANK, block_scale, bounds, code, double_to_e8m0, e8m0_to_double, quantized,
    role, selecting, single_to_e2m1, status,
};
use std::{prelude::rust_2024::*, vec};

use crate::kernels::element::{copy, get, get32, set, set_integer};
use crate::kernels::pool;
use crate::kernels::rows::apart;
use crate::kernels::view::{Operands, View};

/// One block of `Quantize`: the box `[low, high)` of X it covers and the
/// offset of its scale (and zero point).
struct Block {
    low: [usize; RANK],
    high: [usize; RANK],
    at: [usize; RANK],
}

impl Block {
    /// How many innermost rows the box holds.
    fn rows(&self, rank: usize) -> usize {
        (0..rank - 1)
            .map(|axis| self.high[axis].saturating_sub(self.low[axis]))
            .product()
    }

    /// The index of the box's row `row`, its innermost coordinate the box's
    /// first.
    fn row(&self, rank: usize, mut row: usize) -> [usize; RANK] {
        let mut index = self.low;
        for axis in (0..rank - 1).rev() {
            let extent = self.high[axis] - self.low[axis];
            index[axis] = self.low[axis] + row % extent;
            row /= extent;
        }
        index
    }

    fn empty(&self, rank: usize) -> bool {
        (0..rank).any(|axis| self.low[axis] >= self.high[axis])
    }
}

/// Everything one `Quantize` call's tasks share.
struct Plan {
    x: View,
    q: View,
    s: View,
    z: Option<View>,
    rank: usize,
    size: [usize; RANK],
    form: u64,
    bounds: [f64; 3],
    integral: bool,
}

impl Plan {
    fn block(&self, flat: usize) -> Block {
        let mut at = [0_usize; RANK];
        let mut rest = flat;
        for axis in (0..self.s.rank).rev() {
            at[axis] = rest % self.s.extents[axis];
            rest /= self.s.extents[axis];
        }
        let mut low = [0_usize; RANK];
        let mut high = [1_usize; RANK];
        for axis in 0..self.rank {
            low[axis] = if axis < self.s.rank {
                at[axis] * self.size[axis]
            } else {
                0
            };
            high[axis] =
                (low[axis] + self.size[axis]).min(self.x.extents[axis]);
        }
        Block { low, high, at }
    }

    /// The statistics `[max|x|, min(0, x), max(0, x)]` of rows `rows` of a
    /// block, NaN skipped.
    unsafe fn statistics(
        &self,
        block: &Block,
        rows: ::core::ops::Range<usize>,
    ) -> [f64; 3] {
        let (mut largest, mut minimum, mut maximum) =
            (0.0_f64, 0.0_f64, 0.0_f64);
        let last = self.rank - 1;
        let width = block.high[last] - block.low[last];
        let step = self.x.strides[last];
        for row in rows {
            let start = self.x.offset(&block.row(self.rank, row)[..self.rank]);
            for column in 0..width as isize {
                let value = f64::from(unsafe {
                    get32(self.x.code, self.x.base, start + column * step)
                });
                if !value.is_nan() {
                    largest = largest.max(value.abs());
                    minimum = minimum.min(value);
                    maximum = maximum.max(value);
                }
            }
        }
        [largest, minimum, maximum]
    }

    /// Writes one computed block's scale and zero point, and answers the
    /// stored scale read back and the zero point.
    unsafe fn store(&self, block: &Block, statistics: [f64; 3]) -> (f64, f64) {
        let [qmin, qmax, floor] = self.bounds;
        let (scale, zero) =
            block_scale(self.form, statistics, [qmin, qmax, floor], false);
        let s_at = self.s.offset(&block.at[..self.s.rank]);
        unsafe {
            if self.s.code == code::E8M0 {
                self.s.base.offset(s_at).write(double_to_e8m0(scale));
            } else {
                set(&self.s, s_at, scale);
            }
            if let Some(z) = &self.z {
                let z_at = z.offset(&block.at[..z.rank]);
                if z.integral() {
                    set_integer(z, z_at, zero as i64)
                } else {
                    set(z, z_at, zero)
                }
            }
        }
        (unsafe { self.stored(block) }, zero)
    }

    /// The block's stored scale, as a binary32 row reads it.
    unsafe fn stored(&self, block: &Block) -> f64 {
        let s_at = self.s.offset(&block.at[..self.s.rank]);
        if self.s.code == code::E8M0 {
            f64::from(
                e8m0_to_double(unsafe { *self.s.base.offset(s_at) }) as f32
            )
        } else {
            f64::from(unsafe { get32(self.s.code, self.s.base, s_at) })
        }
    }

    /// The block's zero point as stated.
    unsafe fn zero(&self, block: &Block) -> f64 {
        match &self.z {
            Some(z) => unsafe {
                get(z.code, z.base, z.offset(&block.at[..z.rank]))
            },
            None => 0.0,
        }
    }

    /// Quantises rows `rows` of a block under its stored scale and zero point.
    unsafe fn quantize(
        &self,
        block: &Block,
        rows: ::core::ops::Range<usize>,
        scale: f64,
        zero: f64,
    ) {
        let [qmin, qmax, _] = self.bounds;
        let last = self.rank - 1;
        let width = block.high[last] - block.low[last];
        let (x_step, q_step) = (self.x.strides[last], self.q.strides[last]);
        let divisor = scale as f32;
        for row in rows {
            let index = block.row(self.rank, row);
            let start = self.x.offset(&index[..self.rank]);
            let out = self.q.offset(&index[..self.rank]);
            for column in 0..width as isize {
                let value = unsafe {
                    get32(self.x.code, self.x.base, start + column * x_step)
                };
                let ratio = if divisor == 0.0 || divisor.is_nan() {
                    0.0
                } else {
                    f64::from(value / divisor)
                };
                let held = quantized(
                    ratio,
                    zero,
                    [qmin, qmax],
                    self.integral,
                    self.q.toward_zero,
                    false,
                );
                let at = out + column * q_step;
                unsafe {
                    if self.q.code == code::E2M1 {
                        let byte = self.q.base.offset(at.div_euclid(2));
                        let nibble = single_to_e2m1(held as f32);
                        *byte = if at.rem_euclid(2) == 0 {
                            (*byte & 0xf0) | nibble
                        } else {
                            (*byte & 0x0f) | (nibble << 4)
                        };
                    } else if self.integral {
                        set_integer(&self.q, at, held as i64);
                    } else {
                        set(&self.q, at, held);
                    }
                }
            }
        }
    }
}

// SAFETY: the plan names memory the row lends for its whole call, and its
// tasks write disjoint blocks or disjoint rows.
unsafe impl Sync for Plan {}

/// Whether a view walks its elements in dense row-major order.
fn dense(view: &View) -> bool {
    let mut step = 1_isize;
    for axis in (0..view.rank).rev() {
        if view.extents[axis] != 1 && view.strides[axis] != step {
            return false;
        }
        step *= view.extents[axis] as isize;
    }
    true
}

/// `Quantize` from a direct encoding into a byte-aligned or E2M1 encoding
/// under direct or E8M0 block scales.
pub(crate) unsafe fn quantize(o: &Operands) -> Option<u64> {
    let (x, q, s) = (o.get(0)?, o.get(1)?, o.get(2)?);
    let z = o.get(3);
    let scales = s.direct() || (s.code == code::E8M0 && s.bare());
    let nibbles = q.code == code::E2M1 && q.bare();
    if !x.direct()
        || !scales
        || !(q.bytewise() || nibbles)
        || z.is_some_and(|z| !z.bytewise())
        || x.rank == 0
    {
        return None;
    }
    if q.rank != x.rank
        || q.extents[..q.rank] != x.extents[..x.rank]
        || s.rank > x.rank
        || z.is_some_and(|z| {
            z.rank != s.rank || z.extents[..z.rank] != s.extents[..s.rank]
        })
    {
        return None;
    }
    let rank = x.rank;
    let mut size = [1_usize; RANK];
    for (axis, slot) in size.iter_mut().enumerate().take(rank) {
        *slot = if axis < s.rank {
            x.extents[axis].div_ceil(s.extents[axis].max(1)).max(1)
        } else {
            x.extents[axis]
        };
    }
    // Two E2M1 codes share a byte: every run a task writes starts and ends
    // on a byte.
    if nibbles
        && !(dense(&q)
            && x.extents[rank - 1] % 2 == 0
            && size[rank - 1] % 2 == 0)
    {
        return None;
    }
    let disjoint = !q.overlaps(&x)
        && !s.overlaps(&q)
        && !s.overlaps(&x)
        && z.is_none_or(|z| {
            !z.overlaps(&q) && !z.overlaps(&x) && !z.overlaps(&s)
        });
    if !disjoint {
        return None;
    }
    let form = o.word(0);
    if form > 2 {
        return None;
    }
    let (top, bottom) = bounds(q.code);
    let qmax = if o.word(1) == 0 { top } else { o.real(1) };
    let qmin = if o.word(3) == 0 { bottom } else { o.real(3) };
    let computes = s.role & role::WRITE != 0;
    let plan = Plan {
        x,
        q,
        s,
        z,
        rank,
        size,
        form,
        bounds: [qmin, qmax, o.real(2)],
        integral: q.integral(),
    };
    let blocks = s.count();
    let each: usize = size[..rank].iter().product();
    if blocks >= pool::threads() * 2 {
        // Many blocks: one block per step, blocks on the worker threads.
        let (tasks, per) = pool::split(blocks, (1 << 13) / each.max(1), 1);
        let plan = &plan;
        pool::run(
            tasks,
            blocks.saturating_mul(each) >= 1 << 15,
            &move |task| {
                for flat in task * per..((task + 1) * per).min(blocks) {
                    let block = plan.block(flat);
                    let rows = if block.empty(rank) {
                        0
                    } else {
                        block.rows(rank)
                    };
                    let (scale, zero) = unsafe {
                        if computes {
                            let statistics = if rows == 0 {
                                [0.0; 3]
                            } else {
                                plan.statistics(&block, 0..rows)
                            };
                            plan.store(&block, statistics)
                        } else {
                            (plan.stored(&block), plan.zero(&block))
                        }
                    };
                    if rows > 0 {
                        unsafe { plan.quantize(&block, 0..rows, scale, zero) };
                    }
                }
            },
        );
        return Some(status::DONE);
    }
    // Few blocks: each block's rows on the worker threads, its statistics
    // folded by maximum and minimum, which every order answers alike.
    for flat in 0..blocks {
        let block = plan.block(flat);
        let rows = if block.empty(rank) {
            0
        } else {
            block.rows(rank)
        };
        let width = if rows == 0 {
            0
        } else {
            block.high[rank - 1] - block.low[rank - 1]
        };
        let (tasks, per) = pool::split(rows, (1 << 12) / width.max(1), 1);
        let spread = rows.saturating_mul(width) >= 1 << 15;
        let (scale, zero) = if computes {
            let mut partial = vec![[0.0_f64; 3]; tasks];
            let into = partial.as_mut_ptr() as usize;
            let (plan, block) = (&plan, &block);
            pool::run(tasks, spread, &move |task| {
                let found = unsafe {
                    plan.statistics(
                        block,
                        task * per..((task + 1) * per).min(rows),
                    )
                };
                unsafe { (into as *mut [f64; 3]).add(task).write(found) };
            });
            let statistics =
                partial.iter().fold([0.0_f64; 3], |held, found| {
                    [
                        held[0].max(found[0]),
                        held[1].min(found[1]),
                        held[2].max(found[2]),
                    ]
                });
            unsafe { plan.store(block, statistics) }
        } else {
            unsafe { (plan.stored(&block), plan.zero(&block)) }
        };
        let (plan, block) = (&plan, &block);
        pool::run(tasks, spread, &move |task| unsafe {
            plan.quantize(
                block,
                task * per..((task + 1) * per).min(rows),
                scale,
                zero,
            );
        });
    }
    Some(status::DONE)
}

/// Counts the selected bytes of one run of a one-byte mask, eight at a step.
#[inline(always)]
unsafe fn selected(mask: *const u8, count: usize) -> usize {
    let mut found = 0_usize;
    let mut at = 0_usize;
    while at + 8 <= count {
        let word = u64::from_le(unsafe {
            mask.add(at).cast::<u64>().read_unaligned()
        });
        if word != 0 {
            // A byte is selected where any of its bits is set.
            let mut held = word | (word >> 4);
            held |= held >> 2;
            held |= held >> 1;
            found += (held & 0x0101_0101_0101_0101).count_ones() as usize;
        }
        at += 8;
    }
    while at < count {
        found += usize::from(unsafe { *mask.add(at) } != 0);
        at += 1;
    }
    found
}

/// `Compact` over a dense one-byte mask: values of the same byte-aligned
/// encoding moved whole, or positions and coordinates written as integers.
pub(crate) unsafe fn compact(o: &Operands) -> Option<u64> {
    let (m, y) = (o.get(1)?, o.get(2)?);
    let x = o.get(0);
    let n = o.get(3);
    let form = o.word(0);
    if !matches!(m.code, code::BOOL8 | code::U8 | code::I8)
        || !m.bytewise()
        || !dense(&m)
        || !y.bytewise()
        || !dense(&y)
    {
        return None;
    }
    match form {
        selecting::VALUES => {
            let x = x?;
            if x.rank != m.rank
                || x.extents[..x.rank] != m.extents[..m.rank]
                || !dense(&x)
                || x.code != y.code
                || !x.bytewise()
                || y.rank != 1
                || !apart(&x, &y)
            {
                return None;
            }
        }
        selecting::POSITIONS if y.rank == 1 && y.integral() => {}
        selecting::COORDINATES
            if y.rank == 2 && y.extents[1] == m.rank && y.integral() => {}
        _ => return None,
    }
    if !apart(&m, &y)
        || n.is_some_and(|n| !n.bytewise() || !n.integral() || !apart(&n, &y))
    {
        return None;
    }
    let total = m.count();
    let capacity = y.extents[0];
    let chunk = 1 << 16;
    let chunks = total.div_ceil(chunk);
    let mut counts = vec![0_usize; chunks];
    let (m, x, y) = (&m, x.as_ref(), &y);
    {
        let held = counts.as_mut_ptr() as usize;
        pool::run(chunks, total >= 1 << 17, &move |task| {
            let first = task * chunk;
            let count = chunk.min(total - first);
            let found = unsafe { selected(m.base.add(first), count) };
            unsafe { (held as *mut usize).add(task).write(found) };
        });
    }
    let mut starts = vec![0_usize; chunks];
    let mut running = 0_usize;
    for (start, count) in starts.iter_mut().zip(&counts) {
        *start = running;
        running += count;
    }
    let size = y.size();
    let starts = &starts;
    pool::run(chunks, total >= 1 << 17, &move |task| {
        let first = task * chunk;
        let count = chunk.min(total - first);
        let mut slot = starts[task];
        let mut at = 0_usize;
        while at < count && slot < capacity {
            let step = 8.min(count - at);
            let word = if step == 8 {
                u64::from_le(unsafe {
                    m.base.add(first + at).cast::<u64>().read_unaligned()
                })
            } else {
                1
            };
            if word != 0 {
                for byte in 0..step {
                    let position = first + at + byte;
                    if slot >= capacity || unsafe { *m.base.add(position) } == 0
                    {
                        continue;
                    }
                    unsafe {
                        match form {
                            selecting::VALUES => {
                                if let Some(x) = x {
                                    copy(
                                        x.base.add(position * size),
                                        y.base.add(slot * size),
                                        size,
                                    );
                                }
                            }
                            selecting::POSITIONS => {
                                set_integer(y, slot as isize, position as i64)
                            }
                            _ => {
                                let mut flat = position;
                                for axis in (0..m.rank).rev() {
                                    set_integer(
                                        y,
                                        (slot * m.rank + axis) as isize,
                                        (flat % m.extents[axis]) as i64,
                                    );
                                    flat /= m.extents[axis];
                                }
                            }
                        }
                    }
                    slot += 1;
                }
            }
            at += step;
        }
    });
    if let Some(n) = n {
        unsafe { set_integer(&n, 0, running as i64) };
    }
    Some(status::DONE)
}
