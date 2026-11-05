//! `Attend`: scaled dot-product attention over a key and value cache.
//!
//! One task holds one image, one query and one key-value head, and answers
//! every query head that shares the key-value head (up to eight per pass)
//! with two matrix products in the reference's order: the scores are the
//! products of the query rows with the cache keys of the slots the query
//! sees, the weights are `exp32(score - maximum)` per head, the total is
//! their binary32 sum in slot order, and each output lane is the weighted
//! sum of the cache values in slot order divided by the total. The slots a
//! query sees are one range, the causal limit and the window cutting it, so
//! a slot outside it stays out of every sum.

use ::wasm_direct_core::math::kernel::status;
use std::{prelude::rust_2024::*, vec};

use crate::kernels::element::{get_integer, get32, put32, size};
use crate::kernels::gemm::decode_run;
use crate::kernels::pool;
use crate::kernels::product::{Side, product};
use crate::kernels::rows::exp32;
use crate::kernels::view::{Operands, View};

/// `Attend` with no mask and no soft-cap.
pub(crate) unsafe fn attend(o: &Operands) -> Option<u64> {
    let (q, k, v, y) = (o.get(0)?, o.get(1)?, o.get(2)?, o.get(3)?);
    let (sinks, positions, lengths) = (o.get(5), o.get(6), o.get(7));
    if o.get(4).is_some()
        || o.scaled()
        || !q.direct()
        || !k.direct()
        || !v.direct()
        || !y.direct()
        || o.real(1) != 0.0
    {
        return None;
    }
    if sinks.is_some_and(|sinks| !sinks.direct() || sinks.rank != 1)
        || positions.is_some_and(|positions| {
            !positions.bytewise() || positions.rank != 2
        })
        || lengths
            .is_some_and(|lengths| !lengths.bytewise() || lengths.rank != 1)
    {
        return None;
    }
    if q.rank != 4 || k.rank != 4 || v.rank != 4 || y.rank != 4 {
        return None;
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
        || k.extents[0] != batch
        || v.extents[0] != batch
    {
        return None;
    }
    if [q, k, v].iter().any(|view| view.overlaps(&y)) {
        return None;
    }
    let scale = if o.word(0) == 0 { 1.0 } else { o.real(0) };
    let task = Task {
        q,
        k,
        v,
        y,
        sinks,
        positions,
        lengths,
        scale: (scale != 1.0).then_some(scale as f32),
        window: usize::try_from(o.word(2)).unwrap_or(0),
        causal: o.word(3) == 1,
        queries,
        keys,
        group: heads / kv_heads,
        depth,
        value_depth,
    };
    let tasks = batch * queries * kv_heads;
    let spread = tasks
        .saturating_mul(task.group)
        .saturating_mul(keys)
        .saturating_mul(depth + value_depth)
        >= 1 << 16;
    pool::run(tasks, spread, &|index| {
        let kv = index % kv_heads;
        let query = (index / kv_heads) % queries;
        let image = index / (kv_heads * queries);
        unsafe { task.answer(image, query, kv) };
    });
    Some(status::DONE)
}

/// Everything every task of one call reads.
struct Task {
    q: View,
    k: View,
    v: View,
    y: View,
    sinks: Option<View>,
    positions: Option<View>,
    lengths: Option<View>,
    scale: Option<f32>,
    window: usize,
    causal: bool,
    queries: usize,
    keys: usize,
    group: usize,
    depth: usize,
    value_depth: usize,
}

// SAFETY: the views name memory the row lends for its whole call.
unsafe impl Sync for Task {}

impl Task {
    unsafe fn answer(&self, image: usize, query: usize, kv: usize) {
        let valid = self.lengths.map_or(self.keys, |lengths| {
            usize::try_from(unsafe {
                get_integer(
                    lengths.code,
                    lengths.base,
                    lengths.offset(&[image]),
                )
            })
            .unwrap_or(0)
            .min(self.keys)
        });
        let at = self.positions.map_or(
            (valid + query).saturating_sub(self.queries),
            |positions| {
                usize::try_from(unsafe {
                    get_integer(
                        positions.code,
                        positions.base,
                        positions.offset(&[image, query]),
                    )
                })
                .unwrap_or(0)
            },
        );
        let first = if self.window != 0 {
            (at + 1).saturating_sub(self.window)
        } else {
            0
        };
        let last = if self.causal {
            valid.min(at.saturating_add(1))
        } else {
            valid
        };
        let seen = last.saturating_sub(first);
        let stride = seen.div_ceil(16).max(1) * 16;
        let out_stride = self.value_depth.div_ceil(16).max(1) * 16;
        let keys = Side {
            base: self.k.base.wrapping_offset(
                self.k.offset(&[image, first, kv, 0])
                    * size(self.k.code) as isize,
            ),
            code: self.k.code,
            depth_stride: self.k.strides[3],
            column_stride: self.k.strides[1],
        };
        let values = Side {
            base: self.v.base.wrapping_offset(
                self.v.offset(&[image, first, kv, 0])
                    * size(self.v.code) as isize,
            ),
            code: self.v.code,
            depth_stride: self.v.strides[1],
            column_stride: self.v.strides[3],
        };
        let mut head = kv * self.group;
        let end = head + self.group;
        while head < end {
            let count = 8.min(end - head);
            let mut rows = vec![0.0_f32; count * self.depth.max(1)];
            for local in 0..count {
                let at = self.q.offset(&[image, query, head + local, 0]);
                unsafe {
                    decode_run(
                        self.q.code,
                        self.q.base,
                        at,
                        self.q.strides[3],
                        self.depth,
                        rows.as_mut_ptr().add(local * self.depth),
                    )
                };
            }
            let mut scores = vec![0.0_f32; count * stride];
            let mut out = vec![0.0_f32; count * out_stride];
            let mut totals = [0.0_f32; 8];
            if seen > 0 {
                let starts: Vec<*const f32> = (0..count)
                    .map(|local| unsafe {
                        rows.as_ptr().add(local * self.depth)
                    })
                    .collect();
                unsafe {
                    product(
                        &starts,
                        &keys,
                        self.depth,
                        0,
                        seen,
                        scores.as_mut_ptr(),
                        stride,
                    )
                };
            }
            for local in 0..count {
                let row = &mut scores[local * stride..local * stride + seen];
                if let Some(scale) = self.scale {
                    for score in row.iter_mut() {
                        *score *= scale;
                    }
                }
                let sunk = self.sinks.map(|sinks| unsafe {
                    get32(sinks.code, sinks.base, sinks.offset(&[head + local]))
                });
                let mut maximum = sunk.unwrap_or(f32::NEG_INFINITY);
                for score in row.iter() {
                    if *score > maximum || score.is_nan() {
                        maximum = *score;
                    }
                }
                unsafe { crate::kernels::rows::exp_shifted(row, maximum) };
                let mut total = 0.0_f32;
                for weight in row.iter() {
                    total += *weight;
                }
                if let Some(sunk) = sunk {
                    total += exp32(sunk - maximum);
                }
                totals[local] = total;
            }
            if seen > 0 {
                let weights: Vec<*const f32> = (0..count)
                    .map(|local| unsafe { scores.as_ptr().add(local * stride) })
                    .collect();
                unsafe {
                    product(
                        &weights,
                        &values,
                        seen,
                        0,
                        self.value_depth,
                        out.as_mut_ptr(),
                        out_stride,
                    )
                };
            }
            for (local, total) in totals.iter().enumerate().take(count) {
                let base = self.y.offset(&[image, query, head + local, 0]);
                for lane in 0..self.value_depth {
                    let sum = out[local * out_stride + lane];
                    let answer = if *total == 0.0 { 0.0 } else { sum / *total };
                    unsafe {
                        put32(
                            self.y.code,
                            self.y.base,
                            base + lane as isize * self.y.strides[3],
                            answer,
                        )
                    };
                }
            }
            head += count;
        }
    }
}
