//! The TPC-H Q6 scan's semantics, its interpreter probes and its argument
//! layout.
#![allow(
    clippy::as_conversions,
    reason = "each cast draws a probe value at the width of the column, \
              bound or length word the scan reads"
)]

use alloc::{format, string::String, vec::Vec};

use super::reference::CpuReference;
use crate::consts::offload::native::q6::PROBES;
pub(super) use crate::consts::offload::native::q6::{
    BOUNDS_BYTES, TOTAL_BYTES, WORDS,
};

/// The constants one scan reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Bounds {
    pub(super) start_day: i32,
    pub(super) end_day: i32,
    pub(super) discount_low: i64,
    pub(super) discount_high: i64,
    pub(super) quantity_limit: i64,
}

impl Bounds {
    pub(super) fn decode(bytes: &[u8; BOUNDS_BYTES]) -> Self {
        let i32_at = |at: usize| {
            i32::from_le_bytes([
                bytes[at],
                bytes[at + 1],
                bytes[at + 2],
                bytes[at + 3],
            ])
        };
        let i64_at = |at: usize| {
            i64::from_le_bytes(core::array::from_fn(|index| bytes[at + index]))
        };
        Self {
            start_day: i32_at(0),
            end_day: i32_at(4),
            discount_low: i64_at(8),
            discount_high: i64_at(16),
            quantity_limit: i64_at(24),
        }
    }

    fn encode(self) -> [u8; BOUNDS_BYTES] {
        let mut bytes = [0u8; BOUNDS_BYTES];
        bytes[0..4].copy_from_slice(&self.start_day.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.end_day.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.discount_low.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.discount_high.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.quantity_limit.to_le_bytes());
        bytes
    }
}

/// How a probe draws its bounds and values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Draw {
    /// Bounds of ordinary width and values around their edges.
    Near,
    /// Bounds over the whole value range that let every row through, and
    /// values at either end of it: products near `±2^126`.
    Wide,
    /// As [`Draw::Wide`] with every value at the top end: three rows
    /// carry the sum past the `i128` range.
    Edge,
}

/// Run the probe calls on `record` and on `kernel`; the record is the
/// scan when every total byte matches and its inputs stay. Answers the
/// probe count.
pub(super) fn admit(
    reference: &mut CpuReference,
    record: u32,
    kernel: impl Fn(&[u8], &[u8], &[u8], &[u8], Bounds) -> (i128, bool),
) -> Result<usize, String> {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let widest: [usize; 4] = core::array::from_fn(|column| {
        PROBES
            .iter()
            .map(|(lengths, _)| lengths[column])
            .max()
            .unwrap_or(0)
            .max(1)
    });
    let widths = [4, 8, 8, 8];
    let mut at = [0u64; 4];
    for column in 0..4 {
        at[column] = reference.allocate(widest[column] * widths[column], 8)?;
    }
    let bounds_at = reference.allocate(BOUNDS_BYTES, 8)?;
    let total_at = reference.allocate(32, 16)?;
    for (lengths, draw) in PROBES {
        let bounds = match draw {
            Draw::Near => {
                let start_day = (next() as i32) >> 2;
                let discount_low = (next() as i64) >> 4;
                Bounds {
                    start_day,
                    end_day: start_day.wrapping_add((next() % 512) as i32 - 64),
                    discount_low,
                    discount_high: discount_low
                        .wrapping_add((next() % 16) as i64 - 2),
                    quantity_limit: (next() as i64) >> 4,
                }
            }
            Draw::Wide | Draw::Edge => Bounds {
                start_day: i32::MIN,
                end_day: i32::MAX,
                discount_low: i64::MIN,
                discount_high: i64::MAX,
                quantity_limit: i64::MAX,
            },
        };
        // One value from one draw: around `base` within `reach`, or an
        // end of the `i64` range.
        let value = |roll: u64, base: i64, reach: u64| match draw {
            Draw::Near => {
                base.wrapping_add((roll % reach) as i64 - (reach / 4) as i64)
            }
            Draw::Wide => {
                if roll & 1 == 0 {
                    i64::MAX
                } else {
                    i64::MIN + 1
                }
            }
            Draw::Edge => i64::MAX,
        };
        let reach = u64::from(
            bounds.end_day.wrapping_sub(bounds.start_day).unsigned_abs(),
        ) + 64;
        let dates: Vec<u8> = (0..lengths[0])
            .flat_map(|_| match draw {
                Draw::Near => {
                    (value(next(), i64::from(bounds.start_day), reach) as i32)
                        .to_le_bytes()
                }
                Draw::Wide | Draw::Edge => 0_i32.to_le_bytes(),
            })
            .collect();
        let discounts: Vec<u8> = (0..lengths[1])
            .flat_map(|_| value(next(), bounds.discount_low, 24).to_le_bytes())
            .collect();
        let quantities: Vec<u8> = (0..lengths[2])
            .flat_map(|_| match draw {
                Draw::Near => {
                    value(next(), bounds.quantity_limit, 32).to_le_bytes()
                }
                Draw::Wide | Draw::Edge => 0_i64.to_le_bytes(),
            })
            .collect();
        let prices: Vec<u8> = (0..lengths[3])
            .flat_map(|_| match draw {
                Draw::Near => {
                    let roll = next();
                    ((roll as i64) >> (next() % 64)).to_le_bytes()
                }
                Draw::Wide | Draw::Edge => value(next(), 0, 1).to_le_bytes(),
            })
            .collect();
        let inputs = [&dates, &discounts, &quantities, &prices];
        for (column, bytes) in inputs.iter().enumerate() {
            reference.write(at[column], bytes)?;
        }
        let encoded = bounds.encode();
        reference.write(bounds_at, &encoded)?;
        let stale: [u8; 32] = core::array::from_fn(|_| next() as u8);
        reference.write(total_at, &stale)?;
        reference.call_with(
            record,
            &[
                at[0],
                lengths[0] as u64,
                at[1],
                lengths[1] as u64,
                at[2],
                lengths[2] as u64,
                at[3],
                lengths[3] as u64,
                bounds_at,
                total_at,
            ],
        )?;
        for (column, bytes) in inputs.iter().enumerate() {
            if reference.read(at[column], bytes.len())? != **bytes {
                return Err(format!(
                    "the probe of {lengths:?} rows writes column {column}"
                ));
            }
        }
        if reference.read(bounds_at, BOUNDS_BYTES)? != encoded {
            return Err(format!(
                "the probe of {lengths:?} rows writes its bounds"
            ));
        }
        let (revenue, overflow) =
            kernel(&dates, &discounts, &quantities, &prices, bounds);
        let mut expected = revenue.to_le_bytes().to_vec();
        expected.push(u8::from(overflow));
        if reference.read(total_at, TOTAL_BYTES)? != expected {
            return Err(format!(
                "the probe of {lengths:?} rows ({draw:?}) answers another total"
            ));
        }
    }
    Ok(PROBES.len())
}
