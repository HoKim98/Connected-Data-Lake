//! The filtered product sum of four column streams (the TPC-H Q6 scan) as a
//! PE core body of the linear class.
//!
//! A record is this scan when it agrees with [`q6::scan`] on every probe of
//! [`q6::admit`] under the PolyASM interpreter: ten argument words (ship
//! dates, their count, discounts, their count, quantities, their count,
//! prices, their count, the C-layout bounds and the C-layout total). The
//! body runs over the guest block through the write-back alias: the ship
//! dates of sixteen rows give one bit per row inside their range on the
//! core's vector unit, and only those rows load the other three columns,
//! compare the discount and quantity ranges and add the exact `i128` product.
//! The total's granules enter the page log.

#[cfg(all(feature = "linux", target_os = "linux"))]
use crate::compiler::device::NativeDeviceTask;

/// The scan's semantics, its interpreter probes and its argument layout.
pub mod q6 {
    use crate::compiler::source::differential::CpuReference;
    use crate::consts::compiler::native_scan::q6::PROBES;
    pub use crate::consts::compiler::native_scan::q6::{
        BOUNDS_BYTES, TOTAL_BYTES, WORDS,
    };

    /// The guest ranges `(offset, bytes)` one call reads (the four columns
    /// over the shortest column's rows, the bounds) and the range it writes
    /// (the total), from its argument words in their low `mask` bits.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn ranges(words: &[u64], mask: u64) -> Option<super::Ranges> {
        let word = |index: usize| words.get(index).map(|word| word & mask);
        let rows = word(1)?.min(word(3)?).min(word(5)?).min(word(7)?);
        Some((
            [
                (word(0)?, rows.checked_mul(4)?),
                (word(2)?, rows.checked_mul(8)?),
                (word(4)?, rows.checked_mul(8)?),
                (word(6)?, rows.checked_mul(8)?),
                (word(8)?, BOUNDS_BYTES as u64),
            ],
            (word(9)?, TOTAL_BYTES as u64),
        ))
    }

    /// The constants one scan reads.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Bounds {
        pub start_day: i32,
        pub end_day: i32,
        pub discount_low: i64,
        pub discount_high: i64,
        pub quantity_limit: i64,
    }

    impl Bounds {
        pub(crate) fn encode(self) -> [u8; BOUNDS_BYTES] {
            let mut bytes = [0u8; BOUNDS_BYTES];
            bytes[0..4].copy_from_slice(&self.start_day.to_le_bytes());
            bytes[4..8].copy_from_slice(&self.end_day.to_le_bytes());
            bytes[8..16].copy_from_slice(&self.discount_low.to_le_bytes());
            bytes[16..24].copy_from_slice(&self.discount_high.to_le_bytes());
            bytes[24..32].copy_from_slice(&self.quantity_limit.to_le_bytes());
            bytes
        }
    }

    /// The scan over little-endian PLAIN columns: the sum of `price ×
    /// discount` (`i128` products, wrapping sum) over the rows whose ship
    /// date lies in `[start_day, end_day)`, whose discount lies in
    /// `[discount_low, discount_high]` and whose quantity stays below the
    /// limit, each range one unsigned compare of wrapped differences; the
    /// shortest column decides the rows. Answers the sum and whether it left
    /// the `i128` range.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn scan(
        dates: &[u8],
        discounts: &[u8],
        quantities: &[u8],
        prices: &[u8],
        bounds: Bounds,
    ) -> (i128, bool) {
        let rows = (dates.len() / 4)
            .min(discounts.len() / 8)
            .min(quantities.len() / 8)
            .min(prices.len() / 8);
        let days = bounds
            .end_day
            .wrapping_sub(bounds.start_day)
            .cast_unsigned();
        let span = bounds
            .discount_high
            .wrapping_sub(bounds.discount_low)
            .cast_unsigned();
        let word = |column: &[u8], row: usize| {
            i64::from_le_bytes(core::array::from_fn(|index| {
                column[row * 8 + index]
            }))
        };
        let mut revenue = 0_i128;
        let mut overflow = false;
        for row in 0..rows {
            let date = i32::from_le_bytes([
                dates[row * 4],
                dates[row * 4 + 1],
                dates[row * 4 + 2],
                dates[row * 4 + 3],
            ]);
            if date.wrapping_sub(bounds.start_day).cast_unsigned() >= days {
                continue;
            }
            let discount = word(discounts, row);
            if discount.wrapping_sub(bounds.discount_low).cast_unsigned() > span
            {
                continue;
            }
            if word(quantities, row) >= bounds.quantity_limit {
                continue;
            }
            let (sum, carried) = revenue.overflowing_add(
                i128::from(word(prices, row)) * i128::from(discount),
            );
            revenue = sum;
            overflow |= carried;
        }
        (revenue, overflow)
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
    pub fn admit(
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
            at[column] =
                reference.allocate(widest[column] * widths[column], 8)?;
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
                        end_day: start_day
                            .wrapping_add((next() % 512) as i32 - 64),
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
                Draw::Near => base
                    .wrapping_add((roll % reach) as i64 - (reach / 4) as i64),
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
                        (value(next(), i64::from(bounds.start_day), reach)
                            as i32)
                            .to_le_bytes()
                    }
                    Draw::Wide | Draw::Edge => 0_i32.to_le_bytes(),
                })
                .collect();
            let discounts: Vec<u8> = (0..lengths[1])
                .flat_map(|_| {
                    value(next(), bounds.discount_low, 24).to_le_bytes()
                })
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
                    Draw::Wide | Draw::Edge => {
                        value(next(), 0, 1).to_le_bytes()
                    }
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
}

/// The linear records of one image that agree with the scan on the
/// interpreter's probes, each with its body.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn linear_leaves(
    poly_bytes: &[u8],
    records: &[u32],
) -> Result<Vec<(u32, NativeDeviceTask)>, String> {
    let image = crate::compiler::decode_image(poly_bytes)?;
    let program = image.program();
    let candidates = records
        .iter()
        .copied()
        .filter(|&record| {
            program.function_by_record(record).is_some_and(|function| {
                function.params.len() == q6::WORDS
                    && function.returns.is_empty()
            })
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut reference =
        crate::compiler::source::differential::CpuReference::open(poly_bytes)?;
    let mut leaves = Vec::new();
    for record in candidates {
        match q6::admit(&mut reference, record, q6::scan) {
            Ok(probes) => {
                ::wasm_direct_core::tracing::info!(
                    "linear record {record} agrees with the filtered product sum on {probes} interpreter \
                    probes; the PE vector body serves it"
                );
                leaves.push((
                    record,
                    crate::compiler::native_scan_vector::emit()?,
                ));
            }
            Err(reason) => {
                ::wasm_direct_core::tracing::info!(
                    "linear record {record} keeps its lowering: {reason}"
                );
            }
        }
    }
    Ok(leaves)
}

/// The ranges one call reads (four columns and the bounds) and writes.
#[cfg(all(feature = "linux", target_os = "linux"))]
type Ranges = ([(u64, u64); 5], (u64, u64));
