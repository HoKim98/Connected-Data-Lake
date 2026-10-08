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

use polytime_machine_host::raw::PAGE_LOG_REGISTER;

use crate::compiler::{
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, Width},
    native_core::three,
};
pub use crate::consts::compiler::native_scan::STACK_BYTES;
use crate::consts::compiler::native_scan::{
    AHEAD, DATES, DAY_LANES, DAYS, DISCOUNT_LOW, DISCOUNTS, FRAME, LIMIT, MASK,
    OVERFLOW, PREFETCH_ROWS, PRICES, QUANTITIES, REVENUE_HIGH, REVENUE_LOW,
    ROW, ROW_BITS, ROWS, SPAN, START, START_LANES, TOTAL,
};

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
    pub fn ranges(
        words: &[u64],
        mask: u64,
    ) -> Option<([(u64, u64); 5], (u64, u64))> {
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
        pub fn decode(bytes: &[u8; BOUNDS_BYTES]) -> Self {
            let i32_at = |at: usize| {
                i32::from_le_bytes([
                    bytes[at],
                    bytes[at + 1],
                    bytes[at + 2],
                    bytes[at + 3],
                ])
            };
            let i64_at = |at: usize| {
                i64::from_le_bytes(core::array::from_fn(|index| {
                    bytes[at + index]
                }))
            };
            Self {
                start_day: i32_at(0),
                end_day: i32_at(4),
                discount_low: i64_at(8),
                discount_high: i64_at(16),
                quantity_limit: i64_at(24),
            }
        }

        pub fn encode(self) -> [u8; BOUNDS_BYTES] {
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
    pub fn scan(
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

/// The rows the body takes after the ship date passes: X1 holds the row.
/// Discount in `[low, low + span]`, quantity below the limit, then the
/// signed `i128` product joins the sum and its overflow. Uses X2..X4.
fn row(a: &mut RngdAssembler, skip: Label) -> Result<(), String> {
    a.emit_word(three(0xf860_7800, 2, DISCOUNTS, 1)); // ldr x2, [discounts, x1, lsl #3]
    a.emit_word(three(0xcb00_0000, 3, 2, DISCOUNT_LOW)); // sub x3, x2, low
    a.emit_word(three(0xeb00_001f, 0, 3, SPAN)); // cmp x3, span
    a.b_cond(Condition::Hi, skip)?;
    a.emit_word(three(0xf860_7800, 3, QUANTITIES, 1)); // ldr x3, [quantities, x1, lsl #3]
    a.emit_word(three(0xeb00_001f, 0, 3, LIMIT)); // cmp x3, limit
    a.b_cond(Condition::Ge, skip)?;
    a.emit_word(three(0xf860_7800, 3, PRICES, 1)); // ldr x3, [prices, x1, lsl #3]
    a.emit_word(three(0x9b00_7c00, 4, 3, 2)); // mul x4, x3, x2
    a.emit_word(three(0x9b40_7c00, 3, 3, 2)); // smulh x3, x3, x2
    a.emit_word(three(0xab00_0000, REVENUE_LOW, REVENUE_LOW, 4)); // adds low, low, x4
    a.emit_word(three(0xba00_0000, REVENUE_HIGH, REVENUE_HIGH, 3)); // adcs high, high, x3
    a.emit_word(0x9a9f_77e0 | 4); // cset x4, vs
    a.orr_reg64(OVERFLOW, OVERFLOW, 4)
}

/// The scan body over guest memory at X20, its argument words in the guest
/// registers R0..R9 at X19 (32-bit guest addresses and counts in their low
/// halves), the page log at X23.
pub fn emit() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // Column bases and the shortest column's rows.
    for (slot, register) in
        [(0_u32, DATES), (2, DISCOUNTS), (4, QUANTITIES), (6, PRICES)]
    {
        a.load(Width::Word, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Word, ROWS, 19, 8)?;
    for slot in [3_u32, 5, 7] {
        a.load(Width::Word, 1, 19, slot * 8)?;
        a.cmp_reg64(1, ROWS)?;
        a.csel64(ROWS, 1, ROWS, Condition::Cc)?;
    }
    // Bounds and the total.
    a.load(Width::Word, 1, 19, 8 * 8)?;
    a.add_reg64(1, 20, 1)?;
    a.load(Width::Word, START, 1, 0)?;
    a.load(Width::Word, DAYS, 1, 4)?;
    a.emit_word(three(0x4b00_0000, DAYS, DAYS, START)); // sub w_days, w_end, w_start
    a.load(Width::Dword, DISCOUNT_LOW, 1, 8)?;
    a.load(Width::Dword, SPAN, 1, 16)?;
    a.sub_reg64(SPAN, SPAN, DISCOUNT_LOW)?;
    a.load(Width::Dword, LIMIT, 1, 24)?;
    a.load(Width::Word, TOTAL, 19, 9 * 8)?;
    a.mov_imm64(REVENUE_LOW, 0)?;
    a.mov_imm64(REVENUE_HIGH, 0)?;
    a.mov_imm64(OVERFLOW, 0)?;
    a.mov_imm64(MASK, ROW_BITS)?;
    a.mov_imm64(ROW, 0)?;
    a.emit_word(three(0x4e04_0c00, START_LANES, START, 0)); // dup v28.4s, w_start
    a.emit_word(three(0x4e04_0c00, DAY_LANES, DAYS, 0)); // dup v29.4s, w_days

    // Sixteen rows a step: one bit per ship date inside the range.
    let group = a.label();
    let rows = a.label();
    let row_skip = a.label();
    let next = a.label();
    let tail = a.label();
    let tail_next = a.label();
    let tail_skip = a.label();
    let done = a.label();
    a.bind(group)?;
    a.sub_reg64(0, ROWS, ROW)?;
    a.cmp_imm64(0, 16)?;
    a.b_cond(Condition::Cc, tail)?;
    a.emit_word(
        0x8b00_0800 | (u32::from(ROW) << 16) | (u32::from(DATES) << 5) | 1,
    ); // add x1, dates, row, lsl #2
    // Lines PREFETCH_ROWS rows ahead: the ship dates, and both lines of
    // the step's rows in each of the other columns.
    a.emit_word(0xf980_0000 | ((PREFETCH_ROWS * 4 / 8) << 10) | (1 << 5)); // prfm pldl1keep, [x1, #ahead]
    a.add_imm64(AHEAD, ROW, PREFETCH_ROWS as u16)?;
    for column in [DISCOUNTS, QUANTITIES, PRICES] {
        a.emit_word(three(0xf8a0_7800, 0, column, AHEAD)); // prfm pldl1keep, [column, ahead, lsl #3]
    }
    a.add_imm64(AHEAD, AHEAD, 8)?;
    for column in [DISCOUNTS, QUANTITIES, PRICES] {
        a.emit_word(three(0xf8a0_7800, 0, column, AHEAD)); // prfm pldl1keep, [column, ahead + 8, lsl #3]
    }
    a.emit_word(0x4c40_2800 | (1 << 5)); // ld1 {v0.4s-v3.4s}, [x1]
    for lane in 0..4_u8 {
        a.emit_word(three(0x6ea0_8400, lane, lane, START_LANES)); // sub vN.4s, vN.4s, v28.4s
        a.emit_word(three(0x6ea0_3400, lane, DAY_LANES, lane)); // cmhi vN.4s, v29.4s, vN.4s
    }
    a.emit_word(three(0x4e40_1800, 0, 0, 1)); // uzp1 v0.8h, v0.8h, v1.8h
    a.emit_word(three(0x4e40_1800, 2, 2, 3)); // uzp1 v2.8h, v2.8h, v3.8h
    a.emit_word(three(0x4e00_1800, 0, 0, 2)); // uzp1 v0.16b, v0.16b, v2.16b
    a.emit_word(0x0f0c_8400); // shrn v0.8b, v0.8h, #4
    a.emit_word(0x9e66_0000); // fmov x0, d0
    a.and_reg64(0, 0, MASK)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Eq, next)?;
    a.bind(rows)?;
    a.emit_word(0xdac0_0001); // rbit x1, x0
    a.emit_word(0xdac0_1021); // clz x1, x1
    a.emit_word(0x8b40_0800 | (1 << 16) | (u32::from(ROW) << 5) | 1); // add x1, row, x1, lsr #2
    a.sub_imm64(2, 0, 1)?;
    a.and_reg64(0, 0, 2)?;
    row(&mut a, row_skip)?;
    a.bind(row_skip)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, rows)?;
    a.bind(next)?;
    a.add_imm64(ROW, ROW, 16)?;
    a.b(group)?;

    // The rows past the last whole step, one at a time.
    a.bind(tail)?;
    a.cmp_reg64(ROW, ROWS)?;
    a.b_cond(Condition::Cs, done)?;
    a.emit_word(three(0xb860_7800, 0, DATES, ROW)); // ldr w0, [dates, row, lsl #2]
    a.emit_word(three(0x4b00_0000, 0, 0, START)); // sub w0, w0, w_start
    a.emit_word(three(0x6b00_001f, 0, 0, DAYS)); // cmp w0, w_days
    a.b_cond(Condition::Cs, tail_next)?;
    a.mov_reg64(1, ROW)?;
    row(&mut a, tail_skip)?;
    a.bind(tail_skip)?;
    a.bind(tail_next)?;
    a.add_imm64(ROW, ROW, 1)?;
    a.b(tail)?;

    // The total, and its granules in the page log.
    a.bind(done)?;
    a.add_reg64(1, 20, TOTAL)?;
    a.store(Width::Dword, REVENUE_LOW, 1, 0)?;
    a.store(Width::Dword, REVENUE_HIGH, 1, 8)?;
    a.store(Width::Byte, OVERFLOW, 1, 16)?;
    for offset in [0_u16, 16] {
        a.add_imm64(2, TOTAL, offset)?;
        a.emit_word(0x53107c42); // lsr w2, w2, #16
        a.emit_word(three(0x3820_6800, 31, PAGE_LOG_REGISTER, 2)); // strb wzr, [x23, x2]
    }
    a.dsb_sy();
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 64,
    })
}

/// The linear records of one image that agree with the scan on the
/// interpreter's probes, each with its body.
pub fn linear_leaves(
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
