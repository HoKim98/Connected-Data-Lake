//! Weight-stationary BF16 contraction for K ≤ 2048.
//!
//! Each slice of a fused PE holds 8·E weight channels in its TRF: MAC row m
//! of accumulator entry g carries channel `8E·s + 8g + m`, so one DPE step
//! multiplies a streamed 32-byte input flit with eight channels. The input
//! rows of a row block sit in every slice's SRAM; the DPE walks them once per
//! panel and commits one 32-byte packet of eight channel sums per row and
//! entry. The packets of a slice are 8·E consecutive output channels of one
//! row; one DMA gathers each row into a single slice and a second writes the
//! rows into Y.

use crate::compiler::isa::{
    Condition, Label, MainSfrImage, RngdAssembler, TucCommand, TucOperand,
    Width,
};
use crate::compiler::native_matrix::MatrixOutput;

use super::{
    CUR_SET, CUR_SRC, CacheOperation, EMPTY_SLOT, MAX_PES, NEXT_FRAG, NEXT_N,
    NEXT_ROWB, NEXT_SRC, OUTPUTS, PANEL_NEXT, PANEL_OWN, PART_NEXT_BLOCK,
    PART_NEXT_W, REGION, ROWS, SCALAR_BYTES, SLICE_WINDOW, W_BASE, W_STRIDE,
    WEIGHT_PENDING, WEIGHT_ROWB, WEIGHT_SET, X_BASE, X_STRIDE, Y_BASE, Y_PITCH,
    cache_lines, globalize, phase_start, phase_stop, preamble, publish_span,
    publish_span_register, region_address, submit, submit_posted,
};
use crate::consts::compiler::native_matmul::stationary::{
    B_BYTES, B_GROUP, B_NETWORK, B_PAIRED, B_TRF_ALT, B_WORDS, BLOCK,
    BLOCK_ROWS, CHANNELS, D_MAIN, D_MAIN_LAST, D_MAIN_PART, D_OUT, D_PART,
    D_STAGE, D_STAGE_END, D_WEIGHT, D_WEIGHT_B, ELEMENT, FINAL_PENDING,
    FINAL_TAG, FRAG_W, FRAG_X, GATHER_ROW, GATHER_TAG, GROUP, HIGH_TAG,
    MAIN_BYTES, MAIN_COPY, MAIN_LAST_OP, MAIN_PART_OP, MAX_FRAGMENT, MAX_GROUP,
    MAX_ROWS, MIN_CHUNK, NETWORK_WORDS, NEXT_COUNTS, P_BASE, P_FINAL,
    P_FINAL_HIGH, P_OUT, P_OWN, P_STRIDE, P_THIRD, PANEL_BASE, PANEL_N, PARITY,
    PART_COMMIT, PART_FETCH, PARTED, PARTS, PE_BASE, PE_OUTPUTS, ROW_BYTES,
    ROW_CHUNK, ROW0, SL_FINAL, SL_FINAL_HIGH, SL_NEXT, SL_OUT, SL_PART,
    SL_STAGE, SL_WEIGHT, SLICE_STRIDE, Y_ROW,
};
pub(super) use crate::consts::compiler::native_matmul::stationary::{
    B_MAIN, B_SCALARS, B_TRF, COMMIT, COMMIT_ROWS, FETCH_FLITS, FETCH_ROWS,
    GATHER, INPUT, ITER_ROWS, MAX_BLOCK_ROWS, MAX_K, PART_MIN_ROWS,
    RUNTIME_BLOCK, SPLIT, SRAM_END, TEMPLATE_K, WEIGHTS, WEIGHTS_B,
};
use crate::consts::compiler::native_stream::RING;

/// Accumulator entries per MAC row. A slice's TRF (64 KiB) holds 8·entries
/// channel rows of K. Two entries form one flit pair of the DPE feed, so
/// one pass covers every entry: the output gather moves one piece of sixteen
/// channels per slice and row.
pub(super) const fn entries(_columns: u64, _output: MatrixOutput) -> u64 {
    2
}

/// K widths of the stationary schedule: whole flits up to 1024 columns.
pub(super) const fn admits(columns: u64) -> bool {
    columns > 0 && columns.is_multiple_of(16) && columns <= MAX_K
}

/// Slice arrangement of one K width. The TRF of a slice holds `mac_rows ×
/// entries` channel rows of K; channel `cps·s + mac_rows·e + m` sits in MAC
/// row m of accumulator entry e. Each entry's K row splits into `parts`
/// consecutive parts that stream as separate flit runs into the same entry.
#[derive(Copy, Clone)]
pub(super) struct Shape {
    columns: u64,
    mac_rows: u64,
    pub(super) entries: u64,
    parts: u64,
}

impl Shape {
    pub(super) fn of(columns: u64, output: MatrixOutput) -> Option<Self> {
        if admits(columns) {
            let shape = Self {
                columns,
                mac_rows: 8,
                entries: entries(columns, output),
                parts: 1,
            };
            return (shape.trf_bytes() <= 0x8000).then_some(shape);
        }
        let shape = Self {
            columns,
            mac_rows: 4,
            entries: 1,
            parts: 4,
        };
        (columns.is_multiple_of(64)
            && shape.trf_bytes() <= 0x1_0000
            && shape.weight_bytes() <= u64::from(GATHER))
        .then_some(shape)
    }

    /// Four MAC rows of two accumulator entries over COLUMNS in one part:
    /// eight channel rows, the narrow slices of one-row calls whose channels
    /// fill a single panel. Two MAC rows under the same Main give wrong sums
    /// (`benchmarks/rngd-matmul-narrow-*`), so MAC_ROWS 4 alone forms it.
    pub(super) fn narrow(columns: u64, mac_rows: u64) -> Option<Self> {
        let shape = Self {
            columns,
            mac_rows,
            entries: 2,
            parts: 1,
        };
        (admits(columns) && mac_rows == 4 && shape.trf_bytes() <= 0x8000)
            .then_some(shape)
    }

    /// Eight MAC rows of ENTRIES accumulator entries over COLUMNS in one
    /// part: `8 · entries` channel rows in a TRF of at most 32 KiB.
    pub(super) fn with_entries(columns: u64, entries: u64) -> Option<Self> {
        let shape = Self {
            columns,
            mac_rows: 8,
            entries,
            parts: 1,
        };
        (admits(columns)
            && entries >= 2
            && entries.is_multiple_of(2)
            && shape.trf_bytes() <= 0x8000)
            .then_some(shape)
    }

    pub(super) fn flits(self) -> u64 {
        self.columns / 16
    }

    pub(super) fn part_flits(self) -> u64 {
        self.flits() / self.parts
    }

    pub(super) fn slots(self) -> u64 {
        self.entries * self.parts
    }

    pub(super) fn channels(self) -> u64 {
        self.mac_rows * self.entries
    }

    fn trf_bytes(self) -> u64 {
        self.channels() * self.flits() * 32
    }

    fn weight_bytes(self) -> u64 {
        self.channels() * self.columns * 2
    }

    pub(super) fn packet(self, output: MatrixOutput) -> u64 {
        match output {
            MatrixOutput::F32 => 4 * self.mac_rows,
            MatrixOutput::Bf16 => 2 * self.mac_rows,
        }
    }

    /// Flits the fetch unit reads per input row.
    pub(super) fn feed_flits(self) -> u64 {
        self.slots() * self.part_flits()
    }
}

pub(super) fn main_template(
    shape: Shape,
    output: MatrixOutput,
) -> Result<MainSfrImage, String> {
    let small = |value: u64| {
        u16::try_from(value).map_err(|_| "stationary field exceeds u16")
    };
    let wide = |value: u64| {
        i32::try_from(value).map_err(|_| "stationary stride exceeds i32")
    };
    let part_flits = small(shape.part_flits())?;
    let row_bytes = wide(shape.columns * 2)?;
    let part_bytes = wide(shape.columns * 2 / shape.parts)?;
    let packet = wide(shape.packet(output))?;
    let pairs = small(shape.slots() / 2)?;
    let mut sfr = MainSfrImage::zeroed();
    sfr.set_u32(0x0c, 0x80)?;
    for i in 0..8 {
        sfr.set_u8(0x10 + i, 0xff)?;
    }
    sfr.set_u32(0x18, INPUT)?;
    sfr.set_u8(0x1c, 32)?;
    // Slots σ = 2p + h in pairs: the feed takes the pair's two flits
    // together. Slot σ reads input part σ mod parts.
    for (i, limit) in [2, part_flits, pairs, 1, 1, 1, 1, 1]
        .into_iter()
        .enumerate()
    {
        sfr.set_u16(0x20 + 2 * i, limit)?;
        sfr.set_u16(0xa0 + 2 * i, limit)?;
    }
    let (h_stride, p_stride) = if shape.parts > 1 {
        (part_bytes, 2 * part_bytes)
    } else {
        (0, 0)
    };
    for (i, stride) in
        [h_stride, 32, p_stride, row_bytes].into_iter().enumerate()
    {
        sfr.set_i32(0x30 + 4 * i, stride)?;
    }
    sfr.set_u16(0x54, 8)?;
    sfr.set_u8(0x59, 6)?;
    sfr.set_u8(0x5c, 1)?;
    sfr.set_u8(0x80, 9)?;
    for (i, v) in [2, 0, 8, 1, 1, 1, 0, 3].into_iter().enumerate() {
        sfr.set_u8(0x90 + i, v)?;
    }
    // Slot σ reads its TRF rows σ·F/parts; entry σ / parts accumulates.
    let flits = i32::from(part_flits);
    sfr.set_i32(0xb0, 16 * flits)?;
    sfr.set_i32(0xb4, 16)?;
    sfr.set_i32(0xb8, 32 * flits)?;
    if shape.parts == 1 {
        sfr.set_u16(0xd0, 1)?;
        sfr.set_u16(0xd4, 2)?;
    }
    // One accumulator column: an entry's flush yields one FP32 per MAC row.
    sfr.set_u32(0xe0, 0x1001_0000 | u32::from(small(shape.flits())?))?;
    for (i, v) in [0, 4, 4, shape.mac_rows as u8, 0, 0, 0, 0, 3, 4, 0, 1]
        .into_iter()
        .enumerate()
    {
        sfr.set_u8(0xe8 + i, v)?;
    }
    sfr.set_u32(0x108, COMMIT)?;
    let input = (4 * shape.mac_rows) as u8;
    sfr.set_u8(0x10c, input)?;
    match output {
        MatrixOutput::F32 => sfr.set_u8(0x10d, input)?,
        MatrixOutput::Bf16 => {
            sfr.set_u8(0x100, 1)?;
            sfr.set_u8(0x10d, input / 2)?;
        }
    }
    sfr.set_u16(0x110, small(shape.entries)?)?;
    sfr.set_u16(0x112, 1)?;
    for i in 2..8 {
        sfr.set_u16(0x110 + 2 * i, 1)?;
    }
    sfr.set_i32(0x120, packet)?;
    sfr.set_i32(0x124, i32::from(small(shape.entries)?) * packet)?;
    for i in 0..32 {
        sfr.set_u8(0x140 + i, 0xff)?;
    }
    Ok(sfr)
}

/// Route-11 Main of the stationary walk whose sums pass the group
/// accumulator and VRD Add on their way to Commit: the vector route of the
/// supplied MLP UP Mains `0xef00`/`0xf4e8`
/// (`b0377e65585f5c0f9658b0978b5ddf50.edf`) and attention P·V Main over
/// groups of one slice.
pub(super) fn summed_template(
    shape: Shape,
    output: MatrixOutput,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output)?;
    sfr.set_u8(0x80, 11)?;
    // VRU: IO ← DistributeChannel, GACC ← VRU, Reduce ← DataPath, over
    // groups of one slice.
    sfr.set_u16(0x160, 0x0143)?;
    sfr.set_u8(0x164, 0)?;
    sfr.set_u8(0x165, 0)?;
    for axis in 0..8 {
        let bound = if axis == 0 { shape.entries as u16 } else { 1 };
        sfr.set_u16(0x168 + 2 * axis, bound)?;
        sfr.set_u16(0x178 + 2 * axis, 0)?;
    }
    // VRD Add ← cluster IO, cluster IO ← Add.
    sfr.set_u32(0x1c8, 0x0001_0005)?;
    sfr.set_u32(0x1e8, 0x0001_0002)?;
    sfr.set_u32(0x1ec, 0x00f0_0000)?;
    // Logic, fixed-point, FP and clip stages pass the packet through.
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u32(0x338, 0x0060_0000)?;
    sfr.set_u32(0x3f8, 0x4000)?;
    Ok(sfr)
}

/// Route-11 Main of the stationary walk whose sums pass the reduce unit's
/// multiplier by `scale` on their way to Commit: the vector route of the
/// supplied attention Main `0x9f00` (`d881ed2c7a76f4ec72ec0074ddfc2c9c.edf`).
pub(super) fn scaled_template(
    shape: Shape,
    output: MatrixOutput,
    scale: f32,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output)?;
    sfr.set_u8(0x80, 11)?;
    // VRU: IO ← VRU, Reduce ← DataPath.
    sfr.set_u16(0x160, 0x0104)?;
    sfr.set_u8(0x164, 0xff)?;
    // VRD Mul ← cluster IO, cluster IO ← Mul, by the scalar.
    sfr.set_u32(0x1c8, 0x0004_5000)?;
    sfr.set_u32(0x1d0, 0xf000_0102)?;
    sfr.set_u32(0x1d8, scale.to_bits())?;
    // Logic, fixed-point, FP and clip stages pass the packet through.
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u32(0x338, 0x0060_0000)?;
    sfr.set_u32(0x3f8, 0x4000)?;
    Ok(sfr)
}

/// Route-11 Main of the stationary walk whose sums take `x · sigmoid(x)`
/// on the arithmetic unit on their way to Commit: the vector route and the
/// unit fields of the supplied MLP Main `0xfb50`
/// (`b0377e65585f5c0f9658b0978b5ddf50.edf`) over groups of one slice. Each
/// sum enters the FPU sigmoid and a register-file ring (SplitLayer writer);
/// Mul0 multiplies the sigmoid by the ring copy.
pub(super) fn activated_template(
    shape: Shape,
    output: MatrixOutput,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output)?;
    sfr.set_u8(0x80, 11)?;
    // VRU: IO ← VAU, GACC ← VRU, Reduce ← DataPath, Arithmetic ←
    // DistributeChannel, over groups of one slice.
    sfr.set_u16(0x160, 0x3145)?;
    sfr.set_u8(0x164, 0)?;
    sfr.set_u8(0x165, 0)?;
    for axis in 0..8 {
        let bound = if axis == 0 { shape.entries as u16 } else { 1 };
        sfr.set_u16(0x168 + 2 * axis, bound)?;
        sfr.set_u16(0x178 + 2 * axis, 0)?;
    }
    // VRD Add ← cluster IO, cluster IO ← Add.
    sfr.set_u32(0x1c8, 0x0001_0005)?;
    sfr.set_u32(0x1e8, 0x0001_0002)?;
    sfr.set_u32(0x1ec, 0x00f0_0000)?;
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u8(0x3f2, 1)?;
    sfr.set_u8(0x3f3, 1)?;
    sfr.set_u32(0x3f8, 0x4000)?;
    sfr.set_u16(0x24e, 0xf001)?;
    // IO → FPU (sigmoid, mode 6) → Mul0 (× ring operand) → IO.
    sfr.set_u32(0x338, 0x0040_2060)?;
    sfr.set_u32(0x360, 0xf000_0106)?;
    sfr.set_u32(0x380, 0x0001_0021)?;
    sfr.set_u32(0x384, 0x00f0_0000)?;
    sfr.set_u8(0x44c, 0x0d)?; // reader 4: FpMul0
    sfr.set_u8(0x44d, 0x13)?; // writer 5: SplitLayer
    sfr.set_u8(0x454, 0x23)?; // reader 4: OperandRead, access unit 2
    sfr.set_u8(0x455, 0x02)?; // writer 5: OperandWrite
    for indexer in [0x4e8_usize, 0x508] {
        for axis in 0..8 {
            sfr.set_u16(indexer + axis * 2, 1)?;
        }
        sfr.set_u16(indexer, RING as u16)?;
        sfr.set_u16(indexer + 16, 16)?;
    }
    Ok(sfr)
}

/// Route-11 Main of the stationary walk whose sums take the channel bias by
/// the arithmetic unit's Clip Add on their way to Commit: the vector route
/// and the Clip fields of the supplied projection Mains `0xabb8` and
/// `0x13790` over groups of one slice. Register-file rows from `row` hold
/// the slice's FP32 bias, one 32-byte row an accumulator entry; reader 0
/// reads entry e's row for every packet of e, `rows` rows of packets.
pub(super) fn biased_template(
    shape: Shape,
    output: MatrixOutput,
    row: u64,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output)?;
    sfr.set_u8(0x80, 11)?;
    // VRU: IO ← VAU, GACC ← VRU, Reduce ← DataPath, Arithmetic ←
    // DistributeChannel, over groups of one slice.
    sfr.set_u16(0x160, 0x3145)?;
    sfr.set_u8(0x164, 0)?;
    sfr.set_u8(0x165, 0)?;
    for axis in 0..8 {
        let bound = if axis == 0 { shape.entries as u16 } else { 1 };
        sfr.set_u16(0x168 + 2 * axis, bound)?;
        sfr.set_u16(0x178 + 2 * axis, 0)?;
    }
    // VRD Add ← cluster IO, cluster IO ← Add.
    sfr.set_u32(0x1c8, 0x0001_0005)?;
    sfr.set_u32(0x1e8, 0x0001_0002)?;
    sfr.set_u32(0x1ec, 0x00f0_0000)?;
    // Logic, fixed-point and FP stages pass the packet through; Clip Add
    // takes reader 0's register-file operand.
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u32(0x338, 0x0060_0000)?;
    sfr.set_u32(0x3f8, 0x1004)?;
    sfr.set_u32(0x400, 0x0001_0003)?;
    sfr.set_u32(0x404, 0x00f0_0000)?;
    sfr.set_u8(0x448, 0x10)?; // reader 0: ClipAdd
    sfr.set_u8(0x450, 0x26)?; // reader 0: ContiguousRead, access unit 2
    sfr.set_u16(
        0x458,
        u16::try_from(32 * row).map_err(|_| "bias register-file row")?,
    )?;
    for (axis, (limit, stride)) in
        [(2_u16, 16_u16), (shape.entries as u16, 32), (1, 0)]
            .into_iter()
            .enumerate()
    {
        sfr.set_u16(0x468 + 2 * axis, limit)?;
        sfr.set_u16(0x478 + 2 * axis, stride)?;
    }
    for axis in 3..8 {
        sfr.set_u16(0x468 + 2 * axis, 1)?;
    }
    Ok(sfr)
}
/// Words per packet of the gathering network: four per flit of the
/// member's chunk make each member's packet its whole chunk of a row, so
/// every slice's DPE stream is the row in K order; fewer words interleave
/// the members in smaller pieces (eight words: two flits per turn).
pub(super) fn group_words(shape: Shape, group: u64) -> u64 {
    NETWORK_WORDS * shape.flits() / group
}

/// The input group of a shape and its fetch network geometry: slice
/// `G·q + i` holds bytes `[i·2K/G, (i+1)·2K/G)` of every row of the block and
/// the Dim0 network (`01 08 00 log2 G 02`) streams the G chunks of a row to
/// every slice of the group in member order, the whole row in K order
/// (`benchmarks/rngd-dpe-network-*`). The input DMA moves one row copy per
/// group. Shapes with one feed pair per row (`[2, F, 1, rows]` fetch) group
/// up to [`MAX_GROUP`] slices whose chunks hold whole flits and at least
/// [`MIN_CHUNK`] bytes; the rest keep G = 1.
pub(super) fn input_group(shape: Shape) -> (u64, u64, u64) {
    let flits = shape.flits();
    let mut group = 1;
    while shape.parts == 1
        && shape.slots() == 2
        && group < MAX_GROUP
        && flits.is_multiple_of(2 * group)
        && shape.columns * 2 / (2 * group) >= MIN_CHUNK
    {
        group *= 2;
    }
    let network =
        0x0000_0002_0000_0801_u64 | u64::from(group.trailing_zeros()) << 24;
    (group, network, group_words(shape, group))
}

/// The slice's channel rows into the MAC rows: MAC row m receives channel
/// rows m, mac_rows + m, …, K/16 flits each.
pub(super) fn trf_image(shape: Shape) -> Result<[u8; 256], String> {
    trf_image_at(shape, WEIGHTS)
}

/// [`trf_image`] reading the channel rows from SRAM BASE.
pub(super) fn trf_image_at(
    shape: Shape,
    base: u32,
) -> Result<[u8; 256], String> {
    let small = |value: u64| {
        u16::try_from(value).map_err(|_| "stationary TRF field exceeds u16")
    };
    let flits = small(shape.flits())?;
    let row_bytes = u32::try_from(shape.columns * 2)
        .map_err(|_| "stationary row exceeds u32")?;
    let mut trf = [0_u8; 256];
    let put16 = |bytes: &mut [u8; 256], at: usize, value: u16| {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put32 = |bytes: &mut [u8; 256], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put32(&mut trf, 0x00, base);
    let (entries, mac_rows) = (small(shape.entries)?, small(shape.mac_rows)?);
    for (i, limit) in [4, flits, entries, mac_rows, 1, 1, 1, 1]
        .into_iter()
        .enumerate()
    {
        put16(&mut trf, 0x10 + 2 * i, limit);
    }
    for (i, stride) in [8, 32, u32::from(mac_rows) * row_bytes, row_bytes]
        .into_iter()
        .enumerate()
    {
        put32(&mut trf, 0x20 + 4 * i, stride);
    }
    let rows = small(shape.flits() * shape.entries)?;
    put16(&mut trf, 0x40, small(u64::from(rows) * shape.mac_rows)?);
    put16(&mut trf, 0x44, small(4 * u64::from(rows) * shape.mac_rows)?);
    trf[0x49] = 6;
    trf[0x4c] = 1;
    trf[0x70] = 16;
    let geometry = 0x0010_0100_0000_0000_u64
        | (shape.mac_rows << 2)
        | u64::from(rows) << 28;
    trf[0x80..0x88].copy_from_slice(&geometry.to_le_bytes());
    Ok(trf)
}

/// The Main template, TRF image and scalars of one K width, or `None` when
/// K lies outside the stationary schedule. Scalars: row bytes, flits per
/// input row, block rows, channels per slice and its log2.
pub(super) fn block(
    a: &mut RngdAssembler,
    columns: u64,
    output: MatrixOutput,
    forms: u8,
) -> Result<Option<Label>, String> {
    let Some(shape) = Shape::of(columns, output) else {
        return Ok(None);
    };
    let kind = if shape.parts > 1 {
        4
    } else if output == MatrixOutput::Bf16 {
        2
    } else {
        1
    };
    if forms & kind == 0 {
        return Ok(None);
    }
    shaped_block(a, shape, output).map(Some)
}

/// [`block`] of the narrow shape ([`Shape::narrow`]) of MAC_ROWS MAC rows:
/// `2 · mac_rows` channels per slice, so one panel spreads a one-row call's
/// channels over more slices and each slice's TRF load shrinks in step.
pub(super) fn narrow_block(
    a: &mut RngdAssembler,
    columns: u64,
    output: MatrixOutput,
    forms: u8,
    mac_rows: u64,
) -> Result<Option<Label>, String> {
    let Some(shape) = Shape::narrow(columns, mac_rows) else {
        return Ok(None);
    };
    let kind = if output == MatrixOutput::Bf16 { 2 } else { 1 };
    if forms & kind == 0 {
        return Ok(None);
    }
    shaped_block(a, shape, output).map(Some)
}

/// The block of one shape: Main template, TRF images over both weight
/// buffers and the scalars.
fn shaped_block(
    a: &mut RngdAssembler,
    shape: Shape,
    output: MatrixOutput,
) -> Result<Label, String> {
    let columns = shape.columns;
    let row_bytes = columns * 2;
    let rows = ((SRAM_END - u64::from(INPUT)) / row_bytes).min(MAX_BLOCK_ROWS);
    let channels = shape.channels();
    let mut data = vec![0_u8; B_BYTES];
    data[B_MAIN as usize..][..MAIN_BYTES as usize]
        .copy_from_slice(main_template(shape, output)?.bytes());
    data[B_TRF as usize..][..256].copy_from_slice(&trf_image(shape)?);
    data[B_TRF_ALT as usize..][..256]
        .copy_from_slice(&trf_image_at(shape, WEIGHTS_B)?);
    let paired =
        u64::from(shape.weight_bytes() <= u64::from(WEIGHTS_B - WEIGHTS));
    let (group, network, words) = input_group(shape);
    for (index, value) in [
        row_bytes,
        shape.feed_flits(),
        rows,
        channels,
        u64::from(channels.trailing_zeros()),
        paired,
        group,
        network,
        words,
    ]
    .into_iter()
    .enumerate()
    {
        data[B_SCALARS as usize + 8 * index..][..8]
            .copy_from_slice(&value.to_le_bytes());
    }
    let entry = a.label();
    a.b(entry)?;
    let label = a.append_data_aligned(&data, 256)?;
    a.bind(entry)?;
    Ok(label)
}

/// X22 = the stationary block of the call's own K (frame word `k`) for a
/// width outside the body's compiled widths: the template block of the selected
/// output (`templates`: FP32, BF16 blocks of [`TEMPLATE_K`]) copied into the
/// region at [`RUNTIME_BLOCK`] with every K field rewritten, its lines cleaned
/// for the LOADSFR reads. The block equals the one [`block`] emits for that K.
/// K outside the wide forms (a multiple of 16 up to [`MAX_K`]) continues at
/// REJECT. Uses X1..X11.
pub(super) fn runtime_block(
    a: &mut RngdAssembler,
    templates: (Label, Label),
    k: u32,
    kind: u32,
    reject: Label,
) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, k)?;
    a.mov_imm64(2, 15)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, reject)?;
    a.cmp_imm64(1, MAX_K as u16)?;
    a.b_cond(Condition::Hi, reject)?;
    a.add_imm64(22, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(22, 22, 255)?;
    a.lsr_imm64(22, 22, 8)?;
    a.lsl_imm64(22, 22, 8)?;
    a.mov_imm64(2, RUNTIME_BLOCK)?;
    a.add_reg64(22, 22, 2)?;
    a.adr(2, templates.0)?;
    a.adr(3, templates.1)?;
    a.load(Width::Dword, 4, 31, kind)?;
    a.cmp_imm64(4, 0)?;
    a.csel64(2, 2, 3, Condition::Eq)?;
    // Copy the template, 16 bytes per step.
    a.mov_reg64(3, 22)?;
    a.mov_imm64(4, (B_BYTES / 16) as u64)?;
    let copy = a.label();
    a.bind(copy)?;
    a.emit_word(0xa8c1_1845); // ldp x5, x6, [x2], #16
    a.emit_word(0xa881_1865); // stp x5, x6, [x3], #16
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    // X5 = K/16 flits, X6 = 2K row bytes, X7 = 16K, X1 = K.
    a.lsr_imm64(5, 1, 4)?;
    a.lsl_imm64(6, 1, 1)?;
    a.lsl_imm64(7, 1, 4)?;
    // Main: part flits on the fetch and iteration axes, the row stride, the
    // TRF row steps of a slot and the accumulation limit.
    a.store(Width::Half, 5, 22, B_MAIN as u32 + 0x22)?;
    a.store(Width::Half, 5, 22, B_MAIN as u32 + 0xa2)?;
    a.store(Width::Word, 6, 22, B_MAIN as u32 + 0x3c)?;
    a.store(Width::Word, 1, 22, B_MAIN as u32 + 0xb0)?;
    a.store(Width::Word, 6, 22, B_MAIN as u32 + 0xb8)?;
    a.mov_imm64(8, 0x1001_0000)?;
    a.orr_reg64(8, 8, 5)?;
    a.store(Width::Word, 8, 22, B_MAIN as u32 + 0xe0)?;
    // TRF images over both weight buffers: flits, the MAC-row and row
    // strides, the row counts and the write geometry (2F rows).
    a.lsl_imm64(9, 1, 2)?;
    a.mov_imm64(10, 0x0010_0100_0000_0020)?;
    a.lsl_imm64(11, 5, 29)?;
    a.orr_reg64(10, 10, 11)?;
    for trf in [B_TRF as u32, B_TRF_ALT as u32] {
        a.store(Width::Half, 5, 22, trf + 0x12)?;
        a.store(Width::Word, 7, 22, trf + 0x28)?;
        a.store(Width::Word, 6, 22, trf + 0x2c)?;
        a.store(Width::Half, 1, 22, trf + 0x40)?;
        a.store(Width::Half, 9, 22, trf + 0x44)?;
        a.store(Width::Dword, 10, 22, trf + 0x80)?;
    }
    // Scalars: row bytes, flits per input row (two slots of K/16) and the
    // input group of one slice.
    a.store(Width::Dword, 6, 22, B_SCALARS as u32)?;
    a.lsr_imm64(8, 1, 3)?;
    a.store(Width::Dword, 8, 22, B_SCALARS as u32 + 8)?;
    a.mov_imm64(8, 1)?;
    a.store(Width::Dword, 8, 22, B_GROUP)?;
    a.mov_imm64(9, B_BYTES as u64)?;
    cache_lines(a, 22, CacheOperation::Clean)
}

/// Zero the 256-byte descriptor at X22 and set every limit to one.
pub(super) fn clear_descriptor(a: &mut RngdAssembler) -> Result<(), String> {
    // stp xzr, xzr, [x22, #offset] per 16 bytes.
    for offset in (0..256_u32).step_by(16) {
        a.emit_word(0xa900_7c1f | ((offset / 8) << 15) | (22 << 5));
    }
    // Eight u16 limits of one on each endpoint: stp x1, x1 over 16 bytes.
    a.mov_imm64(1, 0x0001_0001_0001_0001)?;
    for offset in [0x20_u32, 0x50] {
        a.emit_word(0xa900_0401 | ((offset / 8) << 15) | (22 << 5));
    }
    Ok(())
}

/// Store REGISTER as axis AXIS's limit on both endpoints of the descriptor at
/// X22.
pub(super) fn limit(
    a: &mut RngdAssembler,
    axis: u32,
    register: u8,
) -> Result<(), String> {
    a.store(Width::Half, register, 22, 0x20 + 2 * axis)?;
    a.store(Width::Half, register, 22, 0x50 + 2 * axis)
}

pub(super) fn source_stride(
    a: &mut RngdAssembler,
    axis: u32,
    register: u8,
) -> Result<(), String> {
    a.store(Width::Word, register, 22, 0x30 + 4 * axis)
}

pub(super) fn destination_stride(
    a: &mut RngdAssembler,
    axis: u32,
    register: u8,
) -> Result<(), String> {
    a.store(Width::Word, register, 22, 0x60 + 4 * axis)
}

/// X1 = the widest DMA fragment of 256, 128, 64 or 32 bytes that divides
/// both X2 and X3. Uses X4..X5.
pub(super) fn fragment(a: &mut RngdAssembler) -> Result<(), String> {
    a.orr_reg64(4, 2, 3)?;
    a.mov_imm64(1, 32)?;
    for width in [64_u64, 128, 256] {
        a.mov_imm64(5, width - 1)?;
        a.and_reg64(5, 4, 5)?;
        a.cmp_imm64(5, 0)?;
        a.mov_imm64(5, width)?;
        a.csel64(1, 5, 1, Condition::Eq)?;
    }
    Ok(())
}

/// X1 = the DMA fragment of a row run of X3 bytes whose ends X2 (the
/// destination ORed with the row pitch) aligns: the whole run as one
/// fragment when it spans whole 32-byte units on 32-byte aligned ends and
/// at most 8 KiB, else [`fragment`]. Small fragments into HBM and SCM cost
/// about 20-40 ns each, a whole run one transfer. Uses X4, X5.
pub(super) fn run_fragment(a: &mut RngdAssembler) -> Result<(), String> {
    let (narrow, chosen) = (a.label(), a.label());
    a.orr_reg64(4, 2, 3)?;
    a.mov_imm64(5, 31)?;
    a.and_reg64(4, 4, 5)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, narrow)?;
    a.mov_imm64(5, MAX_FRAGMENT)?;
    a.cmp_reg64(3, 5)?;
    a.b_cond(Condition::Hi, narrow)?;
    a.mov_reg64(1, 3)?;
    a.b(chosen)?;
    a.bind(narrow)?;
    fragment(a)?;
    a.bind(chosen)
}

/// Write the per-PE slot table SLOTS for the descriptors at region offset
/// TABLE; PEs at or beyond ACTIVE (a frame word) get the empty slot.
pub(super) fn slots(
    a: &mut RngdAssembler,
    table: u64,
    slots: u32,
    pes: usize,
    active: Option<u32>,
) -> Result<(), String> {
    tagged_slots(a, table, slots, pes, active, 0)
}

/// [`slots`] whose DMA_W operands complete on DMA tag TAG.
pub(super) fn tagged_slots(
    a: &mut RngdAssembler,
    table: u64,
    slots: u32,
    pes: usize,
    active: Option<u32>,
    tag: u64,
) -> Result<(), String> {
    for pe in 0..MAX_PES {
        let empty = a.label();
        let next = a.label();
        if pe >= pes {
            a.b(empty)?;
        } else if let Some(active) = active {
            a.load(Width::Dword, 1, 31, active + 8 * pe as u32)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Eq, empty)?;
        }
        region_address(a, 22, table + 256 * pe as u64)?;
        globalize(a, 22, pe)?;
        if tag != 0 {
            a.mov_imm64(1, tag << 40)?;
            a.orr_reg64(22, 22, 1)?;
        }
        a.store(Width::Dword, 22, 31, slots + 8 * pe as u32)?;
        a.b(next)?;
        a.bind(empty)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        a.store(Width::Dword, 1, 31, slots + 8 * pe as u32)?;
        a.bind(next)?;
    }
    Ok(())
}

/// Add one to phase counter INDEX when the frame word WORD equals VALUE.
fn count_when(
    a: &mut RngdAssembler,
    phases: Option<u64>,
    index: u64,
    word: u32,
    value: u64,
) -> Result<(), String> {
    let Some(base) = phases else { return Ok(()) };
    let skip = a.label();
    a.load(Width::Dword, 1, 31, word)?;
    a.cmp_imm64(1, value as u16)?;
    a.b_cond(Condition::Ne, skip)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.load(Width::Dword, 11, 10, 0)?;
    a.add_imm64(11, 11, 1)?;
    a.store(Width::Dword, 11, 10, 0)?;
    a.dc_civac(10)?;
    a.dsb_sy();
    a.bind(skip)
}

pub(super) fn fused(table: u32) -> [TucOperand; 4] {
    std::array::from_fn(|pe| TucOperand::Stack(table + 8 * pe as u32))
}

/// X2 = channels per PE of a panel over X2 remaining channels: the
/// remaining slices of CHANNELS (a partly filled PE share rounds up) split
/// into the fewest panels of at most 64 slices per PE, in equal shares of
/// whole eight-slice groups (the last panel takes the remainder). Uses X3,
/// X4.
fn panel_channels(a: &mut RngdAssembler, pes: usize) -> Result<(), String> {
    a.load(Width::Dword, 3, 31, CHANNELS)?;
    a.mov_imm64(4, pes as u64)?;
    a.mul_reg64(3, 3, 4)?;
    a.add_reg64(2, 2, 3)?;
    a.sub_imm64(2, 2, 1)?;
    a.udiv_reg64(2, 2, 3)?;
    balanced_slices(a)?;
    a.load(Width::Dword, 3, 31, CHANNELS)?;
    a.mul_reg64(2, 2, 3)
}

/// Per-PE channel counts of a panel at frame words COUNTS: PE q takes
/// min(n, rest − q·n) channels (zero past the rest), n in X2 and the rest
/// of the channels from the panel's first in X{rest}. Uses X3, X4; X2 kept.
fn pe_counts(
    a: &mut RngdAssembler,
    pes: usize,
    rest: u8,
    counts: u32,
) -> Result<(), String> {
    for pe in 0..MAX_PES {
        if pe >= pes {
            a.store(Width::Dword, 31, 31, counts + 8 * pe as u32)?;
            continue;
        }
        a.mov_imm64(3, pe as u64)?;
        a.mul_reg64(3, 2, 3)?;
        a.sub_reg64(4, rest, 3)?;
        a.cmp_reg64(rest, 3)?;
        a.csel64(4, 4, 31, Condition::Hi)?;
        a.cmp_reg64(4, 2)?;
        a.csel64(4, 4, 2, Condition::Cc)?;
        a.store(Width::Dword, 4, 31, counts + 8 * pe as u32)?;
    }
    Ok(())
}

/// X2 = slices of the widest panel over X2 slices: X2 split into the fewest
/// panels of at most 64 slices, each panel ceil(X2 / panels) rounded up to
/// whole eight-slice groups (a panel row of FP32 or BF16 outputs then spans
/// whole 256-byte fragments) and at most X2. Uses X3, X4.
fn balanced_slices(a: &mut RngdAssembler) -> Result<(), String> {
    a.mov_reg64(3, 2)?;
    a.add_imm64(4, 2, 63)?;
    a.lsr_imm64(4, 4, 6)?;
    a.add_reg64(2, 2, 4)?;
    a.sub_imm64(2, 2, 1)?;
    a.udiv_reg64(2, 2, 4)?;
    a.add_imm64(2, 2, 7)?;
    a.lsr_imm64(2, 2, 3)?;
    a.lsl_imm64(2, 2, 3)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)
}

/// Weight descriptors of one panel into the buffer of frame word CUR_SET
/// (flipped when OTHER) and their tag-1 DMA slots at SLOTS. WORDS: the
/// panel's first weight row address, channels per PE n, row bytes and
/// fragment bytes; COUNTS the per-PE channel counts. Per PE p: rows
/// p·n .. p·n + count, CHANNELS per slice; a PE of no channels takes the
/// empty slot.
fn weight_set(
    a: &mut RngdAssembler,
    pes: usize,
    words: [u32; 4],
    counts: u32,
    other: bool,
    slots: u32,
) -> Result<(), String> {
    let (second, done) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, CUR_SET)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(if other { Condition::Eq } else { Condition::Ne }, second)?;
    for (table, buffer) in [(D_WEIGHT, WEIGHTS), (D_WEIGHT_B, WEIGHTS_B)] {
        // The next panel's weights use the set's table; a panel's own
        // weights use its parity block.
        let table = if other {
            Table::Region(table)
        } else {
            Table::Panel(P_OWN)
        };
        weight_descriptors(a, pes, words, counts, table, buffer)?;
        table_slots(a, table, slots, pes, Some(counts), 1)?;
        if buffer == WEIGHTS {
            a.b(done)?;
            a.bind(second)?;
        }
    }
    a.bind(done)
}

/// A descriptor table: a fixed region offset, or an offset in the current
/// panel's parity block.
#[derive(Copy, Clone)]
enum Table {
    Region(u64),
    Panel(u64),
}

/// X{dst} = the table's entry for PE `pe`. Uses X10.
fn table_address(
    a: &mut RngdAssembler,
    dst: u8,
    table: Table,
    pe: usize,
) -> Result<(), String> {
    match table {
        Table::Region(offset) => {
            region_address(a, dst, offset + 256 * pe as u64)
        }
        Table::Panel(offset) => {
            a.load(Width::Dword, dst, 31, REGION)?;
            a.load(Width::Dword, 10, 31, PARITY)?;
            a.add_reg64(dst, dst, 10)?;
            a.add_imm64(dst, dst, (offset + 256 * pe as u64) as u16)
        }
    }
}

/// [`tagged_slots`] over a [`Table`].
fn table_slots(
    a: &mut RngdAssembler,
    table: Table,
    slots: u32,
    pes: usize,
    active: Option<u32>,
    tag: u64,
) -> Result<(), String> {
    for pe in 0..MAX_PES {
        let empty = a.label();
        let next = a.label();
        if pe >= pes {
            a.b(empty)?;
        } else if let Some(active) = active {
            a.load(Width::Dword, 1, 31, active + 8 * pe as u32)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Eq, empty)?;
        }
        table_address(a, 22, table, pe)?;
        globalize(a, 22, pe)?;
        if tag != 0 {
            a.mov_imm64(1, tag << 40)?;
            a.orr_reg64(22, 22, 1)?;
        }
        a.store(Width::Dword, 22, 31, slots + 8 * pe as u32)?;
        a.b(next)?;
        a.bind(empty)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        a.store(Width::Dword, 1, 31, slots + 8 * pe as u32)?;
        a.bind(next)?;
    }
    Ok(())
}

/// Per-PE weight descriptors at region TABLE for slice SRAM BUFFER; see
/// [`weight_set`]. Uses X1..X7, X22.
fn weight_descriptors(
    a: &mut RngdAssembler,
    pes: usize,
    words: [u32; 4],
    counts: u32,
    table: Table,
    buffer: u32,
) -> Result<(), String> {
    let [source, count, row_bytes, frag] = words;
    for pe in 0..pes {
        table_address(a, 22, table, pe)?;
        clear_descriptor(a)?;
        a.load(Width::Dword, 6, 31, count)?;
        a.mov_imm64(1, pe as u64)?;
        a.mul_reg64(7, 6, 1)?;
        a.load(Width::Dword, 2, 31, W_STRIDE)?;
        a.mul_reg64(1, 7, 2)?;
        a.load(Width::Dword, 3, 31, source)?;
        a.add_reg64(1, 3, 1)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(buffer))?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 1, 31, frag)?;
        a.load(Width::Dword, 3, 31, row_bytes)?;
        a.udiv_reg64(4, 3, 1)?;
        limit(a, 1, 4)?;
        a.load(Width::Dword, 4, 31, CHANNELS)?;
        limit(a, 2, 4)?;
        a.load(Width::Dword, 5, 31, counts + 8 * pe as u32)?;
        a.udiv_reg64(5, 5, 4)?;
        limit(a, 3, 5)?;
        source_stride(a, 0, 1)?;
        source_stride(a, 1, 1)?;
        destination_stride(a, 0, 1)?;
        destination_stride(a, 1, 1)?;
        source_stride(a, 2, 2)?;
        destination_stride(a, 2, 3)?;
        a.mul_reg64(2, 2, 4)?;
        source_stride(a, 3, 2)?;
        a.mov_imm64(4, SLICE_STRIDE as u64)?;
        destination_stride(a, 3, 4)?;
    }
    Ok(())
}

/// Weight-stationary schedule. Entry: X21 names the resident block of the
/// K width, X22 its stationary block. Calls outside the schedule's shape and
/// alignment continue at RESIDENT with X21 intact.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(super) fn emit(
    a: &mut RngdAssembler,
    element: super::ElementSource,
    pes: usize,
    fill: Label,
    resident: Label,
    done: Label,
    returned: Label,
    phases: Option<u64>,
    high: bool,
    parts: bool,
) -> Result<(), String> {
    // Shape and alignment admission: whole slices of channels.
    let reject = a.label();
    let admitted = a.label();
    a.load(Width::Dword, 1, 22, B_SCALARS as u32 + 24)?;
    a.store(Width::Dword, 1, 31, CHANNELS)?;
    a.mov_reg64(2, 1)?;
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(3, 3, 2)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Ne, reject)?;
    for (base, stride) in [
        (X_BASE, Some(X_STRIDE)),
        (W_BASE, Some(W_STRIDE)),
        (Y_BASE, None),
    ] {
        a.load(Width::Dword, 1, 31, base)?;
        if let Some(stride) = stride {
            a.load(Width::Dword, 2, 31, stride)?;
            a.orr_reg64(1, 1, 2)?;
        }
        a.mov_imm64(2, 31)?;
        a.and_reg64(1, 1, 2)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, reject)?;
    }
    a.b(admitted)?;
    a.bind(reject)?;
    if let Some(base) = phases {
        a.mov_imm64(10, base + 16 * 11)?;
        a.load(Width::Dword, 11, 10, 0)?;
        a.add_imm64(11, 11, 1)?;
        a.store(Width::Dword, 11, 10, 0)?;
        a.dc_civac(10)?;
        a.dsb_sy();
    }
    a.b(resident)?;
    a.bind(admitted)?;
    phase_start(a, phases)?;
    a.store(Width::Dword, 22, 31, BLOCK)?;
    a.add_imm64(1, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.lsr_imm64(1, 1, 8)?;
    a.lsl_imm64(1, 1, 8)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    a.mov_imm64(1, P_BASE)?;
    a.store(Width::Dword, 1, 31, PARITY)?;
    a.store(Width::Dword, 31, 31, FINAL_PENDING)?;
    a.adr(29, fill)?;
    a.load(Width::Dword, 1, 22, B_SCALARS as u32)?;
    a.store(Width::Dword, 1, 31, ROW_BYTES)?;
    a.load(Width::Dword, 1, 22, B_SCALARS as u32 + 16)?;
    a.store(Width::Dword, 1, 31, MAX_ROWS)?;
    element.load(a, 1)?;
    a.store(Width::Dword, 1, 31, ELEMENT)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.mul_reg64(1, 1, 2)?;
    // A split part writes its rows into the interleaved partial block.
    a.load(Width::Dword, 2, 31, Y_PITCH)?;
    a.cmp_imm64(2, 0)?;
    a.csel64(1, 1, 2, Condition::Eq)?;
    a.store(Width::Dword, 1, 31, Y_ROW)?;
    region_address(a, 23, D_MAIN)?;
    a.store(Width::Dword, 23, 31, MAIN_COPY)?;
    // Input group G: each slice holds 2K/G bytes of every row.
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 1, 22, B_GROUP)?;
    a.store(Width::Dword, 1, 31, GROUP)?;
    a.load(Width::Dword, 2, 31, ROW_BYTES)?;
    a.udiv_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, ROW_CHUNK)?;
    // Fragment widths: 256 bytes for whole-fragment rows on 256-byte bases;
    // a group member's chunk moves as one run.
    let (whole_rows, input_fragment) = (a.label(), a.label());
    a.load(Width::Dword, 2, 31, X_BASE)?;
    a.load(Width::Dword, 3, 31, X_STRIDE)?;
    a.orr_reg64(2, 2, 3)?;
    a.load(Width::Dword, 3, 31, ROW_CHUNK)?;
    a.load(Width::Dword, 1, 31, GROUP)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Eq, whole_rows)?;
    run_fragment(a)?;
    a.b(input_fragment)?;
    a.bind(whole_rows)?;
    fragment(a)?;
    a.bind(input_fragment)?;
    a.store(Width::Dword, 1, 31, FRAG_X)?;
    a.load(Width::Dword, 2, 31, W_BASE)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.orr_reg64(2, 2, 3)?;
    a.load(Width::Dword, 3, 31, ROW_BYTES)?;
    fragment(a)?;
    a.store(Width::Dword, 1, 31, FRAG_W)?;
    count_when(a, phases, 6, FRAG_X, 32)?;
    count_when(a, phases, 7, FRAG_W, 32)?;
    // Inputs in lead SCM reach the DMA engines through a cache clean.
    for (base, stride, rows) in
        [(X_BASE, X_STRIDE, ROWS), (W_BASE, W_STRIDE, OUTPUTS)]
    {
        let far = a.label();
        a.load(Width::Dword, 24, 31, base)?;
        a.mov_imm64(1, SLICE_WINDOW)?;
        a.cmp_reg64(24, 1)?;
        a.b_cond(Condition::Cs, far)?;
        a.load(Width::Dword, 1, 31, stride)?;
        a.load(Width::Dword, 2, 31, rows)?;
        a.mul_reg64(25, 1, 2)?;
        publish_span_register(a, 24, 25)?;
        a.bind(far)?;
    }
    // Y in lead SCM: its lines leave the cache before the DMA writes them,
    // so no dirty line returns over the written rows.
    let far = a.label();
    a.load(Width::Dword, 24, 31, Y_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, far)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.load(Width::Dword, 2, 31, Y_ROW)?;
    a.mul_reg64(9, 1, 2)?;
    cache_lines(a, 24, CacheOperation::CleanInvalidate)?;
    a.bind(far)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    // The first panel's weights start before the rest of the call's setup:
    // a posted tag-1 transfer into buffer A that the first panel takes as
    // its pending transfer. A split part whose weights an earlier part
    // started keeps that transfer.
    let started = a.label();
    a.load(Width::Dword, 1, 31, WEIGHT_PENDING)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, started)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    panel_channels(a, pes)?;
    a.store(Width::Dword, 2, 31, NEXT_N)?;
    a.load(Width::Dword, 6, 31, OUTPUTS)?;
    pe_counts(a, pes, 6, NEXT_COUNTS)?;
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.store(Width::Dword, 1, 31, NEXT_SRC)?;
    a.load(Width::Dword, 1, 31, ROW_BYTES)?;
    a.store(Width::Dword, 1, 31, NEXT_ROWB)?;
    a.load(Width::Dword, 1, 31, FRAG_W)?;
    a.store(Width::Dword, 1, 31, NEXT_FRAG)?;
    weight_descriptors(
        a,
        pes,
        [NEXT_SRC, NEXT_N, NEXT_ROWB, NEXT_FRAG],
        NEXT_COUNTS,
        Table::Region(D_WEIGHT),
        WEIGHTS,
    )?;
    table_slots(
        a,
        Table::Region(D_WEIGHT),
        SL_NEXT,
        pes,
        Some(NEXT_COUNTS),
        1,
    )?;
    region_address(a, 22, D_WEIGHT)?;
    publish_span(a, 22, D_OUT - D_WEIGHT)?;
    let mut first_weights = preamble()?;
    first_weights.push((dma, fused(SL_NEXT)));
    submit_posted(a, &first_weights, returned)?;
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.store(Width::Dword, 1, 31, WEIGHT_PENDING)?;
    a.load(Width::Dword, 1, 31, ROW_BYTES)?;
    a.store(Width::Dword, 1, 31, WEIGHT_ROWB)?;
    a.store(Width::Dword, 31, 31, WEIGHT_SET)?;
    a.bind(started)?;
    // The Main image copy whose row fields each block patches.
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.add_imm64(1, 22, B_MAIN as u16)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(3, MAIN_BYTES.div_ceil(8))?;
    // X4..X9 take their LOADSFR operands at each submission.
    crate::compiler::native_core::copy_words(a, 1, 2, 3, 8, [4, 5, 6, 7])?;
    // A grouped input: the fetch reads the member's chunk of each row and
    // the network gathers the group's chunks into the DPE stream.
    let ungrouped = a.label();
    a.load(Width::Dword, 1, 31, GROUP)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Eq, ungrouped)?;
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.load(Width::Dword, 2, 31, ROW_CHUNK)?;
    a.lsr_imm64(3, 2, 5)?;
    a.store(Width::Half, 3, 23, 0x22)?;
    a.store(Width::Word, 2, 23, 0x3c)?;
    a.load(Width::Dword, 3, 22, B_WORDS)?;
    a.store(Width::Half, 3, 23, 0x54)?;
    a.load(Width::Dword, 3, 22, B_NETWORK)?;
    a.store(Width::Dword, 3, 23, 0x58)?;
    a.bind(ungrouped)?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let wait_weights = TucCommand::wait(false, 1, 1);
    // The block's input rows: the first panel's DPE step waits for them, so
    // its TRF load runs while they stream in.
    let mut block_batch = preamble()?;
    block_batch.push((dma, fused(SL_STAGE)));
    // A panel's TRF image chunks and DPE Main load while its weights stream
    // in: the previous panel's passes retired before the batch's first
    // command, and the TRF (context 1) and DPE (context 0) images occupy
    // separate SFR ranges.
    let trf_images = (5..=8)
        .map(|register| {
            (
                op4,
                [TucOperand::Register(register), imm(0), imm(0), imm(0)],
            )
        })
        .collect::<Vec<_>>();
    let main_image = (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]);
    let trf_steps = vec![
        (TucCommand::execute(true, 0, 0x141), empty),
        (TucCommand::wait(true, 0, 0), empty),
    ];
    // The row block's input transfer, posted ahead of the first panel,
    // completes before every DPE pass.
    let dpe_steps = [
        (wait_dma, empty),
        (TucCommand::execute(false, 0, 0x27), empty),
        (TucCommand::wait(false, 0, 0), empty),
    ];
    let gather_steps = [(dma, fused(SL_OUT))];
    // Panel variant v = own + 2·next + 4·high: the panel's own weight
    // transfer, the next panel's transfer, the second final row transfer.
    // The steps are weights, TRF, DPE, gather and final.
    // The first panel of a parted block: part i's EXEC waits for its rows
    // (tag 16 + i) and moves the fetch and commit bases; the last part runs
    // the last-part Main.
    let set = TucCommand::registers(2, [0; 4], false)?;
    let mut part_steps = vec![(
        op4,
        [TucOperand::Stack(MAIN_PART_OP), imm(0), imm(0), imm(0)],
    )];
    for part in 0..PARTS {
        if part + 1 == PARTS {
            part_steps.push((
                op4,
                [TucOperand::Stack(MAIN_LAST_OP), imm(0), imm(0), imm(0)],
            ));
        }
        part_steps.extend([
            (TucCommand::wait(false, 1, 16 + part as u16), empty),
            (
                set,
                [
                    TucOperand::Stack(PART_FETCH + 8 * part as u32),
                    imm((4 << 32) | 0xff_1018),
                    imm(0),
                    imm(0),
                ],
            ),
            (
                set,
                [
                    TucOperand::Stack(PART_COMMIT + 8 * part as u32),
                    imm((4 << 32) | 0xff_1108),
                    imm(0),
                    imm(0),
                ],
            ),
            (TucCommand::execute(false, 0, 0x27), empty),
            (TucCommand::wait(false, 0, 0), empty),
        ]);
    }
    let panel_steps = |variant: usize| -> Result<
        [crate::compiler::isa::TucBatch; 5],
        String,
    > {
        let mut weights = Vec::new();
        if variant & 1 != 0 {
            weights.push((dma, fused(SL_WEIGHT)));
        }
        weights.extend(trf_images.iter().copied());
        // A parted block's first panel loads its part Mains in its DPE step.
        if variant & 8 == 0 {
            weights.push(main_image);
        }
        weights.push((wait_weights, empty));
        if variant & 2 != 0 {
            weights.push((dma, fused(SL_NEXT)));
        }
        // Transfers of different tags run side by side on an engine: the
        // row transfers read the gathered rows once the gather retires.
        let mut finals = vec![(TucCommand::wait(false, 1, GATHER_TAG), empty)];
        if variant & 4 != 0 {
            finals.push((dma, fused(SL_FINAL_HIGH)));
        }
        finals.push((dma, fused(SL_FINAL)));
        // Variant bit 16: the previous panel's rows are in flight and leave
        // the Commit and gather areas before this DPE pass.
        let mut dpe = if variant & 16 != 0 {
            vec![
                (TucCommand::wait(false, 1, FINAL_TAG), empty),
                (TucCommand::wait(false, 1, HIGH_TAG), empty),
            ]
        } else {
            Vec::new()
        };
        dpe.extend(if variant & 8 != 0 {
            part_steps.clone()
        } else {
            dpe_steps.to_vec()
        });
        Ok([
            weights,
            trf_steps.clone(),
            dpe,
            gather_steps.to_vec(),
            finals,
        ])
    };
    let mut part_batch = preamble()?;
    for part in 0..PARTS {
        part_batch.push((dma, fused(SL_PART + 32 * part as u32)));
    }
    phase_stop(a, phases, 8)?;

    let next_block = a.label();
    let finished = a.label();
    let block_stall = a.label();
    let panel_stall = a.label();
    a.store(Width::Dword, 31, 31, ROW0)?;
    a.bind(next_block)?;
    // The posted panel batches leave the queue before the block's Main
    // copy, stage descriptors and Y change hands.
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(block_stall))?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    phase_start(a, phases)?;
    a.sub_reg64(2, 2, 1)?;
    a.load(Width::Dword, 3, 31, MAX_ROWS)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, BLOCK_ROWS)?;
    // Main image rows: fetch and iteration limits, flit count, commit limit.
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.store(Width::Half, 2, 23, FETCH_ROWS)?;
    a.store(Width::Half, 2, 23, ITER_ROWS)?;
    a.store(Width::Half, 2, 23, COMMIT_ROWS)?;
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 3, 22, B_SCALARS as u32 + 8)?;
    a.mul_reg64(3, 3, 2)?;
    a.store(Width::Word, 3, 23, FETCH_FLITS)?;
    publish_span(a, 23, MAIN_BYTES)?;
    // The block's rows reach the slices straight from X: member i of each
    // group of G slices reads chunk i (ROW_CHUNK bytes) of every row with
    // the chunk's fragments; G = 1 gives every slice whole rows.
    for pe in 0..pes {
        region_address(a, 22, D_STAGE + 256 * pe as u64)?;
        clear_descriptor(a)?;
        a.load(Width::Dword, 1, 31, ROW0)?;
        a.load(Width::Dword, 2, 31, X_STRIDE)?;
        a.mul_reg64(1, 1, 2)?;
        a.load(Width::Dword, 2, 31, X_BASE)?;
        a.add_reg64(1, 2, 1)?;
        globalize(a, 1, pe)?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(INPUT))?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 1, 31, FRAG_X)?;
        a.load(Width::Dword, 2, 31, ROW_CHUNK)?;
        a.udiv_reg64(3, 2, 1)?;
        limit(a, 1, 3)?;
        a.load(Width::Dword, 4, 31, BLOCK_ROWS)?;
        limit(a, 2, 4)?;
        // Slices that hold channels: the widest panel's share of
        // N / (pes · channels per slice), a partial share rounded up, in
        // whole groups.
        a.load(Width::Dword, 2, 31, OUTPUTS)?;
        a.load(Width::Dword, 5, 31, CHANNELS)?;
        a.mov_imm64(3, pes as u64)?;
        a.mul_reg64(5, 5, 3)?;
        a.add_reg64(2, 2, 5)?;
        a.sub_imm64(2, 2, 1)?;
        a.udiv_reg64(2, 2, 5)?;
        balanced_slices(a)?;
        a.load(Width::Dword, 6, 31, GROUP)?;
        a.add_reg64(2, 2, 6)?;
        a.sub_imm64(2, 2, 1)?;
        a.udiv_reg64(2, 2, 6)?;
        limit(a, 3, 6)?;
        limit(a, 4, 2)?;
        a.load(Width::Dword, 2, 31, ROW_CHUNK)?;
        source_stride(a, 0, 1)?;
        source_stride(a, 1, 1)?;
        destination_stride(a, 0, 1)?;
        destination_stride(a, 1, 1)?;
        a.load(Width::Dword, 5, 31, X_STRIDE)?;
        source_stride(a, 2, 5)?;
        destination_stride(a, 2, 2)?;
        source_stride(a, 3, 2)?;
        a.mov_imm64(5, SLICE_STRIDE as u64)?;
        destination_stride(a, 3, 5)?;
        a.mul_reg64(5, 5, 6)?;
        destination_stride(a, 4, 5)?;
    }
    region_address(a, 22, D_STAGE)?;
    publish_span(a, 22, D_STAGE_END)?;
    a.store(Width::Dword, 31, 31, PARTED)?;
    let whole = a.label();
    if parts {
        // Blocks of PART_MIN_ROWS rows or more load in PARTS row parts of
        // r = ⌈rows / PARTS⌉ (the last takes the rest): part descriptors are
        // the whole block's with the part's row offset and count.
        a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
        a.cmp_imm64(2, PART_MIN_ROWS)?;
        a.b_cond(Condition::Cc, whole)?;
        a.add_imm64(12, 2, PARTS as u16 - 1)?;
        a.lsr_imm64(12, 12, PARTS.trailing_zeros() as u8)?;
        a.mov_imm64(1, PARTS as u64 - 1)?;
        a.mul_reg64(13, 12, 1)?;
        a.sub_reg64(13, 2, 13)?;
        // X15 = commit row stride (Main +0x124).
        a.load(Width::Dword, 23, 31, MAIN_COPY)?;
        a.load(Width::Word, 15, 23, 0x124)?;
        for part in 0..PARTS as u32 {
            // X14 = the part's first row within the block.
            a.mov_imm64(1, u64::from(part))?;
            a.mul_reg64(14, 12, 1)?;
            a.mov_imm64(3, u64::from(INPUT))?;
            a.load(Width::Dword, 1, 31, ROW_CHUNK)?;
            a.mul_reg64(1, 14, 1)?;
            a.add_reg64(1, 1, 3)?;
            a.store(Width::Dword, 1, 31, PART_FETCH + 8 * part)?;
            a.mul_reg64(1, 14, 15)?;
            a.mov_imm64(3, u64::from(COMMIT))?;
            a.add_reg64(1, 1, 3)?;
            a.store(Width::Dword, 1, 31, PART_COMMIT + 8 * part)?;
            for pe in 0..pes {
                // Copy the whole-block descriptor, then move its source and
                // destination by the part's rows and set its row count.
                region_address(a, 1, D_STAGE + 256 * pe as u64)?;
                region_address(
                    a,
                    22,
                    D_PART + 0x400 * u64::from(part) + 256 * pe as u64,
                )?;
                for offset in (0..256_u32).step_by(16) {
                    let imm7 = (offset / 8) << 15;
                    a.emit_word(0xa940_0c22 | imm7); // ldp x2, x3, [x1, #offset]
                    a.emit_word(0xa900_0ec2 | imm7); // stp x2, x3, [x22, #offset]
                }
                a.load(Width::Dword, 2, 31, X_STRIDE)?;
                a.mul_reg64(2, 14, 2)?;
                a.load(Width::Dword, 3, 22, 0x10)?;
                a.add_reg64(3, 3, 2)?;
                a.store(Width::Dword, 3, 22, 0x10)?;
                a.load(Width::Dword, 2, 31, ROW_CHUNK)?;
                a.mul_reg64(2, 14, 2)?;
                a.load(Width::Dword, 3, 22, 0x18)?;
                a.add_reg64(3, 3, 2)?;
                a.store(Width::Dword, 3, 22, 0x18)?;
                limit(a, 2, if part + 1 == PARTS as u32 { 13 } else { 12 })?;
            }
            region_address(a, 22, D_PART + 0x400 * u64::from(part))?;
            publish_span(a, 22, 256 * pes as u64)?;
            tagged_slots(
                a,
                D_PART + 0x400 * u64::from(part),
                SL_PART + 32 * part,
                pes,
                None,
                16 + u64::from(part),
            )?;
        }
        a.mov_imm64(1, 1)?;
        a.store(Width::Dword, 1, 31, PARTED)?;
        submit_posted(a, &part_batch, block_stall)?;
        // X12, X13: the part rows again (the batch post uses X11..X16).
        a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
        a.add_imm64(12, 2, PARTS as u16 - 1)?;
        a.lsr_imm64(12, 12, PARTS.trailing_zeros() as u8)?;
        a.mov_imm64(1, PARTS as u64 - 1)?;
        a.mul_reg64(13, 12, 1)?;
        a.sub_reg64(13, 2, 13)?;
        // Main copies of a part (r rows) and of the last part.
        for (offset, rows, op) in [
            (D_MAIN_PART, 12_u8, MAIN_PART_OP),
            (D_MAIN_LAST, 13, MAIN_LAST_OP),
        ] {
            a.load(Width::Dword, 1, 31, MAIN_COPY)?;
            region_address(a, 22, offset)?;
            a.mov_imm64(3, MAIN_BYTES.div_ceil(8))?;
            a.mov_reg64(2, 22)?;
            let copy = a.label();
            a.bind(copy)?;
            a.load(Width::Dword, 4, 1, 0)?;
            a.store(Width::Dword, 4, 2, 0)?;
            a.add_imm64(1, 1, 8)?;
            a.add_imm64(2, 2, 8)?;
            a.sub_imm64(3, 3, 1)?;
            a.cmp_imm64(3, 0)?;
            a.b_cond(Condition::Ne, copy)?;
            a.store(Width::Half, rows, 22, FETCH_ROWS)?;
            a.store(Width::Half, rows, 22, ITER_ROWS)?;
            a.store(Width::Half, rows, 22, COMMIT_ROWS)?;
            a.load(Width::Dword, 1, 31, BLOCK)?;
            a.load(Width::Dword, 1, 1, B_SCALARS as u32 + 8)?;
            a.mul_reg64(1, 1, rows)?;
            a.store(Width::Word, 1, 22, FETCH_FLITS)?;
            publish_span(a, 22, MAIN_BYTES)?;
            a.mov_imm64(1, 0xff_1000_a500_0000)?;
            a.orr_reg64(1, 22, 1)?;
            a.store(Width::Dword, 1, 31, op)?;
        }
        let posted = a.label();
        a.b(posted)?;
        a.bind(whole)?;
        slots(a, D_STAGE, SL_STAGE, pes, None)?;
        submit_posted(a, &block_batch, block_stall)?;
        a.bind(posted)?;
    } else {
        slots(a, D_STAGE, SL_STAGE, pes, None)?;
        submit_posted(a, &block_batch, block_stall)?;
    }
    phase_stop(a, phases, 9)?;

    // Panels of up to 1024 channels per fused PE. Weights move on DMA tag 1
    // through buffers A and B in turn: a panel's batch starts the following
    // panel's weights, or the first panel of the next split-K part, before
    // its own TRF load, and the next batch finds them in place.
    let next_panel = a.label();
    let block_done = a.label();
    a.store(Width::Dword, 31, 31, PANEL_BASE)?;
    a.bind(next_panel)?;
    a.load(Width::Dword, 1, 31, PANEL_BASE)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, block_done)?;
    phase_start(a, phases)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_reg64(6, 2)?;
    panel_channels(a, pes)?;
    a.store(Width::Dword, 2, 31, PANEL_N)?;
    pe_counts(a, pes, 6, PE_OUTPUTS)?;
    // This panel's first weight row; its own transfer unless the pending
    // transfer carries these rows.
    a.load(Width::Dword, 1, 31, PANEL_BASE)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 3, 31, W_BASE)?;
    a.add_reg64(1, 3, 1)?;
    a.store(Width::Dword, 1, 31, CUR_SRC)?;
    let (fresh, other) = (a.label(), a.label());
    a.mov_imm64(3, 1)?;
    a.store(Width::Dword, 3, 31, PANEL_OWN)?;
    a.store(Width::Dword, 31, 31, CUR_SET)?;
    a.load(Width::Dword, 4, 31, WEIGHT_PENDING)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, fresh)?;
    a.load(Width::Dword, 5, 31, WEIGHT_SET)?;
    a.cmp_reg64(4, 1)?;
    a.b_cond(Condition::Ne, other)?;
    a.load(Width::Dword, 6, 31, WEIGHT_ROWB)?;
    a.load(Width::Dword, 7, 31, ROW_BYTES)?;
    a.cmp_reg64(6, 7)?;
    a.b_cond(Condition::Ne, other)?;
    a.store(Width::Dword, 31, 31, PANEL_OWN)?;
    a.store(Width::Dword, 5, 31, CUR_SET)?;
    a.b(fresh)?;
    a.bind(other)?;
    a.mov_imm64(6, 1)?;
    a.eor_reg64(5, 5, 6)?;
    a.store(Width::Dword, 5, 31, CUR_SET)?;
    a.bind(fresh)?;
    let skip_own = a.label();
    a.load(Width::Dword, 1, 31, PANEL_OWN)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, skip_own)?;
    weight_set(
        a,
        pes,
        [CUR_SRC, PANEL_N, ROW_BYTES, FRAG_W],
        PE_OUTPUTS,
        false,
        SL_WEIGHT,
    )?;
    a.bind(skip_own)?;
    for pe in 0..pes {
        a.load(Width::Dword, 6, 31, PANEL_N)?;
        a.mov_imm64(1, pe as u64)?;
        a.mul_reg64(7, 6, 1)?;
        a.load(Width::Dword, 6, 31, PE_OUTPUTS + 8 * pe as u32)?;
        a.load(Width::Dword, 1, 31, PANEL_BASE)?;
        a.add_reg64(7, 7, 1)?;
        a.store(Width::Dword, 7, 31, PE_BASE)?;
        // Gather: slice s's packets of row t → slice t % 64 at GATHER +
        // (t / 64)·RB + 8E·s·e, RB = n·e; each row then sits whole in one
        // slice.
        table_address(a, 22, Table::Panel(P_OUT), pe)?;
        clear_descriptor(a)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(COMMIT))?;
        a.store(Width::Dword, 1, 22, 0x10)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(GATHER))?;
        a.store(Width::Dword, 1, 22, 0x18)?;
        a.load(Width::Dword, 3, 31, ELEMENT)?;
        a.load(Width::Dword, 4, 31, CHANNELS)?;
        a.mul_reg64(3, 3, 4)?;
        source_stride(a, 0, 3)?;
        destination_stride(a, 0, 3)?;
        // Rows innermost: each source slice's packets read in address order.
        a.mov_imm64(4, SLICE_STRIDE as u64)?;
        a.load(Width::Dword, 5, 31, BLOCK_ROWS)?;
        a.mov_imm64(1, 64)?;
        a.cmp_reg64(5, 1)?;
        a.csel64(1, 5, 1, Condition::Cc)?;
        limit(a, 1, 1)?;
        source_stride(a, 1, 3)?;
        destination_stride(a, 1, 4)?;
        a.add_imm64(5, 5, 63)?;
        a.lsr_imm64(5, 5, 6)?;
        limit(a, 2, 5)?;
        a.lsl_imm64(1, 3, 6)?;
        source_stride(a, 2, 1)?;
        a.load(Width::Dword, 1, 31, ELEMENT)?;
        a.mul_reg64(1, 1, 6)?;
        a.store(Width::Dword, 1, 31, GATHER_ROW)?;
        destination_stride(a, 2, 1)?;
        a.load(Width::Dword, 5, 31, CHANNELS)?;
        a.udiv_reg64(5, 6, 5)?;
        limit(a, 3, 5)?;
        source_stride(a, 3, 4)?;
        destination_stride(a, 3, 3)?;
        // Final: gathered rows → Y[ROW0 + t][PE_BASE ..], rows 0..64 and
        // 64..rows.
        for (table, first) in [(P_FINAL, 0_u64), (P_FINAL_HIGH, 64)]
            .into_iter()
            .filter(|&(_, first)| high || first == 0)
        {
            let skip = a.label();
            a.load(Width::Dword, 5, 31, BLOCK_ROWS)?;
            if first > 0 {
                a.cmp_imm64(5, first as u16)?;
                a.b_cond(Condition::Ls, skip)?;
                a.sub_imm64(5, 5, first as u16)?;
            }
            a.mov_imm64(1, 64)?;
            a.cmp_reg64(5, 1)?;
            a.csel64(5, 5, 1, Condition::Cc)?;
            table_address(a, 22, Table::Panel(table), pe)?;
            clear_descriptor(a)?;
            limit(a, 2, 5)?;
            a.mov_imm64(1, SLICE_WINDOW + u64::from(GATHER))?;
            if first > 0 {
                a.load(Width::Dword, 2, 31, GATHER_ROW)?;
                a.add_reg64(1, 1, 2)?;
            }
            a.store(Width::Dword, 1, 22, 0x10)?;
            a.load(Width::Dword, 1, 31, ROW0)?;
            if first > 0 {
                a.add_imm64(1, 1, first as u16)?;
            }
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.mul_reg64(1, 1, 2)?;
            a.load(Width::Dword, 3, 31, ELEMENT)?;
            a.load(Width::Dword, 4, 31, PE_BASE)?;
            a.mul_reg64(4, 4, 3)?;
            a.add_reg64(1, 1, 4)?;
            a.load(Width::Dword, 4, 31, Y_BASE)?;
            a.add_reg64(24, 4, 1)?;
            // Fragment: the whole row run, or the widest that divides the
            // destination, the row bytes and Y's row pitch.
            a.mov_reg64(1, 24)?;
            globalize(a, 1, pe)?;
            a.store(Width::Dword, 1, 22, 0x18)?;
            a.load(Width::Dword, 3, 31, GATHER_ROW)?;
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.orr_reg64(2, 2, 24)?;
            run_fragment(a)?;
            source_stride(a, 0, 1)?;
            destination_stride(a, 0, 1)?;
            source_stride(a, 1, 1)?;
            destination_stride(a, 1, 1)?;
            a.udiv_reg64(3, 3, 1)?;
            limit(a, 1, 3)?;
            a.mov_imm64(4, SLICE_STRIDE as u64)?;
            source_stride(a, 2, 4)?;
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            destination_stride(a, 2, 2)?;
            a.bind(skip)?;
        }
    }
    // The next weights: this call's next panel, or the next split-K part's
    // first panel, when both blocks hold a panel in one buffer.
    let (same_call, have_next, no_next) = (a.label(), a.label(), a.label());
    a.store(Width::Dword, 31, 31, PANEL_NEXT)?;
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 1, 22, B_PAIRED)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, no_next)?;
    a.load(Width::Dword, 1, 31, PANEL_N)?;
    a.mov_imm64(2, pes as u64)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, PANEL_BASE)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cc, same_call)?;
    a.load(Width::Dword, 3, 31, PART_NEXT_BLOCK)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, no_next)?;
    a.load(Width::Dword, 4, 3, B_PAIRED)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, no_next)?;
    a.load(Width::Dword, 4, 31, PART_NEXT_W)?;
    a.store(Width::Dword, 4, 31, NEXT_SRC)?;
    a.load(Width::Dword, 4, 3, B_SCALARS as u32)?;
    a.store(Width::Dword, 4, 31, NEXT_ROWB)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.mov_reg64(6, 2)?;
    panel_channels(a, pes)?;
    a.b(have_next)?;
    a.bind(same_call)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.mul_reg64(3, 1, 3)?;
    a.load(Width::Dword, 4, 31, W_BASE)?;
    a.add_reg64(3, 4, 3)?;
    a.store(Width::Dword, 3, 31, NEXT_SRC)?;
    a.load(Width::Dword, 3, 31, ROW_BYTES)?;
    a.store(Width::Dword, 3, 31, NEXT_ROWB)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_reg64(6, 2)?;
    panel_channels(a, pes)?;
    a.bind(have_next)?;
    a.store(Width::Dword, 2, 31, NEXT_N)?;
    pe_counts(a, pes, 6, NEXT_COUNTS)?;
    a.load(Width::Dword, 2, 31, NEXT_SRC)?;
    a.load(Width::Dword, 3, 31, W_STRIDE)?;
    a.orr_reg64(2, 2, 3)?;
    a.load(Width::Dword, 3, 31, NEXT_ROWB)?;
    fragment(a)?;
    a.store(Width::Dword, 1, 31, NEXT_FRAG)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, PANEL_NEXT)?;
    weight_set(
        a,
        pes,
        [NEXT_SRC, NEXT_N, NEXT_ROWB, NEXT_FRAG],
        NEXT_COUNTS,
        true,
        SL_NEXT,
    )?;
    a.bind(no_next)?;
    region_address(a, 22, D_WEIGHT_B)?;
    publish_span(a, 22, D_OUT - D_WEIGHT_B)?;
    table_address(a, 22, Table::Panel(0), 0)?;
    publish_span(a, 22, P_STRIDE)?;
    table_slots(
        a,
        Table::Panel(P_OUT),
        SL_OUT,
        pes,
        Some(PE_OUTPUTS),
        u64::from(GATHER_TAG),
    )?;
    table_slots(
        a,
        Table::Panel(P_FINAL),
        SL_FINAL,
        pes,
        Some(PE_OUTPUTS),
        u64::from(FINAL_TAG),
    )?;
    if high {
        table_slots(
            a,
            Table::Panel(P_FINAL_HIGH),
            SL_FINAL_HIGH,
            pes,
            Some(PE_OUTPUTS),
            u64::from(HIGH_TAG),
        )?;
    }
    // The pending transfer of the next panel.
    let (cleared, recorded) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, PANEL_NEXT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, cleared)?;
    a.load(Width::Dword, 1, 31, NEXT_SRC)?;
    a.store(Width::Dword, 1, 31, WEIGHT_PENDING)?;
    a.load(Width::Dword, 1, 31, NEXT_ROWB)?;
    a.store(Width::Dword, 1, 31, WEIGHT_ROWB)?;
    a.load(Width::Dword, 1, 31, CUR_SET)?;
    a.mov_imm64(2, 1)?;
    a.eor_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, WEIGHT_SET)?;
    a.b(recorded)?;
    a.bind(cleared)?;
    a.store(Width::Dword, 31, 31, WEIGHT_PENDING)?;
    a.bind(recorded)?;
    // LOADSFR operands: page table, the set's TRF image chunks, Main copy.
    a.load(Width::Dword, 22, 31, BLOCK)?;
    a.load(Width::Dword, 1, 31, CUR_SET)?;
    a.mov_imm64(2, B_TRF_ALT - B_TRF)?;
    a.mul_reg64(1, 1, 2)?;
    a.add_imm64(28, 22, B_TRF as u16)?;
    a.add_reg64(28, 28, 1)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    // Variant v = own + 2·next + 4·(rows beyond 64).
    a.load(Width::Dword, 1, 31, PANEL_OWN)?;
    a.load(Width::Dword, 2, 31, PANEL_NEXT)?;
    a.lsl_imm64(2, 2, 1)?;
    a.orr_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.cmp_imm64(2, 64)?;
    a.mov_imm64(2, 4)?;
    a.mov_imm64(3, 0)?;
    a.csel64(2, 2, 3, Condition::Hi)?;
    a.orr_reg64(24, 1, 2)?;
    if parts {
        // The block's first panel runs the parts once.
        a.load(Width::Dword, 1, 31, PARTED)?;
        a.lsl_imm64(1, 1, 3)?;
        a.orr_reg64(24, 24, 1)?;
        a.store(Width::Dword, 31, 31, PARTED)?;
    }
    a.load(Width::Dword, 1, 31, FINAL_PENDING)?;
    a.lsl_imm64(1, 1, 4)?;
    a.orr_reg64(24, 24, 1)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, FINAL_PENDING)?;
    let submitted = a.label();
    // The second final transfer serves blocks of more than 64 rows alone.
    for variant in (0..32_usize).filter(|&variant| {
        (high || variant & 4 == 0) && (parts || variant & 8 == 0)
    }) {
        let skip = a.label();
        a.cmp_imm64(24, variant as u16)?;
        a.b_cond(Condition::Ne, skip)?;
        let steps = panel_steps(variant)?;
        if phases.is_some() {
            for (index, step) in steps.iter().enumerate() {
                let mut batch = preamble()?;
                batch.extend_from_slice(step);
                submit(a, &batch, panel_stall)?;
                phase_stop(a, phases, 12 + index as u64)?;
                phase_start(a, phases)?;
            }
        } else {
            // The batch runs while the core prepares the next panel; the
            // next submission waits for it to leave the queue.
            let mut batch = preamble()?;
            for step in &steps {
                batch.extend_from_slice(step);
            }
            submit_posted(a, &batch, panel_stall)?;
        }
        a.b(submitted)?;
        a.bind(skip)?;
    }
    a.bind(submitted)?;
    // Panel blocks P_BASE, P_BASE + P_STRIDE, P_THIRD in turn.
    a.load(Width::Dword, 1, 31, PARITY)?;
    a.mov_imm64(2, P_BASE + P_STRIDE)?;
    a.mov_imm64(3, P_THIRD)?;
    a.mov_imm64(4, P_BASE)?;
    a.cmp_reg64(1, 4)?;
    a.csel64(5, 2, 3, Condition::Eq)?;
    a.cmp_reg64(1, 3)?;
    a.csel64(1, 4, 5, Condition::Eq)?;
    a.store(Width::Dword, 1, 31, PARITY)?;
    phase_stop(a, phases, 10)?;
    a.load(Width::Dword, 1, 31, PANEL_N)?;
    a.mov_imm64(2, pes as u64)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, PANEL_BASE)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, PANEL_BASE)?;
    a.b(next_panel)?;
    a.bind(block_done)?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, ROW0)?;
    a.b(next_block)?;

    a.bind(finished)?;
    // The last panel's rows land before the call returns.
    let landed = a.label();
    a.load(Width::Dword, 1, 31, FINAL_PENDING)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, landed)?;
    let mut last = preamble()?;
    last.push((TucCommand::wait(false, 1, FINAL_TAG), empty));
    last.push((TucCommand::wait(false, 1, HIGH_TAG), empty));
    submit(a, &last, block_stall)?;
    a.store(Width::Dword, 31, 31, FINAL_PENDING)?;
    a.bind(landed)?;
    // Y in lead SCM: drop stale lines over the DMA-written rows.
    a.load(Width::Dword, 24, 31, Y_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.load(Width::Dword, 2, 31, Y_ROW)?;
    a.mul_reg64(9, 1, 2)?;
    cache_lines(a, 24, CacheOperation::Invalidate)?;
    a.b(done)?;

    // A stalled batch records the TUC head and tail in phase slot 4 (row
    // block) or 5 (panel) and returns the timeout status.
    for (label, index) in [(block_stall, 4_u64), (panel_stall, 5)] {
        a.bind(label)?;
        if let Some(base) = phases {
            a.mov_imm64(2, 0x0c00_0000)?;
            a.load(Width::Dword, 3, 2, 0x20)?;
            a.load(Width::Dword, 4, 2, 0x28)?;
            a.lsl_imm64(4, 4, 8)?;
            a.orr_reg64(3, 3, 4)?;
            a.mov_imm64(10, base + 16 * index)?;
            a.load(Width::Dword, 11, 10, 0)?;
            a.add_imm64(11, 11, 1)?;
            a.store(Width::Dword, 11, 10, 0)?;
            a.store(Width::Dword, 3, 10, 8)?;
            a.dc_civac(10)?;
            a.dsb_sy();
        }
        a.b(returned)?;
    }
    Ok(())
}
