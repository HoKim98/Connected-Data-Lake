//! K-group contraction: slices of one K group split K and the vector
//! route's group accumulator adds their partial packets.
//!
//! G consecutive slices (8 or 16) form a K group. Slice `G·g + j` holds the
//! `8E` weight channels of group g (E accumulator entries of eight MAC rows)
//! over K chunk j: the first `hi` slices of a group carry `u` 128-column
//! units, the others a shorter chunk of whole flits and zero columns up to
//! `u` units (`u − 1` units and one zero unit for K of whole units). Every
//! slice reads chunk j of each input row. The DPE output meets in the vector
//! route (Main route 11, VRU route mask G−1): the group accumulator adds the G
//! partial packets of one row and entry and delivers the sum to slice `G·g + t
//! mod G`, whose Commit writes it. One DMA gathers each row's channel groups
//! into slice `t mod G`; a second writes the rows into Y. The core builds
//! descriptors only. Every transfer of a batch carries its own DMA tag and
//! WAIT: a tag tracks one outstanding transfer.

use crate::compiler::isa::{
    Condition, Label, MainSfrImage, RngdAssembler, TucCommand, TucOperand,
    Width,
};
use crate::compiler::native_matrix::MatrixOutput;

use super::stationary::{
    self, Shape, clear_descriptor, destination_stride, fragment, fused, limit,
    slots, source_stride, tagged_slots,
};
use super::{
    CacheOperation, OUTPUTS, REGION, ROWS, SCALAR_BYTES, SLICE_WINDOW, W_BASE,
    W_STRIDE, X_BASE, X_STRIDE, Y_BASE, cache_lines, globalize, phase_start,
    phase_stop, preamble, publish_span, publish_span_register, region_address,
    submit, submit_posted,
};
use crate::consts::compiler::native_matmul::cross_slice::{
    B_MAIN_STEP, B_TRF, B_TRF_B, BLOCK_ROWS, COMMIT, COMMIT_ROWS, CUR_SET,
    FETCH_FLITS, FETCH_ROWS, FINAL_A, FINAL_D, FINAL_SPLIT, FLIT_COLUMNS,
    FRAG_W, FRAG_X, GATHER, GATHER_ROW, IMAGES, INPUT, ITER_ROWS, MAIN_BYTES,
    MAIN_COPY, MAX_BLOCK_ROWS, MAX_ENTRIES, NARROW, NEXT_BASE, NEXT_CHANNELS,
    NEXT_GROUPS, NEXT_POSTED, PANEL_BASE, PANEL_GROUPS, PE_CHANNELS, PIECE,
    POST_NEXT, R_FIN_A, R_FIN_B, R_GATHER, R_IN_A, R_IN_B, R_IN_Z, R_MAIN,
    R_W_A, R_W_B, R_W_Z, R_ZERO, ROW_GROUPS, ROW0, SET_BUFFER, SET_SLOTS,
    SET_TABLE, SL_FIN_A, SL_FIN_B, SL_GATHER, SL_IN_A, SL_IN_B, SL_IN_Z,
    SL_W_A, SL_W_B, SL_W_Z, SL_W2_A, SL_W2_B, SL_W2_Z, SLICE_CHANNELS,
    SLICE_STRIDE, TAIL_COLUMNS, UNIT, W_GROUP_STEP, WD_BASE, WD_BUFFER,
    WD_CHANNELS, WD_GROUPS, WD_SLOTS, WD_TABLE, WD_TAG, WEIGHTS, WEIGHTS_B,
    Y_ROW, ZERO_ADDRESS,
};
pub(super) use crate::consts::compiler::native_matmul::cross_slice::{
    FOLD, QUAD_CHANNELS, QUAD_FLIT_COLUMNS, QUAD_GROUP, QUAD_MAX_COLUMNS,
    QUAD_ROWS, ROUTE_ROWS, WEIGHT_TAG,
};
use crate::consts::compiler::native_matmul::cross_slice::{
    QUAD_ACCUMULATORS, QUAD_FEED, QUAD_HALF_CHANNELS, QUAD_LOG, QUAD_REGISTERS,
    QUAD_ROW_CHANNELS, RING_BASE, RING_TURNS,
};
use crate::consts::compiler::native_stream::RING;

/// K groups take the narrow widths under FORMS.
pub(super) fn narrow(forms: u8) -> bool {
    forms >> 5 == NARROW
}

/// Widths of whole eight-slice groups of 128-column units: every slice of a
/// group carries one chunk and no zero unit, and the slices hold one
/// eighth of each input row (`benchmarks/rngd-matmul-bodies-*`:
/// 64 rows of K = 1024, N = 896 take 26.5 µs against 39.0 µs stationary).
pub(super) fn whole_groups(columns: u64) -> bool {
    columns.is_multiple_of(8 * UNIT)
}

/// K chunks of one width: `group` slices per K group (`log` its log2); the
/// first `hi` slices carry `units` 128-column units, the others `short`
/// columns and zero columns up to the chunk; up to `entries` accumulator
/// entries per slice. A K of whole units gives the others `units − 1` units
/// and one zero unit; any other K of whole flits fills `hi` whole chunks
/// and spreads the rest evenly over the others.
#[derive(Copy, Clone)]
pub(super) struct Chunks {
    pub(super) group: u64,
    pub(super) log: u8,
    pub(super) units: u64,
    pub(super) hi: u64,
    pub(super) short: u64,
    pub(super) entries: u64,
    /// Short slices that carry `short` columns; the short slices past them
    /// hold zero columns alone.
    pub(super) data: u64,
    /// Columns of a whole chunk.
    pub(super) width: u64,
}

impl Chunks {
    /// Eight-slice groups whenever their chunks fit a slice, else sixteen:
    /// weight transfers from HBM run faster in long contiguous runs, so the
    /// widest chunks move in the fewest runs.
    pub(super) fn of(columns: u64, narrow: bool) -> Option<Self> {
        let least = if narrow || whole_groups(columns) {
            2 * UNIT
        } else {
            stationary::MAX_K + 1
        };
        if columns < least || !columns.is_multiple_of(FLIT_COLUMNS) {
            return None;
        }
        let total = columns.div_ceil(UNIT);
        [(8_u64, 3_u8), (16, 4)]
            .into_iter()
            .filter_map(|(group, log)| {
                let units = total.div_ceil(group);
                let fit = (16 / units).min(MAX_ENTRIES);
                let entries = if fit >= 2 { 1 << fit.ilog2() } else { 0 };
                if units * UNIT > stationary::MAX_K || entries < 2 {
                    return None;
                }
                if columns.is_multiple_of(UNIT) {
                    let hi = total - group * (units - 1);
                    return Some(Self {
                        group,
                        log,
                        units,
                        hi,
                        short: (units - 1) * UNIT,
                        entries,
                        data: group - hi,
                        width: units * UNIT,
                    });
                }
                let hi = columns / (units * UNIT);
                let (lo, rest) = (group - hi, columns - hi * units * UNIT);
                (rest % lo == 0 && (rest / lo) % FLIT_COLUMNS == 0).then_some(
                    Self {
                        group,
                        log,
                        units,
                        hi,
                        short: rest / lo,
                        entries,
                        data: lo,
                        width: units * UNIT,
                    },
                )
            })
            .next()
    }

    /// [`Self::of`] whose rest past the whole chunks lands in one short
    /// slice where an even spread gives each short slice fewer than
    /// [`TAIL_COLUMNS`] columns: every row then moves in fragments of the
    /// rest's bytes or more (K = 1088: four chunks of 256 columns and one
    /// of 64 over eight slices, 128-byte fragments in place of 32-byte
    /// ones).
    pub(super) fn of_tail(columns: u64) -> Option<Self> {
        let chunks = Self::of(columns, false)?;
        if columns.is_multiple_of(UNIT) || chunks.short >= TAIL_COLUMNS {
            return Some(chunks);
        }
        let rest = columns - chunks.hi * chunks.columns();
        (rest.is_multiple_of(FLIT_COLUMNS) && rest <= chunks.columns())
            .then_some(Self {
                short: rest,
                data: 1,
                ..chunks
            })
            .or(Some(chunks))
    }

    /// The leaves of the supplied tasks' square projections: eight slices
    /// a K group, each a chunk of K/8 columns in whole flits with no zero
    /// columns (the mid O projection Main `0xbc70` of
    /// `b0377e65585f5c0f9658b0978b5ddf50.edf`: K = 896 as eight leaves of
    /// 112 columns, `acc_info` L = 7, VRU route mask 7, log 3).
    pub(super) fn leaf(columns: u64) -> Option<Self> {
        let width = columns / 8;
        if !columns.is_multiple_of(8 * FLIT_COLUMNS)
            || width > stationary::MAX_K
        {
            return None;
        }
        let units = width.div_ceil(UNIT);
        let fit = (16 / units).min(MAX_ENTRIES);
        let entries = if fit >= 2 { 1 << fit.ilog2() } else { 0 };
        (entries >= 2).then_some(Self {
            group: 8,
            log: 3,
            units,
            hi: 8,
            short: 0,
            entries,
            data: 0,
            width,
        })
    }

    pub(super) fn lo(self) -> u64 {
        self.group - self.hi
    }

    pub(super) fn columns(self) -> u64 {
        self.width
    }

    pub(super) fn row_bytes(self) -> u64 {
        2 * self.columns()
    }

    pub(super) fn group_stride(self) -> u64 {
        self.group * SLICE_STRIDE
    }

    /// K groups of one fused PE.
    pub(super) fn groups(self) -> u64 {
        64 / self.group
    }

    /// Entry counts of the block, widest first.
    pub(super) fn entry_counts(self) -> Vec<u64> {
        let mut counts = Vec::new();
        let mut entries = self.entries;
        while entries >= 2 {
            counts.push(entries);
            entries /= 2;
        }
        counts
    }
}

/// Widths the K-group form takes: K a whole number of 128-column units in
/// 8 or 16 chunks of at most 1024 columns.
pub(super) fn admits(columns: u64, forms: u8) -> bool {
    Chunks::of(columns, narrow(forms)).is_some_and(|chunks| {
        Shape::with_entries(chunks.columns(), 2).is_some()
    })
}

/// Route-11 Main of one chunk width and entry count: the stationary DPE
/// walk, the group accumulator and a Commit of `rows / G` rows per slice.
/// Layout `stationary_forms` bits 5..7 pick the Main variant: 1 sets the
/// fetch network geometry of the supplied DPE Mains (`+0x59 = 8`), 2 routes
/// the reduce unit's cluster IO straight from its input, 3 commits each
/// slice's own packets through route 9, 4 runs route 11 with groups of one
/// slice, 5 sends rows `Q·d..Q·d+Q` to group ordinal d.
pub(super) fn main_template(
    shape: Shape,
    output: MatrixOutput,
    chunks: Chunks,
    variant: u8,
) -> Result<MainSfrImage, String> {
    let mut sfr = stationary::main_template(shape, output)?;
    if variant == 3 {
        return Ok(sfr);
    }
    sfr.set_u8(0x80, 11)?;
    if variant == 1 {
        sfr.set_u8(0x59, 8)?;
    }
    // VRU: IO ← DistributeChannel, GACC ← VRU, Reduce ← DataPath.
    sfr.set_u16(0x160, 0x0143)?;
    let entries = shape.entries as u16;
    let group = chunks.group as u16;
    let (mask, log, route) = match variant {
        4 => (0, 0, [(entries, 0_u16), (1, 0), (1, 0)]),
        5 => (
            (group - 1) as u8,
            chunks.log,
            [(entries, 0), (1, 0), (group, 1)],
        ),
        // Packet n = e + E·t of the group sum goes to group ordinal t mod G.
        _ => (
            (group - 1) as u8,
            chunks.log,
            [(entries, 0), (group, 1), (1, 0)],
        ),
    };
    sfr.set_u8(0x164, mask)?;
    sfr.set_u8(0x165, log)?;
    for axis in 0..8 {
        let (bound, stride) = route.get(axis).copied().unwrap_or((1, 0));
        sfr.set_u16(0x168 + 2 * axis, bound)?;
        sfr.set_u16(0x178 + 2 * axis, stride)?;
    }
    if variant == 2 {
        sfr.set_u32(0x1c8, 0x0005_0000)?;
    } else {
        // VRD Add ← cluster IO, cluster IO ← Add.
        sfr.set_u32(0x1c8, 0x0001_0005)?;
        sfr.set_u32(0x1e8, 0x0001_0002)?;
        sfr.set_u32(0x1ec, 0x00f0_0000)?;
    }
    // Logic, fixed-point, FP and clip stages pass the packet through.
    sfr.set_u32(0x250, 0x0060_0000)?;
    sfr.set_u32(0x2d0, 0x0005_0000)?;
    sfr.set_u32(0x338, 0x0060_0000)?;
    sfr.set_u32(0x3f8, 0x4000)?;
    Ok(sfr)
}

/// [`main_template`] whose group sums take `x · sigmoid(x)` on the
/// arithmetic unit on their way to Commit: the vector route and the unit
/// fields of the supplied MLP Main `0xfb50`
/// (`b0377e65585f5c0f9658b0978b5ddf50.edf`) past the group accumulator.
/// Each sum enters the FPU sigmoid and a register-file ring (SplitLayer
/// writer); Mul0 multiplies the sigmoid by the ring copy.
pub(super) fn activated_template(
    shape: Shape,
    output: MatrixOutput,
    chunks: Chunks,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output, chunks, 0)?;
    // VRU: IO ← VAU, GACC ← VRU, Reduce ← DataPath, Arithmetic ←
    // DistributeChannel.
    sfr.set_u16(0x160, 0x3145)?;
    sfr.set_u8(0x3f2, 1)?;
    sfr.set_u8(0x3f3, 1)?;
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

/// [`main_template`] whose group sums take the channel bias by the
/// arithmetic unit's Clip Add on their way to Commit: the vector route and
/// the Clip fields of the supplied projection Mains `0xabb8` and `0x13790`
/// past the group accumulator. Register-file rows from `row` hold the K
/// group's FP32 bias, one 32-byte row an accumulator entry; reader 0 reads
/// entry e's row for every packet of e, `rows` rows of packets a slice.
pub(super) fn biased_template(
    shape: Shape,
    output: MatrixOutput,
    chunks: Chunks,
    row: u64,
) -> Result<MainSfrImage, String> {
    let mut sfr = main_template(shape, output, chunks, 0)?;
    // VRU: IO ← VAU, GACC ← VRU, Reduce ← DataPath, Arithmetic ←
    // DistributeChannel.
    sfr.set_u16(0x160, 0x3145)?;
    // Clip Add takes reader 0's register-file operand.
    sfr.set_u32(0x3f8, 0x1004)?;
    sfr.set_u32(0x400, 0x0001_0003)?;
    sfr.set_u32(0x404, 0x00f0_0000)?;
    sfr.set_u8(0x448, 0x10)?; // reader 0: ClipAdd
    sfr.set_u8(0x450, 0x26)?; // reader 0: ContiguousRead, access unit 2
    sfr.set_u16(
        0x458,
        u16::try_from(32 * row).map_err(|_| "bias register-file row")?,
    )?;
    for (axis, (limit, stride)) in [(shape.entries as u16, 32_u16), (1, 0)]
        .into_iter()
        .enumerate()
    {
        sfr.set_u16(0x468 + 2 * axis, limit)?;
        sfr.set_u16(0x478 + 2 * axis, stride)?;
    }
    for axis in 2..8 {
        sfr.set_u16(0x468 + 2 * axis, 1)?;
    }
    Ok(sfr)
}

/// Route-11 Main of the quads pass: the fetch, DPE, Commit and vector
/// fields of the supplied MLP Mains `0xef00`/`0xf4e8` (UP) and, when
/// `activated`, `0xfb50`/`0x10078` (GATE · SiLU) of
/// `b0377e65585f5c0f9658b0978b5ddf50.edf`, over a K chunk of `columns`
/// columns, with the slice's 64 channels in its TRF and `quads` quads of
/// input rows by fetch. A fetch input holds four 16-byte vectors (two
/// 32-byte flits): the four rows of a quad at one K flit of eight columns.
/// Each DPE step reads eight register elements of one accumulator entry and
/// sums eight products against each vector (four accumulator columns);
/// entry `2·i0 + i1` adds the K flits of the chunk in K order and flushes
/// its four column packets together once its last accumulation runs, so
/// entry `2h + p` flushes `(h + 4p)`-th. The group accumulator adds the
/// four slices' packets; packet `c + 4k + 32q` (row c of quad q, the k-th
/// entry flushed) goes to group ordinal `k mod 4`, whose Commit writes it at
/// `4p·c + p·⌊k / 4⌋ + 16p·q` (p: the Commit packet bytes).
pub(super) fn quad_template(
    columns: u64,
    quads: u64,
    output: MatrixOutput,
    activated: bool,
) -> Result<MainSfrImage, String> {
    let small =
        |value: u64| u16::try_from(value).map_err(|_| "quad field exceeds u16");
    let wide = |value: u64| {
        i32::try_from(value).map_err(|_| "quad stride exceeds i32")
    };
    let flits = columns / QUAD_FLIT_COLUMNS;
    let row = 2 * columns;
    let mut sfr = MainSfrImage::zeroed();
    sfr.set_u32(0x0c, 0x80)?;
    for i in 0..8 {
        sfr.set_u8(0x10 + i, 0xff)?;
    }
    sfr.set_u32(0x18, INPUT as u32)?;
    sfr.set_u8(0x1c, 16)?;
    // [16-byte vector, the quad's rows, K flits, quads].
    for (axis, limit) in [1, QUAD_ROWS, flits, quads, 1, 1, 1, 1]
        .into_iter()
        .enumerate()
    {
        sfr.set_u16(0x20 + 2 * axis, small(limit)?)?;
    }
    for (axis, stride) in [16, row, 16, QUAD_ROWS * row].into_iter().enumerate()
    {
        sfr.set_i32(0x30 + 4 * axis, wide(stride)?)?;
    }
    sfr.set_u32(
        0x50,
        u32::try_from(QUAD_ROWS * flits * quads / 2)
            .map_err(|_| "quad flits exceed u32")?,
    )?;
    sfr.set_u16(0x54, 8)?;
    sfr.set_u8(0x59, 8)?;
    sfr.set_u8(0x5c, 1)?;
    sfr.set_u8(0x80, 11)?;
    for (i, v) in QUAD_FEED.into_iter().enumerate() {
        sfr.set_u8(0x90 + i, v)?;
    }
    // [entry slot pairs, slot halves, register blocks a row of four, the
    // four, quads].
    for (axis, limit) in
        [4, 2, flits / 4, 4, quads, 1, 1, 1].into_iter().enumerate()
    {
        sfr.set_u16(0xa0 + 2 * axis, small(limit)?)?;
    }
    for (axis, stride) in QUAD_REGISTERS.into_iter().enumerate() {
        sfr.set_i32(0xb0 + 4 * axis, stride)?;
    }
    for (axis, stride) in QUAD_ACCUMULATORS.into_iter().enumerate() {
        sfr.set_u16(0xd0 + 2 * axis, stride)?;
    }
    // Limit: the chunk's K flits; four columns; major.
    sfr.set_u32(0xe0, 0x1004_0000 | u32::from(small(flits)?))?;
    for (i, v) in [0, 3, 4, 8, 0, 0, 0, 0, 3, 3, 0, 0].into_iter().enumerate() {
        sfr.set_u8(0xe8 + i, v)?;
    }
    sfr.set_u32(0x108, COMMIT as u32)?;
    sfr.set_u8(0x10c, 32)?;
    let packet = match output {
        MatrixOutput::F32 => {
            sfr.set_u8(0x10d, 32)?;
            32
        }
        MatrixOutput::Bf16 => {
            sfr.set_u8(0x100, 1)?;
            sfr.set_u8(0x10d, 16)?;
            16
        }
    };
    for (axis, limit) in [4, 2, quads, 1, 1, 1, 1, 1].into_iter().enumerate() {
        sfr.set_u16(0x110 + 2 * axis, small(limit)?)?;
    }
    for (axis, stride) in
        [4 * packet, packet, 16 * packet].into_iter().enumerate()
    {
        sfr.set_i32(0x120 + 4 * axis, wide(stride)?)?;
    }
    for i in 0..32 {
        sfr.set_u8(0x140 + i, 0xff)?;
    }
    // VRU: IO ← DistributeChannel, GACC ← VRU, Reduce ← DataPath; packet n
    // to group ordinal ⌊n / 4⌋ mod 4.
    sfr.set_u16(0x160, 0x0143)?;
    sfr.set_u8(0x164, (QUAD_GROUP - 1) as u8)?;
    sfr.set_u8(0x165, QUAD_LOG)?;
    for (axis, (bound, stride)) in [(4, 0), (4, 1), (2 * quads, 0)]
        .into_iter()
        .chain(std::iter::repeat((1, 0)))
        .take(8)
        .enumerate()
    {
        sfr.set_u16(0x168 + 2 * axis, small(bound)?)?;
        sfr.set_u16(0x178 + 2 * axis, small(stride)?)?;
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
    if activated {
        // VRU: IO ← VAU, GACC ← VRU, Reduce ← DataPath, Arithmetic ←
        // DistributeChannel.
        sfr.set_u16(0x160, 0x3145)?;
        sfr.set_u8(0x3f2, 1)?;
        sfr.set_u8(0x3f3, 1)?;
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
        sfr.set_u16(0x460, RING_BASE)?;
        sfr.set_u16(0x462, RING_BASE)?;
        for indexer in [0x4e8_usize, 0x508] {
            for axis in 0..8 {
                sfr.set_u16(indexer + axis * 2, 1)?;
            }
            sfr.set_u16(indexer, RING as u16)?;
            sfr.set_u16(indexer + 2, RING_TURNS)?;
            sfr.set_u16(indexer + 16, 16)?;
        }
    }
    Ok(sfr)
}

/// The Sub image that loads a quads-pass slice's 64 channel rows of
/// `columns` BF16 at `base` into its TRF (EXEC `0x141`): MAC row m of
/// entry slot `2h + p` holds channel `m + QUAD_ROW_CHANNELS·h +
/// QUAD_HALF_CHANNELS·p`, register block `4a + b` holds K flit
/// `a + (kf/4)·b` of eight columns (kf the chunk's flits), two entry slots
/// a 32-byte register-file row.
pub(super) fn quad_trf_image(
    base: u32,
    columns: u64,
) -> Result<[u8; 256], String> {
    let small = |value: u64| {
        u16::try_from(value).map_err(|_| "quad TRF field exceeds u16")
    };
    let wide = |value: u64| {
        u32::try_from(value).map_err(|_| "quad TRF stride exceeds u32")
    };
    let flits = columns / QUAD_FLIT_COLUMNS;
    let row = 2 * columns;
    let mut trf = [0_u8; 256];
    let put16 = |bytes: &mut [u8; 256], at: usize, value: u16| {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put32 = |bytes: &mut [u8; 256], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put32(&mut trf, 0x00, base);
    // [8-byte words of a vector, row halves, rows of a block, K flits b,
    // K flits a, MAC rows].
    for (i, limit) in [2, 2, 4, 4, flits / 4, 8, 1, 1].into_iter().enumerate() {
        put16(&mut trf, 0x10 + 2 * i, small(limit)?);
    }
    for (i, stride) in [
        8,
        QUAD_HALF_CHANNELS * row,
        QUAD_ROW_CHANNELS * row,
        4 * flits,
        16,
        row,
    ]
    .into_iter()
    .enumerate()
    {
        put32(&mut trf, 0x20 + 4 * i, wide(stride)?);
    }
    let rows = 4 * flits;
    put16(&mut trf, 0x40, small(8 * rows)?);
    put16(&mut trf, 0x44, small(32 * rows)?);
    trf[0x49] = 6;
    trf[0x4c] = 1;
    trf[0x70] = 16;
    let geometry = 0x0010_0100_0000_0000_u64 | (8 << 2) | rows << 28;
    trf[0x80..0x88].copy_from_slice(&geometry.to_le_bytes());
    Ok(trf)
}

/// Main templates and TRF images of COLUMNS per entry count, widest first,
/// or `None` outside the form.
pub(super) fn block(
    a: &mut RngdAssembler,
    columns: u64,
    output: MatrixOutput,
    forms: u8,
) -> Result<Option<Label>, String> {
    if !admits(columns, forms) {
        return Ok(None);
    }
    let chunks = Chunks::of(columns, narrow(forms)).ok_or("K-group chunks")?;
    let counts = chunks.entry_counts();
    let mut data = vec![0_u8; B_MAIN_STEP as usize * counts.len()];
    for (index, &entries) in counts.iter().enumerate() {
        let shape = Shape::with_entries(chunks.columns(), entries)
            .ok_or("K-group shape")?;
        let at = B_MAIN_STEP as usize * index;
        data[at..][..MAIN_BYTES as usize].copy_from_slice(
            main_template(shape, output, chunks, forms >> 5)?.bytes(),
        );
        data[at + B_TRF as usize..][..256]
            .copy_from_slice(&stationary::trf_image(shape)?);
        data[at + B_TRF_B as usize..][..256].copy_from_slice(
            &stationary::trf_image_at(shape, WEIGHTS_B as u32)?,
        );
    }
    let entry = a.label();
    a.b(entry)?;
    let label = a.append_data_aligned(&data, 256)?;
    a.bind(entry)?;
    Ok(Some(label))
}

/// The whole-run fragment of a K or a chunk off the 128-column units: the
/// greatest common divisor of the whole and short chunk bytes, a multiple of
/// 32 bytes up to 8 KiB. Chunks of whole units keep the aligned 256-byte
/// fragments.
pub(super) fn runs(chunks: Chunks) -> Option<u64> {
    if chunks.short.is_multiple_of(UNIT)
        && chunks.columns().is_multiple_of(UNIT)
    {
        return None;
    }
    let (mut x, mut y) = (2 * chunks.columns(), 2 * chunks.short);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    (x % 32 == 0 && x <= 8192).then_some(x)
}

/// One descriptor axis value: a frame word or a constant.
#[derive(Copy, Clone)]
enum Value {
    Word(u32),
    Const(u64),
}

/// Axis INDEX of the descriptor at X22: BOUND with SOURCE and DESTINATION
/// byte strides. Uses X4..X6.
fn axis(
    a: &mut RngdAssembler,
    index: u32,
    bound: Value,
    source: Value,
    destination: Value,
) -> Result<(), String> {
    for (register, value) in [(4_u8, bound), (5, source), (6, destination)] {
        match value {
            Value::Word(word) => a.load(Width::Dword, register, 31, word)?,
            Value::Const(value) => a.mov_imm64(register, value)?,
        }
    }
    limit(a, index, 4)?;
    source_stride(a, index, 5)?;
    destination_stride(a, index, 6)
}

/// Axes 0 and 1 of the descriptor at X22: fragments of the frame word FRAG
/// covering BYTES. Uses X1, X3..X6.
fn fragments(
    a: &mut RngdAssembler,
    frag: u32,
    bytes: u64,
) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, frag)?;
    for index in 0..2 {
        source_stride(a, index, 1)?;
        destination_stride(a, index, 1)?;
    }
    a.mov_imm64(3, bytes)?;
    a.udiv_reg64(3, 3, 1)?;
    limit(a, 1, 3)
}

/// Axes 0 and 1 of the descriptor at X22: BYTES of zero fragments from a
/// stride-0 source. Uses X4..X6.
fn zero_fragments(a: &mut RngdAssembler, bytes: u64) -> Result<(), String> {
    let width = [256_u64, 128, 64, 32]
        .into_iter()
        .find(|width| bytes.is_multiple_of(*width))
        .unwrap_or(32);
    axis(
        a,
        0,
        Value::Const(1),
        Value::Const(width),
        Value::Const(width),
    )?;
    axis(
        a,
        1,
        Value::Const(bytes / width),
        Value::Const(0),
        Value::Const(width),
    )
}

/// Descriptor at region offset TABLE + 256·PE with SOURCE (X7) and
/// DESTINATION (X8) bases, globalized for fused PE PE. Uses X10, X22.
fn open(a: &mut RngdAssembler, table: u64, pe: usize) -> Result<(), String> {
    region_address(a, 22, table + 256 * pe as u64)?;
    clear_descriptor(a)?;
    globalize(a, 7, pe)?;
    globalize(a, 8, pe)?;
    a.store(Width::Dword, 7, 22, 0x10)?;
    a.store(Width::Dword, 8, 22, 0x18)
}

/// X7 = X_BASE + ROW0 · X_STRIDE + OFFSET.
fn input_row(a: &mut RngdAssembler, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, 7, 31, ROW0)?;
    a.load(Width::Dword, 1, 31, X_STRIDE)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, X_BASE)?;
    a.add_reg64(7, 7, 1)?;
    if offset > 0 {
        a.mov_imm64(1, offset)?;
        a.add_reg64(7, 7, 1)?;
    }
    Ok(())
}

/// X7 = W_BASE + (BASE + PE · CHANNELS) · W_STRIDE + OFFSET for the frame
/// words BASE and CHANNELS.
fn weight_row(
    a: &mut RngdAssembler,
    words: [u32; 2],
    pe: usize,
    offset: u64,
) -> Result<(), String> {
    let [base, channels] = words;
    a.load(Width::Dword, 7, 31, channels)?;
    a.mov_imm64(1, pe as u64)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, base)?;
    a.add_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, W_STRIDE)?;
    a.mul_reg64(7, 7, 1)?;
    a.load(Width::Dword, 1, 31, W_BASE)?;
    a.add_reg64(7, 7, 1)?;
    if offset > 0 {
        a.mov_imm64(1, offset)?;
        a.add_reg64(7, 7, 1)?;
    }
    Ok(())
}

/// X8 = SLICE_WINDOW + SLICE · SLICE_STRIDE + OFFSET.
fn slice_address(
    a: &mut RngdAssembler,
    slice: u64,
    offset: u64,
) -> Result<(), String> {
    a.mov_imm64(8, SLICE_WINDOW + slice * SLICE_STRIDE + offset)
}

/// Input descriptors of the row block: chunk j of each row into slices
/// `G·g + j` of every group: A for the `hi` whole chunks, B for the short
/// chunks and Z for their zero unit.
fn input_descriptors(
    a: &mut RngdAssembler,
    chunks: Chunks,
    pes: usize,
) -> Result<(), String> {
    let row = chunks.row_bytes();
    let groups = chunks.groups();
    let (hi, lo, units, short) =
        (chunks.hi, chunks.lo(), chunks.units, 2 * chunks.short);
    for pe in 0..pes {
        input_row(a, 0)?;
        slice_address(a, 0, INPUT)?;
        open(a, R_IN_A, pe)?;
        fragments(a, FRAG_X, units * 256)?;
        axis(
            a,
            2,
            Value::Word(BLOCK_ROWS),
            Value::Word(X_STRIDE),
            Value::Const(row),
        )?;
        axis(
            a,
            3,
            Value::Const(hi),
            Value::Const(row),
            Value::Const(SLICE_STRIDE),
        )?;
        axis(
            a,
            4,
            Value::Const(groups),
            Value::Const(0),
            Value::Const(chunks.group_stride()),
        )?;
        if lo > 0 && short > 0 {
            input_row(a, hi * row)?;
            slice_address(a, hi, INPUT)?;
            open(a, R_IN_B, pe)?;
            fragments(a, FRAG_X, short)?;
            axis(
                a,
                2,
                Value::Word(BLOCK_ROWS),
                Value::Word(X_STRIDE),
                Value::Const(row),
            )?;
            axis(
                a,
                3,
                Value::Const(lo),
                Value::Const(short),
                Value::Const(SLICE_STRIDE),
            )?;
            axis(
                a,
                4,
                Value::Const(groups),
                Value::Const(0),
                Value::Const(chunks.group_stride()),
            )?;
        }
        if lo > 0 {
            // Zero input columns past K: the MAC evaluates 0 × NaN as NaN, so
            // both factors of the padding carry zero.
            a.load(Width::Dword, 7, 31, ZERO_ADDRESS)?;
            slice_address(a, hi, INPUT + short)?;
            open(a, R_IN_Z, pe)?;
            zero_fragments(a, row - short)?;
            axis(
                a,
                2,
                Value::Word(BLOCK_ROWS),
                Value::Const(0),
                Value::Const(row),
            )?;
            axis(
                a,
                3,
                Value::Const(lo),
                Value::Const(0),
                Value::Const(SLICE_STRIDE),
            )?;
            axis(
                a,
                4,
                Value::Const(groups),
                Value::Const(0),
                Value::Const(chunks.group_stride()),
            )?;
        }
    }
    region_address(a, 22, R_IN_A)?;
    publish_span(a, 22, R_W_A - R_IN_A)?;
    region_address(a, 22, R_IN_Z)?;
    publish_span(a, 22, 256 * pes as u64)?;
    slots(a, R_IN_A, SL_IN_A, pes, None)?;
    if lo > 0 && short > 0 {
        tagged_slots(a, R_IN_B, SL_IN_B, pes, None, 1)?;
    }
    if lo > 0 {
        tagged_slots(a, R_IN_Z, SL_IN_Z, pes, None, 2)?;
    }
    Ok(())
}

/// Body of the weight descriptor routine (entered by `bl`, returns through
/// X30): one panel's weight descriptors into the buffer set the WD_* frame
/// words name, for the panel words WD_BASE, WD_CHANNELS and WD_GROUPS: the
/// PE's channel groups (A whole chunks, B short chunks, Z their zero unit).
/// Tags 3..5 for buffer A, 6..8 for buffer B. Uses X1..X10, X22.
fn weight_routine(
    a: &mut RngdAssembler,
    chunks: Chunks,
    pes: usize,
) -> Result<(), String> {
    let row = chunks.row_bytes();
    let (hi, lo, units, short) =
        (chunks.hi, chunks.lo(), chunks.units, 2 * chunks.short);
    let gs = chunks.group_stride();
    let tables = [R_W_A, R_W_B, R_W_Z];
    let table_slots = [SL_W_A, SL_W_B, SL_W_Z];
    // X8 = SLICE_WINDOW + SLICE · SLICE_STRIDE + OFFSET in the set's buffer.
    let set_slice = |a: &mut RngdAssembler,
                     slice: u64,
                     offset: u64|
     -> Result<(), String> {
        slice_address(a, slice, WEIGHTS + offset)?;
        a.load(Width::Dword, 1, 31, WD_BUFFER)?;
        a.add_reg64(8, 8, 1)
    };
    // `open` on the set's table.
    let set_open =
        |a: &mut RngdAssembler, table: u64, pe: usize| -> Result<(), String> {
            region_address(a, 22, table + 256 * pe as u64)?;
            a.load(Width::Dword, 1, 31, WD_TABLE)?;
            a.add_reg64(22, 22, 1)?;
            clear_descriptor(a)?;
            globalize(a, 7, pe)?;
            globalize(a, 8, pe)?;
            a.store(Width::Dword, 7, 22, 0x10)?;
            a.store(Width::Dword, 8, 22, 0x18)
        };
    a.load(Width::Dword, 9, 31, W_STRIDE)?;
    a.load(Width::Dword, 1, 31, SLICE_CHANNELS)?;
    a.mul_reg64(9, 9, 1)?;
    a.store(Width::Dword, 9, 31, W_GROUP_STEP)?;
    for pe in 0..pes {
        weight_row(a, [WD_BASE, WD_CHANNELS], pe, 0)?;
        set_slice(a, 0, 0)?;
        set_open(a, tables[0], pe)?;
        fragments(a, FRAG_W, units * 256)?;
        axis(
            a,
            2,
            Value::Word(SLICE_CHANNELS),
            Value::Word(W_STRIDE),
            Value::Const(row),
        )?;
        axis(
            a,
            3,
            Value::Const(hi),
            Value::Const(row),
            Value::Const(SLICE_STRIDE),
        )?;
        axis(
            a,
            4,
            Value::Word(WD_GROUPS),
            Value::Word(W_GROUP_STEP),
            Value::Const(gs),
        )?;
        if lo > 0 && short > 0 {
            weight_row(a, [WD_BASE, WD_CHANNELS], pe, hi * row)?;
            set_slice(a, hi, 0)?;
            set_open(a, tables[1], pe)?;
            fragments(a, FRAG_W, short)?;
            axis(
                a,
                2,
                Value::Word(SLICE_CHANNELS),
                Value::Word(W_STRIDE),
                Value::Const(row),
            )?;
            axis(
                a,
                3,
                Value::Const(lo),
                Value::Const(short),
                Value::Const(SLICE_STRIDE),
            )?;
            axis(
                a,
                4,
                Value::Word(WD_GROUPS),
                Value::Word(W_GROUP_STEP),
                Value::Const(gs),
            )?;
        }
        if lo > 0 {
            a.load(Width::Dword, 7, 31, ZERO_ADDRESS)?;
            set_slice(a, hi, short)?;
            set_open(a, tables[2], pe)?;
            zero_fragments(a, row - short)?;
            axis(
                a,
                2,
                Value::Word(SLICE_CHANNELS),
                Value::Const(0),
                Value::Const(row),
            )?;
            axis(
                a,
                3,
                Value::Const(lo),
                Value::Const(0),
                Value::Const(SLICE_STRIDE),
            )?;
            axis(
                a,
                4,
                Value::Word(WD_GROUPS),
                Value::Const(0),
                Value::Const(gs),
            )?;
        }
    }
    for (index, &table) in tables.iter().enumerate() {
        region_address(a, 22, table)?;
        a.load(Width::Dword, 1, 31, WD_TABLE)?;
        a.add_reg64(22, 22, 1)?;
        publish_span(a, 22, 256 * pes as u64)?;
        // Slot words at SP + WD_SLOTS + table_slots[index] + 8·pe.
        a.load(Width::Dword, 9, 31, WD_SLOTS)?;
        a.add_imm64(10, 31, 0)?;
        a.add_reg64(9, 9, 10)?;
        for pe in 0..super::MAX_PES {
            if pe >= pes {
                a.mov_imm64(1, super::EMPTY_SLOT)?;
                a.store(
                    Width::Dword,
                    1,
                    9,
                    table_slots[index] + 8 * pe as u32,
                )?;
                continue;
            }
            region_address(a, 22, table + 256 * pe as u64)?;
            a.load(Width::Dword, 1, 31, WD_TABLE)?;
            a.add_reg64(22, 22, 1)?;
            globalize(a, 22, pe)?;
            a.mov_imm64(1, (WEIGHT_TAG + index as u64) << 40)?;
            a.orr_reg64(22, 22, 1)?;
            a.load(Width::Dword, 1, 31, WD_TAG)?;
            a.add_reg64(22, 22, 1)?;
            a.store(Width::Dword, 22, 9, table_slots[index] + 8 * pe as u32)?;
        }
    }
    a.ret(30)
}

/// Weight descriptors of the panel words WORDS into buffer set X1 (0 or 1)
/// through the routine at ROUTINE. Uses X1..X10, X22, X30.
fn call_weights(
    a: &mut RngdAssembler,
    routine: Label,
    words: [u32; 3],
) -> Result<(), String> {
    for (offset, scale) in [
        (WD_BUFFER, SET_BUFFER),
        (WD_TABLE, SET_TABLE),
        (WD_SLOTS, SET_SLOTS),
        (WD_TAG, 3 << 40),
    ] {
        a.mov_imm64(2, scale)?;
        a.mul_reg64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, offset)?;
    }
    for (from, to) in words.into_iter().zip([WD_BASE, WD_CHANNELS, WD_GROUPS]) {
        a.load(Width::Dword, 2, 31, from)?;
        a.store(Width::Dword, 2, 31, to)?;
    }
    a.bl(routine)
}

/// Output descriptors of the current panel: the gather into slice
/// `t mod G` and the final Y rows.
fn output_descriptors(
    a: &mut RngdAssembler,
    chunks: Chunks,
    element: super::ElementSource,
    pes: usize,
) -> Result<(), String> {
    let group = chunks.group;
    let gs = chunks.group_stride();
    for pe in 0..pes {
        // Gather: group g's piece of row t = G·b + d, held by slice G·g + d at
        // COMMIT + piece·b, lands in slice d at GATHER + RB·b + piece·g.
        slice_address(a, 0, COMMIT)?;
        a.mov_reg64(7, 8)?;
        slice_address(a, 0, GATHER)?;
        open(a, R_GATHER, pe)?;
        axis(
            a,
            0,
            Value::Const(1),
            Value::Word(PIECE),
            Value::Word(PIECE),
        )?;
        axis(
            a,
            1,
            Value::Word(PANEL_GROUPS),
            Value::Const(gs),
            Value::Word(PIECE),
        )?;
        axis(
            a,
            2,
            Value::Word(ROW_GROUPS),
            Value::Word(PIECE),
            Value::Word(GATHER_ROW),
        )?;
        axis(
            a,
            3,
            Value::Const(group),
            Value::Const(SLICE_STRIDE),
            Value::Const(SLICE_STRIDE),
        )?;
        // Final: slice d's gathered rows into Y rows ROW0 + G·b + d.
        for (table, second) in [(R_FIN_A, false), (R_FIN_B, true)] {
            let skip = a.label();
            if second {
                a.load(Width::Dword, 1, 31, FINAL_SPLIT)?;
                a.cmp_imm64(1, 0)?;
                a.b_cond(Condition::Eq, skip)?;
            }
            // X24 = Y + (ROW0 + G·first) · Y_ROW + channel base · element.
            a.load(Width::Dword, 1, 31, ROW0)?;
            if second {
                a.load(Width::Dword, 2, 31, FINAL_A)?;
                a.lsl_imm64(2, 2, chunks.log)?;
                a.add_reg64(1, 1, 2)?;
            }
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.mul_reg64(1, 1, 2)?;
            a.load(Width::Dword, 2, 31, PE_CHANNELS)?;
            a.mov_imm64(3, pe as u64)?;
            a.mul_reg64(2, 2, 3)?;
            a.load(Width::Dword, 3, 31, PANEL_BASE)?;
            a.add_reg64(2, 2, 3)?;
            element.load(a, 3)?;
            a.mul_reg64(2, 2, 3)?;
            a.add_reg64(1, 1, 2)?;
            a.load(Width::Dword, 2, 31, Y_BASE)?;
            a.add_reg64(24, 2, 1)?;
            // Source: slice 0's gathered rows from row group `first`.
            slice_address(a, 0, GATHER)?;
            if second {
                a.load(Width::Dword, 1, 31, FINAL_A)?;
                a.load(Width::Dword, 2, 31, GATHER_ROW)?;
                a.mul_reg64(1, 1, 2)?;
                a.add_reg64(8, 8, 1)?;
            }
            a.mov_reg64(7, 8)?;
            a.mov_reg64(8, 24)?;
            open(a, table, pe)?;
            // Fragment: the whole gathered row, or the widest that divides
            // the destination, the gathered row and Y's row pitch.
            a.load(Width::Dword, 2, 31, Y_ROW)?;
            a.orr_reg64(2, 2, 24)?;
            a.load(Width::Dword, 3, 31, GATHER_ROW)?;
            stationary::run_fragment(a)?;
            for index in 0..2 {
                source_stride(a, index, 1)?;
                destination_stride(a, index, 1)?;
            }
            a.load(Width::Dword, 3, 31, GATHER_ROW)?;
            a.udiv_reg64(3, 3, 1)?;
            limit(a, 1, 3)?;
            a.load(Width::Dword, 6, 31, Y_ROW)?;
            a.lsl_imm64(6, 6, chunks.log)?;
            a.load(Width::Dword, 5, 31, GATHER_ROW)?;
            if second {
                a.mov_imm64(4, 1)?;
            } else {
                a.load(Width::Dword, 4, 31, FINAL_A)?;
            }
            limit(a, 2, 4)?;
            source_stride(a, 2, 5)?;
            destination_stride(a, 2, 6)?;
            if second {
                a.load(Width::Dword, 4, 31, BLOCK_ROWS)?;
                a.mov_imm64(5, group - 1)?;
                a.and_reg64(4, 4, 5)?;
            } else {
                a.load(Width::Dword, 4, 31, FINAL_D)?;
            }
            a.mov_imm64(5, SLICE_STRIDE)?;
            a.load(Width::Dword, 6, 31, Y_ROW)?;
            limit(a, 3, 4)?;
            source_stride(a, 3, 5)?;
            destination_stride(a, 3, 6)?;
            a.bind(skip)?;
        }
    }
    region_address(a, 22, R_GATHER)?;
    publish_span(a, 22, R_IN_Z - R_GATHER)?;
    slots(a, R_GATHER, SL_GATHER, pes, None)?;
    slots(a, R_FIN_A, SL_FIN_A, pes, None)?;
    tagged_slots(a, R_FIN_B, SL_FIN_B, pes, None, 1)
}

/// K-group schedule for COLUMNS. Entry: X22 names the width's block. Calls
/// outside the shape and alignment continue at RESIDENT with X21 intact.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(super) fn emit(
    a: &mut RngdAssembler,
    columns: u64,
    element: super::ElementSource,
    pes: usize,
    forms: u8,
    fill: Label,
    resident: Label,
    done: Label,
    returned: Label,
    phases: Option<u64>,
) -> Result<(), String> {
    let variant = forms >> 5;
    // Commit rows per slice (padded rows or row groups) and the VRU axis
    // that carries the per-block count.
    let padded_commit = matches!(variant, 3 | 4);
    let route_axis = match variant {
        3 => None,
        4 | 5 => Some(0x16a_u32),
        _ => Some(ROUTE_ROWS),
    };
    let chunks = Chunks::of(columns, narrow(forms)).ok_or("K-group chunks")?;
    let counts = chunks.entry_counts();
    let (group, log) = (chunks.group, chunks.log);
    let flits_per_entry = chunks.columns() / 16;
    // Admission: 32-byte bases and strides, and whole slices of an entry
    // count per fused PE: the widest entry count whose channels divide each
    // PE's share takes the call (X21 its Main and TRF images).
    let reject = a.label();
    let admitted = a.label();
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
    for (index, &entries) in counts.iter().enumerate() {
        let next = a.label();
        a.mov_imm64(2, 8 * entries * pes as u64)?;
        a.load(Width::Dword, 1, 31, OUTPUTS)?;
        a.udiv_reg64(3, 1, 2)?;
        a.mul_reg64(3, 3, 2)?;
        a.cmp_reg64(3, 1)?;
        a.b_cond(Condition::Ne, next)?;
        a.mov_imm64(1, 8 * entries)?;
        a.store(Width::Dword, 1, 31, SLICE_CHANNELS)?;
        // A piece: `entries` packets of eight elements.
        element.load(a, 1)?;
        a.lsl_imm64(1, 1, 3)?;
        a.mov_imm64(4, entries)?;
        a.mul_reg64(1, 1, 4)?;
        a.store(Width::Dword, 1, 31, PIECE)?;
        a.mov_imm64(21, B_MAIN_STEP * index as u64)?;
        a.add_reg64(21, 22, 21)?;
        a.b(admitted)?;
        a.bind(next)?;
    }
    a.bind(reject)?;
    a.b(resident)?;
    a.bind(admitted)?;
    phase_start(a, phases)?;
    a.add_imm64(1, 31, SCALAR_BYTES as u16)?;
    a.add_imm64(1, 1, 255)?;
    a.lsr_imm64(1, 1, 8)?;
    a.lsl_imm64(1, 1, 8)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    // Main copy of the chosen entry count (X21) for the per-block row
    // counts; the TRF image stays in the block.
    region_address(a, 23, R_MAIN)?;
    a.store(Width::Dword, 23, 31, MAIN_COPY)?;
    a.mov_reg64(1, 21)?;
    a.mov_reg64(2, 23)?;
    a.mov_imm64(3, MAIN_BYTES.div_ceil(8))?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    a.store(Width::Dword, 21, 31, IMAGES)?;
    a.store(Width::Dword, 31, 31, CUR_SET)?;
    // 256 zero bytes fill the K columns past each short chunk.
    region_address(a, 24, R_ZERO)?;
    a.store(Width::Dword, 24, 31, ZERO_ADDRESS)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 24, offset)?;
    }
    publish_span(a, 24, 256)?;
    // Fragments: 256 bytes for 256-byte bases and row strides. A K off the
    // 128-column units moves whole 32-byte-aligned runs: the largest piece
    // that divides both the whole and the short chunk (admission keeps the
    // bases and strides on 32-byte boundaries).
    let run = runs(chunks);
    for (base, stride, word) in
        [(X_BASE, X_STRIDE, FRAG_X), (W_BASE, W_STRIDE, FRAG_W)]
    {
        match run {
            Some(bytes) => a.mov_imm64(1, bytes)?,
            None => {
                a.load(Width::Dword, 2, 31, base)?;
                a.load(Width::Dword, 3, 31, stride)?;
                a.orr_reg64(2, 2, 3)?;
                a.mov_imm64(3, 256)?;
                fragment(a)?;
            }
        }
        a.store(Width::Dword, 1, 31, word)?;
    }
    a.load(Width::Dword, 1, 31, OUTPUTS)?;
    element.load(a, 2)?;
    a.mul_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, Y_ROW)?;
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
    phase_stop(a, phases, 8)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_tag = |tag: u64| (TucCommand::wait(false, 1, tag as u16), empty);
    let (short, zero) = (chunks.lo() > 0 && chunks.short > 0, chunks.lo() > 0);
    // Weight transfers of buffer SET (tags 3..5) and their WAITs.
    let weight_slots = |set: usize| {
        if set == 0 {
            [SL_W_A, SL_W_B, SL_W_Z]
        } else {
            [SL_W2_A, SL_W2_B, SL_W2_Z]
        }
    };
    let weights = |set: usize| {
        let [whole, part, fill] = weight_slots(set);
        let mut steps = vec![(dma, fused(whole))];
        if short {
            steps.push((dma, fused(part)));
        }
        if zero {
            steps.push((dma, fused(fill)));
        }
        steps
    };
    let weight_waits = |set: usize| {
        let tag = WEIGHT_TAG + 3 * set as u64;
        let mut steps = vec![wait_tag(tag)];
        if short {
            steps.push(wait_tag(tag + 1));
        }
        if zero {
            steps.push(wait_tag(tag + 2));
        }
        steps
    };
    // First batches of a row block, posted: the first panel's weights
    // (buffer SET) as soon as their descriptors exist, then the block's
    // inputs and, with NEXT, the second panel's weights (the other buffer),
    // in this order on each PE's DMA queue.
    let weights_batch =
        |set: usize| -> Result<Vec<(TucCommand, [TucOperand; 4])>, String> {
            let mut batch = preamble()?;
            batch.extend(weights(set));
            Ok(batch)
        };
    let input_batch =
        |set: usize,
         next: bool|
         -> Result<Vec<(TucCommand, [TucOperand; 4])>, String> {
            let mut batch = preamble()?;
            batch.push((dma, fused(SL_IN_A)));
            if short {
                batch.push((dma, fused(SL_IN_B)));
            }
            if zero {
                batch.push((dma, fused(SL_IN_Z)));
            }
            if next {
                batch.extend(weights(1 - set));
            }
            Ok(batch)
        };
    // Panel batch of buffer SET: its weights arrive, the next panel's
    // weights (NEXT) start into the other buffer, then TRF, the block's
    // inputs, DPE and route, gather and final rows (SPLIT: the short last
    // row group too).
    let panel_steps = |set: usize,
                       next: bool,
                       split: bool|
     -> [Vec<(TucCommand, [TucOperand; 4])>; 5] {
        let mut weights_step = weight_waits(set);
        if next {
            weights_step.extend(weights(1 - set));
        }
        let mut trf = Vec::new();
        for register in 5..=8 {
            trf.push((
                op4,
                [TucOperand::Register(register), imm(0), imm(0), imm(0)],
            ));
        }
        trf.extend([
            (TucCommand::execute(true, 0, 0x141), empty),
            (TucCommand::wait(true, 0, 0), empty),
        ]);
        let mut main = vec![wait_tag(0)];
        if short {
            main.push(wait_tag(1));
        }
        if zero {
            main.push(wait_tag(2));
        }
        main.extend([
            (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
            (TucCommand::execute(false, 0, 0x2f), empty),
            (TucCommand::wait(false, 0, 0), empty),
        ]);
        let gather = vec![(dma, fused(SL_GATHER)), wait_tag(0)];
        let mut finals = vec![(dma, fused(SL_FIN_A))];
        if split {
            finals.push((dma, fused(SL_FIN_B)));
        }
        finals.push(wait_tag(0));
        if split {
            finals.push(wait_tag(1));
        }
        [weights_step, trf, main, gather, finals]
    };
    // Panel shape at frame word BASE: channels per PE (CHANNELS) and channel
    // groups (GROUPS). Uses X1..X4.
    let panel_shape = |a: &mut RngdAssembler,
                       base: u32,
                       channels: u32,
                       groups: u32|
     -> Result<(), String> {
        a.load(Width::Dword, 1, 31, base)?;
        a.load(Width::Dword, 2, 31, OUTPUTS)?;
        a.sub_reg64(2, 2, 1)?;
        a.mov_imm64(3, pes as u64)?;
        a.udiv_reg64(2, 2, 3)?;
        a.load(Width::Dword, 3, 31, SLICE_CHANNELS)?;
        a.mov_imm64(4, chunks.groups())?;
        a.mul_reg64(3, 3, 4)?;
        a.cmp_reg64(2, 3)?;
        a.csel64(2, 2, 3, Condition::Cc)?;
        a.store(Width::Dword, 2, 31, channels)?;
        a.load(Width::Dword, 4, 31, SLICE_CHANNELS)?;
        a.udiv_reg64(3, 2, 4)?;
        a.store(Width::Dword, 3, 31, groups)
    };
    // Branch on frame word CUR_SET: SET 0 code, then SET 1 code.

    let (weights_entry, routine_end) = (a.label(), a.label());
    a.b(routine_end)?;
    a.bind(weights_entry)?;
    weight_routine(a, chunks, pes)?;
    a.bind(routine_end)?;

    let next_block = a.label();
    let finished = a.label();
    a.store(Width::Dword, 31, 31, ROW0)?;
    a.bind(next_block)?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, ROWS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    phase_start(a, phases)?;
    a.sub_reg64(2, 2, 1)?;
    a.mov_imm64(3, MAX_BLOCK_ROWS)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?;
    a.store(Width::Dword, 2, 31, BLOCK_ROWS)?;
    // Padded rows: whole row groups of G.
    a.add_imm64(3, 2, (group - 1) as u16)?;
    a.lsr_imm64(3, 3, log)?;
    a.store(Width::Dword, 3, 31, ROW_GROUPS)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.lsl_imm64(5, 3, log)?;
    a.store(
        Width::Half,
        if padded_commit { 5 } else { 3 },
        23,
        COMMIT_ROWS,
    )?;
    if let Some(route) = route_axis {
        a.store(Width::Half, if variant == 4 { 5 } else { 3 }, 23, route)?;
    }
    a.lsl_imm64(3, 3, log)?;
    a.store(Width::Half, 3, 23, FETCH_ROWS)?;
    a.store(Width::Half, 3, 23, ITER_ROWS)?;
    // Fetch flits per row: E entries of K/16 flits each.
    a.load(Width::Dword, 4, 31, SLICE_CHANNELS)?;
    a.lsr_imm64(4, 4, 3)?;
    a.mov_imm64(5, flits_per_entry)?;
    a.mul_reg64(4, 4, 5)?;
    a.mul_reg64(4, 4, 3)?;
    a.store(Width::Word, 4, 23, FETCH_FLITS)?;
    publish_span(a, 23, MAIN_BYTES)?;
    // Final rows: G·b + d for b < FINAL_A, d < FINAL_D, then (FINAL_SPLIT)
    // the remaining BLOCK_ROWS mod G rows of row group FINAL_A.
    let (whole, written) = (a.label(), a.label());
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.lsr_imm64(1, 2, log)?;
    a.mov_imm64(3, group - 1)?;
    a.and_reg64(3, 2, 3)?;
    a.store(Width::Dword, 31, 31, FINAL_SPLIT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, whole)?;
    a.mov_imm64(1, 1)?;
    a.b(written)?;
    a.bind(whole)?;
    a.store(Width::Dword, 3, 31, FINAL_SPLIT)?;
    a.mov_imm64(3, group)?;
    a.bind(written)?;
    a.store(Width::Dword, 1, 31, FINAL_A)?;
    a.store(Width::Dword, 3, 31, FINAL_D)?;
    // The first panel and, when the block has one, the second: their
    // weights and the block's inputs start in one posted batch.
    a.store(Width::Dword, 31, 31, PANEL_BASE)?;
    panel_shape(a, PANEL_BASE, PE_CHANNELS, PANEL_GROUPS)?;
    let (single, shaped) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, PE_CHANNELS)?;
    a.mov_imm64(2, pes as u64)?;
    a.mul_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, NEXT_BASE)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, single)?;
    panel_shape(a, NEXT_BASE, NEXT_CHANNELS, NEXT_GROUPS)?;
    a.b(shaped)?;
    a.bind(single)?;
    a.store(Width::Dword, 31, 31, NEXT_CHANNELS)?;
    a.bind(shaped)?;
    // Panel batches complete before the next block, so each block starts
    // in buffer A.
    a.store(Width::Dword, 31, 31, CUR_SET)?;
    a.adr(29, fill)?;
    a.mov_imm64(1, 0)?;
    call_weights(a, weights_entry, [PANEL_BASE, PE_CHANNELS, PANEL_GROUPS])?;
    submit_posted(a, &weights_batch(0)?, returned)?;
    let (alone, described, posted) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 1, 31, NEXT_CHANNELS)?;
    a.cmp_imm64(1, 0)?;
    a.mov_imm64(1, 1)?;
    a.csel64(1, 1, 31, Condition::Ne)?;
    a.store(Width::Dword, 1, 31, NEXT_POSTED)?;
    a.b_cond(Condition::Eq, described)?;
    a.mov_imm64(1, 1)?;
    call_weights(a, weights_entry, [NEXT_BASE, NEXT_CHANNELS, NEXT_GROUPS])?;
    a.bind(described)?;
    input_descriptors(a, chunks, pes)?;
    a.adr(29, fill)?;
    a.load(Width::Dword, 1, 31, NEXT_POSTED)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, alone)?;
    submit_posted(a, &input_batch(0, true)?, returned)?;
    a.b(posted)?;
    a.bind(alone)?;
    submit_posted(a, &input_batch(0, false)?, returned)?;
    a.bind(posted)?;
    phase_stop(a, phases, 9)?;

    // Panels of up to `groups · 8E` channels per fused PE.
    let next_panel = a.label();
    let block_done = a.label();
    a.bind(next_panel)?;
    phase_start(a, phases)?;
    a.load(Width::Dword, 3, 31, PANEL_GROUPS)?;
    a.load(Width::Dword, 4, 31, PIECE)?;
    a.mul_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, GATHER_ROW)?;
    output_descriptors(a, chunks, element, pes)?;
    // The next panel of the block: shape and weights into the other buffer,
    // unless the block's first batch started them.
    let (no_next, next_ready, started) = (a.label(), a.label(), a.label());
    a.store(Width::Dword, 31, 31, POST_NEXT)?;
    a.load(Width::Dword, 1, 31, NEXT_POSTED)?;
    a.store(Width::Dword, 31, 31, NEXT_POSTED)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, started)?;
    a.load(Width::Dword, 1, 31, PE_CHANNELS)?;
    a.mov_imm64(2, pes as u64)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, PANEL_BASE)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, NEXT_BASE)?;
    a.load(Width::Dword, 2, 31, OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, no_next)?;
    panel_shape(a, NEXT_BASE, NEXT_CHANNELS, NEXT_GROUPS)?;
    a.load(Width::Dword, 1, 31, CUR_SET)?;
    a.mov_imm64(2, 1)?;
    a.eor_reg64(1, 1, 2)?;
    call_weights(a, weights_entry, [NEXT_BASE, NEXT_CHANNELS, NEXT_GROUPS])?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, POST_NEXT)?;
    a.b(next_ready)?;
    a.bind(no_next)?;
    a.store(Width::Dword, 31, 31, NEXT_CHANNELS)?;
    a.bind(started)?;
    a.bind(next_ready)?;
    // Batch variant: buffer, next weights, short last row group.
    a.adr(29, fill)?;
    a.load(Width::Dword, 23, 31, MAIN_COPY)?;
    a.load(Width::Dword, 1, 31, IMAGES)?;
    a.load(Width::Dword, 2, 31, CUR_SET)?;
    a.mov_imm64(3, B_TRF_B - B_TRF)?;
    a.mul_reg64(3, 2, 3)?;
    a.add_reg64(1, 1, 3)?;
    a.add_imm64(28, 1, B_TRF as u16)?;
    a.load(Width::Dword, 3, 31, POST_NEXT)?;
    a.cmp_imm64(3, 0)?;
    a.mov_imm64(3, 2)?;
    a.csel64(3, 3, 31, Condition::Ne)?;
    a.orr_reg64(24, 2, 3)?;
    a.load(Width::Dword, 3, 31, FINAL_SPLIT)?;
    a.cmp_imm64(3, 0)?;
    a.mov_imm64(3, 4)?;
    a.csel64(3, 3, 31, Condition::Ne)?;
    a.orr_reg64(24, 24, 3)?;
    let submitted = a.label();
    for variant_index in 0..8_usize {
        let skip = a.label();
        a.cmp_imm64(24, variant_index as u16)?;
        a.b_cond(Condition::Ne, skip)?;
        let steps = panel_steps(
            variant_index & 1,
            variant_index & 2 != 0,
            variant_index & 4 != 0,
        );
        if phases.is_some() {
            phase_stop(a, phases, 11)?;
            phase_start(a, phases)?;
            for (index, step) in steps.iter().enumerate() {
                let mut batch = preamble()?;
                batch.extend_from_slice(step);
                submit(a, &batch, returned)?;
                phase_stop(a, phases, 12 + index as u64)?;
                phase_start(a, phases)?;
            }
        } else {
            let mut batch = preamble()?;
            for step in &steps {
                batch.extend_from_slice(step);
            }
            submit(a, &batch, returned)?;
        }
        a.b(submitted)?;
        a.bind(skip)?;
    }
    a.bind(submitted)?;
    phase_stop(a, phases, 10)?;
    // Advance: the next panel in the other buffer.
    a.load(Width::Dword, 1, 31, NEXT_CHANNELS)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, block_done)?;
    for (from, to) in [
        (NEXT_BASE, PANEL_BASE),
        (NEXT_CHANNELS, PE_CHANNELS),
        (NEXT_GROUPS, PANEL_GROUPS),
    ] {
        a.load(Width::Dword, 1, 31, from)?;
        a.store(Width::Dword, 1, 31, to)?;
    }
    a.load(Width::Dword, 1, 31, CUR_SET)?;
    a.mov_imm64(2, 1)?;
    a.eor_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, CUR_SET)?;
    a.b(next_panel)?;
    a.bind(block_done)?;
    a.load(Width::Dword, 1, 31, ROW0)?;
    a.load(Width::Dword, 2, 31, BLOCK_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, ROW0)?;
    a.b(next_block)?;

    a.bind(finished)?;
    // Y in lead SCM: drop stale lines over the DMA-written rows.
    a.load(Width::Dword, 24, 31, Y_BASE)?;
    a.mov_imm64(1, SLICE_WINDOW)?;
    a.cmp_reg64(24, 1)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Dword, 1, 31, ROWS)?;
    a.load(Width::Dword, 2, 31, Y_ROW)?;
    a.mul_reg64(9, 1, 2)?;
    cache_lines(a, 24, CacheOperation::Invalidate)?;
    a.b(done)
}
