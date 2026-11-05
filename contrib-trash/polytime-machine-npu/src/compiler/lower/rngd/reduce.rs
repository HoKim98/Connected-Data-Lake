//! Row reductions on the vector units: `Softmax`, `Normalize`, `Reduce`,
//! `TopK`, `Scan` and `Rotate` rows as static command schedules.
//!
//! Each program reads one row's form ([`Form`]: operation kind, ranks,
//! extents, strides, encodings, attributes) and compiles it into unit
//! commands: tensor DMA descriptors move the rows from HBM into slice SRAM
//! and back, LOADSFR places the Main images, EXEC runs them on the vector
//! units of the fused PEs, WAIT orders every step on its EXEC ID or DMA tag.
//! Every loop bound, address and stride resolves here; the operand
//! addresses resolve at entry ([`Address`]).
//!
//! # Layout
//!
//! The rows of a form are its operand's outer axes; the innermost axis is
//! the row. A group of `G` slices (a power of two) holds `r` rows: slice `m`
//! of the group holds columns `[m·W/G, (m+1)·W/G)` of each, row after row,
//! and the statistics fold over the group through the VRU. `G` grows until
//! the regions fit SRAM; rows past one pass run in blocks. A vector flit is
//! eight FP32 lanes: eight consecutive columns of one row (BF16 and Bool8
//! widen at fetch).
//!
//! A row statistic (maximum, total, mean, inverse deviation, first column)
//! comes from a route-2 Main whose reduce unit folds each row's 4-lane units
//! (`0x25`: `(x0 + x3) + (x1 + x2)` per unit, the units added in row order)
//! and whose compaction keeps the row's final value: eight rows a vector
//! register-file row. Later Mains read a row's statistic by broadcast (one
//! FP32 per row, every access of the row) and eight rows' statistics as one
//! flit by contiguous read. Element-wise combinations of two runs take the
//! alternating-run Main: 16-flit chunks of the two runs enter in turn, the
//! first chunk writes the register file, the second reads it.
//!
//! | Row | Mains |
//! |---|---|
//! | `Softmax` | maximum (`Mul0` scale), exponential total (`FMA` x − max, `Exp`), probabilities (`FPU` ÷ total, BF16 cast); masks add by the alternating run (a Bool8 mask converts to FP32 `0`/`-3.4e38` by `Int8` fetch and `FXP` add and product); a sink adds `exp(sink − max)` to each total; the soft-cap runs `2cap·(σ(2x/cap) − ½)` first |
//! | `Normalize` | the widest group: RMS: square total ÷ width and `Clip` + ε/G on every slice ahead of the group sum, an 8-byte cell a row into SRAM; `FPU` √, `Div` 1/x of the cells into the register file, a row a statistic; `Mul0` × inverse, `Mul1` × gain; a shift by `FMA`, gains past the register file by the alternating run. Layer and group: mean, centred run, square total ÷ width, inverse, products. A residual sum returns to HBM first |
//! | `Reduce` | Sum, Mean, Max, Min, sum of squares; Any and All of Bool8 (`IntMax`, `IntMin`); ArgMax and ArgMin: the extreme, the Branch unit's sentinel where `d > 0`, column labels ORed in, `IntMin` |
//! | `TopK` | BF16 rows of at most `TOPK_WIDTH` columns, k at most `TOPK_KEPT`: the supplied rank composition (score and column packed, ordered keys, every key's saturating differences, the route-14 count of the positive ones, the tag and keep compactions of the ranks below k, the score and column halves), one row a slice, Main0 and Main1 in turn; sorted, each rank less r and a route-14 select of the word of rank r in place of the compactions; other rows: k rounds of the maximum, its first column and that cell's removal |
//! | `Scan` | log-step prefixes: rows in slots behind (ahead of) an identity span, each slot within one 2 KiB block; pass `s` copies every row from `s` elements back (ahead) by DMA and combines the two runs by the alternating run; longer rows move into lanes (column `j` flit `j`) by one-word fragments |
//! | `Rotate` | split-half pairs: rows, rows with swapped halves, `[cos | cos]` and `[−sin | sin]` runs by DMA; two products and their sum by the alternating run; columns past the rotary width copy |
//!
//! The device rules these schedules keep, and their measurements:
//! `contrib/polytime-machine-npu/docs/furiosa/rngd/VECTOR_REDUCTIONS.md`.

use polyasm_format::{executable::Opcode, operator::Encoding};

use crate::compiler::{
    device::sram_page_table,
    isa::{MainSfrImage, TucCommand},
    native_stream::compare_word,
};

use super::rows::{Address, Cell, Dma, EMPTY_DMA, Form, Unit, View};
use crate::consts::compiler::lower::rngd::reduce::{
    ADD, AND, AT_AND, AT_DIV, AT_EXP, AT_FMA, AT_FPU, AT_FXP_ADD, AT_FXP_MUL,
    AT_MUL0, AT_MUL1, AT_OR, AT_XOR, BRANCH_COUNT16, BRANCH_GREATER, BROADCAST,
    CHUNK, CONTIGUOUS, COUNT_MODE, COUNT_TENSOR, DIV, EXP, EXP_OP, FILE_ROWS,
    FLIP_MODE, FLOAT_ADD, FLOAT_MAX, FLOAT_MIN, FLOOR, FMA, FPU, FXP_ADD_WRAP,
    FXP_MUL_OP, INT_MAX, INT_MIN, KEEP, LANE_ROWS, LIMIT, LN, MAIN,
    MAX_FRAGMENT, MUL, MUL0, MUL1, NARROW_WIDTH, NEG_INFINITY, OR, PAGE_TABLE,
    PAIR_CHUNKS, PAIR_ROWS, POS_INFINITY, READ_FMA, READ_FPU, READ_FXP_ADD,
    READ_FXP_MUL, READ_MUL0, READ_MUL1, READ_OR, SATURATING_SUB, SIGMOID,
    SLICE_STRIDE, SLICE_WINDOW, SQRT, SUB, SUB_OP, TAG, TAG_READ, TAG_WRITE,
    TOPK_KEPT, TOPK_WIDTH, VECTOR, VECTOR_FILE, VECTOR_TAGS, VECTOR_TENSOR,
    XOR,
};
pub(crate) use crate::consts::compiler::lower::rngd::reduce::{
    PROGRAMS, SLICES, SRAM_BYTES,
};

/// A unit's mode word with the scalar operand: operation `op`, operand
/// pair `arg` (0 stream·scalar, 1 stream·stream, 2 scalar·stream).
const fn scalar(op: u64, arg: u64) -> u64 {
    0xf000_0100 | arg << 4 | op
}
/// A unit's mode word with the register-file operand.
const fn file(op: u64) -> u64 {
    0x00f0_0000_0001_0000 | op
}

/// How a Main fetches a run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Load {
    /// 32-byte flits of eight FP32.
    F32,
    /// 16-byte flits of eight BF16 widened to FP32.
    Bf16,
    /// 8-byte flits of eight bytes widened to 32-bit integers.
    Int8,
}

impl Load {
    fn of(encoding: Encoding) -> Option<Self> {
        match encoding {
            Encoding::F32 => Some(Self::F32),
            Encoding::Bf16 => Some(Self::Bf16),
            _ => None,
        }
    }

    fn flit(self) -> u64 {
        match self {
            Self::F32 => 32,
            Self::Bf16 => 16,
            Self::Int8 => 8,
        }
    }

    fn conversion(self) -> u32 {
        match self {
            Self::F32 => 0x80,
            Self::Bf16 => 0x0008_0080,
            Self::Int8 => 0x0004_0080,
        }
    }
}

/// How a Main commits a flit: FP32, or rounded to BF16.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Store {
    F32,
    Bf16,
}

impl Store {
    fn of(encoding: Encoding) -> Option<Self> {
        match encoding {
            Encoding::F32 => Some(Self::F32),
            Encoding::Bf16 => Some(Self::Bf16),
            _ => None,
        }
    }

    fn flit(self) -> u64 {
        match self {
            Self::F32 => 32,
            Self::Bf16 => 16,
        }
    }
}

/// One Main image under construction.
#[derive(Clone)]
pub(crate) struct Main(MainSfrImage);

impl Main {
    /// A vector Main of `route` (10 commits to SRAM, 2 writes the
    /// register file) with every unit passing its input on.
    fn new(route: u8) -> Result<Self, String> {
        let mut m = MainSfrImage::zeroed();
        for offset in 0x10..0x18 {
            m.set_u8(offset, 0xff)?;
        }
        for axis in 0..8 {
            m.set_u16(0x20 + 2 * axis, 1)?;
        }
        m.set_u32(0x0c, 0x80)?;
        m.set_u8(0x59, 8)?;
        m.set_u8(0x5c, 1)?;
        m.set_u8(0x80, route)?;
        // Vector route: IO ← VAU, Arithmetic ← DataPath; every cluster passes.
        m.set_u16(0x160, 0x1005)?;
        m.set_u8(0x164, 0xff)?;
        m.set_u32(0x1c8, 0x0005_0000)?;
        m.set_u32(0x250, 0x0060_0000)?;
        m.set_u32(0x2d0, 0x0005_0000)?;
        m.set_u32(0x338, 0x0060_0000)?;
        m.set_u32(0x3f8, 0x4000)?;
        m.set_u8(0x3f2, 1)?;
        if route == 10 {
            m.set_u8(0x3f3, 1)?;
        }
        Ok(Self(m))
    }

    /// The fetch of `flits` flits from `base`, `axes` (limit, byte stride)
    /// innermost first, their limits' product the flit count.
    fn fetch(
        &mut self,
        base: u64,
        load: Load,
        axes: &[(u64, i64)],
    ) -> Result<(), String> {
        let m = &mut self.0;
        m.set_u32(0x0c, load.conversion())?;
        m.set_u32(0x18, u32::try_from(base).map_err(|_| "fetch base")?)?;
        m.set_u8(0x1c, load.flit() as u8)?;
        if axes.len() > 8 {
            return Err(String::from("fetch axes"));
        }
        let mut flits = 1_u64;
        for (axis, &(limit, stride)) in axes.iter().enumerate() {
            m.set_u16(
                0x20 + 2 * axis,
                u16::try_from(limit).map_err(|_| "fetch limit")?,
            )?;
            m.set_i32(
                0x30 + 4 * axis,
                i32::try_from(stride).map_err(|_| "fetch stride")?,
            )?;
            flits *= limit;
        }
        m.set_u32(0x50, u32::try_from(flits).map_err(|_| "fetch flits")?)?;
        m.set_u16(0x54, (load.flit() / 4) as u16)
    }

    /// A dense fetch of `flits` flits from `base`.
    fn fetch_run(
        &mut self,
        base: u64,
        load: Load,
        flits: u64,
    ) -> Result<(), String> {
        let axes = split(flits, load.flit() as i64)?;
        self.fetch(base, load, &axes)
    }

    /// The commit of flits at `base`, `axes` (limit, byte stride).
    fn commit(
        &mut self,
        base: u64,
        store: Store,
        axes: &[(u64, i64)],
    ) -> Result<(), String> {
        let m = &mut self.0;
        m.set_u32(0x108, u32::try_from(base).map_err(|_| "commit base")?)?;
        let width = store.flit() as u8;
        for axis in 0..8 {
            m.set_u16(0x110 + 2 * axis, 1)?;
        }
        m.set_u8(0x10c, width)?;
        m.set_u8(0x10d, width)?;
        if axes.len() > 8 {
            return Err(String::from("commit axes"));
        }
        for (axis, &(limit, stride)) in axes.iter().enumerate() {
            m.set_u16(
                0x110 + 2 * axis,
                u16::try_from(limit).map_err(|_| "commit limit")?,
            )?;
            m.set_i32(
                0x120 + 4 * axis,
                i32::try_from(stride).map_err(|_| "commit stride")?,
            )?;
        }
        for offset in 0x140..0x160 {
            m.set_u8(offset, 0xff)?;
        }
        if store == Store::Bf16 {
            m.set_u16(0x1c2, 0x16)?;
        }
        Ok(())
    }

    /// A dense commit of `flits` flits at `base`.
    fn commit_run(
        &mut self,
        base: u64,
        store: Store,
        flits: u64,
    ) -> Result<(), String> {
        let axes = split(flits, store.flit() as i64)?;
        self.commit(base, store, &axes)
    }

    /// The FP cluster route: `chain` in order from the cluster input, the
    /// last unit to the cluster output.
    fn chain(&mut self, chain: &[usize]) -> Result<(), String> {
        let mut word = 0_u32;
        let mut previous = 6_u32;
        for &unit in chain {
            word |= previous << (4 * unit);
            previous = unit as u32 + 1;
        }
        self.0.set_u32(0x338, word | previous << 20)
    }

    /// One unit's mode word.
    fn mode(&mut self, at: usize, mode: u64) -> Result<(), String> {
        self.0.set_u32(at, mode as u32)?;
        self.0.set_u32(at + 4, (mode >> 32) as u32)
    }

    /// One unit's mode word and its first scalar.
    fn unit(&mut self, at: usize, mode: u64, value: u32) -> Result<(), String> {
        self.mode(at, mode)?;
        self.0.set_u32(at + 8, value)
    }

    /// The FXP cluster route: `chain` (Add 0, Lshift 1, Mul 2, Rshift 3) in
    /// order from the cluster input.
    fn fixed(&mut self, chain: &[usize]) -> Result<(), String> {
        let mut word = 0_u32;
        let mut previous = 5_u32;
        for &unit in chain {
            word |= previous << (4 * unit);
            previous = unit as u32 + 1;
        }
        self.0.set_u32(0x2d0, word | previous << 16)
    }

    /// The Logic cluster route: `chain` (AND 0, OR 1, XOR 2, Lshift 3,
    /// Rshift 4) in order from the cluster input.
    fn logic(&mut self, chain: &[usize]) -> Result<(), String> {
        let mut word = 0_u32;
        let mut previous = 6_u32;
        for &unit in chain {
            word |= previous << (4 * unit);
            previous = unit as u32 + 1;
        }
        self.0.set_u32(0x250, word | previous << 20)
    }

    /// Reduce each row of `accesses` 4-lane units with `op` from `seed`,
    /// over `rows` rows; compaction keeps each row's final value.
    fn reduce(
        &mut self,
        op: u32,
        accesses: u64,
        rows: u64,
        seed: u32,
    ) -> Result<(), String> {
        let m = &mut self.0;
        let accesses =
            u16::try_from(accesses).map_err(|_| "reduce accesses")?;
        m.set_u16(0x1c0, 0x0112)?;
        m.set_u32(0x3b0, 0x0125 | op << 16 | op << 20)?;
        m.set_u16(0x3b3, accesses)?;
        m.set_u32(0x3b8, seed)?;
        m.set_u32(0x3bc, seed)?;
        for axis in 0..8 {
            m.set_u16(0x3c0 + 2 * axis, 1)?;
        }
        m.set_u16(0x3c0, accesses)?;
        m.set_u16(0x3c2, u16::try_from(rows).map_err(|_| "reduce rows")?)?;
        m.set_u8(0x3d1, 1)
    }

    /// Fold each row's reduce result over the `2^log` slices of its group
    /// (VRU) with the reduce row operation `op`; every slice of the group
    /// takes the folded value.
    fn group(&mut self, op: u32, log: u8) -> Result<(), String> {
        if log == 0 {
            return Ok(());
        }
        let m = &mut self.0;
        m.set_u16(0x160, 0x1543)?;
        m.set_u8(0x164, 0)?;
        m.set_u8(0x165, log)?;
        // VRD Add, Max, Min selectors and modes (float 2, integer 1 or 3).
        let (route, at, mode) = match op {
            FLOAT_ADD => (0x0001_0005, 0x1e8, 2),
            FLOAT_MAX => (0x0002_0050, 0x200, 2),
            FLOAT_MIN => (0x0003_0500, 0x218, 2),
            INT_MAX => (0x0002_0050, 0x200, 1),
            INT_MIN => (0x0003_0500, 0x218, 1),
            _ => (0x0001_0005, 0x1e8, 3),
        };
        m.set_u32(0x1c8, route)?;
        m.set_u32(at, 0x0001_0000 | mode)?;
        m.set_u32(at + 4, 0x00f0_0000)
    }

    /// Register-file reader `index` (0..5) feeding `module` with `op` from
    /// byte `base`, its indexer `limits` and `strides` innermost first.
    fn reader(
        &mut self,
        index: usize,
        module: u8,
        op: u8,
        base: u64,
        limits: &[u64],
        strides: &[i64],
    ) -> Result<(), String> {
        let m = &mut self.0;
        m.set_u8(0x448 + index, module)?;
        m.set_u8(0x450 + index, op)?;
        m.set_u16(
            0x458 + 2 * index,
            u16::try_from(base).map_err(|_| "reader base")?,
        )?;
        let at = 0x468 + 32 * index;
        for axis in 0..8 {
            m.set_u16(at + 2 * axis, 1)?;
            m.set_u16(at + 16 + 2 * axis, 0)?;
        }
        for (axis, &limit) in limits.iter().enumerate() {
            m.set_u16(
                at + 2 * axis,
                u16::try_from(limit).map_err(|_| "reader limit")?,
            )?;
        }
        for (axis, &stride) in strides.iter().enumerate() {
            m.set_u16(
                at + 16 + 2 * axis,
                i16::try_from(stride).map_err(|_| "reader stride")? as u16,
            )?;
        }
        Ok(())
    }

    /// Reader `index` reads one FP32 per row at `base` + 4·row for every
    /// access of the row: `rows` rows of `flits` flits.
    fn per_row(
        &mut self,
        index: usize,
        module: u8,
        base: u64,
        flits: u64,
        rows: u64,
    ) -> Result<(), String> {
        self.reader(
            index,
            module,
            BROADCAST,
            base,
            &[2, flits, rows],
            &[0, 0, 4],
        )
    }

    /// Reader `index` reads eight rows' values as one flit: flit `f` reads
    /// the 32 bytes at `base` + 32·f.
    fn per_lane(
        &mut self,
        index: usize,
        module: u8,
        base: u64,
        flits: u64,
    ) -> Result<(), String> {
        self.reader(index, module, CONTIGUOUS, base, &[2, flits], &[16, 32])
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        self.0.bytes().to_vec()
    }
}

/// Axes of a dense run of `count` steps of `step` bytes, each limit at most
/// [`LIMIT`].
fn split(count: u64, step: i64) -> Result<Vec<(u64, i64)>, String> {
    if count <= LIMIT {
        return Ok(vec![(count, step)]);
    }
    let inner = (2..=LIMIT)
        .rev()
        .find(|f| count.is_multiple_of(*f) && count / f <= LIMIT)
        .ok_or_else(|| format!("{count} steps exceed every two-axis split"))?;
    Ok(vec![(inner, step), (count / inner, step * inner as i64)])
}

/// What an alternating-run Main computes of its two runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pair {
    /// Clip AddF.
    Add,
    /// FMA MulF.
    Mul,
    /// Clip MaxF.
    Max,
    /// Clip MinF.
    Min,
    /// Logic OR of the 32-bit words.
    Or,
}

/// The alternating-run Mains: `chunks` chunks of 16 flits of the runs at
/// `first` and `second` enter `op` in turn; the second run's results commit
/// at `target`; one Main for each [`PAIR_CHUNKS`] chunks.
fn pair(
    op: Pair,
    load: Load,
    first: u64,
    second: u64,
    target: u64,
    store: Store,
    chunks: u64,
) -> Result<Vec<Main>, String> {
    (0..chunks.div_ceil(PAIR_CHUNKS))
        .map(|piece| {
            let flits = piece * PAIR_CHUNKS * CHUNK;
            pair_piece(
                op,
                load,
                first + flits * load.flit(),
                second + flits * load.flit(),
                target + flits * store.flit(),
                store,
                (chunks - piece * PAIR_CHUNKS).min(PAIR_CHUNKS),
            )
        })
        .collect()
}

fn pair_piece(
    op: Pair,
    load: Load,
    first: u64,
    second: u64,
    target: u64,
    store: Store,
    chunks: u64,
) -> Result<Main, String> {
    let mut main = Main::new(10)?;
    let flit = load.flit() as i64;
    let chunks16 = u16::try_from(chunks).map_err(|_| "pair chunks")?;
    {
        let m = &mut main.0;
        m.set_u32(0x0c, load.conversion())?;
        m.set_u32(0x18, u32::try_from(first).map_err(|_| "pair base")?)?;
        m.set_u8(0x1c, flit as u8)?;
        m.set_u16(0x22, CHUNK as u16)?;
        m.set_u16(0x24, 2)?;
        m.set_u16(0x26, chunks16)?;
        m.set_i32(0x30, flit as i32)?;
        m.set_i32(0x34, flit as i32)?;
        m.set_i32(
            0x38,
            i32::try_from(second as i64 - first as i64)
                .map_err(|_| "pair run distance")?,
        )?;
        m.set_i32(0x3c, (flit * CHUNK as i64) as i32)?;
        m.set_u32(
            0x50,
            u32::try_from(2 * CHUNK * chunks).map_err(|_| "pair flits")?,
        )?;
        m.set_u16(0x54, (flit / 4) as u16)?;
    }
    main.commit(target, store, &[(CHUNK * chunks, store.flit() as i64)])?;
    let m = &mut main.0;
    // Compaction keeps the second run's flits (ID 8, mask 8).
    m.set_u16(0x1c0, 0x8821)?;
    m.set_u32(0x230, BRANCH_COUNT16 as u32)?;
    m.set_u16(0x24e, 0x8002)?;
    m.set_u8(0x454, 0x23)?;
    m.set_u8(0x455, 0x02)?;
    // Reader 4 and writer 5 hold the chunk in rows past the statistics.
    m.set_u16(0x460, (32 * PAIR_ROWS) as u16)?;
    m.set_u16(0x462, (32 * PAIR_ROWS) as u16)?;
    for indexer in [0x4e8_usize, 0x508] {
        for axis in 0..8 {
            m.set_u16(indexer + 2 * axis, 1)?;
        }
        m.set_u16(indexer + 2, chunks16)?;
    }
    if op == Pair::Or {
        // Logic OR with the register-file chunk, one 32-byte access a flit.
        m.set_u32(0x250, 0x0020_0060)?;
        m.set_u32(AT_OR, 0x0002_0021)?;
        m.set_u32(AT_OR + 4, 0x0088_0000)?;
        m.set_u8(0x44c, READ_OR)?;
        m.set_u8(0x44d, READ_OR)?;
        for indexer in [0x4e8_usize, 0x508] {
            m.set_u16(indexer, CHUNK as u16)?;
            m.set_u16(indexer + 16, 32)?;
        }
    } else if op != Pair::Mul {
        // Clip Add, Max or Min with the register-file chunk, FP32 (op 3).
        let (route, at, module, code) = match op {
            Pair::Max => (0x2040, 0x418, 0x11, 3),
            Pair::Min => (0x3400, 0x430, 0x12, 3),
            _ => (0x1004, 0x400, 0x10, 3),
        };
        m.set_u32(0x3f8, route)?;
        m.set_u32(at, 0x0002_0020 | code)?;
        m.set_u32(at + 4, 0x0088_0000)?;
        m.set_u8(0x44c, module)?;
        m.set_u8(0x44d, module)?;
        for indexer in [0x4e8_usize, 0x508] {
            m.set_u16(indexer, CHUNK as u16)?;
            m.set_u16(indexer + 16, 32)?;
        }
    } else {
        m.set_u32(0x338, 0x0010_0006)?;
        m.set_u32(0x340, 0x0002_0023)?;
        m.set_u32(0x344, 0x0088_0000)?;
        m.set_u8(0x44c, 0x0a)?;
        m.set_u8(0x44d, 0x0a)?;
        for indexer in [0x4e8_usize, 0x508] {
            m.set_u16(indexer, 2 * CHUNK as u16)?;
            m.set_u16(indexer + 16, 16)?;
        }
    }
    Ok(main)
}

// ---------------------------------------------------------------------------
// Schedules
// ---------------------------------------------------------------------------

/// One end of a transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum At {
    /// An operand byte or any address the entry resolves.
    Address(Address),
    /// Byte `offset` of the schedule's constant `index`.
    Constant(usize, i64),
    /// Byte `offset` of the schedule's scratch span `index` (linear memory).
    Scratch(usize, i64),
}

impl At {
    fn sram(slice: u64, offset: u64) -> Self {
        Self::Address(Address::zero(
            SLICE_WINDOW + slice * SLICE_STRIDE + offset,
        ))
    }

    fn offset(self, bytes: i64) -> Self {
        match self {
            Self::Address(at) => Self::Address(at.offset(bytes)),
            Self::Constant(k, at) => Self::Constant(k, at + bytes),
            Self::Scratch(k, at) => Self::Scratch(k, at + bytes),
        }
    }
}

/// One tensor DMA descriptor: axis 0 the fragment both ends hold
/// contiguous, then loop axes (limit, source stride, destination stride)
/// innermost first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transfer {
    pub(crate) source: At,
    pub(crate) destination: At,
    pub(crate) fragment: u64,
    pub(crate) axes: Vec<(u64, u64, u64)>,
}

impl Transfer {
    fn dma(
        &self,
        source: Address,
        destination: Address,
    ) -> Result<Dma, String> {
        if self.axes.len() > 7 {
            return Err(format!("{} loop axes exceed seven", self.axes.len()));
        }
        let mut limits = [1_u16; 8];
        let mut sources = [0_i32; 8];
        let mut destinations = [0_i32; 8];
        let fragment = i32::try_from(self.fragment).map_err(|_| "fragment")?;
        sources[0] = fragment;
        destinations[0] = fragment;
        for (axis, &(limit, s, d)) in self.axes.iter().enumerate() {
            limits[axis + 1] =
                u16::try_from(limit).map_err(|_| "transfer limit")?;
            sources[axis + 1] =
                u32::try_from(s).map_err(|_| "transfer source stride")? as i32;
            destinations[axis + 1] = u32::try_from(d)
                .map_err(|_| "transfer destination stride")?
                as i32;
        }
        Ok(Dma::direct(
            source,
            limits,
            sources,
            destination,
            limits,
            destinations,
        ))
    }
}

/// One command of a schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// LOADSFR of block `block` into the SFR at `target`.
    Load {
        block: usize,
        target: u64,
    },
    /// IMM2SFR of a 19-bit literal into the SFR byte at `target`.
    Immediate {
        target: u64,
        literal: u32,
    },
    /// SETSFR of `value`, `bytes` wide, at `target`.
    Set {
        target: u64,
        bytes: u64,
        value: u64,
    },
    Exec(u16),
    /// EXEC of Main context `main` (its image at `MAIN + main · 0x800`) on
    /// `mask`.
    ExecMain(u8, u16),
    /// EXEC of the Sub context on `mask`, and its WAIT.
    Sub(u16),
    /// The register-file load (opcode 13): `bytes` of each slice's SRAM at
    /// `source` into rows `[row, row + rows)` on the `2^log` slices of the
    /// fused PEs.
    Vrf {
        source: u64,
        bytes: u64,
        row: u64,
        rows: u64,
        log: u32,
    },
    /// WAIT on the Sub context: the register-file load ahead is done.
    VrfWait,
    /// WAIT on selector 0 (EXEC ID) or 1 (DMA tag).
    Wait(u8, u16),
    /// DMA_W of up to four transfers, slot `p` read by fused PE `p`.
    Dma {
        slots: [Option<usize>; 4],
        tag: u8,
    },
}

/// One row's static schedule: blocks of the PE-local text (Main images,
/// Sub pieces, the page table), transfers, constants of linear memory, and
/// the commands in order.
#[derive(Clone, Debug, Default)]
pub(crate) struct Plan {
    pub(crate) name: &'static str,
    pub(crate) blocks: Vec<Vec<u8>>,
    pub(crate) transfers: Vec<Transfer>,
    pub(crate) constants: Vec<Vec<u8>>,
    /// Bytes of each scratch span.
    pub(crate) scratch: Vec<u64>,
    pub(crate) commands: Vec<Command>,
    /// Main images the schedule runs.
    pub(crate) mains: usize,
    /// The Main context [`Self::run_next`] loads next, whether its EXEC
    /// ahead still runs, and whether a register-file load waits for its
    /// WAIT.
    context: u8,
    running: bool,
    filing: bool,
}

impl Plan {
    fn new(name: &'static str) -> Self {
        let mut plan = Self {
            name,
            ..Self::default()
        };
        let page = plan.block(&sram_page_table());
        plan.commands.push(Command::Immediate {
            target: 0xff_0030,
            literal: 1,
        });
        plan.commands.push(Command::Load {
            block: page,
            target: PAGE_TABLE,
        });
        plan.commands.push(Command::Immediate {
            target: PAGE_TABLE,
            literal: 128,
        });
        let zero = plan.block(&[0; 64]);
        for piece in 0..4 {
            plan.commands.push(Command::Load {
                block: zero,
                target: SUB + 64 * piece,
            });
        }
        plan
    }

    fn block(&mut self, bytes: &[u8]) -> usize {
        if let Some(found) = self.blocks.iter().position(|held| held == bytes) {
            return found;
        }
        self.blocks.push(bytes.to_vec());
        self.blocks.len() - 1
    }

    fn constant(&mut self, bytes: Vec<u8>) -> usize {
        if let Some(found) =
            self.constants.iter().position(|held| *held == bytes)
        {
            return found;
        }
        self.constants.push(bytes);
        self.constants.len() - 1
    }

    /// Place SFR loads ahead of the trailing DMA waits, so the image load
    /// overlaps the transfers.
    fn load(&mut self, loads: Vec<Command>) {
        let mut at = self.commands.len();
        while at > 0 && matches!(self.commands[at - 1], Command::Wait(1, _)) {
            at -= 1;
        }
        for (offset, command) in loads.into_iter().enumerate() {
            self.commands.insert(at + offset, command);
        }
    }

    /// Run `main` with `mask`; WAIT for it.
    fn run(&mut self, main: &Main, mask: u16) {
        let block = self.block(&main.bytes());
        self.load(vec![Command::Load {
            block,
            target: MAIN,
        }]);
        self.commands.push(Command::Exec(mask));
        self.commands.push(Command::Wait(0, 0));
        self.mains += 1;
    }

    /// Run the alternating-run `mains`: each one's branch word goes in by
    /// SETSFR after its image.
    fn run_pair(&mut self, mains: &[Main]) {
        for main in mains {
            self.run_branch(main, BRANCH_COUNT16);
        }
    }

    /// Load the BF16 run at `source` into register-file rows `[row, row +
    /// rows)`, eight FP32 a row, by the Sub image of the supplied RMS gain
    /// load (EXEC `0x241`); the Sub pieces return to zero after it.
    fn load_file(
        &mut self,
        source: u64,
        row: u64,
        rows: u64,
    ) -> Result<(), String> {
        if row + rows > FILE_ROWS {
            return Err(format!("register-file rows {row}+{rows}"));
        }
        let small = |value: u64| {
            u16::try_from(value).map_err(|_| "register-file load field")
        };
        let mut image = [0_u8; 256];
        image[0x00..0x04].copy_from_slice(
            &u32::try_from(source)
                .map_err(|_| "register-file load base")?
                .to_le_bytes(),
        );
        image[0x08] = 8;
        image[0x10..0x12].copy_from_slice(&small(2 * rows)?.to_le_bytes());
        for axis in 1..8 {
            image[0x10 + 2 * axis] = 1;
        }
        image[0x20] = 8;
        image[0x40..0x42].copy_from_slice(&small(rows)?.to_le_bytes());
        image[0x44] = 4;
        image[0x49] = 8;
        image[0x4c] = 1;
        image[0x70] = 32;
        image[0x90..0x92].copy_from_slice(&small(row)?.to_le_bytes());
        image[0x92..0x94].copy_from_slice(&small(rows)?.to_le_bytes());
        let mut loads = Vec::new();
        for piece in 0..4 {
            let block = self.block(&image[64 * piece..64 * piece + 64]);
            loads.push(Command::Load {
                block,
                target: SUB + 64 * piece as u64,
            });
        }
        self.load(loads);
        self.commands.push(Command::Sub(0x241));
        let zero = self.block(&[0; 64]);
        for piece in 0..4 {
            self.commands.push(Command::Load {
                block: zero,
                target: SUB + 64 * piece,
            });
        }
        Ok(())
    }

    /// Run the route-2 `main`, its flits into register-file rows `[row,
    /// row + rows)`.
    fn run_file(
        &mut self,
        main: &Main,
        row: u64,
        rows: u64,
    ) -> Result<(), String> {
        if row + rows > FILE_ROWS {
            return Err(format!("register-file rows {row}+{rows}"));
        }
        // A flit a row: the concat layer joins both 16-byte halves; a flit
        // of one 8-byte cell keeps lanes 0..3, as the supplied RMS inverse.
        let mut main = main.clone();
        if main.0.bytes()[0x3b0] == 0 && main.0.bytes()[0x1c] >= 16 {
            main.0.set_u8(0x3f3, 1)?;
        }
        let main = &main;
        let mut piece = [0_u8; 64];
        piece[0x10..0x12].copy_from_slice(&(row as u16).to_le_bytes());
        piece[0x12..0x14].copy_from_slice(&(rows as u16).to_le_bytes());
        let piece = self.block(&piece);
        self.load(vec![Command::Load {
            block: piece,
            target: SUB + 0x80,
        }]);
        self.run(main, VECTOR_FILE);
        Ok(())
    }

    /// One phase: every transfer of `transfers` (each read by its PE) on its
    /// own tag, then a WAIT per tag.
    fn phase(&mut self, transfers: Vec<(Transfer, usize)>) {
        let mut groups: Vec<[Option<usize>; 4]> = Vec::new();
        for (transfer, pe) in transfers {
            self.transfers.push(transfer);
            let index = self.transfers.len() - 1;
            match groups.iter_mut().find(|slots| slots[pe].is_none()) {
                Some(slots) => slots[pe] = Some(index),
                None => {
                    let mut slots = [None; 4];
                    slots[pe] = Some(index);
                    groups.push(slots);
                }
            }
        }
        for part in groups.chunks(30) {
            for (tag, slots) in part.iter().enumerate() {
                self.commands.push(Command::Dma {
                    slots: *slots,
                    tag: tag as u8 + 1,
                });
            }
            for tag in 0..part.len() {
                self.commands.push(Command::Wait(1, tag as u16 + 1));
            }
        }
    }

    /// Run `main` after its branch word goes in by SETSFR: a compare mode,
    /// or the alternating runs' count mode.
    fn run_branch(&mut self, main: &Main, branch: u64) {
        let block = self.block(&main.bytes());
        self.load(vec![
            Command::Load {
                block,
                target: MAIN,
            },
            Command::Set {
                target: MAIN + 0x230,
                bytes: 8,
                value: branch,
            },
        ]);
        self.commands.push(Command::Exec(VECTOR));
        self.commands.push(Command::Wait(0, 0));
        self.mains += 1;
    }

    /// Run `main` with `mask` on the Main context past the one before, as
    /// the supplied tasks turn Main0 and Main1 in strict alternation: its
    /// image loads while the EXEC ahead runs, then the WAIT for that EXEC
    /// (and for a register-file load ahead), then its EXEC.
    fn run_next(&mut self, main: &Main, mask: u16) {
        let block = self.block(&main.bytes());
        self.load(vec![Command::Load {
            block,
            target: MAIN + (u64::from(self.context) << 11),
        }]);
        if self.running {
            self.commands.push(Command::Wait(0, 0));
        }
        if self.filing {
            self.commands.push(Command::VrfWait);
            self.filing = false;
        }
        self.commands.push(Command::ExecMain(self.context, mask));
        self.running = true;
        self.context ^= 1;
        self.mains += 1;
    }

    /// The WAIT for the EXEC [`Self::run_next`] left running.
    fn settle(&mut self) {
        if self.running {
            self.commands.push(Command::Wait(0, 0));
            self.running = false;
        }
    }

    /// Load `rows` register-file rows from `row` out of each slice's SRAM
    /// at `source` (opcode 13 on the `2^log` slices of the fused PEs) once
    /// the EXEC ahead is done; the next [`Self::run_next`] waits for it.
    fn load_rows(&mut self, source: u64, row: u64, rows: u64, log: u32) {
        self.settle();
        self.commands.push(Command::Vrf {
            source,
            bytes: 32 * rows,
            row,
            rows,
            log,
        });
        self.filing = true;
    }

    /// `plans` one after another: blocks and constants shared where equal.
    fn concat(plans: Vec<Plan>) -> Plan {
        let mut out = Plan {
            name: plans.first().map_or("vector", |plan| plan.name),
            ..Plan::default()
        };
        for plan in plans {
            let blocks: Vec<usize> =
                plan.blocks.iter().map(|bytes| out.block(bytes)).collect();
            let constants: Vec<usize> = plan
                .constants
                .into_iter()
                .map(|bytes| out.constant(bytes))
                .collect();
            let base = out.transfers.len();
            let scratch: Vec<usize> = plan
                .scratch
                .iter()
                .map(|&bytes| {
                    out.scratch.push(bytes);
                    out.scratch.len() - 1
                })
                .collect();
            let move_at = |at: At| match at {
                At::Constant(index, offset) => {
                    At::Constant(constants[index], offset)
                }
                At::Scratch(index, offset) => {
                    At::Scratch(scratch[index], offset)
                }
                other => other,
            };
            for mut transfer in plan.transfers {
                transfer.source = move_at(transfer.source);
                transfer.destination = move_at(transfer.destination);
                out.transfers.push(transfer);
            }
            for command in plan.commands {
                out.commands.push(match command {
                    Command::Load { block, target } => Command::Load {
                        block: blocks[block],
                        target,
                    },
                    Command::Dma { slots, tag } => Command::Dma {
                        slots: slots.map(|slot| slot.map(|t| t + base)),
                        tag,
                    },
                    other => other,
                });
            }
            out.mains += plan.mains;
        }
        out
    }

    /// The schedule into a stage's unit.
    pub(crate) fn place(&self, unit: &mut Unit) -> Result<(), String> {
        let blocks: Vec<_> = self
            .blocks
            .iter()
            .map(|bytes| unit.block(bytes, 256))
            .collect();
        let constants: Vec<Address> = self
            .constants
            .iter()
            .map(|bytes| unit.constant(bytes))
            .collect();
        let scratch: Vec<Address> = self
            .scratch
            .iter()
            .map(|&bytes| unit.scratch(bytes))
            .collect();
        let resolve = |at: At| match at {
            At::Address(address) => address,
            At::Constant(index, offset) => constants[index].offset(offset),
            At::Scratch(index, offset) => scratch[index].offset(offset),
        };
        let mut descriptors = Vec::with_capacity(self.transfers.len());
        for transfer in &self.transfers {
            descriptors.push(unit.dma(&transfer.dma(
                resolve(transfer.source),
                resolve(transfer.destination),
            )?));
        }
        for command in &self.commands {
            match *command {
                Command::Load { block, target } => {
                    let words = (self.blocks[block].len() / 8) as u64;
                    unit.command(
                        TucCommand::registers(4, [0; 4], false)?,
                        &[Cell::at(
                            Address::block(blocks[block]),
                            target << 32 | words << 24,
                        )],
                    )?;
                }
                Command::Immediate { target, literal } => unit.command(
                    TucCommand::imm_to_sfr(0, literal)?,
                    &[Cell::immediate(1 << 32 | target)],
                )?,
                Command::Set {
                    target,
                    bytes,
                    value,
                } => unit.command(
                    TucCommand::registers(2, [0, 1, 0, 0], false)?,
                    &[
                        Cell::immediate(value),
                        Cell::immediate(bytes << 32 | target),
                    ],
                )?,
                Command::Exec(mask) => {
                    unit.command(TucCommand::execute(false, 0, mask), &[])?
                }
                Command::ExecMain(main, mask) => {
                    unit.command(TucCommand::execute(false, main, mask), &[])?
                }
                Command::Sub(mask) => {
                    unit.command(TucCommand::execute(true, 0, mask), &[])?;
                    unit.command(TucCommand::wait(true, 0, 0), &[])?;
                }
                Command::Vrf {
                    source,
                    bytes,
                    row,
                    rows,
                    log,
                } => unit.command(
                    TucCommand::registers(13, [0, 1, 2, 3], false)?,
                    &[
                        Cell::immediate(bytes << 24 | source),
                        Cell::immediate(4 << 32 | u64::from(log) << 8),
                        Cell::immediate(rows << 16 | row),
                        Cell::immediate(0),
                    ],
                )?,
                Command::VrfWait => {
                    unit.command(TucCommand::wait(true, 0, 0), &[])?
                }
                Command::Wait(selector, id) => {
                    unit.command(TucCommand::wait(false, selector, id), &[])?
                }
                Command::Dma { slots, tag } => {
                    let cells: Vec<Cell> = slots
                        .iter()
                        .enumerate()
                        .map(|(pe, slot)| match slot {
                            Some(index) => Cell::at(
                                Address::descriptor(descriptors[*index], pe),
                                u64::from(tag) << 40,
                            ),
                            None => Cell::immediate(EMPTY_DMA),
                        })
                        .collect();
                    unit.command(TucCommand::dma_w([0, 1, 2, 3])?, &cells)?;
                }
            }
        }
        Ok(())
    }
}

/// SRAM regions of one slice, 256-byte aligned.
struct Sram {
    next: u64,
}

impl Sram {
    fn take(&mut self, bytes: u64) -> Result<u64, String> {
        let at = self.next.next_multiple_of(256);
        self.next = at + bytes.max(1);
        if self.next > SRAM_BYTES {
            return Err(format!(
                "slice SRAM {} bytes past {SRAM_BYTES}",
                self.next
            ));
        }
        Ok(at)
    }

    /// `bytes` from the next multiple of `align`.
    fn take_at(&mut self, bytes: u64, align: u64) -> Result<u64, String> {
        self.next = self.next.next_multiple_of(align);
        self.take(bytes)
    }

    /// A region of `flits` flits of `bytes` each, padded to whole chunks.
    fn chunks(&mut self, flits: u64, bytes: u64) -> Result<u64, String> {
        self.take(flits.next_multiple_of(CHUNK) * bytes)
    }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// The rows of a form over the slices of the fused PEs.
#[derive(Clone, Debug)]
struct Rows {
    count: u64,
    /// The outer axes after the extent-one axes leave and dense neighbours
    /// merge, outermost first.
    outer: Vec<u64>,
    /// Rows a slice holds (one segment of each).
    per: u64,
    /// Slices one row spans, a power of two: slice `m` of a group holds
    /// columns `[m·segment, (m + 1)·segment)` of the group's rows, and the
    /// statistics fold over the group (VRU).
    group: u64,
    segment: u64,
    /// The slices that hold rows and the PEs those take.
    slices: u64,
    pes: u64,
    /// Groups the fused PEs hold, and the first row of this block.
    capacity: u64,
    first: u64,
}

/// What a transfer moves between HBM and the slices of a group.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Span {
    /// Each slice its own segment of the row.
    Segment,
    /// Every slice of the group the same bytes of the row.
    Whole,
    /// The group's first slice alone (the row's statistics out).
    Lead,
}

/// Where the row-major side of [`Rows::lanes`] sits.
#[derive(Copy, Clone, Debug)]
enum Rowed {
    /// Row 0 of all rows and the row stride in bytes.
    Hbm(At, u64),
    /// Each slice's own SRAM region and its row stride in bytes.
    Local(u64, u64),
}

/// The slice-group sizes a row of `width` columns takes: powers of two
/// whose segments hold whole flits.
fn groups(width: u64, pes: u8) -> impl Iterator<Item = u64> {
    let most = (SLICES * u64::from(pes.clamp(1, 4))).min(SLICES);
    (0..=most.ilog2())
        .map(|log| 1_u64 << log)
        .filter(move |&group| {
            width.is_multiple_of(group) && (width / group).is_multiple_of(8)
        })
}

/// The plan over the row blocks of `rows`: the most rows a slice `build`
/// places, halved on each error of `build`.
fn blocked(
    rows: &Rows,
    mut build: impl FnMut(&Rows) -> Result<Plan, String>,
) -> Option<Plan> {
    let mut per = rows.per;
    loop {
        let blocks = rows.blocks(per);
        if blocks.is_empty() {
            return None;
        }
        let plans: Result<Vec<Plan>, String> =
            blocks.iter().map(&mut build).collect();
        if let Ok(plans) = plans {
            return Some(Plan::concat(plans));
        }
        if per == 1 {
            return None;
        }
        per = per.div_ceil(2);
    }
}

impl Rows {
    /// The rows of `x` [.., W] with the row operands' strides along X's
    /// axes (each operand's innermost axis steps one element, or 0 for one
    /// broadcast column), `group` slices a row.
    fn of(
        x: &View,
        operands: &[Vec<i64>],
        pes: u8,
        group: u64,
    ) -> Option<(Self, Vec<Vec<i64>>)> {
        if x.rank == 0 {
            return None;
        }
        let width = x.extents[x.rank - 1];
        let count = x.extents[..x.rank - 1].iter().product::<u64>();
        if width == 0 || count == 0 || !width.is_multiple_of(group) {
            return None;
        }
        // Outer axes of extent past one, merged where every operand continues
        // densely.
        let mut outer: Vec<u64> = Vec::new();
        let mut strides: Vec<Vec<i64>> = vec![Vec::new(); operands.len()];
        for axis in 0..x.rank - 1 {
            let extent = x.extents[axis];
            if extent == 1 {
                continue;
            }
            let merges = !outer.is_empty()
                && operands.iter().zip(&strides).all(|(walk, held)| {
                    *held.last().unwrap() == walk[axis] * extent as i64
                });
            if merges {
                *outer.last_mut().unwrap() *= extent;
                for (walk, held) in operands.iter().zip(strides.iter_mut()) {
                    *held.last_mut().unwrap() = walk[axis];
                }
            } else {
                outer.push(extent);
                for (walk, held) in operands.iter().zip(strides.iter_mut()) {
                    held.push(walk[axis]);
                }
            }
        }
        if strides.iter().flatten().any(|&stride| stride < 0) {
            return None;
        }
        let capacity = SLICES * u64::from(pes.clamp(1, 4)) / group;
        if capacity == 0 || (group > 1 && outer.len() > 1) {
            return None;
        }
        // Rows of at most `NARROW_WIDTH` columns take `LANE_ROWS` rows a
        // slice where the rows hold them: each slice's statistics then leave
        // as one 32-byte run in place of a narrow fragment a row.
        let least = count.div_ceil(capacity);
        let least = if width <= NARROW_WIDTH {
            least.max(count.min(LANE_ROWS))
        } else {
            least
        };
        let (per, slices) = if outer.len() <= 1 {
            (least, count.div_ceil(least) * group)
        } else {
            // Slices follow the innermost outer axis: rows a divisor of its
            // extent whose slice count is a power of two up to one PE, so
            // each combination of the other axes takes whole slices of one PE.
            let last = *outer.last().unwrap();
            let per = (least..=last).find(|&d| Self::splits(last, d)).or_else(
                || (1..least).rev().find(|&d| Self::splits(last, d)),
            )?;
            (per, (count / last * (last / per)).min(capacity))
        };
        let pes = slices.div_ceil(SLICES);
        Some((
            Self {
                count,
                outer,
                per,
                group,
                segment: width / group,
                slices,
                pes,
                capacity,
                first: 0,
            },
            strides,
        ))
    }

    /// Whether `per` rows a slice split an innermost outer axis of `last`
    /// rows into a power of two of slices up to one PE.
    fn splits(last: u64, per: u64) -> bool {
        per > 0
            && last.is_multiple_of(per)
            && (last / per).is_power_of_two()
            && last / per <= SLICES
    }

    /// The blocks of `per` rows a slice that run one after another; rows
    /// over several outer axes take one block, at the rows a slice `of` chose.
    fn blocks(&self, per: u64) -> Vec<Rows> {
        if self.outer.len() > 1 {
            // Whole combinations of the axes outside the innermost one.
            let last = *self.outer.last().unwrap();
            let per = (1..=per)
                .rev()
                .find(|&d| Self::splits(last, d))
                .unwrap_or(0);
            if per == 0 {
                return Vec::new();
            }
            let width = last / per;
            let combinations = self.count / last;
            let each = (self.capacity / width).max(1);
            return (0..combinations.div_ceil(each))
                .map(|block| {
                    let first = block * each;
                    let taken = each.min(combinations - first);
                    let slices = taken * width;
                    Rows {
                        count: taken * last,
                        per,
                        slices,
                        pes: slices.div_ceil(SLICES),
                        first,
                        ..self.clone()
                    }
                })
                .collect();
        }
        let rows = per * self.capacity;
        (0..self.count.div_ceil(rows))
            .map(|block| {
                let first = block * rows;
                let count = rows.min(self.count - first);
                let slices = count.div_ceil(per) * self.group;
                Rows {
                    count,
                    per,
                    slices,
                    pes: slices.div_ceil(SLICES),
                    first: self.first + first,
                    ..self.clone()
                }
            })
            .collect()
    }

    /// Rows the group at index `group` holds.
    fn rows_of(&self, group: u64) -> u64 {
        (self.count - group * self.per).min(self.per)
    }

    /// log2 of the group.
    fn log(&self) -> u8 {
        self.group.ilog2() as u8
    }

    /// The transfers of one row operand between HBM and the slices:
    /// `strides` its merged outer strides (elements of `bytes` each), `at`
    /// its first byte of row 0, `payload` the bytes of a row each slice
    /// moves, `sram` the region, `pitch` the region's row stride, `span` what
    /// each slice of a group takes; `inward` HBM to SRAM.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one independent input of this step, and a \
                  bundle of them would only rename them"
    )]
    fn moves(
        &self,
        at: At,
        strides: &[i64],
        bytes: u64,
        payload: u64,
        sram: u64,
        pitch: u64,
        inward: bool,
        span: Span,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        let ends = |hbm: At, slice: u64| -> (At, At) {
            let local = At::sram(slice % SLICES, sram);
            if inward { (hbm, local) } else { (local, hbm) }
        };
        let side = |hbm: u64, local: u64| -> (u64, u64) {
            if inward { (hbm, local) } else { (local, hbm) }
        };
        let member = match span {
            Span::Segment => Some(payload),
            Span::Whole => Some(0),
            Span::Lead => None,
        }
        .filter(|_| self.group > 1);
        let mut out = Vec::new();
        if self.outer.len() <= 1 {
            let row = strides.first().copied().unwrap_or(0) as u64 * bytes;
            let groups = self.slices / self.group;
            let per_pe = (SLICES / self.group).max(1);
            // Runs of groups with equal rows, within one PE each.
            let mut group = 0;
            while group < groups {
                let rows = self.rows_of(group);
                let mut end = group + 1;
                while end < groups
                    && end % per_pe != 0
                    && self.rows_of(end) == rows
                {
                    end += 1;
                }
                let count = end - group;
                let slice = group * self.group;
                let hbm =
                    at.offset(((self.first + group * self.per) * row) as i64);
                let (source, destination) = ends(hbm, slice);
                let mut axes = Vec::new();
                let run = if row == payload && pitch == payload {
                    rows * payload
                } else {
                    let (s, d) = side(row, pitch);
                    if rows > 1 {
                        axes.push((rows, s, d));
                    }
                    payload
                };
                if let Some(stride) = member {
                    let (s, d) = side(stride, SLICE_STRIDE);
                    axes.push((self.group, s, d));
                }
                let (s, d) = side(self.per * row, SLICE_STRIDE * self.group);
                if count > 1 {
                    axes.push((count, s, d));
                }
                out.extend(
                    spans(source, destination, run, &axes)?
                        .into_iter()
                        .map(|t| (t, (slice / SLICES) as usize)),
                );
                group = end;
            }
            return Ok(out);
        }
        // Several outer axes: the combinations of the axes outside the
        // innermost one (`first` the block's first), runs of them along the
        // next axis within one PE a transfer, each combination's rows over a
        // power of two of slices.
        let last = self.outer.len() - 1;
        let row = strides[last] as u64 * bytes;
        let width = self.outer[last] / self.per;
        let combinations = self.count / self.outer[last];
        let per_pe = (SLICES / width).max(1);
        let (next, extent) = (last - 1, self.outer[last - 1]);
        let mut combination = 0;
        while combination < combinations {
            let global = self.first + combination;
            let run = (per_pe - combination % per_pe)
                .min(extent - global % extent)
                .min(combinations - combination);
            let mut index = global;
            let mut offset = 0_u64;
            for axis in (0..last).rev() {
                offset +=
                    (index % self.outer[axis]) * strides[axis] as u64 * bytes;
                index /= self.outer[axis];
            }
            let slice = combination * width;
            let (source, destination) = ends(at.offset(offset as i64), slice);
            let mut axes = Vec::new();
            let contiguous = if row == payload && pitch == payload {
                self.per * payload
            } else {
                let (s, d) = side(row, pitch);
                if self.per > 1 {
                    axes.push((self.per, s, d));
                }
                payload
            };
            let (s, d) = side(self.per * row, SLICE_STRIDE);
            if width > 1 {
                axes.push((width, s, d));
            }
            let (s, d) =
                side(strides[next] as u64 * bytes, SLICE_STRIDE * width);
            if run > 1 {
                axes.push((run, s, d));
            }
            out.extend(
                spans(source, destination, contiguous, &axes)?
                    .into_iter()
                    .map(|t| (t, (slice / SLICES) as usize)),
            );
            combination += run;
        }
        Ok(out)
    }

    /// Rows between their row-major place and lanes: row `r` of a slice's
    /// rows is lane `2r` of the slice's flits (`flit` bytes of `element`-byte
    /// lanes) at `sram`, column `j` flit `j`; `rows` the row-major side;
    /// `inward` into the lanes. Each lane write fills its own 8-byte word and
    /// each read takes one word.
    fn lanes(
        &self,
        rows: Rowed,
        sram: u64,
        width: u64,
        element: u64,
        flit: u64,
        inward: bool,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        let side = |far: u64, local: u64| -> (u64, u64) {
            if inward { (far, local) } else { (local, far) }
        };
        let mut out = Vec::new();
        let mut slice = 0;
        while slice < self.slices {
            let held = self.rows_of(slice);
            let mut end = slice + 1;
            while end < self.slices
                && end % SLICES != 0
                && self.rows_of(end) == held
            {
                end += 1;
            }
            let count = end - slice;
            let (far, row, step) = match rows {
                Rowed::Hbm(at, row) => (
                    at.offset(((self.first + slice * self.per) * row) as i64),
                    row,
                    self.per * row,
                ),
                Rowed::Local(offset, row) => {
                    (At::sram(slice % SLICES, offset), row, SLICE_STRIDE)
                }
            };
            let local = At::sram(slice % SLICES, sram);
            let (source, destination) =
                if inward { (far, local) } else { (local, far) };
            let (s, d) = side(element, flit);
            let mut axes = vec![(width, s, d)];
            let (s, d) = side(row, 2 * element);
            if held > 1 {
                axes.push((held, s, d));
            }
            let (s, d) = side(step, SLICE_STRIDE);
            if count > 1 {
                axes.push((count, s, d));
            }
            if axes.iter().any(|axis| axis.0 > LIMIT) {
                return Err(String::from("lane axes"));
            }
            out.push((
                Transfer {
                    source,
                    destination,
                    fragment: element,
                    axes,
                },
                (slice / SLICES) as usize,
            ));
            slice = end;
        }
        Ok(out)
    }

    /// SRAM to SRAM within each slice: `bytes` of each of the slice's rows
    /// from `from` to `to`, rows `pitch` bytes apart on both sides.
    fn local(
        &self,
        from: u64,
        to: u64,
        bytes: u64,
        pitch: u64,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        let mut out = Vec::new();
        let mut slice = 0;
        while slice < self.slices {
            let held = self.rows_of(slice);
            let mut end = slice + 1;
            while end < self.slices
                && end % SLICES != 0
                && self.rows_of(end) == held
            {
                end += 1;
            }
            let mut axes = Vec::new();
            if held > 1 {
                axes.push((held, pitch, pitch));
            }
            if end - slice > 1 {
                axes.push((end - slice, SLICE_STRIDE, SLICE_STRIDE));
            }
            let pe = (slice / SLICES) as usize;
            let pieces = spans(
                At::sram(slice % SLICES, from),
                At::sram(slice % SLICES, to),
                bytes,
                &axes,
            )?;
            out.extend(pieces.into_iter().map(|transfer| (transfer, pe)));
            slice = end;
        }
        Ok(out)
    }

    /// SRAM to SRAM within each slice of one row: `count` words of `bytes`
    /// from `from` into words `step` bytes apart from `to` (SRAM takes DMA
    /// writes in whole 8-byte words, the rest of each word zero).
    fn spread(
        &self,
        from: u64,
        to: u64,
        bytes: u64,
        count: u64,
        step: u64,
    ) -> Vec<(Transfer, usize)> {
        let mut out = Vec::new();
        let mut slice = 0;
        while slice < self.slices {
            let end = (slice + SLICES - slice % SLICES).min(self.slices);
            let mut axes = Vec::new();
            if count > 1 {
                axes.push((count, bytes, step));
            }
            if end - slice > 1 {
                axes.push((end - slice, SLICE_STRIDE, SLICE_STRIDE));
            }
            out.push((
                Transfer {
                    source: At::sram(slice % SLICES, from),
                    destination: At::sram(slice % SLICES, to),
                    fragment: bytes,
                    axes,
                },
                (slice / SLICES) as usize,
            ));
            slice = end;
        }
        out
    }

    /// [`Self::moves`] of whole rows, one slice a row (`Segment`).
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one independent input of this step, and a \
                  bundle of them would only rename them"
    )]
    fn transfers(
        &self,
        at: At,
        strides: &[i64],
        bytes: u64,
        payload: u64,
        sram: u64,
        pitch: u64,
        inward: bool,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        self.moves(
            at,
            strides,
            bytes,
            payload,
            sram,
            pitch,
            inward,
            Span::Segment,
        )
    }

    /// HBM to HBM: `payload` bytes of every row of this block from `from`
    /// (walk `from_walk`) to `to` (walk `to_walk`), elements of `bytes`.
    fn copy(
        &self,
        from: At,
        from_walk: &[i64],
        to: At,
        to_walk: &[i64],
        bytes: u64,
        payload: u64,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        let fragment = fragment_of(payload);
        let lead = |axes: &mut Vec<(u64, u64, u64)>| {
            if payload > fragment {
                axes.push((payload / fragment, fragment, fragment));
            }
        };
        let mut out = Vec::new();
        if self.outer.len() <= 1 {
            let (s, d) = (
                from_walk.first().copied().unwrap_or(0) as u64 * bytes,
                to_walk.first().copied().unwrap_or(0) as u64 * bytes,
            );
            let mut axes = Vec::new();
            lead(&mut axes);
            if self.count > 1 {
                axes.push((self.count, s, d));
            }
            if axes.len() > 7 || axes.iter().any(|axis| axis.0 > LIMIT) {
                return Err(String::from("copy axes"));
            }
            out.push((
                Transfer {
                    source: from.offset((self.first * s) as i64),
                    destination: to.offset((self.first * d) as i64),
                    fragment,
                    axes,
                },
                0,
            ));
            return Ok(out);
        }
        let last = self.outer.len() - 1;
        let combinations = self.count / self.outer[last];
        let (next, extent) = (last - 1, self.outer[last - 1]);
        let mut combination = 0;
        while combination < combinations {
            let global = self.first + combination;
            let run =
                (extent - global % extent).min(combinations - combination);
            let mut index = global;
            let (mut s, mut d) = (0_u64, 0_u64);
            for axis in (0..last).rev() {
                let at = index % self.outer[axis];
                s += at * from_walk[axis] as u64 * bytes;
                d += at * to_walk[axis] as u64 * bytes;
                index /= self.outer[axis];
            }
            let mut axes = Vec::new();
            lead(&mut axes);
            axes.push((
                self.outer[last],
                from_walk[last] as u64 * bytes,
                to_walk[last] as u64 * bytes,
            ));
            if run > 1 {
                axes.push((
                    run,
                    from_walk[next] as u64 * bytes,
                    to_walk[next] as u64 * bytes,
                ));
            }
            if axes.iter().any(|axis| axis.0 > LIMIT) {
                return Err(String::from("copy axes"));
            }
            out.push((
                Transfer {
                    source: from.offset(s as i64),
                    destination: to.offset(d as i64),
                    fragment,
                    axes,
                },
                0,
            ));
            combination += run;
        }
        Ok(out)
    }

    /// One row's `payload` bytes of a parameter every row shares (its outer
    /// strides 0) into each slice's `sram`: slice `m` of a group takes the
    /// group's segment `m`.
    fn shared(
        &self,
        at: At,
        payload: u64,
        sram: u64,
    ) -> Vec<(Transfer, usize)> {
        let mut out = Vec::new();
        let groups = self.slices / self.group;
        let per_pe = (SLICES / self.group).max(1);
        let mut group = 0;
        while group < groups {
            let end = (group + per_pe - group % per_pe).min(groups);
            let mut axes = Vec::new();
            if self.group > 1 {
                axes.push((self.group, payload, SLICE_STRIDE));
            }
            if end - group > 1 {
                axes.push((end - group, 0, SLICE_STRIDE * self.group));
            }
            let slice = group * self.group;
            let pieces =
                spans(at, At::sram(slice % SLICES, sram), payload, &axes)
                    .unwrap_or_default();
            out.extend(
                pieces.into_iter().map(|t| (t, (slice / SLICES) as usize)),
            );
            group = end;
        }
        out
    }

    /// `pattern` repeated over `bytes` of every slice's region `sram`, read
    /// from a constant of the whole span (a repeated source under a dense
    /// destination reads on past the source).
    fn fill(
        &self,
        plan: &mut Plan,
        pattern: &[u8],
        bytes: u64,
        sram: u64,
    ) -> Result<Vec<(Transfer, usize)>, String> {
        let constant = plan.constant(
            pattern
                .iter()
                .copied()
                .cycle()
                .take(bytes as usize)
                .collect(),
        );
        let mut out = Vec::new();
        for pe in 0..self.pes {
            let slices = (self.slices - pe * SLICES).min(SLICES);
            let axes = if slices > 1 {
                vec![(slices, 0, SLICE_STRIDE)]
            } else {
                Vec::new()
            };
            let pieces = spans(
                At::Constant(constant, 0),
                At::sram(0, sram),
                bytes,
                &axes,
            )?;
            out.extend(
                pieces.into_iter().map(|transfer| (transfer, pe as usize)),
            );
        }
        Ok(out)
    }
}

/// The transfers of `bytes` contiguous bytes from `source` to `destination`
/// under the outer `axes`: one fragment where it divides `bytes` at a
/// multiple of 8 bytes (or `bytes` itself), else 8 KiB fragments and the tail
/// as its own transfer. SRAM takes DMA writes in whole 8-byte words, the
/// bytes of a word outside the fragment zeroed, so every fragment starts on
/// an 8-byte boundary of its run.
fn spans(
    source: At,
    destination: At,
    bytes: u64,
    axes: &[(u64, u64, u64)],
) -> Result<Vec<Transfer>, String> {
    let even = fragment_of(bytes);
    let pieces = if bytes <= MAX_FRAGMENT || even.is_multiple_of(8) {
        vec![(0, even, bytes / even)]
    } else {
        let whole = bytes / MAX_FRAGMENT;
        let mut pieces = vec![(0, MAX_FRAGMENT, whole)];
        if !bytes.is_multiple_of(MAX_FRAGMENT) {
            pieces.push((whole * MAX_FRAGMENT, bytes % MAX_FRAGMENT, 1));
        }
        pieces
    };
    pieces
        .into_iter()
        .map(|(offset, fragment, count)| {
            let mut all = Vec::new();
            if count > 1 {
                all.push((count, fragment, fragment));
            }
            all.extend_from_slice(axes);
            if all.len() > 7 || all.iter().any(|axis| axis.0 > LIMIT) {
                return Err(String::from("transfer axes"));
            }
            Ok(Transfer {
                source: source.offset(offset as i64),
                destination: destination.offset(offset as i64),
                fragment,
                axes: all,
            })
        })
        .collect()
}

/// The widest fragment at most [`MAX_FRAGMENT`] that divides `bytes`, whole
/// 4-byte words where `bytes` holds them.
fn fragment_of(bytes: u64) -> u64 {
    if bytes <= MAX_FRAGMENT {
        return bytes;
    }
    let unit = if bytes.is_multiple_of(4) { 4 } else { 1 };
    (1..=MAX_FRAGMENT / unit)
        .rev()
        .map(|k| unit * k)
        .find(|f| bytes.is_multiple_of(*f))
        .unwrap_or(unit)
}

/// The element bytes of a floating view the vector units take.
fn floating(view: &View) -> Option<(Load, Store, u64)> {
    Some((
        Load::of(view.encoding)?,
        Store::of(view.encoding)?,
        view.element_bytes()?,
    ))
}

/// The f32 of an attribute holding f64 bits.
fn real(word: u64) -> f32 {
    f64::from_bits(word) as f32
}

/// One operand's strides along X's axes with its innermost axis of
/// `last` elements at unit stride (or one element broadcast when `last`
/// is 1): right-aligned broadcasting.
fn aligned_to(view: &View, x: &View, last: u64) -> Option<Vec<i64>> {
    if view.rank == 0 || view.rank > x.rank {
        return None;
    }
    let lead = x.rank - view.rank;
    let mut out = vec![0_i64; x.rank];
    for axis in lead..x.rank - 1 {
        let at = axis - lead;
        out[axis] = match view.extents[at] {
            1 => 0,
            extent if extent == x.extents[axis] => view.strides[at],
            _ => return None,
        };
    }
    let inner = view.rank - 1;
    match (view.extents[inner], view.strides[inner]) {
        (extent, 1) if extent == last => {}
        (1, _) if last == 1 => {}
        _ => return None,
    }
    Some(out)
}

/// A one-value-a-row operand's strides along X's axes, its axes against X's
/// outer axes (all but the innermost): right-aligned when it holds fewer,
/// axis for axis otherwise, its axes past them at index 0.
fn outer_aligned(view: &View, x: &View) -> Option<Vec<i64>> {
    let outer = x.rank.checked_sub(1)?;
    let lead = outer.saturating_sub(view.rank);
    let mut out = vec![0_i64; x.rank];
    for axis in 0..view.rank.min(outer) {
        let target = axis + lead;
        out[target] = match view.extents[axis] {
            1 => 0,
            extent if extent == x.extents[target] => view.strides[axis],
            _ => return None,
        };
    }
    Some(out)
}

/// The register-file rows of `units` row statistics: eight a row.
fn file_rows(units: u64) -> u64 {
    units.div_ceil(8)
}

/// The Main that adds a row's register-file statistics at `row` to a
/// zero run: flit `f` of the run takes rows `8f..8f+8`, into `target`.
fn statistics(
    zeros: u64,
    row: u64,
    flits: u64,
    target: u64,
    store: Store,
) -> Result<Main, String> {
    let mut main = Main::new(10)?;
    main.fetch_run(zeros, Load::F32, flits)?;
    main.chain(&[FMA])?;
    main.mode(AT_FMA, file(ADD))?;
    main.per_lane(0, READ_FMA, 32 * row, flits)?;
    main.commit_run(target, store, flits)?;
    Ok(main)
}

/// The Main that writes `1 / sqrt(statistic)` of `units` row statistics
/// into register-file rows, one row a statistic: the 8-byte cell of each,
/// 32 bytes apart from `cells`, one word a flit through `FPU` √ and `Div`
/// 1/x, as the supplied RMS Main at SPM `0x9468` reads the cells the
/// statistic Main `0x8e40` commits.
fn inverse(cells: u64, units: u64) -> Result<Main, String> {
    let mut main = Main::new(2)?;
    main.fetch(cells, Load::F32, &[(1, 8), (units, 32)])?;
    main.0.set_u8(0x1c, 8)?;
    main.0.set_u16(0x54, 1)?;
    main.0.set_u8(0x3f2, 0)?;
    main.chain(&[FPU])?;
    main.unit(AT_FPU, scalar(SQRT, 0), 0)?;
    main.unit(AT_DIV, scalar(DIV, 2), 1.0_f32.to_bits())?;
    Ok(main)
}

/// A route-10 Main that copies `flits` flits of `load` at `source` into
/// FP32 at `target` through `chain` (units configured by `setup`).
fn through(
    source: u64,
    load: Load,
    flits: u64,
    target: u64,
    store: Store,
    chain: &[usize],
    setup: impl FnOnce(&mut Main) -> Result<(), String>,
) -> Result<Main, String> {
    let mut main = Main::new(10)?;
    main.fetch_run(source, load, flits)?;
    main.chain(chain)?;
    setup(&mut main)?;
    main.commit_run(target, store, flits)?;
    Ok(main)
}

/// The schedule of one `Softmax` row.
fn softmax(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let (Some(x), Some(y)) = (form.operand(0), form.operand(3)) else {
        return Ok(None);
    };
    // The log form answers (x − max) − ln(total).
    let log = form.attribute(2) == 1;
    if form.attribute(2) > 1 {
        return Ok(None);
    }
    let scale = if form.attribute(0) == 0 {
        1.0
    } else {
        real(form.attribute(0))
    };
    // The soft-cap: cap·tanh(x/cap) = 2cap·(σ(2x/cap) − ½).
    let cap = real(form.attribute(1));
    if !cap.is_finite() || cap < 0.0 {
        return Ok(None);
    }
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    if y.rank != x.rank || y.extents != x.extents {
        return Ok(None);
    }
    let width = x.extents[x.rank - 1];
    if width % 8 != 0 || width / 4 > LIMIT {
        return Ok(None);
    }
    let (Some(xw), Some(yw)) =
        (aligned_to(x, x, width), aligned_to(y, x, width))
    else {
        return Ok(None);
    };
    let mask = form.operand(1);
    let mut walks = vec![xw, yw];
    let mask_bytes = match mask {
        None => 0,
        Some(mask) => {
            let Some(mw) = aligned_to(mask, x, width) else {
                return Ok(None);
            };
            walks.push(mw);
            match mask.encoding {
                Encoding::Bool8 => 1,
                Encoding::Bf16 => 2,
                Encoding::F32 => 4,
                _ => return Ok(None),
            }
        }
    };
    // The sink: one value per row.
    let sink = form.operand(2);
    let sink_walk = walks.len();
    if let Some(sink) = sink {
        let Some(sw) = outer_aligned(sink, x) else {
            return Ok(None);
        };
        if floating(sink).is_none() {
            return Ok(None);
        }
        walks.push(sw);
    }
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits_row = segment / 8;
            let flits = per * flits_row;
            let units = file_rows(per);
            if 4 * units > FILE_ROWS {
                return Err(String::from("register file"));
            }
            let mut plan = Plan::new("vector-softmax");
            let mut sram = Sram { next: 0 };
            let xr = sram.chunks(flits, 32)?;
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            // The sinks: each row's value alone in a zeroed flit (a DMA write
            // fills its own 8-byte word), so the row's total over the flit is
            // the value; a zero run for the packed values.
            let sinks = match sink {
                Some(sink) => {
                    let (sload, _, sb) =
                        floating(sink).ok_or("sink encoding")?;
                    let staged = sram.take(per * sload.flit())?;
                    let zr = sram.take(units * 32)?;
                    let mut clear = rows.fill(
                        &mut plan,
                        &[0],
                        (per * sload.flit()).next_multiple_of(32),
                        staged,
                    )?;
                    clear.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
                    plan.phase(clear);
                    inward.extend(rows.moves(
                        At::Address(sink.at),
                        &walks[sink_walk],
                        sb,
                        sb,
                        staged,
                        sload.flit(),
                        true,
                        Span::Whole,
                    )?);
                    Some((staged, sload, zr))
                }
                None => None,
            };
            // The scores the three Mains read: X itself (scaled in each Main)
            // or the masked scores H.
            let held_chain = |main: &mut Main| -> Result<(), String> {
                if cap != 0.0 {
                    main.chain(&[MUL0, FPU, FMA, MUL1])?;
                    main.unit(
                        AT_MUL0,
                        scalar(MUL, 0),
                        (2.0 * scale / cap).to_bits(),
                    )?;
                    main.unit(AT_FPU, scalar(SIGMOID, 0), 0)?;
                    main.unit(AT_FMA, scalar(ADD, 0), (-0.5_f32).to_bits())?;
                    main.unit(AT_MUL1, scalar(MUL, 0), (2.0 * cap).to_bits())?;
                } else if scale != 1.0 {
                    main.chain(&[MUL0])?;
                    main.unit(AT_MUL0, scalar(MUL, 0), scale.to_bits())?;
                }
                Ok(())
            };
            let (source, load, scaled) = if cap != 0.0 && mask.is_none() {
                plan.phase(inward);
                let held = sram.chunks(flits, 32)?;
                plan.run(
                    &through(
                        xr,
                        xload,
                        flits,
                        held,
                        Store::F32,
                        &[],
                        held_chain,
                    )?,
                    VECTOR,
                );
                (held, Load::F32, false)
            } else if let Some(mask) = mask {
                let mr = sram.chunks(flits, 32)?;
                let m32 = if mask_bytes == 4 {
                    mr
                } else {
                    sram.chunks(flits, 32)?
                };
                let held = if xload == Load::F32 && scale == 1.0 && cap == 0.0 {
                    xr
                } else {
                    sram.chunks(flits, 32)?
                };
                let h = sram.chunks(flits, 32)?;
                inward.extend(rows.transfers(
                    At::Address(mask.at),
                    &walks[2],
                    mask_bytes,
                    segment * mask_bytes,
                    mr,
                    segment * mask_bytes,
                    true,
                )?);
                plan.phase(inward);
                match mask_bytes {
                    1 => {
                        // 0 or 1 → (m − 1) · 0x00800001: 0xff7fffff where
                        // masked, 0 where kept.
                        let mut convert = Main::new(10)?;
                        convert.fetch_run(mr, Load::Int8, flits)?;
                        convert.fixed(&[0, 2])?;
                        convert.unit(
                            AT_FXP_ADD,
                            scalar(FXP_ADD_WRAP, 0),
                            u32::MAX,
                        )?;
                        convert.unit(
                            AT_FXP_MUL,
                            scalar(FXP_MUL_OP, 0),
                            0x0080_0001,
                        )?;
                        convert.commit_run(m32, Store::F32, flits)?;
                        plan.run(&convert, VECTOR);
                    }
                    2 => plan.run(
                        &through(
                            mr,
                            Load::Bf16,
                            flits,
                            m32,
                            Store::F32,
                            &[],
                            |_| Ok(()),
                        )?,
                        VECTOR,
                    ),
                    _ => {}
                }
                if held != xr {
                    plan.run(
                        &through(
                            xr,
                            xload,
                            flits,
                            held,
                            Store::F32,
                            &[],
                            held_chain,
                        )?,
                        VECTOR,
                    );
                }
                let (first, second) = (held.min(m32), held.max(m32));
                plan.run_pair(&pair(
                    Pair::Add,
                    Load::F32,
                    first,
                    second,
                    h,
                    Store::F32,
                    flits.div_ceil(CHUNK),
                )?);
                (h, Load::F32, false)
            } else {
                plan.phase(inward);
                (xr, xload, scale != 1.0)
            };
            let lead: &[usize] = if scaled { &[MUL0] } else { &[] };
            let scaled_unit = |main: &mut Main| -> Result<(), String> {
                if scaled {
                    main.unit(AT_MUL0, scalar(MUL, 0), scale.to_bits())?;
                }
                Ok(())
            };
            // Maximum of each row into register-file rows [0, units).
            let mut maximum = Main::new(2)?;
            maximum.fetch_run(source, load, flits)?;
            maximum.chain(lead)?;
            scaled_unit(&mut maximum)?;
            maximum.reduce(FLOAT_MAX, segment / 4, per, NEG_INFINITY)?;
            maximum.group(FLOAT_MAX, rows.log())?;
            plan.run_file(&maximum, 0, units)?;
            // Total of exp(x − max) into rows [units, 2·units).
            let mut total = Main::new(2)?;
            total.fetch_run(source, load, flits)?;
            total.chain(&[lead, &[FMA, EXP]].concat())?;
            scaled_unit(&mut total)?;
            total.mode(AT_FMA, file(SUB_OP))?;
            total.per_row(0, READ_FMA, 0, flits_row, per)?;
            total.mode(AT_EXP, scalar(EXP_OP, 0))?;
            total.reduce(FLOAT_ADD, segment / 4, per, 0)?;
            total.group(FLOAT_ADD, rows.log())?;
            plan.run_file(&total, units, units)?;
            // A sink adds exp(sink − max) to each row's total: rows [2·units,
            // 3·units).
            let mut totals = units;
            if let Some((staged, sload, zr)) = sinks {
                // Each row's value into register-file rows [3·units, 4·units),
                // then eight rows a flit into an FP32 run.
                let mut fold = Main::new(2)?;
                fold.fetch_run(staged, sload, per)?;
                fold.reduce(FLOAT_ADD, 2, per, 0)?;
                plan.run_file(&fold, 3 * units, units)?;
                let wide = sram.take(units * 32)?;
                plan.run(
                    &statistics(zr, 3 * units, units, wide, Store::F32)?,
                    VECTOR,
                );
                let term = sram.take(units * 32)?;
                let mut exponential = Main::new(10)?;
                exponential.fetch_run(wide, Load::F32, units)?;
                exponential.chain(&[FMA, EXP])?;
                exponential.mode(AT_FMA, file(SUB_OP))?;
                exponential.per_lane(0, READ_FMA, 0, units)?;
                exponential.mode(AT_EXP, scalar(EXP_OP, 0))?;
                exponential.commit_run(term, Store::F32, units)?;
                plan.run(&exponential, VECTOR);
                let mut sum = Main::new(2)?;
                sum.fetch_run(term, Load::F32, units)?;
                sum.chain(&[FMA])?;
                sum.mode(AT_FMA, file(ADD))?;
                sum.per_lane(0, READ_FMA, 32 * units, units)?;
                sum.0.set_u8(0x3f3, 1)?;
                plan.run_file(&sum, 2 * units, units)?;
                totals = 2 * units;
            }
            let yr = sram.chunks(flits, ystore.flit())?;
            if log {
                // c = max + ln(total) per row into rows [3·units, 4·units); y =
                // x − c.
                let zr = sram.take(units * 32)?;
                let lt = sram.take(units * 32)?;
                let zeros = rows.fill(&mut plan, &[0], units * 32, zr)?;
                plan.phase(zeros);
                let mut ln = Main::new(10)?;
                ln.fetch_run(zr, Load::F32, units)?;
                ln.chain(&[FMA, FPU])?;
                ln.mode(AT_FMA, file(ADD))?;
                ln.per_lane(0, READ_FMA, 32 * totals, units)?;
                ln.unit(AT_FPU, scalar(LN, 0), 0)?;
                ln.commit_run(lt, Store::F32, units)?;
                plan.run(&ln, VECTOR);
                let mut shift = Main::new(2)?;
                shift.fetch_run(lt, Load::F32, units)?;
                shift.chain(&[FMA])?;
                shift.mode(AT_FMA, file(ADD))?;
                shift.per_lane(0, READ_FMA, 0, units)?;
                shift.0.set_u8(0x3f3, 1)?;
                plan.run_file(&shift, 3 * units, units)?;
                let mut logits = Main::new(10)?;
                logits.fetch_run(source, load, flits)?;
                logits.chain(&[lead, &[FMA]].concat())?;
                scaled_unit(&mut logits)?;
                logits.mode(AT_FMA, file(SUB_OP))?;
                logits.per_row(0, READ_FMA, 32 * 3 * units, flits_row, per)?;
                logits.commit_run(yr, ystore, flits)?;
                plan.run(&logits, VECTOR);
                plan.phase(rows.transfers(
                    At::Address(y.at),
                    &walks[1],
                    yb,
                    segment * yb,
                    yr,
                    segment * yb,
                    false,
                )?);
                return Ok(plan);
            }
            // exp(x − max) / total.
            let mut probability = Main::new(10)?;
            probability.fetch_run(source, load, flits)?;
            probability.chain(&[lead, &[FMA, EXP, FPU]].concat())?;
            scaled_unit(&mut probability)?;
            probability.mode(AT_FMA, file(SUB_OP))?;
            probability.per_row(0, READ_FMA, 0, flits_row, per)?;
            probability.mode(AT_EXP, scalar(EXP_OP, 0))?;
            probability.mode(AT_FPU, file(DIV))?;
            probability.per_row(1, READ_FPU, 32 * totals, flits_row, per)?;
            probability.commit_run(yr, ystore, flits)?;
            plan.run(&probability, VECTOR);
            plan.phase(rows.transfers(
                At::Address(y.at),
                &walks[1],
                yb,
                segment * yb,
                yr,
                segment * yb,
                false,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The schedule of one `Reduce` row over the innermost axis.
fn reduce(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let (Some(x), Some(y)) = (form.operand(0), form.operand(1)) else {
        return Ok(None);
    };
    match form.attribute(0) {
        6 | 7 => return logical(form, x, y, pes),
        8 | 9 => return position(form, x, y, pes),
        10 => return log_sum_exp(form, x, y, pes),
        _ => {}
    }
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    let (op, seed, square, mean) = match form.attribute(0) {
        0 => (FLOAT_ADD, 0, false, false),
        1 => (FLOAT_ADD, 0, false, true),
        2 => (FLOAT_MAX, NEG_INFINITY, false, false),
        3 => (FLOAT_MIN, POS_INFINITY, false, false),
        5 => (FLOAT_ADD, 0, true, false),
        _ => return Ok(None),
    };
    let Some((walks, width)) = innermost(form, x, y) else {
        return Ok(None);
    };
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits = per * segment / 8;
            let units = file_rows(per);
            let mut plan = Plan::new("vector-reduce");
            let mut sram = Sram { next: 0 };
            let xr = sram.take(flits * xload.flit())?;
            let zr = sram.take(units * 32)?;
            let or = sram.take(units * ystore.flit())?;
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            inward.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
            plan.phase(inward);
            let mut fold = Main::new(2)?;
            fold.fetch_run(xr, xload, flits)?;
            if square {
                fold.chain(&[MUL0])?;
                fold.unit(AT_MUL0, scalar(MUL, 1), 0)?;
            }
            fold.reduce(op, segment / 4, per, seed)?;
            fold.group(op, rows.log())?;
            if mean {
                fold.unit(AT_DIV, scalar(DIV, 0), (width as f32).to_bits())?;
            }
            plan.run_file(&fold, 0, units)?;
            plan.run(&statistics(zr, 0, units, or, ystore)?, VECTOR);
            plan.phase(rows.moves(
                At::Address(y.at),
                &walks[1],
                yb,
                yb,
                or,
                yb,
                false,
                Span::Lead,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// `Reduce` LogSumExp (10): `max + ln(Σ exp(x − max))` of each row.
fn log_sum_exp(
    form: &Form,
    x: &View,
    y: &View,
    pes: u8,
) -> Result<Option<Plan>, String> {
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    let Some((walks, width)) = innermost(form, x, y) else {
        return Ok(None);
    };
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits_row = segment / 8;
            let flits = per * flits_row;
            let units = file_rows(per);
            if 2 * units > FILE_ROWS {
                return Err(String::from("register file"));
            }
            let mut plan = Plan::new("vector-reduce");
            let mut sram = Sram { next: 0 };
            let xr = sram.take(flits * xload.flit())?;
            let zr = sram.take(units * 32)?;
            let lt = sram.take(units * 32)?;
            let or = sram.take(units * ystore.flit())?;
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            inward.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
            plan.phase(inward);
            let mut maximum = Main::new(2)?;
            maximum.fetch_run(xr, xload, flits)?;
            maximum.reduce(FLOAT_MAX, segment / 4, per, NEG_INFINITY)?;
            maximum.group(FLOAT_MAX, rows.log())?;
            plan.run_file(&maximum, 0, units)?;
            let mut total = Main::new(2)?;
            total.fetch_run(xr, xload, flits)?;
            total.chain(&[FMA, EXP])?;
            total.mode(AT_FMA, file(SUB_OP))?;
            total.per_row(0, READ_FMA, 0, flits_row, per)?;
            total.mode(AT_EXP, scalar(EXP_OP, 0))?;
            total.reduce(FLOAT_ADD, segment / 4, per, 0)?;
            total.group(FLOAT_ADD, rows.log())?;
            plan.run_file(&total, units, units)?;
            let mut ln = Main::new(10)?;
            ln.fetch_run(zr, Load::F32, units)?;
            ln.chain(&[FMA, FPU])?;
            ln.mode(AT_FMA, file(ADD))?;
            ln.per_lane(0, READ_FMA, 32 * units, units)?;
            ln.unit(AT_FPU, scalar(LN, 0), 0)?;
            ln.commit_run(lt, Store::F32, units)?;
            plan.run(&ln, VECTOR);
            let mut answer = Main::new(10)?;
            answer.fetch_run(lt, Load::F32, units)?;
            answer.chain(&[FMA])?;
            answer.mode(AT_FMA, file(ADD))?;
            answer.per_lane(0, READ_FMA, 0, units)?;
            answer.commit_run(or, ystore, units)?;
            plan.run(&answer, VECTOR);
            plan.phase(rows.moves(
                At::Address(y.at),
                &walks[1],
                yb,
                yb,
                or,
                yb,
                false,
                Span::Lead,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The walks of a `Reduce` over X's innermost axis into Y [.., 1], and the
/// width.
fn innermost(form: &Form, x: &View, y: &View) -> Option<(Vec<Vec<i64>>, u64)> {
    if x.rank == 0 || y.rank != x.rank || form.attribute(1) != 1 << (x.rank - 1)
    {
        return None;
    }
    let width = x.extents[x.rank - 1];
    if !width.is_multiple_of(8)
        || y.extents[x.rank - 1] != 1
        || x.extents[..x.rank - 1] != y.extents[..x.rank - 1]
    {
        return None;
    }
    Some((vec![aligned_to(x, x, width)?, aligned_to(y, x, 1)?], width))
}

/// The Main that ORs a row's register-file integers at `row` into a zero
/// run: flit `f` takes rows `8f..8f+8`, into `target`.
fn integers(
    zeros: u64,
    row: u64,
    flits: u64,
    target: u64,
) -> Result<Main, String> {
    let mut main = Main::new(10)?;
    main.fetch_run(zeros, Load::F32, flits)?;
    main.logic(&[OR])?;
    main.mode(AT_OR, file(1))?;
    main.reader(0, READ_OR, CONTIGUOUS, 32 * row, &[flits], &[32])?;
    main.commit_run(target, Store::F32, flits)?;
    Ok(main)
}

/// `Reduce` Any (6) and All (7) of Bool8 rows into Bool8: the largest and
/// the least byte of each row as 32-bit integers.
fn logical(
    form: &Form,
    x: &View,
    y: &View,
    pes: u8,
) -> Result<Option<Plan>, String> {
    if x.encoding != Encoding::Bool8 || y.encoding != Encoding::Bool8 {
        return Ok(None);
    }
    let Some((walks, width)) = innermost(form, x, y) else {
        return Ok(None);
    };
    let any = form.attribute(0) == 6;
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits = per * segment / 8;
            let units = file_rows(per);
            let mut plan = Plan::new("vector-reduce");
            let mut sram = Sram { next: 0 };
            let xr = sram.take(flits * 8)?;
            let zr = sram.take(units * 32)?;
            let or = sram.take(units * 32)?;
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                1,
                segment,
                xr,
                segment,
                true,
            )?;
            inward.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
            plan.phase(inward);
            let mut fold = Main::new(2)?;
            fold.fetch_run(xr, Load::Int8, flits)?;
            let op = if any { INT_MAX } else { INT_MIN };
            fold.reduce(op, segment / 4, per, u32::from(!any))?;
            fold.group(op, rows.log())?;
            plan.run_file(&fold, 0, units)?;
            plan.run(&integers(zr, 0, units, or)?, VECTOR);
            // The low byte of each row's integer.
            plan.phase(rows.moves(
                At::Address(y.at),
                &walks[1],
                1,
                1,
                or,
                4,
                false,
                Span::Lead,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// Cells at a row's extreme take their column label, every other cell a
/// label past the row: `d` (0 at the extreme, positive elsewhere) into the
/// Branch unit, whose `d > 0` writes `sentinel` (the cell keeps its +0
/// otherwise), then the alternating run ORs the label rows in. Into `keys`.
fn label_keys(
    plan: &mut Plan,
    d: u64,
    sentinel: u32,
    scratch: u64,
    labels: u64,
    keys: u64,
    flits: u64,
) -> Result<(), String> {
    let mut mark = Main::new(10)?;
    mark.fetch_run(d, Load::F32, flits)?;
    mark.logic(&[AND])?;
    mark.unit(AT_AND, 0x1100_0231, sentinel)?;
    mark.commit_run(scratch, Store::F32, flits)?;
    plan.run_branch(&mark, BRANCH_GREATER);
    let (first, second) = (scratch.min(labels), scratch.max(labels));
    plan.run_pair(&pair(
        Pair::Or,
        Load::F32,
        first,
        second,
        keys,
        Store::F32,
        flits.div_ceil(CHUNK),
    )?);
    Ok(())
}

/// `d = extreme − x` (`x − extreme` for the least), +0 at the extreme.
fn distance(
    source: u64,
    load: Load,
    flits: u64,
    flits_row: u64,
    per: u64,
    target: u64,
    maximum: bool,
) -> Result<Main, String> {
    let mut main = Main::new(10)?;
    main.fetch_run(source, load, flits)?;
    if maximum {
        main.chain(&[MUL0, FMA])?;
        main.unit(AT_MUL0, scalar(MUL, 0), (-1.0_f32).to_bits())?;
        main.mode(AT_FMA, file(ADD))?;
    } else {
        main.chain(&[FMA])?;
        main.mode(AT_FMA, file(SUB_OP))?;
    }
    main.per_row(0, READ_FMA, 0, flits_row, per)?;
    main.commit_run(target, Store::F32, flits)?;
    Ok(main)
}

/// `Reduce` ArgMax (8) and ArgMin (9) into I32 or I64: each row's extreme
/// into the register file, `d = |x − extreme|` (+0 at the extreme), the
/// column labels at `d = 0` and a label past the row elsewhere, and the
/// least label per row.
fn position(
    form: &Form,
    x: &View,
    y: &View,
    pes: u8,
) -> Result<Option<Plan>, String> {
    let Some((xload, _, xb)) = floating(x) else {
        return Ok(None);
    };
    let yb = match y.encoding {
        Encoding::I32 => 4,
        Encoding::I64 => 8,
        _ => return Ok(None),
    };
    let Some((walks, width)) = innermost(form, x, y) else {
        return Ok(None);
    };
    let maximum = form.attribute(0) == 8;
    if width >= 1 << 24 {
        return Ok(None);
    }
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits_row = segment / 8;
            let flits = per * flits_row;
            let units = file_rows(per);
            if 2 * units > FILE_ROWS {
                return Err(String::from("register file"));
            }
            let mut plan = Plan::new("vector-reduce");
            let mut sram = Sram { next: 0 };
            let xr = sram.take(flits * xload.flit())?;
            let zr = sram.take(units * 32)?;
            let or = sram.take(units * 32)?;
            let dr = sram.chunks(flits, 32)?;
            let sr = sram.chunks(flits, 32)?;
            let lr = sram.chunks(flits, 32)?;
            let kr = sram.chunks(flits, 32)?;
            let table = plan.constant(
                (0..width as u32).flat_map(u32::to_le_bytes).collect(),
            );
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            inward.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
            // Each slice's column labels: its segment of 0..W, every row.
            inward.extend(rows.transfers(
                At::Constant(table, 0),
                &vec![0; rows.outer.len()],
                4,
                segment * 4,
                lr,
                segment * 4,
                true,
            )?);
            plan.phase(inward);
            let mut extreme = Main::new(2)?;
            extreme.fetch_run(xr, xload, flits)?;
            let op = if maximum { FLOAT_MAX } else { FLOAT_MIN };
            extreme.reduce(
                op,
                segment / 4,
                per,
                if maximum { NEG_INFINITY } else { POS_INFINITY },
            )?;
            extreme.group(op, rows.log())?;
            plan.run_file(&extreme, 0, units)?;
            plan.run(
                &distance(xr, xload, flits, flits_row, per, dr, maximum)?,
                VECTOR,
            );
            label_keys(&mut plan, dr, width as u32, sr, lr, kr, flits)?;
            let mut first = Main::new(2)?;
            first.fetch_run(kr, Load::F32, flits)?;
            first.reduce(INT_MIN, segment / 4, per, 0x7fff_ffff)?;
            first.group(INT_MIN, rows.log())?;
            plan.run_file(&first, units, units)?;
            plan.run(&integers(zr, units, units, or)?, VECTOR);
            if yb == 8 {
                // I64: zeros over each row's eight bytes, then the low words.
                let mut clear = rows.moves(
                    At::Address(y.at),
                    &walks[1],
                    8,
                    8,
                    or,
                    8,
                    false,
                    Span::Lead,
                )?;
                let wide = plan.constant(vec![0; 8192]);
                for (transfer, _) in &mut clear {
                    transfer.source = At::Constant(wide, 0);
                    for axis in &mut transfer.axes {
                        axis.1 = 0;
                    }
                    if transfer.fragment > 8192 {
                        return Err(String::from("zero run"));
                    }
                }
                plan.phase(clear);
            }
            plan.phase(rows.moves(
                At::Address(y.at),
                &walks[1],
                yb,
                4,
                or,
                4,
                false,
                Span::Lead,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The schedule of one `Normalize` row: RMS, layer or group statistics
/// over each row (or each group of a row), then the gain and the shift.
fn normalize(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let (Some(x), Some(y)) = (form.operand(0), form.operand(4)) else {
        return Ok(None);
    };
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    // A residual takes X + residual, written back into the residual first,
    // as the normalised source.
    let residual = form.operand(3);
    if let Some(residual) = residual
        && (residual.encoding != x.encoding
            || residual.rank != x.rank
            || residual.extents != x.extents)
    {
        return Ok(None);
    }
    if y.rank != x.rank || y.extents != x.extents {
        return Ok(None);
    }
    let width = x.extents[x.rank - 1];
    let kind = form.attribute(0);
    let parts = if kind == 2 {
        form.attribute(3).max(1)
    } else {
        1
    };
    if kind > 2 || width % parts != 0 {
        return Ok(None);
    }
    let part = width / parts;
    if part % 8 != 0 {
        return Ok(None);
    }
    let epsilon = real(form.attribute(1));
    let offset = form.attribute(2) == 1;
    let (Some(xw), Some(yw)) =
        (aligned_to(x, x, width), aligned_to(y, x, width))
    else {
        return Ok(None);
    };
    let mut walks = vec![xw, yw];
    if let Some(residual) = residual {
        let Some(rw) = aligned_to(residual, x, width) else {
            return Ok(None);
        };
        walks.push(rw);
    }
    let mut parameters = Vec::new();
    for slot in [1, 2] {
        if let Some(view) = form.operand(slot) {
            let Some(walk) = aligned_to(view, x, width) else {
                return Ok(None);
            };
            let Some((load, _, bytes)) = floating(view) else {
                return Ok(None);
            };
            parameters.push((slot, *view, load, bytes, walks.len()));
            walks.push(walk);
        }
    }
    // The widest group first: the supplied RMS Main `0x8e40` spreads a row
    // of 896 columns over a group of 16 slices.
    // The widest group whose rows take slices of their own at once first,
    // then the wider groups.
    let count = x.extents[..x.rank - 1].iter().product::<u64>();
    let room = SLICES * u64::from(pes.clamp(1, 4));
    let mut widths = groups(width, pes).collect::<Vec<_>>();
    widths.sort_by_key(|&group| (count * group > room, group));
    let fitting = widths
        .iter()
        .filter(|&&group| count * group <= room)
        .count();
    widths[..fitting].reverse();
    widths[fitting..].reverse();
    for group in widths {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits = per * segment / 8;
            // One statistic per part of a row in a slice: the row's segment, or
            // a group's columns.
            let span = if rows.group > 1 { segment } else { part };
            let units = per * (segment / span);
            let stats = file_rows(units);
            let layer = kind != 0;
            // The inverses: one register-file row a statistic, past the
            // means of layer statistics (the supplied RMS Main `0x9990`
            // reads row r's inverse at 32·r).
            let at = if layer { stats } else { 0 };
            if at + units > FILE_ROWS || (rows.group > 1 && parts > 1) {
                return Err(String::from("register file"));
            }
            let mut plan = Plan::new("vector-normalize");
            let mut sram = Sram { next: 0 };
            let xr = sram.chunks(flits, xload.flit())?;
            // Each row's statistic: one 8-byte cell, 32 bytes apart.
            let cells = sram.take(units * 32)?;
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            // A gain and a shift every row shares go to the register file when
            // they fit: one segment a slice, read by flit in the product.
            let segment_rows = segment / 8;
            let file_base = at + units;
            let in_file = !parameters.is_empty()
                && file_base + parameters.len() as u64 * segment_rows
                    <= FILE_ROWS
                && parameters.iter().all(|parameter| {
                    walks[parameter.4].iter().all(|&stride| stride == 0)
                });
            let mut shared = Vec::new();
            // The gain and the shift, every row of a slice, FP32 runs.
            let mut runs = Vec::new();
            for &(slot, view, load, bytes, walk) in &parameters {
                if in_file {
                    let raw = sram.take(segment * bytes)?;
                    inward.extend(rows.shared(
                        At::Address(view.at),
                        segment * bytes,
                        raw,
                    ));
                    shared.push((slot, raw, load));
                    continue;
                }
                let raw = sram.chunks(flits, 32)?;
                inward.extend(rows.transfers(
                    At::Address(view.at),
                    &walks[walk],
                    bytes,
                    segment * bytes,
                    raw,
                    segment * bytes,
                    true,
                )?);
                runs.push((slot, raw, load));
            }
            // The residual sum, rounded to the residual's encoding, back into
            // the residual; it is the source the statistics read.
            let source = match residual {
                Some(view) => {
                    let held = sram.chunks(flits, 32)?;
                    inward.extend(rows.transfers(
                        At::Address(view.at),
                        &walks[2],
                        xb,
                        segment * xb,
                        held,
                        segment * xb,
                        true,
                    )?);
                    plan.phase(inward);
                    let sum = sram.chunks(flits, 32)?;
                    let store =
                        Store::of(view.encoding).ok_or("residual encoding")?;
                    plan.run_pair(&pair(
                        Pair::Add,
                        xload,
                        xr,
                        held,
                        sum,
                        store,
                        flits.div_ceil(CHUNK),
                    )?);
                    plan.phase(rows.transfers(
                        At::Address(view.at),
                        &walks[2],
                        xb,
                        segment * xb,
                        sum,
                        segment * xb,
                        false,
                    )?);
                    sum
                }
                None => {
                    plan.phase(inward);
                    xr
                }
            };
            let mut wide = Vec::new();
            for &(slot, raw, load) in &runs {
                let gain_offset = slot == 1 && offset;
                if load == Load::F32 && !gain_offset {
                    wide.push(raw);
                    continue;
                }
                let run = sram.chunks(flits, 32)?;
                let main = if gain_offset {
                    through(
                        raw,
                        load,
                        flits,
                        run,
                        Store::F32,
                        &[FMA],
                        |main| {
                            main.unit(AT_FMA, scalar(ADD, 0), 1.0_f32.to_bits())
                        },
                    )?
                } else {
                    through(raw, load, flits, run, Store::F32, &[], |_| Ok(()))?
                };
                plan.run(&main, VECTOR);
                wide.push(run);
            }
            let accesses = span / 4;
            let group_flits = span / 8;
            // The run the scale reads: X, or the centred run for layer
            // statistics.
            let (scaled, scaled_load) = if layer {
                let mut mean = Main::new(2)?;
                mean.fetch_run(source, xload, flits)?;
                mean.reduce(FLOAT_ADD, accesses, units, 0)?;
                mean.group(FLOAT_ADD, rows.log())?;
                mean.unit(AT_DIV, scalar(DIV, 0), (part as f32).to_bits())?;
                plan.run_file(&mean, 0, stats)?;
                let centred = sram.chunks(flits, 32)?;
                let mut subtract = Main::new(10)?;
                subtract.fetch_run(source, xload, flits)?;
                subtract.chain(&[FMA])?;
                subtract.mode(AT_FMA, file(SUB_OP))?;
                subtract.per_row(0, READ_FMA, 0, group_flits, units)?;
                subtract.commit_run(centred, Store::F32, flits)?;
                plan.run(&subtract, VECTOR);
                (centred, Load::F32)
            } else {
                (source, xload)
            };
            let mut spread = Main::new(10)?;
            spread.fetch_run(scaled, scaled_load, flits)?;
            spread.chain(&[MUL0])?;
            spread.unit(AT_MUL0, scalar(MUL, 1), 0)?;
            spread.reduce(FLOAT_ADD, accesses, units, 0)?;
            spread.group(FLOAT_ADD, rows.log())?;
            spread.unit(AT_DIV, scalar(DIV, 0), (part as f32).to_bits())?;
            // The supplied RMS Main 0x8e40: every slice adds ε/G to its share
            // of the statistic by Clip Add ahead of the group sum.
            spread.0.set_u32(0x3f8, 0x1004)?;
            spread.0.set_u32(0x400, 0xf000_0103)?;
            spread.0.set_u32(
                0x408,
                (epsilon / f32::from(1_u16 << rows.log())).to_bits(),
            )?;
            // Each row's statistic leaves as an 8-byte cell into SRAM, 32
            // bytes apart, with no compaction (EXEC `0x2b`), as the supplied
            // RMS Main 0x8e40 commits it.
            spread.0.set_u16(0x1c0, 0)?;
            spread.0.set_u8(0x3f3, 0)?;
            spread.commit(cells, Store::F32, &[(units, 32)])?;
            spread.0.set_u8(0x10c, 8)?;
            spread.0.set_u8(0x10d, 8)?;
            plan.run(&spread, VECTOR);
            plan.run_file(&inverse(cells, units)?, at, units)?;
            if in_file {
                // Gain and shift into register-file rows, then x · inverse ·
                // γ + β: the supplied RMS Main 0x9990's Mul0 reads the inverse
                // by row and its Mul1 the gain by flit.
                let mut row = file_base;
                let mut readers = Vec::new();
                for &(slot, raw, load) in &shared {
                    // A BF16 gain or shift: the supplied RMS gain load.
                    if load == Load::Bf16 && !(slot == 1 && offset) {
                        plan.load_file(raw, row, segment_rows)?;
                        readers.push((slot, row));
                        row += segment_rows;
                        continue;
                    }
                    let mut fill = Main::new(2)?;
                    fill.fetch_run(raw, load, segment_rows)?;
                    if slot == 1 && offset {
                        fill.chain(&[FMA])?;
                        fill.unit(AT_FMA, scalar(ADD, 0), 1.0_f32.to_bits())?;
                        fill.0.set_u8(0x3f3, 1)?;
                    }
                    plan.run_file(&fill, row, segment_rows)?;
                    readers.push((slot, row));
                    row += segment_rows;
                }
                let yr = sram.chunks(flits, ystore.flit())?;
                let mut product = Main::new(10)?;
                product.fetch_run(scaled, scaled_load, flits)?;
                let at_row = |wanted: usize| {
                    readers
                        .iter()
                        .find(|&&(slot, _)| slot == wanted)
                        .map(|&(_, row)| row)
                };
                let mut chain = vec![MUL0];
                product.mode(AT_MUL0, file(MUL))?;
                product.reader(
                    0,
                    READ_MUL0,
                    BROADCAST,
                    32 * at,
                    &[2, group_flits, units],
                    &[0, 0, 32],
                )?;
                if let Some(row) = at_row(1) {
                    chain.push(MUL1);
                    product.mode(AT_MUL1, file(MUL))?;
                    product.reader(
                        1,
                        READ_MUL1,
                        CONTIGUOUS,
                        32 * row,
                        &[2, segment_rows, per],
                        &[16, 32, 0],
                    )?;
                }
                if let Some(row) = at_row(2) {
                    chain.push(FMA);
                    product.mode(AT_FMA, file(ADD))?;
                    product.reader(
                        2,
                        READ_FMA,
                        CONTIGUOUS,
                        32 * row,
                        &[2, segment_rows, per],
                        &[16, 32, 0],
                    )?;
                }
                product.chain(&chain)?;
                product.commit_run(yr, ystore, flits)?;
                plan.run(&product, VECTOR);
                plan.phase(rows.transfers(
                    At::Address(y.at),
                    &walks[1],
                    yb,
                    segment * yb,
                    yr,
                    segment * yb,
                    false,
                )?);
                return Ok(plan);
            }
            // x · inverse, then the gain and the shift.
            let last = wide.is_empty();
            let target = if last {
                sram.chunks(flits, ystore.flit())?
            } else {
                sram.chunks(flits, 32)?
            };
            let mut product = Main::new(10)?;
            product.fetch_run(scaled, scaled_load, flits)?;
            product.chain(&[MUL0])?;
            product.mode(AT_MUL0, file(MUL))?;
            product.reader(
                0,
                READ_MUL0,
                BROADCAST,
                32 * at,
                &[2, group_flits, units],
                &[0, 0, 32],
            )?;
            product.commit_run(
                target,
                if last { ystore } else { Store::F32 },
                flits,
            )?;
            plan.run(&product, VECTOR);
            let mut current = target;
            for (index, (&(slot, _, _), &run)) in
                runs.iter().zip(&wide).enumerate()
            {
                let last = index + 1 == wide.len();
                let next = if last {
                    sram.chunks(flits, ystore.flit())?
                } else {
                    sram.chunks(flits, 32)?
                };
                let (first, second) = if current < run {
                    (current, run)
                } else {
                    (run, current)
                };
                plan.run_pair(&pair(
                    if slot == 2 { Pair::Add } else { Pair::Mul },
                    Load::F32,
                    first,
                    second,
                    next,
                    if last { ystore } else { Store::F32 },
                    flits.div_ceil(CHUNK),
                )?);
                current = next;
            }
            plan.phase(rows.transfers(
                At::Address(y.at),
                &walks[1],
                yb,
                segment * yb,
                current,
                segment * yb,
                false,
            )?);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The schedule of one `Rotate` row over split-half pairs.
fn rotate(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let (Some(x), Some(cos), Some(sin), Some(y)) = (
        form.operand(0),
        form.operand(1),
        form.operand(2),
        form.operand(3),
    ) else {
        return Ok(None);
    };
    if form.operand(4).is_some() || form.attribute(0) != 0 {
        return Ok(None);
    }
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    let (Some((cload, cstore, cb)), Some((sload, _, _))) =
        (floating(cos), floating(sin))
    else {
        return Ok(None);
    };
    if y.rank != x.rank
        || y.extents != x.extents
        || cload != xload
        || sload != xload
    {
        return Ok(None);
    }
    let width = x.extents[x.rank - 1];
    // The rotary columns lead each row; the columns past them copy.
    let rotary = if form.attribute(1) == 0 {
        width
    } else {
        form.attribute(1)
    };
    let half = rotary / 2;
    if rotary > width || rotary % 2 != 0 || half % 8 != 0 {
        return Ok(None);
    }
    if rotary < width && x.encoding != y.encoding {
        return Ok(None);
    }
    let (Some(xw), Some(yw), Some(cw), Some(sw)) = (
        aligned_to(x, x, width),
        aligned_to(y, x, width),
        aligned_to(cos, x, half),
        aligned_to(sin, x, half),
    ) else {
        return Ok(None);
    };
    let Some((rows, walks)) = Rows::of(x, &[xw, yw, cw, sw], pes, 1) else {
        return Ok(None);
    };
    let built = blocked(&rows, |rows| -> Result<Plan, String> {
        let per = rows.per;
        let flits = per * rotary / 8;
        let chunks = flits.div_ceil(CHUNK);
        let mut plan = Plan::new("vector-rotate");
        let mut sram = Sram { next: 0 };
        let flit = xload.flit();
        let xr = sram.chunks(flits, flit)?;
        let cc = sram.chunks(flits, flit)?;
        let xs = sram.chunks(flits, flit)?;
        let ss = sram.chunks(flits, flit)?;
        let row = rotary * xb;
        let hb = half * xb;
        let x_at = At::Address(x.at);
        let mut inward =
            rows.transfers(x_at, &walks[0], xb, row, xr, row, true)?;
        // Swapped halves: X's right half to the left, its left half to the
        // right.
        inward.extend(rows.transfers(
            x_at.offset(hb as i64),
            &walks[0],
            xb,
            hb,
            xs,
            row,
            true,
        )?);
        inward.extend(rows.transfers(
            x_at,
            &walks[0],
            xb,
            hb,
            xs + hb,
            row,
            true,
        )?);
        for (table, walk, region) in
            [(cos, &walks[2], cc), (sin, &walks[3], ss)]
        {
            for side in [0, hb] {
                inward.extend(rows.transfers(
                    At::Address(table.at),
                    walk,
                    cb,
                    half * cb,
                    region + side,
                    row,
                    true,
                )?);
            }
        }
        plan.phase(inward);
        // [−sin | sin]: the left halves negated in place.
        let mut negate = Main::new(10)?;
        let half_flits = hb / flit;
        negate.fetch(
            ss,
            xload,
            &[(half_flits, flit as i64), (per, row as i64)],
        )?;
        negate.chain(&[MUL0])?;
        negate.unit(AT_MUL0, scalar(MUL, 0), (-1.0_f32).to_bits())?;
        negate.commit(
            ss,
            cstore,
            &[(half_flits, cstore.flit() as i64), (per, row as i64)],
        )?;
        plan.run(&negate, VECTOR);
        let u = sram.chunks(flits, 32)?;
        let v = sram.chunks(flits, 32)?;
        let yr = sram.chunks(flits, ystore.flit())?;
        plan.run_pair(&pair(Pair::Mul, xload, xr, cc, u, Store::F32, chunks)?);
        plan.run_pair(&pair(Pair::Mul, xload, xs, ss, v, Store::F32, chunks)?);
        plan.run_pair(&pair(Pair::Add, Load::F32, u, v, yr, ystore, chunks)?);
        let mut outward = rows.transfers(
            At::Address(y.at),
            &walks[1],
            yb,
            rotary * yb,
            yr,
            rotary * yb,
            false,
        )?;
        if rotary < width {
            let skip = (rotary * xb) as i64;
            outward.extend(rows.copy(
                x_at.offset(skip),
                &walks[0],
                At::Address(y.at).offset(skip),
                &walks[1],
                xb,
                (width - rotary) * xb,
            )?);
        }
        plan.phase(outward);
        Ok(plan)
    });
    Ok(built)
}

/// The schedule of one `Scan` (Sum, Prod, Max, Min) along X's innermost
/// axis: log-step prefixes, pass `s` combining each element with the one `s`
/// before it (after it for the reverse scan; the identity past the row's
/// end). Every DMA write starts on an 8-byte boundary: a shifted copy reads
/// from the shifted place and writes to the aligned one.
fn scan(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let (Some(x), Some(y)) = (form.operand(0), form.operand(5)) else {
        return Ok(None);
    };
    if [1, 2, 3, 4]
        .into_iter()
        .any(|slot| form.operand(slot).is_some())
    {
        return Ok(None);
    }
    let (combine, identity) = match form.attribute(0) {
        0 => (Pair::Add, 0.0_f32),
        1 => (Pair::Mul, 1.0),
        2 => (Pair::Max, f32::NEG_INFINITY),
        3 => (Pair::Min, f32::INFINITY),
        _ => return Ok(None),
    };
    if x.rank == 0
        || form.attribute(1) + 1 != x.rank as u64
        || form.attribute(2) > 1
    {
        return Ok(None);
    }
    // A reverse scan combines each element with the one `s` after it.
    let reverse = form.attribute(2) == 1;
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Ok(None);
    };
    if y.rank != x.rank || y.extents != x.extents {
        return Ok(None);
    }
    let width = x.extents[x.rank - 1];
    if width < 2 || width % 8 != 0 {
        return Ok(None);
    }
    let (Some(xw), Some(yw)) =
        (aligned_to(x, x, width), aligned_to(y, x, width))
    else {
        return Ok(None);
    };
    let Some((rows, walks)) = Rows::of(x, &[xw, yw], pes, 1) else {
        return Ok(None);
    };
    if rows.outer.len() > 1 {
        return Ok(None);
    }
    // Each row sits in a slot of `pitch` elements: the identity over `prefix`
    // elements ahead of the row (after it for the reverse scan), so pass s
    // copies every row from s elements back (ahead) into a run whose slots
    // keep the identity, and the alternating run combines the two runs.
    let prefix = (1_u64 << (width - 1).ilog2()).max(8);
    // A DMA read from an SRAM address 4 past an 8-byte word drops a word at
    // the block boundaries it crosses (8 KiB in `lab-x-src`; 1024-element rows
    // in 4 KiB slots drop words): each slot is a power of two of bytes up to
    // 2 KiB in aligned runs, inside which the shifted copies read whole. Rows
    // past that move into lanes.
    if prefix + width > 512 {
        return Ok(blocked(&rows, |rows| {
            scan_lanes(rows, &walks, x, y, combine, identity, reverse, width)
        }));
    }
    let pitch = (prefix + width).next_power_of_two();
    let lead = if reverse { 0 } else { prefix };
    let built = blocked(&rows, |rows| -> Result<Plan, String> {
        let per = rows.per;
        let flits = per * pitch / 8;
        let chunks = flits.div_ceil(CHUNK);
        let mut plan = Plan::new("vector-scan");
        let mut sram = Sram { next: 0 };
        let a = sram.take_at(CHUNK * chunks * 32, 8192)?;
        let c = sram.take_at(CHUNK * chunks * 32, 8192)?;
        let b = sram.take_at(CHUNK * chunks * 32, 8192)?;
        let region = CHUNK * chunks * 32;
        let mut inward = Vec::new();
        for run in [a, b, c] {
            inward.extend(rows.fill(
                &mut plan,
                &identity.to_bits().to_le_bytes(),
                region,
                run,
            )?);
        }
        let raw = if xload == Load::F32 {
            None
        } else {
            let raw = sram.take(per * width * xb)?;
            inward.extend(rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                width * xb,
                raw,
                width * xb,
                true,
            )?);
            Some(raw)
        };
        plan.phase(inward);
        match raw {
            None => plan.phase(rows.transfers(
                At::Address(x.at),
                &walks[0],
                4,
                width * 4,
                a + 4 * lead,
                pitch * 4,
                true,
            )?),
            Some(raw) => {
                let mut widen = Main::new(10)?;
                widen.fetch(
                    raw,
                    xload,
                    &[
                        (width / 8, xload.flit() as i64),
                        (per, (width * xb) as i64),
                    ],
                )?;
                widen.commit(
                    a + 4 * lead,
                    Store::F32,
                    &[(width / 8, 32), (per, (pitch * 4) as i64)],
                )?;
                plan.run(&widen, VECTOR);
            }
        }
        // The last pass commits Y's encoding into its own run.
        let narrow = if ystore == Store::F32 {
            None
        } else {
            Some(sram.chunks(flits, ystore.flit())?)
        };
        let (mut current, mut other) = (a, c);
        let mut shift = 1;
        while shift < width {
            let from = if reverse {
                current + 4 * shift
            } else {
                current + 4 * (lead - shift)
            };
            plan.phase(rows.local(from, b + 4 * lead, width * 4, pitch * 4)?);
            let last = 2 * shift >= width;
            let (target, store) = match narrow {
                Some(narrow) if last => (narrow, ystore),
                _ => (other, Store::F32),
            };
            plan.run_pair(&pair(
                combine,
                Load::F32,
                current.min(b),
                current.max(b),
                target,
                store,
                chunks,
            )?);
            std::mem::swap(&mut current, &mut other);
            shift *= 2;
        }
        let (out, flit) = match narrow {
            Some(narrow) => (narrow, yb),
            None => (current, 4),
        };
        plan.phase(rows.transfers(
            At::Address(y.at),
            &walks[1],
            yb,
            width * yb,
            out + flit * lead,
            pitch * flit,
            false,
        )?);
        Ok(plan)
    });
    Ok(built)
}

/// The schedule of one block of `Scan` rows past 512 slot elements: column
/// `j` of a slice's rows is flit `j`, row `r` lane `2r` (up to four rows a
/// slice), moved by one-word DMA fragments; the identity over `P` flits
/// ahead of the row (after it for the reverse scan), so pass `s` combines the
/// run with itself `32·s` bytes over.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn scan_lanes(
    rows: &Rows,
    walks: &[Vec<i64>],
    x: &View,
    y: &View,
    combine: Pair,
    identity: f32,
    reverse: bool,
    width: u64,
) -> Result<Plan, String> {
    let (Some((xload, _, xb)), Some((_, ystore, yb))) =
        (floating(x), floating(y))
    else {
        return Err(String::from("encoding"));
    };
    if rows.per > 4 {
        return Err(String::from("four lanes"));
    }
    let prefix = 1_u64 << (width - 1).ilog2();
    let chunks = width.div_ceil(CHUNK);
    let region = prefix + CHUNK * chunks;
    let (data, ident) = if reverse {
        (CHUNK * chunks - width, CHUNK * chunks)
    } else {
        (prefix, 0)
    };
    let mut plan = Plan::new("vector-scan");
    let mut sram = Sram { next: 0 };
    let a = sram.take(region * 32)?;
    let c = sram.take(region * 32)?;
    let bytes = identity.to_bits().to_le_bytes();
    let mut inward =
        rows.fill(&mut plan, &bytes, prefix * 32, a + 32 * ident)?;
    inward.extend(rows.fill(&mut plan, &bytes, prefix * 32, c + 32 * ident)?);
    if xload == Load::F32 {
        let row = walks[0].first().copied().unwrap_or(0) as u64 * xb;
        inward.extend(rows.lanes(
            Rowed::Hbm(At::Address(x.at), row),
            a + 32 * data,
            width,
            4,
            32,
            true,
        )?);
        plan.phase(inward);
    } else {
        // BF16 rows widen in SRAM, then move into the lanes.
        let raw = sram.take(rows.per * width * xb)?;
        let wide = sram.take(rows.per * width * 4)?;
        inward.extend(rows.transfers(
            At::Address(x.at),
            &walks[0],
            xb,
            width * xb,
            raw,
            width * xb,
            true,
        )?);
        plan.phase(inward);
        plan.run(
            &through(
                raw,
                xload,
                rows.per * width / 8,
                wide,
                Store::F32,
                &[],
                |_| Ok(()),
            )?,
            VECTOR,
        );
        plan.phase(rows.lanes(
            Rowed::Local(wide, width * 4),
            a + 32 * data,
            width,
            4,
            32,
            true,
        )?);
    }
    // The last pass commits Y's encoding into its own lanes.
    let narrow = if ystore == Store::F32 {
        None
    } else {
        Some(sram.take(region * ystore.flit())?)
    };
    let (mut current, mut other) = (a, c);
    let mut shift = 1;
    while shift < width {
        let (first, second) = if reverse {
            (current, current + 32 * shift)
        } else {
            (current + 32 * (prefix - shift), current + 32 * prefix)
        };
        let last = 2 * shift >= width;
        let (into, flit, store) = match narrow {
            Some(narrow) if last => (narrow, ystore.flit(), ystore),
            _ => (other, 32, Store::F32),
        };
        let target = if reverse { into } else { into + flit * prefix };
        plan.run_pair(&pair(
            combine,
            Load::F32,
            first,
            second,
            target,
            store,
            chunks,
        )?);
        std::mem::swap(&mut current, &mut other);
        shift *= 2;
    }
    let (out, flit) = match narrow {
        Some(narrow) => (narrow, ystore.flit()),
        None => (current, 32),
    };
    let row = walks[1].first().copied().unwrap_or(0) as u64 * yb;
    plan.phase(rows.lanes(
        Rowed::Hbm(At::Address(y.at), row),
        out + flit * data,
        width,
        yb,
        flit,
        false,
    )?);
    Ok(plan)
}
/// A Main of `route` for the rank composition: the supplied router TopK
/// images hold the split and concat layers off on route 10.
fn ranked_main(route: u8) -> Result<Main, String> {
    let mut main = Main::new(route)?;
    if route == 10 {
        main.0.set_u8(0x3f2, 0)?;
        main.0.set_u8(0x3f3, 0)?;
    }
    Ok(main)
}

/// The schedule of one `TopK` of the `k` largest of BF16 rows by rank, as
/// the supplied router TopK (`topk_by_score_naive`, commands 402-469 of its
/// mid task): one row a slice; the pack Main writes each score's
/// BF16 bits with its column in the low half (`And 0xffff0000`, `Or` of the
/// column run in the register file); the flip Main writes ordered integer
/// keys (`Xor` of the magnitude bits where the word is negative) with the
/// column's complement as the low half, so equal scores rank the lower
/// column first; the keys enter the register file (opcode 13); the
/// pairwise Main takes each key's saturating difference from every key
/// (FXP Add op 4 with the broadcast key), and the route-14 Main counts the
/// positive differences of each key: its rank. Unsorted with `k` 4 or 8, as
/// the supplied task, the tag Main (compaction `0x12`) marks the ranks
/// below `k` and the keep Main (compaction `0x1121`) commits the `k` marked
/// words packed, in column order. Sorted, the offset Main writes each rank
/// less `r` for every `r < k`, and the select Main, the rank count's
/// composition, sums each packed word times the 1 its rank `r` takes: the
/// word of rank `r` into slot `r`. The value Main keeps the score half
/// (`And 0xffff0000`, BF16 cast), the index Main the column half (`And
/// 0xffff`); an I64 index widens by one SRAM transfer into words of its
/// own.
fn ranked(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    let Some(x) = form.operand(0) else {
        return Ok(None);
    };
    let (values, indices) = (form.operand(1), form.operand(2));
    let k = form.attribute(0);
    let sorted = form.attribute(2) != 0;
    let width = x.extents[x.rank.max(1) - 1];
    if x.rank == 0
        || x.encoding != Encoding::Bf16
        || form.attribute(1) == 0
        || k == 0
        || k > TOPK_KEPT
        || k > width
        || width % 8 != 0
        || width > TOPK_WIDTH
    {
        return Ok(None);
    }
    let mut walks = vec![match aligned_to(x, x, width) {
        Some(walk) => walk,
        None => return Ok(None),
    }];
    let mut outputs = Vec::new();
    for (view, index) in [(values, false), (indices, true)] {
        let Some(view) = view else { continue };
        let bytes = match (index, view.encoding) {
            (false, Encoding::F32) => 4,
            (false, Encoding::Bf16) => 2,
            (true, Encoding::I32) => 4,
            (true, Encoding::I64) => 8,
            _ => return Ok(None),
        };
        if view.rank != x.rank
            || view.extents[..x.rank - 1] != x.extents[..x.rank - 1]
            || view.extents[x.rank - 1] != k
        {
            return Ok(None);
        }
        let Some(walk) = aligned_to(view, x, k) else {
            return Ok(None);
        };
        outputs.push((*view, index, bytes, walks.len()));
        walks.push(walk);
    }
    if outputs.is_empty() {
        return Ok(None);
    }
    let Some((rows, walks)) = Rows::of(x, &walks, pes, 1) else {
        return Ok(None);
    };
    let log = (SLICES * u64::from(pes.clamp(1, 4)))
        .next_power_of_two()
        .ilog2();
    let built = blocked(&rows, |rows| -> Result<Plan, String> {
        if rows.per > 1 {
            return Err(String::from("one row a slice"));
        }
        let flits = width / 8;
        let mut plan = Plan::new("vector-topk");
        let mut sram = Sram { next: 0 };
        let xr = sram.take(width * 2)?;
        let lr = sram.take(width * 4)?;
        let pk = sram.take(width * 4)?;
        let ky = sram.take(width * 4)?;
        let df = sram.take(width * width * 4)?;
        let rk = sram.take(width * 4)?;
        let kept = sram.take(32)?;
        let ov = sram.take(32)?;
        let oi = sram.take(32)?;
        let wide = sram.take(8 * TOPK_KEPT)?;
        let columns = plan
            .constant((0..width as u32).flat_map(u32::to_le_bytes).collect());
        let fixed = vec![0; rows.outer.len()];
        let mut inward = rows.transfers(
            At::Address(x.at),
            &walks[0],
            2,
            width * 2,
            xr,
            width * 2,
            true,
        )?;
        inward.extend(rows.transfers(
            At::Constant(columns, 0),
            &fixed,
            4,
            width * 4,
            lr,
            width * 4,
            true,
        )?);
        plan.phase(inward);
        // Register-file rows: the columns from row 0, the keys past them.
        plan.load_rows(lr, 0, flits, log);
        // Pack (supplied 403): the score's BF16 bits | its column.
        let mut pack = ranked_main(10)?;
        pack.fetch(xr, Load::Bf16, &[(flits, 16)])?;
        pack.commit(pk, Store::F32, &[(flits, 32)])?;
        pack.logic(&[AND, OR])?;
        pack.unit(AT_AND, scalar(1, 0), 0xffff_0000)?;
        pack.mode(AT_OR, file(1))?;
        pack.reader(0, READ_OR, CONTIGUOUS, 0, &[flits], &[32])?;
        plan.run_next(&pack, VECTOR);
        // Flip (supplied 410): where the word is negative (Branch less than
        // 0) Xor scalar 1, else scalar 0: the magnitude bits turn and the
        // column turns into its complement.
        let mut flip = ranked_main(10)?;
        flip.fetch(pk, Load::F32, &[(flits, 32)])?;
        flip.0.set_u16(0x54, 4)?;
        flip.commit(ky, Store::F32, &[(flits, 32)])?;
        flip.logic(&[XOR])?;
        flip.unit(AT_XOR, FLIP_MODE, 0x0000_ffff)?;
        flip.0.set_u32(AT_XOR + 12, 0x7fff_ffff)?;
        flip.0.set_u32(0x230, compare_word(false, 2))?;
        plan.run_next(&flip, VECTOR);
        plan.load_rows(ky, flits, flits, log);
        // Pairwise (supplied 422): key i − key j, saturating, for every j.
        let mut pairwise = ranked_main(10)?;
        pairwise.fetch(ky, Load::F32, &[(flits, 32), (width, 0)])?;
        pairwise.0.set_u16(0x54, 4)?;
        pairwise.commit(df, Store::F32, &[(width * flits, 32)])?;
        pairwise.fixed(&[0])?;
        pairwise.mode(AT_FXP_ADD, file(SATURATING_SUB))?;
        pairwise.reader(
            0,
            READ_FXP_ADD,
            BROADCAST,
            32 * flits,
            &[flits, width],
            &[0, 4],
        )?;
        plan.run_next(&pairwise, VECTOR);
        // Rank (supplied 433): the route-14 Main reads the differences of
        // two keys flit by flit, the AND writes 1 where a difference is
        // positive (Branch greater than 0) and 0 elsewhere, the reduce sums
        // each key's ones, and each 8-byte cell holds the two keys' ranks.
        let wide_row = 4 * width as i64;
        let mut count = Main::new(14)?;
        count.fetch(
            df,
            Load::F32,
            &[
                (1, 32),
                (2, wide_row),
                (flits, 32),
                (width / 2, 2 * wide_row),
            ],
        )?;
        count.0.set_u16(0x54, 4)?;
        count.0.set_u32(0xf8, COUNT_TENSOR)?;
        count.commit(rk, Store::F32, &[(width / 2, 8)])?;
        count.0.set_u8(0x10c, 8)?;
        count.0.set_u8(0x10d, 8)?;
        count.logic(&[AND])?;
        count.unit(AT_AND, COUNT_MODE, 0)?;
        count.0.set_u32(AT_AND + 12, 1)?;
        count.0.set_u32(0x230, compare_word(false, 3))?;
        count.0.set_u32(0x3b0, 0x0125)?;
        count.0.set_u16(
            0x3b3,
            u16::try_from(width / 4).map_err(|_| "rank accesses")?,
        )?;
        for (axis, limit) in
            [2, 2, flits, width / 2, 1, 1, 1, 1].into_iter().enumerate()
        {
            count.0.set_u16(
                0x3c0 + 2 * axis,
                u16::try_from(limit).map_err(|_| "rank limit")?,
            )?;
        }
        count.0.set_u8(0x3d1, 1)?;
        count.0.set_u8(0x3d3, 2)?;
        plan.run_next(&count, VECTOR_TENSOR);
        if !sorted && (k == 4 || k == 8) {
            // Tag (supplied 441): the ranks below k (Branch less than k).
            let mut tag = ranked_main(10)?;
            tag.fetch(rk, Load::F32, &[(flits, 32)])?;
            tag.0.set_u16(0x54, 4)?;
            tag.0.set_u16(0x1c0, TAG)?;
            tag.0.set_u32(0x230, compare_word(false, 2))?;
            tag.0.set_u32(0x238, k as u32)?;
            tag.mode(0x248, TAG_WRITE)?;
            plan.run_next(&tag, VECTOR_TAGS);
            // Keep (supplied 449): the k tagged words packed, one commit of
            // 4k bytes (the keep compaction commits whole packets of its
            // lanes).
            let mut keep = ranked_main(10)?;
            keep.fetch(pk, Load::F32, &[(flits, 32)])?;
            keep.0.set_u16(0x54, 4)?;
            keep.commit(kept, Store::F32, &[])?;
            keep.0.set_u8(0x10c, 4 * k as u8)?;
            keep.0.set_u8(0x10d, 4 * k as u8)?;
            keep.0.set_u16(0x1c0, KEEP)?;
            keep.mode(0x230, TAG_READ)?;
            plan.run_next(&keep, VECTOR);
        } else {
            // Offset: rank_j − r for every r below k (k reps of the rank run,
            // FXP Add op 4 with r broadcast from the column run), into the
            // differences' region.
            let reps = k.next_multiple_of(2);
            let mut offset = ranked_main(10)?;
            offset.fetch(rk, Load::F32, &[(flits, 32), (reps, 0)])?;
            offset.0.set_u16(0x54, 4)?;
            offset.commit(df, Store::F32, &[(reps * flits, 32)])?;
            offset.fixed(&[0])?;
            offset.mode(AT_FXP_ADD, file(SATURATING_SUB))?;
            offset.reader(
                0,
                READ_FXP_ADD,
                BROADCAST,
                0,
                &[flits, reps],
                &[0, 4],
            )?;
            plan.run_next(&offset, VECTOR);
            // The packed words into the register-file rows past the keys.
            plan.load_rows(pk, 2 * flits, flits, log);
            // Select: the rank count's route-14 composition over the
            // offsets of two reps flit by flit; the AND writes 1 where an
            // offset is 0 (Branch equal to 0) and 0 elsewhere, FXP Mul takes
            // its product with the packed word from the register file, and
            // the IntAdd over the row leaves the word of rank r in slot r,
            // two slots an 8-byte cell.
            let mut select = Main::new(14)?;
            select.fetch(
                df,
                Load::F32,
                &[
                    (1, 32),
                    (2, wide_row),
                    (flits, 32),
                    (reps / 2, 2 * wide_row),
                ],
            )?;
            select.0.set_u16(0x54, 4)?;
            select.0.set_u32(0xf8, COUNT_TENSOR)?;
            select.commit(kept, Store::F32, &[(reps / 2, 8)])?;
            select.0.set_u8(0x10c, 8)?;
            select.0.set_u8(0x10d, 8)?;
            select.logic(&[AND])?;
            select.unit(AT_AND, COUNT_MODE, 0)?;
            select.0.set_u32(AT_AND + 12, 1)?;
            select.0.set_u32(0x230, compare_word(false, 1))?;
            select.fixed(&[2])?;
            select.mode(AT_FXP_MUL, file(FXP_MUL_OP))?;
            select.reader(
                0,
                READ_FXP_MUL,
                CONTIGUOUS,
                32 * 2 * flits,
                &[2, flits, reps / 2],
                &[0, 32, 0],
            )?;
            select.0.set_u32(0x3b0, 0x0125)?;
            select.0.set_u16(
                0x3b3,
                u16::try_from(width / 4).map_err(|_| "rank accesses")?,
            )?;
            for (axis, limit) in
                [2, 2, flits, reps / 2, 1, 1, 1, 1].into_iter().enumerate()
            {
                select.0.set_u16(
                    0x3c0 + 2 * axis,
                    u16::try_from(limit).map_err(|_| "rank limit")?,
                )?;
            }
            select.0.set_u8(0x3d1, 1)?;
            select.0.set_u8(0x3d3, 2)?;
            plan.run_next(&select, VECTOR_TENSOR);
        }
        // Value (supplied 456): the score half; four words as the supplied
        // 16-byte fetch and 8-byte BF16 commit, eight as one flit.
        if let Some(&(view, ..)) = outputs.iter().find(|output| !output.1) {
            let store = Store::of(view.encoding).ok_or("value encoding")?;
            let mut value = ranked_main(10)?;
            if k <= 4 && store == Store::Bf16 {
                value.fetch(kept, Load::F32, &[(1, 16)])?;
                value.0.set_u8(0x1c, 16)?;
                value.0.set_u16(0x54, 2)?;
                value.commit(ov, store, &[])?;
                value.0.set_u8(0x10c, 8)?;
                value.0.set_u8(0x10d, 8)?;
            } else {
                value.fetch(kept, Load::F32, &[(1, 32)])?;
                value.0.set_u16(0x54, 4)?;
                value.commit(ov, store, &[])?;
            }
            value.logic(&[AND])?;
            value.unit(AT_AND, scalar(1, 0), 0xffff_0000)?;
            plan.run_next(&value, VECTOR);
        }
        // Index (supplied 463): the column half, one 32-bit word each.
        if outputs.iter().any(|output| output.1) {
            let mut index = ranked_main(10)?;
            index.fetch(kept, Load::F32, &[(1, 32)])?;
            index.0.set_u16(0x54, 4)?;
            index.commit(oi, Store::F32, &[])?;
            index.logic(&[AND])?;
            index.unit(AT_AND, scalar(1, 0), 0x0000_ffff)?;
            plan.run_next(&index, VECTOR);
        }
        plan.settle();
        let mut outward = Vec::new();
        for &(view, index, bytes, walk) in &outputs {
            let stage = match (index, bytes) {
                (false, _) => ov,
                (true, 8) => {
                    plan.phase(rows.spread(oi, wide, 4, k, 8));
                    wide
                }
                (true, _) => oi,
            };
            outward.extend(rows.moves(
                At::Address(view.at),
                &walks[walk],
                bytes,
                k * bytes,
                stage,
                k * bytes,
                false,
                Span::Lead,
            )?);
        }
        plan.phase(outward);
        Ok(plan)
    });
    Ok(built)
}

/// The schedule of one `TopK` along X's innermost axis: the rank
/// composition of [`ranked`] where its form holds, else `k` rounds, each the
/// row maximum of V, its first column, the value and index into column `r`
/// of the outputs, and that cell's removal from V.
fn top_k(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    if let Some(plan) = ranked(form, pes)? {
        return Ok(Some(plan));
    }
    let Some(x) = form.operand(0) else {
        return Ok(None);
    };
    let (values, indices) = (form.operand(1), form.operand(2));
    if values.is_none() && indices.is_none() {
        return Ok(None);
    }
    let k = form.attribute(0);
    let largest = form.attribute(1) != 0;
    let Some((xload, _, xb)) = floating(x) else {
        return Ok(None);
    };
    let width = x.extents[x.rank.max(1) - 1];
    if x.rank == 0
        || k == 0
        || k > width
        || k > 32
        || width % 8 != 0
        || width >= 1 << 23
    {
        return Ok(None);
    }
    // FP32 labels span + j share one exponent with the sentinel 2·span − 1
    // (every mantissa bit set), so a label ORed into the sentinel stays the
    // sentinel.
    let span = (width + 1).next_power_of_two();
    let mut walks = vec![match aligned_to(x, x, width) {
        Some(walk) => walk,
        None => return Ok(None),
    }];
    let mut outputs = Vec::new();
    for (view, index) in [(values, false), (indices, true)] {
        let Some(view) = view else { continue };
        let bytes = match (index, view.encoding) {
            (false, Encoding::F32) => 4,
            (false, Encoding::Bf16) => 2,
            (true, Encoding::I32) => 4,
            (true, Encoding::I64) => 8,
            _ => return Ok(None),
        };
        if view.rank != x.rank
            || view.extents[..x.rank - 1] != x.extents[..x.rank - 1]
            || view.extents[x.rank - 1] != k
        {
            return Ok(None);
        }
        let Some(walk) = aligned_to(view, x, k) else {
            return Ok(None);
        };
        outputs.push((*view, index, bytes, walks.len()));
        walks.push(walk);
    }
    for group in groups(width, pes) {
        let Some((rows, walks)) = Rows::of(x, &walks, pes, group) else {
            continue;
        };
        let segment = rows.segment;
        let built = blocked(&rows, |rows| -> Result<Plan, String> {
            let per = rows.per;
            let flits_row = segment / 8;
            let flits = per * flits_row;
            let units = file_rows(per);
            // Register-file rows: maxima, least integer labels, least FP32
            // labels.
            let (least, least_float) = (units, 2 * units);
            if 3 * units > FILE_ROWS {
                return Err(String::from("register file"));
            }
            let mut plan = Plan::new("vector-topk");
            let mut sram = Sram { next: 0 };
            let xr = sram.take(flits * xload.flit())?;
            let zr = sram.take(units * 32)?;
            let ov = sram.take(k * units * 32)?;
            let oi = sram.take(k * units * 32)?;
            let dr = sram.chunks(flits, 32)?;
            let sr = sram.chunks(flits, 32)?;
            let kr = sram.chunks(flits, 32)?;
            let lr = sram.chunks(flits, 32)?;
            let fr = sram.chunks(flits, 32)?;
            let v0 = sram.chunks(flits, 32)?;
            let v1 = sram.chunks(flits, 32)?;
            let pr = sram.chunks(flits, 32)?;
            let label = plan.constant(
                (0..width as u32).flat_map(u32::to_le_bytes).collect(),
            );
            let float = plan.constant(
                (0..width)
                    .flat_map(|j| ((span + j) as f32).to_bits().to_le_bytes())
                    .collect(),
            );
            let mut inward = rows.transfers(
                At::Address(x.at),
                &walks[0],
                xb,
                segment * xb,
                xr,
                segment * xb,
                true,
            )?;
            inward.extend(rows.fill(&mut plan, &[0], units * 32, zr)?);
            let fixed = vec![0; rows.outer.len()];
            inward.extend(rows.transfers(
                At::Constant(label, 0),
                &fixed,
                4,
                segment * 4,
                lr,
                segment * 4,
                true,
            )?);
            inward.extend(rows.transfers(
                At::Constant(float, 0),
                &fixed,
                4,
                segment * 4,
                fr,
                segment * 4,
                true,
            )?);
            plan.phase(inward);
            // V: X, or −X for the smallest, in FP32.
            plan.run(
                &if largest {
                    through(xr, xload, flits, v0, Store::F32, &[], |_| Ok(()))?
                } else {
                    through(
                        xr,
                        xload,
                        flits,
                        v0,
                        Store::F32,
                        &[MUL0],
                        |main| {
                            main.unit(
                                AT_MUL0,
                                scalar(MUL, 0),
                                (-1.0_f32).to_bits(),
                            )
                        },
                    )?
                },
                VECTOR,
            );
            let value_store =
                outputs.iter().find(|output| !output.1).map(|output| {
                    if output.2 == 2 {
                        Store::Bf16
                    } else {
                        Store::F32
                    }
                });
            let (mut current, mut other) = (v0, v1);
            for round in 0..k {
                let mut maximum = Main::new(2)?;
                maximum.fetch_run(current, Load::F32, flits)?;
                maximum.reduce(FLOAT_MAX, segment / 4, per, NEG_INFINITY)?;
                maximum.group(FLOAT_MAX, rows.log())?;
                plan.run_file(&maximum, 0, units)?;
                plan.run(
                    &distance(
                        current,
                        Load::F32,
                        flits,
                        flits_row,
                        per,
                        dr,
                        true,
                    )?,
                    VECTOR,
                );
                label_keys(&mut plan, dr, width as u32, sr, lr, kr, flits)?;
                let mut first = Main::new(2)?;
                first.fetch_run(kr, Load::F32, flits)?;
                first.reduce(INT_MIN, segment / 4, per, 0x7fff_ffff)?;
                first.group(INT_MIN, rows.log())?;
                plan.run_file(&first, least, units)?;
                if let Some(store) = value_store {
                    let mut value = Main::new(10)?;
                    value.fetch_run(zr, Load::F32, units)?;
                    value.chain(if largest { &[FMA] } else { &[FMA, MUL0] })?;
                    if !largest {
                        value.unit(
                            AT_MUL0,
                            scalar(MUL, 0),
                            (-1.0_f32).to_bits(),
                        )?;
                    }
                    value.mode(AT_FMA, file(ADD))?;
                    value.per_lane(0, READ_FMA, 0, units)?;
                    value.commit_run(ov + round * units * 32, store, units)?;
                    plan.run(&value, VECTOR);
                }
                if outputs.iter().any(|output| output.1) {
                    plan.run(
                        &integers(zr, least, units, oi + round * units * 32)?,
                        VECTOR,
                    );
                }
                if round + 1 == k {
                    break;
                }
                // The least FP32 label, then the removal term of every cell.
                label_keys(
                    &mut plan,
                    dr,
                    ((2 * span - 1) as f32).to_bits(),
                    sr,
                    fr,
                    kr,
                    flits,
                )?;
                let mut first = Main::new(2)?;
                first.fetch_run(kr, Load::F32, flits)?;
                first.reduce(INT_MIN, segment / 4, per, 0x7fff_ffff)?;
                first.group(INT_MIN, rows.log())?;
                plan.run_file(&first, least_float, units)?;
                // e = key − least: +0 at the cell alone. Where e > 0 the Logic
                // unit writes FLT_MAX, ahead of the FMA's + FLOOR: 0 there,
                // FLOOR at the cell.
                let mut excess = Main::new(10)?;
                excess.fetch_run(kr, Load::F32, flits)?;
                excess.chain(&[FMA])?;
                excess.mode(AT_FMA, file(SUB_OP))?;
                excess.per_row(
                    0,
                    READ_FMA,
                    32 * least_float,
                    flits_row,
                    per,
                )?;
                excess.commit_run(dr, Store::F32, flits)?;
                plan.run(&excess, VECTOR);
                let mut removal = Main::new(10)?;
                removal.fetch_run(dr, Load::F32, flits)?;
                removal.logic(&[AND])?;
                removal.unit(AT_AND, 0x1100_0231, FLOOR & 0x7fff_ffff)?;
                removal.chain(&[FMA])?;
                removal.unit(AT_FMA, scalar(ADD, 0), FLOOR)?;
                removal.commit_run(pr, Store::F32, flits)?;
                plan.run_branch(&removal, BRANCH_GREATER);
                let (first, second) = (current.min(pr), current.max(pr));
                plan.run_pair(&pair(
                    Pair::Add,
                    Load::F32,
                    first,
                    second,
                    other,
                    Store::F32,
                    flits.div_ceil(CHUNK),
                )?);
                std::mem::swap(&mut current, &mut other);
            }
            // Round r's eight rows a flit into column r of each output row.
            let mut outward = Vec::new();
            for &(view, index, bytes, walk) in &outputs {
                if index && bytes == 8 {
                    let mut clear = rows.moves(
                        At::Address(view.at),
                        &walks[walk],
                        8,
                        8 * k,
                        oi,
                        8 * k,
                        false,
                        Span::Lead,
                    )?;
                    let wide = plan.constant(vec![0; 8192]);
                    for (transfer, _) in &mut clear {
                        transfer.source = At::Constant(wide, 0);
                        for axis in &mut transfer.axes {
                            axis.1 = 0;
                        }
                    }
                    plan.phase(clear);
                }
                for round in 0..k {
                    let (stage, pitch) = if index {
                        (oi + round * units * 32, 4)
                    } else {
                        (ov + round * units * 32, bytes)
                    };
                    outward.extend(rows.moves(
                        At::Address(view.at).offset((round * bytes) as i64),
                        &walks[walk],
                        bytes,
                        if index { 4 } else { bytes },
                        stage,
                        pitch,
                        false,
                        Span::Lead,
                    )?);
                }
            }
            plan.phase(outward);
            Ok(plan)
        });
        if let Some(plan) = built {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The schedule of one row on the vector units: `Some` for the row kinds and
/// forms these programs' rules take.
pub(crate) fn plan(form: &Form, pes: u8) -> Result<Option<Plan>, String> {
    match form.row {
        Opcode::Softmax => softmax(form, pes),
        Opcode::Reduce => reduce(form, pes),
        Opcode::Normalize => normalize(form, pes),
        Opcode::Rotate => rotate(form, pes),
        Opcode::Scan => scan(form, pes),
        Opcode::TopK => top_k(form, pes),
        _ => Ok(None),
    }
}

fn place(row: Opcode, form: &Form, unit: &mut Unit) -> Result<bool, String> {
    if form.row != row {
        return Ok(false);
    }
    match plan(form, unit.pes())? {
        Some(plan) => {
            plan.place(unit)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

pub(crate) fn softmax_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::Softmax, form, unit)
}
pub(crate) fn reduce_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::Reduce, form, unit)
}
pub(crate) fn normalize_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::Normalize, form, unit)
}
pub(crate) fn rotate_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::Rotate, form, unit)
}
pub(crate) fn scan_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::Scan, form, unit)
}
pub(crate) fn top_k_program(
    form: &Form,
    unit: &mut Unit,
) -> Result<bool, String> {
    place(Opcode::TopK, form, unit)
}
