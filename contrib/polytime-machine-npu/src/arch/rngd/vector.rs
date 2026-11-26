//! The Main images of the vector unit in the compositions of the official
//! row reductions and element maps.
//!
//! A vector flit is eight 32-bit lanes: eight consecutive elements of one run.
//! A route-2 Main folds each row's 4-lane units in its reduce unit (`0x25`:
//! `(x0 + x3) + (x1 + x2)` a unit, the units added in row order), folds the
//! group of slices through the VRU and writes each row's value into the
//! vector register file, eight rows a register-file row; a route-10 Main
//! commits its flits to slice SRAM. The alternating-run Main takes 16-flit
//! chunks of two runs in turn: the first chunk writes the register file, the
//! second reads it, and the second run's flits commit. Each unit of the FP
//! cluster carries its mode word and its FP32 scalar words.

use ::alloc::vec::Vec;

use crate::consts::{
    MAIN_BYTES, MXFP4_CODE_SRAM, MXFP4_FETCH, MXFP4_MAGNITUDE, MXFP4_ROW_SRAM,
    MXFP4_SCALE_SRAM, MXFP4_SIGNED, MXFP4_TAGS, MXFP4_WORD_SRAM, VECTOR_AND,
    VECTOR_CHUNK, VECTOR_CLIP_ADD, VECTOR_CLIP_MAX, VECTOR_CLIP_MIN,
    VECTOR_COUNT16, VECTOR_DIV, VECTOR_EXP, VECTOR_FMA, VECTOR_FPU,
    VECTOR_FXP_ADD, VECTOR_FXP_LSHIFT, VECTOR_FXP_MUL, VECTOR_LIMIT,
    VECTOR_LSHIFT, VECTOR_MUL0, VECTOR_MUL1, VECTOR_OR, VECTOR_PAIR_ROWS,
    VECTOR_RING, VECTOR_RSHIFT, VECTOR_XOR,
};

/// Where a Main sends its flits: the register file, slice SRAM, or the
/// transpose engine, which writes their transpose into slice SRAM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Route {
    File = 2,
    Commit = 10,
    Transpose = 12,
}

/// One unit of the FP cluster, by its place in the route word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Fp {
    Fma = 0,
    Fpu = 1,
    Exp = 2,
    Mul0 = 3,
    Mul1 = 4,
}

/// One unit of the FXP cluster, by its place in the route word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Fxp {
    Add = 0,
    Mul = 2,
}

/// The row operation of the reduce unit and of the VRU group fold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Reduction {
    IntAdd = 0,
    IntMin = 2,
    FloatAdd = 3,
    FloatMax = 4,
}

/// The module a register-file reader feeds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Module {
    Or = 0x02,
    FxpAdd = 0x06,
    FxpMul = 0x08,
    Fma = 0x0a,
    Fpu = 0x0b,
    Mul0 = 0x0d,
    Mul1 = 0x0e,
    Divide = 0x0f,
    ClipAdd = 0x10,
    ClipMax = 0x11,
    ClipMin = 0x12,
}

/// One unit of the Logic cluster, by its place in the route word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Logic {
    And = 0,
    Or = 1,
}

/// What the alternating-run Main computes of the stream chunk and the
/// register-file chunk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pair {
    /// FMA MulF: the product of the two runs.
    Mul,
    /// FXP Mul, wrapping: the 32-bit product of the two runs.
    MulInt,
    /// Mul0 by the scalar, then FMA AddF: `alpha · second + first`.
    Axpy,
    /// FXP Mul by the scalar, then FXP Add, wrapping.
    AxpyInt,
    /// FMA SubF, then the FPU of `op`: `op(second − first)`.
    SubThen(u64),
    /// Logic OR of the two runs.
    Or,
    /// Clip Add of the two runs.
    Add,
    /// Clip Max of the two runs.
    Max,
    /// Clip Min of the two runs.
    Min,
}

/// One Main image under construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Main(pub(crate) [u8; MAIN_BYTES]);

impl Fp {
    /// Answers the offset of the mode word of the unit.
    pub(crate) const fn at(self) -> usize {
        match self {
            Self::Fma => VECTOR_FMA,
            Self::Fpu => VECTOR_FPU,
            Self::Exp => VECTOR_EXP,
            Self::Mul0 => VECTOR_MUL0,
            Self::Mul1 => VECTOR_MUL1,
        }
    }
}

impl Fxp {
    /// Answers the offset of the mode word of the unit.
    pub(crate) const fn at(self) -> usize {
        match self {
            Self::Add => VECTOR_FXP_ADD,
            Self::Mul => VECTOR_FXP_MUL,
        }
    }
}

/// Answers a unit's mode word with the scalar operand: operation `op`,
/// operand pair `arg` (0 stream∘scalar, 2 scalar∘stream), every lane.
pub(crate) const fn scalar(op: u64, arg: u64) -> u64 {
    0xf000_0100 | (arg << 4) | op
}

/// Answers a unit's mode word with the scalar operand on the stream chunk of
/// an alternating run alone (Equal, ID 8, mask 8).
pub(crate) const fn stream(op: u64, arg: u64) -> u64 {
    0x8800_0200 | (arg << 4) | op
}

/// Answers a unit's mode word with the register-file operand, every lane.
pub(crate) const fn file(op: u64) -> u64 {
    0x00f0_0000_0001_0000 | op
}

/// Answers a unit's mode word with the register-file operand on the stream
/// chunk of an alternating run alone (Equal, ID 8, mask 8).
pub(crate) const fn paired(op: u64, arg: u64) -> u64 {
    0x0088_0000_0002_0000 | (arg << 4) | op
}

impl Main {
    /// Answers a Main of `route` whose every unit passes its input on.
    pub(crate) fn new(route: Route) -> Self {
        let mut main = Self([0; MAIN_BYTES]);
        main.0[0x10..0x18].fill(0xff);
        for axis in 0..8 {
            main.u16(0x20 + 2 * axis, 1);
        }
        main.u32(0x0c, 0x80);
        main.0[0x59] = 8;
        main.0[0x5c] = 1;
        main.0[0x80] = route as u8;
        // vector route: IO from the VAU, Arithmetic from the data path
        main.u16(0x160, 0x1005);
        main.0[0x164] = 0xff;
        main.u32(0x1c8, 0x0005_0000);
        main.u32(0x250, 0x0060_0000);
        main.u32(0x2d0, 0x0005_0000);
        main.u32(0x338, 0x0060_0000);
        main.u32(0x3f8, 0x4000);
        main.0[0x3f2] = 1;
        if route == Route::Commit {
            main.0[0x3f3] = 1;
        }
        main
    }

    /// Answers the Main of the transpose engine over `rows` BF16 rows of
    /// `row` bytes at SRAM `input`, as the official attention tasks relayout
    /// their values (route 12, Start `0x33`): each block of four rows by 16
    /// columns turns into 16 entries of four (8-byte commits), and entry
    /// (column c, row group g) lands at `output + c·2·rows + 8g`, the
    /// row-major transpose.
    pub(crate) fn transpose(
        rows: u64,
        row: u64,
        input: u64,
        output: u64,
    ) -> Self {
        let (blocks, groups) = ((row / 32) as u16, (rows / 4) as u16);
        let mut main = Self([0; MAIN_BYTES]);
        main.0[0x10..0x18].fill(0xff);
        main.0[0x140..0x160].fill(0xff);
        for axis in 0..8 {
            main.u16(0x20 + 2 * axis, 1);
            main.u16(0x110 + 2 * axis, 1);
            main.u16(0x3c0 + 2 * axis, 1);
        }
        main.0[0x59] = 8;
        main.0[0x5c] = 1;
        main.u32(0x0c, 0x80);
        main.u32(0x18, input as u32);
        main.0[0x1c] = 16;
        // [16-byte access, 2 per block row, 4 rows, column blocks, row groups]
        for (axis, limit) in [(1, 2), (2, 4), (3, blocks), (4, groups)] {
            main.u16(0x20 + 2 * axis, limit);
        }
        let strides = [(0, 16), (1, 16), (2, row), (3, 32), (4, 4 * row)];
        for (axis, stride) in strides {
            main.u32(0x30 + 4 * axis, stride as u32);
        }
        main.u32(0x50, (rows * row / 16) as u32);
        main.u16(0x54, 2);
        main.0[0x80] = Route::Transpose as u8;
        main.0[0xf8..0xfc].copy_from_slice(&[0x10, 0x04, 0x10, 0x02]);
        main.u32(0x108, output as u32);
        main.0[0x10c] = 8;
        main.0[0x10d] = 8;
        main.u16(0x110, 16);
        main.u16(0x112, blocks);
        main.u16(0x114, groups);
        let pitch = 2 * rows;
        for (axis, stride) in [(0, pitch), (1, 16 * pitch), (2, 8)] {
            main.u32(0x120 + 4 * axis, stride as u32);
        }
        main.u16(0x160, 0x1005);
        main.0[0x164] = 0xff;
        main.u32(0x1c8, 0x0005_0000);
        main.u32(0x250, 0x0060_0000);
        main.u32(0x2d0, 0x0005_0000);
        main.u32(0x338, 0x0020_0060);
        main.u32(0x360, 0xf000_0102);
        main.u32(0x3d8, 0xf000_0121);
        main.u32(0x3e0, 0x3f80_0000);
        main.0[0x3f2] = 1;
        main.0[0x3f3] = 1;
        main.u32(0x3f8, 0x4000);
        main
    }

    /// Answers the base of the MXFP4 dequantization Mains of the official
    /// mid_tokenwise_moe tasks (route 10): every unit passes its flits,
    /// `flits` the flit count of the fetch and `packets` of the commit.
    fn mxfp4(flits: u16, packets: u16) -> Self {
        let mut main = Self([0; MAIN_BYTES]);
        main.0[0x10..0x18].fill(0xff);
        for axis in 0..8 {
            main.u16(0x20 + 2 * axis, 1);
            main.u16(0x110 + 2 * axis, 1);
        }
        main.0[0x59] = 8;
        main.0[0x5c] = 1;
        main.0[0x80] = Route::Commit as u8;
        main.u16(0x160, 0x1005);
        main.0[0x164] = 0xff;
        main.u32(0x1c8, 0x0005_0000);
        main.u32(0x250, 0x0060_0000);
        main.u32(0x2d0, 0x0005_0000);
        main.u32(0x338, 0x0060_0000);
        main.u32(0x3f8, 0x4000);
        main.0[0x1c] = 32;
        main.u32(0x30, 32);
        main.u16(0x54, 4);
        main.0[0x10c] = 32;
        main.0[0x10d] = 32;
        main.u32(0x120, 32);
        main.0[0x140..0x160].fill(0xff);
        main.u16(0x20, flits);
        main.u32(0x50, u32::from(flits));
        main.u16(0x110, packets);
        main
    }

    /// Answers the exponent Main of the official mid_tokenwise_moe tasks
    /// (Main `0x173c0`, mxfp4.py:717): the `flits` flits of E8M0 bytes at
    /// SRAM `MXFP4_SCALE_SRAM` widen from Int8 to Int32, the FXP unit takes
    /// 127 off and the Clip unit adds 129 to the bytes the branch word
    /// `MXFP4_SIGNED` tags negative, and the signed words `e - 127` land at
    /// `MXFP4_WORD_SRAM`.
    pub(crate) fn mxfp4_scale(flits: u16) -> Self {
        let mut main = Self::mxfp4(flits, flits);
        main.u32(0x0c, 0x0004_0080);
        main.u32(0x18, MXFP4_SCALE_SRAM as u32);
        main.0[0x1c] = 8;
        main.u32(0x30, 8);
        main.u32(0x108, MXFP4_WORD_SRAM as u32);
        main.u32(0x230, MXFP4_SIGNED);
        main.u32(0x2d0, 0x0001_0005);
        main.u32(0x2d8, 0x1000_0204);
        main.u32(0x2e0, 127);
        main.u32(0x3f8, 0x1004);
        main.u32(0x400, 0x1100_0202);
        main.u32(0x408, 129);
        main
    }

    /// Answers the exponent shift Main of the official mid_tokenwise_moe
    /// tasks (Main `0x178e8`): the Logic unit shifts each signed word at
    /// `MXFP4_WORD_SRAM` left by 23 in place, the exponent delta in the
    /// position of the FP32 exponent field.
    pub(crate) fn mxfp4_shift(flits: u16) -> Self {
        let mut main = Self::mxfp4(flits, flits);
        main.u32(0x0c, 0x80);
        main.u32(0x18, MXFP4_WORD_SRAM as u32);
        main.u32(0x108, MXFP4_WORD_SRAM as u32);
        main.u32(0x250, 0x0040_6000);
        main.u32(0x2a0, 0xf000_0101);
        main.u32(0x2a8, 23);
        main
    }

    /// Answers the dequantization Main of the official mid_tokenwise_moe
    /// tasks (Main `0x18130`, mxfp4.py:753-760) over `rows` rows of
    /// `blocks` E8M0 blocks of 32 codes, the exponent rows `stride` bytes
    /// apart: the table fetch turns each code byte at `MXFP4_CODE_SRAM` into
    /// its E4M3 pair and widens it to FP32, the Logic unit takes the sign
    /// off, the FXP unit adds the exponent word of the block from the
    /// register file and keeps zero, the Clip unit bounds the magnitude and
    /// puts the sign back under the branch word `MXFP4_TAGS`, and the VRU
    /// casts two FP32 flits into one 32-byte BF16 packet (cast `0x26`) at
    /// `MXFP4_ROW_SRAM`.
    pub(crate) fn mxfp4_dequant(
        flits: u64,
        blocks: u16,
        rows: u16,
        stride: u16,
    ) -> Self {
        let mut main = Self::mxfp4(flits as u16, (4 * flits) as u16);
        main.u32(0x00, MXFP4_FETCH as u32);
        main.u32(0x04, (MXFP4_FETCH >> 32) as u32);
        main.u32(0x0c, 0x0006_0080);
        main.u32(0x18, MXFP4_CODE_SRAM as u32);
        main.u32(0x50, (8 * flits) as u32);
        main.u32(0x108, MXFP4_ROW_SRAM as u32);
        main.u16(0x1c2, 0x0026);
        main.u32(0x230, MXFP4_TAGS);
        main.u32(0x250, 0x0010_0006);
        main.u32(0x258, 0xf000_0101);
        main.u32(0x260, 0x7fff_ffff);
        main.u32(0x2d0, 0x0003_0105);
        main.u32(0x2d8, 0x0001_0002);
        main.u32(0x2dc, 0x00f0_0000);
        main.u32(0x308, 0x1100_0202);
        main.u32(0x3f8, 0x1432);
        main.u32(0x400, 0x2200_0201);
        main.u32(0x408, 0x8000_0000);
        main.u32(0x418, 0xf000_0101);
        main.u32(0x430, 0xf000_0101);
        main.u32(0x438, 0x7f7f_0000);
        // reader 0: the FXP Add of the exponent words, a broadcast read of
        // access unit 2, four reads of each 32-code block exponent
        main.0[0x448] = 0x06;
        main.0[0x450] = 0x25;
        for axis in 0..8 {
            main.u16(0x468 + 2 * axis, 1);
        }
        main.u16(0x468, 4);
        main.u16(0x46a, 1);
        main.u16(0x46c, blocks);
        main.u16(0x46e, rows);
        main.u16(0x47c, 4);
        main.u16(0x47e, 4 * stride);
        main
    }

    /// Sets the fetch of 32-byte flits from SRAM `base`, `axes` (limit, byte
    /// stride) innermost first, their limits' product the flit count.
    pub(crate) fn fetch(&mut self, base: u64, axes: &[(u64, i64)]) {
        self.u32(0x18, base as u32);
        self.0[0x1c] = 32;
        let mut flits = 1;
        for (axis, &(limit, stride)) in axes.iter().enumerate() {
            self.u16(0x20 + 2 * axis, limit as u16);
            self.u32(0x30 + 4 * axis, stride as u32);
            flits *= limit;
        }
        self.u32(0x50, flits as u32);
        self.u16(0x54, 8);
    }

    /// Sets a dense fetch of `flits` flits from `base`.
    pub(crate) fn fetch_run(&mut self, base: u64, flits: u64) {
        self.fetch(base, &self::split(flits, 32));
    }

    /// Sets a dense fetch of `flits` flits of `lane` from `base`: eight
    /// elements a flit, which the fetch widens into 32-bit lanes.
    pub(crate) fn fetch_lane(&mut self, base: u64, flits: u64, lane: Lane) {
        let (width, conversion, words) = lane.fetch();
        self.fetch(base, &self::split(flits, i64::from(width)));
        self.u32(0x0c, 0x80 | conversion << 16);
        self.0[0x1c] = width;
        self.u16(0x54, words);
    }

    /// Sets a dense commit of `flits` flits of `lane` at `base`: eight lanes
    /// a flit, which the VRU cast narrows into `lane`.
    pub(crate) fn commit_lane(&mut self, base: u64, flits: u64, lane: Lane) {
        let (cast, width) = lane.commit();
        self.commit(base, &self::split(flits, i64::from(width)));
        self.u16(0x1c2, cast);
        self.0[0x10c] = width;
        self.0[0x10d] = width;
    }

    /// Sets the commit of 32-byte flits at SRAM `base`, `axes` (limit, byte
    /// stride).
    pub(crate) fn commit(&mut self, base: u64, axes: &[(u64, i64)]) {
        self.u32(0x108, base as u32);
        for axis in 0..8 {
            self.u16(0x110 + 2 * axis, 1);
        }
        self.0[0x10c] = 32;
        self.0[0x10d] = 32;
        for (axis, &(limit, stride)) in axes.iter().enumerate() {
            self.u16(0x110 + 2 * axis, limit as u16);
            self.u32(0x120 + 4 * axis, stride as u32);
        }
        self.0[0x140..0x160].fill(0xff);
    }

    /// Sets a dense commit of `flits` flits at `base`.
    pub(crate) fn commit_run(&mut self, base: u64, flits: u64) {
        self.commit(base, &self::split(flits, 32));
    }

    /// Sets the FP cluster route: `chain` in order from the cluster input,
    /// the last unit to the cluster output.
    pub(crate) fn chain(&mut self, chain: &[Fp]) {
        let (mut word, mut previous) = (0_u32, 6_u32);
        for &unit in chain {
            word |= previous << (4 * unit as u32);
            previous = unit as u32 + 1;
        }
        self.u32(0x338, word | (previous << 20));
    }

    /// Sets the FXP cluster route: `chain` in order from the cluster input.
    pub(crate) fn fixed(&mut self, chain: &[Fxp]) {
        let (mut word, mut previous) = (0_u32, 5_u32);
        for &unit in chain {
            word |= previous << (4 * unit as u32);
            previous = unit as u32 + 1;
        }
        self.u32(0x2d0, word | (previous << 16));
    }

    /// Sets the Logic cluster route: `chain` in order from the cluster input.
    pub(crate) fn logic(&mut self, chain: &[Logic]) {
        let (mut word, mut previous) = (0_u32, 6_u32);
        for &unit in chain {
            word |= previous << (4 * unit as u32);
            previous = unit as u32 + 1;
        }
        self.u32(0x250, word | (previous << 20));
    }

    /// Sets the mode word at `at`.
    pub(crate) fn mode(&mut self, at: usize, mode: u64) {
        self.u32(at, mode as u32);
        self.u32(at + 4, (mode >> 32) as u32);
    }

    /// Sets the mode word at `at` and its first scalar.
    pub(crate) fn unit(&mut self, at: usize, mode: u64, value: u32) {
        self.mode(at, mode);
        self.u32(at + 8, value);
    }

    /// Sets the conversion of each lane from 32-bit integers to FP32 ahead of
    /// the FP cluster.
    pub(crate) fn widen(&mut self) {
        self.0[0x3f0] = 63;
    }

    /// Sets the conversion of each lane from FP32 to 32-bit integers past the
    /// FP cluster, half away from zero.
    pub(crate) fn narrow(&mut self) {
        self.0[0x3f1] = 63;
    }

    /// Sets the fold of each row of `accesses` 4-lane units with `op` from
    /// `seed`, over `rows` rows; compaction keeps each row's final value.
    pub(crate) fn reduce(
        &mut self,
        op: Reduction,
        accesses: u64,
        rows: u64,
        seed: u32,
    ) {
        let op = op as u32;
        self.u16(0x1c0, 0x0112);
        self.u32(0x3b0, 0x0125 | (op << 16) | (op << 20));
        self.u16(0x3b3, accesses as u16);
        self.u32(0x3b8, seed);
        self.u32(0x3bc, seed);
        for axis in 0..8 {
            self.u16(0x3c0 + 2 * axis, 1);
        }
        self.u16(0x3c0, accesses as u16);
        self.u16(0x3c2, rows as u16);
        self.0[0x3d1] = 1;
    }

    /// Sets the fold of each row's value over the `2^log` slices of its
    /// group through the VRU with `op`; every slice of the group takes the
    /// folded value.
    pub(crate) fn group(&mut self, op: Reduction, log: u8) {
        if log == 0 {
            return;
        }
        self.u16(0x160, 0x1543);
        self.0[0x164] = 0;
        self.0[0x165] = log;
        // the VRD Add or Max selector and its mode: float 2, integer 1
        let (route, at, mode) = match op {
            Reduction::FloatAdd => (0x0001_0005, 0x1e8, 2),
            Reduction::FloatMax => (0x0002_0050, 0x200, 2),
            Reduction::IntAdd => (0x0001_0005, 0x1e8, 1),
            Reduction::IntMin => (0x0003_0500, 0x218, 1),
        };
        self.u32(0x1c8, route);
        self.u32(at, 0x0001_0000 | mode);
        self.u32(at + 4, 0x00f0_0000);
    }

    /// Sets register-file reader `index` (0..5) feeding `module` with `op`
    /// from byte `base`, its indexer `limits` and `strides` innermost first.
    pub(crate) fn reader(
        &mut self,
        index: usize,
        module: Module,
        op: u8,
        base: u64,
        axes: &[(u64, i64)],
    ) {
        self.0[0x448 + index] = module as u8;
        self.0[0x450 + index] = op;
        self.u16(0x458 + 2 * index, base as u16);
        let at = 0x468 + 32 * index;
        for axis in 0..8 {
            self.u16(at + 2 * axis, 1);
            self.u16(at + 16 + 2 * axis, 0);
        }
        for (axis, &(limit, stride)) in axes.iter().enumerate() {
            self.u16(at + 2 * axis, limit as u16);
            self.u16(at + 16 + 2 * axis, stride as u16);
        }
    }

    /// Sets reader `index` to read one 32-bit value per row at `base` + 4 ·
    /// row for every access of the row: `rows` rows of `flits` flits.
    pub(crate) fn per_row(
        &mut self,
        index: usize,
        module: Module,
        base: u64,
        flits: u64,
        rows: u64,
    ) {
        let axes = [(2, 0), (flits, 0), (rows, 4)];
        self.reader(index, module, 0x25, base, &axes);
    }

    /// Sets reader `index` to read eight rows' values as one flit: flit `f`
    /// reads the 32 bytes at `base` + 32 · f.
    pub(crate) fn per_lane(
        &mut self,
        index: usize,
        module: Module,
        base: u64,
        flits: u64,
    ) {
        self.reader(index, module, 0x26, base, &[(2, 16), (flits, 32)]);
    }

    /// Sets the commit of each row's statistic as one 8-byte cell at SRAM
    /// `base`, `rows` cells 32 bytes apart, with zero compaction, as the
    /// supplied RMS mean Main `0x8e40` commits it.
    pub(crate) fn cells(&mut self, base: u64, rows: u64) {
        self.u16(0x1c0, 0);
        self.0[0x3f3] = 0;
        self.commit(base, &[(rows, 32)]);
        self.0[0x10c] = 8;
        self.0[0x10d] = 8;
    }

    /// Sets the fetch of `rows` 8-byte cells 32 bytes apart from SRAM `base`,
    /// one word a flit, as the supplied RMS reciprocal Main `0x9468` reads
    /// the cells of the mean Main.
    pub(crate) fn fetch_cells(&mut self, base: u64, rows: u64) {
        self.fetch(base, &[(1, 8), (rows, 32)]);
        self.0[0x1c] = 8;
        self.u16(0x54, 1);
        self.0[0x3f2] = 0;
    }

    /// Sets Clip Add of the FP32 `value` on every lane past the divider, as
    /// the supplied RMS mean Main `0x8e40` adds epsilon to the mean.
    pub(crate) fn offset(&mut self, value: u32) {
        self.u32(0x3f8, 0x1004);
        self.unit(VECTOR_CLIP_ADD, self::scalar(3, 0), value);
    }

    /// Sets Clip Max of the FP32 `low` and Clip Min of the FP32 `high` on
    /// every lane past the divider: each lane bounded to `[low, high]`.
    pub(crate) fn bound(&mut self, low: u32, high: u32) {
        self.u32(0x3f8, self::cluster_route(&[1, 2], 4, 3));
        self.unit(VECTOR_CLIP_MAX, self::scalar(3, 0), low);
        self.unit(VECTOR_CLIP_MIN, self::scalar(3, 0), high);
    }

    /// Sets the concat layer that joins both 16-byte halves of each flit
    /// into one register-file row of a route-2 Main.
    pub(crate) fn join(&mut self) {
        self.0[0x3f3] = 1;
    }

    /// Answers the alternating-run Main of `op`: `chunks` chunks of 16 flits
    /// of the runs at `first` and `second` enter in turn, `scalar` in the
    /// scalar word of the unit that takes one, and the second run's results
    /// commit at `target`.
    pub(crate) fn pair(
        op: Pair,
        first: u64,
        second: u64,
        target: u64,
        chunks: u64,
        scalar: u32,
    ) -> Self {
        let mut main = Self::new(Route::Commit);
        main.u32(0x18, first as u32);
        main.0[0x1c] = 32;
        main.u16(0x22, VECTOR_CHUNK as u16);
        main.u16(0x24, 2);
        main.u16(0x26, chunks as u16);
        main.u32(0x30, 32);
        main.u32(0x34, 32);
        main.u32(0x38, second.wrapping_sub(first) as u32);
        main.u32(0x3c, (32 * VECTOR_CHUNK) as u32);
        main.u32(0x50, (2 * VECTOR_CHUNK * chunks) as u32);
        main.u16(0x54, 8);
        main.commit(target, &[(VECTOR_CHUNK * chunks, 32)]);
        // compaction keeps the second run's flits (ID 8, mask 8)
        main.u16(0x1c0, 0x8821);
        main.u32(0x230, VECTOR_COUNT16 as u32);
        main.u16(0x24e, 0x8002);
        main.0[0x454] = 0x23;
        main.0[0x455] = 0x02;
        // reader 4 and writer 5 hold the chunk in rows past the statistics
        main.u16(0x460, (32 * VECTOR_PAIR_ROWS) as u16);
        main.u16(0x462, (32 * VECTOR_PAIR_ROWS) as u16);
        let (module, limit, stride) = match op {
            Pair::MulInt | Pair::AxpyInt => (Module::FxpMul, VECTOR_CHUNK, 32),
            Pair::Mul | Pair::Axpy | Pair::SubThen(_) => {
                (Module::Fma, 2 * VECTOR_CHUNK, 16)
            }
            Pair::Or => (Module::Or, VECTOR_CHUNK, 32),
            Pair::Add => (Module::ClipAdd, VECTOR_CHUNK, 32),
            Pair::Max => (Module::ClipMax, VECTOR_CHUNK, 32),
            Pair::Min => (Module::ClipMin, VECTOR_CHUNK, 32),
        };
        let module = match op {
            Pair::AxpyInt => Module::FxpAdd,
            _ => module,
        };
        main.0[0x44c] = module as u8;
        main.0[0x44d] = module as u8;
        for indexer in [0x4e8_usize, 0x508] {
            for axis in 0..8 {
                main.u16(indexer + 2 * axis, 1);
            }
            main.u16(indexer, limit as u16);
            main.u16(indexer + 2, chunks as u16);
            main.u16(indexer + 16, stride);
        }
        match op {
            Pair::Mul => {
                main.chain(&[Fp::Fma]);
                main.mode(Fp::Fma.at(), self::paired(3, 2));
            }
            Pair::MulInt => {
                main.fixed(&[Fxp::Mul]);
                main.mode(Fxp::Mul.at(), self::paired(2, 2));
            }
            Pair::Axpy => {
                main.chain(&[Fp::Mul0, Fp::Fma]);
                main.unit(Fp::Mul0.at(), self::stream(1, 0), scalar);
                main.mode(Fp::Fma.at(), self::paired(1, 2));
            }
            Pair::AxpyInt => {
                main.fixed(&[Fxp::Mul, Fxp::Add]);
                main.unit(Fxp::Mul.at(), self::stream(2, 0), scalar);
                main.mode(Fxp::Add.at(), self::paired(1, 2));
            }
            Pair::SubThen(op) => {
                main.chain(&[Fp::Fma, Fp::Fpu]);
                main.mode(Fp::Fma.at(), self::paired(2, 0));
                main.mode(Fp::Fpu.at(), self::scalar(op, 0));
            }
            Pair::Or => {
                main.u32(0x250, 0x0020_0060);
                main.mode(VECTOR_OR, 0x0088_0000_0002_0021);
            }
            Pair::Add => {
                main.u32(0x3f8, 0x1004);
                main.mode(VECTOR_CLIP_ADD, 0x0088_0000_0002_0023);
            }
            Pair::Max => {
                main.u32(0x3f8, 0x2040);
                main.mode(VECTOR_CLIP_MAX, 0x0088_0000_0002_0023);
            }
            Pair::Min => {
                main.u32(0x3f8, 0x3400);
                main.mode(VECTOR_CLIP_MIN, 0x0088_0000_0002_0023);
            }
        }
        main
    }

    /// Writes the 16-bit `value` at `at`.
    fn u16(&mut self, at: usize, value: u16) {
        self.0[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    /// Writes the 32-bit `value` at `at`.
    fn u32(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
}

/// Answers the FP4 pair table of the official mid_tokenwise_moe tasks: entry
/// `b` holds the E4M3 bytes of the low and the high E2M1 code of the packed
/// byte `b`, in that order, the order the table fetch emits them.
pub(crate) fn mxfp4_pairs() -> [u8; 512] {
    let e4m3 =
        |code: usize| MXFP4_MAGNITUDE[code & 7] | ((code & 8) << 4) as u8;
    let mut table = [0; 512];
    for byte in 0..256 {
        table[2 * byte] = e4m3(byte & 15);
        table[2 * byte + 1] = e4m3(byte >> 4);
    }
    table
}

/// Answers the axes of a dense run of `count` steps of `step` bytes, each
/// limit inside one Main limit.
fn split(count: u64, step: i64) -> [(u64, i64); 2] {
    if count <= VECTOR_LIMIT {
        return [(count, step), (1, 0)];
    }
    let inner = (2..=VECTOR_LIMIT)
        .rev()
        .find(|f| count.is_multiple_of(*f) && count / f <= VECTOR_LIMIT)
        .unwrap_or(VECTOR_LIMIT);
    [(inner, step), (count / inner, step * inner as i64)]
}

/// The lane of a run in slice SRAM: the element the fetch widens into a
/// 32-bit lane and the commit narrows the lane into.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Lane {
    F32,
    Bf16,
    F16,
    I32,
    I16,
    I8,
    F8E4m3,
    F8E5m2,
}

impl Lane {
    /// Answers the bytes of one element in SRAM.
    pub(crate) const fn bytes(self) -> u64 {
        match self {
            Self::F32 | Self::I32 => 4,
            Self::Bf16 | Self::F16 | Self::I16 => 2,
            Self::I8 | Self::F8E4m3 | Self::F8E5m2 => 1,
        }
    }

    /// Answers the fetch flit bytes (eight elements), the fetch type
    /// conversion (`+0x0e`) and the packet word count (`+0x54`).
    const fn fetch(self) -> (u8, u32, u16) {
        match self {
            Self::F32 | Self::I32 => (32, 0, 8),
            Self::Bf16 => (16, 8, 4),
            Self::F16 => (16, 9, 4),
            Self::I16 => (16, 5, 4),
            Self::I8 => (8, 4, 4),
            Self::F8E4m3 => (8, 6, 4),
            Self::F8E5m2 => (8, 7, 4),
        }
    }

    /// Answers the VRU cast (`+0x1c2`) and the commit flit bytes (eight
    /// elements) of the lane.
    const fn commit(self) -> (u16, u8) {
        match self {
            Self::F32 | Self::I32 => (0, 32),
            Self::Bf16 => (0x16, 16),
            Self::F16 => (0x17, 16),
            Self::I16 => (0x13, 16),
            Self::I8 => (0x12, 8),
            Self::F8E4m3 => (0x14, 8),
            Self::F8E5m2 => (0x15, 8),
        }
    }

    /// Answers whether the lane holds integers.
    #[expect(
        dead_code,
        reason = "the angle, integer and 8-bit float forms of the operator rows take them"
    )]
    pub(crate) const fn integral(self) -> bool {
        matches!(self, Self::I32 | Self::I16 | Self::I8)
    }
}

/// One unit of the vector arithmetic unit, by the register-file module that
/// feeds its operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[expect(
    dead_code,
    reason = "the angle, integer and 8-bit float forms of the operator rows take them"
)]
#[repr(u8)]
pub(crate) enum Unit {
    And = 1,
    Or = 2,
    Xor = 3,
    Lshift = 4,
    Rshift = 5,
    FxpAdd = 6,
    FxpLshift = 7,
    FxpMul = 8,
    Fma = 10,
    Fpu = 11,
    Exp = 12,
    Mul0 = 13,
    Mul1 = 14,
    Div = 15,
    ClipAdd = 16,
    ClipMax = 17,
    ClipMin = 18,
}

/// The operation code of the FMA unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum Arith {
    Add = 1,
    Sub = 2,
    Mul = 3,
}

/// The operation code of the FPU: the quotient, the square root, the
/// hyperbolic tangent, the logistic function, the error function, the
/// natural logarithm, and the sine and the cosine over `|x| <= 2π`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum Function {
    Div = 1,
    Sqrt = 2,
    Tanh = 5,
    Sigmoid = 6,
    Erf = 7,
    Log = 8,
    Sin = 9,
    Cos = 10,
}

/// The routed clusters of the arithmetic unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Cluster {
    Logic,
    Fxp,
    Fp,
    Clip,
    Divider,
}

/// Where a lane Main's register-file operand comes from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Operand {
    /// Scalar words alone.
    None,
    /// The stream's own flits, written to a ring the reader of `reader` reads
    /// back in order.
    Ring { reader: Unit },
    /// Alternating chunks of `chunk` flits: the run at `first` writes the
    /// register file of `reader` from the output of `writer` (`reader`
    /// where the first run's chunks pass the units unchanged, else the last
    /// unit that works on them), the stream's chunk reads it beside its own
    /// flit; the results of the stream's chunks commit.
    Runs {
        first: u32,
        reader: Unit,
        writer: Unit,
        chunk: u16,
    },
}

/// One unit's operation in a lane Main.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct UnitOp {
    pub(crate) unit: Unit,
    pub(crate) mode: u64,
    pub(crate) scalars: [u32; 3],
}

/// One lane Main: `flits` flits of the run at `source` through `ops`, the
/// results committed at `target`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LaneMain {
    pub(crate) source: u32,
    pub(crate) lane: Lane,
    pub(crate) flits: u32,
    /// The stream is one flit fetched again for every flit: a value
    /// broadcast over the slice's block.
    pub(crate) repeat: bool,
    pub(crate) operand: Operand,
    pub(crate) ops: Vec<UnitOp>,
    /// Branch unit word (`+0x230`) and its scalar (`+0x238`).
    pub(crate) branch: Option<(u32, u32)>,
    /// FXP to FP (`+0x3f0`) and FP to FXP (`+0x3f1`) conversions.
    pub(crate) convert: (u8, u8),
    pub(crate) target: u32,
    pub(crate) out: Lane,
}

impl Unit {
    /// Answers the Main offset of the unit's 64-bit operation word; its
    /// scalar words follow at `+8`, `+12`, `+16`.
    pub(crate) const fn offset(self) -> usize {
        match self {
            Self::And => VECTOR_AND,
            Self::Or => VECTOR_OR,
            Self::Xor => VECTOR_XOR,
            Self::Lshift => VECTOR_LSHIFT,
            Self::Rshift => VECTOR_RSHIFT,
            Self::FxpAdd => VECTOR_FXP_ADD,
            Self::FxpLshift => VECTOR_FXP_LSHIFT,
            Self::FxpMul => VECTOR_FXP_MUL,
            Self::Fma => VECTOR_FMA,
            Self::Fpu => VECTOR_FPU,
            Self::Exp => VECTOR_EXP,
            Self::Mul0 => VECTOR_MUL0,
            Self::Mul1 => VECTOR_MUL1,
            Self::Div => VECTOR_DIV,
            Self::ClipAdd => VECTOR_CLIP_ADD,
            Self::ClipMax => VECTOR_CLIP_MAX,
            Self::ClipMin => VECTOR_CLIP_MIN,
        }
    }

    /// Answers the unit's cluster and its place in the cluster's route word.
    const fn place(self) -> (Cluster, u32) {
        match self {
            Self::And => (Cluster::Logic, 0),
            Self::Or => (Cluster::Logic, 1),
            Self::Xor => (Cluster::Logic, 2),
            Self::Lshift => (Cluster::Logic, 3),
            Self::Rshift => (Cluster::Logic, 4),
            Self::FxpAdd => (Cluster::Fxp, 0),
            Self::FxpLshift => (Cluster::Fxp, 1),
            Self::FxpMul => (Cluster::Fxp, 2),
            Self::Fma => (Cluster::Fp, 0),
            Self::Fpu => (Cluster::Fp, 1),
            Self::Exp => (Cluster::Fp, 2),
            Self::Mul0 => (Cluster::Fp, 3),
            Self::Mul1 => (Cluster::Fp, 4),
            Self::ClipAdd => (Cluster::Clip, 0),
            Self::ClipMax => (Cluster::Clip, 1),
            Self::ClipMin => (Cluster::Clip, 2),
            Self::Div => (Cluster::Divider, 0),
        }
    }

    /// Answers the operation code of a unit of one operation: the product of
    /// Mul0 and Mul1, the quotient of the divider, the exponential, the
    /// operation of each Logic unit, the wrapping sum of FXP Add and the
    /// wrapping product of FXP Mul, and the sum, the larger and the smaller
    /// element of the Clip units.
    pub(crate) const fn code(self) -> u64 {
        match self {
            Self::ClipAdd | Self::ClipMax | Self::ClipMin => 3,
            Self::FxpMul => 2,
            _ => 1,
        }
    }

    /// Answers the bytes one register-file access of the unit reads: the FP
    /// cluster takes four FP32 lanes an access, the other clusters a whole
    /// flit.
    const fn access(self) -> u16 {
        match self.place().0 {
            Cluster::Fp | Cluster::Divider => 16,
            Cluster::Logic | Cluster::Fxp | Cluster::Clip => 32,
        }
    }
}

/// Answers the operation word that takes the unit's operand from the
/// register file under the alternating runs' condition (branch ID 8, mask
/// 8).
pub(crate) const fn runs_mode(op: u64, arg: u64) -> u64 {
    0x0088_0000_0002_0020 & !0xf0 | arg << 4 | op
}

/// Answers the operation word that takes the unit's operand from the
/// register file on every access (the ring of the stream's own flits).
pub(crate) const fn ring_mode(op: u64, arg: u64) -> u64 {
    0x00f0_0000_0001_0000 | arg << 4 | op
}

/// Answers the Branch unit word of a compare of each lane against scalar
/// `+0x238`: condition enable, FP32 (`floating`) or I32 lanes, and
/// `comparator` (1 equal, 2 less, 3 greater, 4 magnitude less, 5 magnitude
/// greater). The result is tag bit 0 of each lane.
pub(crate) const fn compare_word(floating: bool, comparator: u32) -> u32 {
    1 | (floating as u32) << 4 | comparator << 8
}

/// Answers the operation word applied where tag bit 0 equals `tag`
/// (comparator 0 equal, ID `tag`, mask 1); every other lane passes the unit
/// unchanged.
#[expect(
    dead_code,
    reason = "the angle, integer and 8-bit float forms of the operator rows take them"
)]
pub(crate) const fn when_mode(op: u64, arg: u64, tag: u64) -> u64 {
    op | arg << 4 | 2 << 8 | tag << 24 | 1 << 28
}

/// Answers the operation word taking scalar 0 where tag bit 0 is set and
/// scalar 1 elsewhere (comparator 1 always true).
pub(crate) const fn choose_mode(op: u64, arg: u64) -> u64 {
    op | arg << 4 | 2 << 8 | 1 << 10 | 1 << 24 | 1 << 28 | 15 << 36
}

/// Answers the route word of one cluster: units `chain` in order, the first
/// fed by the cluster input `input`, the cluster output (nibble `out`) by
/// the last.
fn cluster_route(chain: &[u32], input: u32, out: u32) -> u32 {
    let mut word = 0;
    let mut previous = input;
    for &unit in chain {
        word |= previous << (4 * unit);
        previous = unit + 1;
    }
    word | previous << (4 * out)
}

impl Main {
    /// Answers the Main image of the lane Main `spec`.
    pub(crate) fn lane(spec: &LaneMain) -> Self {
        let mut main = Self([0; MAIN_BYTES]);
        main.common();
        let (width, conversion, words) = spec.lane.fetch();
        main.u32(0x0c, 0x80 | conversion << 16);
        main.u32(0x18, spec.source);
        main.0[0x1c] = width;
        main.u16(0x54, words);
        let flits = spec.flits as u16;
        match spec.operand {
            Operand::Runs {
                first,
                reader,
                writer,
                chunk,
            } => {
                // [flit, chunk flits, the two runs, chunks]: the first run's
                // chunk, then the stream's
                main.u32(0x18, first);
                main.u16(0x22, chunk);
                main.u16(0x24, 2);
                main.u16(0x26, flits / chunk);
                main.u32(0x30, u32::from(width));
                main.u32(0x34, u32::from(width));
                main.u32(0x38, spec.source.wrapping_sub(first));
                main.u32(0x3c, u32::from(width) * u32::from(chunk));
                main.u32(0x50, 2 * spec.flits);
                main.u16(0x1c0, 0x8821);
                main.u32(0x230, u32::from(chunk) << 24 | 2);
                main.u16(0x24e, 0x8002);
                main.0[0x44c] = reader as u8;
                main.0[0x44d] = writer as u8;
                // indexer 4 walks the reader's accesses, indexer 5 the
                // writer's
                for (indexer, unit) in [(0x4e8_usize, reader), (0x508, writer)]
                {
                    let access = unit.access();
                    main.u16(indexer, chunk * (32 / access));
                    main.u16(indexer + 2, flits / chunk);
                    main.u16(indexer + 16, access);
                }
            }
            Operand::Ring { reader } => {
                main.u16(0x22, flits);
                main.u32(0x30, u32::from(width));
                main.u32(0x34, u32::from(width));
                main.u32(0x50, spec.flits);
                main.u16(0x24e, 0xf001);
                main.0[0x44c] = reader as u8;
                // writer 5: SplitLayer
                main.0[0x44d] = 0x13;
                let accesses =
                    u64::from(32 / reader.access()) * u64::from(flits);
                for indexer in [0x4e8_usize, 0x508] {
                    main.u16(indexer, VECTOR_RING as u16);
                    let rounds = accesses.div_ceil(VECTOR_RING);
                    main.u16(indexer + 2, rounds as u16);
                    main.u16(indexer + 16, reader.access());
                }
            }
            Operand::None => {
                main.u16(0x22, flits);
                main.u32(0x30, u32::from(width));
                let stride = if spec.repeat { 0 } else { u32::from(width) };
                main.u32(0x34, stride);
                main.u32(0x50, spec.flits);
                main.0[0x454] = 0;
                main.0[0x455] = 0;
            }
        }
        // routes: each cluster chains its units in the order `ops` names them
        let mut chains: [Vec<u32>; 4] = Default::default();
        for op in &spec.ops {
            let (cluster, place) = op.unit.place();
            let at = op.unit.offset();
            main.u32(at, op.mode as u32);
            main.u32(at + 4, (op.mode >> 32) as u32);
            if op.unit != Unit::Exp {
                for (index, &scalar) in op.scalars.iter().enumerate() {
                    main.u32(at + 8 + 4 * index, scalar);
                }
            }
            match cluster {
                Cluster::Logic => chains[0].push(place),
                Cluster::Fxp => chains[1].push(place),
                Cluster::Fp => chains[2].push(place),
                Cluster::Clip => chains[3].push(place),
                Cluster::Divider => {}
            }
        }
        main.u32(0x250, self::cluster_route(&chains[0], 6, 5));
        main.u32(0x2d0, self::cluster_route(&chains[1], 5, 4));
        main.u32(0x338, self::cluster_route(&chains[2], 6, 5));
        main.u32(0x3f8, self::cluster_route(&chains[3], 4, 3));
        if let Some((word, scalar)) = spec.branch {
            main.u32(0x230, word);
            main.u32(0x238, scalar);
        }
        main.0[0x3f0] = spec.convert.0;
        main.0[0x3f1] = spec.convert.1;
        // an FP32 lane narrows into BF16 in the commit; every other narrow
        // lane takes the VRU cast
        main.u32(0x108, spec.target);
        main.u16(0x110, flits);
        let (cast, width) = spec.out.commit();
        let narrow = spec.lane == Lane::F32
            && spec.out == Lane::Bf16
            && !matches!(spec.operand, Operand::Runs { .. });
        main.u16(0x1c2, if narrow { 0 } else { cast });
        main.0[0x100] = u8::from(narrow);
        main.0[0x10c] = if narrow { 32 } else { width };
        main.0[0x10d] = width;
        main.u32(0x120, u32::from(width));
        main
    }

    /// Sets the fields every lane Main shares.
    fn common(&mut self) {
        self.u32(0x0c, 0x80);
        self.0[0x10..0x18].fill(0xff);
        for axis in 0..8 {
            self.u16(0x20 + axis * 2, 1);
            self.u16(0x110 + axis * 2, 1);
        }
        self.0[0x59] = 8;
        self.0[0x5c] = 1;
        self.0[0x80] = Route::Commit as u8;
        self.u32(0x120, 16);
        self.0[0x140..0x160].fill(0xff);
        // vector route: IO from the VAU, Arithmetic from the data path
        self.u16(0x160, 0x1005);
        self.0[0x164] = 0xff;
        self.u32(0x1c8, 0x0005_0000);
        self.u32(0x250, 0x0060_0000);
        self.u32(0x2d0, 0x0005_0000);
        self.0[0x3f2] = 1;
        self.0[0x3f3] = 1;
        self.u32(0x3f8, 0x4000);
        // reader 4: OperandRead, access unit 2; writer 5: OperandWrite
        self.0[0x454] = 0x23;
        self.0[0x455] = 0x02;
        for indexer in [0x4e8_usize, 0x508] {
            for axis in 0..8 {
                self.u16(indexer + axis * 2, 1);
            }
            self.u16(indexer + 16, 16);
        }
    }
}
