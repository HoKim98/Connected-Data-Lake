//! The register images of the product of two matrices on the DPE in the
//! weight-stationary form of the official tasks, and of the conversion of
//! FP32 rows into BF16 rows on the vector unit.
//!
//! Each slice of a fused PE holds 16 weight channels in its TRF: MAC row m of
//! accumulator entry g carries channel `16s + 8g + m`, so one DPE step
//! multiplies a streamed 32-byte input flit with eight channels. The input
//! rows of a row block sit in the SRAM of every slice; the DPE walks them
//! once a panel and commits one 32-byte packet of eight channel sums a row
//! and entry. In the K-group form G slices hold one chunk of K each and the
//! group accumulator of the vector route adds their packets ahead of Commit.

use crate::consts::{
    COMMIT_ROWS, FETCH_FLITS, FETCH_ROWS, ITER_ROWS, MAIN_BYTES, PAGES,
    PAGES_PHYSICAL, PRODUCT_COMMIT, PRODUCT_INPUT, PRODUCT_K, TRF_BYTES,
};

/// The element a Commit writes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Output {
    F32,
    Bf16,
}

/// The slice arrangement of one K width: the TRF of a slice holds
/// `mac_rows × entries` channel rows of K, channel `16s + 8e + m` in MAC row
/// m of accumulator entry e.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    pub(crate) columns: u64,
    pub(crate) mac_rows: u64,
    pub(crate) entries: u64,
}

impl Shape {
    /// Answers the arrangement of K = `columns`: whole flits up to 1024
    /// columns, eight MAC rows of two accumulator entries.
    pub(crate) const fn of(columns: u64) -> Option<Self> {
        Self::with_entries(columns, 2)
    }

    /// Answers the arrangement of K = `columns` over `entries` accumulator
    /// entries, an even count: whole flits up to 1024 columns, eight MAC rows,
    /// the channel rows within the 32 KiB of the TRF.
    pub(crate) const fn with_entries(
        columns: u64,
        entries: u64,
    ) -> Option<Self> {
        let shape = Self {
            columns,
            mac_rows: 8,
            entries,
        };
        let admits = columns > 0
            && columns.is_multiple_of(16)
            && columns <= PRODUCT_K
            && entries >= 2
            && entries.is_multiple_of(2);
        if admits && shape.trf_bytes() <= 0x8000 {
            Some(shape)
        } else {
            None
        }
    }

    /// Answers the 32-byte flits of a row of K.
    pub(crate) const fn flits(self) -> u64 {
        self.columns / 16
    }

    /// Answers the channels of a slice.
    pub(crate) const fn channels(self) -> u64 {
        self.mac_rows * self.entries
    }

    const fn trf_bytes(self) -> u64 {
        self.channels() * self.flits() * 32
    }

    /// Answers the bytes of one packet of `output`.
    pub(crate) const fn packet(self, output: Output) -> u64 {
        match output {
            Output::F32 => 4 * self.mac_rows,
            Output::Bf16 => 2 * self.mac_rows,
        }
    }

    /// Answers the flits the fetch unit reads a row.
    pub(crate) const fn feed_flits(self) -> u64 {
        self.entries * self.flits()
    }
}

/// Answers the Main image of the stationary walk of `shape` committing
/// `output`, for one row.
pub(crate) fn main_template(shape: Shape, output: Output) -> [u8; MAIN_BYTES] {
    let flits = shape.flits() as u16;
    let row_bytes = (shape.columns * 2) as i32;
    let packet = shape.packet(output) as i32;
    let pairs = (shape.entries / 2) as u16;
    let mut sfr = [0; MAIN_BYTES];
    put(&mut sfr, 0x0c, &0x80_u32.to_le_bytes());
    sfr[0x10..0x18].fill(0xff);
    put(&mut sfr, 0x18, &PRODUCT_INPUT.to_le_bytes());
    sfr[0x1c] = 32;
    // slots in pairs: the feed takes the two flits of a pair together
    for (i, limit) in [2, flits, pairs, 1, 1, 1, 1, 1].into_iter().enumerate() {
        put(&mut sfr, 0x20 + 2 * i, &limit.to_le_bytes());
        put(&mut sfr, 0xa0 + 2 * i, &limit.to_le_bytes());
    }
    for (i, stride) in [0, 32, 0, row_bytes].into_iter().enumerate() {
        put(&mut sfr, 0x30 + 4 * i, &stride.to_le_bytes());
    }
    put(&mut sfr, 0x54, &8_u16.to_le_bytes());
    sfr[0x59] = 6;
    sfr[0x5c] = 1;
    sfr[0x80] = 9;
    sfr[0x90..0x98].copy_from_slice(&[2, 0, 8, 1, 1, 1, 0, 3]);
    // slot s reads its TRF rows s·F; entry s accumulates
    let flits = i32::from(flits);
    put(&mut sfr, 0xb0, &(16 * flits).to_le_bytes());
    put(&mut sfr, 0xb4, &16_i32.to_le_bytes());
    put(&mut sfr, 0xb8, &(32 * flits).to_le_bytes());
    put(&mut sfr, 0xd0, &1_u16.to_le_bytes());
    put(&mut sfr, 0xd4, &2_u16.to_le_bytes());
    // one accumulator column: the flush of an entry yields one FP32 a MAC row
    let accumulator = 0x1001_0000 | shape.flits() as u32;
    put(&mut sfr, 0xe0, &accumulator.to_le_bytes());
    let fields = [0, 4, 4, shape.mac_rows as u8, 0, 0, 0, 0, 3, 4, 0, 1];
    sfr[0xe8..0xf4].copy_from_slice(&fields);
    put(&mut sfr, 0x108, &PRODUCT_COMMIT.to_le_bytes());
    let input = (4 * shape.mac_rows) as u8;
    sfr[0x10c] = input;
    match output {
        Output::F32 => sfr[0x10d] = input,
        Output::Bf16 => {
            sfr[0x100] = 1;
            sfr[0x10d] = input / 2;
        }
    }
    put(&mut sfr, 0x110, &(shape.entries as u16).to_le_bytes());
    put(&mut sfr, 0x112, &1_u16.to_le_bytes());
    for i in 2..8 {
        put(&mut sfr, 0x110 + 2 * i, &1_u16.to_le_bytes());
    }
    put(&mut sfr, 0x120, &packet.to_le_bytes());
    let entries = shape.entries as i32 * packet;
    put(&mut sfr, 0x124, &entries.to_le_bytes());
    sfr[0x140..0x160].fill(0xff);
    sfr
}

/// Answers the Main image of `template` for `rows` rows of `flits` feed
/// flits each.
pub(crate) fn rows_main(
    template: &[u8; MAIN_BYTES],
    rows: u64,
    flits: u64,
) -> [u8; MAIN_BYTES] {
    let mut main = *template;
    for offset in [FETCH_ROWS, ITER_ROWS, COMMIT_ROWS] {
        put(&mut main, offset, &(rows as u16).to_le_bytes());
    }
    put(
        &mut main,
        FETCH_FLITS,
        &((flits * rows) as u32).to_le_bytes(),
    );
    main
}

/// Answers the route-11 Main image of the stationary walk of `shape`
/// committing `output`, whose sums pass the multiplier of the reduce unit by
/// the FP32 `scale` on their way to Commit: the vector route of the official
/// attention Main `0x9f00` (VRU `0x0104`, VRD Mul `0x45000`, mode
/// `0xf0000102`), for one row.
pub(crate) fn scaled_main(
    shape: Shape,
    output: Output,
    scale: u32,
) -> [u8; MAIN_BYTES] {
    let mut sfr = main_template(shape, output);
    sfr[0x80] = 11;
    // VRU: IO ← VRU, Reduce ← DataPath
    put(&mut sfr, 0x160, &0x0104_u16.to_le_bytes());
    sfr[0x164] = 0xff;
    // VRD Mul ← cluster IO, cluster IO ← Mul, by the scalar
    put(&mut sfr, 0x1c8, &0x0004_5000_u32.to_le_bytes());
    put(&mut sfr, 0x1d0, &0xf000_0102_u32.to_le_bytes());
    put(&mut sfr, 0x1d8, &scale.to_le_bytes());
    // the Logic, fixed-point, FP and Clip stages pass the packet through
    put(&mut sfr, 0x250, &0x0060_0000_u32.to_le_bytes());
    put(&mut sfr, 0x2d0, &0x0005_0000_u32.to_le_bytes());
    put(&mut sfr, 0x338, &0x0060_0000_u32.to_le_bytes());
    put(&mut sfr, 0x3f8, &0x4000_u32.to_le_bytes());
    sfr
}

/// Answers the route-11 Main image of the K-group walk of `shape` committing
/// `output` over K groups of `group` slices and its log2, for `rows` rows, a
/// whole number of groups: the stationary walk of each slice over its K
/// chunk, the vector route whose group accumulator adds the partial packets
/// of the group and sends packet `e + E·t` to group ordinal `t mod G`, and
/// a Commit of `rows / G` rows a slice.
pub(crate) fn grouped_main(
    shape: Shape,
    output: Output,
    group: (u64, u8),
    rows: u64,
) -> [u8; MAIN_BYTES] {
    let (slices, log) = group;
    let template = main_template(shape, output);
    let mut sfr = rows_main(&template, rows, shape.feed_flits());
    sfr[0x80] = 11;
    // VRU: IO ← DistributeChannel, GACC ← VRU, Reduce ← DataPath
    put(&mut sfr, 0x160, &0x0143_u16.to_le_bytes());
    sfr[0x164] = (slices - 1) as u8;
    sfr[0x165] = log;
    let route = [(shape.entries, 0), (slices, 1), (rows / slices, 0)];
    for axis in 0..8 {
        let (bound, stride) = route.get(axis).copied().unwrap_or((1, 0));
        put(&mut sfr, 0x168 + 2 * axis, &(bound as u16).to_le_bytes());
        put(&mut sfr, 0x178 + 2 * axis, &(stride as u16).to_le_bytes());
    }
    // VRD Add ← cluster IO, cluster IO ← Add
    put(&mut sfr, 0x1c8, &0x0001_0005_u32.to_le_bytes());
    put(&mut sfr, 0x1e8, &0x0001_0002_u32.to_le_bytes());
    put(&mut sfr, 0x1ec, &0x00f0_0000_u32.to_le_bytes());
    // the Logic, fixed-point, FP and Clip stages pass the packet through
    put(&mut sfr, 0x250, &0x0060_0000_u32.to_le_bytes());
    put(&mut sfr, 0x2d0, &0x0005_0000_u32.to_le_bytes());
    put(&mut sfr, 0x338, &0x0060_0000_u32.to_le_bytes());
    put(&mut sfr, 0x3f8, &0x4000_u32.to_le_bytes());
    put(
        &mut sfr,
        COMMIT_ROWS,
        &((rows / slices) as u16).to_le_bytes(),
    );
    sfr
}

/// Answers the Sub image that loads the channel rows of a slice at SRAM
/// `base` into the MAC rows: MAC row m takes channel rows m, mac_rows + m,
/// …, K/16 flits each.
pub(crate) fn trf_image_at(shape: Shape, base: u32) -> [u8; TRF_BYTES] {
    let flits = shape.flits() as u16;
    let row_bytes = (shape.columns * 2) as u32;
    let (entries, mac_rows) = (shape.entries as u16, shape.mac_rows as u16);
    let mut trf = [0; TRF_BYTES];
    put(&mut trf, 0x00, &base.to_le_bytes());
    for (i, limit) in [4, flits, entries, mac_rows, 1, 1, 1, 1]
        .into_iter()
        .enumerate()
    {
        put(&mut trf, 0x10 + 2 * i, &limit.to_le_bytes());
    }
    for (i, stride) in [8, 32, u32::from(mac_rows) * row_bytes, row_bytes]
        .into_iter()
        .enumerate()
    {
        put(&mut trf, 0x20 + 4 * i, &stride.to_le_bytes());
    }
    let rows = shape.flits() * shape.entries;
    put(
        &mut trf,
        0x40,
        &((rows * shape.mac_rows) as u16).to_le_bytes(),
    );
    put(
        &mut trf,
        0x44,
        &((4 * rows * shape.mac_rows) as u16).to_le_bytes(),
    );
    trf[0x49] = 6;
    trf[0x4c] = 1;
    trf[0x70] = 16;
    let geometry =
        0x0010_0100_0000_0000_u64 | (shape.mac_rows << 2) | rows << 28;
    put(&mut trf, 0x80, &geometry.to_le_bytes());
    trf
}

/// Answers the Main image of the vector unit that turns `units` units of 128
/// FP32 elements at SRAM `source` into BF16 at SRAM `target`, rounded to
/// nearest even.
pub(crate) fn narrow_main(
    source: u32,
    target: u32,
    units: u64,
) -> [u8; MAIN_BYTES] {
    let mut main = [0; MAIN_BYTES];
    put(&mut main, 0x0c, &0x80_u32.to_le_bytes());
    main[0x10..0x18].fill(0xff);
    for axis in 0..8 {
        put(&mut main, 0x20 + axis * 2, &1_u16.to_le_bytes());
        put(&mut main, 0x110 + axis * 2, &1_u16.to_le_bytes());
    }
    main[0x59] = 8;
    main[0x5c] = 1;
    main[0x80] = 10;
    main[0x140..0x160].fill(0xff);
    put(&mut main, 0x160, &0x1005_u16.to_le_bytes());
    main[0x164] = 0xff;
    put(&mut main, 0x1c8, &0x0005_0000_u32.to_le_bytes());
    put(&mut main, 0x250, &0x0060_0000_u32.to_le_bytes());
    put(&mut main, 0x2d0, &0x0005_0000_u32.to_le_bytes());
    main[0x3f2] = 1;
    main[0x3f3] = 1;
    put(&mut main, 0x3f8, &0x4000_u32.to_le_bytes());
    for indexer in [0x4e8, 0x508] {
        for axis in 0..8 {
            put(&mut main, indexer + axis * 2, &1_u16.to_le_bytes());
        }
        put(&mut main, indexer + 16, &16_u16.to_le_bytes());
    }
    put(&mut main, 0x18, &source.to_le_bytes());
    main[0x1c] = 32;
    put(&mut main, 0x30, &32_i32.to_le_bytes());
    put(&mut main, 0x34, &32_i32.to_le_bytes());
    put(&mut main, 0x54, &8_u16.to_le_bytes());
    main[0x100] = 1;
    put(&mut main, 0x108, &target.to_le_bytes());
    main[0x10c] = 32;
    main[0x10d] = 16;
    put(&mut main, 0x120, &16_i32.to_le_bytes());
    put(&mut main, 0x338, &0x0060_0000_u32.to_le_bytes());
    let flits = (16 * units) as u16;
    put(&mut main, 0x22, &flits.to_le_bytes());
    put(&mut main, 0x50, &u32::from(flits).to_le_bytes());
    put(&mut main, 0x110, &flits.to_le_bytes());
    main
}

/// Answers the SRAM page table every pass reads: the physical pages in
/// order, each with its valid bit, and the rest valid on page 0.
pub(crate) const fn pages() -> [u8; PAGES] {
    let mut pages = [0x80; PAGES];
    let mut physical = 0;
    while physical < PAGES_PHYSICAL {
        pages[physical] = 0x80 | physical as u8;
        physical += 1;
    }
    pages
}

/// Writes `bytes` into `image` at `at`.
fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}
