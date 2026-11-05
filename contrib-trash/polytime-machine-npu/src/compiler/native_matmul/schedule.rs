//! Static command schedules of the DPE products.
//!
//! A schedule is one product's whole TUC program resolved at compile time:
//! the blocks it reads (DMA descriptors whose address fields the stage
//! entry writes, Main and Sub images, the SRAM page table, constant runs)
//! and its commands with their operand cells, in the stage schedule's own
//! terms ([`rows::Address`], [`rows::Cell`]). [`Schedule::write_into`]
//! appends a schedule to a stage's [`rows::Unit`]. The task core writes the
//! precomputed command words and operand cells into the ring and waits;
//! every value the product computes comes from the units:
//!
//! - weights and input rows reach slice SRAM by DMA_W tensor descriptors;
//! - the TRF load (EXEC mask `0x141`, context 1), a BF16 bias's register-file
//!   load (EXEC mask `0x241`, context 1) and the DPE pass (EXEC mask `0x27`, or
//!   `0x2f` with the vector route's group accumulator) run on the Main and Sub
//!   images LOADSFR places;
//! - the committed packets reach Y through a gather DMA and a row DMA;
//! - conversions of factors, the alpha product and the bias sum, MXFP4
//!   dequantization and row softmax run on the vector units (EXEC mask `0x2b`,
//!   `0x20b`).
//!
//! Forms:
//!
//! | Form | Rule | Walk |
//! |---|---|---|
//! | [`stationary`] | K ≤ 1024 in whole flits, N in whole slices of 16 channels | weight panels per fused PE in two SRAM buffers, row blocks of up to 128 rows |
//! | [`groups`] | K > 1024 in whole flits, N a multiple of `8E·pes` | K chunks over 8 or 16 slices, the group accumulator adds the slice partials ([`super::cross_slice`]) |
//! | [`quads`] | one quad of rows, K in four chunks of whole 32-column blocks up to 256 columns, N in groups of 64 channels | the supplied MLP pass (`0xef00`, `0xfb50`): 64 channels a slice in the TRF over K chunk j of a four-slice group, four input rows a fetch input, roots of eight products ([`super::cross_slice::quad_template`]) |
//!
//! Loop bounds, addresses and strides resolve here into descriptor bytes,
//! SFR images and operand cells; addresses that only the call knows (the
//! guest linear base, an invocation word, the scratch span) stay symbolic
//! until the stage entry writes them.

use std::collections::BTreeMap;

use crate::compiler::lower::rngd::rows::{self, Address, Base, BlockId, Cell};
use crate::compiler::native_matrix::MatrixOutput;
use crate::compiler::{
    device::sram_page_table,
    isa::{DirectDmaDescriptor, MainSfrImage, TucCommand},
};

use super::{
    EMPTY_SLOT, MAX_PES, SLICE_WINDOW,
    cross_slice::{self, Chunks},
    stationary::{self, Shape},
};
use crate::consts::compiler::lower::rngd::rows::{
    MAIN_END, MAIN_SFR, OPCODE_EXEC, OPCODE_LOAD, OPCODE_SET,
};
pub(crate) use crate::consts::compiler::native_matmul::schedule::MASKED;
use crate::consts::compiler::native_matmul::schedule::{
    COMBINE_BIAS, COMBINE_OUT, COMBINE_ROW, COMBINE_STAGE, COMBINE_STEPS,
    COMBINE_SUMS, COMBINE_WEIGHT, EPILOGUE_INPUT_END, EPILOGUE_RUN,
    EPILOGUE_STAGE, EPILOGUE_SUMS, FAR_PANELS, FAR_TAG, FILL_FRAGMENT,
    HANDED_TAG, MAIN_BYTES, MAX_BLOCK_ROWS, NARROW_TARGET, OPCODE_DMA,
    OPCODE_IMM, OPCODE_WAIT, PANEL_TAG, RING_HIGH, RING_SLOT, RING_TAG,
    ROW_SPLIT_ROWS, SLICE_STRIDE, SPREAD_AXES, SPREAD_BYTES, SUB_END, SUB_SFR,
    WIDE_ENTRIES, WIDE_ENTRY_COLUMNS, WIDE_ENTRY_ROWS, WIDEST_FRAGMENT,
    ZERO_BYTES,
};

/// One row-major matrix of a product: its first element, the bytes
/// between rows and the largest power of two its first byte is a multiple
/// of.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Matrix {
    pub(crate) at: Address,
    pub(crate) stride: u64,
    pub(crate) align: u64,
}

impl Matrix {
    /// The matrix at `at`, aligned as the address states.
    pub(crate) fn of(at: Address, stride: u64) -> Self {
        Self {
            at,
            stride,
            align: at.align(),
        }
    }

    /// The matrix `bytes` further on.
    pub(crate) fn offset(self, bytes: u64) -> Self {
        Self {
            at: self.at.offset(bytes as i64),
            stride: self.stride,
            align: self.align.min(if bytes == 0 {
                1 << 62
            } else {
                1 << bytes.trailing_zeros()
            }),
        }
    }

    /// Low address bits of row `row`: the base alignment with the row offset.
    fn bits(&self, row: u64) -> u64 {
        self.align | (row * self.stride)
    }
}

/// `Y[m, n] = Σ_k X[m, k] · W[n, k]` over BF16 X and W rows, Y rows of
/// `element`.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct Product {
    pub(crate) rows: u64,
    pub(crate) channels: u64,
    pub(crate) columns: u64,
    pub(crate) input: Matrix,
    pub(crate) weights: Matrix,
    pub(crate) output: Matrix,
    pub(crate) element: MatrixOutput,
    /// Elementwise steps over the FP32 sums on the vector units, in order;
    /// the last rounds to `element`.
    pub(crate) post: [Option<Post>; 3],
}

impl Product {
    fn staged(&self) -> bool {
        self.post.iter().any(Option::is_some)
    }

    /// Whether the product's one step is a channel bias: the K-group walk
    /// takes it past the group accumulator on its route-11 pass.
    pub(crate) fn lone_step(&self) -> bool {
        matches!(
            self.post.iter().flatten().collect::<Vec<_>>().as_slice(),
            [Post::Add(Run::Channels { .. })]
        )
    }
}

/// One elementwise step over a product's FP32 sums.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) enum Post {
    Add(Run),
    Mul(Run),
    /// `x · sigmoid(x)`: the arithmetic unit of the stationary DPE pass
    /// takes it as the product's one step.
    Silu,
}

/// The second operand of a [`Post`] step for every row of a product.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) enum Run {
    /// One element per channel from `at`: FP32 when `wide`, else BF16.
    Channels { at: Address, wide: bool },
    /// One FP32 constant for every channel.
    Constant(f32),
    /// FP32 rows, one per product row: row `r` from `at + r·stride` (a
    /// 32-byte step).
    Rows { at: Address, stride: i64 },
    /// FP32 rows in eight phase tables `phase` bytes apart: row `8j + r`
    /// from `at + r·phase + j·stride` (32-byte steps).
    Phased {
        at: Address,
        phase: u64,
        stride: i64,
    },
}

/// What a schedule writes into: a stage's [`rows::Unit`], or a
/// [`Schedule`] of its own.
pub(crate) trait Sink {
    /// Read-only bytes in the PE-local text.
    fn block(&mut self, bytes: &[u8], alignment: u64) -> BlockId;
    /// Bytes with u64 fields at byte offsets the entry writes.
    fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, Address)],
    ) -> BlockId;
    fn command(
        &mut self,
        command: TucCommand,
        cells: &[Cell],
    ) -> Result<(), String>;
}

impl Sink for rows::Unit {
    fn block(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        rows::Unit::block(self, bytes, alignment)
    }

    fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, Address)],
    ) -> BlockId {
        rows::Unit::patched(self, bytes, alignment, fields)
    }

    fn command(
        &mut self,
        command: TucCommand,
        cells: &[Cell],
    ) -> Result<(), String> {
        rows::Unit::command(self, command, cells)
    }
}

/// One DMA descriptor per fused PE of a `DMA_W` (`None`: the empty slot).
type Slots = [Option<BlockId>; MAX_PES];

/// One block of a schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) bytes: Vec<u8>,
    pub(crate) alignment: u64,
    /// u64 fields at byte offsets the entry writes.
    pub(crate) fields: Vec<(u32, Address)>,
}

/// One TUC command: its word (operand fields assigned at emission) and its
/// operand cells in field order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Command {
    pub(crate) word: u32,
    pub(crate) cells: Vec<Cell>,
}

/// A static command schedule: its blocks (a [`BlockId`] names the block's
/// ordinal here) and commands. Every transfer and EXEC a schedule starts
/// completes before its last command retires, so schedules run back to back
/// in any order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Schedule {
    pub(crate) blocks: Vec<Block>,
    pub(crate) commands: Vec<Command>,
    /// A Main [`transpose_ahead`] leaves running: the next Main EXEC WAITs
    /// for it first.
    running: bool,
    /// [`ZERO_BYTES`] zero bytes of the stage's linear constants the zero
    /// fills read, or `None` for a zero block of the schedule's own.
    pub(crate) zero: Option<Address>,
    /// How the next K-group walk takes its first panel ([`Prefetch`]).
    pub(crate) prefetch: Prefetch,
    /// Transfers of another product that a K-group walk of far panels posts
    /// beside its first input rows ([`groups_of`]).
    pub(crate) riders: Option<Box<Schedule>>,
}

/// How a K-group walk ([`groups_of`]) takes its first panel's weights.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Prefetch {
    /// The walk posts them itself.
    #[default]
    None,
    /// The walk posts them alone into the upper weight buffer on tags from
    /// [`PANEL_TAG`], behind the commands of a step ahead of the product.
    Stage,
    /// A step ahead of the product posted them there.
    Posted,
    /// The walk posts the zero columns and whole chunks of every panel
    /// alone into the far buffers ([`FAR_PANELS`]) on tags from
    /// [`FAR_TAG`], beside the first input row of a fused MXFP4 product
    /// ahead of the product.
    Far,
    /// A fused MXFP4 product ahead of the product posted every panel there.
    FarPosted,
    /// The walk of two parts posts each part's one panel (zero columns and
    /// whole chunks) alone into buffers A and B, riding beside the first
    /// input rows of a walk of far panels ahead of the product.
    Pair,
    /// A walk ahead of the product posted them there.
    PairPosted,
    /// The walk staged or took them.
    Taken,
}

impl Sink for Schedule {
    fn block(&mut self, bytes: &[u8], alignment: u64) -> BlockId {
        self.blocks.push(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: Vec::new(),
        });
        BlockId(self.blocks.len() as u32 - 1)
    }

    fn patched(
        &mut self,
        bytes: &[u8],
        alignment: u64,
        fields: &[(u32, Address)],
    ) -> BlockId {
        self.blocks.push(Block {
            bytes: bytes.to_vec(),
            alignment: alignment.max(8),
            fields: fields.to_vec(),
        });
        BlockId(self.blocks.len() as u32 - 1)
    }

    fn command(
        &mut self,
        command: TucCommand,
        cells: &[Cell],
    ) -> Result<(), String> {
        self.commands.push(Command {
            word: command.0,
            cells: cells.to_vec(),
        });
        Ok(())
    }
}

/// One direct tensor DMA: both endpoints walk the same limits; slice SRAM
/// endpoints are [`Base::Zero`] addresses.
#[derive(Copy, Clone)]
struct Transfer {
    source: Address,
    destination: Address,
    limits: [u64; 8],
    source_strides: [u64; 8],
    destination_strides: [u64; 8],
}

impl Transfer {
    fn new(source: Address, destination: Address) -> Self {
        Self {
            source,
            destination,
            limits: [1; 8],
            source_strides: [0; 8],
            destination_strides: [0; 8],
        }
    }

    fn axis(
        mut self,
        axis: usize,
        limit: u64,
        source: u64,
        destination: u64,
    ) -> Self {
        self.limits[axis] = limit;
        self.source_strides[axis] = source;
        self.destination_strides[axis] = destination;
        self
    }

    /// The [`SPREAD_AXES`] walk axes with the widest destination strides
    /// first, right inside the fragment axis, the other axes after them in
    /// their order: a stream from device memory into slice SRAM of
    /// [`SPREAD_BYTES`] or more moves consecutive fragments into distant
    /// slices from distant source bytes. Every byte keeps its source and
    /// destination; a walk with an index or a destination axis of stride 0
    /// keeps its order.
    fn spread(self) -> Self {
        let walked = (1..8)
            .filter(|&axis| self.limits[axis] > 1)
            .collect::<Vec<_>>();
        let bytes =
            walked.iter().fold(self.source_strides[0], |bytes, &axis| {
                bytes.saturating_mul(self.limits[axis])
            });
        if self.destination.base != Base::Zero
            || self.source.base == Base::Zero
            || self.source.index.is_some()
            || self.destination.index.is_some()
            || bytes < SPREAD_BYTES
            || walked
                .iter()
                .any(|&axis| self.destination_strides[axis] == 0)
        {
            return self;
        }
        let mut first = walked.clone();
        first.sort_by_key(|&axis| {
            core::cmp::Reverse(self.destination_strides[axis])
        });
        first.truncate(SPREAD_AXES);
        let order = first
            .iter()
            .copied()
            .chain(walked.iter().copied().filter(|axis| !first.contains(axis)))
            .collect::<Vec<_>>();
        let mut spread = Self {
            limits: [1; 8],
            source_strides: [0; 8],
            destination_strides: [0; 8],
            ..self
        };
        spread.limits[0] = self.limits[0];
        spread.source_strides[0] = self.source_strides[0];
        spread.destination_strides[0] = self.destination_strides[0];
        for (place, &axis) in order.iter().enumerate() {
            spread.limits[place + 1] = self.limits[axis];
            spread.source_strides[place + 1] = self.source_strides[axis];
            spread.destination_strides[place + 1] =
                self.destination_strides[axis];
        }
        spread
    }

    /// Axes 0 and 1: `bytes` in fragments of `fragment` bytes.
    fn fragments(self, fragment: u64, bytes: u64) -> Self {
        self.axis(0, 1, fragment, fragment).axis(
            1,
            bytes / fragment,
            fragment,
            fragment,
        )
    }

    /// Axes 0 and 1: `bytes` of zeros from a stride-0 source of
    /// [`ZERO_BYTES`] zeros: one fragment for a run of at most
    /// [`ZERO_BYTES`], else the widest fragments that divide the run.
    fn zeros(self, bytes: u64) -> Self {
        let width =
            [bytes, ZERO_BYTES, 4096, 2048, 1024, 512, 256, 128, 64, 32]
                .into_iter()
                .find(|width| {
                    (32..=ZERO_BYTES).contains(width)
                        && width.is_multiple_of(32)
                        && bytes.is_multiple_of(*width)
                })
                .unwrap_or(32);
        self.axis(0, 1, width, width)
            .axis(1, bytes / width, 0, width)
    }
}

impl Schedule {
    /// `bytes` as a read-only block on an `align`-byte boundary.
    pub(crate) fn place(&mut self, bytes: &[u8], align: usize) -> BlockId {
        Sink::block(self, bytes, align as u64)
    }

    fn descriptor(
        &mut self,
        transfer: &Transfer,
        pe: usize,
        shared: &mut BTreeMap<Vec<u8>, BlockId>,
    ) -> Result<BlockId, String> {
        // A fused PE's engine reaches the lead's blocks through its window.
        let reach = |at: Address| match at.base {
            Base::Block(block) if pe > 0 => Address {
                base: Base::Global(block),
                ..at
            },
            _ => at,
        };
        let transfer = &Transfer {
            source: reach(transfer.source),
            destination: reach(transfer.destination),
            ..*transfer
        }
        .spread();
        let narrow = |value: u64, what: &str| {
            u16::try_from(value)
                .map_err(|_| format!("DMA {what} {value} exceeds its field"))
        };
        // Strides carry signed steps as two's-complement u64.
        let stride = |value: u64| {
            i32::try_from(value as i64)
                .map_err(|_| format!("DMA stride {value} exceeds its field"))
        };
        let mut limits = [1_u16; 8];
        let (mut source_strides, mut destination_strides) =
            ([0_i32; 8], [0_i32; 8]);
        for axis in 0..8 {
            limits[axis] = narrow(transfer.limits[axis], "limit")?;
            source_strides[axis] = stride(transfer.source_strides[axis])?;
            destination_strides[axis] =
                stride(transfer.destination_strides[axis])?;
        }
        let fixed = |at: Address| {
            (at.base == Base::Zero && at.index.is_none())
                .then_some(at.addend as u64)
        };
        let mut bytes = DirectDmaDescriptor {
            source_base: fixed(transfer.source).unwrap_or(0),
            destination_base: fixed(transfer.destination).unwrap_or(0),
            source_limits: limits,
            source_strides,
            destination_limits: limits,
            destination_strides,
        }
        .encode();
        let (source, destination, delta) =
            rows::indirect(&mut bytes, transfer.source, transfer.destination);
        // A side past its integer at a fixed place takes its base here.
        for (at, side) in [(0x10, source), (0x18, destination)] {
            if let Some(base) = fixed(side) {
                bytes[at..at + 8].copy_from_slice(&base.to_le_bytes());
            }
        }
        let mut fields = [(0x10_u32, source), (0x18, destination)]
            .into_iter()
            .filter(|(_, at)| fixed(*at).is_none())
            .collect::<Vec<_>>();
        fields.extend(delta.map(|delta| (0x80, delta)));
        if fields.is_empty() {
            if let Some(&block) = shared.get(bytes.as_slice()) {
                return Ok(block);
            }
            let block = Sink::patched(self, &bytes, 256, &[]);
            shared.insert(bytes.to_vec(), block);
            return Ok(block);
        }
        Ok(Sink::patched(self, &bytes, 256, &fields))
    }

    fn push(&mut self, word: TucCommand, cells: Vec<Cell>) {
        self.commands.push(Command {
            word: word.0,
            cells,
        });
    }

    /// DMA_W of one descriptor per fused PE (`None`: the empty slot) on DMA
    /// tag `tag`.
    fn dma(&mut self, slots: Slots, tag: u64) -> Result<(), String> {
        let cells = slots
            .iter()
            .enumerate()
            .map(|(pe, slot)| match slot {
                Some(block) => {
                    Cell::at(Address::descriptor(*block, pe), tag << 40)
                }
                None => Cell::immediate(EMPTY_SLOT),
            })
            .collect();
        self.push(TucCommand::dma_w([0, 1, 2, 3])?, cells);
        Ok(())
    }

    fn wait_dma(&mut self, tag: u64) {
        self.push(TucCommand::wait(false, 1, tag as u16), Vec::new());
    }

    fn exec(&mut self, context: bool, mask: u16) {
        if !context && std::mem::take(&mut self.running) {
            self.push(TucCommand::wait(false, 0, 0), Vec::new());
        }
        self.push(TucCommand::execute(context, 0, mask), Vec::new());
        self.push(TucCommand::wait(context, 0, 0), Vec::new());
    }

    /// EXEC of the Main in context `main` on `mask`, and its WAIT.
    fn exec_main(&mut self, main: u8, mask: u16) {
        if std::mem::take(&mut self.running) {
            self.push(TucCommand::wait(false, 0, 0), Vec::new());
        }
        self.push(TucCommand::execute(false, main, mask), Vec::new());
        self.push(TucCommand::wait(false, 0, 0), Vec::new());
    }

    /// LOADSFR of `bytes` bytes of `block` from `offset` into SFR `sfr`.
    fn load_sfr(
        &mut self,
        sfr: u64,
        block: BlockId,
        offset: u64,
        bytes: u64,
    ) -> Result<(), String> {
        let bits = (sfr << 32) | ((bytes / 8) << 24);
        self.push(
            TucCommand::registers(4, [0; 4], false)?,
            vec![Cell::at(Address::block(block).offset(offset as i64), bits)],
        );
        Ok(())
    }

    /// SETSFR: `value` into the `width`-byte SFR field at `sfr`.
    pub(crate) fn set_sfr(
        &mut self,
        sfr: u64,
        width: u64,
        value: u64,
    ) -> Result<(), String> {
        self.push(
            TucCommand::registers(2, [0; 4], false)?,
            vec![Cell::immediate(value), Cell::immediate((width << 32) | sfr)],
        );
        Ok(())
    }

    /// The SRAM page table every pass of the forms reads.
    fn preamble(&mut self, table: BlockId) -> Result<(), String> {
        self.push(
            TucCommand::imm_to_sfr(0, 1)?,
            vec![Cell::immediate(0x0000_0001_00ff_0030)],
        );
        self.load_sfr(0xff_0200, table, 0, 128)?;
        self.push(
            TucCommand::imm_to_sfr(0, 128)?,
            vec![Cell::immediate(0x0000_0001_00ff_0200)],
        );
        Ok(())
    }

    /// LOADSFR of a TRF image (four 64-byte chunks).
    fn load_trf(&mut self, block: BlockId) -> Result<(), String> {
        self.load_trf_at(block, 0)
    }

    /// LOADSFR of the TRF image `offset` bytes into `block`.
    fn load_trf_at(
        &mut self,
        block: BlockId,
        offset: u64,
    ) -> Result<(), String> {
        for chunk in 0..4 {
            self.load_sfr(
                0xff_0100 + 0x40 * chunk,
                block,
                offset + 64 * chunk,
                64,
            )?;
        }
        Ok(())
    }

    fn load_main(&mut self, block: BlockId) -> Result<(), String> {
        self.load_main_at(block, 0)
    }

    /// LOADSFR of a Main image into Main context `main` (0 or 1).
    fn load_main_into(
        &mut self,
        main: u64,
        block: BlockId,
    ) -> Result<(), String> {
        self.load_sfr(0xff_1000 + (main << 11), block, 0, MAIN_BYTES as u64)
    }

    fn load_main_at(
        &mut self,
        block: BlockId,
        offset: u64,
    ) -> Result<(), String> {
        self.load_sfr(0xff_1000, block, offset, MAIN_BYTES as u64)
    }

    /// Append the schedule to `sink`: its blocks, then its commands
    /// ([`Self::ordered`]), block addresses naming the sink's blocks.
    pub(crate) fn write_into<S: Sink>(
        &self,
        sink: &mut S,
    ) -> Result<(), String> {
        let mut ids = Vec::with_capacity(self.blocks.len());
        let map = |ids: &[BlockId], at: Address| -> Result<Address, String> {
            let remap = |block: BlockId| {
                ids.get(block.0 as usize).copied().ok_or_else(|| {
                    String::from("a schedule address names a later block")
                })
            };
            Ok(match at.base {
                Base::Block(block) => Address {
                    base: Base::Block(remap(block)?),
                    ..at
                },
                Base::Global(block) => Address {
                    base: Base::Global(remap(block)?),
                    ..at
                },
                _ => at,
            })
        };
        for block in &self.blocks {
            let id = if block.fields.is_empty() {
                sink.block(&block.bytes, block.alignment)
            } else {
                let fields = block
                    .fields
                    .iter()
                    .map(|&(offset, at)| Ok((offset, map(&ids, at)?)))
                    .collect::<Result<Vec<_>, String>>()?;
                sink.patched(&block.bytes, block.alignment, &fields)
            };
            ids.push(id);
        }
        for command in self.ordered() {
            let cells = command
                .cells
                .iter()
                .map(|cell| Ok(Cell::at(map(&ids, cell.at)?, cell.bits)))
                .collect::<Result<Vec<_>, String>>()?;
            sink.command(TucCommand(command.word), &cells)?;
        }
        Ok(())
    }

    /// Append `other` after this schedule.
    pub(crate) fn append(&mut self, other: &Schedule) -> Result<(), String> {
        other.write_into(self)
    }

    /// The schedules `plans`, plan p built for the lead PE alone over fused
    /// PE p's share, as one schedule over the fused PEs: the commands of
    /// `plans[0]`, each `DMA_W` taking plan p's transfer in slot p, which PE
    /// p's engine reads through the lead's window ([`Address::descriptor`]),
    /// as the supplied attention task posts each PE's share in its own
    /// slot. Every other command, and every block those commands read,
    /// stands alike in every plan.
    pub(crate) fn fan_out(plans: &[Schedule]) -> Result<Schedule, String> {
        let (first, rest) =
            plans.split_first().ok_or("no schedule to fan out")?;
        if plans.len() > MAX_PES {
            return Err(format!(
                "{} schedules over {MAX_PES} PEs",
                plans.len()
            ));
        }
        let mut out = first.clone();
        let empty = Cell::immediate(EMPTY_SLOT);
        for (pe, plan) in (1..).zip(rest) {
            if plan.commands.len() != first.commands.len()
                || plan.blocks.len() != first.blocks.len()
            {
                return Err(String::from("fanned schedules of other shapes"));
            }
            // Plan p's blocks: the lead plan's block where they agree, else
            // a block of their own past it.
            let map = |ids: &[BlockId],
                       at: Address,
                       window: bool|
             -> Result<Address, String> {
                let remap = |block: BlockId| {
                    ids.get(block.0 as usize).copied().ok_or_else(|| {
                        String::from("a schedule address names a later block")
                    })
                };
                Ok(match at.base {
                    Base::Block(block) if window => Address {
                        base: Base::Global(remap(block)?),
                        ..at
                    },
                    Base::Block(block) => Address {
                        base: Base::Block(remap(block)?),
                        ..at
                    },
                    Base::Global(block) => Address {
                        base: Base::Global(remap(block)?),
                        ..at
                    },
                    _ => at,
                })
            };
            // The descriptors of the plan's transfers take their place past
            // the other blocks, as PE `pe`'s engine reads them.
            let descriptors = plan
                .commands
                .iter()
                .filter(|command| command.word >> 25 == OPCODE_DMA)
                .filter_map(|command| match command.cells.first()?.at.base {
                    Base::Block(block) => Some(block),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let mut ids = Vec::with_capacity(plan.blocks.len());
            for (index, block) in plan.blocks.iter().enumerate() {
                let fields = block
                    .fields
                    .iter()
                    .map(|&(offset, at)| Ok((offset, map(&ids, at, false)?)))
                    .collect::<Result<Vec<_>, String>>()?;
                let held = Block {
                    fields,
                    ..block.clone()
                };
                if first.blocks[index] == held
                    || descriptors.contains(&BlockId(index as u32))
                {
                    ids.push(BlockId(index as u32));
                } else {
                    out.blocks.push(held);
                    ids.push(BlockId(out.blocks.len() as u32 - 1));
                }
            }
            for (at, command) in plan.commands.iter().enumerate() {
                let held = &mut out.commands[at];
                if command.word != held.word
                    || command.cells.len() != held.cells.len()
                {
                    return Err(format!("fanned command {at} apart"));
                }
                if command.word >> 25 != OPCODE_DMA {
                    let cells = command
                        .cells
                        .iter()
                        .map(|cell| {
                            Ok(Cell::at(map(&ids, cell.at, false)?, cell.bits))
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    if cells != first.commands[at].cells {
                        return Err(format!("fanned command {at} apart"));
                    }
                    continue;
                }
                // The plan's one transfer, its descriptor as PE `pe`'s engine
                // reads it, into slot `pe`.
                let (Some(cell), Some(slot)) =
                    (command.cells.first(), held.cells.get(pe))
                else {
                    return Err(format!("fanned DMA_W {at} off its slots"));
                };
                let Base::Block(descriptor) = cell.at.base else {
                    return Err(format!("fanned DMA_W {at} off its slots"));
                };
                if *slot != empty
                    || command.cells[1..].iter().any(|cell| *cell != empty)
                {
                    return Err(format!("fanned DMA_W {at} off its slots"));
                }
                let block = plan
                    .blocks
                    .get(descriptor.0 as usize)
                    .ok_or("a DMA_W names a later block")?;
                let fields = block
                    .fields
                    .iter()
                    .map(|&(offset, at)| Ok((offset, map(&ids, at, true)?)))
                    .collect::<Result<Vec<_>, String>>()?;
                let read = Block {
                    fields,
                    ..block.clone()
                };
                let id =
                    match out.blocks.iter().position(|block| *block == read) {
                        Some(index) => BlockId(index as u32),
                        None => {
                            out.blocks.push(read);
                            BlockId(out.blocks.len() as u32 - 1)
                        }
                    };
                held.cells[pe] =
                    Cell::at(Address::descriptor(id, pe), cell.bits);
            }
        }
        Ok(out)
    }

    /// The commands as they reach a sink, as the supplied tasks order theirs:
    /// the SRAM page table loads once (a later [`Self::preamble`] whose
    /// table stands loaded, with every command since keeping the page SFRs,
    /// leaves the commands, as each supplied task loads the table once ahead
    /// of its passes); a pass's Main image loads while its TRF load runs
    /// (the Sub WAIT past the Main image and the DMA WAITs to the pass's
    /// EXEC, as the supplied tasks load the next image while the EXEC before
    /// it runs); and the SFR writes into the Main, TRF and Sub images move
    /// ahead of the DMA WAITs before them, so the images load while the
    /// transfers land, as the supplied tasks load an image ahead of the
    /// WAIT on the transfer its EXEC reads.
    fn ordered(&self) -> Vec<&Command> {
        let mut commands = Vec::with_capacity(self.commands.len());
        let mut paged = false;
        let mut at = 0;
        while at < self.commands.len() {
            if self.preamble_at(at) {
                if !paged {
                    commands.extend(&self.commands[at..at + 3]);
                }
                paged = true;
                at += 3;
                continue;
            }
            paged &=
                keeps_pages(self.commands[at].word, &self.commands[at].cells);
            commands.push(&self.commands[at]);
            at += 1;
        }
        let sub_wait = TucCommand::wait(true, 0, 0).0;
        for at in 1..commands.len() {
            if commands[at].word != sub_wait
                || commands[at - 1].word >> 25 != OPCODE_EXEC
                || commands[at - 1].word >> 24 & 1 == 0
            {
                continue;
            }
            let mut next = at + 1;
            while next < commands.len()
                && (main_image(commands[next].word, &commands[next].cells)
                    || dma(commands[next].word)
                        && commands[next].word >> 25 == OPCODE_WAIT)
            {
                next += 1;
            }
            if commands[at + 1..next]
                .iter()
                .any(|held| main_image(held.word, &held.cells))
                && commands.get(next).is_some_and(|held| {
                    held.word >> 25 == OPCODE_EXEC && held.word >> 24 & 1 == 0
                })
            {
                commands[at..next].rotate_left(1);
            }
        }
        let mut at = 0;
        while at < commands.len() {
            let mut end = at;
            while end < commands.len()
                && image(commands[end].word, &commands[end].cells)
            {
                end += 1;
            }
            if end == at {
                at += 1;
                continue;
            }
            // The run of DMA_W, DMA WAIT and page table commands before the
            // images, from its first WAIT.
            let (mut first, mut wait) = (at, None);
            while first > 0
                && (dma(commands[first - 1].word)
                    || page(
                        commands[first - 1].word,
                        &commands[first - 1].cells,
                    ))
            {
                first -= 1;
                if commands[first].word >> 25 == OPCODE_WAIT {
                    wait = Some(first);
                }
            }
            if let Some(wait) = wait {
                commands[wait..end].rotate_right(end - at);
            }
            at = end;
        }
        commands
    }

    /// Whether the commands from `at` are the three of a
    /// [`Self::preamble`] over the SRAM page table.
    fn preamble_at(&self, at: usize) -> bool {
        let Some([first, load, last]) = self.commands.get(at..at + 3) else {
            return false;
        };
        preamble_of(
            [
                (first.word, &first.cells),
                (load.word, &load.cells),
                (last.word, &last.cells),
            ],
            |block| {
                self.blocks
                    .get(block.0 as usize)
                    .map(|held| held.bytes.as_slice())
            },
        )
    }
}

/// Whether the command `word` over `cells` writes into the SFRs of a Main
/// image (a LOADSFR or a SETSFR from `MAIN_SFR` up to `MAIN_END`).
fn main_image(word: u32, cells: &[Cell]) -> bool {
    let within = |sfr: u64, bytes: u64| {
        (MAIN_SFR..MAIN_END).contains(&sfr) && sfr + bytes <= MAIN_END
    };
    match word >> 25 {
        OPCODE_LOAD => cells.first().is_some_and(|cell| {
            within(cell.bits >> 32 & 0xff_ffff, (cell.bits >> 24 & 0xff) * 8)
        }),
        OPCODE_SET => cells.get(1).is_some_and(|cell| {
            cell.at == Address::zero(0)
                && within(cell.bits & 0xffff_ffff, cell.bits >> 32)
        }),
        _ => false,
    }
}

/// Whether the command `word` over `cells` writes into the SFRs of a Main
/// image, or loads the TRF and Sub images (a LOADSFR from `SUB_SFR` up to
/// `SUB_END`).
fn image(word: u32, cells: &[Cell]) -> bool {
    main_image(word, cells)
        || word >> 25 == OPCODE_LOAD
            && cells.first().is_some_and(|cell| {
                let sfr = cell.bits >> 32 & 0xff_ffff;
                (SUB_SFR..SUB_END).contains(&sfr)
                    && sfr + (cell.bits >> 24 & 0xff) * 8 <= SUB_END
            })
}

/// Whether the command `word` over `cells` writes the SRAM page table's
/// SFRs, as the commands of a [`Schedule::preamble`] do.
fn page(word: u32, cells: &[Cell]) -> bool {
    match word >> 25 {
        OPCODE_IMM => cells.first().is_some_and(|cell| {
            [0xff_0030, 0xff_0200].contains(&(cell.bits & 0xffff_ffff))
        }),
        OPCODE_LOAD => cells
            .first()
            .is_some_and(|cell| cell.bits >> 32 & 0xff_ffff == 0xff_0200),
        _ => false,
    }
}

/// Whether the command `word` is a DMA_W or a WAIT on a DMA tag.
fn dma(word: u32) -> bool {
    word >> 25 == OPCODE_DMA
        || word >> 25 == OPCODE_WAIT && word >> 16 & 0xff == 1
}

/// Whether the command `word` over `cells` keeps the SRAM page table a
/// [`Schedule::preamble`] loads: a DMA_W, a WAIT, an EXEC, and the SFR
/// writes of [`image`].
pub(crate) fn keeps_pages(word: u32, cells: &[Cell]) -> bool {
    matches!(word >> 25, OPCODE_DMA | OPCODE_WAIT | OPCODE_EXEC)
        || image(word, cells)
}

/// Whether the three commands (each its word and cells) are a
/// [`Schedule::preamble`] over the SRAM page table, `bytes` naming a
/// block's bytes.
pub(crate) fn preamble_of<'a>(
    commands: [(u32, &[Cell]); 3],
    bytes: impl Fn(BlockId) -> Option<&'a [u8]>,
) -> bool {
    let [(first, first_cells), (load, load_cells), (last, last_cells)] =
        commands;
    let table = load_cells.first().is_some_and(|cell| match cell.at {
        Address {
            base: Base::Block(block),
            addend: 0,
            index: None,
        } => {
            cell.bits == (0xff_0200 << 32) | ((128 / 8) << 24)
                && bytes(block).is_some_and(|held| held == sram_page_table())
        }
        _ => false,
    });
    TucCommand::imm_to_sfr(0, 1).is_ok_and(|word| word.0 == first)
        && first_cells == [Cell::immediate(0x0000_0001_00ff_0030)]
        && load >> 25 == OPCODE_LOAD
        && table
        && TucCommand::imm_to_sfr(0, 128).is_ok_and(|word| word.0 == last)
        && last_cells == [Cell::immediate(0x0000_0001_00ff_0200)]
}

fn element_bytes(element: MatrixOutput) -> u64 {
    match element {
        MatrixOutput::F32 => 4,
        MatrixOutput::Bf16 => 2,
    }
}

/// The widest fragment of 256, 128, 64 or 32 bytes dividing both the
/// address bits and the run.
fn fragment(bits: u64, bytes: u64) -> Result<u64, String> {
    [256_u64, 128, 64, 32]
        .into_iter()
        .find(|width| (bits | bytes).is_multiple_of(*width))
        .ok_or_else(|| {
            format!("a run of {bytes} bytes off 32-byte boundaries ({bits:#x})")
        })
}

/// The whole run as one fragment when it spans 32-byte units on 32-byte
/// boundaries and at most 8 KiB, else [`fragment`].
fn run_fragment(bits: u64, bytes: u64) -> Result<u64, String> {
    if (bits | bytes).is_multiple_of(32) && bytes <= 8192 {
        Ok(bytes)
    } else {
        fragment(bits, bytes)
    }
}

/// Slices of the widest panel over `slices`: the fewest panels of at most 64
/// slices, each `⌈slices / panels⌉` rounded up to whole eight-slice groups.
fn balanced(slices: u64) -> u64 {
    let panels = slices.div_ceil(64);
    slices.div_ceil(panels).next_multiple_of(8).min(slices)
}

fn check(product: &Product) -> Result<(), String> {
    for (name, matrix) in
        [("input", product.input), ("weights", product.weights)]
    {
        if matrix.bits(0) % 32 != 0 || matrix.stride % 32 != 0 {
            return Err(format!("{name} rows off 32-byte boundaries"));
        }
    }
    if !product.output.bits(0).is_multiple_of(2) {
        return Err(String::from("output rows off element boundaries"));
    }
    Ok(())
}

/// The widest fragment of a run into HBM: the whole run on 32-byte
/// boundaries up to 8 KiB, else the widest of 256 .. 32 bytes, else 8, 4 or
/// 2 bytes (SRAM to HBM fragments below 32 bytes write exactly their
/// bytes).
fn store_fragment(bits: u64, bytes: u64) -> u64 {
    if (bits | bytes).is_multiple_of(32) && bytes <= 8192 {
        return bytes;
    }
    [256_u64, 128, 64, 32, 16, 8, 4, 2]
        .into_iter()
        .find(|width| (bits | bytes).is_multiple_of(*width))
        .unwrap_or(2)
}

/// Route-2 Main that writes `entries` flits of a slice's bias run at
/// `source` (FP32 when `wide`, else BF16 widened at fetch) into the
/// register-file rows the Sub piece names, a flit a row.
fn bias_main(
    source: u64,
    entries: u64,
    wide: bool,
) -> Result<MainSfrImage, String> {
    let (conversion, flit) = if wide {
        (0x80_u32, 32_u8)
    } else {
        (0x0008_0080, 16)
    };
    let mut main = MainSfrImage::zeroed();
    for offset in 0x10..0x18 {
        main.set_u8(offset, 0xff)?;
    }
    for axis in 0..8 {
        main.set_u16(0x20 + 2 * axis, 1)?;
    }
    main.set_u32(0x0c, conversion)?;
    main.set_u32(0x18, u32::try_from(source).map_err(|_| "bias fetch base")?)?;
    main.set_u8(0x1c, flit)?;
    main.set_u16(0x20, u16::try_from(entries).map_err(|_| "bias flits")?)?;
    main.set_i32(0x30, i32::from(flit))?;
    main.set_u32(0x50, u32::try_from(entries).map_err(|_| "bias flits")?)?;
    main.set_u16(0x54, u16::from(flit / 4))?;
    main.set_u8(0x59, 8)?;
    main.set_u8(0x5c, 1)?;
    main.set_u8(0x80, 2)?;
    // Vector route: IO ← VAU, Arithmetic ← DataPath; every cluster passes.
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x0005_0000)?;
    main.set_u32(0x250, 0x0060_0000)?;
    main.set_u32(0x2d0, 0x0005_0000)?;
    main.set_u32(0x338, 0x0060_0000)?;
    main.set_u32(0x3f8, 0x4000)?;
    // A flit a row: the concat layer joins both 16-byte halves.
    main.set_u8(0x3f2, 1)?;
    main.set_u8(0x3f3, 1)?;
    Ok(main)
}

/// Main image of `template` for `rows` rows of `flits` feed flits each.
fn rows_main(
    template: &MainSfrImage,
    rows: u64,
    flits: u64,
) -> Result<MainSfrImage, String> {
    let mut main = template.clone();
    let rows16 = u16::try_from(rows).map_err(|_| "block rows exceed u16")?;
    for offset in [
        stationary::FETCH_ROWS,
        stationary::ITER_ROWS,
        stationary::COMMIT_ROWS,
    ] {
        main.set_u16(offset as usize, rows16)?;
    }
    main.set_u32(
        stationary::FETCH_FLITS as usize,
        u32::try_from(flits * rows).map_err(|_| "block flits exceed u32")?,
    )?;
    Ok(main)
}

/// Route-10 pass-through Main: the BF16 run at `source` widens to FP32 at
/// fetch and Commit stores it at `target` as 32-byte FP32 packets.
fn widen_main(
    source: u64,
    target: u64,
    units: u64,
) -> Result<MainSfrImage, String> {
    let mut main = narrow_main(source, target, units)?;
    main.set_u32(0x0c, 0x0008_0080)?;
    main.set_u8(0x1c, 16)?;
    main.set_i32(0x30, 16)?;
    main.set_i32(0x34, 16)?;
    main.set_u16(0x54, 4)?;
    main.set_u8(0x100, 0)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 32)?;
    main.set_i32(0x120, 32)?;
    Ok(main)
}

/// Alternating-run Main of the vector units over `units` 128-element chunks:
/// FP32 runs at `first` and `second` into `pair`, the result at `target` in
/// FP32 (`wide`) or rounded to BF16 ([`crate::compiler::native_stream`]'s pair
/// Mains).
fn pair_main(
    pair: crate::compiler::native_stream::Pair,
    first: u64,
    second: u64,
    target: u64,
    units: u64,
    wide: bool,
) -> Result<MainSfrImage, String> {
    let address = |value: u64| {
        u32::try_from(value).map_err(|_| String::from("pair SRAM address"))
    };
    let mut main = if wide {
        crate::compiler::native_stream::pair_main_f32(
            pair,
            address(first)?,
            address(second)?,
            address(target)?,
        )?
    } else {
        crate::compiler::native_stream::pair_main(
            pair,
            true,
            address(first)?,
            address(second)?,
            address(target)?,
        )?
    };
    let chunks =
        u16::try_from(units).map_err(|_| "pair run exceeds one pass")?;
    main.set_u16(0x26, chunks)?;
    main.set_u32(0x50, 32 * u32::from(chunks))?;
    main.set_u16(0x110, 16 * chunks)?;
    main.set_u16(0x4ea, chunks)?;
    main.set_u16(0x50a, chunks)?;
    Ok(main)
}

/// [`pair_main`] over BF16 runs at `first` and `second`, each widened to
/// FP32 at fetch, the result at `target` rounded to BF16
/// ([`crate::compiler::native_stream`]'s BF16 pair Mains).
fn pair_main_bf16(
    pair: crate::compiler::native_stream::Pair,
    first: u64,
    second: u64,
    target: u64,
    units: u64,
) -> Result<MainSfrImage, String> {
    let address = |value: u64| {
        u32::try_from(value).map_err(|_| String::from("pair SRAM address"))
    };
    let mut main = crate::compiler::native_stream::pair_main(
        pair,
        false,
        address(first)?,
        address(second)?,
        address(target)?,
    )?;
    let chunks =
        u16::try_from(units).map_err(|_| "pair run exceeds one pass")?;
    main.set_u16(0x26, chunks)?;
    main.set_u32(0x50, 32 * u32::from(chunks))?;
    main.set_u16(0x110, 16 * chunks)?;
    main.set_u16(0x4ea, chunks)?;
    main.set_u16(0x50a, chunks)?;
    Ok(main)
}

/// The epilogue steps over the gathered FP32 rows of one panel on the
/// vector units of every slice: per PE `runs[pe]` = (first channel,
/// channels) of its gathered rows, `copies` rows back to back in each slice
/// from `gather`. Each step brings its run into [`EPILOGUE_RUN`] (per-channel
/// runs by DMA, BF16 widened on the vector units; a scalar by a 4-byte DMA
/// into a 256-byte pattern copied over the run; a constant from the text)
/// and pairs it with the current rows; the results alternate between the
/// two sum areas. Answers the slice SRAM of the last results, rows of
/// `channels` elements of the product's element. `(row0, rows, row_step,
/// slices)` places the block's `rows` product rows: copy `j` of slice `s`
/// holds row `row0 + j·row_step + s` ([`Run::Rows`] reads the run of each
/// of these rows alone).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn epilogue(
    schedule: &mut Schedule,
    shared: &mut BTreeMap<Vec<u8>, BlockId>,
    product: &Product,
    gather: u64,
    copies: u64,
    runs: &[(u64, u64); MAX_PES],
    (row0, rows, row_step, slices): (u64, u64, u64, u64),
    pes: usize,
) -> Result<u64, String> {
    epilogue_rows(
        schedule,
        shared,
        product,
        gather,
        copies,
        runs,
        &[(row0, rows); MAX_PES],
        (row_step, slices),
        pes,
    )
}

/// [`epilogue`] with each PE's own rows `(first row, rows)` of the block,
/// where the fused PEs part the rows.
#[allow(
    clippy::too_many_arguments,
    reason = "the arguments of [`epilogue`] with the rows of each PE beside \
              its runs"
)]
fn epilogue_rows(
    schedule: &mut Schedule,
    shared: &mut BTreeMap<Vec<u8>, BlockId>,
    product: &Product,
    gather: u64,
    copies: u64,
    runs: &[(u64, u64); MAX_PES],
    shares: &[(u64, u64); MAX_PES],
    (row_step, slices): (u64, u64),
    pes: usize,
) -> Result<u64, String> {
    let (row0, _) = shares[0];
    let wide_out = product.element == MatrixOutput::F32;
    let widest = runs
        .iter()
        .map(|&(_, channels)| channels)
        .max()
        .unwrap_or(0);
    let units = (copies * widest).div_ceil(128);
    if units * 512 > 0x8000 {
        return Err(String::from("epilogue rows exceed the slice's sum area"));
    }
    let steps = product.post.iter().flatten().copied().collect::<Vec<_>>();
    let mut source = gather;
    for (index, step) in steps.iter().enumerate() {
        let (pair, run) = match *step {
            Post::Add(run) => (crate::compiler::native_stream::Pair::Add, run),
            Post::Mul(run) => (crate::compiler::native_stream::Pair::Mul, run),
            Post::Silu => {
                return Err(String::from("a SiLU step stays its own row"));
            }
        };
        let mut slots = [None; MAX_PES];
        let mut widen = false;
        match run {
            Run::Channels { at, wide } => {
                let element = if wide { 4 } else { 2 };
                widen = !wide;
                let staging = if wide { EPILOGUE_RUN } else { EPILOGUE_STAGE };
                for pe in 0..pes {
                    let (first, channels) = runs[pe];
                    if channels == 0 {
                        continue;
                    }
                    let bytes = channels * element;
                    let frag =
                        run_fragment(at.align() | (first * element), bytes)?;
                    let transfer = Transfer::new(
                        at.offset((first * element) as i64),
                        Address::zero(SLICE_WINDOW + staging),
                    )
                    .fragments(frag, bytes)
                    .axis(2, copies, 0, bytes)
                    .axis(3, 64, 0, SLICE_STRIDE);
                    slots[pe] =
                        Some(schedule.descriptor(&transfer, pe, shared)?);
                }
                schedule.dma(slots, 7)?;
                schedule.wait_dma(7);
            }
            Run::Rows { at, stride } => {
                // Whole copies, then the last copy's rows.
                let mut parts = [None; MAX_PES];
                let (mut any_whole, mut any_rest) = (false, false);
                for pe in 0..pes {
                    let (first, channels) = runs[pe];
                    let (row0, rows) = shares[pe];
                    if channels == 0 || rows == 0 {
                        continue;
                    }
                    let whole = (rows / row_step).min(copies);
                    let rest = rows - whole * row_step;
                    any_whole |= whole > 0;
                    any_rest |= rest > 0;
                    let bytes = 4 * channels;
                    let start =
                        at.offset(row0 as i64 * stride + 4 * first as i64);
                    let frag = run_fragment(
                        start.align()
                            | (stride as u64)
                            | (row_step * stride as u64),
                        bytes,
                    )?;
                    let run = |at: Address,
                               count: u64,
                               slices: u64,
                               offset: u64| {
                        Transfer::new(
                            at,
                            Address::zero(SLICE_WINDOW + EPILOGUE_RUN + offset),
                        )
                        .fragments(frag, bytes)
                        .axis(
                            2,
                            count,
                            (row_step as i64 * stride) as u64,
                            bytes,
                        )
                        .axis(
                            3,
                            slices,
                            stride as u64,
                            SLICE_STRIDE,
                        )
                    };
                    if whole > 0 {
                        slots[pe] = Some(schedule.descriptor(
                            &run(start, whole, slices, 0),
                            pe,
                            shared,
                        )?);
                    }
                    if rest > 0 {
                        let last =
                            start.offset((whole * row_step) as i64 * stride);
                        parts[pe] = Some(schedule.descriptor(
                            &run(last, 1, rest.min(slices), whole * bytes),
                            pe,
                            shared,
                        )?);
                    }
                }
                if any_whole {
                    schedule.dma(slots, 7)?;
                }
                if any_rest {
                    schedule.dma(parts, 8)?;
                    schedule.wait_dma(8);
                }
                if any_whole {
                    schedule.wait_dma(7);
                }
            }
            Run::Phased { at, phase, stride } => {
                // Every slice of every copy: the phase tables run past the
                // block's last row.
                if row0 % 8 != 0 || row_step % 8 != 0 || slices % 8 != 0 {
                    return Err(String::from(
                        "phased rows off eight-row groups",
                    ));
                }
                for pe in 0..pes {
                    let (first, channels) = runs[pe];
                    if channels == 0 {
                        continue;
                    }
                    let bytes = 4 * channels;
                    let start = at
                        .offset((row0 / 8) as i64 * stride + 4 * first as i64);
                    let frag = run_fragment(
                        start.align() | phase | (stride as u64),
                        bytes,
                    )?;
                    let transfer = Transfer::new(
                        start,
                        Address::zero(SLICE_WINDOW + EPILOGUE_RUN),
                    )
                    .fragments(frag, bytes)
                    .axis(2, 8, phase, SLICE_STRIDE)
                    .axis(3, slices / 8, stride as u64, 8 * SLICE_STRIDE)
                    .axis(
                        4,
                        copies,
                        ((row_step / 8) as i64 * stride) as u64,
                        bytes,
                    );
                    slots[pe] =
                        Some(schedule.descriptor(&transfer, pe, shared)?);
                }
                schedule.dma(slots, 7)?;
                schedule.wait_dma(7);
            }
            Run::Constant(value) => {
                let bytes = (0..64)
                    .flat_map(|_| value.to_le_bytes())
                    .collect::<Vec<_>>();
                let pattern = schedule.place(&bytes, 256);
                for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
                    let transfer = Transfer::new(
                        Address::descriptor(pattern, pe),
                        Address::zero(SLICE_WINDOW + EPILOGUE_RUN),
                    )
                    .axis(0, 1, 256, 256)
                    .axis(1, units * 2, 0, 256)
                    .axis(2, 64, 0, SLICE_STRIDE);
                    *slot = Some(schedule.descriptor(&transfer, pe, shared)?);
                }
                schedule.dma(slots, 7)?;
                schedule.wait_dma(7);
            }
        }
        if widen {
            let main = schedule.place(
                widen_main(EPILOGUE_STAGE, EPILOGUE_RUN, units)?.bytes(),
                256,
            );
            schedule.load_main(main)?;
            schedule.exec(false, 0x2b);
        }
        let last = index + 1 == steps.len();
        let target = EPILOGUE_SUMS[index % 2];
        let main = pair_main(
            pair,
            source,
            EPILOGUE_RUN,
            target,
            units,
            !last || wide_out,
        )?;
        let main = schedule.place(main.bytes(), 256);
        schedule.load_main(main)?;
        schedule.set_sfr(
            0xff_1230,
            8,
            crate::compiler::native_stream::BRANCH_COUNT16,
        )?;
        schedule.exec(false, 0x2b);
        source = target;
    }
    Ok(source)
}

/// An FP32 visibility table of `elements` entries (a multiple of 8) at
/// `table` in linear memory: +0 over each open `(first, count)` range (in
/// order, apart), [`MASKED`] over the rest; every entry written once, in
/// 32-byte units (an eight-entry group a boundary cuts takes its own
/// pattern). A row's run read from an offset into the table adds +0 to the
/// keys it sees and [`MASKED`] to the rest.
pub(crate) fn mask_table(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
) -> Result<(), String> {
    visibility_table(schedule, table, elements, open, 4)
}

/// [`mask_table`] in BF16 entries, 16 a 32-byte unit (`elements` a multiple
/// of 16): +0 over each open range, the high half of [`MASKED`] over the
/// rest.
pub(crate) fn mask_table_bf16(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
) -> Result<(), String> {
    visibility_table(schedule, table, elements, open, 2)
}

/// [`mask_table`] without its WAIT, the whole table one placed block of at
/// most [`ZERO_BYTES`]: its entries move in one transfer on fused PE `pe`'s
/// engine under tag `tag` beside the transfers posted with it on tags of
/// their own, and [`Schedule::settle_tags`] waits for them.
pub(crate) fn post_mask_table(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
    tag: u64,
    pe: usize,
) -> Result<(), String> {
    posted_visibility_table(schedule, table, elements, open, tag, pe, 4)
}

/// [`post_mask_table`] in BF16 entries, 16 a 32-byte unit (`elements` a
/// multiple of 16): +0 over each open range, the high half of [`MASKED`]
/// over the rest.
pub(crate) fn post_mask_table_bf16(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
    tag: u64,
    pe: usize,
) -> Result<(), String> {
    posted_visibility_table(schedule, table, elements, open, tag, pe, 2)
}

/// The table of [`post_mask_table`] in entries of `entry` bytes: FP32 (4)
/// or BF16 (2, the high half of each FP32 entry).
fn posted_visibility_table(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
    tag: u64,
    pe: usize,
    entry: u64,
) -> Result<(), String> {
    let bytes = entry * elements;
    if !elements.is_multiple_of(32 / entry)
        || bytes > ZERO_BYTES
        || open.iter().any(|&(first, count)| first + count > elements)
        || open
            .windows(2)
            .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Err(String::from("visibility table ranges"));
    }
    let seen = |at: u64| {
        open.iter()
            .any(|&(first, count)| at >= first && at < first + count)
    };
    // One entry: +0 where open, else MASKED (or its high half).
    let bits = (0..elements)
        .flat_map(|at| {
            if seen(at) { 0_u32 } else { MASKED }.to_le_bytes()
                [(4 - entry) as usize..]
                .to_vec()
        })
        .collect::<Vec<_>>();
    let source = schedule.place(&bits, 256);
    let width = even_fragment(table.align() | bytes);
    let mut slots = [None; MAX_PES];
    let fill = Transfer::new(Address::block(source), table)
        .axis(0, 1, width, width)
        .axis(1, bytes / width, width, width);
    slots[pe] = Some(schedule.descriptor(&fill, pe, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// The table of [`mask_table`] in entries of `entry` bytes: FP32 (4) or
/// BF16 (2, the high half of each FP32 entry).
fn visibility_table(
    schedule: &mut Schedule,
    table: Address,
    elements: u64,
    open: &[(u64, u64)],
    entry: u64,
) -> Result<(), String> {
    let lanes = 32 / entry;
    if !elements.is_multiple_of(lanes)
        || open.iter().any(|&(first, count)| first + count > elements)
        || open
            .windows(2)
            .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Err(String::from("visibility table ranges"));
    }
    let seen = |at: u64| {
        open.iter()
            .any(|&(first, count)| at >= first && at < first + count)
    };
    // One entry: +0 where open, else MASKED (or its high half).
    let word = |open: bool| {
        if open { 0_u32 } else { MASKED }.to_le_bytes()[(4 - entry) as usize..]
            .to_vec()
    };
    let masked =
        schedule.place(&word(false).repeat((ZERO_BYTES / entry) as usize), 256);
    let zero = schedule.place(&[0_u8; ZERO_BYTES as usize], 256);
    let width = |bytes: u64| {
        [ZERO_BYTES, 4096, 2048, 1024, 512, 256, 128, 64, 32]
            .into_iter()
            .find(|width| bytes.is_multiple_of(*width))
            .unwrap_or(32)
    };
    // 32-byte groups in table order: runs of whole open or whole masked
    // groups, and the mixed groups alone.
    let mut groups: Vec<(u64, u64, Option<bool>)> = Vec::new();
    for group in 0..elements / lanes {
        let kinds = (0..lanes)
            .map(|lane| seen(lanes * group + lane))
            .collect::<Vec<_>>();
        let kind = if kinds.iter().all(|&k| k) {
            Some(true)
        } else if kinds.iter().all(|&k| !k) {
            Some(false)
        } else {
            None
        };
        match groups.last_mut() {
            Some((_, count, last)) if kind.is_some() && *last == kind => {
                *count += 1
            }
            _ => groups.push((group, 1, kind)),
        }
    }
    for (group, count, kind) in groups {
        let bytes = 32 * count;
        let source = match kind {
            Some(true) => Address::block(zero),
            Some(false) => Address::block(masked),
            None => {
                let bits = (0..lanes)
                    .flat_map(|lane| word(seen(lanes * group + lane)))
                    .collect::<Vec<_>>();
                Address::block(schedule.place(&bits, 256))
            }
        };
        let fill = Transfer::new(source, table.offset(32 * group as i64))
            .axis(0, 1, width(bytes), width(bytes))
            .axis(1, bytes / width(bytes), 0, width(bytes));
        let mut slots = [None; MAX_PES];
        slots[0] = Some(schedule.descriptor(&fill, 0, &mut BTreeMap::new())?);
        schedule.dma(slots, 7)?;
    }
    schedule.wait_dma(7);
    Ok(())
}

/// `bytes` (a multiple of 4) from `from`, any 4-byte boundary in linear
/// memory, to `to`: 4-byte fragments, which keep their bytes from every
/// offset (HBM into slice SRAM shifts a run off 8 bytes), a part on each
/// fused PE's engine under tag 7; [`Schedule::settle`] waits for them.
pub(crate) fn stage_run(
    schedule: &mut Schedule,
    from: Address,
    to: Address,
    bytes: u64,
    pes: usize,
) -> Result<(), String> {
    let words = bytes / 4;
    let per = words.div_ceil(pes as u64);
    let mut slots = [None; MAX_PES];
    for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
        let first = pe as u64 * per;
        if first >= words {
            continue;
        }
        let count = per.min(words - first);
        let copy = Transfer::new(
            from.offset(4 * first as i64),
            to.offset(4 * first as i64),
        )
        .axis(0, 1, 4, 4)
        .axis(1, count, 4, 4);
        *slot = Some(schedule.descriptor(&copy, pe, &mut BTreeMap::new())?);
    }
    schedule.dma(slots, 7)
}

impl Schedule {
    /// WAIT for every staged run ([`stage_run`]).
    pub(crate) fn settle(&mut self) {
        self.wait_dma(7);
    }

    /// WAIT for the transfer posted on each of `tags` ([`post_runs`],
    /// [`post_planes`], [`post_fill`], [`post_mask_table`]: one in-flight
    /// transfer a tag).
    pub(crate) fn settle_tags(&mut self, tags: &[u64]) {
        for &tag in tags {
            self.wait_dma(tag);
        }
    }

    /// The commands as they reach a sink ([`Self::ordered`]), the WAITs a
    /// later WAIT of the same run settles left out: in a run of DMA WAITs
    /// (SFR writes into the images between them), the WAIT on the tag whose
    /// DMA_W the schedule posted last settles every transfer posted before
    /// it on that DMA_W's engines, as PE tensor DMA completes in posting
    /// order; the covered transfers keep their tags, as the supplied tasks
    /// leave a transfer to the WAIT on a later transfer of its engine and
    /// post its tag again (the attention task's tag 2 at DMA_W 76 past the
    /// WAIT on tag 0 at 80, the mid task's tag 1 at DMA_W 50 and 102 with
    /// the WAIT at 106).
    pub(crate) fn cover_waits(&mut self) {
        let commands = self.ordered().into_iter().cloned().collect::<Vec<_>>();
        let waits = |command: &Command| {
            command.word >> 25 == OPCODE_WAIT
                && command.word >> 24 & 1 == 0
                && command.word >> 16 & 0xff == 1
        };
        // The slots of `command` that carry `tag`.
        let slots = |command: &Command, tag: u64| {
            command
                .cells
                .iter()
                .map(|cell| {
                    cell.bits != EMPTY_SLOT && cell.bits >> 40 & 0x1f == tag
                })
                .collect::<Vec<_>>()
        };
        let mut covered = Vec::new();
        let mut at = 0;
        while at < commands.len() {
            let mut end = at;
            while end < commands.len()
                && (waits(&commands[end])
                    || image(commands[end].word, &commands[end].cells))
            {
                end += 1;
            }
            // Each WAIT of the run, the DMA_W that posted its tag and the
            // slots that carry it there.
            let run = (at..end)
                .filter(|&wait| waits(&commands[wait]))
                .filter_map(|wait| {
                    let tag = u64::from(commands[wait].word & 0xffff);
                    let post =
                        commands[..wait].iter().rposition(|command| {
                            command.word >> 25 == OPCODE_DMA
                                && slots(command, tag).contains(&true)
                        })?;
                    Some((wait, post, slots(&commands[post], tag)))
                })
                .collect::<Vec<_>>();
            at = end.max(at + 1);
            let Some((_, last, engines)) =
                run.iter().max_by_key(|(_, post, _)| *post)
            else {
                continue;
            };
            for (wait, post, taken) in &run {
                if post < last
                    && taken
                        .iter()
                        .zip(engines)
                        .all(|(&own, &held)| !own || held)
                {
                    covered.push(*wait);
                }
            }
        }
        self.commands = commands
            .into_iter()
            .enumerate()
            .filter(|(at, _)| !covered.contains(at))
            .map(|(_, command)| command)
            .collect();
    }
}

/// The diagonal blocks of a product over stacked batch points: for point
/// `p` and row `r`, the `run` bytes at `from + (p·rows + r)·pitch + p·run`
/// into `to + p·to_point + r·to_row`.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(crate) fn diagonal(
    schedule: &mut Schedule,
    from: Address,
    pitch: u64,
    to: Address,
    to_row: u64,
    to_point: u64,
    points: u64,
    rows: u64,
    run: u64,
) -> Result<(), String> {
    let width = run_fragment(
        from.align() | to.align() | pitch | to_row | to_point | run,
        run,
    )?;
    let mut slots = [None; MAX_PES];
    let copy = Transfer::new(from, to)
        .fragments(width, run)
        .axis(2, rows, pitch, to_row)
        .axis(3, points, rows * pitch + run, to_point);
    slots[0] = Some(schedule.descriptor(&copy, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, 7)?;
    schedule.wait_dma(7);
    Ok(())
}

/// `copies` copies of the `bytes` (a multiple of 32) at `at` in linear
/// memory, back to back after it.
pub(crate) fn replicate(
    schedule: &mut Schedule,
    at: Address,
    bytes: u64,
    copies: u64,
) -> Result<(), String> {
    let width = run_fragment(at.align(), bytes)?;
    let mut slots = [None; MAX_PES];
    let copy = Transfer::new(at, at.offset(bytes as i64))
        .fragments(width, bytes)
        .axis(2, copies, 0, bytes);
    slots[0] = Some(schedule.descriptor(&copy, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, 7)?;
    schedule.wait_dma(7);
    Ok(())
}

/// The widest fragment, a power of two up to [`WIDEST_FRAGMENT`] bytes, that
/// divides every address bit and length of `bits`.
fn even_fragment(bits: u64) -> u64 {
    let mut width = WIDEST_FRAGMENT;
    while width > 1 && !bits.is_multiple_of(width) {
        width /= 2;
    }
    width
}

/// `rows` runs of `bytes` bytes from `from` (runs `from_stride` bytes apart)
/// to `to` (runs `to_stride` bytes apart) in linear memory, in the widest
/// even fragments both ends, both strides and the run share (fragments
/// below 32 bytes write exactly their bytes), on the lead PE's engine under
/// tag 7, then WAIT. Runs that continue one another on both sides move as
/// one run where its fragments come out wider.
pub(crate) fn copy_runs(
    schedule: &mut Schedule,
    from: Address,
    from_stride: u64,
    to: Address,
    to_stride: u64,
    rows: u64,
    bytes: u64,
) -> Result<(), String> {
    if rows == 0 || bytes == 0 {
        return Ok(());
    }
    post_runs(schedule, from, from_stride, to, to_stride, rows, bytes, 7)?;
    schedule.wait_dma(7);
    Ok(())
}

/// [`copy_runs`] without its WAIT: the runs post under tag `tag` beside the
/// transfers posted with them on tags of their own, and
/// [`Schedule::settle_tags`] waits for them.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one extent or stride of the runs or their \
              tag, and the callers name every one in place"
)]
pub(crate) fn post_runs(
    schedule: &mut Schedule,
    from: Address,
    from_stride: u64,
    to: Address,
    to_stride: u64,
    rows: u64,
    bytes: u64,
    tag: u64,
) -> Result<(), String> {
    if rows == 0 || bytes == 0 {
        return Ok(());
    }
    let steps = if rows > 1 { from_stride | to_stride } else { 0 };
    let width = even_fragment(from.align() | to.align() | steps | bytes);
    let whole = even_fragment(from.align() | to.align() | (rows * bytes));
    let (rows, bytes, width) = if rows > 1
        && from_stride == bytes
        && to_stride == bytes
        && whole > width
        && rows * bytes / whole <= u64::from(u16::MAX)
    {
        (1, rows * bytes, whole)
    } else {
        (rows, bytes, width)
    };
    let mut slots = [None; MAX_PES];
    let copy = Transfer::new(from, to).fragments(width, bytes).axis(
        2,
        rows,
        from_stride,
        to_stride,
    );
    slots[0] = Some(schedule.descriptor(&copy, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// `planes` planes of `rows` runs of `bytes` bytes from `from` (runs
/// `from_stride` bytes apart, planes `from_plane` bytes apart) to `to` (runs
/// `to_stride` bytes apart, planes `to_plane` bytes apart) in linear memory,
/// in the widest even fragments both ends, every stride and the run share
/// (fragments below 32 bytes write exactly their bytes), on the lead PE's
/// engine under tag 7, then WAIT.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one extent or stride of the two axes, and the \
              callers name every one in place"
)]
pub(crate) fn copy_planes(
    schedule: &mut Schedule,
    from: Address,
    from_stride: u64,
    from_plane: u64,
    to: Address,
    to_stride: u64,
    to_plane: u64,
    rows: u64,
    planes: u64,
    bytes: u64,
) -> Result<(), String> {
    if rows == 0 || planes == 0 || bytes == 0 {
        return Ok(());
    }
    post_planes(
        schedule,
        from,
        from_stride,
        from_plane,
        to,
        to_stride,
        to_plane,
        rows,
        planes,
        bytes,
        7,
        &[0],
    )?;
    schedule.wait_dma(7);
    Ok(())
}

/// [`copy_planes`] without its WAIT: the planes post under tag `tag` beside
/// the transfers posted with them on tags of their own, in parts of whole
/// planes over the fused PEs' engines `engines` (one transfer an engine, the
/// parts as even as the planes allow; one WAIT on the tag retires every
/// engine's part), and [`Schedule::settle_tags`] waits for them.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one extent or stride of the two axes, and the \
              callers name every one in place"
)]
pub(crate) fn post_planes(
    schedule: &mut Schedule,
    from: Address,
    from_stride: u64,
    from_plane: u64,
    to: Address,
    to_stride: u64,
    to_plane: u64,
    rows: u64,
    planes: u64,
    bytes: u64,
    tag: u64,
    engines: &[usize],
) -> Result<(), String> {
    if rows == 0 || planes == 0 || bytes == 0 {
        return Ok(());
    }
    let steps = if rows > 1 { from_stride | to_stride } else { 0 }
        | if planes > 1 { from_plane | to_plane } else { 0 };
    let width = even_fragment(from.align() | to.align() | steps | bytes);
    let mut slots = [None; MAX_PES];
    let parts = engines.len().clamp(1, planes as usize) as u64;
    let (each, more) = (planes / parts, planes % parts);
    for (part, &pe) in engines.iter().take(parts as usize).enumerate() {
        let part = part as u64;
        let first = part * each + part.min(more);
        let count = each + u64::from(part < more);
        let copy = Transfer::new(
            from.offset((first * from_plane) as i64),
            to.offset((first * to_plane) as i64),
        )
        .fragments(width, bytes)
        .axis(2, rows, from_stride, to_stride)
        .axis(3, count, from_plane, to_plane);
        slots[pe] =
            Some(schedule.descriptor(&copy, pe, &mut BTreeMap::new())?);
    }
    schedule.dma(slots, tag)
}

/// `bytes` at `to` in linear memory, each 32-byte unit `pattern`, read from
/// one PE-local block of the pattern repeated, in the widest fragments the
/// run and its start share, then WAIT.
pub(crate) fn fill_run(
    schedule: &mut Schedule,
    pattern: [u8; 32],
    to: Address,
    bytes: u64,
) -> Result<(), String> {
    if bytes == 0 {
        return Ok(());
    }
    post_fill(schedule, pattern, to, bytes, 7)?;
    schedule.wait_dma(7);
    Ok(())
}

/// [`fill_run`] without its WAIT: the fill posts under tag `tag` beside the
/// transfers posted with it on tags of their own, and
/// [`Schedule::settle_tags`] waits for them.
pub(crate) fn post_fill(
    schedule: &mut Schedule,
    pattern: [u8; 32],
    to: Address,
    bytes: u64,
    tag: u64,
) -> Result<(), String> {
    if bytes == 0 {
        return Ok(());
    }
    if !(to.align() | bytes).is_multiple_of(32) {
        return Err(String::from("a filled run off 32-byte boundaries"));
    }
    let width = even_fragment(to.align() | bytes).min(FILL_FRAGMENT);
    let source = schedule.place(&pattern.repeat((width / 32) as usize), 256);
    let mut slots = [None; MAX_PES];
    let fill = Transfer::new(Address::block(source), to)
        .axis(0, 1, width, width)
        .axis(1, bytes / width, 0, width);
    slots[0] = Some(schedule.descriptor(&fill, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// [`post_fill`] over `planes` runs of `bytes` from `to`, `plane` bytes
/// apart, in one transfer on fused PE `pe`'s engine.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one extent or stride of the planes, their \
              tag or their engine, and the callers name every one in place"
)]
pub(crate) fn post_fill_planes(
    schedule: &mut Schedule,
    pattern: [u8; 32],
    to: Address,
    bytes: u64,
    planes: u64,
    plane: u64,
    tag: u64,
    pe: usize,
) -> Result<(), String> {
    if bytes == 0 || planes == 0 {
        return Ok(());
    }
    if !(to.align() | bytes | plane).is_multiple_of(32) {
        return Err(String::from("a filled run off 32-byte boundaries"));
    }
    let width = even_fragment(to.align() | bytes | plane).min(FILL_FRAGMENT);
    let source = schedule.place(&pattern.repeat((width / 32) as usize), 256);
    let mut slots = [None; MAX_PES];
    let fill = Transfer::new(Address::block(source), to)
        .axis(0, 1, width, width)
        .axis(1, bytes / width, 0, width)
        .axis(2, planes, 0, plane);
    slots[pe] = Some(schedule.descriptor(&fill, pe, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// [`post_fill_planes`] of zeros over `planes` runs of `bytes` from `to`,
/// `plane` bytes apart, in one transfer on the lead's engine from the
/// stage's zeros ([`Schedule::zero`], else a zero block of the schedule's
/// own), each run one fragment up to [`ZERO_BYTES`] ([`Transfer::zeros`]):
/// the zero fills read linear memory where the stage gives its zeros.
pub(crate) fn post_zero_planes(
    schedule: &mut Schedule,
    to: Address,
    bytes: u64,
    planes: u64,
    plane: u64,
    tag: u64,
) -> Result<(), String> {
    if bytes == 0 || planes == 0 {
        return Ok(());
    }
    if !(to.align() | bytes | plane).is_multiple_of(32) {
        return Err(String::from("a filled run off 32-byte boundaries"));
    }
    let zero = match schedule.zero {
        Some(at) => at,
        None => {
            Address::block(schedule.place(&[0_u8; ZERO_BYTES as usize], 256))
        }
    };
    let mut slots = [None; MAX_PES];
    let fill = Transfer::new(zero, to)
        .zeros(bytes)
        .axis(2, planes, 0, plane);
    slots[0] = Some(schedule.descriptor(&fill, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// The FP32 value at `at` copied 64 times into the 256 bytes at `pattern` in
/// linear memory (4-byte fragments into HBM write exactly their bytes).
pub(crate) fn scalar_pattern(
    schedule: &mut Schedule,
    at: Address,
    pattern: Address,
) -> Result<(), String> {
    scalar_pattern_with(schedule, &mut BTreeMap::new(), at, pattern)
}

fn scalar_pattern_with(
    schedule: &mut Schedule,
    shared: &mut BTreeMap<Vec<u8>, BlockId>,
    at: Address,
    pattern: Address,
) -> Result<(), String> {
    let mut copies = [None; MAX_PES];
    let into = Transfer::new(at, pattern)
        .axis(0, 1, 4, 4)
        .axis(1, 64, 0, 4);
    copies[0] = Some(schedule.descriptor(&into, 0, shared)?);
    schedule.dma(copies, 7)?;
    schedule.wait_dma(7);
    Ok(())
}

pub(crate) fn stationary_admits(product: &Product) -> bool {
    stationary::admits(product.columns)
        && Shape::of(product.columns, product.element).is_some()
        && (product.channels.is_multiple_of(16) || !product.staged())
}

/// The input and weight rows of K = `columns` a one-PE [`stationary`] pass
/// reads in place where they stand in its layout in slice SRAM of the lead
/// PE: the input rows from `INPUT` ([`post_stationary_input`]), the weight
/// rows from `WEIGHTS`, [`stationary_slice_channels`] channels a slice,
/// slices `SLICE_STRIDE` apart.
pub(crate) fn placed_operands(columns: u64) -> (Matrix, Matrix) {
    let at = |area: u32| Address::zero(SLICE_WINDOW + u64::from(area));
    (
        Matrix::of(at(stationary::INPUT), 2 * columns),
        Matrix::of(at(stationary::WEIGHTS), 2 * columns),
    )
}

/// The values a kept [`softmax`] pass's transposition reads in place in
/// slice SRAM of the lead PE: rows of `row_bytes` bytes from `TRANSPOSE_IN`
/// of slice 0.
pub(crate) fn placed_values(row_bytes: u64) -> Matrix {
    use crate::compiler::native_softmax as soft;
    Matrix::of(
        Address::zero(SLICE_WINDOW + u64::from(soft::TRANSPOSE_IN)),
        row_bytes,
    )
}

/// The slice arrangement and input group of a one-PE [`stationary`] pass:
/// the walk's own choice for `product`.
fn one_pe_shape(product: &Product) -> Result<(Shape, u64, u64), String> {
    let k = product.columns;
    let steps = product.post.iter().flatten().copied().collect::<Vec<_>>();
    let rest = match steps.as_slice() {
        [Post::Mul(Run::Constant(_)), rest @ ..] => rest,
        _ => steps.as_slice(),
    };
    let staged = !rest.is_empty();
    let wide_entries =
        (!staged && product.rows >= WIDE_ENTRY_ROWS && k <= WIDE_ENTRY_COLUMNS)
            .then(|| Shape::with_entries(k, WIDE_ENTRIES))
            .flatten();
    let shape = wide_entries
        .or_else(|| Shape::of(k, product.element))
        .ok_or("stationary shape")?;
    let (group, _, _) = stationary::input_group(shape);
    Ok((shape, group, 2 * k / group))
}

/// Channels a slice of a one-PE [`stationary`] pass over `product`.
pub(crate) fn stationary_slice_channels(
    product: &Product,
) -> Result<u64, String> {
    Ok(one_pe_shape(product)?.0.channels())
}

/// The input rows of a one-PE [`stationary`] pass over `product` into slice
/// SRAM of the lead PE in the walk's layout, on the lead's engine under tag
/// `tag` beside the transfers posted with them; [`Schedule::settle_tags`]
/// waits for them, and the pass then reads them in place
/// ([`placed_operands`]).
pub(crate) fn post_stationary_input(
    schedule: &mut Schedule,
    product: &Product,
    tag: u64,
) -> Result<(), String> {
    check(product)?;
    let (shape, group, chunk) = one_pe_shape(product)?;
    let x_bits = product.input.align | product.input.stride;
    let frag_x = if group == 1 {
        fragment(x_bits, chunk)?
    } else {
        run_fragment(x_bits, chunk)?
    };
    // Rows back to back at the source and in the walk's layout move as one
    // run an input group.
    let (frag_x, run, rows) = if group == 1 && product.input.stride == chunk {
        let run = product.rows * chunk;
        (run_fragment(x_bits, run)?, run, 1)
    } else {
        (frag_x, chunk, product.rows)
    };
    let input_groups =
        balanced(product.channels.div_ceil(shape.channels())).div_ceil(group);
    let transfer = Transfer::new(
        product.input.at,
        Address::zero(SLICE_WINDOW + u64::from(stationary::INPUT)),
    )
    .fragments(frag_x, run)
    .axis(2, rows, product.input.stride, chunk)
    .axis(3, group, chunk, SLICE_STRIDE)
    .axis(4, input_groups, 0, SLICE_STRIDE * group);
    let mut slots = [None; MAX_PES];
    slots[0] = Some(schedule.descriptor(&transfer, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// The weight rows of a one-PE [`stationary`] pass over `product` into
/// slice SRAM of the lead PE in the walk's layout (whole slices of
/// [`stationary_slice_channels`] channels from `WEIGHTS`), on the lead's
/// engine under tag `tag` beside the transfers posted with them;
/// [`Schedule::settle_tags`] waits for them, and the pass then reads them in
/// place ([`placed_operands`]).
pub(crate) fn post_stationary_weights(
    schedule: &mut Schedule,
    product: &Product,
    tag: u64,
) -> Result<(), String> {
    check(product)?;
    let cps = one_pe_shape(product)?.0.channels();
    let row_bytes = 2 * product.columns;
    let ws = product.weights.stride;
    let frag_w = fragment(product.weights.align | ws, row_bytes)?;
    let whole = product.channels / cps;
    if whole == 0 || !product.channels.is_multiple_of(cps) || whole > 64 {
        return Err(String::from(
            "stationary weights in place off whole slices",
        ));
    }
    let transfer = Transfer::new(
        product.weights.at,
        Address::zero(SLICE_WINDOW + u64::from(stationary::WEIGHTS)),
    )
    .fragments(frag_w, row_bytes)
    .axis(2, cps, ws, row_bytes)
    .axis(3, whole, ws * cps, SLICE_STRIDE);
    let mut slots = [None; MAX_PES];
    slots[0] = Some(schedule.descriptor(&transfer, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, tag)
}

/// The weight-stationary walk ([`super::stationary`]) as a static schedule.
///
/// Each panel holds up to 64 slices of 16 channels per fused PE; its weight
/// rows reach the slices of SRAM buffer A or B by one transfer per PE while
/// the previous panel computes. Each row block of up to 128 rows reaches
/// every slice (or one chunk of each row per slice of an input group) by one
/// transfer per PE. Per panel: TRF load, DPE pass, the gather of each row's
/// packets into one slice and the row transfer into Y.
pub(crate) fn stationary(
    schedule: &mut Schedule,
    product: &Product,
    pes: usize,
) -> Result<(), String> {
    check(product)?;
    let (k, n) = (product.columns, product.channels);
    if !stationary::admits(k) {
        return Err(format!(
            "stationary walk takes K ≤ 1024 in whole flits, the call gives {k}"
        ));
    }
    // A leading constant product rides the DPE pass through the reduce
    // unit's multiplier; a channel bias and the steps past it stay epilogue
    // steps, and a SiLU step stays its own row, as the K-group walk carries
    // both past its group accumulator ([`groups`]): on the card, a route-11
    // pass whose group accumulator takes a group of one slice (VRU `0x0143`
    // or `0x3145`, `+0x165 = 0`) holds the TUC at the WAIT behind its EXEC
    // with status 37 (the PE reports of the plain, q/k/v and bias
    // projection admissions).
    let steps = product.post.iter().flatten().copied().collect::<Vec<_>>();
    let (fused, rest) = match steps.as_slice() {
        [step @ Post::Mul(Run::Constant(_)), rest @ ..] => (Some(*step), rest),
        _ => (None, steps.as_slice()),
    };
    let biased = matches!(fused, Some(Post::Add(_)));
    let mut post = [None; 3];
    for (slot, step) in post.iter_mut().zip(rest) {
        *slot = Some(*step);
    }
    let product = &Product { post, ..*product };
    // Epilogue steps take the FP32 sums through the vector units.
    let staged = product.staged();
    // Short rows over many row blocks take eight accumulator entries: 64
    // channels per slice, so each row's packets leave a slice as one
    // 256-byte piece (FP32) and the gather moves a quarter of the pieces.
    let wide_entries = (!staged
        && !biased
        && product.rows >= WIDE_ENTRY_ROWS
        && k <= WIDE_ENTRY_COLUMNS)
        .then(|| Shape::with_entries(k, WIDE_ENTRIES))
        .flatten();
    let shape = wide_entries
        .or_else(|| Shape::of(k, product.element))
        .ok_or("stationary shape")?;
    let cps = shape.channels();
    let pes64 = pes as u64;
    let commit = if staged {
        MatrixOutput::F32
    } else {
        product.element
    };
    let element = element_bytes(commit);
    let out_element = element_bytes(product.element);
    let row_bytes = 2 * k;
    // The bias stages at the epilogue run area, past the input rows.
    let input_end = if staged || biased {
        EPILOGUE_INPUT_END
    } else {
        stationary::SRAM_END
    };
    let max_rows = ((input_end - u64::from(stationary::INPUT)) / row_bytes)
        .min(MAX_BLOCK_ROWS);
    let (group, network, words) = stationary::input_group(shape);
    let chunk = row_bytes / group;
    let x_bits = product.input.align | product.input.stride;
    let frag_x = if group == 1 {
        fragment(x_bits, chunk)?
    } else {
        run_fragment(x_bits, chunk)?
    };
    let frag_w =
        fragment(product.weights.align | product.weights.stride, row_bytes)?;
    let (xs, ws, ys) = (
        product.input.stride,
        product.weights.stride,
        product.output.stride,
    );
    // Operands a one-PE pass finds in slice SRAM in the walk's layout
    // ([`placed_operands`]): their transfers and WAITs leave the walk.
    let (placed_input, placed_weights) = {
        let (input, weights) = placed_operands(k);
        (
            product.input.at == input.at,
            product.weights.at == weights.at,
        )
    };
    let mut shared = BTreeMap::new();
    let table = schedule.place(&sram_page_table(), 256);
    let trf = [
        stationary::trf_image_at(shape, stationary::WEIGHTS)?,
        stationary::trf_image_at(shape, stationary::WEIGHTS_B)?,
    ]
    .map(|image| schedule.place(&image, 256));
    let (template, dpe) = match fused {
        Some(Post::Mul(Run::Constant(scale))) => {
            (stationary::scaled_template(shape, commit, scale)?, 0x2f)
        }
        Some(Post::Silu) => {
            (stationary::activated_template(shape, commit)?, 0x2f)
        }
        Some(Post::Add(_)) => {
            (stationary::biased_template(shape, commit, 0)?, 0x2f)
        }
        _ => (stationary::main_template(shape, commit)?, 0x27),
    };
    // The bias fill: a BF16 run by the Sub image that loads it into
    // register-file rows 0.. of the entries (EXEC `0x241`), as the
    // supplied projections load their bias; an FP32 run by the Sub piece
    // naming those rows and the route-2 Main that writes the run into them.
    let bias_fill = match fused {
        Some(Post::Add(Run::Channels { wide: false, .. })) => Some((
            schedule.place(
                &stationary::vrf_image_at(
                    u32::try_from(EPILOGUE_RUN).map_err(|_| "bias run")?,
                    shape.entries,
                )?,
                256,
            ),
            None,
        )),
        Some(Post::Add(Run::Channels { wide, .. })) => {
            let mut piece = [0_u8; 64];
            piece[0x12..0x14].copy_from_slice(
                &u16::try_from(shape.entries)
                    .map_err(|_| "bias entries")?
                    .to_le_bytes(),
            );
            Some((
                schedule.place(&piece, 64),
                Some(schedule.place(
                    bias_main(EPILOGUE_RUN, shape.entries, wide)?.bytes(),
                    256,
                )),
            ))
        }
        _ => None,
    };
    let mut mains = BTreeMap::new();
    let mut main_of =
        |schedule: &mut Schedule, rows: u64| -> Result<BlockId, String> {
            if let Some(&offset) = mains.get(&rows) {
                return Ok(offset);
            }
            let mut main = rows_main(&template, rows, shape.feed_flits())?;
            if biased {
                // Reader 0 takes the bias rows anew for every block row.
                main.set_u16(0x46c, u16::try_from(rows).map_err(|_| "rows")?)?;
            }
            if group > 1 {
                main.set_u16(0x22, (chunk / 32) as u16)?;
                main.set_u32(0x3c, chunk as u32)?;
                main.set_u16(0x54, words as u16)?;
                main.set_u32(0x58, network as u32)?;
                main.set_u32(0x5c, (network >> 32) as u32)?;
            }
            let offset = schedule.place(main.bytes(), 256);
            mains.insert(rows, offset);
            Ok(offset)
        };
    // Fused PEs part the rows where one PE's slices hold every channel and
    // the vector steps read no per-row operand: each PE holds every channel
    // and takes its own share of each row block.
    let row_steps = product.post.iter().flatten().all(|step| match step {
        Post::Add(run) | Post::Mul(run) => !matches!(run, Run::Phased { .. }),
        Post::Silu => true,
    });
    let split_rows = pes > 1
        && row_steps
        && n.div_ceil(cps) <= 64
        && product.rows >= ROW_SPLIT_ROWS * pes64;
    // Panels: (first channel, channels per PE, per-PE counts).
    let mut panels = Vec::new();
    let mut base = 0;
    while base < n {
        if split_rows {
            let counts: [u64; MAX_PES] =
                std::array::from_fn(|pe| if pe < pes { n } else { 0 });
            panels.push((0, n, counts));
            break;
        }
        let rest = n - base;
        let per = balanced(rest.div_ceil(cps * pes64)) * cps;
        let counts: [u64; MAX_PES] = std::array::from_fn(|pe| {
            if pe < pes {
                per.min(rest.saturating_sub(pe as u64 * per))
            } else {
                0
            }
        });
        panels.push((base, per, counts));
        base += per * pes64;
    }
    // The channel offset of PE `pe`'s share.
    let channel_of =
        |pe: usize, per: u64| if split_rows { 0 } else { pe as u64 * per };
    let pe_slices = if split_rows {
        n.div_ceil(cps)
    } else {
        n.div_ceil(cps * pes64)
    };
    let input_groups = balanced(pe_slices).div_ceil(group);
    let weights = |schedule: &mut Schedule,
                   shared: &mut BTreeMap<Vec<u8>, BlockId>,
                   panel: usize,
                   set: usize|
     -> Result<(Slots, Slots), String> {
        let (first, per, counts) = panels[panel];
        let buffer = if set == 0 {
            stationary::WEIGHTS
        } else {
            stationary::WEIGHTS_B
        };
        let (mut slots, mut parts) = ([None; MAX_PES], [None; MAX_PES]);
        for pe in 0..pes {
            if counts[pe] == 0 {
                continue;
            }
            let source = product
                .weights
                .at
                .offset(((first + channel_of(pe, per)) * ws) as i64);
            let whole = counts[pe] / cps;
            if whole > 0 {
                let transfer = Transfer::new(
                    source,
                    Address::zero(SLICE_WINDOW + u64::from(buffer)),
                )
                .fragments(frag_w, row_bytes)
                .axis(2, cps, ws, row_bytes)
                .axis(3, whole, ws * cps, SLICE_STRIDE);
                slots[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
            // Channels past the whole slices: their rows into the next slice.
            if counts[pe] % cps != 0 {
                let transfer = Transfer::new(
                    source.offset((whole * cps * ws) as i64),
                    Address::zero(
                        SLICE_WINDOW + whole * SLICE_STRIDE + u64::from(buffer),
                    ),
                )
                .fragments(frag_w, row_bytes)
                .axis(2, counts[pe] % cps, ws, row_bytes);
                parts[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
        }
        Ok((slots, parts))
    };
    // Weight transfers: whole slices on tag 1, a partial slice on tag 2.
    let post = |schedule: &mut Schedule,
                (slots, parts): (Slots, Slots)|
     -> Result<(), String> {
        if slots.iter().any(Option::is_some) {
            schedule.dma(slots, 1)?;
        }
        if parts.iter().any(Option::is_some) {
            schedule.dma(parts, 2)?;
        }
        Ok(())
    };
    let partial = panels
        .iter()
        .any(|(_, _, counts)| counts.iter().any(|count| count % cps != 0));
    schedule.preamble(table)?;
    let mut set = 0;
    let mut pending = !placed_weights;
    if pending {
        let first = weights(schedule, &mut shared, 0, set)?;
        post(schedule, first)?;
    }
    // One panel without vector steps loads its channel rows into the TRF
    // once for every row block.
    let resident = panels.len() == 1 && !staged;
    // Two panels without vector steps keep their weights in the two SRAM
    // buffers for every row block: buffer `b` holds panel `b` from its first
    // transfer on, and each pass loads its TRF from the buffer it holds.
    let kept = panels.len() == 2 && !staged;
    let mut holds = [kept.then_some(0), None];
    let (mut final_pending, mut high_pending) = (false, false);
    // A block of `max_rows` rows per PE: every PE's rows, or PE p's
    // `[p·max_rows, (p + 1)·max_rows)` of the block where the PEs part the
    // rows.
    let span = if split_rows {
        max_rows * pes64
    } else {
        max_rows
    };
    let blocks = (0..product.rows)
        .step_by(span as usize)
        .map(|row0| (row0, (product.rows - row0).min(max_rows)))
        .collect::<Vec<_>>();
    // Output rows that stay in slice SRAM ([`kept_rows`]): the gather
    // leaves row r whole in slice r's gather area of the one PE, past one
    // pass; rows read from slice SRAM take the one PE alike.
    let stays = product.output.at.base == Base::Zero;
    if (stays
        && (panels.len() != 1
            || blocks.len() != 1
            || product.rows > 64
            || staged
            || !n.is_multiple_of(cps)
            || product.output.at
                != Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER))))
        || ((stays
            || product.input.at.base == Base::Zero
            || product.weights.at.base == Base::Zero)
            && pes != 1)
    {
        return Err(String::from(
            "stationary rows in slice SRAM off one pass of the one PE",
        ));
    }
    if (placed_input || placed_weights) && (!resident || blocks.len() != 1) {
        return Err(String::from(
            "stationary operands in place off one resident pass",
        ));
    }
    // Rows of PE `pe` in the block at `row0`, and their first row.
    let share = |pe: usize, row0: u64, rows: u64| -> (u64, u64) {
        if !split_rows {
            return (row0, rows);
        }
        let first = row0 + pe as u64 * max_rows;
        (first, product.rows.saturating_sub(first).min(max_rows))
    };
    // The input rows of one block into every slice of the widest panel.
    let input = |schedule: &mut Schedule,
                 shared: &mut BTreeMap<Vec<u8>, BlockId>,
                 (row0, rows): (u64, u64)|
     -> Result<(), String> {
        let mut slots = [None; MAX_PES];
        for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
            let (row0, rows) = share(pe, row0, rows);
            if rows == 0 {
                continue;
            }
            let transfer = Transfer::new(
                product.input.at.offset((row0 * xs) as i64),
                Address::zero(SLICE_WINDOW + u64::from(stationary::INPUT)),
            )
            .fragments(frag_x, chunk)
            .axis(2, rows, xs, chunk)
            .axis(3, group, chunk, SLICE_STRIDE)
            .axis(4, input_groups, 0, SLICE_STRIDE * group);
            *slot = Some(schedule.descriptor(&transfer, pe, shared)?);
        }
        schedule.dma(slots, 0)
    };
    // A resident panel takes block b + 1's rows once block b's DPE pass
    // leaves the input buffer, and block b's stores run beside that pass.
    // The first block's rows enter beside the panel's weight transfers, on
    // a tag of their own, ahead of the TRF load.
    if resident {
        if let Some(&first_block) = blocks.first().filter(|_| !placed_input) {
            input(schedule, &mut shared, first_block)?;
        }
        if pending {
            schedule.wait_dma(1);
            if partial {
                schedule.wait_dma(2);
            }
        }
        pending = false;
        schedule.load_trf(trf[0])?;
        schedule.exec(true, 0x141);
    }
    // Block b + 1's rows enter once the last panel of block b leaves the
    // input buffer, beside that panel's gather and stores.
    let mut entered = false;
    for (block, &(row0, rows)) in blocks.iter().enumerate() {
        let main = main_of(schedule, rows)?;
        if !resident && !entered {
            input(schedule, &mut shared, (row0, rows))?;
        }
        entered = false;
        for (index, &(first, per, counts)) in panels.iter().enumerate() {
            schedule.preamble(table)?;
            if !resident {
                schedule.load_trf(trf[set])?;
            }
            schedule.load_main(main)?;
            if pending {
                schedule.wait_dma(1);
                if partial {
                    schedule.wait_dma(2);
                }
                pending = false;
            }
            let next = if index + 1 < panels.len() {
                Some(index + 1)
            } else if block + 1 < blocks.len() && panels.len() > 1 {
                Some(0)
            } else {
                None
            };
            if let Some(next) = next
                && holds[set ^ 1] != Some(next)
            {
                let transfers = weights(schedule, &mut shared, next, set ^ 1)?;
                post(schedule, transfers)?;
                pending = true;
                holds[set ^ 1] = kept.then_some(next);
            }
            if !resident {
                schedule.exec(true, 0x141);
            }
            // The panel's bias: each slice's channels into the epilogue run
            // area, then into the register file through Main1.
            if let (
                Some(Post::Add(Run::Channels { at, wide })),
                Some((piece, fill)),
            ) = (fused, bias_fill)
                && (!resident || block == 0)
            {
                let bytes = if wide { 4 } else { 2 };
                let run = cps * bytes;
                let mut slots = [None; MAX_PES];
                for pe in 0..pes {
                    if counts[pe] == 0 {
                        continue;
                    }
                    let channel = first + channel_of(pe, per);
                    let transfer = Transfer::new(
                        at.offset((channel * bytes) as i64),
                        Address::zero(SLICE_WINDOW + EPILOGUE_RUN),
                    )
                    .fragments(
                        run_fragment(
                            at.align() | (channel * bytes) | run,
                            run,
                        )?,
                        run,
                    )
                    .axis(
                        2,
                        counts[pe].div_ceil(cps),
                        run,
                        SLICE_STRIDE,
                    );
                    slots[pe] = Some(schedule.descriptor(
                        &transfer,
                        pe,
                        &mut shared,
                    )?);
                }
                schedule.dma(slots, 7)?;
                schedule.wait_dma(7);
                match fill {
                    Some(fill) => {
                        schedule.load_sfr(0xff_0180, piece, 0, 64)?;
                        schedule.load_main_into(1, fill)?;
                        schedule.exec_main(1, 0x20b);
                    }
                    None => {
                        schedule.load_trf(piece)?;
                        schedule.exec(true, 0x241);
                    }
                }
            }
            if !placed_input {
                schedule.wait_dma(0);
            }
            schedule.exec(false, dpe);
            // The pass has left the input buffer: the next block's rows
            // enter (every pass of a resident panel, the last pass of a
            // block otherwise), and the previous pass's stores, which read
            // the gather area this pass's gather rewrites, run beside it.
            if (resident || index + 1 == panels.len())
                && let Some(&next_block) = blocks.get(block + 1)
            {
                input(schedule, &mut shared, next_block)?;
                entered = !resident;
            }
            if final_pending {
                schedule.wait_dma(5);
                if high_pending {
                    schedule.wait_dma(6);
                }
            }
            let piece = element * cps;
            let (mut gathers, mut finals, mut highs) =
                ([None; MAX_PES], [None; MAX_PES], [None; MAX_PES]);
            for pe in 0..pes {
                if counts[pe] == 0 {
                    continue;
                }
                // Whole pieces of every slice holding the PE's channels; the
                // rows carry them back to back.
                let held = counts[pe].div_ceil(cps);
                let gather = Transfer::new(
                    Address::zero(SLICE_WINDOW + u64::from(stationary::COMMIT)),
                    Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
                )
                .axis(0, 1, piece, piece)
                .axis(1, rows.min(64), piece, SLICE_STRIDE)
                .axis(2, rows.div_ceil(64), piece * 64, element * held * cps)
                .axis(3, held, SLICE_STRIDE, piece);
                gathers[pe] =
                    Some(schedule.descriptor(&gather, pe, &mut shared)?);
                let channel = first + channel_of(pe, per);
                let run = out_element * counts[pe];
                let (row0, rows) = share(pe, row0, rows);
                let pitch = if staged { run } else { element * held * cps };
                let rows_at = if staged {
                    EPILOGUE_SUMS
                        [(product.post.iter().flatten().count() + 1) % 2]
                } else {
                    u64::from(stationary::GATHER)
                };
                for (part, at) in [(0_u64, &mut finals), (64, &mut highs)] {
                    if stays || part >= rows {
                        continue;
                    }
                    let part_rows = (rows - part).min(64);
                    let destination = product.output.at.offset(
                        ((row0 + part) * ys + out_element * channel) as i64,
                    );
                    let bits = product.output.bits(row0 + part)
                        | (out_element * channel)
                        | ys;
                    let frag = store_fragment(bits, run);
                    let source = SLICE_WINDOW
                        + rows_at
                        + if part > 0 { pitch } else { 0 };
                    let transfer =
                        Transfer::new(Address::zero(source), destination)
                            .fragments(frag, run)
                            .axis(2, part_rows, SLICE_STRIDE, ys);
                    at[pe] = Some(schedule.descriptor(
                        &transfer,
                        pe,
                        &mut shared,
                    )?);
                }
            }
            // Transfers of different tags run side by side on an engine:
            // the row transfers read the gathered rows once the gather's
            // WAIT retires. Rows that stay leave the gather in flight: the
            // kept softmax pass posts its rows beside it and settles it.
            schedule.dma(gathers, 3)?;
            if !stays {
                schedule.wait_dma(3);
            }
            if staged {
                let runs: [(u64, u64); MAX_PES] = std::array::from_fn(|pe| {
                    (first + channel_of(pe, per), counts[pe])
                });
                let shares: [(u64, u64); MAX_PES] =
                    std::array::from_fn(|pe| share(pe, row0, rows));
                epilogue_rows(
                    schedule,
                    &mut shared,
                    product,
                    u64::from(stationary::GATHER),
                    rows.div_ceil(64),
                    &runs,
                    &shares,
                    (64, 64),
                    pes,
                )?;
            }
            let high = highs.iter().any(Option::is_some);
            if high {
                schedule.dma(highs, 6)?;
            }
            if !stays {
                schedule.dma(finals, 5)?;
                final_pending = true;
            }
            high_pending = high;
            if next.is_some() {
                set ^= 1;
            }
        }
    }
    if final_pending {
        schedule.wait_dma(5);
        if high_pending {
            schedule.wait_dma(6);
        }
    }
    Ok(())
}

/// The entry count and K chunks [`groups`] takes for `product`, or `None`
/// outside the form.
fn group_plan(product: &Product, pes: usize) -> Option<(Chunks, u64)> {
    // A square product takes the supplied square projections' leaves (eight
    // slices of K/8 columns); a lone channel bias or SiLU takes the K
    // groups at the narrow widths too (K of whole 128-column units from 256
    // on).
    let chunks = match Chunks::of_tail(product.columns) {
        Some(chunks) if cross_slice::admits(product.columns, 0) => chunks,
        _ if product.lone_step() => {
            Chunks::of(product.columns, true).filter(|chunks| {
                Shape::with_entries(chunks.columns(), 2).is_some()
            })?
        }
        _ => return None,
    };
    let chunks = (product.channels == product.columns)
        .then(|| Chunks::leaf(product.columns))
        .flatten()
        .filter(|leaf| Shape::with_entries(leaf.columns(), 2).is_some())
        .unwrap_or(chunks);
    let entries = chunks.entry_counts().into_iter().find(|&entries| {
        product.channels.is_multiple_of(8 * entries * pes as u64)
    })?;
    Some((chunks, entries))
}

/// Whether [`groups`] takes `product`'s shape on `pes` fused PEs.
pub(crate) fn groups_admits(product: &Product, pes: usize) -> bool {
    group_plan(product, pes).is_some()
}

/// Whether [`quads`] takes `product`'s shape on `pes` fused PEs: one quad
/// of rows, K a whole number of four chunks of whole register blocks (32
/// columns) up to [`cross_slice::QUAD_MAX_COLUMNS`] a chunk, N in whole
/// groups of 64 channels over at most 16 groups a PE, no step or a lone
/// SiLU.
pub(crate) fn quads_admits(product: &Product, pes: usize) -> bool {
    let steps = product.post.iter().flatten().collect::<Vec<_>>();
    let group = cross_slice::QUAD_GROUP;
    matches!(steps.as_slice(), [] | [Post::Silu])
        && product.rows <= cross_slice::QUAD_ROWS
        && product
            .columns
            .is_multiple_of(4 * group * cross_slice::QUAD_FLIT_COLUMNS)
        && product.columns / group <= cross_slice::QUAD_MAX_COLUMNS
        && product.channels.is_multiple_of(cross_slice::QUAD_CHANNELS)
        && product.channels / cross_slice::QUAD_CHANNELS
            <= 64 / group * pes as u64
        && check(product).is_ok()
}

/// The supplied MLP pass with the weights in the TRF as a static schedule
/// ([`cross_slice::quad_template`]): the DPE, vector and Commit fields of
/// the mid MLP Mains `0xef00` (UP) and `0xfb50` (GATE · SiLU), whose sums
/// are roots of eight products in K order.
///
/// Groups of 64 channels part N in order: fused PE p takes groups
/// `[first_p, first_p + count_p)`, and slice `4g + j` of its group g holds
/// the group's 64 channel rows over K chunk j (K/4 columns) in its TRF and
/// chunk j of every input row in its SRAM. The DPE pass streams the rows
/// four a fetch input, the group accumulator adds the four chunks' packets
/// and a lone SiLU rides past it (VRU `0x3145`). Group ordinal o commits
/// the entries o and o + 4 of every row; one gather moves the 16-byte
/// packets into slice 0 in channel order and one transfer per PE writes
/// the rows into Y.
pub(crate) fn quads(
    schedule: &mut Schedule,
    product: &Product,
    pes: usize,
) -> Result<(), String> {
    if !quads_admits(product, pes) {
        return Err(format!(
            "quads walk stops at {}x{}x{}",
            product.rows, product.channels, product.columns
        ));
    }
    let group = cross_slice::QUAD_GROUP;
    let activated = product
        .post
        .iter()
        .flatten()
        .any(|step| *step == Post::Silu);
    let columns = product.columns / group;
    let row = 2 * columns;
    let groups = product.channels / cross_slice::QUAD_CHANNELS;
    let pes64 = pes as u64;
    // Groups of PE `pe`: its first group and count, the first `groups mod
    // pes` PEs one more.
    let share = |pe: usize| -> (u64, u64) {
        let (each, extra, pe) = (groups / pes64, groups % pes64, pe as u64);
        (pe * each + pe.min(extra), each + u64::from(pe < extra))
    };
    let element = element_bytes(product.element);
    let packet = 8 * element;
    let piece = cross_slice::QUAD_CHANNELS * element;
    let group_slices = group * SLICE_STRIDE;
    let (xs, ws, ys) = (
        product.input.stride,
        product.weights.stride,
        product.output.stride,
    );
    let frag_x = run_fragment(product.input.align | xs, row)?;
    let frag_w = run_fragment(product.weights.align | ws, row)?;
    let mut shared = BTreeMap::new();
    let table = schedule.place(&sram_page_table(), 256);
    let trf = schedule.place(
        &cross_slice::quad_trf_image(stationary::WEIGHTS, columns)?,
        256,
    );
    let main = schedule.place(
        cross_slice::quad_template(columns, 1, product.element, activated)?
            .bytes(),
        256,
    );
    let (mut weights, mut inputs, mut gathers, mut finals) = (
        [None; MAX_PES],
        [None; MAX_PES],
        [None; MAX_PES],
        [None; MAX_PES],
    );
    for pe in 0..pes {
        let (first, count) = share(pe);
        if count == 0 {
            continue;
        }
        let channel = first * cross_slice::QUAD_CHANNELS;
        let transfer = Transfer::new(
            product.weights.at.offset((channel * ws) as i64),
            Address::zero(SLICE_WINDOW + u64::from(stationary::WEIGHTS)),
        )
        .fragments(frag_w, row)
        .axis(2, cross_slice::QUAD_CHANNELS, ws, row)
        .axis(3, group, row, SLICE_STRIDE)
        .axis(4, count, cross_slice::QUAD_CHANNELS * ws, group_slices);
        weights[pe] = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
        let transfer = Transfer::new(
            product.input.at,
            Address::zero(SLICE_WINDOW + u64::from(stationary::INPUT)),
        )
        .fragments(frag_x, row)
        .axis(2, product.rows, xs, row)
        .axis(3, group, row, SLICE_STRIDE)
        .axis(4, count, 0, group_slices);
        inputs[pe] = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
        // Row t's packet of entry k sits in ordinal k mod 4 at
        // `4p·t + p·⌊k / 4⌋`; it lands at `p·k` of the group's piece.
        let gather = Transfer::new(
            Address::zero(SLICE_WINDOW + cross_slice_commit()),
            Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
        )
        .axis(0, 1, packet, packet)
        .axis(1, group, SLICE_STRIDE, packet)
        .axis(2, 2, packet, group * packet)
        .axis(3, count, group_slices, piece)
        .axis(4, product.rows, 4 * packet, count * piece);
        gathers[pe] = Some(schedule.descriptor(&gather, pe, &mut shared)?);
        let out_row = count * piece;
        let destination = product.output.at.offset((channel * element) as i64);
        let frag = run_fragment(
            product.output.bits(0) | ys | (channel * element),
            out_row,
        )?;
        let transfer = Transfer::new(
            Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
            destination,
        )
        .fragments(frag, out_row)
        .axis(2, product.rows, out_row, ys);
        finals[pe] = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
    }
    let (gather_tag, final_tag) = (9, 10);
    schedule.preamble(table)?;
    schedule.dma(weights, cross_slice::WEIGHT_TAG)?;
    schedule.dma(inputs, 0)?;
    schedule.wait_dma(cross_slice::WEIGHT_TAG);
    schedule.load_trf(trf)?;
    schedule.exec(true, 0x141);
    schedule.wait_dma(0);
    schedule.load_main(main)?;
    schedule.exec(false, 0x2f);
    schedule.dma(gathers, gather_tag)?;
    schedule.wait_dma(gather_tag);
    schedule.dma(finals, final_tag)?;
    schedule.wait_dma(final_tag);
    Ok(())
}

/// The K-group walk ([`super::cross_slice`]) as a static schedule.
///
/// Slice `G·g + j` holds the `8E` channels of group g over K chunk j; the
/// DPE output of a row block meets in the vector route, whose group
/// accumulator adds the G partial packets of one row and entry (EXEC mask
/// `0x2f`). Short chunks take zero columns up to the chunk width from a
/// zero block on both factors. Per panel: the weights wait, the next panel's
/// weights start into the other SRAM buffer, TRF load, DPE pass, gather and
/// the row transfers into Y.
pub(crate) fn groups(
    schedule: &mut Schedule,
    product: &Product,
    pes: usize,
) -> Result<(), String> {
    groups_of(schedule, std::slice::from_ref(product), pes)
}

/// [`groups`] over `parts`, products of one input, K and element whose
/// panels share one pass: part p's channels follow part p − 1's
/// on the panel list, and each panel takes its weights, bias and Y from its
/// own part. Two parts take the kept path of one panel a part, as the
/// supplied mid task runs its projections of one input as passes of one
/// task.
pub(crate) fn groups_of(
    schedule: &mut Schedule,
    parts: &[Product],
    pes: usize,
) -> Result<(), String> {
    let prefetch = std::mem::take(&mut schedule.prefetch);
    let Some(product) = parts.first() else {
        return Ok(());
    };
    for part in parts {
        check(part)?;
    }
    // Each part's lone channel bias.
    let part_bias = parts
        .iter()
        .map(|part| {
            match part.post.iter().flatten().copied().collect::<Vec<_>>()[..] {
                [step @ Post::Add(Run::Channels { .. })] => Some(step),
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    let wide_of = |bias: &Option<Post>| match bias {
        Some(Post::Add(Run::Channels { wide, .. })) => Some(*wide),
        _ => None,
    };
    if parts.len() > 1
        && parts.iter().zip(&part_bias).any(|(part, bias)| {
            part.rows != product.rows
                || part.columns != product.columns
                || part.input != product.input
                || part.element != product.element
                || part.weights.stride != product.weights.stride
                || part.weights.align != product.weights.align
                || part.post.iter().flatten().count()
                    != usize::from(bias.is_some())
                || wide_of(bias) != wide_of(&part_bias[0])
        })
    {
        return Err(String::from("K-group parts off one pass"));
    }
    let (chunks, entries) = group_plan(product, pes).ok_or_else(|| {
        format!(
            "K-group walk stops at K {} with {} channels",
            product.columns, product.channels
        )
    })?;
    // A lone channel bias or SiLU step rides the DPE pass on the arithmetic
    // unit past the group accumulator (VRU `0x3145`), as the supplied
    // projection Mains `0xabb8`, `0x13790` and MLP Main `0xfb50` carry them.
    let steps = product.post.iter().flatten().copied().collect::<Vec<_>>();
    // A lone SiLU of one quad of rows rides the quads pass ([`quads`]); on
    // this walk it stays its own row: the pass that carries it past the
    // group accumulator over four leaves of K/4 columns sums each leaf in
    // roots of sixteen products where the supplied MLP Main `0xfb50` sums
    // roots of eight, and answers the official ids in 7 of 8 requests where
    // the row answers 8.
    let (biased, activated) = match steps.as_slice() {
        [step @ Post::Add(Run::Channels { .. })] => (Some(*step), false),
        _ => (None, false),
    };
    let product = &if biased.is_some() || activated {
        Product {
            post: [None; 3],
            ..*product
        }
    } else {
        *product
    };
    let pes64 = pes as u64;
    // Fused PEs part the rows where every channel fits one PE's K groups:
    // each PE holds every channel in the most groups the channels fill, and
    // takes its own quarter of each row block.
    let row_entries =
        chunks.entry_counts().into_iter().rev().find(|&entries| {
            product.channels.is_multiple_of(8 * entries)
                && product.channels / (8 * entries) <= chunks.groups()
        });
    let split_rows = match row_entries {
        Some(_)
            if pes > 1
                && !product.staged()
                && product.rows >= ROW_SPLIT_ROWS * pes64 =>
        {
            true
        }
        _ => false,
    };
    let entries = if split_rows {
        row_entries.unwrap_or(entries)
    } else {
        entries
    };
    let shape = Shape::with_entries(chunks.columns(), entries)
        .ok_or("K-group shape")?;
    let staged = product.staged();
    let commit = if staged {
        MatrixOutput::F32
    } else {
        product.element
    };
    let element = element_bytes(commit);
    let out_element = element_bytes(product.element);
    let (group, log) = (chunks.group, chunks.log);
    let row = chunks.row_bytes();
    let groups_per_pe = chunks.groups();
    let (hi, lo, short) = (chunks.hi, chunks.lo(), 2 * chunks.short);
    let gs = chunks.group_stride();
    let flits_per_entry = chunks.columns() / 16;
    let slice_channels = 8 * entries;
    let piece = element * slice_channels;
    let (xs, ws, ys) = (
        product.input.stride,
        product.weights.stride,
        product.output.stride,
    );
    let run = cross_slice::runs(chunks);
    let frag_x = match run {
        Some(bytes) => bytes,
        None => fragment(product.input.align | xs, 256)?,
    };
    let frag_w = match run {
        Some(bytes) => bytes,
        None => fragment(product.weights.align | ws, 256)?,
    };
    // A K off the 128-column units moves its whole chunks and its short
    // chunks in fragments of their own widths.
    let (whole_x, short_x, whole_w, short_w) = match run {
        Some(_) => {
            let short_at = hi * chunks.row_bytes();
            (
                run_fragment(product.input.align | xs, row)?,
                run_fragment(product.input.align | xs | short_at, short)?,
                run_fragment(product.weights.align | ws, row)?,
                run_fragment(product.weights.align | ws | short_at, short)?,
            )
        }
        None => (frag_x, frag_x, frag_w, frag_w),
    };
    let mut shared = BTreeMap::new();
    let table = schedule.place(&sram_page_table(), 256);
    // The zero fills read linear memory where the stage gives its zeros:
    // every fused PE's engine then reads HBM at its own rate, where a block
    // of the text serves the four engines from the lead PE's memory.
    let zeros: [Address; MAX_PES] = match schedule.zero {
        Some(at) => [at; MAX_PES],
        None => {
            let zero = schedule.place(&[0_u8; ZERO_BYTES as usize], 256);
            std::array::from_fn(|pe| Address::descriptor(zero, pe))
        }
    };
    let zero_at = |pe: usize| zeros[pe];
    let trf = [
        stationary::trf_image(shape)?,
        stationary::trf_image_at(shape, stationary::WEIGHTS_B)?,
    ]
    .map(|image| schedule.place(&image, 256));
    let template = if biased.is_some() {
        cross_slice::biased_template(shape, commit, chunks, 0)?
    } else if activated {
        cross_slice::activated_template(shape, commit, chunks)?
    } else {
        cross_slice::main_template(shape, commit, chunks, 0)?
    };
    // The bias fill: a BF16 run by the Sub image that loads it into
    // register-file rows 0.. of the entries (EXEC `0x241`), as the supplied
    // projections load their bias; an FP32 run by the Sub piece naming
    // those rows and the route-2 Main that writes the run into them.
    let bias_fill = match biased {
        Some(Post::Add(Run::Channels { wide: false, .. })) => Some((
            schedule.place(
                &stationary::vrf_image_at(
                    u32::try_from(EPILOGUE_RUN).map_err(|_| "bias run")?,
                    entries,
                )?,
                256,
            ),
            None,
        )),
        Some(Post::Add(Run::Channels { wide, .. })) => {
            let mut piece = [0_u8; 64];
            piece[0x12..0x14].copy_from_slice(
                &u16::try_from(entries)
                    .map_err(|_| "bias entries")?
                    .to_le_bytes(),
            );
            Some((
                schedule.place(&piece, 64),
                Some(schedule.place(
                    bias_main(EPILOGUE_RUN, entries, wide)?.bytes(),
                    256,
                )),
            ))
        }
        _ => None,
    };
    let bias_wide =
        matches!(biased, Some(Post::Add(Run::Channels { wide: true, .. })));
    // The two weight buffers, the upper buffer of a posted first panel and
    // the far buffers of panels a fused MXFP4 product posts.
    let buffers = [
        u64::from(stationary::WEIGHTS),
        u64::from(stationary::WEIGHTS_B),
        RING_HIGH,
        FAR_PANELS[0],
        FAR_PANELS[1],
    ];
    let tag_of = |set: usize| {
        if set == 2 {
            PANEL_TAG
        } else if set > 2 {
            FAR_TAG + 3 * (set - 3) as u64
        } else {
            cross_slice::WEIGHT_TAG + 3 * set as u64
        }
    };
    let (short_chunks, zero_chunks) = (lo > 0 && short > 0, lo > 0);
    // Short slices that carry columns; the zero fill covers every short
    // slice.
    let data = chunks.data;
    // Panels: (first channel, channels per PE, channel groups per PE), the
    // parts' channels in turn.
    let mut panels = Vec::new();
    let mut offsets = Vec::with_capacity(parts.len());
    let mut offset = 0;
    for part in parts {
        offsets.push(offset);
        let mut base = 0;
        while base < part.channels {
            if split_rows {
                panels.push((
                    offset,
                    part.channels,
                    part.channels / slice_channels,
                ));
                break;
            }
            let per = ((part.channels - base) / pes64)
                .min(slice_channels * groups_per_pe);
            panels.push((offset + base, per, per / slice_channels));
            base += per * pes64;
        }
        offset += part.channels;
    }
    // The part that holds panel channel `first`, and the channel in it.
    let part_of = |first: u64| {
        let part = offsets.partition_point(|&at| at <= first) - 1;
        (part, first - offsets[part])
    };
    // The channel and row offsets of PE `pe`'s share.
    let channel_of =
        |pe: usize, per: u64| if split_rows { 0 } else { pe as u64 * per };
    // Weight descriptors of one panel into buffer `set`: whole chunks,
    // short chunks, their zero columns (tags 3.., 6.. by buffer).
    let weights = |schedule: &mut Schedule,
                   shared: &mut BTreeMap<Vec<u8>, BlockId>,
                   panel: usize,
                   set: usize|
     -> Result<Vec<(Slots, u64)>, String> {
        let (first, per, pgroups) = panels[panel];
        let buffer = buffers[set];
        let tag = tag_of(set);
        let mut whole = [None; MAX_PES];
        let mut part = [None; MAX_PES];
        let mut fill = [None; MAX_PES];
        let (owner, local) = part_of(first);
        for pe in 0..pes {
            let source = parts[owner]
                .weights
                .at
                .offset(((local + channel_of(pe, per)) * ws) as i64);
            let transfer =
                Transfer::new(source, Address::zero(SLICE_WINDOW + buffer))
                    .fragments(whole_w, row)
                    .axis(2, hi, row, SLICE_STRIDE)
                    .axis(3, slice_channels, ws, row)
                    .axis(4, pgroups, slice_channels * ws, gs);
            whole[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            if short_chunks {
                let transfer = Transfer::new(
                    source.offset((hi * row) as i64),
                    Address::zero(SLICE_WINDOW + hi * SLICE_STRIDE + buffer),
                )
                .fragments(short_w, short)
                .axis(2, data, short, SLICE_STRIDE)
                .axis(3, slice_channels, ws, row)
                .axis(4, pgroups, slice_channels * ws, gs);
                part[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
            if zero_chunks {
                // Zero columns of whole 256-byte units take their own run per
                // channel row; any other span zeroes the short slices'
                // channel rows whole, and the short chunks land over their
                // first columns after it on the PE's queue.
                let transfer = if (row - short) % 256 == 0 {
                    Transfer::new(
                        zero_at(pe),
                        Address::zero(
                            SLICE_WINDOW + hi * SLICE_STRIDE + buffer + short,
                        ),
                    )
                    .zeros(row - short)
                    .axis(2, slice_channels, 0, row)
                } else {
                    Transfer::new(
                        zero_at(pe),
                        Address::zero(
                            SLICE_WINDOW + hi * SLICE_STRIDE + buffer,
                        ),
                    )
                    .zeros(slice_channels * row)
                }
                .axis(3, lo, 0, SLICE_STRIDE)
                .axis(4, pgroups, 0, gs);
                fill[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
        }
        let mut transfers = Vec::new();
        if zero_chunks {
            transfers.push((fill, tag + 2));
        }
        transfers.push((whole, tag));
        if short_chunks {
            transfers.push((part, tag + 1));
        }
        Ok(transfers)
    };
    // The zero fill of the short slices retires before their chunks land
    // over its first columns: transfers of different tags run side by side.
    let post = |schedule: &mut Schedule,
                transfers: Vec<(Slots, u64)>|
     -> Result<(), String> {
        let fill_tag = transfers
            .iter()
            .find(|(_, tag)| (*tag - cross_slice::WEIGHT_TAG) % 3 == 2)
            .map(|(_, tag)| *tag);
        for (slots, tag) in transfers {
            if Some(tag) != fill_tag
                && (tag - cross_slice::WEIGHT_TAG) % 3 == 1
                && let Some(fill) = fill_tag
            {
                schedule.wait_dma(fill);
            }
            schedule.dma(slots, tag)?;
        }
        Ok(())
    };
    let input_end = if staged || biased.is_some() {
        EPILOGUE_INPUT_END
    } else {
        stationary::SRAM_END
    };
    let block_rows = (((input_end - u64::from(stationary::INPUT)) / row)
        & !(group - 1))
        .min(MAX_BLOCK_ROWS);
    // A block of `block_rows` rows per PE: every PE's rows, or PE p's
    // `[p·block_rows, (p + 1)·block_rows)` of the block where the PEs part
    // the rows.
    let span = if split_rows {
        block_rows * pes64
    } else {
        block_rows
    };
    let blocks = (0..product.rows)
        .step_by(span as usize)
        .map(|row0| (row0, (product.rows - row0).min(block_rows)))
        .collect::<Vec<_>>();
    // Two parts take the kept path of one panel a part over one output
    // stride, each panel's channels whole in its part; parts of three
    // panels or more over one block of at most as many rows as a K group's
    // slices, no part carrying a bias, take one ring over their panels in
    // turn.
    let ringed = blocks.len() == 1
        && panels.len() >= 3
        && blocks[0].1 <= group
        && part_bias.iter().all(Option::is_none);
    let kept_parts = panels.len() == 2
        && parts.len() == 2
        && parts
            .iter()
            .all(|part| part.output.stride == product.output.stride);
    if parts.len() > 1
        && (split_rows
            || staged
            || panels.iter().any(|&(first, per, pgroups)| {
                let (owner, local) = part_of(first);
                per != pgroups * slice_channels
                    || local + per * pes64 > parts[owner].channels
            })
            || !(ringed || kept_parts))
    {
        return Err(String::from("K-group parts off one shared pass"));
    }
    // Rows of PE `pe` in the block at `row0`, and their first row.
    let share = |pe: usize, row0: u64, rows: u64| -> (u64, u64) {
        if !split_rows {
            return (row0, rows);
        }
        let first = row0 + pe as u64 * block_rows;
        (first, product.rows.saturating_sub(first).min(block_rows))
    };
    // Input rows reach the K groups the widest panel computes.
    let input_groups = panels
        .iter()
        .map(|&(_, _, pgroups)| pgroups)
        .max()
        .unwrap_or(1);
    // The input rows of one block: whole chunks (tag 0), short chunks
    // (tag 1) over their zero columns (tag 2); `zeroed` input rows keep the
    // zero columns an earlier block's fill wrote.
    let input = |schedule: &mut Schedule,
                 shared: &mut BTreeMap<Vec<u8>, BlockId>,
                 (row0, rows): (u64, u64),
                 zeroed: bool|
     -> Result<(), String> {
        let zero_chunks = zero_chunks && !zeroed;
        let (mut whole, mut part, mut fill) =
            ([None; MAX_PES], [None; MAX_PES], [None; MAX_PES]);
        for pe in 0..pes {
            let (first, rows) = share(pe, row0, rows);
            if rows == 0 {
                continue;
            }
            let source = product.input.at.offset((first * xs) as i64);
            let transfer = Transfer::new(
                source,
                Address::zero(SLICE_WINDOW + u64::from(stationary::INPUT)),
            )
            .fragments(whole_x, row)
            .axis(2, rows, xs, row)
            .axis(3, hi, row, SLICE_STRIDE)
            .axis(4, input_groups, 0, gs);
            whole[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            if short_chunks {
                let transfer = Transfer::new(
                    source.offset((hi * row) as i64),
                    Address::zero(
                        SLICE_WINDOW
                            + hi * SLICE_STRIDE
                            + u64::from(stationary::INPUT),
                    ),
                )
                .fragments(short_x, short)
                .axis(2, rows, xs, row)
                .axis(3, data, short, SLICE_STRIDE)
                .axis(4, input_groups, 0, gs);
                part[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
            if zero_chunks {
                let input = SLICE_WINDOW
                    + hi * SLICE_STRIDE
                    + u64::from(stationary::INPUT);
                let transfer = if (row - short) % 256 == 0 {
                    Transfer::new(zero_at(pe), Address::zero(input + short))
                        .zeros(row - short)
                        .axis(2, rows, 0, row)
                } else {
                    Transfer::new(zero_at(pe), Address::zero(input))
                        .zeros(rows * row)
                }
                .axis(3, lo, 0, SLICE_STRIDE)
                .axis(4, input_groups, 0, gs);
                fill[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
            }
        }
        if zero_chunks {
            schedule.dma(fill, 2)?;
        }
        schedule.dma(whole, 0)?;
        if short_chunks {
            if zero_chunks {
                schedule.wait_dma(2);
            }
            schedule.dma(part, 1)?;
        }
        Ok(())
    };
    // The panel's bias: each K group's channels into the epilogue run area of
    // every slice of the group (tag 12), then into the register file.
    let bias_run = |schedule: &mut Schedule,
                    shared: &mut BTreeMap<Vec<u8>, BlockId>,
                    first: u64,
                    per: u64,
                    pgroups: u64,
                    offset: u64|
     -> Result<(), String> {
        let (owner, local) = part_of(first);
        let (Some(Post::Add(Run::Channels { at, wide })), Some(_)) =
            (part_bias[owner], bias_fill)
        else {
            return Ok(());
        };
        let bytes = if wide { 4 } else { 2 };
        let run = slice_channels * bytes;
        let mut slots = [None; MAX_PES];
        for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
            let channel = local + channel_of(pe, per);
            let transfer = Transfer::new(
                at.offset((channel * bytes) as i64),
                Address::zero(SLICE_WINDOW + EPILOGUE_RUN + offset),
            )
            .fragments(
                run_fragment(at.align() | (channel * bytes) | run, run)?,
                run,
            )
            .axis(2, group, 0, SLICE_STRIDE)
            .axis(3, pgroups, run, gs);
            *slot = Some(schedule.descriptor(&transfer, pe, shared)?);
        }
        schedule.dma(slots, 12)?;
        Ok(())
    };
    let bias_load = |schedule: &mut Schedule,
                     offset: u64,
                     wait: bool|
     -> Result<(), String> {
        let (Some(step), Some((piece, fill))) = (biased, bias_fill) else {
            return Ok(());
        };
        if wait {
            schedule.wait_dma(12);
        }
        let at = u32::try_from(EPILOGUE_RUN + offset)
            .map_err(|_| String::from("bias run"))?;
        match fill {
            Some(fill) => {
                let fill = if offset == 0 {
                    fill
                } else {
                    let wide = matches!(
                        step,
                        Post::Add(Run::Channels { wide: true, .. })
                    );
                    schedule.place(
                        bias_main(u64::from(at), entries, wide)?.bytes(),
                        256,
                    )
                };
                schedule.load_sfr(0xff_0180, piece, 0, 64)?;
                schedule.load_main_into(1, fill)?;
                schedule.exec_main(1, 0x20b);
            }
            None => {
                let piece = if offset == 0 {
                    piece
                } else {
                    schedule.place(&stationary::vrf_image_at(at, entries)?, 256)
                };
                schedule.load_trf(piece)?;
                schedule.exec(true, 0x241);
            }
        }
        Ok(())
    };
    // One panel without vector steps keeps its weights in SRAM and its
    // channel rows in the TRF over every row block; block b + 1's rows
    // enter once block b's DPE pass leaves the input buffer, and block b's
    // gather and rows run beside that pass on tags of their own.
    let resident = panels.len() == 1 && !staged;
    // One block of at most as many rows as a K group's slices over three
    // panels or more streams its weights through a ring of SRAM slots.
    let ring = !resident
        && blocks.len() == 1
        && panels.len() >= 3
        && blocks[0].1 <= group;
    // A first panel posted ahead of the product: one part, one block whose
    // input rows end below the upper buffer, two panels or more on the two
    // buffers, each panel within one buffer; on the ring, whole chunks
    // alone, the first panel in the upper buffer's slot.
    let pair = matches!(prefetch, Prefetch::Pair | Prefetch::PairPosted);
    if prefetch != Prefetch::None
        && !pair
        && (resident
            || (parts.len() != 1 && !ring)
            || split_rows
            || blocks.len() != 1
            || panels.len() < 2
            || (ring && (short_chunks || zero_chunks))
            || u64::from(stationary::INPUT) + blocks[0].1 * row > RING_HIGH
            || slice_channels * row > RING_SLOT)
    {
        return Err(String::from("K-group panel post off the two-buffer walk"));
    }
    // Every panel in the far buffers: no ring, one panel a far buffer, the
    // input rows below the first of them and the epilogue run above them.
    let far = matches!(prefetch, Prefetch::Far | Prefetch::FarPosted);
    if far
        && (ring
            || panels.len() > FAR_PANELS.len()
            || u64::from(stationary::INPUT) + blocks[0].1 * row > FAR_PANELS[0]
            || FAR_PANELS[FAR_PANELS.len() - 1] + RING_SLOT > EPILOGUE_RUN)
    {
        return Err(String::from("K-group far panels off the two-buffer walk"));
    }
    // Each part's one panel in buffers A and B: two parts of one panel each
    // over one block, no ring.
    if pair
        && (resident
            || parts.len() != 2
            || panels.len() != 2
            || split_rows
            || blocks.len() != 1
            || ring)
    {
        return Err(String::from("K-group pair post off the kept walk"));
    }
    // Each part's one panel: its zero columns and whole chunks alone, into
    // buffers A and B: their short chunks follow in the product behind the
    // zero columns' tags.
    if prefetch == Prefetch::Pair {
        schedule.preamble(table)?;
        for index in 0..panels.len() {
            let transfers = weights(schedule, &mut shared, index, index)?;
            for (slots, tag) in transfers {
                if tag != tag_of(index) + 1 {
                    schedule.dma(slots, tag)?;
                }
            }
        }
        schedule.prefetch = Prefetch::Taken;
        return Ok(());
    }
    // Every panel's zero columns and whole chunks alone, into the far
    // buffers: their short chunks follow in the product behind the zero
    // columns' tags.
    if prefetch == Prefetch::Far {
        schedule.preamble(table)?;
        for index in 0..panels.len() {
            let set = 3 + index;
            let transfers = weights(schedule, &mut shared, index, set)?;
            for (slots, tag) in transfers {
                if tag != tag_of(set) + 1 {
                    schedule.dma(slots, tag)?;
                }
            }
        }
        schedule.prefetch = Prefetch::Taken;
        return Ok(());
    }
    // The first panel's zero columns and whole chunks alone, into the upper
    // buffer: its short chunks follow in the product behind the zero
    // columns' tag.
    if prefetch == Prefetch::Stage && !ring {
        schedule.preamble(table)?;
        let transfers = weights(schedule, &mut shared, 0, 2)?;
        for (slots, tag) in transfers {
            if tag != PANEL_TAG + 1 {
                schedule.dma(slots, tag)?;
            }
        }
        schedule.prefetch = Prefetch::Taken;
        return Ok(());
    }
    let ahead = prefetch == Prefetch::Posted;
    let far_ahead = prefetch == Prefetch::FarPosted;
    let pair_ahead = prefetch == Prefetch::PairPosted;
    // Panel `index`'s buffer: its far buffer for panels a fused product
    // posted, the upper buffer for a posted first panel, the two buffers in
    // turn for the others.
    let set_of = |index: usize| {
        if far_ahead {
            3 + index
        } else if !ahead {
            index % 2
        } else if index == 0 {
            2
        } else {
            (index - 1) % 2
        }
    };
    let upper =
        if ahead {
            Some(schedule.place(
                &stationary::trf_image_at(shape, RING_HIGH as u32)?,
                256,
            ))
        } else {
            None
        };
    let far_images = if far_ahead {
        FAR_PANELS
            .iter()
            .map(|&at| {
                let at = u32::try_from(at)
                    .map_err(|_| String::from("K-group far buffer"))?;
                Ok(schedule.place(&stationary::trf_image_at(shape, at)?, 256))
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        Vec::new()
    };
    if resident {
        // The panel's bias run and the first block's inputs ride the engine
        // ahead of the weights.
        schedule.preamble(table)?;
        if let Some(&(first, per, pgroups)) = panels.first() {
            bias_run(schedule, &mut shared, first, per, pgroups, 0)?;
        }
        if let Some(&first_block) = blocks.first() {
            input(schedule, &mut shared, first_block, false)?;
        }
        let transfers = weights(schedule, &mut shared, 0, 0)?;
        post(schedule, transfers)?;
        let tag = cross_slice::WEIGHT_TAG;
        schedule.wait_dma(tag);
        if short_chunks {
            schedule.wait_dma(tag + 1);
        }
        if zero_chunks {
            schedule.wait_dma(tag + 2);
        }
        schedule.load_trf(trf[0])?;
        schedule.exec(true, 0x141);
    }
    // One block of at most as many rows as a K group's slices over three
    // panels or more streams its weights through a ring of SRAM slots: every
    // slot's transfer is in flight while the panels before it compute, and a
    // slot takes the panel `slots` further on once its TRF load retires.
    if ring {
        let (row0, rows) = blocks[0];
        let ring_end = if staged || biased.is_some() {
            EPILOGUE_RUN
        } else {
            stationary::SRAM_END
        };
        let input_top = u64::from(stationary::INPUT) + rows * row;
        let mut bases = vec![buffers[0], buffers[1]];
        let mut at = input_top.next_multiple_of(RING_SLOT).max(RING_HIGH);
        while at + RING_SLOT <= ring_end {
            bases.push(at);
            at += RING_SLOT;
        }
        let slots = bases
            .len()
            .min(if short_chunks { 9 } else { 18 })
            .min(panels.len());
        // A posted first panel stands in the upper buffer's slot, and the
        // panels after it take the slots after it in turn.
        let shift = if prefetch == Prefetch::None {
            0
        } else {
            bases
                .iter()
                .take(slots)
                .position(|&base| base == RING_HIGH)
                .ok_or_else(|| {
                    String::from("K-group panel post off the ring's slots")
                })?
        };
        let slot_of = |index: usize| (index + shift) % slots;
        let whole_tag = |slot: usize| RING_TAG + slot as u64;
        let part_tag = |slot: usize| RING_TAG + (slots + slot) as u64;
        let ring_weights = |schedule: &mut Schedule,
                            shared: &mut BTreeMap<Vec<u8>, BlockId>,
                            panel: usize,
                            slot: usize|
         -> Result<(), String> {
            let (first, per, pgroups) = panels[panel];
            let buffer = bases[slot];
            let (owner, local) = part_of(first);
            let (mut whole, mut part) = ([None; MAX_PES], [None; MAX_PES]);
            for pe in 0..pes {
                let source = parts[owner]
                    .weights
                    .at
                    .offset(((local + channel_of(pe, per)) * ws) as i64);
                let transfer =
                    Transfer::new(source, Address::zero(SLICE_WINDOW + buffer))
                        .fragments(whole_w, row)
                        .axis(2, hi, row, SLICE_STRIDE)
                        .axis(3, slice_channels, ws, row)
                        .axis(4, pgroups, slice_channels * ws, gs);
                whole[pe] = Some(schedule.descriptor(&transfer, pe, shared)?);
                if short_chunks {
                    let transfer = Transfer::new(
                        source.offset((hi * row) as i64),
                        Address::zero(
                            SLICE_WINDOW + hi * SLICE_STRIDE + buffer,
                        ),
                    )
                    .fragments(short_w, short)
                    .axis(2, data, short, SLICE_STRIDE)
                    .axis(3, slice_channels, ws, row)
                    .axis(
                        4,
                        pgroups,
                        slice_channels * ws,
                        gs,
                    );
                    part[pe] =
                        Some(schedule.descriptor(&transfer, pe, shared)?);
                }
            }
            schedule.dma(whole, whole_tag(slot))?;
            if short_chunks {
                schedule.dma(part, part_tag(slot))?;
            }
            Ok(())
        };
        // The first panel alone into its slot, behind the step that posts
        // it.
        if prefetch == Prefetch::Stage {
            schedule.preamble(table)?;
            ring_weights(schedule, &mut shared, 0, slot_of(0))?;
            schedule.prefetch = Prefetch::Taken;
            return Ok(());
        }
        // Every panel's bias run rides the engine ahead of the zero fills,
        // the inputs and the ring weights, each into a run of its own where
        // the runs fit the epilogue run's area, else the first panel's.
        schedule.preamble(table)?;
        let bias_step = (slice_channels * if bias_wide { 4 } else { 2 })
            .next_multiple_of(32);
        let all_runs = !staged
            && panels.len() as u64 * bias_step <= EPILOGUE_STAGE - EPILOGUE_RUN;
        for (index, &(first, per, pgroups)) in panels.iter().enumerate() {
            if index > 0 && !all_runs {
                break;
            }
            bias_run(
                schedule,
                &mut shared,
                first,
                per,
                pgroups,
                index as u64 * bias_step,
            )?;
        }
        // The short slices' zero columns: once per slot, before any chunk
        // lands over them.
        if zero_chunks {
            for (slot, &buffer) in bases.iter().enumerate().take(slots) {
                let mut fill = [None; MAX_PES];
                for (pe, place) in fill.iter_mut().enumerate().take(pes) {
                    let transfer = if (row - short) % 256 == 0 {
                        Transfer::new(
                            zero_at(pe),
                            Address::zero(
                                SLICE_WINDOW
                                    + hi * SLICE_STRIDE
                                    + buffer
                                    + short,
                            ),
                        )
                        .zeros(row - short)
                        .axis(
                            2,
                            slice_channels,
                            0,
                            row,
                        )
                    } else {
                        Transfer::new(
                            zero_at(pe),
                            Address::zero(
                                SLICE_WINDOW + hi * SLICE_STRIDE + buffer,
                            ),
                        )
                        .zeros(slice_channels * row)
                    }
                    .axis(3, lo, 0, SLICE_STRIDE)
                    .axis(4, input_groups, 0, gs);
                    *place = Some(schedule.descriptor(
                        &transfer,
                        pe,
                        &mut shared,
                    )?);
                }
                schedule.dma(fill, whole_tag(slot))?;
            }
            for slot in 0..slots {
                schedule.wait_dma(whole_tag(slot));
            }
        }
        input(schedule, &mut shared, (row0, rows), false)?;
        for index in 0..slots {
            if prefetch == Prefetch::None || index > 0 {
                ring_weights(schedule, &mut shared, index, slot_of(index))?;
            }
        }
        let trfs = bases
            .iter()
            .take(slots)
            .map(|&base| {
                Ok(schedule
                    .place(&stationary::trf_image_at(shape, base as u32)?, 256))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let row_groups = rows.div_ceil(group);
        let padded = row_groups << log;
        let mut main = template.clone();
        main.set_u16(stationary::COMMIT_ROWS as usize, row_groups as u16)?;
        main.set_u16(cross_slice::ROUTE_ROWS as usize, row_groups as u16)?;
        if biased.is_some() {
            // Reader 0 takes the bias rows anew for every row a slice takes.
            main.set_u16(0x46a, row_groups as u16)?;
        }
        main.set_u16(stationary::FETCH_ROWS as usize, padded as u16)?;
        main.set_u16(stationary::ITER_ROWS as usize, padded as u16)?;
        main.set_u32(
            stationary::FETCH_FLITS as usize,
            (entries * flits_per_entry * padded) as u32,
        )?;
        let main = schedule.place(main.bytes(), 256);
        let rows_at = if staged {
            EPILOGUE_SUMS[(product.post.iter().flatten().count() + 1) % 2]
        } else {
            u64::from(stationary::GATHER)
        };
        let widest = panels
            .iter()
            .map(|&(_, _, pgroups)| pgroups)
            .max()
            .unwrap_or(1);
        let gather_row = widest * piece;
        // Each panel's sums keep a Commit place of their own and leave in one
        // gather after the last panel.
        let deferred = panels.len() as u64 * piece
            <= u64::from(stationary::INPUT - stationary::COMMIT)
            && panels.len() as u64 * gather_row
                <= u64::from(stationary::COMMIT - stationary::GATHER);
        let gathered_slices = rows.min(group);
        for (index, &(first, per, pgroups)) in panels.iter().enumerate() {
            let slot = slot_of(index);
            schedule.preamble(table)?;
            schedule.wait_dma(whole_tag(slot));
            if short_chunks {
                schedule.wait_dma(part_tag(slot));
            }
            schedule.load_trf(trfs[slot])?;
            schedule.exec(true, 0x141);
            if index + slots < panels.len() {
                ring_weights(schedule, &mut shared, index + slots, slot)?;
            }
            // The next product's first panel rides behind the ring's last
            // weights into the upper buffer's slot once its last TRF load
            // left it.
            if bases[slot] == RING_HIGH
                && index + slots >= panels.len()
                && let Some(riders) = schedule.riders.take()
            {
                schedule.append(&riders)?;
            }
            if index == 0 {
                schedule.wait_dma(0);
                if short_chunks {
                    schedule.wait_dma(1);
                }
                if zero_chunks {
                    schedule.wait_dma(2);
                }
            }
            if all_runs {
                bias_load(schedule, index as u64 * bias_step, index == 0)?;
            } else {
                bias_load(schedule, 0, true)?;
            }
            schedule.load_main(main)?;
            if deferred {
                schedule.set_sfr(
                    0xff_1108,
                    4,
                    u64::from(stationary::COMMIT) + index as u64 * piece,
                )?;
            }
            schedule.exec(false, 0x2f);
            // Without a run each, the next panel's bias run rides the engine
            // behind this panel's DPE pass.
            if !all_runs
                && let Some(&(first, per, pgroups)) = panels.get(index + 1)
            {
                bias_run(schedule, &mut shared, first, per, pgroups, 0)?;
            }
            if deferred {
                continue;
            }
            let out_row = per * out_element;
            // Each panel's rows go to its own part's Y.
            let (owner, local) = part_of(first);
            let output = parts[owner].output;
            let ys = output.stride;
            let (mut gathers, mut finals) = ([None; MAX_PES], [None; MAX_PES]);
            for pe in 0..pes {
                let gather = Transfer::new(
                    Address::zero(SLICE_WINDOW + cross_slice_commit()),
                    Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
                )
                .axis(0, 1, piece, piece)
                .axis(1, pgroups, gs, piece)
                .axis(
                    3,
                    gathered_slices,
                    SLICE_STRIDE,
                    SLICE_STRIDE,
                );
                gathers[pe] =
                    Some(schedule.descriptor(&gather, pe, &mut shared)?);
                let channel = local + channel_of(pe, per);
                let destination = output
                    .at
                    .offset((row0 * ys + channel * out_element) as i64);
                let frag = run_fragment(
                    output.bits(row0) | ys | (channel * out_element),
                    out_row,
                )?;
                let transfer = Transfer::new(
                    Address::zero(SLICE_WINDOW + rows_at),
                    destination,
                )
                .fragments(frag, out_row)
                .axis(3, rows, SLICE_STRIDE, ys);
                finals[pe] =
                    Some(schedule.descriptor(&transfer, pe, &mut shared)?);
            }
            schedule.dma(gathers, 0)?;
            schedule.wait_dma(0);
            if staged {
                let runs: [(u64, u64); MAX_PES] = std::array::from_fn(|pe| {
                    if pe < pes {
                        (first + pe as u64 * per, per)
                    } else {
                        (0, 0)
                    }
                });
                epilogue(
                    schedule,
                    &mut shared,
                    product,
                    u64::from(stationary::GATHER),
                    row_groups,
                    &runs,
                    (row0, rows, group, group),
                    pes,
                )?;
            }
            schedule.dma(finals, 0)?;
            schedule.wait_dma(0);
        }
        if deferred {
            let mut gathers = [None; MAX_PES];
            for (pe, place) in gathers.iter_mut().enumerate().take(pes) {
                let gather = Transfer::new(
                    Address::zero(SLICE_WINDOW + cross_slice_commit()),
                    Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
                )
                .axis(0, 1, piece, piece)
                .axis(1, widest, gs, piece)
                .axis(3, gathered_slices, SLICE_STRIDE, SLICE_STRIDE)
                .axis(
                    4,
                    panels.len() as u64,
                    piece,
                    gather_row,
                );
                *place = Some(schedule.descriptor(&gather, pe, &mut shared)?);
            }
            schedule.dma(gathers, 0)?;
            schedule.wait_dma(0);
            // Runs of panels of one width within one part share one store
            // per PE, into that part's Y.
            let mut index = 0;
            while index < panels.len() {
                let (first, per, _) = panels[index];
                let (owner, local) = part_of(first);
                let output = parts[owner].output;
                let ys = output.stride;
                let count = panels[index..]
                    .iter()
                    .take_while(|&&(held_first, held, _)| {
                        held == per && part_of(held_first).0 == owner
                    })
                    .count();
                let out_row = per * out_element;
                let step = per * pes64 * out_element;
                if staged {
                    for (panel, &(first, ..)) in
                        panels.iter().enumerate().skip(index).take(count)
                    {
                        let runs: [(u64, u64); MAX_PES] =
                            std::array::from_fn(|pe| {
                                if pe < pes {
                                    (first + pe as u64 * per, per)
                                } else {
                                    (0, 0)
                                }
                            });
                        epilogue(
                            schedule,
                            &mut shared,
                            product,
                            u64::from(stationary::GATHER)
                                + panel as u64 * gather_row,
                            row_groups,
                            &runs,
                            (row0, rows, group, group),
                            pes,
                        )?;
                        let mut finals = [None; MAX_PES];
                        for (pe, place) in
                            finals.iter_mut().enumerate().take(pes)
                        {
                            let channel = first + channel_of(pe, per);
                            let destination = product.output.at.offset(
                                (row0 * ys + channel * out_element) as i64,
                            );
                            let frag = run_fragment(
                                product.output.bits(row0)
                                    | ys
                                    | (channel * out_element),
                                out_row,
                            )?;
                            let transfer = Transfer::new(
                                Address::zero(SLICE_WINDOW + rows_at),
                                destination,
                            )
                            .fragments(frag, out_row)
                            .axis(
                                3,
                                rows,
                                SLICE_STRIDE,
                                ys,
                            );
                            *place = Some(schedule.descriptor(
                                &transfer,
                                pe,
                                &mut shared,
                            )?);
                        }
                        schedule.dma(finals, 0)?;
                        schedule.wait_dma(0);
                    }
                } else {
                    let mut finals = [None; MAX_PES];
                    for (pe, place) in finals.iter_mut().enumerate().take(pes) {
                        let channel = local + channel_of(pe, per);
                        let destination = output
                            .at
                            .offset((row0 * ys + channel * out_element) as i64);
                        let frag = run_fragment(
                            output.bits(row0)
                                | ys
                                | (channel * out_element)
                                | step,
                            out_row,
                        )?;
                        let transfer = Transfer::new(
                            Address::zero(
                                SLICE_WINDOW
                                    + rows_at
                                    + index as u64 * gather_row,
                            ),
                            destination,
                        )
                        .fragments(frag, out_row)
                        .axis(3, rows, SLICE_STRIDE, ys)
                        .axis(
                            4,
                            count as u64,
                            gather_row,
                            step,
                        );
                        *place = Some(schedule.descriptor(
                            &transfer,
                            pe,
                            &mut shared,
                        )?);
                    }
                    schedule.dma(finals, 0)?;
                    schedule.wait_dma(0);
                }
                index += count;
            }
        }
        if prefetch == Prefetch::Posted {
            schedule.prefetch = Prefetch::Taken;
        }
        return Ok(());
    }
    // Stores run on tags of their own beside the next pass, apart from the
    // input (0..2) and weight tags.
    let (gather_tag, final_tag, split_tag) = (9, 10, 11);
    let (mut stored, mut split_stored) = (false, false);
    // Two panels without vector steps keep their weights in the two SRAM
    // buffers for every row block: the first block's transfers fill them,
    // and the later blocks load their TRFs from the buffers alone.
    let kept = panels.len() == 2 && !staged && !resident;
    for (block, &(row0, rows)) in blocks.iter().enumerate() {
        let filled = kept && block > 0;
        let row_groups = rows.div_ceil(group);
        let padded = row_groups << log;
        let mut main = template.clone();
        main.set_u16(stationary::COMMIT_ROWS as usize, row_groups as u16)?;
        main.set_u16(cross_slice::ROUTE_ROWS as usize, row_groups as u16)?;
        if biased.is_some() {
            // Reader 0 takes the bias rows anew for every row a slice takes.
            main.set_u16(0x46a, row_groups as u16)?;
        }
        main.set_u16(stationary::FETCH_ROWS as usize, padded as u16)?;
        main.set_u16(stationary::ITER_ROWS as usize, padded as u16)?;
        main.set_u32(
            stationary::FETCH_FLITS as usize,
            (entries * flits_per_entry * padded) as u32,
        )?;
        let main = schedule.place(main.bytes(), 256);
        // The first panel's bias run and the block's inputs, then the first
        // panel's weights with the second panel's weights.
        schedule.preamble(table)?;
        if !resident && let Some(&(first, per, pgroups)) = panels.first() {
            bias_run(schedule, &mut shared, first, per, pgroups, 0)?;
        }
        if !resident {
            input(schedule, &mut shared, (row0, rows), false)?;
        }
        if !resident && !filled && !ahead && !far_ahead && !pair_ahead {
            let transfers = weights(schedule, &mut shared, 0, 0)?;
            post(schedule, transfers)?;
        }
        // The far or paired panels' short chunks land over their zero
        // columns.
        if far_ahead || pair_ahead {
            for index in 0..panels.len() {
                let set = set_of(index);
                let transfers = weights(schedule, &mut shared, index, set)?;
                if zero_chunks {
                    schedule.wait_dma(tag_of(set) + 2);
                }
                for (slots, tag) in transfers {
                    if tag == tag_of(set) + 1 {
                        schedule.dma(slots, tag)?;
                    }
                }
            }
        }
        // Another product's transfers ride beside the far panels' walk:
        // buffers A and B stand free while its panels stand in the far
        // buffers.
        if far_ahead
            && block == 0
            && let Some(riders) = schedule.riders.take()
        {
            schedule.append(&riders)?;
        }
        // The posted first panel's short chunks land over its zero columns.
        if ahead {
            let transfers = weights(schedule, &mut shared, 0, 2)?;
            if zero_chunks {
                schedule.wait_dma(PANEL_TAG + 2);
            }
            for (slots, tag) in transfers {
                if tag == PANEL_TAG + 1 {
                    schedule.dma(slots, tag)?;
                }
            }
        }
        let mut posted =
            if panels.len() > 1 && !filled && !far_ahead && !pair_ahead {
                let transfers = weights(schedule, &mut shared, 1, set_of(1))?;
                post(schedule, transfers)?;
                true
            } else {
                false
            };
        for (index, &(first, per, pgroups)) in panels.iter().enumerate() {
            let set = set_of(index);
            schedule.preamble(table)?;
            if !resident {
                let tag = tag_of(set);
                if !filled {
                    schedule.wait_dma(tag);
                    if short_chunks {
                        schedule.wait_dma(tag + 1);
                    }
                    if zero_chunks {
                        schedule.wait_dma(tag + 2);
                    }
                }
                if !posted
                    && !filled
                    && !far_ahead
                    && !pair_ahead
                    && index + 1 < panels.len()
                {
                    let transfers = weights(
                        schedule,
                        &mut shared,
                        index + 1,
                        set_of(index + 1),
                    )?;
                    post(schedule, transfers)?;
                }
                posted = false;
                schedule.load_trf(match upper {
                    Some(upper) if set == 2 => upper,
                    _ if set > 2 => far_images[set - 3],
                    _ => trf[set],
                })?;
                schedule.exec(true, 0x141);
            }
            schedule.wait_dma(0);
            if short_chunks {
                schedule.wait_dma(1);
            }
            if zero_chunks {
                schedule.wait_dma(2);
            }
            if !resident || block == 0 {
                bias_load(schedule, 0, true)?;
            }
            schedule.load_main(main)?;
            schedule.exec(false, 0x2f);
            // The next panel's bias run rides the engine behind that panel's
            // weights.
            if !resident
                && let Some(&(first, per, pgroups)) = panels.get(index + 1)
            {
                bias_run(schedule, &mut shared, first, per, pgroups, 0)?;
            }
            // The first block's fill zeroed the short slices' columns for
            // every block of no more rows.
            if resident && let Some(&next_block) = blocks.get(block + 1) {
                input(schedule, &mut shared, next_block, true)?;
            }
            // The gather rewrites the rows the last pass's stores read.
            if stored {
                schedule.wait_dma(final_tag);
            }
            if split_stored {
                schedule.wait_dma(split_tag);
            }
            let gather_row = pgroups * piece;
            let out_row = per * out_element;
            let rows_at = if staged {
                EPILOGUE_SUMS[(product.post.iter().flatten().count() + 1) % 2]
            } else {
                u64::from(stationary::GATHER)
            };
            let (mut gathers, mut finals, mut splits) =
                ([None; MAX_PES], [None; MAX_PES], [None; MAX_PES]);
            let mut split_any = false;
            for pe in 0..pes {
                let (row0, rows) = share(pe, row0, rows);
                if rows == 0 {
                    continue;
                }
                let (final_a, final_d, split) = if rows >> log == 0 {
                    (1, rows, 0)
                } else {
                    (rows >> log, group, rows & (group - 1))
                };
                split_any |= split > 0;
                let gather = Transfer::new(
                    Address::zero(SLICE_WINDOW + cross_slice_commit()),
                    Address::zero(SLICE_WINDOW + u64::from(stationary::GATHER)),
                )
                .axis(0, 1, piece, piece)
                .axis(1, pgroups, gs, piece)
                .axis(2, row_groups, piece, gather_row)
                .axis(3, group, SLICE_STRIDE, SLICE_STRIDE);
                gathers[pe] =
                    Some(schedule.descriptor(&gather, pe, &mut shared)?);
                let (owner, local) = part_of(first);
                let output = parts[owner].output;
                let channel = local + channel_of(pe, per);
                let destination = output
                    .at
                    .offset((row0 * ys + channel * out_element) as i64);
                let frag = run_fragment(
                    output.bits(row0) | ys | (channel * out_element),
                    out_row,
                )?;
                let transfer = Transfer::new(
                    Address::zero(SLICE_WINDOW + rows_at),
                    destination,
                )
                .fragments(frag, out_row)
                .axis(2, final_a, out_row, ys << log)
                .axis(3, final_d, SLICE_STRIDE, ys);
                finals[pe] =
                    Some(schedule.descriptor(&transfer, pe, &mut shared)?);
                if split > 0 {
                    let transfer = Transfer::new(
                        Address::zero(
                            SLICE_WINDOW + rows_at + final_a * out_row,
                        ),
                        destination.offset(((final_a << log) * ys) as i64),
                    )
                    .fragments(frag, out_row)
                    .axis(2, 1, out_row, ys << log)
                    .axis(3, split, SLICE_STRIDE, ys);
                    splits[pe] = Some(schedule.descriptor(
                        &transfer,
                        pe,
                        &mut shared,
                    )?);
                }
            }
            schedule.dma(gathers, gather_tag)?;
            schedule.wait_dma(gather_tag);
            if staged {
                let runs: [(u64, u64); MAX_PES] = std::array::from_fn(|pe| {
                    if pe < pes {
                        (first + pe as u64 * per, per)
                    } else {
                        (0, 0)
                    }
                });
                epilogue(
                    schedule,
                    &mut shared,
                    product,
                    u64::from(stationary::GATHER),
                    row_groups,
                    &runs,
                    (row0, rows, group, group),
                    pes,
                )?;
            }
            schedule.dma(finals, final_tag)?;
            if split_any {
                schedule.dma(splits, split_tag)?;
            }
            stored = true;
            split_stored = split_any;
        }
    }
    if stored {
        schedule.wait_dma(final_tag);
    }
    if split_stored {
        schedule.wait_dma(split_tag);
    }
    if ahead || far_ahead || pair_ahead {
        schedule.prefetch = Prefetch::Taken;
    }
    Ok(())
}

/// Route-10 pass-through Main of the vector units: the FP32 run at `source`
/// enters as 32-byte flits and Commit rounds each element to nearest even
/// BF16, 16-byte packets at `target`; `units` runs of 128 elements per slice
/// (the field values of [`crate::compiler::native_stream`]'s narrowing stream).
fn narrow_main(
    source: u64,
    target: u64,
    units: u64,
) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    main.set_u32(0x0c, 0x80)?;
    for offset in 0x10..0x18 {
        main.set_u8(offset, 0xff)?;
    }
    for axis in 0..8 {
        main.set_u16(0x20 + axis * 2, 1)?;
        main.set_u16(0x110 + axis * 2, 1)?;
    }
    main.set_u8(0x59, 8)?;
    main.set_u8(0x5c, 1)?;
    main.set_u8(0x80, 10)?;
    for offset in 0x140..0x160 {
        main.set_u8(offset, 0xff)?;
    }
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x0005_0000)?;
    main.set_u32(0x250, 0x0060_0000)?;
    main.set_u32(0x2d0, 0x0005_0000)?;
    main.set_u8(0x3f2, 1)?;
    main.set_u8(0x3f3, 1)?;
    main.set_u32(0x3f8, 0x4000)?;
    for indexer in [0x4e8_usize, 0x508] {
        for axis in 0..8 {
            main.set_u16(indexer + axis * 2, 1)?;
        }
        main.set_u16(indexer + 16, 16)?;
    }
    main.set_u32(0x18, u32::try_from(source).map_err(|_| "narrow source")?)?;
    main.set_u8(0x1c, 32)?;
    main.set_i32(0x30, 32)?;
    main.set_i32(0x34, 32)?;
    main.set_u16(0x54, 8)?;
    main.set_u8(0x100, 1)?;
    main.set_u32(0x108, u32::try_from(target).map_err(|_| "narrow target")?)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 16)?;
    main.set_i32(0x120, 16)?;
    main.set_u32(0x338, 0x0060_0000)?;
    let flits =
        u16::try_from(16 * units).map_err(|_| "narrow run exceeds one pass")?;
    main.set_u16(0x22, flits)?;
    main.set_u32(0x50, u32::from(flits))?;
    main.set_u16(0x110, flits)?;
    Ok(main)
}

/// A factor encoding the vector units convert to BF16 rows.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Factor {
    /// FP32, rounded to nearest even.
    F32,
    /// FP8 E4M3, exact in BF16.
    E4m3,
    /// FP8 E5M2, exact in BF16.
    E5m2,
}

impl Factor {
    fn bytes(self) -> u64 {
        match self {
            Self::F32 => 4,
            Self::E4m3 | Self::E5m2 => 1,
        }
    }
}

/// The conversion Main of `factor`: [`narrow_main`] for FP32; for FP8 the
/// fetch converter widens 8-byte flits to FP32 (conversion 6 for E4M3, 7
/// for E5M2) and Commit rounds to BF16.
fn convert_main(
    factor: Factor,
    source: u64,
    target: u64,
    units: u64,
) -> Result<MainSfrImage, String> {
    let mut main = narrow_main(source, target, units)?;
    let conversion = match factor {
        Factor::F32 => return Ok(main),
        Factor::E4m3 => 6_u32,
        Factor::E5m2 => 7,
    };
    main.set_u32(0x0c, (conversion << 16) | 0x80)?;
    main.set_u8(0x1c, 8)?;
    main.set_i32(0x30, 8)?;
    main.set_i32(0x34, 8)?;
    main.set_u16(0x54, 4)?;
    Ok(main)
}

/// Factor rows into BF16 rows on the vector units: `rows` rows of `columns`
/// `factor` elements of `source` become BF16 rows of `target` (its stride
/// the BF16 row pitch, at least `2·columns`). Each pass gives every slice of
/// the fused PEs up to R rows: the rows reach slice SRAM by one transfer per
/// PE, the conversion Main (EXEC mask `0x2b`) writes the BF16 rows and one
/// transfer per PE writes them out.
pub(crate) fn convert(
    schedule: &mut Schedule,
    factor: Factor,
    source: &Matrix,
    rows: u64,
    columns: u64,
    target: &Matrix,
    pes: usize,
) -> Result<(), String> {
    let width = factor.bytes();
    let pitch = (width * columns).next_multiple_of(64);
    let out_pitch = pitch * 2 / width;
    if !source.bits(0).is_multiple_of(32)
        || (rows > 1 && !source.stride.is_multiple_of(32))
        || !(width * columns).is_multiple_of(32)
    {
        return Err(format!(
            "{factor:?} rows of {columns} columns off 32-byte boundaries"
        ));
    }
    if !target.bits(0).is_multiple_of(32)
        || target.stride < out_pitch.min(2 * columns)
        || (rows > 1 && !target.stride.is_multiple_of(32))
    {
        return Err(String::from("BF16 target rows off 32-byte boundaries"));
    }
    let slices = 64 * pes as u64;
    // Rows per slice and pass: SRAM below the BF16 rows holds the FP32 rows.
    let room =
        (NARROW_TARGET / pitch).min((0x8_0000 - NARROW_TARGET) / out_pitch);
    if room == 0 {
        return Err(format!("FP32 rows of {columns} columns exceed one slice"));
    }
    let table = schedule.place(&sram_page_table(), 256);
    let mut shared = BTreeMap::new();
    let run = width * columns;
    let in_frag = run_fragment(source.align | source.stride, run)?;
    let out_run = 2 * columns;
    let out_frag = if out_run.is_multiple_of(32) {
        run_fragment(target.align | target.stride, out_run)?
    } else {
        return Err(String::from("BF16 target rows off 32-byte runs"));
    };
    let mut first = 0;
    while first < rows {
        let per = (rows - first).div_ceil(slices).min(room);
        let count = (rows - first).min(per * slices);
        let used = count.div_ceil(per);
        let units = (per * pitch / width).div_ceil(128);
        let main = schedule
            .place(convert_main(factor, 0, NARROW_TARGET, units)?.bytes(), 256);
        let (mut ins, mut outs) = (Vec::new(), Vec::new());
        // Per PE: whole slices of `per` rows, then a slice of the rest.
        for pe in 0..pes as u64 {
            let (low, high) = ((pe * 64).min(used), ((pe + 1) * 64).min(used));
            if low == high {
                continue;
            }
            let row = first + low * per;
            let rows_here = (count - low * per).min((high - low) * per);
            let (whole, rest) = (rows_here / per, rows_here % per);
            for (slices_here, rows_each, skip) in
                [(whole, per, 0), (u64::from(rest > 0), rest, whole)]
            {
                if slices_here == 0 {
                    continue;
                }
                let at = row + skip * per;
                let into = Transfer::new(
                    source.at.offset((at * source.stride) as i64),
                    Address::zero(SLICE_WINDOW + skip * SLICE_STRIDE),
                )
                .fragments(in_frag, run)
                .axis(2, rows_each, source.stride, pitch)
                .axis(
                    3,
                    slices_here,
                    per * source.stride,
                    SLICE_STRIDE,
                );
                let out = Transfer::new(
                    Address::zero(
                        SLICE_WINDOW + skip * SLICE_STRIDE + NARROW_TARGET,
                    ),
                    target.at.offset((at * target.stride) as i64),
                )
                .fragments(out_frag, out_run)
                .axis(2, rows_each, out_pitch, target.stride)
                .axis(
                    3,
                    slices_here,
                    SLICE_STRIDE,
                    per * target.stride,
                );
                let pe = pe as usize;
                ins.push((pe, schedule.descriptor(&into, pe, &mut shared)?));
                outs.push((pe, schedule.descriptor(&out, pe, &mut shared)?));
            }
        }
        // Transfers on one PE complete in posting order; each round posts at
        // most one transfer per PE.
        schedule.preamble(table)?;
        for round in 0..2 {
            let mut slots = [None; MAX_PES];
            let mut any = false;
            for (index, &(pe, offset)) in ins.iter().enumerate() {
                let nth = ins[..index].iter().filter(|(q, _)| *q == pe).count();
                if nth == round {
                    slots[pe] = Some(offset);
                    any = true;
                }
            }
            if any {
                schedule.dma(slots, round as u64)?;
            }
        }
        schedule.wait_dma(0);
        schedule.wait_dma(1);
        schedule.load_main(main)?;
        schedule.exec(false, 0x2b);
        for round in 0..2 {
            let mut slots = [None; MAX_PES];
            let mut any = false;
            for (index, &(pe, offset)) in outs.iter().enumerate() {
                let nth =
                    outs[..index].iter().filter(|(q, _)| *q == pe).count();
                if nth == round {
                    slots[pe] = Some(offset);
                    any = true;
                }
            }
            if any {
                schedule.dma(slots, round as u64)?;
            }
        }
        schedule.wait_dma(0);
        schedule.wait_dma(1);
        first += count;
    }
    Ok(())
}

/// MXFP4 rows into BF16 rows on the vector units
/// ([`crate::compiler::native_mxfp4`]'s dequantization as a static schedule):
/// `rows` rows of `columns` E2M1 codes (`codes`, two to a byte, low nibble
/// first) with one E8M0 exponent per 32 codes (`scales`) become BF16 rows of
/// `target`. Per pass every slice of the fused PEs takes R rows: the FP4 pair
/// table (eight bytes a slice and the table command, opcode 11), the code rows
/// and the exponent span by DMA; the exponent Main turns each exponent into the
/// signed word `e−127`, then Logic Lshift 23 forms its exponent delta.
/// The register-file load (opcode 13) places those words; the dequant Main
/// fetches each code byte as an E4M3 pair, widens it, and uses Logic/FXP/Clip
/// to add the exponent while retaining zero and sign. SETSFR supplies the
/// original branch tags. BF16 packets leave in one transfer per PE.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(crate) fn dequantize_mxfp4(
    schedule: &mut Schedule,
    codes: &Matrix,
    scales: &Matrix,
    rows: u64,
    columns: u64,
    target: &Matrix,
    pes: usize,
) -> Result<(), String> {
    use crate::compiler::native_mxfp4 as fp4;
    let (k, n) = (columns, rows);
    if k == 0
        || k % 64 != 0
        || 2 * k > fp4::FRAGMENT_BYTES
        || n == 0
        || n % 4 != 0
    {
        return Err(format!(
            "MXFP4 rows {n}x{k} off the dequantization geometry"
        ));
    }
    let (row_codes, blocks) = (k / 2, k / 32);
    if !codes.bits(0).is_multiple_of(32)
        || !codes.stride.is_multiple_of(32)
        || !scales.bits(0).is_multiple_of(8)
        || !target.bits(0).is_multiple_of(32)
        || !target.stride.is_multiple_of(32)
    {
        return Err(String::from("MXFP4 rows off their alignment"));
    }
    let scale_stride = scales.stride;
    let rmax = {
        let by_rows =
            (fp4::ROW_BYTES / (2 * k)).min(fp4::CODE_BYTES / row_codes);
        let words = fp4::VRF_WORDS.min(fp4::SCALE_BYTES) - 7;
        if words < blocks {
            return Err(String::from(
                "MXFP4 exponents exceed the register file",
            ));
        }
        let by_words = (words - blocks)
            .checked_div(scale_stride)
            .map_or(by_rows, |rows| rows + 1);
        (by_rows.min(by_words) / 4) * 4
    };
    if rmax < 4 || scale_stride * 4 > 0xffff {
        return Err(String::from("MXFP4 rows exceed one pass"));
    }
    let page = schedule.place(&sram_page_table(), 256);
    let pair = schedule.place(&fp4::pair_table(), 256);
    let mut shared = BTreeMap::new();
    let slices = 64 * pes as u64;
    // The pair table: eight bytes into each slice.
    let mut table_slots = [None; MAX_PES];
    for (pe, slot) in table_slots.iter_mut().enumerate().take(pes) {
        let transfer = Transfer::new(
            Address::descriptor(pair, pe),
            Address::zero(SLICE_WINDOW + fp4::TABLE_SRAM),
        )
        .axis(0, 1, 8, 8)
        .axis(1, 64, 8, SLICE_STRIDE);
        *slot = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
    }
    let vrf_slices = (4_u64 << 32) | (u64::from(slices.ilog2()) << 8);
    let mut row = 0;
    while row < n {
        let left = n - row;
        let per = rmax.min((4 * (left / (4 * slices))).max(4));
        let used = (left / per).min(slices);
        let span = ((per - 1) * scale_stride + blocks).div_ceil(8) * 8;
        let mut scale = fp4::scale_main()?;
        let flits =
            u16::try_from(span / 8).map_err(|_| "MXFP4 exponent span")?;
        scale.set_u16(0x20, flits)?;
        scale.set_u32(0x50, u32::from(flits))?;
        scale.set_u16(0x110, flits)?;
        let mut shift = fp4::scale_shift_main()?;
        shift.set_u16(0x20, flits)?;
        shift.set_u32(0x50, u32::from(flits))?;
        shift.set_u16(0x110, flits)?;
        let units = span.div_ceil(64);
        let mut dequant = fp4::dequant_main()?;
        let code_flits = per * k / 64;
        dequant.set_u16(
            0x20,
            u16::try_from(code_flits).map_err(|_| "MXFP4 code flits")?,
        )?;
        dequant.set_u32(
            0x50,
            u32::try_from(8 * code_flits).map_err(|_| "MXFP4 flits")?,
        )?;
        dequant.set_u16(
            0x110,
            u16::try_from(4 * code_flits).map_err(|_| "MXFP4 packets")?,
        )?;
        dequant.set_u16(0x46c, blocks as u16)?;
        dequant.set_u16(0x46e, per as u16)?;
        dequant.set_u16(0x47e, (scale_stride * 4) as u16)?;
        let (scale, shift, dequant) = (
            schedule.place(scale.bytes(), 256),
            schedule.place(shift.bytes(), 256),
            schedule.place(dequant.bytes(), 256),
        );
        let (mut code_slots, mut scale_slots, mut out_slots) =
            ([None; MAX_PES], [None; MAX_PES], [None; MAX_PES]);
        for pe in 0..pes {
            let here = used.saturating_sub(64 * pe as u64).min(64);
            if here == 0 {
                continue;
            }
            let first = row + 64 * pe as u64 * per;
            let code = Transfer::new(
                codes.at.offset((first * codes.stride) as i64),
                Address::zero(SLICE_WINDOW + fp4::CODE_SRAM),
            )
            .axis(0, 1, row_codes, row_codes)
            .axis(1, per, codes.stride, row_codes)
            .axis(2, here, per * codes.stride, SLICE_STRIDE);
            code_slots[pe] =
                Some(schedule.descriptor(&code, pe, &mut shared)?);
            let exponents = Transfer::new(
                scales.at.offset((first * scale_stride) as i64),
                Address::zero(SLICE_WINDOW + fp4::SCALE_SRAM),
            )
            .axis(0, 1, span, span)
            .axis(1, here, per * scale_stride, SLICE_STRIDE);
            scale_slots[pe] =
                Some(schedule.descriptor(&exponents, pe, &mut shared)?);
            let out = Transfer::new(
                Address::zero(SLICE_WINDOW + fp4::ROW_SRAM),
                target.at.offset((first * target.stride) as i64),
            )
            .axis(0, 1, 2 * k, 2 * k)
            .axis(1, per, 2 * k, target.stride)
            .axis(2, here, SLICE_STRIDE, per * target.stride);
            out_slots[pe] = Some(schedule.descriptor(&out, pe, &mut shared)?);
        }
        schedule.preamble(page)?;
        schedule.dma(table_slots, 0)?;
        schedule.wait_dma(0);
        schedule.push(
            TucCommand::registers(11, [0, 1, 0, 0], false)?,
            vec![
                Cell::immediate(fp4::TABLE_OPERANDS[0]),
                Cell::immediate(fp4::TABLE_OPERANDS[1]),
            ],
        );
        // The table registers load on context 1: its WAIT
        // stands ahead of the SFR writes behind it, as the
        // supplied mid task's TAB (129) and WAIT 0x23000000
        // (132).
        schedule.push(TucCommand::wait(true, 0, 0), Vec::new());
        schedule.dma(code_slots, 0)?;
        schedule.wait_dma(0);
        schedule.dma(scale_slots, 0)?;
        schedule.wait_dma(0);
        // The exponent and dequantization Mains take Main1, as the supplied
        // mid_tokenwise_moe passes do (EXEC 0x2001002b).
        schedule.load_main_into(1, scale)?;
        // Furiosa mxfp4.py:717,753: PE SETSFR selects signed exponent ranges.
        schedule.set_sfr(0xff_1a30, 8, 0x201)?;
        schedule.exec_main(1, 0x2b);
        schedule.load_main(shift)?;
        schedule.exec(false, 0x2b);
        schedule.push(
            TucCommand::registers(13, [0, 1, 2, 3], false)?,
            vec![
                Cell::immediate((units << 32) | fp4::WORD_SRAM),
                Cell::immediate(vrf_slices),
                Cell::immediate((8 * units) << 16),
                Cell::immediate(0),
            ],
        );
        schedule.push(TucCommand::wait(true, 0, 0), Vec::new());
        schedule.load_main_into(1, dequant)?;
        // EDF PE 0x96ac..0x96d4: SETSFR 0x2111 supplies zero/sign tags to VAU.
        schedule.set_sfr(0xff_1a30, 8, 0x2111)?;
        schedule.exec_main(1, 0x2b);
        schedule.dma(out_slots, 0)?;
        schedule.wait_dma(0);
        row += used * per;
    }
    Ok(())
}

/// How a fused MXFP4 product takes its exponent spans and code rows.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Staging {
    /// The product posts its own; with `Some` it posts the next product's
    /// behind its own dequantization, on tags from `G_EARLY_TAG`.
    Own(Option<Next>),
    /// The product before it posted them on tags from `G_EARLY_TAG`; with
    /// `Some` it posts the next product's past its own passes.
    Posted(Option<Next>),
    /// The product's spans and rows alone, posted on tags from
    /// `G_EARLY_TAG`.
    Stage,
}

/// Where a fused MXFP4 product's staged exponent spans and code rows stand,
/// in bytes past the start of `SCALE_SRAM` and of `CODE_SRAM`, and the
/// first DMA tag of their transfers when another product posts them (two a
/// pass).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) spans: u64,
    pub(crate) codes: u64,
    pub(crate) tag: u64,
}

/// The weights of the next fused MXFP4 product: code rows, exponent spans,
/// channels and columns, the place its spans and rows take, and whether
/// they ride beside this product's (posted behind its first input row)
/// or follow its dequantization (posted behind its first GEMV EXEC).
#[derive(Copy, Clone, Debug)]
pub(crate) struct Next {
    pub(crate) codes: Matrix,
    pub(crate) scales: Matrix,
    pub(crate) channels: u64,
    pub(crate) columns: u64,
    pub(crate) place: Place,
    pub(crate) beside: bool,
}

/// The bytes of slice SRAM a fused MXFP4 product of `channels` weight rows
/// of `columns` codes (`codes` naming their pitch) stages over `pes` fused
/// PEs:
/// its exponent spans in `SCALE_SRAM` (each pass's from a multiple of
/// `G_SPAN_ALIGN`) and its code rows in `CODE_SRAM`, where every pass's
/// stand at once ([`mxfp4_gemv`]), and the bytes of the BF16 rows it
/// dequantizes from `ROW_SRAM`; `None` for any other product.
pub(crate) fn staged_bytes(
    channels: u64,
    columns: u64,
    codes: &Matrix,
    pes: usize,
) -> Option<(u64, u64, u64)> {
    use crate::compiler::native_mxfp4 as fp4;
    use crate::consts::compiler::native_mxfp4::{
        G_PAIRS, G_SPAN_ALIGN, G_STAGED_PASSES, SLICES,
    };
    let (n, k) = (channels, columns);
    let pes64 = pes as u64;
    if k == 0 || pes == 0 || !n.is_multiple_of(pes64) {
        return None;
    }
    let (row_codes, blocks) = (k / 2, k / 32);
    if row_codes == 0 || blocks == 0 || !codes.stride.is_multiple_of(row_codes)
    {
        return None;
    }
    let pitch = codes.stride / row_codes;
    let per_pe = n / pes64;
    let mut slice_rows = per_pe.div_ceil(SLICES).next_multiple_of(8);
    while slice_rows <= per_pe && !per_pe.is_multiple_of(slice_rows) {
        slice_rows += 8;
    }
    let words = fp4::VRF_WORDS.min(fp4::SCALE_BYTES).checked_sub(7)?;
    if slice_rows > per_pe || pitch == 0 || words < blocks {
        return None;
    }
    let rmax =
        ((words / blocks - 1) / pitch + 1).min(fp4::CODE_BYTES / row_codes) / 4
            * 4;
    if rmax < 4 {
        return None;
    }
    let (mut spans, mut passes, mut first_row) = (0, 0, 0);
    while first_row < slice_rows {
        let pass_rows = (slice_rows - first_row).min(rmax);
        spans += (((pass_rows - 1) * pitch + 1) * blocks)
            .next_multiple_of(8)
            .next_multiple_of(G_SPAN_ALIGN);
        passes += 1;
        first_row += pass_rows;
    }
    let code_bytes = slice_rows * row_codes;
    let row_bytes = slice_rows.next_multiple_of(2 * G_PAIRS) * 2 * k;
    (passes <= G_STAGED_PASSES
        && code_bytes <= fp4::CODE_BYTES
        && spans <= fp4::SCALE_BYTES)
        .then_some((spans, code_bytes, row_bytes))
}

/// The pair table of the fused MXFP4 dequantization into every slice's
/// `TABLE_SRAM` on `G_TABLE_TAG`: a step ahead of the product that loads it
/// posts it ([`mxfp4_gemv`] with `held` waits on the tag before its TAB),
/// as the supplied mid task posts its table (DMA_W 123) ahead of its first
/// dequantization Main.
pub(crate) fn mxfp4_table(
    schedule: &mut Schedule,
    pes: usize,
) -> Result<(), String> {
    use crate::compiler::native_mxfp4 as fp4;
    use crate::consts::compiler::native_mxfp4::{G_TABLE_TAG, SLICES};
    if pes == 0 || pes > MAX_PES {
        return Err(String::from("MXFP4 pair table off the fused PEs"));
    }
    let mut shared = BTreeMap::new();
    let page = schedule.place(&sram_page_table(), 256);
    let pair = schedule.place(&fp4::pair_table(), 256);
    let mut slots = [None; MAX_PES];
    for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
        let transfer = Transfer::new(
            Address::descriptor(pair, pe),
            Address::zero(SLICE_WINDOW + fp4::TABLE_SRAM),
        )
        .axis(0, 1, 8, 8)
        .axis(1, SLICES, 8, SLICE_STRIDE);
        *slot = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
    }
    schedule.preamble(page)?;
    schedule.dma(slots, G_TABLE_TAG)
}

/// The exponent spans and code rows of the fused MXFP4 product `next` of
/// `rows` input rows at `next.place` on its tags, behind the commands of a
/// step ahead of it ([`mxfp4_gemv`] with [`Staging::Posted`] waits on the
/// tags), as the supplied mid task posts its expert exponents and codes
/// (DMA_W 566, 575) ahead of its exponent Mains.
pub(crate) fn mxfp4_post(
    schedule: &mut Schedule,
    input: &Matrix,
    next: &Next,
    rows: u64,
    cells: Address,
    pes: usize,
) -> Result<(), String> {
    let page = schedule.place(&sram_page_table(), 256);
    schedule.preamble(page)?;
    mxfp4_gemv(
        schedule,
        input,
        &next.codes,
        &next.scales,
        rows,
        next.channels,
        next.columns,
        cells,
        pes,
        false,
        false,
        Staging::Stage,
        next.place,
        None,
    )
}

/// The fused MXFP4 product of `rows` BF16 input rows (at most
/// `GEMV_MAX_ROWS`) with `channels` MXFP4 weight rows of `columns` codes:
/// the FP32 sum of channel n against input row m lands as the first word of
/// the eight-byte cell `cells + (m·N + n)·8`.
///
/// Fused PE p takes channels p·P.. (P = N/pes), slice s of it the R
/// channels from p·P + s·R (R the least multiple of eight from ⌈P/64⌉ that
/// divides P). Passes of the vector dequantization (the pair table and its
/// table command, the code rows and the exponent span by DMA, the exponent
/// Main, the register-file load, the dequantization Main) commit each
/// slice's BF16 rows to slice SRAM from `ROW_SRAM`, row pitch 2K, and leave
/// them there. The grouped GEMV Main then runs in both Main contexts: for
/// each input row the TRF takes the row from every slice's `G_INPUT_SRAM`,
/// each EXEC multiplies two of the slice's R weight rows (fetch base and
/// commit base set per EXEC), Commit writes each sum as an eight-byte cell from
/// `G_COMMIT_SRAM`, and one DMA a PE moves the slices' cells out. The sums
/// add sixteen-product roots in K order as one FP32 chain. Code rows
/// `pitch` channel rows apart (the code and exponent strides name it) read
/// as consecutive channels. With `table` the first pass loads the pair
/// table into the vector table registers (its DMA into every slice and the
/// TAB); without it the registers hold the table from an earlier product,
/// as the supplied mid task's one TAB serves its dequantization Mains.
/// `staging` names whose transfers bring the spans and rows ([`Staging`]),
/// `place` where they stand ([`Place`]). `riders` (a BF16 product's every
/// panel into the far buffers, [`Prefetch::Far`]) ride the
/// engine beside the first input row, while the product dequantizes and
/// multiplies.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(crate) fn mxfp4_gemv(
    schedule: &mut Schedule,
    input: &Matrix,
    codes: &Matrix,
    scales: &Matrix,
    rows: u64,
    channels: u64,
    columns: u64,
    cells: Address,
    pes: usize,
    table: bool,
    held: bool,
    staging: Staging,
    place: Place,
    riders: Option<&Schedule>,
) -> Result<(), String> {
    use crate::compiler::native_mxfp4 as fp4;
    use crate::consts::compiler::native_mxfp4::{
        G_BLOCK_TRF, G_COMMIT_BYTES, G_COMMIT_SRAM, G_EARLY_PASSES,
        G_INPUT_SRAM, G_PAIRS, G_SPAN_ALIGN, G_SRAM_END, G_STAGED_PASSES,
        G_TABLE_TAG, GEMV_MAX_ROWS, SLICES,
    };
    let (stage, ready) = (
        matches!(staging, Staging::Stage),
        matches!(staging, Staging::Posted(_)),
    );
    let (m, n, k) = (rows, channels, columns);
    let pes64 = pes as u64;
    if m == 0
        || m > GEMV_MAX_ROWS
        || k == 0
        || !k.is_multiple_of(64)
        || 2 * k > fp4::FRAGMENT_BYTES
        || pes == 0
        || pes > MAX_PES
        || n == 0
        || !n.is_multiple_of(pes64)
    {
        return Err(format!(
            "fused MXFP4 product {m}x{n}x{k} off the GEMV geometry"
        ));
    }
    let block = fp4::gemv_block(k)?;
    let (row_codes, blocks) = (k / 2, k / 32);
    if codes.stride == 0
        || !codes.stride.is_multiple_of(row_codes)
        || scales.stride != codes.stride / row_codes * blocks
    {
        return Err(String::from(
            "fused MXFP4 code and exponent rows off one channel pitch",
        ));
    }
    let pitch = codes.stride / row_codes;
    if !codes.bits(0).is_multiple_of(32)
        || !codes.stride.is_multiple_of(32)
        || !scales.bits(0).is_multiple_of(8)
        || !input.bits(0).is_multiple_of(32)
        || (m > 1 && !input.stride.is_multiple_of(32))
        || scales.stride * 4 > 0xffff
    {
        return Err(String::from("fused MXFP4 operands off their alignment"));
    }
    let per_pe = n / pes64;
    let mut slice_rows = per_pe.div_ceil(SLICES).next_multiple_of(8);
    while slice_rows <= per_pe && !per_pe.is_multiple_of(slice_rows) {
        slice_rows += 8;
    }
    if slice_rows > per_pe {
        return Err(format!(
            "fused MXFP4 channels {per_pe} per PE take no slice rows"
        ));
    }
    let slices = per_pe / slice_rows;
    let exec_rows = slice_rows.next_multiple_of(2 * G_PAIRS);
    if 8 * exec_rows + 16 > G_COMMIT_BYTES
        || exec_rows * 2 * k > G_SRAM_END - fp4::ROW_SRAM
    {
        return Err(String::from(
            "fused MXFP4 slice rows exceed the weight or commit area",
        ));
    }
    let words = fp4::VRF_WORDS.min(fp4::SCALE_BYTES) - 7;
    if words < blocks {
        return Err(String::from("MXFP4 exponents exceed the register file"));
    }
    let rmax =
        ((words / blocks - 1) / pitch + 1).min(fp4::CODE_BYTES / row_codes) / 4
            * 4;
    if rmax < 4 {
        return Err(String::from("MXFP4 rows exceed one pass"));
    }
    let mut shared = BTreeMap::new();
    // Dequantization passes: rows r0.. of every slice into ROW_SRAM + r0·2K.
    let mut passes = Vec::new();
    let mut first_row = 0;
    while first_row < slice_rows {
        let pass_rows = (slice_rows - first_row).min(rmax);
        passes.push((first_row, pass_rows));
        first_row += pass_rows;
    }
    let span_of = |pass_rows: u64| {
        (((pass_rows - 1) * pitch + 1) * blocks).next_multiple_of(8)
    };
    // Every pass's exponent span and code rows take places of their own
    // where all of them fit: their transfers start together behind the pair
    // table with the first input row, as the supplied mid task posts its
    // expert exponents and codes ahead of its exponent Mains, and each pass
    // waits on its own tags (exponents 1 + 2p, codes 2 + 2p).
    let places = passes
        .iter()
        .scan(0, |at, &(_, pass_rows)| {
            let place = *at;
            *at += span_of(pass_rows).next_multiple_of(G_SPAN_ALIGN);
            Some(place)
        })
        .collect::<Vec<_>>();
    let staged = passes.len() <= G_STAGED_PASSES
        && slice_rows * row_codes <= fp4::CODE_BYTES
        && passes.iter().zip(&places).all(|(&(_, pass_rows), &place)| {
            place + span_of(pass_rows) <= fp4::SCALE_BYTES
        });
    if (stage || ready) && (!staged || passes.len() > G_EARLY_PASSES) {
        return Err(String::from(
            "fused MXFP4 spans and rows off the early passes",
        ));
    }
    // The spans and rows from their place.
    let span_end =
        places
            .last()
            .zip(passes.last())
            .map_or(0, |(&at, &(_, pass_rows))| {
                at + span_of(pass_rows).next_multiple_of(G_SPAN_ALIGN)
            });
    let far = place.codes >= fp4::CODE_BYTES;
    if staged
        && (fp4::SCALE_SRAM + place.spans + span_end
            > if far {
                G_SRAM_END
            } else {
                fp4::SCALE_SRAM + fp4::SCALE_BYTES
            }
            || fp4::CODE_SRAM + place.codes + slice_rows * row_codes
                > if far {
                    G_SRAM_END
                } else {
                    fp4::CODE_SRAM + fp4::CODE_BYTES
                })
    {
        return Err(String::from(
            "fused MXFP4 spans and rows past their areas",
        ));
    }
    // The exponent tag of pass p, its code tag past it.
    let pass_tag = |index: usize| {
        if stage || ready {
            place.tag + 2 * index as u64
        } else {
            1 + 2 * index as u64
        }
    };
    let input_tag = 1 + 2 * passes.len() as u64;
    // The input row `row` into every slice.
    let feed = |schedule: &mut Schedule,
                shared: &mut BTreeMap<Vec<u8>, BlockId>,
                row: u64|
     -> Result<Slots, String> {
        let mut slots = [None; MAX_PES];
        for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
            let feed = Transfer::new(
                input.at.offset((row * input.stride) as i64),
                Address::zero(SLICE_WINDOW + G_INPUT_SRAM),
            )
            .axis(0, 1, 2 * k, 2 * k)
            .axis(1, slices, 0, SLICE_STRIDE);
            *slot = Some(schedule.descriptor(&feed, pe, shared)?);
        }
        Ok(slots)
    };
    let mut built = Vec::with_capacity(passes.len());
    let mut posts = Vec::with_capacity(passes.len());
    for (index, &(first_row, pass_rows)) in passes.iter().enumerate() {
        let span = span_of(pass_rows);
        let (scale_at, code_at) = if staged {
            (
                fp4::SCALE_SRAM + place.spans + places[index],
                fp4::CODE_SRAM + place.codes + first_row * row_codes,
            )
        } else {
            (fp4::SCALE_SRAM, fp4::CODE_SRAM)
        };
        let (mut code_slots, mut scale_slots) =
            ([None; MAX_PES], [None; MAX_PES]);
        for pe in 0..pes {
            let first = pe as u64 * per_pe + first_row;
            // Code rows of consecutive channels run dense on both sides:
            // fragments of the most rows that divide the pass.
            let run = if codes.stride == row_codes {
                (1..=pass_rows)
                    .rev()
                    .find(|&rows| {
                        pass_rows.is_multiple_of(rows)
                            && rows * row_codes <= fp4::FRAGMENT_BYTES
                    })
                    .unwrap_or(1)
            } else {
                1
            };
            let code = Transfer::new(
                codes.at.offset((first * codes.stride) as i64),
                Address::zero(SLICE_WINDOW + code_at),
            )
            .axis(0, 1, run * row_codes, run * row_codes)
            .axis(1, pass_rows / run, run * codes.stride, run * row_codes)
            .axis(
                2,
                slices,
                slice_rows * codes.stride,
                SLICE_STRIDE,
            );
            code_slots[pe] =
                Some(schedule.descriptor(&code, pe, &mut shared)?);
            let exponents = Transfer::new(
                scales.at.offset((first * scales.stride) as i64),
                Address::zero(SLICE_WINDOW + scale_at),
            )
            .axis(0, 1, span, span)
            .axis(
                1,
                slices,
                slice_rows * scales.stride,
                SLICE_STRIDE,
            );
            scale_slots[pe] =
                Some(schedule.descriptor(&exponents, pe, &mut shared)?);
        }
        if stage {
            posts.push((code_slots, scale_slots));
            continue;
        }
        let mut scale = fp4::scale_main()?;
        scale.set_u32(
            0x18,
            u32::try_from(scale_at).map_err(|_| "MXFP4 exponent area")?,
        )?;
        let flits =
            u16::try_from(span / 8).map_err(|_| "MXFP4 exponent span")?;
        scale.set_u16(0x20, flits)?;
        scale.set_u32(0x50, u32::from(flits))?;
        scale.set_u16(0x110, flits)?;
        let mut shift = fp4::scale_shift_main()?;
        shift.set_u16(0x20, flits)?;
        shift.set_u32(0x50, u32::from(flits))?;
        shift.set_u16(0x110, flits)?;
        let units = span.div_ceil(64);
        let mut dequant = fp4::dequant_main()?;
        let code_flits = pass_rows * k / 64;
        dequant.set_u16(
            0x20,
            u16::try_from(code_flits).map_err(|_| "MXFP4 code flits")?,
        )?;
        dequant.set_u32(
            0x50,
            u32::try_from(8 * code_flits).map_err(|_| "MXFP4 flits")?,
        )?;
        dequant.set_u16(
            0x110,
            u16::try_from(4 * code_flits).map_err(|_| "MXFP4 packets")?,
        )?;
        dequant.set_u16(0x46c, blocks as u16)?;
        dequant.set_u16(0x46e, pass_rows as u16)?;
        dequant.set_u16(0x47e, (scales.stride * 4) as u16)?;
        dequant.set_u32(
            0x108,
            u32::try_from(fp4::ROW_SRAM + first_row * 2 * k)
                .map_err(|_| "MXFP4 row area")?,
        )?;
        dequant.set_u32(
            0x18,
            u32::try_from(code_at).map_err(|_| "MXFP4 code area")?,
        )?;
        let (scale, shift, dequant) = (
            schedule.place(scale.bytes(), 256),
            schedule.place(shift.bytes(), 256),
            schedule.place(dequant.bytes(), 256),
        );
        built.push((units, scale, shift, dequant, code_slots, scale_slots));
    }
    // The spans and rows alone ride the engines on their own tags.
    if stage {
        for (index, (code_slots, scale_slots)) in posts.iter().enumerate() {
            schedule.dma(*scale_slots, pass_tag(index))?;
            schedule.dma(*code_slots, pass_tag(index) + 1)?;
        }
        return Ok(());
    }
    let page = schedule.place(&sram_page_table(), 256);
    let pair = schedule.place(&fp4::pair_table(), 256);
    let gemv = schedule.place(&block, 256);
    let vrf_slices = (4_u64 << 32) | (u64::from((SLICES * pes64).ilog2()) << 8);
    let mut table_slots = [None; MAX_PES];
    for (pe, slot) in table_slots.iter_mut().enumerate().take(pes) {
        let transfer = Transfer::new(
            Address::descriptor(pair, pe),
            Address::zero(SLICE_WINDOW + fp4::TABLE_SRAM),
        )
        .axis(0, 1, 8, 8)
        .axis(1, SLICES, 8, SLICE_STRIDE);
        *slot = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
    }
    // The next product's spans and rows: beside this product's, posted
    // behind its first input row, so they ride the engines through its
    // passes and GEMV, as the supplied mid task posts the next product's
    // codes beside the current dequantization (682); else once the first
    // GEMV EXEC has run, when the dequantization stands done and has left
    // the exponent and code areas.
    let mut early = match staging {
        Staging::Own(next) | Staging::Posted(next) => next,
        Staging::Stage => None,
    };
    let stage_next = |schedule: &mut Schedule, next: Next| {
        mxfp4_gemv(
            schedule,
            input,
            &next.codes,
            &next.scales,
            rows,
            next.channels,
            next.columns,
            cells,
            pes,
            false,
            false,
            Staging::Stage,
            next.place,
            None,
        )
    };
    if staged {
        schedule.preamble(page)?;
        // The pair table lands alone ahead of the spans and rows, or stands
        // posted on its own tag by the step before.
        if table && !held {
            schedule.dma(table_slots, 0)?;
            schedule.wait_dma(0);
        }
        if !ready {
            for (index, (.., code_slots, scale_slots)) in
                built.iter().enumerate()
            {
                schedule.dma(*scale_slots, pass_tag(index))?;
                schedule.dma(*code_slots, pass_tag(index) + 1)?;
            }
        }
        let slots = feed(schedule, &mut shared, 0)?;
        schedule.dma(slots, input_tag)?;
        if let Some(next) = early.filter(|next| next.beside) {
            stage_next(schedule, next)?;
            early = None;
        }
        if let Some(riders) = riders {
            schedule.append(riders)?;
        }
    } else if riders.is_some() {
        return Err(String::from("fused MXFP4 far panels off the staged path"));
    }
    // The passes turn the Main contexts as the supplied tasks do: pass p's
    // exponent and dequantization Mains take context 1 − p mod 2 and its
    // shift Main the other, and each image after the first loads while the
    // EXEC before it runs, its WAIT right before the next EXEC.
    let wait = TucCommand::wait(false, 0, 0);
    let mut posted = false;
    let mut last = 1;
    for (index, (units, scale, shift, dequant, code_slots, scale_slots)) in
        built.into_iter().enumerate()
    {
        let tags = pass_tag(index);
        let (own, other) = if index % 2 == 0 { (1, 0) } else { (0, 1) };
        if index > 0 {
            // Furiosa mxfp4.py:717,753: PE SETSFR selects signed exponent
            // ranges.
            schedule.load_main_into(own, scale)?;
            schedule.set_sfr(0xff_1230 + (own << 11), 8, 0x201)?;
        }
        if std::mem::take(&mut posted) {
            schedule.push(wait, Vec::new());
        }
        if !staged || index > 0 {
            schedule.preamble(page)?;
        }
        if table && index == 0 {
            if held {
                schedule.wait_dma(G_TABLE_TAG);
            } else if !staged {
                schedule.dma(table_slots, 0)?;
                schedule.wait_dma(0);
            }
            schedule.push(
                TucCommand::registers(11, [0, 1, 0, 0], false)?,
                vec![
                    Cell::immediate(fp4::TABLE_OPERANDS[0]),
                    Cell::immediate(fp4::TABLE_OPERANDS[1]),
                ],
            );
            // The table registers load on context 1: its WAIT
            // stands ahead of the SFR writes behind it, as the
            // supplied mid task's TAB (129) and WAIT 0x23000000
            // (132).
            schedule.push(TucCommand::wait(true, 0, 0), Vec::new());
        }
        if staged {
            schedule.wait_dma(tags);
        } else {
            schedule.dma(code_slots, 0)?;
            schedule.wait_dma(0);
            schedule.dma(scale_slots, 0)?;
            schedule.wait_dma(0);
        }
        // The exponent and dequantization Mains of the first pass take
        // Main1, as the supplied mid_tokenwise_moe passes do (EXEC
        // 0x2001002b).
        if index == 0 {
            schedule.load_main_into(own, scale)?;
            schedule.set_sfr(0xff_1230 + (own << 11), 8, 0x201)?;
        }
        schedule.push(TucCommand::execute(false, own as u8, 0x2b), Vec::new());
        schedule.load_main_into(other, shift)?;
        schedule.push(wait, Vec::new());
        schedule
            .push(TucCommand::execute(false, other as u8, 0x2b), Vec::new());
        schedule.load_main_into(own, dequant)?;
        // EDF PE 0x96ac..0x96d4: SETSFR 0x2111 supplies zero/sign tags to VAU.
        schedule.set_sfr(0xff_1230 + (own << 11), 8, 0x2111)?;
        schedule.push(wait, Vec::new());
        schedule.push(
            TucCommand::registers(13, [0, 1, 2, 3], false)?,
            vec![
                Cell::immediate((units << 32) | fp4::WORD_SRAM),
                Cell::immediate(vrf_slices),
                Cell::immediate((8 * units) << 16),
                Cell::immediate(0),
            ],
        );
        schedule.push(TucCommand::wait(true, 0, 0), Vec::new());
        if staged {
            schedule.wait_dma(tags + 1);
        }
        schedule.push(TucCommand::execute(false, own as u8, 0x2b), Vec::new());
        posted = true;
        last = own;
    }
    // The GEMV Main in both Main contexts, the one the last dequantization
    // Main leaves first, and its TRF image.
    let first = 1 - last;
    schedule.load_sfr(0xff_1000 + (first << 11), gemv, 0, MAIN_BYTES as u64)?;
    if std::mem::take(&mut posted) {
        schedule.push(wait, Vec::new());
    }
    schedule.preamble(page)?;
    schedule.load_sfr(0xff_1000 + (last << 11), gemv, 0, MAIN_BYTES as u64)?;
    schedule.load_trf_at(gemv, G_BLOCK_TRF)?;
    // Each input row: the row into every slice, the TRF load, the EXEC pairs
    // over the slice's rows from the context the GEMV image loaded first,
    // each pair's fields set while the pair before it runs, the cells out.
    let wide = slice_rows > 2 * G_PAIRS;
    for row in 0..m {
        let mut gather_slots = [None; MAX_PES];
        for (pe, slot) in gather_slots.iter_mut().enumerate().take(pes) {
            let gather = Transfer::new(
                Address::zero(SLICE_WINDOW + G_COMMIT_SRAM),
                cells.offset(((row * n + pe as u64 * per_pe) * 8) as i64),
            )
            .axis(0, 1, 8 * slice_rows, 8 * slice_rows)
            .axis(1, slices, SLICE_STRIDE, 8 * slice_rows);
            *slot = Some(schedule.descriptor(&gather, pe, &mut shared)?);
        }
        schedule.preamble(page)?;
        if staged && row == 0 {
            schedule.wait_dma(input_tag);
        } else {
            let input_slots = feed(schedule, &mut shared, row)?;
            schedule.dma(input_slots, 0)?;
            schedule.wait_dma(0);
        }
        schedule.exec(true, 0x141);
        let mut block_row = 0;
        while block_row < slice_rows {
            if wide {
                if std::mem::take(&mut posted) {
                    schedule.push(wait, Vec::new());
                }
                schedule.preamble(page)?;
            }
            for group in 0..G_PAIRS {
                let context = (first + group) % 2;
                let pair = block_row + 2 * group;
                // The pairs end with the slice's rows.
                if pair >= slice_rows {
                    break;
                }
                schedule.set_sfr(
                    0xff_1018 + (context << 11),
                    4,
                    fp4::ROW_SRAM + pair * 2 * k,
                )?;
                schedule.set_sfr(
                    0xff_1108 + (context << 11),
                    4,
                    G_COMMIT_SRAM + pair * 8,
                )?;
                // Every supplied task waits on EXEC ID 0 after both Mains.
                if std::mem::take(&mut posted) {
                    schedule.push(wait, Vec::new());
                    if let Some(next) = early.take() {
                        stage_next(schedule, next)?;
                    }
                }
                schedule.push(
                    TucCommand::execute(false, context as u8, 0x27),
                    Vec::new(),
                );
                posted = true;
            }
            block_row += 2 * G_PAIRS;
        }
        if std::mem::take(&mut posted) {
            schedule.push(wait, Vec::new());
        }
        if let Some(next) = early.take() {
            stage_next(schedule, next)?;
        }
        schedule.dma(gather_slots, 0)?;
        schedule.wait_dma(0);
    }
    Ok(())
}

/// BF16 score rows into BF16 probability rows on the vector units, in
/// place: `blocks` blocks of `rows` rows (at most 16) of `run` scores, block
/// j at `scores.at + j·block_stride`, rows `scores.stride` apart. The
/// blocks part evenly over the fused PEs' slices (64 per PE and pass, whole
/// cycles of an added run's rows apiece; a kept pass takes the lead PE's
/// slices), so each PE's engine moves its own rows; the maximum and the
/// exponential sum Mains (EXEC mask `0x20b`) reduce every row into the
/// vector register file, the probability Main (EXEC mask `0x2b`) writes
/// `bf16(exp(x − max) / sum)` over the scores
/// ([`crate::compiler::native_softmax`]'s row Mains). A [`Beside`]
/// transposition rides the one pass, as the supplied attention tasks run
/// their V relayout beside the softmax Mains: its rows enter beside the
/// score rows, its Main follows the probability Main and its rows leave
/// beside the probability rows. An [`Added`] run joins the pass ahead of
/// the maximum Main, as the supplied attention tasks take the mask over the
/// scores ahead of their maximum: the score rows enter at `ADDED_SCORES`,
/// the run's rows at `ADDED_TABLE`, and one alternating-run Main writes
/// their BF16 sums over the block the softmax Mains read. The vector Mains
/// run with every transfer of the pass landed, the order that keeps a
/// vector Main's results. With `keep` the pass hands its rows on in slice
/// SRAM of the lead PE ([`kept_rows`]): the score rows stand at
/// `ADDED_SCORES` already (the gathered rows of a [`stationary`] product
/// whose output stays, their gather in flight on tag 3, which the pass
/// settles beside its own rows), the run's rows enter at `KEPT_TABLE`
/// (apart from the commit area that gather reads), the probabilities stay
/// at `KEPT` and the transposition at `TRANSPOSE_OUT` of slice 0, zero
/// transfers out. A kept pass runs its transposition Main ahead of the
/// WAITs on its score rows and its run's rows, so the transpose engine runs
/// while they land, and its WAIT stands right before the add Main; with
/// `handed` (the `P·V` product past the pass) the pass then posts that
/// product's weight rows into its walk's weight rows on [`HANDED_TAG`]
/// ([`post_stationary_weights`]), so they land while the softmax Mains run.
/// With `ahead` a kept pass finds its transposition run ahead of the
/// product before it ([`transpose_ahead`]) and its run's rows posted on tag
/// 5 ([`post_kept_table`]): it WAITs on those rows and its score rows ahead
/// of the add Main and posts the handed weight rows right before it.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one extent or stride of the score blocks or \
              the transposition and the run beside them, and the callers \
              name every one in place"
)]
pub(crate) fn softmax(
    schedule: &mut Schedule,
    scores: &Matrix,
    rows: u64,
    run: u64,
    blocks: u64,
    block_stride: u64,
    pes: usize,
    beside: Option<&Beside>,
    added: Option<&Added>,
    keep: bool,
    handed: Option<&Product>,
    ahead: bool,
) -> Result<(), String> {
    use crate::compiler::native_softmax as soft;
    if rows == 0
        || rows > soft::VECTOR_HEADS
        || run == 0
        || !run.is_multiple_of(16)
        || run > 4096
    {
        return Err(format!(
            "softmax rows {rows}x{run} off the vector row Mains"
        ));
    }
    if keep && (added.is_none() || blocks > 64) {
        return Err(String::from(
            "a kept softmax pass off one added pass of the lead PE",
        ));
    }
    // The block the Mains read: the probabilities a kept pass leaves; the
    // area the added run's rows enter.
    let block = if keep { soft::KEPT } else { 0 };
    let table_area = if keep {
        soft::KEPT_TABLE
    } else {
        soft::ADDED_TABLE
    };
    let bytes = 2 * run;
    if !scores.bits(0).is_multiple_of(32)
        || (rows > 1 && !scores.stride.is_multiple_of(32))
        || !block_stride.is_multiple_of(32)
    {
        return Err(String::from("softmax rows off 32-byte boundaries"));
    }
    let page = schedule.place(&sram_page_table(), 256);
    let images = schedule
        .place(&soft::decode_probability_images(rows, run, block)?, 256);
    let main = |index: u64| index * soft::DECODE_MAIN_STEP;
    let piece = |index: u64| soft::DECODE_PIECES + 64 * index;
    let frag =
        run_fragment(scores.align | scores.stride | block_stride, bytes)?;
    let mut shared = BTreeMap::new();
    let per_pass = 64 * pes as u64;
    let ahead = keep && ahead;
    let beside = match beside {
        Some(_) if blocks > per_pass => {
            return Err(String::from(
                "a transposition beside a softmax of several passes",
            ));
        }
        Some(_) if ahead => None,
        Some(beside) => Some(transposition(schedule, beside, &mut shared)?),
        None => None,
    };
    // The added run: the bytes of its rows (FP32 beside FP32 score rows,
    // else BF16), their fragment, and the alternating-run Main over the
    // block's 128-element chunks.
    let added = match added {
        Some(added) => {
            let width = if added.wide.is_some() { 4 * run } else { bytes };
            if rows * width > soft::ADDED_BYTES {
                return Err(String::from(
                    "an added run past the softmax pass's areas",
                ));
            }
            if added.share == 0 || !rows.is_multiple_of(added.share) {
                return Err(format!(
                    "an added run shared by {} of {rows} rows",
                    added.share
                ));
            }
            if added.cycle > 0
                && (added.share > 1
                    || !added.cycle.is_multiple_of(rows)
                    || !64_u64.is_multiple_of(added.cycle / rows))
            {
                return Err(format!(
                    "an added run of {} rows a cycle over blocks of {rows}",
                    added.cycle
                ));
            }
            let (first, second, units) = (
                u64::from(soft::ADDED_SCORES),
                u64::from(table_area),
                (rows * run).div_ceil(128),
            );
            let pair = crate::compiler::native_stream::Pair::Add;
            let target = u64::from(block);
            let main = match added.wide {
                Some(_) => {
                    pair_main(pair, first, second, target, units, false)?
                }
                None => pair_main_bf16(pair, first, second, target, units)?,
            };
            let table = added.table;
            Some((
                *added,
                width,
                run_fragment(
                    table.align | table.stride | (rows * table.stride),
                    width,
                )?,
                schedule.place(main.bytes(), 256),
            ))
        }
        None => None,
    };
    let scores_in = if added.is_some() {
        soft::ADDED_SCORES
    } else {
        0
    };
    let mut first = 0;
    // A pass whose rows leave slice SRAM parts its blocks evenly over the
    // fused PEs (whole cycles of an added run's rows apiece), so each PE's
    // engine moves its own share of the rows; a kept pass holds its blocks
    // on the lead PE.
    let unit = match added {
        Some((Added { cycle, .. }, ..)) if cycle > 0 => cycle / rows,
        _ => 1,
    };
    while first < blocks {
        let count = (blocks - first).min(per_pass);
        let spread = if keep {
            64
        } else {
            count.div_ceil(pes as u64).next_multiple_of(unit).min(64)
        };
        let (mut ins, mut outs, mut tables) =
            ([None; MAX_PES], [None; MAX_PES], [None; MAX_PES]);
        for pe in 0..pes {
            let here = count.saturating_sub(spread * pe as u64).min(spread);
            if here == 0 {
                continue;
            }
            let block = first + spread * pe as u64;
            let at = scores.at.offset((block * block_stride) as i64);
            // The score rows: the FP32 rows beside an FP32 run, else the
            // BF16 rows the probabilities overwrite.
            let (from, stride, step, width, width_frag) = match added {
                Some((
                    Added {
                        wide: Some(wide), ..
                    },
                    width,
                    _,
                    _,
                )) => (
                    wide.at.offset((block * rows * wide.stride) as i64),
                    wide.stride,
                    rows * wide.stride,
                    width,
                    run_fragment(
                        wide.align | wide.stride | (rows * wide.stride),
                        width,
                    )?,
                ),
                _ => (at, scores.stride, block_stride, bytes, frag),
            };
            let into = Transfer::new(
                from,
                Address::zero(SLICE_WINDOW + u64::from(scores_in)),
            )
            .fragments(width_frag, width)
            .axis(2, rows, stride, width)
            .axis(3, here, step, SLICE_STRIDE);
            if !keep {
                ins[pe] = Some(schedule.descriptor(&into, pe, &mut shared)?);
            }
            if let Some((
                Added {
                    table,
                    share,
                    cycle,
                    ..
                },
                width,
                table_frag,
                _,
            )) = added.filter(|_| !ahead)
            {
                let from = table
                    .at
                    .offset((block * rows / share * table.stride) as i64);
                let to = Address::zero(SLICE_WINDOW + u64::from(table_area));
                // Rows that share one table row read it `share` times over
                // (a source stride of 0); a cycle of table rows starts over
                // every `cycle / rows` blocks (a source stride of 0).
                let into = if cycle > 0 {
                    let per = cycle / rows;
                    if !here.is_multiple_of(per) {
                        return Err(format!(
                            "{here} blocks off a cycle of {per} blocks"
                        ));
                    }
                    Transfer::new(table.at, to)
                        .fragments(table_frag, width)
                        .axis(2, rows, table.stride, width)
                        .axis(3, per, rows * table.stride, SLICE_STRIDE)
                        .axis(4, here / per, 0, per * SLICE_STRIDE)
                } else if share > 1 {
                    Transfer::new(from, to)
                        .fragments(table_frag, width)
                        .axis(2, share, 0, width)
                        .axis(3, rows / share, table.stride, share * width)
                        .axis(
                            4,
                            here,
                            rows / share * table.stride,
                            SLICE_STRIDE,
                        )
                } else {
                    Transfer::new(from, to)
                        .fragments(table_frag, width)
                        .axis(2, rows, table.stride, width)
                        .axis(3, here, rows * table.stride, SLICE_STRIDE)
                };
                tables[pe] =
                    Some(schedule.descriptor(&into, pe, &mut shared)?);
            }
            let out = Transfer::new(Address::zero(SLICE_WINDOW), at)
                .fragments(frag, bytes)
                .axis(2, rows, bytes, scores.stride)
                .axis(3, here, SLICE_STRIDE, block_stride);
            if !keep {
                outs[pe] = Some(schedule.descriptor(&out, pe, &mut shared)?);
            }
        }
        schedule.preamble(page)?;
        if !keep {
            schedule.dma(ins, 0)?;
        }
        // The added run's rows on tag 5 and the transposition's rows on tag
        // 4 beside the score rows (a kept pass: beside the gather of its
        // score rows on tag 3), all in ahead of the Mains.
        if added.is_some() && !ahead {
            schedule.dma(tables, 5)?;
        }
        if let Some((_, Some(into), _)) = beside {
            let mut slots = [None; MAX_PES];
            slots[0] = Some(into);
            schedule.dma(slots, 4)?;
        }
        if beside.is_some_and(|(_, into, _)| into.is_some()) {
            schedule.wait_dma(4);
        }
        // A kept pass runs its transposition Main ahead of the WAITs on its
        // score rows and its run's rows, so the transpose engine runs while
        // they land, as the supplied attention task runs its V relayout
        // beside the transfers ahead of its softmax Mains.
        let running = keep && beside.is_some();
        if let Some((main, _, _)) = beside.filter(|_| running) {
            schedule.load_main(main)?;
            schedule.push(TucCommand::execute(false, 0, 0x33), Vec::new());
        }
        if keep && first == 0 {
            schedule.wait_dma(3);
        }
        if added.is_some() {
            schedule.wait_dma(5);
        }
        if !keep {
            schedule.wait_dma(0);
        }
        // The score rows plus the added run's rows, rounded to BF16, over the
        // block the softmax Mains read.
        let pieces = |schedule: &mut Schedule, row: u64| {
            for (sfr, part) in [
                (0xff_0100_u64, 0_u64),
                (0xff_0140, 0),
                (0xff_0180, row),
                (0xff_01c0, 0),
            ] {
                schedule.load_sfr(sfr, images, piece(part), 64)?;
            }
            Ok::<(), String>(())
        };
        // The maximum Main's Sub pieces load while the add Main runs, as the
        // supplied attention task loads the next Sub pieces while the Main
        // ahead of them runs.
        if let Some((_, _, _, add)) = added {
            schedule.load_main(add)?;
            schedule.set_sfr(
                0xff_1230,
                8,
                crate::compiler::native_stream::BRANCH_COUNT16,
            )?;
            // The transposition's WAIT right before the add Main, then its
            // rows into the `P·V` walk's weight rows while the softmax Mains
            // run.
            if running || ahead {
                if running {
                    schedule.push(TucCommand::wait(false, 0, 0), Vec::new());
                }
                if let Some(product) = handed {
                    post_stationary_weights(schedule, product, HANDED_TAG)?;
                }
            }
            schedule.push(TucCommand::execute(false, 0, 0x2b), Vec::new());
            pieces(schedule, 1)?;
            // The maximum Main's image loads while the add Main runs.
            schedule.load_main_at(images, main(0))?;
            schedule.push(TucCommand::wait(false, 0, 0), Vec::new());
        } else {
            pieces(schedule, 1)?;
            schedule.load_main_at(images, main(0))?;
        }
        // The exponential-sum Main's image loads while the maximum Main runs
        // and its Sub pieces past that Main, which reads its own, as the
        // supplied attention task loads the next image while the EXEC ahead
        // of it runs and the next Sub pieces past a WAIT on it.
        if std::mem::take(&mut schedule.running) {
            schedule.push(TucCommand::wait(false, 0, 0), Vec::new());
        }
        schedule.push(TucCommand::execute(false, 0, 0x20b), Vec::new());
        schedule.load_main_at(images, main(1))?;
        schedule.push(TucCommand::wait(false, 0, 0), Vec::new());
        pieces(schedule, 2)?;
        schedule.exec(false, 0x20b);
        schedule.load_main_at(images, main(2))?;
        schedule.exec(false, 0x2b);
        // The transposition Main past the probability Main (a kept pass
        // ran it ahead), then its rows out beside the probability rows.
        if let Some((main, _, _)) = beside.filter(|_| !running) {
            schedule.load_main(main)?;
            schedule.exec(false, 0x33);
        }
        if !keep {
            schedule.dma(outs, 0)?;
            if let Some((_, _, outof)) = beside {
                let mut slots = [None; MAX_PES];
                slots[0] = Some(outof);
                schedule.dma(slots, 4)?;
                schedule.wait_dma(4);
            }
            schedule.wait_dma(0);
        }
        first += count;
    }
    Ok(())
}

/// The slice SRAM rows of the lead PE a [`softmax`] pass with `keep` and the
/// [`stationary`] products around it hand on: the score rows at
/// `ADDED_SCORES` (the gathered rows of the product before it, row r in
/// slice r), the probability rows at `KEPT` (row r in slice r) and the
/// transposition's rows at `TRANSPOSE_OUT` of slice 0 (`2·transposed`
/// bytes apart), or `None` where `rows` score rows of `run` scores over a
/// product of `columns` columns, `transposed` value rows of `values`
/// values and the `P·V` input rows below the upper weight buffer
/// (`RING_HIGH`) leave those areas.
pub(crate) fn kept_rows(
    rows: u64,
    run: u64,
    columns: u64,
    transposed: u64,
    values: u64,
) -> Option<[Matrix; 3]> {
    use crate::compiler::native_softmax as soft;
    let fits = (1..=64).contains(&rows)
        && run.is_multiple_of(16)
        && run <= 64 * 16
        && 4 * run <= soft::ADDED_BYTES
        && stationary::admits(columns)
        && stationary::admits(transposed)
        && values.is_multiple_of(16)
        && values <= 64 * 16
        && transposed.is_multiple_of(4)
        && (2 * values).is_multiple_of(32)
        && transposed * 2 * values <= soft::TRANSPOSE_BYTES
        && rows * 2 * transposed <= RING_HIGH - u64::from(stationary::INPUT);
    fits.then(|| {
        [
            Matrix::of(
                Address::zero(SLICE_WINDOW + u64::from(soft::ADDED_SCORES)),
                SLICE_STRIDE,
            ),
            Matrix::of(
                Address::zero(SLICE_WINDOW + u64::from(soft::KEPT)),
                SLICE_STRIDE,
            ),
            Matrix::of(
                Address::zero(SLICE_WINDOW + u64::from(soft::TRANSPOSE_OUT)),
                2 * transposed,
            ),
        ]
    })
}

/// The rows of an additive run [`softmax`] adds to its score rows ahead of
/// the maximum Main: score row r of block j takes the run's row
/// `table.at + (⌊(j·rows + r) / share⌋ mod cycle)·table.stride` (a stride
/// of 0: one run for every row; `share` rows, a divisor of the block's
/// rows, read one table row; a `cycle` of 0 runs the table rows on, else a
/// multiple of the block's rows whose blocks divide 64 starts them over).
/// With `wide` the score rows are FP32 rows there (block j from
/// `wide.at + j·rows·wide.stride`) and the run FP32, else both BF16 (the
/// pass's own score rows); the sums take the BF16 cast.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Added {
    pub(crate) wide: Option<Matrix>,
    pub(crate) table: Matrix,
    pub(crate) share: u64,
    pub(crate) cycle: u64,
}

/// BF16 rows for the vector unit's transpose engine ([`transpose_rows`]):
/// `rows` rows of `row_bytes` bytes at `values`, their transpose into `out`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Beside {
    pub(crate) values: Matrix,
    pub(crate) rows: u64,
    pub(crate) row_bytes: u64,
    pub(crate) out: Matrix,
}

/// The transpose engine's Main of a [`Beside`] transposition and its two
/// transfers on the lead PE: the rows into slice 0 (none where they stand
/// at `TRANSPOSE_IN` of slice 0 already), the transpose out.
fn transposition(
    schedule: &mut Schedule,
    beside: &Beside,
    shared: &mut BTreeMap<Vec<u8>, BlockId>,
) -> Result<(BlockId, Option<BlockId>, BlockId), String> {
    use crate::compiler::native_softmax as soft;
    let Beside {
        values,
        rows,
        row_bytes,
        out,
    } = *beside;
    let width = 2 * rows;
    if rows == 0
        || !rows.is_multiple_of(4)
        || !row_bytes.is_multiple_of(32)
        || rows * row_bytes > soft::TRANSPOSE_BYTES
        || row_bytes / 2 * width > soft::TRANSPOSE_BYTES
    {
        return Err(format!(
            "transposition of {rows} rows of {row_bytes} bytes off the transpose engine"
        ));
    }
    let frag = fragment(values.align | values.stride, row_bytes)?;
    let image = soft::transpose_images(
        rows,
        row_bytes,
        soft::TRANSPOSE_IN,
        soft::TRANSPOSE_OUT,
    )?;
    let main = schedule.place(image.bytes(), 256);
    let area = Address::zero(SLICE_WINDOW + u64::from(soft::TRANSPOSE_IN));
    let placed = values.at == area && values.stride == row_bytes;
    let into = Transfer::new(values.at, area)
        .fragments(frag, row_bytes)
        .axis(2, rows, values.stride, row_bytes);
    let outof = Transfer::new(
        Address::zero(SLICE_WINDOW + u64::from(soft::TRANSPOSE_OUT)),
        out.at,
    )
    .fragments(store_fragment(out.align | out.stride, width), width)
    .axis(2, row_bytes / 2, width, out.stride);
    Ok((
        main,
        if placed {
            None
        } else {
            Some(schedule.descriptor(&into, 0, shared)?)
        },
        schedule.descriptor(&outof, 0, shared)?,
    ))
}

/// BF16 rows into their transpose on the vector unit's transpose engine
/// (EXEC mask `0x33`, route 12), as the supplied attention tasks relayout
/// their values: `rows` rows (a multiple of four) of `row_bytes` bytes (a
/// multiple of 32) at `values` into slice 0 of the lead PE, and the
/// transpose (`row_bytes / 2` rows of `2·rows` bytes,
/// [`crate::compiler::native_softmax::transpose_images`]) out into `out`.
pub(crate) fn transpose_rows(
    schedule: &mut Schedule,
    values: &Matrix,
    rows: u64,
    row_bytes: u64,
    out: &Matrix,
) -> Result<(), String> {
    let mut shared = BTreeMap::new();
    let (main, into, outof) = transposition(
        schedule,
        &Beside {
            values: *values,
            rows,
            row_bytes,
            out: *out,
        },
        &mut shared,
    )?;
    let page = schedule.place(&sram_page_table(), 256);
    let mut slots = [None; MAX_PES];
    slots[0] = into;
    schedule.preamble(page)?;
    if into.is_some() {
        schedule.dma(slots, 0)?;
        schedule.wait_dma(0);
    }
    schedule.load_main(main)?;
    schedule.exec(false, 0x33);
    slots[0] = Some(outof);
    schedule.dma(slots, 0)?;
    schedule.wait_dma(0);
    Ok(())
}

/// The transposition Main of a kept [`softmax`] pass ahead of the product
/// before that pass: `rows` BF16 rows of `row_bytes` bytes standing at
/// `TRANSPOSE_IN` of slice 0 of the lead PE ([`placed_values`]) into their
/// transpose at `TRANSPOSE_OUT` on the vector unit's transpose engine (EXEC
/// mask `0x33`, route 12), its EXEC left running while the product's
/// operands land and its TRF load runs, as the supplied attention task runs
/// its relayout Mains ahead of its `Q·Kᵀ` pass and a TRF load beside a
/// running Main; the next Main EXEC WAITs for it first, and the pass then
/// takes `ahead`.
pub(crate) fn transpose_ahead(
    schedule: &mut Schedule,
    beside: &Beside,
) -> Result<(), String> {
    let mut shared = BTreeMap::new();
    let (main, into, _) = transposition(schedule, beside, &mut shared)?;
    if into.is_some() {
        return Err(String::from(
            "a transposition ahead of rows off the transposition input",
        ));
    }
    schedule.load_main(main)?;
    schedule.push(TucCommand::execute(false, 0, 0x33), Vec::new());
    schedule.running = true;
    Ok(())
}

/// The added run's rows of a kept [`softmax`] pass (`blocks` blocks of
/// `rows` score rows of `run` BF16 scores, one table row a score row or one
/// run for every row) into `KEPT_TABLE` of the lead PE's slices on tag 5
/// ahead of the product before that pass, as the pass posts them; the pass
/// then takes `ahead` and WAITs on tag 5 ahead of its add Main.
pub(crate) fn post_kept_table(
    schedule: &mut Schedule,
    added: &Added,
    rows: u64,
    run: u64,
    blocks: u64,
) -> Result<(), String> {
    use crate::compiler::native_softmax as soft;
    let Added {
        wide,
        table,
        share,
        cycle,
    } = *added;
    if wide.is_some() || share != 1 || cycle != 0 || blocks > 64 {
        return Err(String::from("a kept table off one BF16 row a score row"));
    }
    let width = 2 * run;
    let table_frag = run_fragment(
        table.align | table.stride | (rows * table.stride),
        width,
    )?;
    let to = Address::zero(SLICE_WINDOW + u64::from(soft::KEPT_TABLE));
    let into = Transfer::new(table.at, to)
        .fragments(table_frag, width)
        .axis(2, rows, table.stride, width)
        .axis(3, blocks, rows * table.stride, SLICE_STRIDE);
    let mut slots = [None; MAX_PES];
    slots[0] = Some(schedule.descriptor(&into, 0, &mut BTreeMap::new())?);
    schedule.dma(slots, 5)
}

/// Non-overlapping patches into rows: per batch point the patch at
/// `(py, px)` becomes row `py·OW + px` of `target`, `channels·kh·kw` BF16
/// elements in `(c, ky, kx)` order (`kh = 1` and `oh = 1` for one spatial
/// axis). `source` is the batch point's `[C, H, W]` with unit stride along
/// W and `y_stride`, `c_stride` elements; one tensor DMA per batch point
/// moves runs of `kw` elements, the channels spread over the fused PEs.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
pub(crate) fn patches(
    schedule: &mut Schedule,
    source: Address,
    channels: u64,
    (c_stride, y_stride): (u64, u64),
    (kh, kw): (u64, u64),
    (oh, ow): (u64, u64),
    target: &Matrix,
    pes: usize,
) -> Result<(), String> {
    let k = channels * kh * kw;
    if target.stride < 2 * k || !target.stride.is_multiple_of(32) {
        return Err(String::from("patch rows off their pitch"));
    }
    let mut shared = BTreeMap::new();
    let mut slots = [None; MAX_PES];
    let per = channels.div_ceil(pes as u64);
    for (pe, slot) in slots.iter_mut().enumerate().take(pes) {
        let first = pe as u64 * per;
        if first >= channels {
            continue;
        }
        let count = per.min(channels - first);
        let transfer = Transfer::new(
            source.offset((2 * first * c_stride) as i64),
            target.at.offset((2 * first * kh * kw) as i64),
        )
        .axis(0, 1, 2 * kw, 2 * kw)
        .axis(1, ow, 2 * kw, target.stride)
        .axis(2, oh, 2 * kh * y_stride, ow * target.stride)
        .axis(3, kh, 2 * y_stride, 2 * kw)
        .axis(4, count, 2 * c_stride, 2 * kh * kw);
        *slot = Some(schedule.descriptor(&transfer, pe, &mut shared)?);
    }
    schedule.dma(slots, 0)?;
    schedule.wait_dma(0);
    Ok(())
}

/// One slot of a combination: its FP32 row of the product, the bias run it
/// adds (FP32 when `wide`, else BF16) and the 256-byte pattern of the weight
/// it takes.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct Slot {
    pub(crate) row: Address,
    pub(crate) bias: Option<(Address, bool)>,
    pub(crate) weight: Option<Address>,
}

/// Slot rows into output rows on the vector units: per slot `(row + bias) ·
/// weight`, the slots summed in slot order into `outputs[0]` (`sum`), or
/// each slot into `outputs[s]`. Each slice of the fused PEs holds one
/// 128-element chunk of the N channels: the chunks of a slot's row, bias and
/// weight pattern arrive by one transfer per PE, the pair Mains add,
/// multiply and sum, and the last step of an output rounds to `element`.
pub(crate) fn combine(
    schedule: &mut Schedule,
    slots: &[Slot],
    channels: u64,
    outputs: &[Address],
    sum: bool,
    element: MatrixOutput,
    pes: usize,
) -> Result<(), String> {
    use crate::compiler::native_stream::Pair;
    let chunks = channels.div_ceil(128);
    if chunks > 64 * pes as u64 {
        return Err(format!("{channels} channels exceed one chunk a slice"));
    }
    if !channels.is_multiple_of(16) {
        return Err(format!("{channels} channels off whole flits"));
    }
    let table = schedule.place(&sram_page_table(), 256);
    let mut shared = BTreeMap::new();
    let out_bytes = element_bytes(element);
    let wide_out = element == MatrixOutput::F32;
    // Chunk c of a run of `bytes`-byte elements into (or out of) slice c of
    // the PE's slices at `offset`; the row's last chunk moves its own
    // channels.
    let spread =
        |schedule: &mut Schedule,
         shared: &mut BTreeMap<Vec<u8>, BlockId>,
         run: Address,
         bytes: u64,
         offset: u64,
         into: bool|
         -> Result<(), String> {
            let chunk = 128 * bytes;
            let (mut whole_slots, mut tail_slots) =
                ([None; MAX_PES], [None; MAX_PES]);
            for pe in 0..pes {
                let first = 64 * pe as u64;
                if first >= chunks {
                    continue;
                }
                let here = (chunks - first).min(64);
                let whole = if first + here == chunks
                    && !channels.is_multiple_of(128)
                {
                    here - 1
                } else {
                    here
                };
                let at = run.offset((first * chunk) as i64);
                let slice = Address::zero(SLICE_WINDOW + offset);
                if whole > 0 {
                    let transfer =
                        if into {
                            Transfer::new(at, slice)
                                .axis(0, 1, chunk, chunk)
                                .axis(1, whole, chunk, SLICE_STRIDE)
                        } else {
                            Transfer::new(slice, at)
                                .axis(0, 1, chunk, chunk)
                                .axis(1, whole, SLICE_STRIDE, chunk)
                        };
                    whole_slots[pe] =
                        Some(schedule.descriptor(&transfer, pe, shared)?);
                }
                if whole < here {
                    let rest = (channels % 128) * bytes;
                    let at = at.offset((whole * chunk) as i64);
                    let frag = store_fragment(at.align() | rest, rest);
                    let slice = Address::zero(
                        SLICE_WINDOW + whole * SLICE_STRIDE + offset,
                    );
                    let transfer = if into {
                        Transfer::new(at, slice)
                    } else {
                        Transfer::new(slice, at)
                    }
                    .fragments(frag, rest);
                    tail_slots[pe] =
                        Some(schedule.descriptor(&transfer, pe, shared)?);
                }
            }
            schedule.dma(whole_slots, 8)?;
            if tail_slots.iter().any(Option::is_some) {
                schedule.dma(tail_slots, 9)?;
            }
            schedule.wait_dma(8);
            schedule.wait_dma(9);
            Ok(())
        };
    let pair = |schedule: &mut Schedule,
                pair: Pair,
                first: u64,
                second: u64,
                target: u64,
                wide: bool|
     -> Result<(), String> {
        let main = schedule.place(
            pair_main(pair, first, second, target, 1, wide)?.bytes(),
            256,
        );
        schedule.load_main(main)?;
        schedule.set_sfr(
            0xff_1230,
            8,
            crate::compiler::native_stream::BRANCH_COUNT16,
        )?;
        schedule.exec(false, 0x2b);
        Ok(())
    };
    schedule.preamble(table)?;
    let mut running: Option<u64> = None;
    for (index, slot) in slots.iter().enumerate() {
        let writes = !sum || index + 1 == slots.len();
        let adds = sum && index > 0;
        let mut left = usize::from(slot.bias.is_some())
            + usize::from(slot.weight.is_some())
            + usize::from(adds);
        if left == 0 && !(sum && index == 0 && !writes) {
            return Err(String::from("a slot of no steps"));
        }
        // A first slot of no steps is the running sum itself.
        let start = if left == 0 {
            COMBINE_SUMS[0]
        } else {
            COMBINE_ROW
        };
        spread(schedule, &mut shared, slot.row, 4, start, true)?;
        let mut value = start;
        let mut step = 0;
        // The target of the next step: the output, a running sum, a step area.
        let mut target =
            |left: usize, value: u64, running: Option<u64>| -> (u64, bool) {
                if left == 0 && writes {
                    return (COMBINE_OUT, wide_out);
                }
                if left == 0 {
                    return (
                        if running == Some(COMBINE_SUMS[0]) {
                            COMBINE_SUMS[1]
                        } else {
                            COMBINE_SUMS[0]
                        },
                        true,
                    );
                }
                step += 1;
                let area = COMBINE_STEPS[step % 2];
                (
                    if area == value {
                        COMBINE_STEPS[(step + 1) % 2]
                    } else {
                        area
                    },
                    true,
                )
            };
        if let Some((bias, wide)) = slot.bias {
            spread(
                schedule,
                &mut shared,
                bias,
                if wide { 4 } else { 2 },
                if wide { COMBINE_BIAS } else { COMBINE_STAGE },
                true,
            )?;
            if !wide {
                let main = schedule.place(
                    widen_main(COMBINE_STAGE, COMBINE_BIAS, 1)?.bytes(),
                    256,
                );
                schedule.load_main(main)?;
                schedule.exec(false, 0x2b);
            }
            left -= 1;
            let (to, wide) = target(left, value, running);
            pair(schedule, Pair::Add, value, COMBINE_BIAS, to, wide)?;
            value = to;
        }
        if let Some(pattern) = slot.weight {
            let mut transfers = [None; MAX_PES];
            for (pe, slot) in transfers.iter_mut().enumerate().take(pes) {
                let transfer = Transfer::new(
                    pattern,
                    Address::zero(SLICE_WINDOW + COMBINE_WEIGHT),
                )
                .axis(0, 1, 256, 256)
                .axis(1, 2, 0, 256)
                .axis(2, 64, 0, SLICE_STRIDE);
                *slot =
                    Some(schedule.descriptor(&transfer, pe, &mut shared)?);
            }
            schedule.dma(transfers, 8)?;
            schedule.wait_dma(8);
            left -= 1;
            let (to, wide) = target(left, value, running);
            pair(schedule, Pair::Mul, value, COMBINE_WEIGHT, to, wide)?;
            value = to;
        }
        if adds {
            let previous = running.ok_or("running sum")?;
            left -= 1;
            let (to, wide) = target(left, value, running);
            pair(schedule, Pair::Add, previous, value, to, wide)?;
            value = to;
        }
        if writes {
            spread(
                schedule,
                &mut shared,
                outputs[if sum { 0 } else { index }],
                out_bytes,
                COMBINE_OUT,
                false,
            )?;
        } else {
            running = Some(value);
        }
    }
    Ok(())
}

/// Slice SRAM offset of the K-group Commit packets.
const fn cross_slice_commit() -> u64 {
    stationary::COMMIT as u64
}
