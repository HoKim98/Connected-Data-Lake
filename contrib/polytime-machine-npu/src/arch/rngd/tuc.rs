//! The Tensor Unit Controller command set: the command word of each command,
//! the operand cells the commands read, the direct memory access descriptor
//! and the batch entry the core streams into the command ring.
//!
//! Each command word holds the opcode in bits 31:25. An operand command names
//! up to four operand cells of six bits each from bit 24 downward with the
//! Option bit at bit 0, and an immediate command holds its fields in the same
//! bits. Every word and every cell is little endian.

use ::alloc::vec::Vec;

use crate::consts::{
    AXES, BATCH_CELL_SHIFT, BATCH_CELLS, BATCH_COMMANDS, BATCH_HALF_SHIFT,
    CELL_SHIFTS, CELLS, CONTEXT_SHIFT, DESCRIPTOR_ACCESSES, DESCRIPTOR_ADDRESS,
    DESCRIPTOR_BYTES, DESCRIPTOR_DESTINATION, DESCRIPTOR_DESTINATION_LIMITS,
    DESCRIPTOR_DESTINATION_STRIDES, DESCRIPTOR_ENTRIES, DESCRIPTOR_SELECTOR,
    DESCRIPTOR_SOURCE, DESCRIPTOR_SOURCE_LIMITS, DESCRIPTOR_SOURCE_STRIDES,
    DMA_DESTINATION_OFFSET, DMA_DIRECT, DMA_IDLE, DMA_SOURCE_OFFSET, ENTRIES,
    IDENTIFIER_SHIFT, IMMEDIATE, LENGTH_SHIFT, LOCAL_ADDRESS, MASK_COMBINED,
    MASK_PRODUCT, MASK_PRODUCT_EPILOGUE, MASK_PRODUCT_ROUTE,
    MASK_REGISTER_FILE_LOAD, MASK_REGISTER_LOAD, MASK_REGROUPING, MASK_ROUTE,
    MASK_STATISTIC, MASK_VECTOR, OPCODE_DMA, OPCODE_FILE, OPCODE_IMMEDIATE,
    OPCODE_INTERRUPT, OPCODE_LOAD, OPCODE_SET, OPCODE_SHIFT, OPCODE_START,
    OPCODE_TABLE, OPCODE_WAIT, SELECTOR_START, SELECTOR_TAG, TAG_SHIFT, TAGS,
};

/// One command of the set with the fields of its command word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Command {
    /// Writes the 19-bit `value` into the register the Register Address
    /// operand in `cell` names.
    SetRegisterImmediate { cell: u8, value: u32 },
    /// Writes the Value operand in `value` into the registers the Register
    /// Address operand in `address` names.
    SetRegister { value: u8, address: u8 },
    /// Copies the image the Register Block operand in `cell` names into the
    /// registers of the block.
    LoadRegisters { cell: u8 },
    /// Runs the units of a form over the image its start identifier names.
    Start(Start),
    /// Holds the ring up to the end of the named work.
    Wait(Selector),
    /// Posts an event to the event ring of the processing element.
    Interrupt,
    /// Runs the transfer of each operand slot on the engine of the slot: the
    /// descriptor pointer in each cell, or an idle slot.
    DirectMemoryAccess { cells: [u8; 4] },
    /// Fills the table registers of the vector unit on context 1 from the
    /// table the two Value operands in `cells` name: opcode 11 of the
    /// official mid_tokenwise_moe tasks, ahead of their dequantization
    /// Mains.
    Table { cells: [u8; 2] },
    /// Loads the vector register file on context 1 from slice SRAM as the
    /// four Value operands in `cells` name: opcode 13 of the official
    /// mid_tokenwise_moe tasks, the exponent words of the MXFP4 blocks.
    FileLoad { cells: [u8; 4] },
}

/// One Start: the form of its units and the start identifier, which names
/// the Main image of its context.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Start {
    pub(crate) form: Form,
    pub(crate) main: u8,
}

/// The work a Wait command names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Selector {
    /// The end of a Start.
    #[cfg_attr(
        not(feature = "linux"),
        expect(
            dead_code,
            reason = "the Starts of the engines run on the card session alone"
        )
    )]
    Start(Start),
    /// The end of the transfer of a tag.
    Tag(u8),
}

/// The Start forms of the row operations, by the unit mask of each.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
#[expect(
    dead_code,
    reason = "the command set stands whole, each entry for the stage rows that take it"
)]
pub(crate) enum Form {
    Product = MASK_PRODUCT,
    Vector = MASK_VECTOR,
    ProductEpilogue = MASK_PRODUCT_EPILOGUE,
    Statistic = MASK_STATISTIC,
    ProductRoute = MASK_PRODUCT_ROUTE,
    Regrouping = MASK_REGROUPING,
    Route = MASK_ROUTE,
    Combined = MASK_COMBINED,
    RegisterLoad = MASK_REGISTER_LOAD,
    RegisterFileLoad = MASK_REGISTER_FILE_LOAD,
}

/// The operand forms of an operand cell.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "linux"),
    expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )
)]
pub(crate) enum Operand {
    /// The value of 1 to 8 bytes a Set Register command writes.
    Value(u64),
    /// The width in bytes and the address of the written registers.
    RegisterAddress { width: u32, address: u32 },
    /// The first register, the count of 8-byte units and the local memory
    /// address of an image.
    RegisterBlock { address: u32, units: u8, local: u32 },
    /// The descriptor of a transfer at a 256-byte boundary with the tag of
    /// the transfer.
    DescriptorPointer { tag: u8, address: u64 },
    /// The operand slot of an engine that moves zero bytes.
    Idle,
}

/// The addressing mode of a transfer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(
    not(feature = "linux"),
    expect(
        dead_code,
        reason = "the offset modes serve the take rows of the card session"
    )
)]
pub(crate) enum Mode {
    /// The shape alone places every fragment.
    #[default]
    Direct = DMA_DIRECT,
    /// The index entries offset each fragment of the source.
    SourceOffset = DMA_SOURCE_OFFSET,
    /// The index entries offset each fragment of the destination.
    DestinationOffset = DMA_DESTINATION_OFFSET,
}

/// One side of a transfer: the address of its first byte and the eight
/// limits and byte strides of its shape, the first axis first.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Side {
    pub(crate) address: u64,
    pub(crate) limits: [u16; AXES],
    pub(crate) strides: [u32; AXES],
}

/// A direct memory access descriptor of 256 bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Descriptor {
    pub(crate) mode: Mode,
    /// The Index Selector: the selected axis in bits 02:00 and the list form
    /// in bit 08.
    pub(crate) selector: u16,
    /// The count of index accesses of the transfer.
    pub(crate) accesses: u32,
    pub(crate) source: Side,
    pub(crate) destination: Side,
    /// The index entries: signed byte offsets inline, or the places of the
    /// index lists.
    pub(crate) entries: [i32; ENTRIES],
}

/// One batch of a schedule: the half of the operand cells it takes, its
/// operand cells and its command words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) half: bool,
    pub(crate) cells: Vec<u64>,
    pub(crate) commands: Vec<u32>,
}

impl Command {
    /// Answers the command word.
    pub(crate) const fn word(self) -> u32 {
        match self {
            Self::SetRegisterImmediate { cell, value } => {
                (OPCODE_IMMEDIATE << OPCODE_SHIFT)
                    | ((cell as u32) << CELL_SHIFTS[0])
                    | (value & IMMEDIATE)
            }
            Self::SetRegister { value, address } => {
                self::cells(OPCODE_SET, [value, address, 0, 0])
            }
            Self::LoadRegisters { cell } => {
                self::cells(OPCODE_LOAD, [cell, 0, 0, 0])
            }
            Self::Start(Start { form, main }) => {
                (OPCODE_START << OPCODE_SHIFT)
                    | (form.context() << CONTEXT_SHIFT)
                    | ((main as u32) << IDENTIFIER_SHIFT)
                    | form as u32
            }
            Self::Wait(Selector::Start(Start { form, main })) => {
                (OPCODE_WAIT << OPCODE_SHIFT)
                    | (form.context() << CONTEXT_SHIFT)
                    | ((SELECTOR_START as u32) << IDENTIFIER_SHIFT)
                    | main as u32
            }
            Self::Wait(Selector::Tag(tag)) => {
                (OPCODE_WAIT << OPCODE_SHIFT)
                    | ((SELECTOR_TAG as u32) << IDENTIFIER_SHIFT)
                    | tag as u32
            }
            Self::Interrupt => OPCODE_INTERRUPT << OPCODE_SHIFT,
            Self::DirectMemoryAccess { cells } => {
                self::cells(OPCODE_DMA, cells)
            }
            Self::Table {
                cells: [table, layout],
            } => self::cells(OPCODE_TABLE, [table, layout, 0, 0]),
            Self::FileLoad { cells } => self::cells(OPCODE_FILE, cells),
        }
    }

    /// Answers the operand cells the command reads, in field order.
    #[expect(
        dead_code,
        reason = "the command set stands whole, each entry for the stage rows that take it"
    )]
    pub(crate) const fn operands(self) -> usize {
        match self {
            Self::SetRegisterImmediate { .. } | Self::LoadRegisters { .. } => 1,
            Self::SetRegister { .. } | Self::Table { .. } => 2,
            Self::Start(_) | Self::Wait(_) | Self::Interrupt => 0,
            Self::DirectMemoryAccess { .. } | Self::FileLoad { .. } => 4,
        }
    }
}

impl Form {
    /// Answers the Context bit of a Start of the form: `1` for a register
    /// load Start, `0` for every other Start.
    pub(crate) const fn context(self) -> u32 {
        match self {
            Self::RegisterLoad | Self::RegisterFileLoad => 1,
            Self::Product
            | Self::Vector
            | Self::ProductEpilogue
            | Self::Statistic
            | Self::ProductRoute
            | Self::Regrouping
            | Self::Route
            | Self::Combined => 0,
        }
    }
}

impl Operand {
    /// Answers the operand cell.
    pub(crate) const fn cell(self) -> u64 {
        match self {
            Self::Value(value) => value,
            Self::RegisterAddress { width, address } => {
                ((width as u64) << 32) | address as u64
            }
            Self::RegisterBlock {
                address,
                units,
                local,
            } => {
                ((address as u64) << 32)
                    | ((units as u64) << LENGTH_SHIFT)
                    | (local as u64 & LOCAL_ADDRESS)
            }
            Self::DescriptorPointer { tag, address } => {
                (((tag % TAGS) as u64) << TAG_SHIFT)
                    | (address & DESCRIPTOR_ADDRESS)
            }
            Self::Idle => DMA_IDLE,
        }
    }
}

impl Descriptor {
    /// Answers a direct descriptor from `source` to `destination`.
    pub(crate) const fn direct(source: Side, destination: Side) -> Self {
        Self {
            mode: Mode::Direct,
            selector: 0,
            accesses: 0,
            source,
            destination,
            entries: [0; ENTRIES],
        }
    }

    /// Answers the 256 bytes of the descriptor.
    pub(crate) fn encode(&self) -> [u8; DESCRIPTOR_BYTES] {
        let mut output = [0_u8; DESCRIPTOR_BYTES];
        let mut put = |at: usize, bytes: &[u8]| {
            output[at..at + bytes.len()].copy_from_slice(bytes);
        };
        put(0, &[self.mode as u8]);
        put(DESCRIPTOR_SELECTOR, &self.selector.to_le_bytes());
        put(DESCRIPTOR_ACCESSES, &self.accesses.to_le_bytes());
        put(DESCRIPTOR_SOURCE, &self.source.address.to_le_bytes());
        put(
            DESCRIPTOR_DESTINATION,
            &self.destination.address.to_le_bytes(),
        );
        for index in 0..AXES {
            let (limit, stride) = (index * 2, index * 4);
            let (source, destination) = (&self.source, &self.destination);
            let at = DESCRIPTOR_SOURCE_LIMITS + limit;
            put(at, &source.limits[index].to_le_bytes());
            let at = DESCRIPTOR_SOURCE_STRIDES + stride;
            put(at, &source.strides[index].to_le_bytes());
            let at = DESCRIPTOR_DESTINATION_LIMITS + limit;
            put(at, &destination.limits[index].to_le_bytes());
            let at = DESCRIPTOR_DESTINATION_STRIDES + stride;
            put(at, &destination.strides[index].to_le_bytes());
        }
        for (index, entry) in self.entries.iter().enumerate() {
            put(DESCRIPTOR_ENTRIES + index * 4, &entry.to_le_bytes());
        }
        output
    }
}

impl Batch {
    /// Answers whether the batch takes `commands` more command words and
    /// `operands` more operand cells.
    pub(crate) fn holds(&self, commands: usize, operands: usize) -> bool {
        self.commands.len() + commands <= BATCH_COMMANDS
            && self.cells.len() + operands <= BATCH_CELLS
    }

    /// Answers the bytes of the batch entry.
    pub(crate) fn bytes(&self) -> usize {
        8 + 8 * self.cells.len() + (4 * self.commands.len()).next_multiple_of(8)
    }

    /// Answers the operand cell field of the next cell of the batch, within
    /// the half of the batch.
    pub(crate) fn next_cell(&self) -> u8 {
        let base = if self.half { CELLS / 2 } else { 0 };
        base + self.cells.len() as u8
    }

    /// Writes the batch entry: the batch header, the operand cells, the
    /// command words and the padding up to the next 8-byte boundary.
    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        let header = (u64::from(self.half) << BATCH_HALF_SHIFT)
            | ((self.cells.len() as u64) << BATCH_CELL_SHIFT)
            | self.commands.len() as u64;
        output.extend_from_slice(&header.to_le_bytes());
        for cell in &self.cells {
            output.extend_from_slice(&cell.to_le_bytes());
        }
        for word in &self.commands {
            output.extend_from_slice(&word.to_le_bytes());
        }
        output.resize(output.len().next_multiple_of(8), 0);
    }
}

/// Answers the word of an operand command of `opcode` over `cells`, the
/// Option bit `0`.
const fn cells(opcode: u32, cells: [u8; 4]) -> u32 {
    (opcode << OPCODE_SHIFT)
        | ((cells[0] as u32) << CELL_SHIFTS[0])
        | ((cells[1] as u32) << CELL_SHIFTS[1])
        | ((cells[2] as u32) << CELL_SHIFTS[2])
        | ((cells[3] as u32) << CELL_SHIFTS[3])
}
