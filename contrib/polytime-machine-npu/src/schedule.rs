//! The RNGD command schedule of one record: the stage text whose batches the
//! core of the first processing element streams into the command ring.
//!
//! The text opens with its entry, then holds the relocation groups of its
//! fields, the data blocks of the stage at 256-byte boundaries and the batch
//! table, in that order. Each phase of a bulk memory operation becomes one
//! direct memory access descriptor block an engine of the fused PEs and a
//! `Direct Memory Access` command of their pointers in the slots of the
//! engines with the `Wait` of its tag: a copy of regions apart one phase, a
//! copy of regions free to overlap two phases through the stage region, and
//! a fill one phase from its pattern block. The product of two matrices and
//! each function of the vector unit name the invocation words of their
//! operands, and the session writes their text for the extents of each call:
//! Main image blocks of their units, a `Load Registers` of each image into
//! the first Main context, the `Start` of its form and the `Wait` of that
//! Start, beside the transfers of their operands. Each batch holds up to 31
//! commands and up to 32 operand cells and takes the two halves of the
//! operand cells in turn; a zero header closes the table.
//!
//! The entry resolves the fields of the text at each call and streams the
//! batches: the pointer cells and the image cells take the address of the
//! text, and the addresses a descriptor moves take the linear base of the
//! call plus the guest address of the invocation word of their parameter.
//! The entry polls the head past the batch ahead of the last one, whose
//! half the batch takes, writes the operand cells of each batch into its
//! half and the command words from the tail of the ring and publishes the
//! tail, so the engines run one batch while the core writes the next, and
//! polls the head up to the tail past the last batch; it answers `0`, or
//! `37` where a batch holds the ring past the budget of the entry. The shape of
//! each transfer follows the values of its call: fragments up to 8 KiB, and one
//! part an engine for a transfer of 16 KiB or 2 us and more, the slots past the
//! parts idle.

#[cfg(feature = "linux")]
mod attend;
#[cfg(feature = "linux")]
mod compact;
#[cfg(feature = "linux")]
mod grouped;
#[cfg(feature = "linux")]
mod product;
#[cfg(feature = "linux")]
mod row;
#[cfg(feature = "linux")]
mod shape;
#[cfg(feature = "linux")]
mod take;
#[cfg(feature = "linux")]
mod vector;
#[cfg(feature = "linux")]
mod window;

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::core::mem::take;

use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_tensor as tensor;
use ::polytime_core::{
    Result,
    ir::{Instruction, Register, Type},
};

use crate::{
    arch::{
        Arch,
        rngd::{
            core::Image,
            tuc::{Batch, Command, Descriptor, Operand, Selector, Side},
        },
    },
    consts::{
        ARGUMENT_LINEAR, ARGUMENT_WORDS, BLOCK_ALIGN, CELLS_DMA,
        DESCRIPTOR_DESTINATION, DESCRIPTOR_SOURCE, ENTRY_BUDGET,
        ENTRY_EXHAUSTED, GROUP_BLOCK, GROUP_GLOBAL, GROUP_UNRESOLVED,
        GROUP_WORD, GROUP_WORD_SHIFT, PATTERN_BYTES, SPELLED_WORDS, TAGS, TUC,
        TUC_CELLS, TUC_COMMANDS, TUC_HEAD, TUC_SLOTS, TUC_TAIL, WINDOW_BIAS,
        WINDOW_PE, WINDOW_PES, WINDOW_SHIFT, WINDOW_VIRTUAL,
    },
    extension::{Engine, Function},
};

#[cfg(feature = "linux")]
pub(crate) use self::{
    product::{Dims, text as product},
    row::{Call, text as row},
    shape::Access,
    vector::text as vector,
};

/// The stage text of one record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Text {
    /// The relocation groups, the data blocks and the batch table.
    pub(crate) bytes: Vec<u8>,
    /// The offset of the first data block.
    pub(crate) data: usize,
    /// The offset of the batch table.
    pub(crate) table: usize,
    /// The transfers of the text in schedule order.
    pub(crate) transfers: Vec<Transfer>,
    /// The Starts of the text.
    pub(crate) starts: usize,
    /// The product of two matrices the text stands for, whose commands the
    /// session writes for the extents of each call.
    pub(crate) product: Option<Product>,
    /// The function of the vector unit the text stands for, whose commands
    /// the session writes for the count of elements of each call.
    pub(crate) vector: Option<Vector>,
    /// The function of the vector set the text stands for, whose commands the
    /// session writes for the operation and the slices of each call.
    pub(crate) set: Option<Set>,
    /// The function of the lane or the transfer set the text stands for,
    /// whose commands the session writes for the parameters of each call.
    pub(crate) spelled: Option<Spelled>,
}

/// The element of a function of the vector unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Element {
    F32,
    I32,
}

/// The function of a map of one value on the vector unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Map {
    Exp,
    Sin,
    Cos,
}

/// One function of the matrix or the math set on the vector unit, by the
/// invocation words of its operands: a slice is the word of its address and
/// the word of its count of elements.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Vector {
    /// The sum of the elements of the slice `x`.
    Sum { element: Element, x: [usize; 2] },
    /// The sum of the products of the elements of the slices `x` and `y`.
    Dot {
        element: Element,
        x: [usize; 2],
        y: [usize; 2],
    },
    /// `alpha` times each element of the slice `x` added into the element of
    /// the slice `y` at its place.
    Axpy {
        element: Element,
        alpha: usize,
        x: [usize; 2],
        y: [usize; 2],
    },
    /// The exponential, the sine or the cosine of the value `x`.
    Map { map: Map, x: usize },
    /// `base` raised to `exponent`.
    Pow { base: usize, exponent: usize },
    /// The softmax of the slice `from` into the slice `to`.
    Softmax { to: [usize; 2], from: [usize; 2] },
    /// The fold of the slice `x` from `start` through the operation word
    /// `operation` of the vector set.
    Reduce {
        operation: usize,
        start: usize,
        x: [usize; 2],
    },
    /// The largest element of the slice `x`.
    #[cfg(feature = "linux")]
    Largest { x: [usize; 2] },
}

#[cfg(feature = "linux")]
/// One row of the RNGD vector unit, the DPE and the transfer engines in the
/// compositions of the official tasks, the plan of an extension function
/// the card spells.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Attend,
    Compact,
    Convert,
    Convolve,
    Fill,
    Gated,
    Gather,
    Gemm,
    GemmGrouped,
    MapBinary,
    MapTernary,
    MapUnary,
    Normalize,
    Pool,
    Quantize,
    Reduce,
    Rotate,
    Scan,
    Scatter,
    Select,
    Softmax,
    TopK,
}

#[cfg(feature = "linux")]
/// The encoding of the elements of one operand record of a row plan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    F32,
    F64,
    Bf16,
    F16,
    F8e4m3,
    F8e5m2,
    I8,
    U8,
    I16,
    I32,
    I64,
    E2m1,
    E8m0,
}

#[cfg(feature = "linux")]
/// The role of one operand record of a row plan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Absent,
    Read,
    Write,
}

/// The run of a function of the vector set over slices: a map, a zip or a
/// fold, with the place of its operation among the Unary or the Binary
/// operations of the vector set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Run {
    Map(usize),
    Zip(usize),
    Reduce(usize),
}

/// One function of the lane, the transfer or the tensor set the card spells
/// as rows, by the invocation words of its parameters in order, a slice the
/// word of its address and the word of its count of elements, and the type
/// of the word of its first parameter.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spelled {
    pub(crate) function: Function,
    pub(crate) words: [usize; SPELLED_WORDS],
    pub(crate) wide: Type,
}

/// One function of the vector set the vector unit composes as rows, by the
/// count of its slices, the place of its operation and the invocation words
/// of its slices in order, the address and the count of elements of each,
/// the output first; a run of the function set takes the map of the vector
/// set, its output slice and its input slice, with the Map Single code of
/// its function in `map`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Set {
    pub(crate) slices: usize,
    pub(crate) operation: usize,
    pub(crate) words: [usize; 6],
    pub(crate) map: Option<u64>,
}

/// The invocation words of a product of two matrices: its shape array, its
/// left, right and product matrix, and the type of the shape word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Product {
    pub(crate) shape: usize,
    pub(crate) left: usize,
    pub(crate) right: usize,
    pub(crate) out: usize,
    pub(crate) wide: Type,
}

/// The kind of a bulk memory operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Bulk {
    /// A copy between two regions apart: one phase from the source to the
    /// destination.
    Copy,
    /// A copy between two regions free to overlap: one phase from the source
    /// to the stage region, one from the stage region to the destination.
    Move,
    /// A fill: one phase from the pattern block, whose loop axes read at
    /// stride 0.
    Fill,
}

/// One transfer of a stage text: its kind, the invocation words of its
/// destination, its source or fill value and its length, the offset of the
/// pattern block of a fill, and the engine slots of each of its phases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transfer {
    pub(crate) bulk: Bulk,
    pub(crate) to: Option<usize>,
    pub(crate) from: Option<usize>,
    pub(crate) length: Option<usize>,
    pub(crate) pattern: usize,
    pub(crate) phases: Vec<Vec<Slot>>,
}

/// One engine slot of a phase, by offset in the text: its descriptor, its
/// operand cell, the relocation field of that cell, and the relocation
/// fields of the destination and the source of its descriptor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) descriptor: usize,
    pub(crate) cell: usize,
    pub(crate) pointer: usize,
    pub(crate) to: Option<usize>,
    pub(crate) from: Option<usize>,
}

/// One field of a relocation group: a field of a data block at its offset
/// from the first block, with the offset of the block its value names past
/// the base of the group, a field of a data block with the bytes its value
/// names past the base of the group, or a cell of the batch table by its
/// batch and its place in the batch.
#[derive(Copy, Clone)]
enum Field {
    Block(usize, Option<usize>),
    Word(usize, u64),
    Cell(usize, usize),
}

/// One engine slot of a phase under construction: its descriptor block, its
/// cell by batch and place, and the relocation fields of the cell and of the
/// two sides of its descriptor by group header and place.
#[derive(Copy, Clone)]
struct Pending {
    descriptor: usize,
    cell: (usize, usize),
    pointer: (u64, usize),
    to: Option<(u64, usize)>,
    from: Option<(u64, usize)>,
}

/// The schedule of a record under construction.
#[derive(Default)]
struct Schedule<'a> {
    /// The parameters of the record, whose invocation words name the guest
    /// addresses of its transfers.
    parameters: &'a [Register],
    /// Whether a bulk operation of the body names a region or a length no
    /// parameter holds, so the record runs off the card whole.
    unplaced: bool,
    /// The data blocks.
    data: Vec<u8>,
    /// The closed batches and the open one.
    batches: Vec<Batch>,
    open: Batch,
    /// The fields of each relocation group, by its header.
    groups: BTreeMap<u64, Vec<Field>>,
    /// The transfers and the slots of each of their phases.
    transfers: Vec<(Transfer, Vec<Vec<Pending>>)>,
    /// The next transfer tag.
    tag: u8,
    /// The posting ordinal and the engines of the last `Direct Memory
    /// Access` of each tag, and the ordinal of the last.
    #[cfg(feature = "linux")]
    posted: [(u32, u8); 32],
    #[cfg(feature = "linux")]
    posts: u32,
    /// The Starts of the schedule.
    starts: usize,
    /// The product of two matrices of the record.
    product: Option<Product>,
    /// The function of the vector unit of the record.
    vector: Option<Vector>,
    /// The function of the vector set of the record.
    set: Option<Set>,
    /// The function of the lane or the transfer set of the record.
    spelled: Option<Spelled>,
}

/// Answers the stage text of `body` and of `engine`, the engine of the
/// extension function a record of `parameters` holds, on `arch`.
pub(crate) fn text(
    arch: Arch,
    parameters: &[Register],
    body: &[Instruction],
    engine: Option<&Engine>,
) -> Result<Text> {
    let mut schedule = Schedule {
        parameters,
        ..Schedule::default()
    };
    for instruction in body {
        schedule.encode(arch, instruction);
    }
    if let Some(Engine {
        function,
        parameters,
    }) = engine
    {
        match (function, parameters.as_slice()) {
            (Function::Memory(name), &[to, from, length]) => {
                let bulk = match name {
                    memory::Name::Fill => Bulk::Fill,
                    memory::Name::CopyWithin => Bulk::Move,
                    _ => Bulk::Copy,
                };
                schedule.transfer(arch, [to, from, length], bulk);
            }
            (
                Function::Matrix(_) | Function::Math(_) | Function::Vector(_),
                registers,
            ) if Vector::of(*function, &[]).is_some() => {
                let words = &schedule.parameters;
                let word =
                    |&register| words.iter().position(|&p| p == register);
                let words: Option<Vec<usize>> =
                    registers.iter().map(word).collect();
                schedule.vector = words.and_then(|w| Vector::of(*function, &w));
            }
            (
                Function::Tensor(tensor::Name::GemmF32WithinMilli),
                &[shape, left, _, right, _, out, _],
            ) => {
                let words = &schedule.parameters;
                let word = |register| words.iter().position(|&p| p == register);
                let product = match [shape, left, right, out].map(word) {
                    [Some(s), Some(l), Some(r), Some(o)] => Some(Product {
                        shape: s,
                        left: l,
                        right: r,
                        out: o,
                        wide: shape.ty,
                    }),
                    _ => None,
                };
                schedule.product = product;
            }
            (&Function::Vector(name), registers) => {
                let words = &schedule.parameters;
                let word =
                    |&register| words.iter().position(|&p| p == register);
                let mut at = [0; 6];
                for (slot, register) in at.iter_mut().zip(registers) {
                    *slot = word(register).unwrap_or(0);
                }
                schedule.set = match Function::run_of(name) {
                    Some(Run::Map(operation)) => Some(Set {
                        slices: 2,
                        operation,
                        words: at,
                        map: None,
                    }),
                    Some(Run::Zip(operation)) => Some(Set {
                        slices: 3,
                        operation,
                        words: at,
                        map: None,
                    }),
                    Some(Run::Reduce(_)) | None => None,
                };
            }
            (&Function::Fpu(name), &[from, length, to, count]) => {
                let words = &schedule.parameters;
                let word = |register| {
                    words.iter().position(|&p| p == register).unwrap_or(0)
                };
                schedule.set = Some(Set {
                    slices: 2,
                    operation: 0,
                    words: [
                        word(to),
                        word(count),
                        word(from),
                        word(length),
                        0,
                        0,
                    ],
                    map: Function::place(name),
                });
            }
            (
                &(function @ Function::Lane(_)
                | function @ Function::Operator(_)
                | function @ Function::Transfer(_)
                | function @ Function::Tensor(_)
                | function @ Function::Dense(_)),
                registers,
            ) => {
                let words = &schedule.parameters;
                let word =
                    |&register| words.iter().position(|&p| p == register);
                let mut at = [0; SPELLED_WORDS];
                for (slot, register) in at.iter_mut().zip(registers) {
                    *slot = word(register).unwrap_or(0);
                }
                let wide = registers.first().map_or(Type::I64, |r| r.ty);
                schedule.spelled = Some(Spelled {
                    function,
                    words: at,
                    wide,
                });
            }
            _ => {}
        }
    }
    schedule.finish()
}

#[cfg(feature = "linux")]
impl Code {
    /// Answers the encoding word of the code.
    pub(crate) const fn word(self) -> u64 {
        match self {
            Self::F32 => 1,
            Self::F64 => 2,
            Self::Bf16 => 3,
            Self::F16 => 4,
            Self::F8e4m3 => 5,
            Self::F8e5m2 => 6,
            Self::I8 => 7,
            Self::U8 => 8,
            Self::I16 => 9,
            Self::I32 => 10,
            Self::I64 => 11,
            Self::E2m1 => 13,
            Self::E8m0 => 14,
        }
    }

    /// Answers the code of the encoding word `word`, nothing for a word past
    /// the codes.
    pub(crate) const fn of(word: u64) -> Option<Self> {
        Some(match word {
            1 => Self::F32,
            2 => Self::F64,
            3 => Self::Bf16,
            4 => Self::F16,
            5 => Self::F8e4m3,
            6 => Self::F8e5m2,
            7 => Self::I8,
            8 => Self::U8,
            9 => Self::I16,
            10 => Self::I32,
            11 => Self::I64,
            13 => Self::E2m1,
            14 => Self::E8m0,
            _ => return None,
        })
    }
}

#[cfg(feature = "linux")]
impl Role {
    /// Answers the role word of the role.
    pub(crate) const fn word(self) -> u64 {
        match self {
            Self::Absent => 0,
            Self::Read => 1,
            Self::Write => 2,
        }
    }
}

impl Vector {
    /// Answers the function of the vector unit `function` names over the
    /// invocation words `words` of its parameters in order, where the vector
    /// unit serves its element: FP32 for each function, and the 32-bit
    /// integers for the sum, the dot product and `axpy`; an empty `words`
    /// answers whether the vector unit serves the function. The 64-bit
    /// elements keep their fallback bodies.
    pub(crate) fn of(function: Function, words: &[usize]) -> Option<Self> {
        let word = |k: usize| words.get(k).copied().unwrap_or(0);
        let slice = |k: usize| [word(k), word(k + 1)];
        let element = match function {
            Function::Matrix(
                matrix::Name::DotF32WithinMilli
                | matrix::Name::AxpyF32
                | matrix::Name::SumF32WithinMilli,
            ) => Element::F32,
            Function::Matrix(
                matrix::Name::DotI32
                | matrix::Name::AxpyI32
                | matrix::Name::SumI32,
            ) => Element::I32,
            _ => Element::F32,
        };
        Some(match function {
            Function::Matrix(
                matrix::Name::SumF32WithinMilli | matrix::Name::SumI32,
            ) => Self::Sum {
                element,
                x: slice(0),
            },
            Function::Matrix(
                matrix::Name::DotF32WithinMilli | matrix::Name::DotI32,
            ) => Self::Dot {
                element,
                x: slice(0),
                y: slice(2),
            },
            Function::Matrix(matrix::Name::AxpyF32 | matrix::Name::AxpyI32) => {
                Self::Axpy {
                    element,
                    alpha: word(0),
                    x: slice(1),
                    y: slice(3),
                }
            }
            Function::Math(math::Name::ExpF32WithinMicro) => Self::Map {
                map: Map::Exp,
                x: word(0),
            },
            Function::Math(math::Name::SinF32WithinMicro) => Self::Map {
                map: Map::Sin,
                x: word(0),
            },
            Function::Math(math::Name::CosF32WithinMicro) => Self::Map {
                map: Map::Cos,
                x: word(0),
            },
            Function::Vector(name) => match Function::run_of(name)? {
                Run::Reduce(operation) => Self::Reduce {
                    operation,
                    start: word(0),
                    x: slice(1),
                },
                Run::Map(_) | Run::Zip(_) => return None,
            },
            Function::Math(math::Name::PowF32WithinMicro) => Self::Pow {
                base: word(0),
                exponent: word(1),
            },
            Function::Math(math::Name::SoftmaxF32WithinMicro) => {
                Self::Softmax {
                    to: slice(0),
                    from: slice(2),
                }
            }
            _ => return None,
        })
    }
}

impl Schedule<'_> {
    /// Writes the blocks and the commands of one instruction: the device
    /// families write their engine commands, and every other instruction
    /// writes zero commands. A copy of linear memory takes regions free to
    /// overlap.
    fn encode(&mut self, arch: Arch, instruction: &Instruction) {
        match *instruction {
            Instruction::MemoryCopy { to, from, length } => {
                self.transfer(arch, [to, from, length], Bulk::Move);
            }
            Instruction::MemoryFill { to, value, length } => {
                self.transfer(arch, [to, value, length], Bulk::Fill);
            }
            _ => {}
        }
    }

    /// Writes the commands of a bulk memory operation of `bulk` over the
    /// registers of its destination, its source or fill value, and its
    /// length: per phase one descriptor block an engine of the fused PEs, a
    /// `Direct Memory Access` of their pointers in the slots of the engines
    /// and the `Wait` of the tag of the phase. A fill places its pattern
    /// block, which the source of each descriptor names.
    fn transfer(&mut self, arch: Arch, plan: [Register; 3], bulk: Bulk) {
        let [to, from, length] = plan;
        let word =
            |register| self.parameters.iter().position(|&p| p == register);
        let words = [word(to), word(from), word(length)];
        // a bulk operation whose region or length no parameter names stays
        // with the body of the record, which then runs off the card whole
        let sourced = bulk == Bulk::Fill || words[1].is_some();
        if words[0].is_none() || words[2].is_none() || !sourced {
            self.unplaced = true;
            return;
        }
        let pattern = match bulk {
            Bulk::Fill => self.block(&[0; PATTERN_BYTES as usize]),
            Bulk::Copy | Bulk::Move => 0,
        };
        let phases = match bulk {
            Bulk::Move => 2,
            Bulk::Copy | Bulk::Fill => 1,
        };
        let mut slots = Vec::with_capacity(phases);
        for phase in 0..phases {
            // the destination of the first phase of a move and the source of
            // its second take the stage region the session writes
            let sides = match (bulk, phase) {
                (Bulk::Move, 0) => [None, words[1]],
                (Bulk::Move, _) | (Bulk::Fill, _) => [words[0], None],
                (Bulk::Copy, _) => [words[0], words[1]],
            };
            let engines = arch.cluster_pes();
            let side = Side::default();
            let descriptor = Descriptor::direct(side, side).encode();
            let blocks: Vec<usize> =
                (0..engines).map(|_| self.block(&descriptor)).collect();
            let tag = self.tag;
            self.tag = (self.tag + 1) % TAGS;
            self.room(2, CELLS_DMA);
            let mut cells = [0; CELLS_DMA];
            let mut phase = Vec::with_capacity(engines);
            for (k, &at) in blocks.iter().enumerate() {
                let place = (self.batches.len(), self.open.cells.len());
                let address = at as u64;
                let pointer = Operand::DescriptorPointer { tag, address };
                // the engine of a fused PE past the lead reads the blocks of
                // the lead through its window
                let block = u64::from(match k {
                    0 => GROUP_BLOCK,
                    _ => GROUP_GLOBAL,
                });
                cells[k] = self.cell(pointer, Some(block));
                let pointer = (block, self.groups[&block].len() - 1);
                let [to, from] = [
                    (sides[0], DESCRIPTOR_DESTINATION),
                    (sides[1], DESCRIPTOR_SOURCE),
                ]
                .map(|(word, field)| {
                    let header = u64::from(GROUP_WORD)
                        | ((word? as u64) << GROUP_WORD_SHIFT);
                    Some(self.relocate(header, Field::Word(at + field, 0)))
                });
                if bulk == Bulk::Fill {
                    let field =
                        Field::Block(at + DESCRIPTOR_SOURCE, Some(pattern));
                    self.relocate(block, field);
                }
                phase.push(Pending {
                    descriptor: at,
                    cell: place,
                    pointer,
                    to,
                    from,
                });
            }
            for cell in &mut cells[engines..] {
                *cell = self.cell(Operand::Idle, None);
            }
            self.command(Command::DirectMemoryAccess { cells });
            self.command(Command::Wait(Selector::Tag(tag)));
            slots.push(phase);
        }
        let transfer = Transfer {
            bulk,
            to: words[0],
            from: words[1],
            length: words[2],
            pattern,
            phases: Vec::new(),
        };
        self.transfers.push((transfer, slots));
    }

    /// Pushes `field` into the relocation group of `header` and answers its
    /// header and its place in the group.
    fn relocate(&mut self, header: u64, field: Field) -> (u64, usize) {
        let fields = self.groups.entry(header).or_default();
        fields.push(field);
        (header, fields.len() - 1)
    }

    /// Places `bytes` as the next data block at a 256-byte boundary and
    /// answers its offset from the first data block.
    fn block(&mut self, bytes: &[u8]) -> usize {
        let at = self.data.len().next_multiple_of(BLOCK_ALIGN);
        self.data.resize(at, 0);
        self.data.extend_from_slice(bytes);
        at
    }

    /// Closes the open batch unless it holds `commands` more commands and
    /// `operands` more operand cells; the next batch takes the other half.
    fn room(&mut self, commands: usize, operands: usize) {
        if !self.open.holds(commands, operands) {
            let half = !self.open.half;
            let closed = take(&mut self.open);
            self.batches.push(closed);
            self.open.half = half;
        }
    }

    /// Pushes one operand cell into the open batch and answers its cell
    /// field; a cell that names a data block of the text joins the group of
    /// `block`.
    fn cell(&mut self, operand: Operand, block: Option<u64>) -> u8 {
        let field = self.open.next_cell();
        if let Some(block) = block {
            let cell = Field::Cell(self.batches.len(), self.open.cells.len());
            self.groups.entry(block).or_default().push(cell);
        }
        self.open.cells.push(operand.cell());
        field
    }

    /// Pushes one command word into the open batch.
    fn command(&mut self, command: Command) {
        self.open.commands.push(command.word());
    }

    /// Answers the text: the relocation groups, the data blocks and the
    /// batch table, each block field raised by the offset of the first block
    /// and each field of a group at its offset in the text.
    fn finish(mut self) -> Result<Text> {
        if !self.open.commands.is_empty() {
            let open = take(&mut self.open);
            self.batches.push(open);
        }
        if self.batches.is_empty() || self.unplaced {
            let (product, vector) = (self.product, self.vector);
            let (set, spelled) = (self.set, self.spelled);
            return Ok(Text {
                product,
                vector,
                set,
                spelled,
                ..Text::default()
            });
        }
        let mut bytes = self::entry()?;
        let groups = bytes.len();
        let fields = self.groups.values().map(|fields| 24 + 16 * fields.len());
        let data = groups + fields.sum::<usize>() + 8;
        let data = data.next_multiple_of(BLOCK_ALIGN);
        let table = data + self.data.len().next_multiple_of(8);
        let mut starts = Vec::with_capacity(self.batches.len());
        let mut end = table;
        for batch in &self.batches {
            starts.push(end + 8);
            end += batch.bytes();
        }
        bytes.reserve(end + 8 - groups);
        let mut entries = BTreeMap::new();
        for (&header, fields) in &self.groups {
            bytes.extend_from_slice(&header.to_le_bytes());
            bytes.extend_from_slice(&(fields.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&GROUP_UNRESOLVED.to_le_bytes());
            entries.insert(header, bytes.len());
            for &field in fields {
                let (offset, addend) = match field {
                    Field::Block(at, block) => {
                        (data + at, block.map_or(0, |block| data + block))
                    }
                    Field::Word(at, addend) => (data + at, addend as usize),
                    Field::Cell(batch, cell) => {
                        let value = &mut self.batches[batch].cells[cell];
                        *value += data as u64;
                        (starts[batch] + 8 * cell, *value as usize)
                    }
                };
                bytes.extend_from_slice(&(offset as u64).to_le_bytes());
                bytes.extend_from_slice(&(addend as u64).to_le_bytes());
            }
        }
        bytes.resize(data, 0);
        bytes.extend_from_slice(&self.data);
        bytes.resize(table, 0);
        for batch in &self.batches {
            batch.encode(&mut bytes);
        }
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        // the two literals that close the entry: the offset of the batch
        // table and the bytes of the text
        let literals = [table as u64, bytes.len() as u64];
        for (k, literal) in literals.iter().enumerate() {
            let at = groups - 16 + 8 * k;
            bytes[at..at + 8].copy_from_slice(&literal.to_le_bytes());
        }
        let entry =
            |(header, place): (u64, usize)| entries[&header] + 16 * place;
        let slot = |pending: &Pending| Slot {
            descriptor: data + pending.descriptor,
            cell: starts[pending.cell.0] + 8 * pending.cell.1,
            pointer: entry(pending.pointer),
            to: pending.to.map(entry),
            from: pending.from.map(entry),
        };
        let transfers = self.transfers.into_iter().map(|(transfer, phases)| {
            let phases =
                phases.iter().map(|phase| phase.iter().map(slot).collect());
            Transfer {
                pattern: data + transfer.pattern,
                phases: phases.collect(),
                ..transfer
            }
        });
        Ok(Text {
            bytes,
            data,
            table,
            transfers: transfers.collect(),
            starts: self.starts,
            product: self.product,
            vector: self.vector,
            set: self.set,
            spelled: self.spelled,
        })
    }
}

/// Answers the entry of a stage text, which the first core enters with the
/// argument words of the call in `x0`: it resolves each relocation group
/// whose base differs from its Resolved Base, cleans the text out to the
/// local memory the engines read, streams each batch of the table into the
/// ring while the engines run the batch ahead of it and waits for the ring
/// to drain past the last batch. Two literal words close the entry:
/// the offset of the batch table and the bytes of the text.
fn entry() -> Result<Vec<u8>> {
    let mut a = Image::default();
    let word = |k: u32| 8 * k;
    a.label("text");
    a.addr(9, "text");
    a.ldr(10, 0, word(ARGUMENT_LINEAR), 8);
    a.addr(11, "groups");
    // the window of this PE, which the engines of its fused PEs read its
    // local memory through: (((virtual + 0x80) << 3) + (pe & 3)) << 29
    a.mov(3, WINDOW_VIRTUAL);
    a.ldr(17, 3, 0, 8);
    a.addi(17, 17, WINDOW_BIAS);
    a.lsl(17, 17, 3);
    a.mov(3, WINDOW_PE);
    a.ldr(4, 3, 0, 8);
    a.mov(5, WINDOW_PES);
    a.and(4, 4, 5);
    a.add(17, 17, 4);
    a.lsl(17, 17, WINDOW_SHIFT);
    // each group: the base of its kind, then its fields where the base
    // differs from the Resolved Base, each written line cleaned to local
    // memory; X2 marks a written field
    a.mov(2, 0);
    a.label("group");
    a.ldr(12, 11, 0, 8);
    a.cbz(12, "clean");
    a.mov(3, 0xff);
    a.and(4, 12, 3);
    a.lsr(5, 12, GROUP_WORD_SHIFT);
    a.addi(5, 5, ARGUMENT_WORDS);
    a.lsl(5, 5, 3);
    a.add(5, 0, 5);
    a.ldr(5, 5, 0, 8);
    a.mov(13, 0);
    a.cmpi(4, 1);
    a.cond(1, "word");
    a.copy(13, 10);
    a.label("word");
    a.cmpi(4, u64::from(GROUP_WORD));
    a.cond(1, "value");
    a.add(13, 5, 10);
    a.label("value");
    a.cmpi(4, 3);
    a.cond(1, "block");
    a.copy(13, 5);
    a.label("block");
    a.cmpi(4, u64::from(GROUP_BLOCK));
    a.cond(1, "global");
    a.copy(13, 9);
    a.label("global");
    a.cmpi(4, u64::from(GROUP_GLOBAL));
    a.cond(1, "based");
    a.add(13, 9, 17);
    a.label("based");
    a.ldr(14, 11, 8, 8);
    a.ldr(15, 11, 16, 8);
    a.addi(6, 11, 24);
    a.lsl(7, 14, 4);
    a.add(7, 6, 7);
    a.cmp(15, 13);
    a.cond(0, "next_group");
    a.str(13, 11, 16, 8);
    a.mov(2, 1);
    a.label("field");
    a.cmp(6, 7);
    a.cond(2, "next_group");
    a.ldr(3, 6, 0, 8);
    a.ldr(4, 6, 8, 8);
    a.add(4, 4, 13);
    a.add(3, 9, 3);
    a.str(4, 3, 0, 8);
    a.word(0xd50b_7a23); // DC CVAC, X3
    a.addi(6, 6, 16);
    a.b("field");
    a.label("next_group");
    a.copy(11, 7);
    a.b("group");
    // the written lines reach local memory ahead of the engines, as the
    // official task cleans the descriptors it fills at the call
    a.label("clean");
    a.addr(3, "literals");
    a.ldr(11, 3, 0, 8);
    a.add(11, 9, 11);
    a.cbz(2, "cleaned");
    a.dsb();
    a.label("cleaned");
    a.mov(16, TUC);
    a.ldr(1, 16, TUC_TAIL, 8);
    // each batch: the head polled past the batch ahead of the last one,
    // whose cell half it takes, its cells into that half, its commands from
    // the tail and the tail published, so the engines run the last batch
    // while the core writes this one; X1 holds the tail ahead of the last
    // batch
    a.label("batch");
    a.ldr(12, 11, 0, 8);
    a.cbz(12, "done");
    a.mov(3, 0xff);
    a.and(14, 12, 3);
    a.lsr(13, 12, 8);
    a.and(13, 13, 3);
    a.lsr(15, 12, 16);
    a.mov(3, 1);
    a.and(15, 15, 3);
    a.lsl(15, 15, 5);
    a.ldr(8, 16, TUC_TAIL, 8);
    a.mov(5, ENTRY_BUDGET);
    a.label("free");
    a.ldr(4, 16, TUC_HEAD, 8);
    a.sub(4, 8, 4);
    a.mov(3, TUC_SLOTS);
    a.and(4, 4, 3);
    a.sub(7, 8, 1);
    a.and(7, 7, 3);
    a.cmp(4, 7);
    a.cond(9, "freed");
    a.subi(5, 5, 1);
    a.cbnz(5, "free");
    a.mov(0, ENTRY_EXHAUSTED);
    a.ret();
    a.label("freed");
    a.addi(6, 11, 8);
    a.mov(7, 0);
    a.label("cell");
    a.cmp(7, 13);
    a.cond(0, "commands");
    a.ldr(3, 6, 0, 8);
    a.add(4, 15, 7);
    a.lsl(4, 4, 3);
    a.add(4, 4, 16);
    a.str(3, 4, TUC_CELLS, 8);
    a.addi(6, 6, 8);
    a.addi(7, 7, 1);
    a.b("cell");
    a.label("commands");
    a.ldr(8, 16, TUC_TAIL, 8);
    a.mov(5, TUC_SLOTS);
    a.mov(7, 0);
    a.label("command");
    a.cmp(7, 14);
    a.cond(0, "publish");
    a.ldr(3, 6, 0, 4);
    a.add(4, 8, 7);
    a.and(4, 4, 5);
    a.lsl(4, 4, 2);
    a.add(4, 4, 16);
    a.str(3, 4, TUC_COMMANDS, 4);
    a.addi(6, 6, 4);
    a.addi(7, 7, 1);
    a.b("command");
    a.label("publish");
    a.copy(1, 8);
    a.add(8, 8, 14);
    a.and(8, 8, 5);
    a.dsb();
    a.str(8, 16, TUC_TAIL, 8);
    a.addi(6, 6, 7);
    a.mov(5, !7);
    a.and(11, 6, 5);
    a.b("batch");
    // the head polled up to the tail past the last batch
    a.label("done");
    a.ldr(8, 16, TUC_TAIL, 8);
    a.mov(5, ENTRY_BUDGET);
    a.label("drain");
    a.ldr(4, 16, TUC_HEAD, 8);
    a.cmp(4, 8);
    a.cond(0, "drained");
    a.subi(5, 5, 1);
    a.cbnz(5, "drain");
    a.mov(0, ENTRY_EXHAUSTED);
    a.ret();
    a.label("drained");
    a.mov(0, 0);
    a.ret();
    let aligned = a.bytes.len().next_multiple_of(8);
    a.bytes.resize(aligned, 0);
    a.label("literals");
    a.bytes.extend_from_slice(&[0; 16]);
    a.label("groups");
    a.finish()
}
